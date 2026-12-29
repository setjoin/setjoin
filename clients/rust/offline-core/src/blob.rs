//! Generic bounded streaming content-addressed blob storage for encrypted
//! offline stores. Only the host can append authorized attachment ranges.
use crate::{OfflineCore, OfflineError};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_BLOB_CHUNK: usize = 256 * 1024;
pub const MAX_BLOB_SIZE: u64 = 8 * 1024 * 1024 * 1024;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn valid_sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Validate a complete stream before publishing it. Borrow each row so an
/// oversized legacy chunk never allocates an unbounded Rust buffer.
pub(crate) fn verify_chunks(
    mut rows: rusqlite::Rows<'_>,
    sha: &str,
    size: u64,
) -> Result<(), OfflineError> {
    if !valid_sha(sha) || !(1..=MAX_BLOB_SIZE).contains(&size) {
        return Err(OfflineError::Integrity(
            "invalid declared blob hash/size".into(),
        ));
    }
    let mut expected = 0;
    let mut hash = Sha256::new();
    while let Some(row) = rows.next()? {
        let offset: i64 = row.get(0)?;
        let bytes = row
            .get_ref(1)?
            .as_blob()
            .map_err(|_| OfflineError::Integrity("invalid chunk".into()))?;
        if offset != expected as i64 || !(1..=MAX_BLOB_CHUNK).contains(&bytes.len()) {
            return Err(OfflineError::Integrity(
                "invalid blob chunk sequence".into(),
            ));
        }
        expected += bytes.len() as u64;
        if expected > size {
            return Err(OfflineError::Integrity(
                "blob chunk exceeds declared size".into(),
            ));
        }
        hash.update(bytes);
    }
    if expected != size || hex::encode(hash.finalize()) != sha {
        return Err(OfflineError::Integrity(
            "blob hash/size verification failed".into(),
        ));
    }
    Ok(())
}

impl OfflineCore {
    fn with_blob_conn<T>(
        &self,
        app_key: &str,
        f: impl FnOnce(&Connection) -> Result<T, OfflineError>,
    ) -> Result<T, OfflineError> {
        let guard = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let (conn, _) = guard
            .get(app_key)
            .ok_or_else(|| OfflineError::Database(format!("store '{app_key}' not open")))?;
        f(conn)
    }

    /// None is a verified hit. A miss is the durable offset for the next
    /// authenticated range, including zero for a new download.
    pub fn attachment_offset(
        &self,
        app_key: &str,
        sha: &str,
        size: u64,
    ) -> Result<Option<u64>, OfflineError> {
        self.with_blob_conn(app_key, |conn| {
            // Promotion in another core can remove the partial checkpoint
            // between the completed and partial lookups. Use one snapshot.
            if !conn.is_autocommit() {
                return progress(conn, sha, size);
            }
            let tx = conn.unchecked_transaction()?;
            let offset = progress(&tx, sha, size)?;
            tx.commit()?;
            Ok(offset)
        })
    }

    /// A range and its checkpoint are atomic. The last chunk also verifies
    /// the entire digest and publishes the object in the same transaction.
    pub fn append_attachment(
        &self,
        app_key: &str,
        sha: &str,
        size: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<u64, OfflineError> {
        if !(1..=MAX_BLOB_CHUNK).contains(&bytes.len()) {
            return Err(OfflineError::Integrity(
                "invalid attachment chunk length".into(),
            ));
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|end| *end <= size)
            .ok_or_else(|| OfflineError::Integrity("attachment exceeds declared size".into()))?;
        self.with_blob_conn(app_key, |conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let state = progress(&tx, sha, size)?;
            let next = state.unwrap_or(size);
            if offset < next {
                // A response may have been lost after a successful commit.
                // A byte-for-byte replay reports progress without writing.
                let sql = if state.is_some() {
                    "SELECT bytes FROM oc_attachment_parts WHERE sha256=?1 AND offset=?2"
                } else {
                    "SELECT bytes FROM oc_attachment_chunks WHERE sha256=?1 AND offset=?2"
                };
                let prior: Option<Vec<u8>> = tx
                    .query_row(sql, params![sha, offset as i64], |r| r.get(0))
                    .optional()?;
                if prior.as_deref() == Some(bytes) {
                    return Ok(next);
                }
                return Err(OfflineError::Integrity(
                    "overlapping attachment chunk".into(),
                ));
            }
            if offset != next {
                return Err(OfflineError::Integrity(
                    "out-of-order attachment chunk".into(),
                ));
            }
            tx.execute(
                "INSERT INTO oc_attachment_parts(sha256,offset,bytes) VALUES(?1,?2,?3)",
                params![sha, offset as i64, bytes],
            )?;
            if end < size {
                let updated = tx.execute(
                    "INSERT INTO oc_attachment_writes(sha256,size,next_offset,created_at)
                     VALUES(?1,?2,?3,?4)
                     ON CONFLICT(sha256) DO UPDATE SET next_offset=excluded.next_offset
                     WHERE size=excluded.size AND next_offset=?5",
                    params![sha, size as i64, end as i64, now_ms(), offset as i64],
                )?;
                if updated != 1 {
                    return Err(OfflineError::Integrity("stale attachment offset".into()));
                }
            } else {
                let checked = verify_parts(&tx, sha, size);
                if let Err(err @ OfflineError::Integrity(_)) = checked {
                    // Only host-fetched, unpublished ranges are replaceable.
                    // Never reset a completed object or a legacy store.
                    discard_parts(&tx, sha)?;
                    tx.commit()?;
                    return Err(err);
                }
                checked?;
                tx.execute(
                    "INSERT INTO oc_attachments(sha256,size,created_at) VALUES(?1,?2,?3)",
                    params![sha, size as i64, now_ms()],
                )?;
                tx.execute(
                    "INSERT INTO oc_attachment_chunks
                     SELECT sha256,offset,bytes FROM oc_attachment_parts WHERE sha256=?1",
                    [sha],
                )?;
                discard_parts(&tx, sha)?;
            }
            tx.commit()?;
            Ok(end)
        })
    }
}

fn verify_parts(tx: &Transaction<'_>, sha: &str, size: u64) -> Result<(), OfflineError> {
    let mut stmt =
        tx.prepare("SELECT offset,bytes FROM oc_attachment_parts WHERE sha256=?1 ORDER BY offset")?;
    let rows = stmt.query([sha])?;
    verify_chunks(rows, sha, size)
}

fn discard_parts(tx: &Transaction<'_>, sha: &str) -> Result<(), OfflineError> {
    tx.execute("DELETE FROM oc_attachment_parts WHERE sha256=?1", [sha])?;
    tx.execute("DELETE FROM oc_attachment_writes WHERE sha256=?1", [sha])?;
    Ok(())
}

fn progress(db: &Connection, sha: &str, size: u64) -> Result<Option<u64>, OfflineError> {
    if !valid_sha(sha) || !(1..=MAX_BLOB_SIZE).contains(&size) {
        return Err(OfflineError::Integrity(
            "invalid declared blob hash/size".into(),
        ));
    }
    let stored: Option<i64> = db
        .query_row(
            "SELECT size FROM oc_attachments WHERE sha256=?1",
            [sha],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(actual) = stored {
        if actual != size as i64 {
            return Err(OfflineError::Integrity("attachment size mismatch".into()));
        }
        return Ok(None);
    }
    let partial: Option<(i64, i64)> = db
        .query_row(
            "SELECT size,next_offset FROM oc_attachment_writes WHERE sha256=?1",
            [sha],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match partial {
        None => Ok(Some(0)),
        Some((actual, offset)) if actual == size as i64 && (1..actual).contains(&offset) => {
            Ok(Some(offset as u64))
        }
        _ => Err(OfflineError::Integrity("invalid partial attachment".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    #[test]
    fn attachment_offset_never_resets_during_concurrent_promotion() {
        let dir = tempfile::tempdir().unwrap();
        let guard = guard_core::GuardCore::new_with_key(":memory:".into(), [7; 32]).unwrap();
        let open = || {
            let core = OfflineCore::for_shell(guard.clone());
            let path = dir.path().join("mail.db").to_string_lossy().into_owned();
            core.open_store("mail".into(), path, "standard".into())
                .unwrap();
            core
        };
        let reader = open();
        let writer = open();
        let sha = hex::encode(Sha256::digest(b"ab"));
        writer.append_attachment("mail", &sha, 2, 0, b"a").unwrap();
        reader
            .with_blob_conn("mail", |conn| {
                let digest = sha.clone();
                let mut pending = true;
                conn.authorizer(Some(move |ctx: AuthContext<'_>| {
                    if pending
                        && matches!(
                            ctx.action,
                            AuthAction::Read {
                                table_name: "oc_attachment_writes",
                                ..
                            }
                        )
                    {
                        pending = false;
                        writer
                            .append_attachment("mail", &digest, 2, 1, b"b")
                            .unwrap();
                    }
                    Authorization::Allow
                }))?;
                Ok(())
            })
            .unwrap();
        assert_eq!(reader.attachment_offset("mail", &sha, 2).unwrap(), Some(1));
        assert_eq!(reader.attachment_offset("mail", &sha, 2).unwrap(), None);
    }
}
