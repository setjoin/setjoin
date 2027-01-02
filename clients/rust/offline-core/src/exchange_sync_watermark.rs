//! Native Exchange checkpoints and OST resolution work (#1557, #1560).
//!
//! Construct a store from an unlocked mail session and an independently
//! authorized stream. Rotate the grant generation on authority changes.
//! Initialize only after a confirmed baseline. Apply a successor only after
//! delivering the corresponding page. Loading a missing or damaged record
//! requires explicit recovery. Initialization only accepts a vacant stream.
//! A MAPI receipt can advance content, read state, or both. Only content
//! progress may change membership or confirmed deletions. The first read
//! revision refreshes all retained flags, including unread messages.
//!
//! The checkpoint and bounded FIFO share one SQLCipher row. Each update
//! compares the exact reviewed snapshot, including its owner and stream.
//! Keep both immutable versions pinned externally until acknowledgement.
//! All timestamps are caller-supplied UTC Unix milliseconds.

mod ics;

use crate::a01::{A01AccessState, A01Session};
use crate::OfflineError;
use rusqlite::{params, types::ValueRef, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use thiserror::Error;

pub const MAX_CONFLICTS: usize = 128;
const MAX_RECORD_BYTES: usize = 256 * 1024;

pub(crate) fn apply_schema(conn: &Connection) -> Result<(), OfflineError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS exchange_sync (
            owner_id TEXT NOT NULL REFERENCES mail_owners(owner_id) ON DELETE CASCADE,
            scope BLOB NOT NULL,
            record BLOB NOT NULL,
            PRIMARY KEY(owner_id, scope)
        ) WITHOUT ROWID",
    )?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid scope, checkpoint, timestamp or conflict")]
    InvalidInput,
    #[error("missing or damaged Exchange checkpoint, explicit recovery required")]
    ResetRequired,
    #[error("the reviewed snapshot no longer matches this stream")]
    StaleSnapshot,
    #[error("watermark did not advance monotonically")]
    NonMonotonic,
    #[error("the OST queue is full")]
    QueueFull,
    #[error("this message already has a pending conflict")]
    DuplicateConflict,
    #[error("invalid resolution or acknowledgement for the queue head")]
    InvalidResolution,
    #[error("Exchange revision, page or record size exceeded its limit")]
    Overflow,
    #[error("offline access denied: {0:?}")]
    Access(A01AccessState),
    #[error(transparent)]
    Storage(#[from] OfflineError),
}

#[derive(Clone, Debug, Serialize)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub grant_generation: u64,
    pub stream: Stream,
}

#[derive(Clone, Debug, Serialize)]
pub enum Stream {
    MapiIcs {
        folder_id: u64,
        configuration_id: u64,
    },
    Eas {
        device_id: String,
        enrollment: u32,
        collection: Collection,
    },
}

#[derive(Clone, Debug, Serialize)]
pub enum Collection {
    Hierarchy,
    Items(String),
}

fn valid_id(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
}

impl Scope {
    fn valid(&self) -> bool {
        self.tenant_id > 0
            && self.mailbox_id > 0
            && self.grant_generation != 0
            && match &self.stream {
                Stream::MapiIcs {
                    folder_id,
                    configuration_id,
                } => *folder_id != 0 && *configuration_id != 0,
                Stream::Eas {
                    device_id,
                    enrollment,
                    collection,
                } => {
                    *enrollment != 0
                        && valid_id(device_id)
                        && device_id
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
                        && match collection {
                            Collection::Hierarchy => true,
                            Collection::Items(id) => valid_id(id),
                        }
                }
            }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Watermark {
    /// Complete server ICS2 or ICS3 receipt, including replica ranges and CRC.
    MapiIcs(Vec<u8>),
    /// Zero requests initial sync and is never a committed SyncKey.
    EasSyncKey(u64),
}

impl Watermark {
    fn validate(&self, scope: &Scope, previous: Option<&Self>) -> Result<(), Error> {
        match (self, &scope.stream, previous) {
            (Self::EasSyncKey(0), Stream::Eas { .. }, _) => Err(Error::InvalidInput),
            (Self::EasSyncKey(_), Stream::Eas { .. }, None) => Ok(()),
            (Self::EasSyncKey(key), Stream::Eas { .. }, Some(Self::EasSyncKey(old))) => {
                if key <= old {
                    return Err(Error::NonMonotonic);
                }
                Ok(())
            }
            (Self::MapiIcs(bytes), Stream::MapiIcs { folder_id, .. }, _) => {
                let decode =
                    |data: &[u8]| ics::decode(data, scope.tenant_id, scope.mailbox_id, *folder_id);
                let next = decode(bytes)?;
                if let Some(Self::MapiIcs(old)) = previous {
                    next.check_successor(&decode(old)?)?;
                } else if previous.is_some() {
                    return Err(Error::InvalidInput);
                }
                Ok(())
            }
            _ => Err(Error::InvalidInput),
        }
    }
}

/// References into the host's version store. Deletion is explicit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Version {
    Present(String),
    Deleted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conflict {
    pub replica: [u8; 16],
    pub counter: u64,
    pub base: String,
    pub local: Version,
    pub server: Version,
}

impl Conflict {
    fn valid(&self) -> bool {
        self.replica != [0; 16]
            && (1..=0xffff_ffff_ffff).contains(&self.counter)
            && valid_id(&self.base)
            && self.local != self.server
            && [&self.local, &self.server]
                .into_iter()
                .all(|version| match version {
                    Version::Present(id) => valid_id(id) && id != &self.base,
                    Version::Deleted => true,
                })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Resolution {
    KeepLocal,
    KeepServer,
    KeepBoth,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub conflict: Conflict,
    pub queued_at_ms: i64,
    pub resolution: Option<Resolution>,
}

pub enum Change {
    Advance(Watermark),
    Enqueue(Conflict),
    /// Persist the user's choice for the reviewed head before dispatch.
    Resolve(Resolution),
    /// Remove only the resolved head after the host confirms completion.
    Acknowledge,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    revision: u64,
    updated_at_ms: i64,
    watermark: Watermark,
    queue: VecDeque<Pending>,
}

impl State {
    fn validate(&self, scope: &Scope) -> Result<(), Error> {
        self.watermark.validate(scope, None)?;
        if self.revision == 0
            || self.updated_at_ms <= 0
            || self.queue.len() > MAX_CONFLICTS
            || (!self.queue.is_empty() && !matches!(scope.stream, Stream::MapiIcs { .. }))
        {
            return Err(Error::InvalidInput);
        }
        let mut seen = HashSet::new();
        let mut earliest = 1;
        for (index, pending) in self.queue.iter().enumerate() {
            let c = &pending.conflict;
            if !c.valid()
                || !seen.insert((c.replica, c.counter))
                || !(earliest..=self.updated_at_ms).contains(&pending.queued_at_ms)
                || (index != 0 && pending.resolution.is_some())
                || (pending.resolution == Some(Resolution::KeepBoth)
                    && (c.local == Version::Deleted || c.server == Version::Deleted))
            {
                return Err(Error::InvalidInput);
            }
            earliest = pending.queued_at_ms;
        }
        Ok(())
    }

    fn apply(&mut self, scope: &Scope, change: Change, now_ms: i64) -> Result<(), Error> {
        if now_ms < self.updated_at_ms {
            return Err(Error::NonMonotonic);
        }
        self.revision = self.revision.checked_add(1).ok_or(Error::Overflow)?;
        self.updated_at_ms = now_ms;
        match change {
            Change::Advance(next) => {
                next.validate(scope, Some(&self.watermark))?;
                self.watermark = next;
            }
            Change::Enqueue(conflict) => {
                if self.queue.iter().any(|p| {
                    p.conflict.replica == conflict.replica && p.conflict.counter == conflict.counter
                }) {
                    return Err(Error::DuplicateConflict);
                }
                if self.queue.len() >= MAX_CONFLICTS {
                    return Err(Error::QueueFull);
                }
                self.queue.push_back(Pending {
                    conflict,
                    queued_at_ms: now_ms,
                    resolution: None,
                });
            }
            Change::Resolve(choice) => {
                let head = self.queue.front_mut().ok_or(Error::InvalidResolution)?;
                if head.resolution.is_some() {
                    return Err(Error::InvalidResolution);
                }
                head.resolution = Some(choice);
            }
            Change::Acknowledge => {
                if self.queue.front().and_then(|p| p.resolution).is_none() {
                    return Err(Error::InvalidResolution);
                }
                self.queue.pop_front();
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Snapshot {
    state: State,
    digest: [u8; 32],
}

impl Snapshot {
    pub fn watermark(&self) -> &Watermark {
        &self.state.watermark
    }

    pub fn pending(&self) -> &VecDeque<Pending> {
        &self.state.queue
    }

    pub fn updated_at_ms(&self) -> i64 {
        self.state.updated_at_ms
    }
}

pub struct Store<'a> {
    session: &'a A01Session,
    scope: Scope,
    key: Vec<u8>,
}

impl<'a> Store<'a> {
    pub fn new(session: &'a A01Session, scope: Scope) -> Result<Self, Error> {
        if !scope.valid() {
            return Err(Error::InvalidInput);
        }
        let key = serde_json::to_vec(&scope).map_err(OfflineError::from)?;
        Ok(Self {
            session,
            scope,
            key,
        })
    }

    pub fn load(&self, now_ms: i64) -> Result<Snapshot, Error> {
        self.transaction(now_ms, |_, _, current| current.ok_or(Error::ResetRequired))
    }

    pub fn initialize(&self, watermark: Watermark, now_ms: i64) -> Result<Snapshot, Error> {
        self.transaction(now_ms, |conn, owner, current| {
            if current.is_some() {
                return Err(Error::StaleSnapshot);
            }
            self.save(
                conn,
                owner,
                State {
                    revision: 1,
                    updated_at_ms: now_ms,
                    watermark,
                    queue: VecDeque::new(),
                },
            )
        })
    }

    pub fn apply(
        &self,
        reviewed: &Snapshot,
        change: Change,
        now_ms: i64,
    ) -> Result<Snapshot, Error> {
        self.transaction(now_ms, |conn, owner, current| {
            let mut current = current.ok_or(Error::ResetRequired)?;
            if current.digest != reviewed.digest {
                return Err(Error::StaleSnapshot);
            }
            current.state.apply(&self.scope, change, now_ms)?;
            self.save(conn, owner, current.state)
        })
    }

    fn transaction(
        &self,
        now_ms: i64,
        run: impl FnOnce(&Connection, &str, Option<Snapshot>) -> Result<Snapshot, Error>,
    ) -> Result<Snapshot, Error> {
        self.session.with_lease(
            now_ms,
            |state| Err(Error::Access(state)),
            |conn, owner, _| {
                let result = self
                    .read(conn, owner)
                    .and_then(|current| run(conn, owner, current));
                match result {
                    Err(Error::Storage(e)) => Err(e),
                    other => Ok(Some(other)),
                }
            },
        )?
    }

    // Domain separation and fixed-size owner/scope hashes bind the record
    // even if two streams have byte-identical checkpoints and timestamps.
    fn digest(&self, owner: &str, body: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"exchange-sync-v1")
            .chain_update(Sha256::digest(owner.as_bytes()))
            .chain_update(Sha256::digest(&self.key))
            .chain_update(body)
            .finalize()
            .into()
    }

    fn read(&self, conn: &Connection, owner: &str) -> Result<Option<Snapshot>, Error> {
        // Check the persisted size before fetching the blob. An invalid row
        // still returns NULL so it cannot be mistaken for a vacant stream.
        let mut stmt = conn
            .prepare(
                "SELECT CASE WHEN typeof(scope)='blob' AND typeof(record)='blob'
                                  AND length(record)<=?3 THEN record END
                   FROM exchange_sync WHERE owner_id=?1 AND scope IN (?2, CAST(?2 AS TEXT))",
            )
            .map_err(OfflineError::from)?;
        let mut rows = stmt
            .query(params![owner, self.key, MAX_RECORD_BYTES as i64])
            .map_err(OfflineError::from)?;
        let Some(row) = rows.next().map_err(OfflineError::from)? else {
            return Ok(None);
        };
        let ValueRef::Blob(bytes) = row.get_ref(0).map_err(OfflineError::from)? else {
            return Err(Error::ResetRequired);
        };
        let (digest, body) = bytes
            .split_first_chunk::<32>()
            .ok_or(Error::ResetRequired)?;
        if self.digest(owner, body) != *digest {
            return Err(Error::ResetRequired);
        }
        let state: State = serde_json::from_slice(body).map_err(|_| Error::ResetRequired)?;
        state
            .validate(&self.scope)
            .map_err(|_| Error::ResetRequired)?;
        let snapshot = Snapshot {
            state,
            digest: *digest,
        };
        if rows.next().map_err(OfflineError::from)?.is_some() {
            return Err(Error::ResetRequired);
        }
        Ok(Some(snapshot))
    }

    fn save(&self, conn: &Connection, owner: &str, state: State) -> Result<Snapshot, Error> {
        state.validate(&self.scope)?;
        let body = serde_json::to_vec(&state).map_err(OfflineError::from)?;
        let digest = self.digest(owner, &body);
        let record = [digest.as_slice(), &body].concat();
        if record.len() > MAX_RECORD_BYTES {
            return Err(Error::Overflow);
        }
        let changed = conn
            .execute(
                "INSERT INTO exchange_sync(owner_id, scope, record) VALUES (?1, ?2, ?3)
                 ON CONFLICT(owner_id, scope) DO UPDATE SET record=excluded.record",
                params![owner, self.key, record],
            )
            .map_err(OfflineError::from)?;
        if changed != 1 {
            return Err(Error::Storage(OfflineError::Integrity(
                "Exchange write failed".into(),
            )));
        }
        Ok(Snapshot { state, digest })
    }
}

#[cfg(test)]
mod tests;
