//! CardDAV's verified-user data access (#427). No request-owned identity.
use crate::{deadline, user_envelope};
use serde::Deserialize;
use serde_json::Value;
use setjoin_authz::principals::{ReadCapability, TxFactory, UserPrincipal};
use setjoin_contracts::ids::OperationId;
use setjoin_pg::{CommandOutcome, Row, StatementFailure};
use std::collections::HashMap;

/// Go RequireApp's independent, best-effort routine denial audit.
pub async fn blocked_audit(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    ip: &str,
) -> Result<(), StatementFailure> {
    let uid = user.user().get();
    let tag = format!("blocked:{uid}:{ip}");
    let mut op_bytes = [0u8; 16];
    op_bytes.copy_from_slice(&<sha2::Sha256 as sha2::Digest>::digest(tag.as_bytes())[..16]);
    op_bytes[0] |= 1;
    let env = user_envelope(user, OperationId(op_bytes), &tag);
    match tx_factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::CARDDAV_BLOCKED_AUDIT,
            &[&uid, &ip],
            |_| Ok(()),
        )
        .await
    {
        CommandOutcome::Committed(()) => Ok(()),
        CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e))
        | CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(e)) => Err(e),
        _ => Err(crate::invalid()),
    }
}

pub struct Book {
    pub id: i64,
    pub mailbox: i64,
    pub name: String,
    pub description: String,
}

fn decode_book(row: &Row) -> Result<Book, StatementFailure> {
    Ok(Book {
        id: row.try_get(0).map_err(|_| crate::invalid())?,
        mailbox: row.try_get(1).map_err(|_| crate::invalid())?,
        name: row.try_get(2).map_err(|_| crate::invalid())?,
        description: row.try_get(3).map_err(|_| crate::invalid())?,
    })
}

pub async fn books(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<Vec<Book>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::CARDDAV_BOOKS, &[&uid])
        .await?;
    rows.iter().map(decode_book).collect()
}

pub struct Contact {
    pub id: i64,
    pub book: i64,
    pub etag: String,
    pub row: crate::contacts::ContactRow,
}

fn contact(row: &Row) -> Result<Contact, StatementFailure> {
    Ok(Contact {
        id: row.try_get(18).map_err(|_| crate::invalid())?,
        etag: row.try_get(19).map_err(|_| crate::invalid())?,
        book: row.try_get(20).map_err(|_| crate::invalid())?,
        row: crate::contacts::contact_row(row)?,
    })
}

pub async fn get_contact(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    book: i64,
    uid: &str,
) -> Result<Option<Contact>, StatementFailure> {
    let user_id = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(
            user,
            &crate::sql::CARDDAV_GET_CONTACT,
            &[&book, &uid, &user_id],
        )
        .await?;
    rows.first().map(contact).transpose()
}

pub async fn book(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
) -> Result<Option<Book>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::CARDDAV_BOOK, &[&id, &uid])
        .await?;
    rows.first().map(decode_book).transpose()
}

pub async fn list_contacts(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    book: i64,
) -> Result<Vec<Contact>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::CARDDAV_LIST_CONTACTS, &[&book, &uid])
        .await?;
    rows.iter().map(contact).collect()
}

/// Personal address-book conditions compiled by the REPORT handler. Only
/// property values become operands, never serialized JSON or type labels.
#[derive(Debug, serde::Serialize)]
pub(crate) struct PropertyFilter<'a> {
    pub property: String,
    pub mode: &'a str,
    pub needle: &'a str,
    pub negate: bool,
    pub mapping: &'static str,
}

#[derive(Debug)]
pub(crate) struct ContactSearch<'a> {
    pub filters: Vec<PropertyFilter<'a>>,
    pub all: bool,
    pub limit: i64,
}

pub(crate) async fn search_contacts(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    book: i64,
    search: &ContactSearch<'_>,
) -> Result<Vec<Contact>, StatementFailure> {
    let uid = user.user().get();
    let filters = serde_json::to_string(&search.filters).map_err(|_| crate::invalid())?;
    let rows = tx_factory
        .run_user_read_contract(
            user,
            &crate::sql::CARDDAV_SEARCH_CONTACTS,
            &[&uid, &book, &filters, &search.all, &search.limit],
        )
        .await?;
    rows.iter().map(contact).collect()
}

/// Fetch matching UIDs in owned books. The REPORT handler checks each
/// (book, UID) against the requested hrefs before rendering any cards.
pub async fn contacts_by_uids(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    uids: &[String],
) -> Result<Vec<Contact>, StatementFailure> {
    let uid = user.user().get();
    let uids = uids.to_vec();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::CARDDAV_CONTACTS_BY_UIDS, &[&uids, &uid])
        .await?;
    rows.iter().map(contact).collect()
}

pub async fn sync(
    tx_factory: &TxFactory,
    read: &ReadCapability,
    book: &Book,
    since: &str,
) -> Result<Option<String>, StatementFailure> {
    let mb = read.mailbox().get();
    let uid = read.actor().get();
    let rows = tx_factory
        .run_mailbox_read_contract(
            read,
            &crate::sql::CARDDAV_SYNC,
            &[&mb, &book.id, &since, &uid],
        )
        .await?;
    rows.first()
        .map(|row| row.try_get(0).map_err(|_| crate::invalid()))
        .transpose()
}

#[derive(Clone, Copy)]
pub enum Operation {
    Create,
    Update,
    Delete,
}
impl Operation {
    fn command(self) -> &'static str {
        match self {
            Self::Create => "carddav-put-create",
            Self::Update => "carddav-put-update",
            Self::Delete => "carddav-delete",
        }
    }
}

pub struct ContactTarget<'a> {
    pub book: i64,
    pub id: i64,
    pub uid: &'a str,
}

pub enum Publication {
    Stored(String),
    Deleted,
    Rejected(Value),
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Set {
    created: Option<HashMap<String, Value>>,
    #[serde(rename = "notCreated")]
    not_created: Option<HashMap<String, Value>>,
    updated: Option<Vec<i64>>,
    #[serde(rename = "notUpdated")]
    not_updated: Option<HashMap<String, Value>>,
    destroyed: Option<Vec<i64>>,
    #[serde(rename = "notDestroyed")]
    not_destroyed: Option<HashMap<String, Value>>,
}

fn acknowledged(raw: &Value, kind: Operation, contact: i64) -> bool {
    let Ok(set) = serde_json::from_value::<Set>(raw.clone()) else {
        return false;
    };
    let key = match kind {
        Operation::Create => "k1".to_owned(),
        _ => contact.to_string(),
    };
    let (failed, acknowledged) = match kind {
        Operation::Create => (
            set.not_created.as_ref().and_then(|m| m.get(&key)),
            set.created.as_ref().is_some_and(|m| m.contains_key(&key)),
        ),
        Operation::Update => (
            set.not_updated.as_ref().and_then(|m| m.get(&key)),
            set.updated
                .as_ref()
                .is_some_and(|ids| ids.contains(&contact)),
        ),
        Operation::Delete => (
            set.not_destroyed.as_ref().and_then(|m| m.get(&key)),
            set.destroyed
                .as_ref()
                .is_some_and(|ids| ids.contains(&contact)),
        ),
    };
    failed.is_none() && acknowledged
}

/// Per-item refusal is a committed reducer result. For a successful PUT the
/// version read must also succeed before the transaction commits.
pub async fn publish(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    target: ContactTarget<'_>,
    payload: &str,
    kind: Operation,
    operation: [u8; 16],
) -> CommandOutcome<Publication, StatementFailure> {
    let uid = user.user().get();
    let ContactTarget {
        book,
        id: contact,
        uid: resource,
    } = target;
    let env = user_envelope(
        user,
        OperationId(operation),
        &format!("{}:{book}:{contact}:{payload}", kind.command()),
    );
    tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = match kind {
                Operation::Create => {
                    tx.query_contract(&crate::sql::CARDDAV_CREATE, &[&uid, &book, &payload])
                        .await?
                }
                Operation::Update => {
                    tx.query_contract(
                        &crate::sql::CARDDAV_UPDATE,
                        &[&uid, &book, &contact, &payload],
                    )
                    .await?
                }
                Operation::Delete => {
                    tx.query_contract(&crate::sql::CARDDAV_DELETE, &[&uid, &book, &contact])
                        .await?
                }
            };
            let raw: Value =
                serde_json::from_str(&crate::decode_text0(&rows)?).map_err(|_| crate::invalid())?;
            let publication = if !acknowledged(&raw, kind, contact) {
                Publication::Rejected(raw)
            } else if matches!(kind, Operation::Delete) {
                Publication::Deleted
            } else {
                let rows = tx
                    .query_contract(&crate::sql::CARDDAV_GET_CONTACT, &[&book, &resource, &uid])
                    .await?;
                let saved = self::contact(rows.first().ok_or_else(crate::invalid)?)?;
                if !crate::dav::valid_etag(&saved.etag) || (contact != 0 && saved.id != contact) {
                    return Err(crate::invalid());
                }
                Publication::Stored(saved.etag)
            };
            Ok(publication)
        })
        .await
}

/// Org-wide ADR-004 directory view, reached only through the verified user's
/// primary mailbox. The enabled-only manager join intentionally mirrors Go
/// gal.go:98 except for its hidden-manager disclosure: owner-approved security fix 2026-11-05
/// (#427/#512), the manager's name is shown only when the manager is itself visible to the caller.
pub async fn gal_users(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: Option<i64>,
    text: &str,
    limit: Option<i64>,
) -> Result<Vec<String>, StatementFailure> {
    let uid = user.user().get();
    let pattern = format!("%{text}%");
    let contract = &crate::sql::CARDDAV_GAL_USERS;
    let rows = tx_factory
        .run_user_read_contract(user, contract, &[&uid, &id, &text, &pattern, &limit])
        .await?;
    rows.iter()
        .map(|row| row.try_get(0).map_err(|_| crate::invalid()))
        .collect()
}

/// A directory revision and its member ID identify the resource and ETag.
/// Decode the full batch before any disclosure is journaled.
pub fn decode_gal_users(rows: &[Row]) -> Result<Vec<serde_json::Value>, StatementFailure> {
    rows.iter()
        .map(|row| {
            let raw: &str = row.try_get(0).map_err(|_| crate::invalid())?;
            let member: serde_json::Value =
                serde_json::from_str(raw).map_err(|_| crate::invalid())?;
            if member["id"].as_i64().is_none_or(|id| id <= 0)
                || member["updated_micros"].as_i64().is_none()
                || !member["rev"].is_string()
                || !member["addresses"].is_array()
            {
                return Err(crate::invalid());
            }
            Ok(member)
        })
        .collect()
}

/// Best-effort disclosure journal: no business write is acknowledged by
/// the read response. The canonical definer re-filters every member id.
pub async fn gal_record(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    ids: &[i64],
) -> Result<(), StatementFailure> {
    if ids.is_empty() {
        return Ok(());
    }
    let uid = user.user().get();
    let ids = ids.to_vec();
    let tag = format!("gal_record:{uid}:{ids:?}");
    let mut op_bytes = [0u8; 16];
    op_bytes.copy_from_slice(&<sha2::Sha256 as sha2::Digest>::digest(tag.as_bytes())[..16]);
    op_bytes[0] |= 1;
    let env = user_envelope(user, OperationId(op_bytes), &tag);
    let _ = tx_factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::CARDDAV_GAL_RECORD,
            &[&uid, &ids],
            |_| Ok(()),
        )
        .await;
    Ok(())
}

pub enum GalSync {
    Missing,
    Resync,
    Changes(GalChanges),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GalChanges {
    pub changed: Vec<GalChanged>,
    pub removed: Vec<GalRemoved>,
    pub new_micros: u64,
    pub new_count: u64,
}

#[derive(Deserialize)]
pub struct GalChanged {
    pub id: std::num::NonZeroU64,
    pub etag: String,
}

#[derive(Deserialize)]
pub struct GalRemoved {
    pub id: std::num::NonZeroU64,
}

fn decode_gal_sync(rows: &[Row]) -> Result<GalSync, StatementFailure> {
    let row = match rows {
        [] => return Ok(GalSync::Missing),
        [row] => row,
        _ => return Err(crate::invalid()),
    };
    let raw: &str = row.try_get(0).map_err(|_| crate::invalid())?;
    parse_gal_sync(raw)
}

fn parse_gal_sync(raw: &str) -> Result<GalSync, StatementFailure> {
    let result: Value = serde_json::from_str(raw).map_err(|_| crate::invalid())?;
    match result["resync"].as_bool() {
        Some(true) => Ok(GalSync::Resync),
        Some(false) => {
            let delta: GalChanges = serde_json::from_value(result).map_err(|_| crate::invalid())?;
            // Both the next REPORT and member href lookups parse signed BIGINTs.
            if i64::try_from(delta.new_micros).is_err()
                || i64::try_from(delta.new_count).is_err()
                || delta.changed.iter().any(|row| {
                    i64::try_from(row.id.get()).is_err() || !crate::dav::valid_etag(&row.etag)
                })
                || delta
                    .removed
                    .iter()
                    .any(|row| i64::try_from(row.id.get()).is_err())
            {
                return Err(crate::invalid());
            }
            Ok(GalSync::Changes(delta))
        }
        None => Err(crate::invalid()),
    }
}

/// gal_changes journals the disclosed members. Decode its complete result
/// before committing that journal.
pub async fn gal_sync(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    micros: i64,
    count: i64,
    operation: [u8; 16],
) -> CommandOutcome<GalSync, StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(
        user,
        OperationId(operation),
        &format!("gal_sync:{uid}:{micros}:{count}"),
    );
    tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = tx
                .query_contract(&crate::sql::CARDDAV_GAL_SYNC, &[&uid, &micros, &count])
                .await?;
            let delta = decode_gal_sync(&rows)?;
            Ok(delta)
        })
        .await
}

pub async fn primary_mailbox(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<Option<i64>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::CARDDAV_PRIMARY_MAILBOX, &[&uid])
        .await?;
    rows.first()
        .map(|row| row.try_get(0).map_err(|_| crate::invalid()))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::{parse_gal_sync, GalSync};
    use serde_json::json;

    #[test]
    fn gal_sync_requires_reusable_tokens_member_ids_and_etags_before_commit() {
        let valid = json!({
            "resync": false, "newMicros": i64::MAX, "newCount": 1,
            "changed": [{"id": i64::MAX, "etag": "a,b"}], "removed": [{"id": 2}]
        });
        assert!(matches!(
            parse_gal_sync(&valid.to_string()),
            Ok(GalSync::Changes(_))
        ));
        for path in ["/newMicros", "/newCount", "/changed/0/id", "/removed/0/id"] {
            let mut invalid = valid.clone();
            *invalid.pointer_mut(path).unwrap() = json!(i64::MAX as u64 + 1);
            assert!(parse_gal_sync(&invalid.to_string()).is_err(), "{path}");
        }
        for tag in ["", "a b", "a\"b", "a\nb"] {
            let mut invalid = valid.clone();
            invalid["changed"][0]["etag"] = json!(tag);
            assert!(parse_gal_sync(&invalid.to_string()).is_err(), "{tag:?}");
        }
    }
}
