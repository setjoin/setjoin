//! CalDAV's owned-data backend. All caller identity comes from sealed principals;
//! Resource SQL carries the verified user in the same ownership predicate.
use crate::{actor_scoped_op, command, deadline, invalid, user_envelope};
use serde_json::{json, Value};
use setjoin_authz::principals::{CalendarCapability, TxFactory, UserPrincipal};
use setjoin_contracts::ids::OperationId;
use setjoin_pg::{CommandOutcome, OperationLookup, ReadWrite, Row, StatementFailure, UserTx};

pub struct Calendar {
    pub id: i64,
    pub mailbox: i64,
    pub name: String,
    pub timezone: String,
}

fn decode_calendar(row: &Row) -> Result<Calendar, StatementFailure> {
    Ok(Calendar {
        id: row.try_get(0).map_err(|_| invalid())?,
        mailbox: row.try_get(1).map_err(|_| invalid())?,
        name: row.try_get(2).map_err(|_| invalid())?,
        timezone: row.try_get(3).map_err(|_| invalid())?,
    })
}

fn decode_event(row: &Row) -> Result<Value, StatementFailure> {
    let raw: &str = row.try_get(0).map_err(|_| invalid())?;
    let event: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    // Check the required columns before rendering anything. The schema
    // permits nullable dates on tasks and journals, and legacy null ETags.
    if event["id"].as_i64().is_none_or(|id| id <= 0)
        || event["calendar_id"].as_i64().is_none_or(|id| id <= 0)
        || event["uid"].as_str().is_none_or(str::is_empty)
        || !event["title"].is_string()
        || !event["component_type"].is_string()
        || !event["all_day"].is_boolean()
        || !event["sequence"].is_i64()
        || !event["status"].is_string()
        || !event["transp"].is_string()
    {
        return Err(invalid());
    }
    Ok(event)
}

pub async fn calendars(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<Vec<Calendar>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::DAV_CALENDARS, &[&uid])
        .await?;
    rows.iter().map(decode_calendar).collect()
}

pub async fn calendar(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: i64,
) -> Result<Option<Calendar>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::DAV_CALENDAR, &[&id, &uid])
        .await?;
    rows.first().map(decode_calendar).transpose()
}

/// Resolve the resource master; detached occurrences never own a resource URI.
pub async fn event(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    calendar: i64,
    uid: &str,
) -> Result<Option<Value>, StatementFailure> {
    let user_id = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::DAV_EVENT, &[&calendar, &uid, &user_id])
        .await?;
    rows.first().map(decode_event).transpose()
}

/// Decode rows returned by `sql::DAV_TIMEZONE_CATALOG`.
pub fn decode_timezone_catalog(
    rows: &[Row],
) -> Result<Vec<(i64, String, String)>, StatementFailure> {
    rows.iter()
        .map(|row| {
            // A daylight-only definition has no standard offset to cache.
            let standard: Option<String> = row.try_get(2).map_err(|_| invalid())?;
            Ok((
                row.try_get(0).map_err(|_| invalid())?,
                row.try_get(1).map_err(|_| invalid())?,
                standard.unwrap_or_default(),
            ))
        })
        .collect()
}

/// The non-cache fallback still checks the current authorized collection.
pub async fn owned_timezone(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    calendar: i64,
    tzid: &str,
) -> Result<Option<String>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(
            user,
            &crate::sql::DAV_OWNED_TIMEZONE,
            &[&calendar, &tzid, &uid],
        )
        .await?;
    rows.first()
        .map(|row| row.try_get(0).map_err(|_| invalid()))
        .transpose()
        .map(Option::flatten)
}

pub struct DetachedOccurrence {
    pub event: Value,
    pub recurrence_id: jiff::Timestamp,
}

/// Ordered detached occurrences sharing the master's UID, under the same owner.
/// Both projection and reconciliation require a usable recurrence ID.
pub async fn overrides(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    calendar: i64,
    uid: &str,
) -> Result<Vec<DetachedOccurrence>, StatementFailure> {
    let user_id = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(
            user,
            &crate::sql::DAV_OVERRIDES,
            &[&calendar, &uid, &user_id],
        )
        .await?;
    rows.iter()
        .map(|row| {
            let event = decode_event(row)?;
            let (_, _, recurrence_id) = event["recurrence_override"]
                .as_str()
                .and_then(setjoin_contracts::go_time::parse_rfc3339_jiff)
                .ok_or_else(invalid)?;
            Ok(DetachedOccurrence {
                event,
                recurrence_id,
            })
        })
        .collect()
}

/// Master resources in start order with an optional PROPFIND limit.
/// Filter bounds are RFC3339 instants decoded by the adapter.
pub async fn events(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    calendar: i64,
    after: &str,
    before: &str,
    limit: Option<i64>,
) -> Result<Vec<Value>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(
            user,
            &crate::sql::DAV_EVENTS,
            &[&calendar, &uid, &after, &before, &limit],
        )
        .await?;
    rows.iter().map(decode_event).collect()
}

pub async fn sync(
    tx_factory: &TxFactory,
    cal: &CalendarCapability,
    calendar: i64,
    since: &str,
) -> Result<Option<String>, StatementFailure> {
    let mailbox = cal.mailbox().get();
    let uid = cal.actor().get();
    let rows = tx_factory
        .run_calendar_read_contract(
            cal,
            &crate::sql::DAV_SYNC,
            &[&mailbox, &calendar, &since, &uid],
        )
        .await?;
    rows.first()
        .map(|row| row.try_get(0).map_err(|_| crate::invalid()))
        .transpose()
}

pub async fn free_busy(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    caller_mailbox: i64,
    calendar: i64,
    start: &str,
    end: &str,
) -> Result<(), StatementFailure> {
    let uid = user.user().get();
    tx_factory
        .run_user_read_contract(
            user,
            &crate::sql::DAV_FREE_BUSY,
            &[&caller_mailbox, &calendar, &uid, &start, &end],
        )
        .await?;
    Ok(())
}

fn remap_unknown<T>(
    outcome: CommandOutcome<T, StatementFailure>,
    external: OperationId,
) -> CommandOutcome<T, StatementFailure> {
    match outcome {
        CommandOutcome::Unknown { .. } => CommandOutcome::Unknown {
            operation: external,
        },
        other => other,
    }
}

pub struct SavedEvent {
    pub id: i64,
    pub etag: String,
}

async fn stored_etag(
    tx: &mut UserTx<ReadWrite>,
    id: i64,
    user: i64,
) -> Result<String, StatementFailure> {
    let rows = tx
        .query_contract(&crate::sql::DAV_EVENT_ETAG, &[&id, &user])
        .await?;
    let etag = crate::decode_text0(&rows)?;
    if etag.is_empty() {
        return Err(invalid());
    }
    Ok(etag)
}

/// A committed reducer can reject the item. Only an acknowledged master
/// requires a version, and that lookup must succeed before COMMIT.
async fn saved_event(
    tx: &mut UserTx<ReadWrite>,
    rows: &[Row],
    user: i64,
    existing: Option<i64>,
) -> Result<Option<SavedEvent>, StatementFailure> {
    let result: Value = serde_json::from_str(&crate::decode_text0(rows)?).map_err(|_| invalid())?;
    let id = if let Some(id) = existing {
        (result["updated"] == json!([id]) && result["notUpdated"] == json!({})).then_some(id)
    } else {
        result["created"]["k1"]
            .as_str()
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|_| result["notCreated"] == json!({}))
    };
    let Some(id) = id.filter(|&id| id > 0) else {
        return Ok(None);
    };
    Ok(Some(SavedEvent {
        id,
        etag: stored_etag(tx, id, user).await?,
    }))
}

pub async fn create(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    email: &str,
    calendar: i64,
    payload: &str,
    operation: [u8; 16],
) -> CommandOutcome<Option<SavedEvent>, StatementFailure> {
    let uid = user.user().get();
    let external = OperationId(operation);
    let scoped = actor_scoped_op(user.user(), external);
    let env = user_envelope(user, scoped, &format!("create:{calendar}:{payload}"));
    let outcome = tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = tx
                .query_contract(
                    &crate::sql::DAV_CREATE,
                    &[&uid, &calendar, &email, &payload],
                )
                .await?;
            let saved = saved_event(tx, &rows, uid, None).await?;
            tx.record_receipt(scoped, command("caldav-put-create"))
                .await?;
            Ok(saved)
        })
        .await;
    remap_unknown(outcome, external)
}

pub async fn update(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    calendar: i64,
    event: i64,
    payload: &str,
    operation: [u8; 16],
) -> CommandOutcome<Option<SavedEvent>, StatementFailure> {
    let uid = user.user().get();
    let external = OperationId(operation);
    let scoped = actor_scoped_op(user.user(), external);
    let env = user_envelope(
        user,
        scoped,
        &format!("update:{calendar}:{event}:{payload}"),
    );
    let outcome = tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = tx
                .query_contract(
                    &crate::sql::DAV_UPDATE,
                    &[&uid, &calendar, &event, &payload],
                )
                .await?;
            let saved = saved_event(tx, &rows, uid, Some(event)).await?;
            tx.record_receipt(scoped, command("caldav-put-update"))
                .await?;
            Ok(saved)
        })
        .await;
    remap_unknown(outcome, external)
}

pub async fn occurrence(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    calendar: i64,
    event: i64,
    instant: &str,
    patch: &str,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let uid = user.user().get();
    let external = OperationId(operation);
    let scoped = actor_scoped_op(user.user(), external);
    let env = user_envelope(
        user,
        scoped,
        &format!("occurrence:{calendar}:{event}:{instant}:{patch}"),
    );
    let outcome = tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            tx.query_contract(
                &crate::sql::DAV_OCCURRENCE,
                &[&uid, &calendar, &event, &instant, &patch],
            )
            .await?;
            let version = stored_etag(tx, event, uid).await?;
            tx.record_receipt(scoped, command("caldav-put-occurrence"))
                .await?;
            Ok(version)
        })
        .await;
    remap_unknown(outcome, external)
}

pub async fn destroy(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    calendar: i64,
    event: i64,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let uid = user.user().get();
    let external = OperationId(operation);
    let scoped = actor_scoped_op(user.user(), external);
    let env = user_envelope(user, scoped, &format!("destroy:{calendar}:{event}"));
    remap_unknown(
        tx_factory
            .run_user_write_contract_pipelined(
                user,
                &env,
                deadline(),
                &crate::sql::DAV_DESTROY,
                &[&uid, &calendar, &event],
                Some(command("caldav-delete")),
                |rows| {
                    Ok(rows
                        .first()
                        .map(|r| r.get(0))
                        .unwrap_or_else(|| "{}".into()))
                },
            )
            .await,
        external,
    )
}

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
            &crate::sql::DAV_BLOCKED_AUDIT,
            &[&uid, &ip],
            None,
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

/// Receipt categories are code-owned; HTTP input cannot choose arbitrary
/// families or receipt names. Lookup requires a freshly verified user proof.
#[derive(Clone, Copy)]
pub enum Operation {
    Create,
    Update,
    Occurrence,
    Delete,
}
impl Operation {
    fn command(self) -> &'static str {
        match self {
            Self::Create => "caldav-put-create",
            Self::Update => "caldav-put-update",
            Self::Occurrence => "caldav-put-occurrence",
            Self::Delete => "caldav-delete",
        }
    }
}

pub async fn lookup_operation(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    operation: OperationId,
    kind: Operation,
) -> Result<bool, StatementFailure> {
    let scoped = actor_scoped_op(user.user(), operation);
    match tx_factory
        .lookup_user_command(user, scoped, command(kind.command()))
        .await?
    {
        OperationLookup::Committed => Ok(true),
        _ => Ok(false),
    }
}
