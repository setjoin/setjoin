//! Admin trace list, export and timeline, plus the mailbox delivery trace (#327).
//!
//! `message_trace` and `outbound_queue` carry no tenant column: the admin routes sit behind
//! the console gate the adapter checks (`requireMailPerm` for list and timeline,
//! `requireMailExport` for the CSV) and read via `AdminReadTx`. `delivery_attempts`,
//! `messages` and `message_tags` are forced-RLS tables: the admin timeline reads via
//! `AdminReadTx` (cross-tenant admin pool) and the user route reads via `MailboxTx`
//! (`ReadCapability`) with explicit ownership filters in the WHERE.
use super::{done, invalid, s, signed_decimal, sql};
use setjoin_authz::principals::{AdminPermissionProof, ReadCapability, TxFactory};
use setjoin_http_wire::input::compact_jsonb as compact;
use setjoin_pg::{Row, StatementFailure};
use std::collections::{HashMap, HashSet};

/// Trace limits outside 1 through 200 fall back to 50 rows.
pub fn page(limit: &str, offset: &str) -> (i64, i64) {
    let limit = match signed_decimal(limit) {
        Some(n) if (1..=200).contains(&n) => n,
        _ => 50,
    };
    let offset = signed_decimal(offset).unwrap_or(0).clamp(0, 1_000_000);
    (limit, offset)
}

/// List and export share these filters. The HTTP adapter supplies validated
/// UTC timestamps at PostgreSQL microsecond precision for any date bounds.
#[derive(Default)]
pub struct Filters {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub event: String,
    pub status: String,
    pub date_from: Option<String>,
    pub date_to: Option<String>,
}

struct BoundFilters {
    from_pat: String,
    to_pat: String,
    event: String,
    status: String,
    subject_pat: String,
}

fn bind_filters(f: &Filters) -> BoundFilters {
    BoundFilters {
        from_pat: if f.from.is_empty() {
            String::new()
        } else {
            format!("%{}%", f.from)
        },
        to_pat: if f.to.is_empty() {
            String::new()
        } else {
            format!("%{}%", f.to)
        },
        event: f.event.clone(),
        status: f.status.clone(),
        subject_pat: if f.subject.is_empty() {
            String::new()
        } else {
            format!("%{}%", f.subject)
        },
    }
}

/// GET /admin/trace returns a page of records. A query failure returns 500.
pub async fn admin_list(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    filters: &Filters,
    limit: i64,
    offset: i64,
) -> Result<String, StatementFailure> {
    let b = bind_filters(filters);
    let total = factory
        .run_admin_read_contract(
            admin,
            &sql::TRACE_ADMIN_COUNT,
            &[
                &b.from_pat,
                &b.to_pat,
                &b.event,
                &b.status,
                &b.subject_pat,
                &filters.date_from,
                &filters.date_to,
            ],
        )
        .await?
        .first()
        .and_then(|r| r.try_get::<_, i64>(0).ok())
        .ok_or_else(invalid)?;
    let mut tx = factory.begin_admin_read(admin).await?;
    let rows = tx
        .query_contract(
            &sql::TRACE_ADMIN_LIST,
            &[
                &b.from_pat,
                &b.to_pat,
                &b.event,
                &b.status,
                &b.subject_pat,
                &filters.date_from,
                &filters.date_to,
                &limit,
                &offset,
            ],
        )
        .await?;
    tx.finish().await?;
    let mut records = vec![];
    for row in &rows {
        let Ok(id) = row.try_get::<_, i64>(0) else {
            return Err(invalid());
        };
        let (Ok(message), Ok(event), Ok(from), Ok(rcpt), Ok(host), Ok(details), Ok(at)) = (
            row.try_get::<_, String>(1),
            row.try_get::<_, String>(2),
            row.try_get::<_, String>(3),
            row.try_get::<_, String>(4),
            row.try_get::<_, Option<String>>(5),
            row.try_get::<_, Option<String>>(6),
            row.try_get::<_, String>(7),
        ) else {
            return Err(invalid());
        };
        let mut record = format!(
            "{{\"id\":{id},\"messageId\":{},\"event\":{},\"fromAddr\":{},\"rcptAddr\":{}",
            s(&message),
            s(&event),
            s(&from),
            s(&rcpt)
        );
        if let Some(host) = host {
            record += &format!(",\"remoteHost\":{}", s(&host));
        }
        if let Some(details) = details.filter(|d| !d.is_empty()) {
            record += &format!(",\"details\":{}", compact(&details));
        }
        record += &format!(",\"occurredAt\":{}}}", s(&at));
        records.push(record);
    }
    Ok(done(format!(
        "{{\"records\":[{}],\"total\":{total},\"limit\":{limit},\"offset\":{offset}}}",
        records.join(",")
    )))
}

/// GET /admin/trace/export returns a fixed CSV header and up to 10,000 rows
/// with formula-neutralised cells.
pub async fn admin_export(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    filters: &Filters,
) -> Result<String, StatementFailure> {
    let b = bind_filters(filters);
    let mut tx = factory.begin_admin_read(admin).await?;
    let rows = tx
        .query_contract(
            &sql::TRACE_ADMIN_EXPORT,
            &[
                &b.from_pat,
                &b.to_pat,
                &b.event,
                &b.status,
                &b.subject_pat,
                &filters.date_from,
                &filters.date_to,
            ],
        )
        .await?;
    tx.finish().await?;
    export_csv(&rows)
}

fn export_csv(rows: &[Row]) -> Result<String, StatementFailure> {
    let header: Vec<String> = [
        "message_id",
        "event",
        "from_addr",
        "rcpt_addr",
        "remote_host",
        "details",
        "occurred_at",
    ]
    .iter()
    .map(|h| (*h).to_owned())
    .collect();
    let mut out = setjoin_contracts::csv::record(&header);
    for row in rows {
        let (Ok(message), Ok(event), Ok(from), Ok(rcpt), Ok(host), Ok(details), Ok(at)) = (
            row.try_get::<_, String>(0),
            row.try_get::<_, String>(1),
            row.try_get::<_, String>(2),
            row.try_get::<_, String>(3),
            row.try_get::<_, Option<String>>(4),
            row.try_get::<_, Option<String>>(5),
            row.try_get::<_, String>(6),
        ) else {
            return Err(invalid());
        };
        let cells: Vec<String> = [
            message,
            event,
            from,
            rcpt,
            host.unwrap_or_default(),
            details.unwrap_or_default(),
            at,
        ]
        .iter()
        .map(|c| setjoin_contracts::csv::escape_formula(c))
        .collect();
        out += &setjoin_contracts::csv::record(&cells);
    }
    Ok(out)
}

// ---- internal/delivery ----

struct Latest {
    mx_host: Option<String>,
    code: Option<i32>,
    text: Option<String>,
    at: String,
    outcome: String,
}
struct Attempt {
    n: i32,
    at: String,
    mx_host: Option<String>,
    code: Option<i32>,
    text: Option<String>,
    outcome: String,
    tls: bool,
}
struct Recipient {
    email: String,
    status: &'static str,
    mx_host: Option<String>,
    delivered_at: Option<String>,
    next_attempt_at: Option<String>,
    code: Option<i32>,
    text: Option<String>,
    attempts: Vec<Attempt>,
}

fn opt_str(v: &Option<String>) -> String {
    v.as_ref().map_or("null".to_owned(), |t| s(t))
}
fn opt_num(v: Option<i32>) -> String {
    v.map_or("null".to_owned(), |n| n.to_string())
}

/// `delivery.MapRecipientStatus`.
fn recipient_status(outcome: &str) -> &'static str {
    match outcome {
        "accepted" => "delivered",
        "rejected" => "bounced",
        "deferred" | "error" => "deferred",
        _ => "queued",
    }
}
/// `delivery.MapOverallStatus`.
fn overall_status(queue: &str) -> String {
    match queue {
        "pending" => "queued".to_owned(),
        other => other.to_owned(),
    }
}
fn is_terminal(overall: &str) -> bool {
    overall == "delivered" || overall == "bounced"
}
fn rank(status: &str) -> u8 {
    match status {
        "bounced" => 0,
        "deferred" => 1,
        "sending" => 2,
        "queued" => 3,
        "delivered" => 4,
        _ => 5,
    }
}
fn attempt_json(a: &Attempt) -> String {
    format!(
        "{{\"n\":{},\"at\":{},\"mxHost\":{},\"smtpCode\":{},\"smtpText\":{},\"outcome\":{},\"tls\":{}}}",
        a.n,
        s(&a.at),
        opt_str(&a.mx_host),
        opt_num(a.code),
        opt_str(&a.text),
        s(&a.outcome),
        a.tls
    )
}
fn recipient_json(r: &Recipient) -> String {
    format!(
        "{{\"email\":{},\"status\":{},\"mxHost\":{},\"deliveredAt\":{},\"nextAttemptAt\":{},\"lastSmtpCode\":{},\"lastSmtpText\":{},\"attempts\":[{}]}}",
        s(&r.email),
        s(r.status),
        opt_str(&r.mx_host),
        opt_str(&r.delivered_at),
        opt_str(&r.next_attempt_at),
        opt_num(r.code),
        opt_str(&r.text),
        r.attempts.iter().map(attempt_json).collect::<Vec<_>>().join(",")
    )
}

fn decode_latest(rows: &[Row]) -> Result<HashMap<String, Latest>, StatementFailure> {
    let mut out = HashMap::new();
    for row in rows {
        let (Ok(email), Ok(mx_host), Ok(code), Ok(text), Ok(at), Ok(outcome)) = (
            row.try_get::<_, String>(0),
            row.try_get::<_, Option<String>>(1),
            row.try_get::<_, Option<i32>>(2),
            row.try_get::<_, Option<String>>(3),
            row.try_get::<_, String>(4),
            row.try_get::<_, String>(5),
        ) else {
            return Err(invalid());
        };
        out.insert(
            email,
            Latest {
                mx_host,
                code,
                text,
                at,
                outcome,
            },
        );
    }
    Ok(out)
}

fn decode_history(rows: &[Row]) -> Result<HashMap<String, Vec<Attempt>>, StatementFailure> {
    let mut out: HashMap<String, Vec<Attempt>> = HashMap::new();
    for row in rows {
        let (Ok(email), Ok(n), Ok(at), Ok(mx_host), Ok(code), Ok(text), Ok(outcome), Ok(tls)) = (
            row.try_get::<_, String>(0),
            row.try_get::<_, i32>(1),
            row.try_get::<_, String>(2),
            row.try_get::<_, Option<String>>(3),
            row.try_get::<_, Option<i32>>(4),
            row.try_get::<_, Option<String>>(5),
            row.try_get::<_, String>(6),
            row.try_get::<_, bool>(7),
        ) else {
            return Err(invalid());
        };
        out.entry(email).or_default().push(Attempt {
            n,
            at,
            mx_host,
            code,
            text,
            outcome,
            tls,
        });
    }
    Ok(out)
}

async fn read_latest_admin(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    pk: i64,
) -> Result<HashMap<String, Latest>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::TRACE_DELIVERY_LATEST_ADMIN, &[&pk])
        .await?;
    decode_latest(&rows)
}

async fn read_history_admin(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    pk: i64,
) -> Result<HashMap<String, Vec<Attempt>>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::TRACE_DELIVERY_HISTORY_ADMIN, &[&pk])
        .await?;
    decode_history(&rows)
}

async fn read_latest_user(
    factory: &TxFactory,
    cap: &ReadCapability,
    pk: i64,
    mailbox: i64,
) -> Result<HashMap<String, Latest>, StatementFailure> {
    let rows = factory
        .run_mailbox_read_contract(cap, &sql::TRACE_DELIVERY_LATEST_USER, &[&pk, &mailbox])
        .await?;
    decode_latest(&rows)
}

async fn read_history_user(
    factory: &TxFactory,
    cap: &ReadCapability,
    pk: i64,
    mailbox: i64,
) -> Result<HashMap<String, Vec<Attempt>>, StatementFailure> {
    let rows = factory
        .run_mailbox_read_contract(cap, &sql::TRACE_DELIVERY_HISTORY_USER, &[&pk, &mailbox])
        .await?;
    decode_history(&rows)
}

// ---- GET /admin/trace/{messageId} ----

/// A timeline is complete only after its events and recipient history are available.
pub async fn timeline(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    message_id: &str,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::TRACE_TIMELINE_EVENTS, &[&message_id])
        .await?;
    let mut events = vec![];
    for row in &rows {
        let (Ok(event), Ok(rcpt), Ok(from), Ok(host), Ok(details), Ok(at)) = (
            row.try_get::<_, String>(0),
            row.try_get::<_, Option<String>>(1),
            row.try_get::<_, Option<String>>(2),
            row.try_get::<_, Option<String>>(3),
            row.try_get::<_, Option<String>>(4),
            row.try_get::<_, String>(5),
        ) else {
            return Err(invalid());
        };
        events.push(format!(
            "{{\"event\":{},\"rcptAddr\":{},\"fromAddr\":{},\"remoteHost\":{},\"details\":{},\"occurredAt\":{}}}",
            s(&event),
            opt_str(&rcpt),
            opt_str(&from),
            opt_str(&host),
            details
                .filter(|d| !d.is_empty())
                .map_or("null".to_owned(), |d| compact(&d)),
            s(&at)
        ));
    }
    let queue = factory
        .run_admin_read_contract(admin, &sql::TRACE_TIMELINE_QUEUE, &[&message_id])
        .await?;
    let mut out = format!(
        "{{\"messageId\":{},\"events\":[{}],",
        s(message_id),
        events.join(",")
    );
    let Some(row) = queue.first() else {
        out += "\"queue\":null,\"multiRecipient\":false}";
        return Ok(done(out));
    };
    let bad = |_| invalid();
    let status: String = row.try_get(0).map_err(bad)?;
    let attempts: i32 = row.try_get(1).map_err(bad)?;
    let next: String = row.try_get(2).map_err(bad)?;
    let last: Option<String> = row.try_get(3).map_err(bad)?;
    let rcpts: Vec<String> = row.try_get(4).map_err(bad)?;
    let queued: String = row.try_get(5).map_err(bad)?;
    let pk: Option<i64> = row.try_get(6).map_err(bad)?;
    // A hold retains the original timestamp for recovery only.
    let next = (status != "uncertain").then_some(next);
    out += &format!(
        "\"queue\":{{\"status\":{},\"attemptCount\":{attempts},\"nextAttemptAt\":{},\"lastError\":{},\"rcptAddrs\":[{}],\"queuedAt\":{}}},\"multiRecipient\":{}",
        s(&status),
        opt_str(&next),
        opt_str(&last),
        rcpts.iter().map(|r| s(r)).collect::<Vec<_>>().join(","),
        s(&queued),
        rcpts.len() > 1
    );
    if let Some(pk) = pk {
        let overall = overall_status(&status);
        let latest = read_latest_admin(factory, admin, pk).await?;
        let history = read_history_admin(factory, admin, pk).await?;
        let (recipients, expired) = if latest.is_empty() && is_terminal(&overall) {
            (vec![], true)
        } else {
            let mut list = recipients(&rcpts, latest, history, None, None, &overall);
            sort_problems_first(&mut list);
            (list, false)
        };
        // `recipients` is omitempty: an empty list is not written at all.
        if !recipients.is_empty() {
            out += &format!(
                ",\"recipients\":[{}]",
                recipients
                    .iter()
                    .map(recipient_json)
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        if !overall.is_empty() {
            out += &format!(",\"overallStatus\":{}", s(&overall));
        }
        if expired {
            out += ",\"detailExpired\":true";
        }
    }
    out += "}";
    Ok(done(out))
}

fn sort_problems_first(list: &mut [Recipient]) {
    list.sort_by(|a, b| {
        rank(a.status)
            .cmp(&rank(b.status))
            .then_with(|| a.email.cmp(&b.email))
    });
}

/// The recipient set overlaid with each recipient's latest attempt. `delivered` and `next`
/// are the user path's queue values (`None` on the admin path).
fn recipients(
    emails: &[String],
    mut latest: HashMap<String, Latest>,
    mut history: HashMap<String, Vec<Attempt>>,
    delivered: Option<&String>,
    next: Option<&String>,
    overall: &str,
) -> Vec<Recipient> {
    // History is keyed by address, while settlement retains recipient positions.
    // Attach each diagnostic once. Only the settled queue can speak for another copy.
    let mut seen = HashSet::new();
    emails
        .iter()
        .map(|email| {
            let report = latest.get_mut(email);
            let first = report.is_some() && seen.insert(email);
            let status = match (overall, report.as_ref()) {
                ("uncertain", _) => "uncertain",
                ("bounced", _) => "bounced",
                // Accepted copies have already left the retry vector. Admin
                // retry changes deferred to pending (shown as queued).
                ("deferred" | "queued", Some(_)) => "deferred",
                ("delivered", Some(l)) if l.outcome == "accepted" => "delivered",
                (_, Some(l)) if first => recipient_status(&l.outcome),
                _ => "queued",
            };
            let mut r = Recipient {
                email: email.clone(),
                status,
                mx_host: None,
                delivered_at: None,
                next_attempt_at: None,
                code: None,
                text: None,
                attempts: history.remove(email).unwrap_or_default(),
            };
            if let Some(l) = report {
                // Keep an earlier ACK in the history, never as the reason for a retry or bounce.
                if l.outcome != "accepted" || !matches!(r.status, "deferred" | "bounced") {
                    r.mx_host = l.mx_host.take();
                    r.code = l.code.take();
                    r.text = l.text.take();
                }
                if r.status == "delivered" {
                    r.delivered_at = delivered.cloned().or_else(|| first.then(|| l.at.clone()));
                }
                if r.status == "deferred" {
                    r.next_attempt_at = next.cloned();
                }
            }
            r
        })
        .collect()
}

// ---- GET /messages/{emailId}/trace ----

/// `user.OwnedMessage`.
pub struct Owned {
    pub raw_ref: String,
    pub mailbox_id: i64,
    pub pk: i64,
    received_at: std::time::SystemTime,
    pub subject: String,
}

/// Only read messages owned by one of the user's mailboxes (R1).
/// Missing and inaccessible messages both return 404.
pub async fn owned(
    factory: &TxFactory,
    cap: &ReadCapability,
    email_id: i64,
) -> Result<Option<Owned>, StatementFailure> {
    let uid = cap.actor().get();
    let rows = factory
        .run_mailbox_read_contract(cap, &sql::TRACE_USER_OWNED, &[&email_id, &uid])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let bad = |_| invalid();
    Ok(Some(Owned {
        raw_ref: row.try_get(0).map_err(bad)?,
        mailbox_id: row.try_get(1).map_err(bad)?,
        pk: row.try_get(2).map_err(bad)?,
        received_at: row.try_get(3).map_err(bad)?,
        subject: row.try_get(4).map_err(bad)?,
    }))
}

/// The absence of a Sent label means inbound only after a successful lookup.
pub async fn is_sent(
    factory: &TxFactory,
    cap: &ReadCapability,
    om: &Owned,
) -> Result<bool, StatementFailure> {
    let rows = factory
        .run_mailbox_read_contract(
            cap,
            &sql::TRACE_USER_IS_SENT,
            &[&om.pk, &om.received_at, &om.mailbox_id],
        )
        .await?;
    rows.first()
        .ok_or_else(invalid)?
        .try_get(0)
        .map_err(|_| invalid())
}

fn sanitize_filename(subject: &str) -> String {
    let mut out: String = subject
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    out.truncate(100);
    if out.is_empty() {
        out = "message".to_owned();
    }
    out
}

/// The loopback JMAP download URL both the inbound fetch and the outbound `raw` link use.
pub fn download_url(base: &str, om: &Owned) -> String {
    format!(
        "{base}/{}/{}/{}.eml",
        om.mailbox_id,
        om.raw_ref,
        sanitize_filename(&om.subject)
    )
}

/// `writeOutbound`: the per-recipient delivery view of a Sent message.
pub async fn outbound(
    factory: &TxFactory,
    cap: &ReadCapability,
    om: &Owned,
    base: &str,
) -> Result<String, StatementFailure> {
    let queue = factory
        .run_mailbox_read_contract(
            cap,
            &sql::TRACE_USER_OUTBOUND_QUEUE,
            &[&om.pk, &om.mailbox_id],
        )
        .await?;
    let found = !queue.is_empty();
    let (mut overall, next, delivered, rcpts) = if let Some(row) = queue.first() {
        let status: String = row.try_get(0).map_err(|_| invalid())?;
        let next: String = row.try_get(1).map_err(|_| invalid())?;
        let delivered: Option<String> = row.try_get(2).map_err(|_| invalid())?;
        let rcpts: Vec<String> = row.try_get(3).map_err(|_| invalid())?;
        (overall_status(&status), Some(next), delivered, rcpts)
    } else {
        (String::new(), None, None, vec![])
    };
    let latest = read_latest_user(factory, cap, om.pk, om.mailbox_id).await?;
    let history = read_history_user(factory, cap, om.pk, om.mailbox_id).await?;
    let list = if found && latest.is_empty() && is_terminal(&overall) {
        vec![]
    } else {
        let emails: Vec<String> = if found {
            rcpts
        } else {
            // Undo-send: the set is whoever has an attempt (map order does not matter, the
            // list is sorted below).
            latest.keys().cloned().collect()
        };
        let mut list = recipients(
            &emails,
            latest,
            history,
            delivered.as_ref(),
            next.as_ref(),
            &overall,
        );
        sort_problems_first(&mut list);
        list
    };
    if overall.is_empty() {
        overall = derive_overall(&list).to_owned();
    }
    Ok(done(format!(
        "{{\"direction\":\"outbound\",\"auth\":{{}},\"raw\":{{\"url\":{},\"sizeBytes\":0}},\"overallStatus\":{},\"recipients\":[{}]}}",
        s(&download_url(base, om)),
        s(&overall),
        list.iter().map(recipient_json).collect::<Vec<_>>().join(",")
    )))
}

/// `deriveOverallStatus`, worst first.
fn derive_overall(list: &[Recipient]) -> &'static str {
    let any = |status: &str| list.iter().any(|r| r.status == status);
    if any("bounced") {
        "bounced"
    } else if any("deferred") {
        "deferred"
    } else if any("sending") {
        "sending"
    } else if any("queued") {
        "queued"
    } else if any("delivered") {
        "delivered"
    } else {
        "queued"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ATTEMPTED: &str = "2026-01-01T01:00:00Z";
    const SETTLED: &str = "2026-01-01T01:00:01Z";
    const RETRY: &str = "2026-01-01T01:01:00Z";

    // Pick the first reply so rotating the input exercises each latest outcome.
    // The mounted route tests check the database order for a shared attempt number.
    fn repeated_trace(overall: &str, replies: &[(&str, i32)], user: bool) -> Vec<Recipient> {
        let email = "same@dest.test".to_owned();
        let attempts = replies
            .iter()
            .map(|&(outcome, code)| Attempt {
                n: 1,
                at: ATTEMPTED.to_owned(),
                mx_host: Some("mx.dest.test".to_owned()),
                code: (code != 0).then_some(code),
                text: Some(outcome.to_owned()),
                outcome: outcome.to_owned(),
                tls: true,
            })
            .collect::<Vec<_>>();
        let latest = attempts.first().map(|a| Latest {
            mx_host: a.mx_host.clone(),
            code: a.code,
            text: a.text.clone(),
            at: a.at.clone(),
            outcome: a.outcome.clone(),
        });
        let terminal = matches!(overall, "delivered" | "bounced");
        let delivered = (terminal && user).then(|| SETTLED.to_owned());
        let next = user.then(|| RETRY.to_owned());
        recipients(
            &[email.clone(), email.clone()],
            latest.into_iter().map(|l| (email.clone(), l)).collect(),
            HashMap::from([(email, attempts)]),
            delivered.as_ref(),
            next.as_ref(),
            overall,
        )
    }

    #[test]
    fn partial_delivery_shows_only_remaining_copies_as_retrying() {
        // smtp_outbound_settle retains both failed positions. An admin retry
        // switches the row to pending without erasing the recorded attempts.
        for overall in ["deferred", "queued"] {
            for user in [true, false] {
                let mut replies = [("accepted", 250), ("deferred", 451), ("rejected", 550)];
                for _ in 0..replies.len() {
                    let rows = repeated_trace(overall, &replies, user);
                    assert_eq!(rows.len(), 2);
                    for row in &rows {
                        assert_eq!(row.status, "deferred");
                        assert_eq!(row.delivered_at, None);
                        assert_eq!(row.next_attempt_at.as_deref(), user.then_some(RETRY));
                        assert_ne!(row.code, Some(250));
                    }
                    let code = replies[0].1;
                    assert_eq!(rows[0].code, (code != 250).then_some(code));
                    let codes: Vec<_> = rows[0].attempts.iter().map(|a| a.code).collect();
                    assert_eq!(codes, replies.map(|(_, code)| Some(code)));
                    assert!(rows[1].attempts.is_empty());
                    assert_eq!(rows[1].code, None);
                    replies.rotate_left(1);
                }
            }
        }
    }

    #[test]
    fn terminal_bounce_ends_retries_even_after_a_temporary_failure() {
        // An admin bounce leaves the prior next_attempt_at and SMTP history intact.
        for user in [true, false] {
            for reply in [("accepted", 250), ("deferred", 451), ("error", 0)] {
                let rows = repeated_trace("bounced", &[reply], user);
                assert_eq!(rows[0].attempts[0].outcome, reply.0);
                assert!(rows.iter().all(|r| r.status == "bounced"
                    && r.code != Some(250)
                    && r.delivered_at.is_none()
                    && r.next_attempt_at.is_none()));
            }
        }
    }

    #[test]
    fn repeated_acceptance_requires_settlement_and_does_not_duplicate_diagnostics() {
        let replies = [("accepted", 250), ("accepted", 250)];
        for user in [true, false] {
            let rows = repeated_trace("delivered", &replies, user);
            assert_eq!(rows.len(), 2);
            for row in &rows {
                assert_eq!(row.status, "delivered");
                assert_eq!(row.next_attempt_at, None);
            }
            assert_eq!(rows[0].attempts.len(), 2);
            let first = if user { SETTLED } else { ATTEMPTED };
            assert_eq!(rows[0].delivered_at.as_deref(), Some(first));
            assert_eq!(rows[1].delivered_at.as_deref(), user.then_some(SETTLED));
            assert!(rows[1].attempts.is_empty());
            assert_eq!(rows[1].mx_host, None);
        }
        let sending = repeated_trace("sending", &replies[..1], false);
        assert_eq!(sending[0].status, "delivered");
        assert_eq!(sending[1].status, "queued");
        let pending = repeated_trace("queued", &[], true);
        for row in pending {
            assert_eq!(row.status, "queued");
            assert_eq!(row.next_attempt_at, None);
        }
    }

    #[test]
    fn uncertain_hold_never_projects_a_retry_or_a_previous_acceptance() {
        let email = "same@dest.test".to_owned();
        let at = "2026-01-01T01:00:00Z".to_owned();
        for outcome in ["accepted", "error", "deferred", "rejected"] {
            let latest = HashMap::from([(
                email.clone(),
                Latest {
                    mx_host: Some("mx.dest.test".to_owned()),
                    code: None,
                    text: Some("previous attempt".to_owned()),
                    at: at.clone(),
                    outcome: outcome.to_owned(),
                },
            )]);
            let held = recipients(
                &[email.clone(), email.clone()],
                latest,
                HashMap::new(),
                Some(&at),
                Some(&at),
                "uncertain",
            );
            assert_eq!(held.len(), 2);
            assert_eq!(held[0].text.as_deref(), Some("previous attempt"));
            assert!(held.iter().all(|r| r.status == "uncertain"
                && r.delivered_at.is_none()
                && r.next_attempt_at.is_none()));
        }
    }

    #[test]
    fn page_follows_parse_limit_offset() {
        assert_eq!(page("", ""), (50, 0));
        assert_eq!(page("200", "7"), (200, 7));
        assert_eq!(page("201", "-3"), (50, 0));
        assert_eq!(page("+5", "9999999"), (5, 1_000_000));
        assert_eq!(page("0x10", "1e3"), (50, 0));
    }

    #[test]
    fn filename_follows_sanitize() {
        assert_eq!(sanitize_filename("Re: h\u{e9}llo/../x"), "Re__h_llo_.._x");
        assert_eq!(sanitize_filename(""), "message");
        assert_eq!(sanitize_filename(&"a".repeat(150)).len(), 100);
    }

    #[test]
    fn compact_keeps_strings() {
        assert_eq!(
            compact("{\"a\": \"x, y\", \"b\": [1, 2]}"),
            "{\"a\":\"x, y\",\"b\":[1,2]}"
        );
    }
}
