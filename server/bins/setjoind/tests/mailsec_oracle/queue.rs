//! Slice `queue` (#321): the admin outbound-queue summary, list, retry and bounce.
//!
//! `outbound_queue` is a global table, so a case moves every row it did not seed aside
//! (triggers off) and `teardown` removes its own rows and the DSN actions they enqueued,
//! then puts the others back.
use super::{
    checks::{unique, Case, Effects, Reply, MAIL_READ},
    Req, Seed,
};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "summary" => ("GET", "/admin/queue/summary"),
        "list" => ("GET", "/admin/queue"),
        "retry" => ("POST", "/admin/queue/{id}/retry"),
        "bounce" => ("POST", "/admin/queue/{id}/bounce"),
        _ => panic!("unknown queue action {action}"),
    }
}

/// The permission that satisfies an action's gate (`requireMailPerm` / `requireQueueWrite`).
pub fn granted(action: &str) -> Vec<&'static str> {
    match action {
        "retry" | "bounce" => vec!["queue.write"],
        _ => vec!["mail.pipeline"],
    }
}

struct Spec {
    key: &'static str,
    status: &'static str,
    attempts: i32,
    error: Option<&'static str>,
    rcpts: &'static [&'static str],
    mailbox: Option<bool>,
    queued: &'static str,
}

const SPECS: [Spec; 7] = [
    Spec {
        key: "q1",
        status: "pending",
        attempts: 0,
        error: None,
        rcpts: &["a@ext.test"],
        mailbox: Some(true),
        queued: "2026-10-01T10:00:05Z",
    },
    Spec {
        key: "q2",
        status: "deferred",
        attempts: 3,
        error: Some("temp <fail> & retry \u{2028}"),
        rcpts: &["b@ext.test", "c@ext.test"],
        mailbox: Some(true),
        queued: "2026-10-01T10:00:04Z",
    },
    Spec {
        key: "q3",
        status: "deferred",
        attempts: 10,
        error: Some("held for good"),
        rcpts: &["d@ext.test"],
        mailbox: Some(false),
        queued: "2026-10-01T10:00:03Z",
    },
    Spec {
        key: "q4",
        status: "bounced",
        attempts: 5,
        error: Some("550 no such user"),
        rcpts: &["e@ext.test"],
        mailbox: None,
        queued: "2026-10-01T10:00:02Z",
    },
    Spec {
        key: "q5",
        status: "delivered",
        attempts: 1,
        error: None,
        rcpts: &["f@ext.test"],
        mailbox: Some(true),
        queued: "2026-10-01T10:00:01Z",
    },
    Spec {
        key: "q6",
        status: "sending",
        attempts: 2,
        error: None,
        rcpts: &["g@ext.test"],
        mailbox: Some(true),
        queued: "2026-10-01T10:00:00Z",
    },
    Spec {
        key: "q7",
        status: "uncertain",
        attempts: 0,
        error: Some(
            "SMTP delivery uncertain without a matching claim. Manual reconciliation required.",
        ),
        rcpts: &["held@ext.test"],
        mailbox: Some(true),
        queued: "2026-10-01T09:59:59Z",
    },
];

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    // Move every foreign row aside so a list shows exactly this case's rows.
    let stash: Vec<String> = owner
        .query("SELECT to_jsonb(q)::text FROM outbound_queue q", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM outbound_queue; COMMIT;")
        .await?;
    let mut vars = std::collections::BTreeMap::new();
    if label != "empty" {
        for spec in &SPECS {
            let mailbox = spec
                .mailbox
                .map(|mine| if mine { a.mailbox } else { b.mailbox });
            let rcpts: Vec<String> = spec.rcpts.iter().map(|s| s.to_string()).collect();
            // The summary's oldest-minutes figure needs a stable age: 90 minutes plus the
            // seed's position, so it renders "90 min" however slowly the case runs.
            let queued = if action == "summary" {
                "now() - interval '90 minutes' + (7 - ".to_owned()
                    + &spec.key[1..]
                    + ") * interval '1 second'"
            } else {
                format!("'{}'::timestamptz", spec.queued)
            };
            let sql = format!(
                "INSERT INTO outbound_queue (message_id,from_addr,rcpt_addrs,raw_ref,status,attempt_count,next_attempt_at,last_error,queued_at,delivered_at,mailbox_id) \
                 VALUES ($1,'sender@q.test',$2,$3,$4,$5,'2026-10-01T11:00:00Z',$6,{queued},CASE WHEN $4 IN ('bounced','delivered') THEN now() - interval '1 hour' END,$7) RETURNING id"
            );
            let id: i64 = owner
                .query_one(
                    &sql,
                    &[
                        &format!("<{}@q.test>", spec.key),
                        &rcpts,
                        &format!("raw-{}", spec.key),
                        &spec.status,
                        &spec.attempts,
                        &spec.error,
                        &mailbox,
                    ],
                )
                .await?
                .get(0);
            vars.insert(spec.key, id);
        }
    }
    Ok(Seed {
        stash,
        directory: None,
        vars,
    })
}

/// Removes this case's rows and their DSN actions, then restores the rows moved aside.
pub async fn teardown(owner: &tokio_postgres::Client, seed: &Seed) -> Result<(), BoxError> {
    let ids: Vec<i64> = seed.vars.values().copied().collect();
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica;")
        .await?;
    owner
        .execute("DELETE FROM scheduled_actions WHERE action_kind='dsn' AND (payload->>'queue_id')::bigint = ANY($1)", &[&ids])
        .await?;
    owner
        .execute("DELETE FROM outbound_queue WHERE id = ANY($1)", &[&ids])
        .await?;
    for row in &seed.stash {
        owner
            .execute("INSERT INTO outbound_queue SELECT * FROM jsonb_populate_record(NULL::outbound_queue, $1::text::jsonb)", &[row])
            .await?;
    }
    owner.batch_execute("COMMIT;").await?;
    Ok(())
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (_, pattern) = route(action);
    let var = |k: &str| seed.vars.get(k).copied().unwrap_or(0);
    let id = match (action, label) {
        (_, "bad-id") => "abc".to_string(),
        (_, "missing") => "999999999".to_string(),
        ("retry", "already") => var("q5").to_string(),
        ("retry" | "bounce", "sending") => var("q6").to_string(),
        ("retry" | "bounce", "uncertain") => var("q7").to_string(),
        ("retry", "bounced") => var("q4").to_string(),
        ("retry", "pending") => var("q1").to_string(),
        ("bounce", "delivered") => var("q5").to_string(),
        ("bounce", "bounced-again") => var("q4").to_string(),
        ("bounce", "deferred") => var("q2").to_string(),
        ("bounce", _) => var("q1").to_string(),
        _ => var("q2").to_string(),
    };
    let query = match (action, label) {
        ("list", "pending") => "?status=pending",
        ("list", "deferred") => "?status=deferred",
        ("list", "bounced") => "?status=bounced",
        ("list", "sending") => "?status=sending",
        ("list", "uncertain") => "?status=uncertain",
        ("list", "delivered") => "?status=delivered",
        ("list", "failed") => "?status=failed",
        ("list", "held") => "?status=held",
        ("list", "all") => "?status=all",
        ("list", "unknown-status") => "?status=bogus%27",
        ("list", "limit") => "?limit=2",
        ("list", "offset") => "?limit=2&offset=2",
        ("list", "bad-limit") => "?limit=abc&offset=zz",
        ("list", "negative-offset") => "?offset=-5",
        ("list", "big-limit") => "?limit=201",
        ("list", "zero-limit") => "?limit=0",
        ("list", "max-limit") => "?limit=200",
        ("list", "status-limit") => "?status=deferred&limit=1&offset=1",
        (_, "ignored-query") => "?limit=-1&x=%zz",
        _ => "",
    };
    Req {
        path: pattern.replace("{id}", &id),
        query: query.to_string(),
        body: String::new(),
        headers: vec![],
    }
}

pub async fn snapshot(
    owner: &tokio_postgres::Client,
    _a: &Account,
    _b: &Account,
    _seed: &Seed,
) -> Result<Value, BoxError> {
    Ok(json!({
        "queue":super::rows(owner, "SELECT to_jsonb(q)::text FROM outbound_queue q ORDER BY id").await?,
        "dsn":super::rows(owner,"SELECT to_jsonb(s)::text FROM scheduled_actions s WHERE action_kind='dsn' ORDER BY created_at,id").await?
    }))
}

pub fn expect(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let (action, label) = (case.action, case.label);
    let error = |status, detail| Reply::at(status, &case.req.path, detail);
    if label == "denied" {
        return Ok(case.denied(
            effects,
            if matches!(action, "list" | "summary") {
                MAIL_READ
            } else {
                "queue.write"
            },
        ));
    }
    if label == "ignored-query" {
        return Ok(Reply::problem(400, "invalid URL encoding"));
    }
    match action {
        "summary" => Ok(Reply::json(
            200,
            match label {
                "empty" => {
                    json!({"bouncedToday":0,"deferred":0,"oldestMinutes":"0 min","pending":0,"stuck":0})
                }
                "success" | "scoped" => {
                    json!({"bouncedToday":1,"deferred":2,"oldestMinutes":"90 min","pending":1,"stuck":1})
                }
                _ => return Err(format!("unknown queue summary option {label}").into()),
            },
        )),
        "list" => list(case),
        "retry" | "bounce" if label == "bad-id" => Ok(error(400, "invalid queue id")),
        "bounce" if label == "delivered" => Ok(error(500, "database error")),
        "retry" => {
            let key = match label {
                "already" | "bounced" | "sending" | "uncertain" | "missing" => {
                    return Ok(error(404, "item not found or not retriable"))
                }
                "pending" => "q1",
                "success" | "scoped" | "repeat" => "q2",
                _ => return Err(format!("unknown queue retry {label}").into()),
            };
            let id = json!(case.seed.vars[key]);
            let actual = unique(&case.after["queue"], "id", &id)?;
            let target =
                setjoin_conformance::check::row_mut(&mut effects.rows["queue"], "id", &id)?;
            target["status"] = json!("pending");
            target["next_attempt_at"] = case.generated(&actual["next_attempt_at"])?;
            Ok(Reply::empty(204))
        }
        "bounce" => {
            let key = match label {
                "missing" | "sending" | "uncertain" => {
                    return Ok(error(404, "item not found or not eligible for bounce"))
                }
                "deferred" => "q2",
                "bounced-again" => "q4",
                "success" | "scoped" | "repeat" => "q1",
                _ => return Err(format!("unknown queue bounce {label}").into()),
            };
            let id = json!(case.seed.vars[key]);
            let actual = unique(&case.after["queue"], "id", &id)?;
            let target =
                setjoin_conformance::check::row_mut(&mut effects.rows["queue"], "id", &id)?;
            let time = case.generated(&actual["delivered_at"])?;
            let schedule = target["status"] != "bounced";
            target["status"] = json!("bounced");
            target["delivered_at"] = time.clone();
            let mailbox = target["mailbox_id"].clone();
            if schedule {
                let dedup = json!(format!("dsn:{id}"));
                let dsn = unique(&case.after["dsn"], "dedup_key", &dedup)?;
                let uuid = dsn["id"].as_str().ok_or("missing scheduled action id")?;
                if setjoin_contracts::ids::parse_nonzero_uuid(uuid).as_deref() != Some(uuid) {
                    return Err("invalid scheduled action id".into());
                }
                effects.rows["dsn"].as_array_mut().ok_or("missing scheduled actions")?.push(
                    json!({"id":uuid,"action_kind":"dsn","fire_at":time,"payload":{"queue_id":id},
                           "status":"pending","attempts":0,"locked_until":null,"locked_by":null,
                           "last_error":null,"dedup_key":dedup,"mailbox_id":mailbox,
                           "created_at":time,"updated_at":time,"send_handed_off_at":null}));
            }
            Ok(Reply::empty(204))
        }
        _ => Err(format!("unknown queue action {action}").into()),
    }
}

fn list(case: &Case<'_>) -> Result<Reply, BoxError> {
    // Queue fixtures run newest to oldest, including the other mailbox and one unowned row.
    let selected: &[usize] = match case.label {
        "success" | "scoped" | "all" | "bad-limit" | "negative-offset" | "zero-limit"
        | "big-limit" | "max-limit" => &[0, 1, 2, 3, 4, 5, 6],
        "empty" | "unknown-status" => &[],
        "pending" => &[0],
        "deferred" => &[1, 2],
        "bounced" | "failed" => &[3],
        "sending" => &[5],
        "uncertain" => &[6],
        "delivered" => &[4],
        "held" | "status-limit" => &[2],
        "limit" => &[0, 1],
        "offset" => &[2, 3],
        label => return Err(format!("unknown queue list filter {label}").into()),
    };
    let items:Vec<_>=selected.iter().map(|&index| {
        let item=&SPECS[index];
        let mailbox=item.mailbox.map(|own|if own {case.a.mailbox}else{case.b.mailbox});
        json!({"id":case.seed.vars[item.key],"attemptCount":item.attempts,"fromAddr":"sender@q.test",
            "lastError": item.error.unwrap_or(""),"mailboxId":mailbox,"messageId":format!("<{}@q.test>",item.key),
            "nextAttemptAt":"2026-10-01T11:00:00Z","queuedAt":item.queued,"recipients":item.rcpts,
            "status":item.status})
    }).collect();
    Ok(Reply::json(200, Value::Array(items)))
}
