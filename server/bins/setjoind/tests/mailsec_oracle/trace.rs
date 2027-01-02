//! Slice `trace` (#327): the admin message trace (`list`, `export`, `timeline`) and the user
//! delivery trace (`user`).
//!
//! `message_trace` and `outbound_queue` are global tables: a case moves every foreign row
//! aside and `teardown` puts them back. The user trace reads the actor's own messages; its
//! inbound path fetches the header block from a loopback listener. Check
//! the download method, path, forwarded fixture headers and request count.
use super::{
    checks::{
        csv_record, rows, scoped_rows, unique, utc, utc_seconds, Case, Effects, Reply, MAIL_READ,
    },
    Req, Seed,
};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "list" => ("GET", "/admin/trace"),
        "export" => ("GET", "/admin/trace/export"),
        "timeline" => ("GET", "/admin/trace/{messageId}"),
        "user" => ("GET", "/messages/{emailId}/trace"),
        _ => panic!("unknown trace action {action}"),
    }
}

/// The permission that satisfies an action's gate (`requireMailPerm` / `requireMailExport`).
pub fn granted(action: &str) -> Vec<&'static str> {
    match action {
        "export" => vec!["mail.export"],
        _ => vec!["mail.pipeline"],
    }
}

/// `(message_id, event, from, rcpt, remote_host, details json text, occurred_at)`.
type Trace = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static str,
);
const TRACES: [Trace; 14] = [
    (
        "<out1@trace.test>",
        "received",
        "alice@x.test",
        "bob@y.test",
        Some("mx1.x.test"),
        Some(r#"{"status":"ok","subject":"Hello World","size":120}"#),
        "2026-10-01T10:00:09Z",
    ),
    (
        "<out1@trace.test>",
        "delivered",
        "alice@x.test",
        "bob@y.test",
        None,
        Some(r#"{"status":"delivered","subject":"Hello World"}"#),
        "2026-10-01T10:00:08Z",
    ),
    (
        "<tl2@trace.test>",
        "deferred",
        "carol@x.test",
        "dave@z.test",
        Some("mx2.z.test"),
        Some(r#"{"status":"deferred","subject":"hôtel <b>&</b>","code":451}"#),
        "2026-10-01T10:00:07Z",
    ),
    (
        "<tl2@trace.test>",
        "bounced",
        "carol@x.test",
        "dave@z.test",
        Some(""),
        Some(r#"{"status":"bounced","subject":"Re: 100%_sure"}"#),
        "2026-10-01T10:00:06Z",
    ),
    (
        "<a%b_c@trace.test>",
        "spam_filtered",
        "=HYPERLINK(\"x\")",
        "+1555@y.test",
        Some("mx3.x.test"),
        None,
        "2026-10-01T10:00:05Z",
    ),
    (
        "<t,6@trace.test>",
        "rule_applied",
        "\"quoted\"@x.test",
        "@at@y.test",
        Some(" lead\nnl"),
        Some("null"),
        "2026-10-01T10:00:04Z",
    ),
    (
        "<t7@trace.test>",
        "quarantined",
        "-dash@x.test",
        "\tTab@y.test",
        Some("mx4.x.test"),
        Some(r#"["arr",1,{"k":"v"}]"#),
        "2026-10-01T10:00:03Z",
    ),
    (
        "<t8@trace.test>",
        "held",
        "ALICE@X.TEST",
        "bob2@y.test",
        Some("mx5.x.test"),
        Some(r#"{"status":"ok","subject":"hello world"}"#),
        "2026-10-01T10:00:02Z",
    ),
    (
        "<t9@trace.test>",
        "archived",
        "erin@x.test",
        "frank@y.test",
        Some("mx6.x.test"),
        Some(r#"{"nested":{"a":[1,2,{"b":null}]},"u":"é "}"#),
        "2026-10-01T10:00:01Z",
    ),
    (
        "<t10@trace.test>",
        "expired",
        "erin@x.test",
        "gina@y.test",
        None,
        Some(r#"{}"#),
        "2026-10-01T10:00:00.5Z",
    ),
    (
        "<out5@trace.test>",
        "received",
        "alice@x.test",
        "d1@ext.test",
        Some("mx1.x.test"),
        Some(r#"{"status":"ok"}"#),
        "2026-10-02T10:00:00Z",
    ),
    (
        "<out5@trace.test>",
        "deferred",
        "alice@x.test",
        "d1@ext.test",
        Some("mx9.ext.test"),
        Some(r#"{"status":"deferred","code":451,"text":"later"}"#),
        "2026-10-02T10:05:00.123456Z",
    ),
    (
        "<out1@trace.test>",
        "received",
        "zed@x.test",
        "yan@y.test",
        Some("mx1.x.test"),
        Some(r#"{"subject":"ZZZ"}"#),
        "2026-10-03T10:00:00Z",
    ),
    (
        "<out1@trace.test>",
        "delivered",
        "zed@x.test",
        "yan@y.test",
        None,
        Some(r#"{"status":"delivered","subject":"ZZZ"}"#),
        "2026-10-04T10:00:00Z",
    ),
];

/// One seeded message: key, subject, sent, the day of its `received_at`.
struct Msg {
    key: &'static str,
    subject: Option<&'static str>,
    sent: bool,
}
const MESSAGES: [Msg; 11] = [
    Msg {
        key: "in1",
        subject: Some("Inbound hello"),
        sent: false,
    },
    Msg {
        key: "in2",
        subject: Some("Re: h\u{e9}llo / x<>.eml"),
        sent: false,
    },
    Msg {
        key: "in3",
        subject: None,
        sent: false,
    },
    Msg {
        key: "out1",
        subject: Some("Sent one"),
        sent: true,
    },
    Msg {
        key: "out2",
        subject: Some("Sent two"),
        sent: true,
    },
    Msg {
        key: "out3",
        subject: Some("Sent three"),
        sent: true,
    },
    Msg {
        key: "out4",
        subject: Some("Sent four"),
        sent: true,
    },
    Msg {
        key: "out5",
        subject: Some("Sent five"),
        sent: true,
    },
    Msg {
        key: "out6",
        subject: Some("Sent six"),
        sent: true,
    },
    Msg {
        key: "out7",
        subject: Some("Sent seven"),
        sent: true,
    },
    Msg {
        key: "out8",
        subject: Some("Sent eight"),
        sent: true,
    },
];
const RECEIVED: &str = "2026-10-01T10:00:00Z";

async fn insert_message(
    owner: &tokio_postgres::Client,
    account: &Account,
    key: &str,
    subject: Option<&str>,
    sent: bool,
) -> Result<i64, BoxError> {
    let tag: i64 = if sent {
        owner
            .query_one(
                "SELECT id FROM tags WHERE mailbox_id=$1 AND name='Sent'",
                &[&account.mailbox],
            )
            .await?
            .get(0)
    } else {
        account.inbox
    };
    let id: i64 = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, size_bytes, thread_id, raw_ref, received_at, is_read) \
             VALUES ($1,$2,'<'||$3::text||'@trace.test>',$4,'me@x.test',10,'thr-'||$3::text,'raw-'||$3::text,$5::text::timestamptz,false) RETURNING id",
            &[&account.mailbox, &tag, &key, &subject, &RECEIVED],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary) SELECT id, received_at, $2, 'system', true FROM messages WHERE id=$1",
            &[&id, &tag],
        )
        .await?;
    Ok(id)
}

struct Attempt {
    to: &'static str,
    n: i32,
    mx: Option<&'static str>,
    code: Option<i32>,
    text: Option<&'static str>,
    outcome: &'static str,
    tls: bool,
    at: &'static str,
}
#[allow(clippy::too_many_arguments)]
const fn at(
    to: &'static str,
    n: i32,
    mx: Option<&'static str>,
    code: Option<i32>,
    text: Option<&'static str>,
    outcome: &'static str,
    tls: bool,
    at: &'static str,
) -> Attempt {
    Attempt {
        to,
        n,
        mx,
        code,
        text,
        outcome,
        tls,
        at,
    }
}

/// Attempts per message key.
fn attempts(key: &str) -> Vec<Attempt> {
    match key {
        "out1" => vec![
            at(
                "r1@ext.test",
                1,
                Some("mx1.ext.test"),
                Some(451),
                Some("try <later> & retry"),
                "deferred",
                false,
                "2026-10-01T10:01:00Z",
            ),
            at(
                "r1@ext.test",
                2,
                Some("mx1.ext.test"),
                Some(250),
                Some("ok"),
                "accepted",
                true,
                "2026-10-01T10:05:00.25Z",
            ),
            at(
                "r2@ext.test",
                1,
                Some("mx2.ext.test"),
                Some(550),
                Some("no such user"),
                "rejected",
                true,
                "2026-10-01T10:02:00Z",
            ),
        ],
        "out4" => vec![
            at(
                "u1@ext.test",
                1,
                Some("mx.ext.test"),
                Some(250),
                Some("ok"),
                "accepted",
                true,
                "2026-10-01T10:03:00Z",
            ),
            at(
                "u2@ext.test",
                1,
                Some("mx.ext.test"),
                Some(451),
                Some("later"),
                "deferred",
                false,
                "2026-10-01T10:04:00Z",
            ),
        ],
        "out5" => vec![
            at(
                "d1@ext.test",
                1,
                Some("mx9.ext.test"),
                Some(451),
                Some("later"),
                "deferred",
                false,
                "2026-10-02T10:05:00.123456Z",
            ),
            at(
                "d2@ext.test",
                1,
                None,
                None,
                None,
                "error",
                false,
                "2026-10-02T10:06:00Z",
            ),
        ],
        "out6" => vec![
            at(
                "b1@ext.test",
                1,
                Some("mx.ext.test"),
                Some(554),
                Some("rejected \u{e9}"),
                "rejected",
                true,
                "2026-10-01T10:07:00Z",
            ),
            at(
                "b1@ext.test",
                2,
                Some("mx.ext.test"),
                Some(554),
                Some("rejected again"),
                "rejected",
                true,
                "2026-10-01T10:08:00Z",
            ),
        ],
        "out8" => vec![at(
            "s1@ext.test",
            1,
            Some("mx.ext.test"),
            Some(250),
            Some("ok"),
            "accepted",
            true,
            "2026-10-01T10:09:00Z",
        )],
        _ => vec![],
    }
}

/// `(key, status, rcpts, next_attempt_at, delivered_at, queued_at, message_id override, with pk)`
type Queue = (
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
    Option<&'static str>,
    &'static str,
    Option<&'static str>,
    bool,
);
const QUEUES: [Queue; 9] = [
    (
        "out1",
        "delivered",
        &["r1@ext.test", "r2@ext.test", "r3@ext.test"],
        "2026-10-02T09:00:00Z",
        Some("2026-10-02T10:00:00Z"),
        "2026-10-01T10:00:00Z",
        None,
        true,
    ),
    (
        "out2",
        "pending",
        &["p1@ext.test"],
        "2026-10-01T11:00:00Z",
        None,
        "2026-10-01T10:00:01Z",
        None,
        true,
    ),
    (
        "out3",
        "delivered",
        &["k1@ext.test"],
        "2026-10-01T11:00:00Z",
        Some("2026-10-01T12:00:00Z"),
        "2026-10-01T10:00:02Z",
        None,
        true,
    ),
    (
        "out5",
        "deferred",
        &["d1@ext.test", "d2@ext.test", "d3@ext.test"],
        "2026-10-03T12:00:00Z",
        None,
        "2026-10-02T10:00:00Z",
        None,
        true,
    ),
    (
        "out6",
        "bounced",
        &["b1@ext.test"],
        "2026-10-01T11:00:00Z",
        Some("2026-10-01T10:09:00Z"),
        "2026-10-01T10:00:03Z",
        None,
        true,
    ),
    (
        "out8",
        "sending",
        &["s1@ext.test", "s2@ext.test"],
        "2026-10-01T11:00:00Z",
        None,
        "2026-10-01T10:00:04Z",
        None,
        true,
    ),
    (
        "out2",
        "bounced",
        &["old@ext.test"],
        "2026-10-01T11:00:00Z",
        Some("2026-10-01T09:00:00Z"),
        "2026-10-01T09:00:00Z",
        Some("<dup@trace.test>"),
        false,
    ),
    (
        "out2",
        "pending",
        &["new1@ext.test", "new2@ext.test"],
        "2026-10-01T11:00:00Z",
        None,
        "2026-10-01T09:30:00Z",
        Some("<dup@trace.test>"),
        true,
    ),
    (
        "out2",
        "pending",
        &["legacy@ext.test"],
        "2026-10-01T11:00:00Z",
        None,
        "2026-10-01T09:45:00Z",
        Some("<legacy@trace.test>"),
        false,
    ),
];

fn copy_case(label: &str) -> Option<&str> {
    label
        .strip_prefix("sent-")
        .unwrap_or(label)
        .strip_prefix("copies-")
}

// smtp_outbound_settle keeps every position on full acceptance and only failed
// positions on a retry or bounce. smtp_outbound_recover preserves the evidence
// on a legacy hold. Use out7, which otherwise has no queue or attempts.
async fn seed_copies(
    owner: &tokio_postgres::Client,
    account: &Account,
    message: i64,
    scenario: &str,
) -> Result<(), BoxError> {
    let ack = Some("failed to mark delivered: db error");
    let partial = Some("partial delivery (2/3 failed): 550 refused");
    let crash = Some("reset by startup_recovery after crash");
    let similar = Some("failed to mark delivered elsewhere");
    let (status, error, count, codes): (&str, Option<&str>, usize, &[i32]) = match scenario {
        "delivered" => ("delivered", None, 2, &[250, 250]),
        "sending" => ("sending", None, 2, &[250]),
        "pending" => ("pending", None, 2, &[]),
        "deferred" => ("deferred", partial, 2, &[250, 451, 550]),
        "deferred-ack-last" => ("deferred", partial, 2, &[451, 550, 250]),
        "retry" => ("pending", partial, 2, &[250, 451, 550]),
        "bounce" => ("bounced", Some("451 later"), 1, &[250, 451]),
        "bounce-ack-last" => ("bounced", Some("451 later"), 1, &[451, 250]),
        "hold" | "bad-next" => ("deferred", ack, 2, &[250]),
        "recovered" => ("uncertain", ack, 2, &[250]),
        "unlinked" => ("deferred", ack, 2, &[]),
        "reset" => ("pending", crash, 2, &[]),
        "bare" => ("pending", Some("failed to mark delivered"), 2, &[250]),
        "ordinary" => ("deferred", Some("451 try later"), 1, &[451]),
        "near-miss" => ("deferred", similar, 1, &[451]),
        _ => return Err(format!("unknown copy fixture {scenario}").into()),
    };
    let addresses = vec!["copy@ext.test".to_owned(); count];
    let pk = (scenario != "unlinked").then_some(message);
    let attempts = i32::from(status != "sending" && !codes.is_empty());
    let next = match scenario {
        "bad-next" => "infinity",
        "retry" => "2026-10-01T10:02:00Z",
        _ => "2099-01-01T00:00:00Z",
    };
    owner
        .execute(
            "INSERT INTO outbound_queue (message_id,from_addr,rcpt_addrs,raw_ref,status,attempt_count, \
                next_attempt_at,last_error,queued_at,delivered_at,mailbox_id,message_pk) \
             VALUES ('<out7@trace.test>','me@x.test',$1,'raw-out7',$2,$3,$4::text::timestamptz,$5, \
                '2026-10-01T10:00:00Z', CASE WHEN $2 IN ('delivered','bounced') \
                THEN '2026-10-01T10:02:00Z'::timestamptz END,$6,$7)",
            &[&addresses, &status, &attempts, &next, &error, &account.mailbox, &pk],
        )
        .await?;
    // Same pass, address and timestamp. Only insertion IDs order the diagnostics.
    for (index, code) in codes.iter().enumerate() {
        let outcome = match code {
            250 => "accepted",
            451 => "deferred",
            550 => "rejected",
            _ => return Err("unexpected SMTP reply".into()),
        };
        let mx = format!("mx{index}.ext.test");
        let text = format!("{outcome} by {mx}");
        owner
            .execute(
                "INSERT INTO delivery_attempts (message_pk,received_at,mailbox_id,recipient_email, \
                    mx_host,attempt_number,attempted_at,smtp_code,smtp_text,outcome,tls) \
                 VALUES ($1,$2::text::timestamptz,$3,'copy@ext.test',$4,1,'2026-10-01T10:01:00Z', \
                    $5,$6,$7,true)",
                &[&message, &RECEIVED, &account.mailbox, &mx, code, &text, &outcome],
            )
            .await?;
    }
    Ok(())
}

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    let mut stash = vec![];
    for table in ["message_trace", "outbound_queue"] {
        for row in owner
            .query(&format!("SELECT to_jsonb(t)::text FROM {table} t"), &[])
            .await?
        {
            stash.push(format!("{table}\t{}", row.get::<_, String>(0)));
        }
    }
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM message_trace; DELETE FROM outbound_queue; COMMIT;")
        .await?;
    // `message_trace` is partitioned by month: make sure October 2026 has its partition.
    owner
        .batch_execute(
            "DO $$ BEGIN \
              IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = 'message_trace_2026_10') THEN \
               EXECUTE 'CREATE TABLE message_trace_2026_10 PARTITION OF message_trace FOR VALUES FROM (''2026-10-01 00:00:00+00'') TO (''2026-11-01 00:00:00+00'')'; \
              END IF; END $$;",
        )
        .await?;
    let mut vars = std::collections::BTreeMap::new();
    if label != "empty" {
        for (n, (mid, event, from, rcpt, host, details, when)) in TRACES.iter().enumerate() {
            let id: i64 = owner
                .query_one(
                    "INSERT INTO message_trace (message_id,event,from_addr,rcpt_addr,remote_host,details,occurred_at) VALUES ($1,$2,$3,$4,$5,$6::text::jsonb,$7::text::timestamptz) RETURNING id",
                    &[mid, event, from, rcpt, host, details, when],
                )
                .await?
                .get(0);
            let key: &'static str = [
                "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10", "t11", "t12", "t13",
                "t14",
            ][n];
            vars.insert(key, id);
        }
    }
    // Messages: the actor's, plus one that belongs to the other tenant.
    let mut pks: std::collections::BTreeMap<&str, i64> = Default::default();
    for m in &MESSAGES {
        let pk = insert_message(owner, a, m.key, m.subject, m.sent).await?;
        pks.insert(m.key, pk);
        let key: &'static str = m.key;
        vars.insert(key, pk);
    }
    let other = insert_message(owner, b, "bm1", Some("Other tenant"), false).await?;
    vars.insert("bm1", other);
    if let Some(scenario) = copy_case(label) {
        seed_copies(owner, a, pks["out7"], scenario).await?;
    }
    for (key, status, rcpts, next, delivered, queued, mid, with_pk) in QUEUES {
        let rcpts: Vec<String> = rcpts.iter().map(|r| (*r).to_owned()).collect();
        let message_id = mid.map_or_else(|| format!("<{key}@trace.test>"), str::to_owned);
        let pk: Option<i64> = with_pk.then(|| pks[key]);
        owner
            .execute(
                "INSERT INTO outbound_queue (message_id,from_addr,rcpt_addrs,raw_ref,status,attempt_count,next_attempt_at,last_error,queued_at,delivered_at,mailbox_id,message_pk) \
                 VALUES ($1,'me@x.test',$2,$3,$4,2,$5::text::timestamptz,CASE $4 WHEN 'deferred' THEN 'temp <fail> & retry' WHEN 'sending' THEN 'reset by startup_recovery after crash' END,$6::text::timestamptz,$7::text::timestamptz,$8,$9)",
                &[&message_id, &rcpts, &format!("raw-{key}"), &status, &next, &queued, &delivered, &a.mailbox, &pk],
            )
            .await?;
    }
    for m in &MESSAGES {
        for t in attempts(m.key) {
            owner
                .execute(
                    "INSERT INTO delivery_attempts (message_pk,received_at,mailbox_id,recipient_email,mx_host,attempt_number,attempted_at,smtp_code,smtp_text,outcome,tls) \
                     VALUES ($1,$2::text::timestamptz,$3,$4,$5,$6,$7::text::timestamptz,$8,$9,$10,$11)",
                    &[&pks[m.key], &RECEIVED, &a.mailbox, &t.to, &t.mx, &t.n, &t.at, &t.code, &t.text, &t.outcome, &t.tls],
                )
                .await?;
        }
    }
    // PostgreSQL supports infinite timestamps. They have no printable
    // RFC3339 value, even when earlier rows of the same report are valid.
    match label {
        "bad-next" | "sent-bad-next" => {
            owner.execute("UPDATE outbound_queue SET next_attempt_at='infinity' WHERE mailbox_id=$1 AND message_pk=$2",&[&a.mailbox,&vars["out1"]]).await?;
        }
        "bad-event" => {
            owner
                .execute(
                    "UPDATE message_trace SET occurred_at='infinity' WHERE id=$1",
                    &[&vars["t1"]],
                )
                .await?;
        }
        "sent-bad-history" | "bad-history" | "sent-bad-latest" | "bad-latest" => {
            let recipient = if label.ends_with("history") {
                "r1@ext.test"
            } else {
                "r2@ext.test"
            };
            owner.execute("UPDATE delivery_attempts SET attempted_at='infinity' WHERE mailbox_id=$1 AND message_pk=$2 AND recipient_email=$3 AND attempt_number=1",
                &[&a.mailbox,&vars["out1"],&recipient]).await?;
        }
        _ => {}
    }
    let _ = action;
    Ok(Seed {
        stash,
        directory: None,
        vars,
    })
}

/// Removes what the case left in the global tables and restores the stash.
pub async fn teardown(
    owner: &tokio_postgres::Client,
    a: &Account,
    seed: &Seed,
) -> Result<(), BoxError> {
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM message_trace; DELETE FROM outbound_queue; COMMIT;")
        .await?;
    owner
        .execute(
            "DELETE FROM delivery_attempts WHERE mailbox_id=$1",
            &[&a.mailbox],
        )
        .await?;
    for entry in &seed.stash {
        let (table, row) = entry.split_once('\t').ok_or("stash entry")?;
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica;")
            .await?;
        owner
            .execute(
                &format!("INSERT INTO {table} SELECT * FROM jsonb_populate_record(NULL::{table}, $1::text::jsonb)"),
                &[&row],
            )
            .await?;
        owner.batch_execute("COMMIT;").await?;
    }
    Ok(())
}

fn list_query(label: &str) -> String {
    match label {
        "from" => "?from=ALICE",
        "to" => "?to=y.test",
        "from-wildcard" => "?from=%25%40x",
        "to-underscore" => "?to=_y.test",
        "event" => "?event=deferred",
        "event-none" => "?event=Deferred",
        "status" => "?status=ok",
        "subject" => "?subject=hello",
        "subject-wildcard" => "?subject=100%25_s",
        "subject-unicode" => "?subject=h%C3%B4tel",
        "combined" => "?from=x.test&to=y.test&event=received&status=ok",
        "no-match" => "?from=zzz-no-match",
        "date-from" => "?dateFrom=2026-10-01T10:00:05Z",
        "date-to" => "?dateTo=2026-10-01T10:00:05Z",
        "date-range" => "?dateFrom=2026-10-01T10:00:02Z&dateTo=2026-10-01T10:00:06Z",
        "date-offset" => "?dateFrom=2026-10-01T12:00:05%2B02:00",
        "date-fraction" => "?dateFrom=2026-10-01T10:00:00.4Z&dateTo=2026-10-01T10:00:00.6Z",
        "date-micro" => "?dateFrom=2026-10-02T10:05:00.123456Z&dateTo=2026-10-02T10:05:00.1234569Z",
        // Both endpoints truncate the UTC range to the exact microsecond of t12.
        "date-nanos" => {
            "?dateFrom=2026-10-02T12:05:00.123456789%2B02:00&dateTo=2026-10-02T10:05:00.123456999Z"
        }
        "date-comma" => "?dateFrom=2026-10-01T10:00:00Z&dateTo=2026-10-02T10:05:00,123456Z",
        "date-precision" => "?dateFrom=2026-10-01T10:00:00.1234567890Z",
        "date-invalid-day" => "?dateFrom=2026-02-30T10:00:00Z",
        "date-leap-second" => "?dateFrom=2026-10-01T10:00:60Z",
        "date-missing-zone" => "?dateTo=2026-10-01T10:00:00",
        "date-empty" => "?dateFrom=",
        "bad-date" => "?dateFrom=yesterday&dateTo=2026-13-01T00:00:00Z",
        "date-space" => "?dateFrom=2026-10-01%2010:00:05Z",
        "date-lower" => "?dateFrom=2026-10-01t10:00:05z",
        "date-offset-24" => "?dateFrom=2026-10-01T10:00:00%2B24:00",
        "limit" => "?limit=3",
        "offset" => "?limit=3&offset=3",
        "big-limit" => "?limit=201",
        "max-limit" => "?limit=200",
        "bad-limit" => "?limit=abc&offset=zz",
        "zero-limit" => "?limit=0",
        "negative-offset" => "?offset=-5",
        "huge-offset" => "?offset=3000000000",
        "past-end" => "?offset=1000",
        "plus-limit" => "?limit=%2B2",
        "ignored-query" => "?x=%zz&sort=id&dir=asc",
        "bad-utf8-from" => "?from=%ff",
        "bad-utf8-subject" => "?subject=%c3",
        "bad-utf8-status" => "?status=%ff",
        "bad-utf8-event" => "?event=%80",
        "bad-utf8-to" => "?to=%ff",
        "nul-byte" => "?from=a%00b",
        "bad-utf8-date" => "?dateFrom=%ff",
        _ => "",
    }
    .into()
}

fn timeline_id(label: &str) -> &'static str {
    match label {
        l if copy_case(l).is_some() => "%3Cout7%40trace.test%3E",
        "queue-deferred" => "%3Cout5%40trace.test%3E",
        "queue-bounced" => "%3Cout6%40trace.test%3E",
        "queue-pending" => "%3Cout2%40trace.test%3E",
        "queue-skew" => "%3Cout3%40trace.test%3E",
        "queue-sending" => "%3Cout8%40trace.test%3E",
        "queue-legacy" => "%3Clegacy%40trace.test%3E",
        "queue-latest" => "%3Cdup%40trace.test%3E",
        "events-only" => "%3Ctl2%40trace.test%3E",
        "events-null-details" => "%3Ca%25b_c%40trace.test%3E",
        "events-json-null" => "%3Ct%2C6%40trace.test%3E",
        "events-array" => "%3Ct7%40trace.test%3E",
        "events-nested" => "%3Ct9%40trace.test%3E",
        "unknown" => "%3Cnope%40trace.test%3E",
        "plain-id" => "plain",
        "wildcard-id" => "%25",
        "unescaped-id" => "%3Cout1@trace.test%3E",
        "bad-utf8" => "%ff",
        "nul-byte" => "a%00b",
        "case-sensitive" => "%3COUT1%40trace.test%3E",
        "undo" => "%3Cout4%40trace.test%3E",
        "nothing" => "%3Cout7%40trace.test%3E",
        "slash-id" => "a%2Fb",
        "dot-id" => "..",
        _ => "%3Cout1%40trace.test%3E",
    }
}

fn user_id(label: &str, seed: &Seed) -> String {
    let var = |k: &str| seed.vars.get(k).copied().unwrap_or(0);
    match label {
        l if copy_case(l).is_some() => var("out7").to_string(),
        "other" => var("bm1").to_string(),
        "missing" => "999999999".into(),
        "bad-id" => "abc".into(),
        "float-id" => "1.5".into(),
        "huge-id" => "99999999999999999999".into(),
        "negative-id" => "-4".into(),
        "plus-id" => format!("%2B{}", var("in1")),
        "inbound-subject" => var("in2").to_string(),
        "inbound-nosubject" => var("in3").to_string(),
        l if l.starts_with("sent-") => {
            let key = match l {
                "sent-delivered" => "out1",
                "sent-pending" => "out2",
                "sent-skew" => "out3",
                "sent-undo" => "out4",
                "sent-deferred" => "out5",
                "sent-bounced" => "out6",
                "sent-nothing" => "out7",
                "sent-sending" => "out8",
                _ => "out1",
            };
            var(key).to_string()
        }
        _ => var("in1").to_string(),
    }
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (_, pattern) = route(action);
    let mut req = Req {
        path: pattern.to_owned(),
        query: String::new(),
        body: String::new(),
        headers: vec![],
    };
    match action {
        "list" | "export" => req.query = list_query(label.strip_prefix("csv-").unwrap_or(label)),
        "timeline" => {
            req.path = pattern.replace("{messageId}", timeline_id(label));
        }
        "user" => {
            req.path = pattern.replace("{emailId}", &user_id(label, seed));
            if label == "inbound-cookie" {
                req.headers
                    .push(("cookie".into(), "sid=trace-cookie".into()));
            }
        }
        _ => panic!("unknown trace action {action}"),
    }
    req
}

pub async fn snapshot(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    seed: &Seed,
) -> Result<Value, BoxError> {
    Ok(json!({
        "events":super::rows(owner,"SELECT (to_jsonb(t)||jsonb_build_object('details_text',details::text))::text FROM message_trace t ORDER BY id").await?,
        "queue":super::rows(owner,"SELECT to_jsonb(q)::text FROM outbound_queue q ORDER BY id").await?,
        "attempts":scoped_rows(owner,"SELECT to_jsonb(d)::text FROM delivery_attempts d WHERE mailbox_id=ANY($1) ORDER BY message_pk,recipient_email,attempt_number,id ASC",&[a.mailbox,b.mailbox]).await?,
        "mail":super::quarantine::snapshot(owner,a,b,seed).await?
    }))
}

pub fn expect(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    if case.label == "denied" {
        return Ok(case.denied(
            effects,
            if case.action == "export" {
                "mail.export"
            } else {
                MAIL_READ
            },
        ));
    }
    if matches!(
        case.label,
        "bad-next"
            | "sent-bad-next"
            | "copies-bad-next"
            | "sent-copies-bad-next"
            | "bad-event"
            | "bad-latest"
            | "bad-history"
            | "sent-bad-latest"
            | "sent-bad-history"
    ) {
        return Ok(Reply::problem(500, "database error"));
    }
    if case.label == "ignored-query" || case.label.starts_with("bad-utf8") {
        return Ok(Reply::problem(400, "invalid URL encoding"));
    }
    if case.label == "nul-byte" {
        return Ok(Reply::problem(500, "database error"));
    }
    match case.action {
        "list" | "export" => report(case),
        "timeline" => timeline(case),
        "user" if case.label.starts_with("sent-") => outbound(case),
        "user" => inbound(case.label),
        _ => Err(format!("unrecognized trace case {}/{}", case.action, case.label).into()),
    }
}

fn received(host: &str, by: &str, date: &str) -> String {
    format!("Received: from {host} (mx.{host} [203.0.113.5]) by {by} with ESMTPS id 1; {date}\r\n")
}

/// The body served for a label (`None` answers 404 for every request).
fn jmap_body(label: &str) -> Option<Vec<u8>> {
    let chain = format!(
        "{}{}{}Subject: x\r\nFrom: a@b.c\r\n\r\nbody text\r\n",
        received("edge.test", "mail.test", "Mon, 02 Oct 2026 10:00:03 +0000"),
        received(
            "relay.example",
            "edge.test",
            "Mon, 02 Oct 2026 10:00:02 +0000"
        ),
        received(
            "origin.example",
            "relay.example",
            "Mon, 02 Oct 2026 10:00:00 +0100"
        ),
    );
    Some(match label {
        "inbound-empty" => vec![],
        "inbound-no-received" => b"Subject: x\r\nFrom: a@b.c\r\n\r\nbody\r\n".to_vec(),
        "inbound-hostile" => b"Subject: x\r\ngarbage line\r\nReceived: from a.example by mailserver; Mon, 02 Oct 2026 10:00:00 +0000\r\nReceived: bad\x01ctl\r\n\r\n".to_vec(),
        "inbound-space-start" => b" Received: from a by b\r\n\r\n".to_vec(),
        "inbound-folded" => b"Received: from a.example (x.example [10.0.0.1])\r\n\tby mailserver with ESMTP\r\n  id 7; Mon, 02 Oct 2026\r\n 10:00:00 +0000\r\n\r\n".to_vec(),
        "inbound-dates" => format!(
            "{}{}{}{}{}",
            received("h1.example", "mail.test", "Mon, 02 Oct 2026 10:00:00 +0000"),
            received("h2.example", "h1.example", "Mon, 02 Oct 2026 09:59:50 +0000"),
            received("h3.example", "h2.example", "garbage"),
            received("h4.example", "h3.example", "2 Oct 26 10:00 EST"),
            received("h5.example", "h4.example", "Mon, 02 Oct 2026 10:00:00.5 -0700 (PDT)"),
        )
        .into_bytes(),
        "inbound-year-overflow" => format!(
            "{}{}",
            received("h1.example", "mail.test", "Fri, 31 Dec 9999 23:59:59 -0100"),
            received("h2.example", "h1.example", "Mon, 02 Oct 2026 10:00:00 +0000"),
        )
        .into_bytes(),
        "inbound-body-non-utf8" => {
            // Opaque message bytes and unrelated fields do not enter the trace.
            b"Subject: \xff\r\nReceived: from a.example by mailserver with SMTP; Mon, 02 Oct 2026 10:00:00 +0000\r\n\r\nbody\xff".to_vec()
        }
        "inbound-invalid-utf8" => {
            let mut v = b"Received: from a.example by mailserver (\xff\xfe) with SMTP; Mon, 02 Oct 2026 10:00:00 +0000\r\n\r\n".to_vec();
            v.extend_from_slice(b"body\xff");
            v
        }
        "inbound-many" => {
            let mut s = String::new();
            for i in 0..105 {
                s += &received(&format!("h{i}.example"), "mail.test", &format!("Mon, 02 Oct 2026 10:{:02}:00 +0000", i % 60));
            }
            s += "\r\n";
            s.into_bytes()
        }
        "inbound-long-line" => format!(
            "Received: from {} by mailserver; Mon, 02 Oct 2026 10:00:00 +0000\r\n\r\n",
            "a".repeat(5000)
        )
        .into_bytes(),
        // More than the 1 MiB cap: the second Received header lies past it.
        "inbound-big" => {
            let mut s = received("first.example", "mail.test", "Mon, 02 Oct 2026 10:00:00 +0000");
            while s.len() < (1 << 20) + 4096 {
                s += &format!("X-Pad: {}\r\n", "p".repeat(900));
            }
            s += &received("late.example", "mail.test", "Mon, 02 Oct 2026 10:00:09 +0000");
            s.into_bytes()
        }
        "inbound-non200" | "inbound-server-error" => return None,
        _ => chain.into_bytes(),
    })
}

pub struct Download {
    pub address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
    calls: Arc<AtomicUsize>,
    valid: Arc<AtomicBool>,
    expected: usize,
}

impl Drop for Download {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Download {
    pub fn verify(&self) -> Result<(), BoxError> {
        if self.valid.load(Ordering::SeqCst) && self.calls.load(Ordering::SeqCst) == self.expected {
            Ok(())
        } else {
            Err("unexpected loopback download".into())
        }
    }
}

/// Count each download, including the second GET of a local redirect. A
/// failed request still needs to reach the correct fixture endpoint.
pub async fn jmap_standin(
    label: &str,
    a: &Account,
    token: &str,
) -> Result<Option<Download>, BoxError> {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    if matches!(label, "inbound-no-listener" | "plus-id") {
        return Ok(None);
    }
    let subject = match label {
        "inbound-subject" => "Re__h_llo___x__.eml",
        "inbound-nosubject" => "message",
        _ => "Inbound_hello",
    };
    let key = match label {
        "inbound-subject" => "in2",
        "inbound-nosubject" => "in3",
        _ => "in1",
    };
    let want_path = format!("/jmap/download/{}/raw-{key}/{subject}.eml", a.mailbox);
    let want_auth = format!("Bearer {token}");
    let cookie = label == "inbound-cookie";
    let status: u16 = match label {
        "inbound-non200" => 404,
        "inbound-server-error" => 500,
        _ => 200,
    };
    let body = jmap_body(label);
    let redirect = label == "inbound-redirect";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let calls = Arc::new(AtomicUsize::new(0));
    let valid = Arc::new(AtomicBool::new(true));
    let expected = if redirect {
        2
    } else {
        usize::from(label.starts_with("inbound"))
    };
    let seen = calls.clone();
    let correct = valid.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (want_path, want_auth, body) = (want_path.clone(), want_auth.clone(), body.clone());
            let (seen, correct) = (seen.clone(), correct.clone());
            connections.spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let (want_path, want_auth, body) =
                        (want_path.clone(), want_auth.clone(), body.clone());
                    let (seen, correct) = (seen.clone(), correct.clone());
                    async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let got_cookie = req
                            .headers()
                            .get("cookie")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let path = req.uri().path().to_owned();
                        let ok = auth == want_auth && (!cookie || got_cookie == "sid=trace-cookie");
                        let n = seen.fetch_add(1, Ordering::SeqCst);
                        let target = if redirect && n == 1 {
                            "/jmap/redirected.eml"
                        } else {
                            &want_path
                        };
                        if !ok
                            || req.method() != hyper::Method::GET
                            || path != target
                            || req.uri().query().is_some()
                        {
                            correct.store(false, Ordering::SeqCst);
                        }
                        let mut response = hyper::Response::new(crate::common::full(""));
                        if redirect && path == want_path {
                            *response.status_mut() = hyper::StatusCode::FOUND;
                            response
                                .headers_mut()
                                .insert("location", "/jmap/redirected.eml".parse().unwrap());
                        } else if (redirect && path == "/jmap/redirected.eml" || path == want_path)
                            && ok
                        {
                            match &body {
                                Some(b) if status == 200 => {
                                    response = hyper::Response::new(crate::common::full(b.clone()));
                                }
                                _ => {
                                    *response.status_mut() =
                                        hyper::StatusCode::from_u16(status).unwrap()
                                }
                            }
                        } else {
                            *response.status_mut() = hyper::StatusCode::NOT_FOUND;
                        }
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(Some(Download {
        address,
        task,
        calls,
        valid,
        expected,
    }))
}

// The t1..t14 setup order is fixed even though sequence IDs vary. These are
// fixture matches in descending occurrence order, before pagination.
fn report(case: &Case<'_>) -> Result<Reply, BoxError> {
    let matches: &[usize] = match case.label {
        "empty" | "no-match" | "event-none" => &[],
        "from" => &[12, 11, 1, 2, 8],
        "to" | "to-underscore" => &[14, 13, 1, 2, 5, 6, 7, 8, 9, 10],
        "from-wildcard" => &[14, 13, 12, 11, 1, 2, 3, 4, 6, 7, 8, 9, 10],
        "event" => &[12, 3],
        "status" => &[11, 1, 8],
        "subject" => &[1, 2, 8],
        "subject-wildcard" => &[4],
        "subject-unicode" => &[3],
        "combined" => &[1],
        "date-from" | "date-offset" => &[14, 13, 12, 11, 1, 2, 3, 4, 5],
        "date-to" => &[5, 6, 7, 8, 9, 10],
        "date-range" => &[4, 5, 6, 7, 8],
        "date-fraction" => &[10],
        "date-micro" | "date-nanos" => &[12],
        "bad-date" | "date-space" | "date-lower" | "date-offset-24" | "date-comma"
        | "date-precision" | "date-invalid-day" | "date-leap-second" | "date-missing-zone"
        | "date-empty" => return Ok(Reply::problem(400, "invalid filter")),
        _ => &[14, 13, 12, 11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    };
    let (limit, offset) = match case.label {
        "limit" => (3, 0),
        "offset" => (3, 3),
        "max-limit" => (200, 0),
        "plus-limit" => (2, 0),
        "huge-offset" => (50, 1_000_000),
        "past-end" => (50, 1000),
        _ => (50, 0),
    };
    let mut records = Vec::new();
    let mut csv =
        String::from("message_id,event,from_addr,rcpt_addr,remote_host,details,occurred_at\n");
    for &n in matches.iter().skip(offset).take(limit) {
        let row = unique(
            &case.before["events"],
            "id",
            &json!(case.seed.vars[format!("t{n}").as_str()]),
        )?;
        if case.action == "export" {
            csv.push_str(&csv_record([
                row["message_id"].as_str().ok_or("missing message id")?,
                row["event"].as_str().ok_or("missing event")?,
                row["from_addr"].as_str().ok_or("missing From")?,
                row["rcpt_addr"].as_str().ok_or("missing recipient")?,
                row["remote_host"].as_str().unwrap_or_default(),
                row["details_text"].as_str().unwrap_or_default(),
                &utc_seconds(&row["occurred_at"])?,
            ]));
        } else {
            let mut event = json!({"id":row["id"],"messageId":row["message_id"],"event":row["event"],
                "fromAddr":row["from_addr"],"rcptAddr":row["rcpt_addr"],"occurredAt":utc(&row["occurred_at"])?});
            if !row["remote_host"].is_null() {
                event["remoteHost"] = row["remote_host"].clone();
            }
            if !row["details_text"].is_null() {
                event["details"] = row["details"].clone();
            }
            records.push(event);
        }
    }
    if case.action == "export" {
        return Ok(Reply::csv(csv, "\"message-trace.csv\""));
    }
    Ok(Reply::json(
        200,
        json!({"records":records,"total":matches.len(),"limit":limit,"offset":offset}),
    ))
}

fn timeline(case: &Case<'_>) -> Result<Reply, BoxError> {
    let id = percent_encoding::percent_decode_str(timeline_id(case.label)).decode_utf8()?;
    let mut events = vec![];
    for row in rows(&case.before["events"])?
        .iter()
        .filter(|r| r["message_id"] == id.as_ref())
    {
        events.push(json!({
            "event":row["event"],"rcptAddr":row["rcpt_addr"],"fromAddr":row["from_addr"],
            "remoteHost":row["remote_host"],"details":row["details"],"occurredAt":utc(&row["occurred_at"])?
        }));
    }
    events.sort_by_key(|event| event["occurredAt"].to_string());
    let mut body = json!({"messageId":id,"events":events,"queue":null,"multiRecipient":false});
    let queue = rows(&case.before["queue"])?
        .iter()
        .filter(|q| q["message_id"] == id.as_ref())
        .max_by_key(|q| q["queued_at"].as_str());
    let Some(q) = queue else {
        return Ok(Reply::json(200, body));
    };
    body["queue"] = json!({"status":q["status"],"attemptCount":q["attempt_count"],"nextAttemptAt":utc(&q["next_attempt_at"])?,
        "lastError":q["last_error"],"rcptAddrs":q["rcpt_addrs"],"queuedAt":utc(&q["queued_at"])?});
    if matches!(
        copy_case(case.label),
        Some("hold" | "recovered" | "reset" | "bare" | "unlinked")
    ) {
        body["queue"]["status"] = json!("uncertain");
        body["queue"]["nextAttemptAt"] = Value::Null;
    }
    body["multiRecipient"] = json!(rows(&q["rcpt_addrs"])?.len() > 1);
    if !q["message_pk"].is_null() {
        let pk = q["message_pk"].as_i64().ok_or("invalid queue message")?;
        let (status, recipients) = delivery(case, id.as_ref(), pk, None)?;
        body["overallStatus"] = json!(status);
        if !recipients.is_empty() {
            body["recipients"] = json!(recipients);
        }
        if case.label == "queue-skew" {
            body["detailExpired"] = json!(true);
        }
    }
    Ok(Reply::json(200, body))
}

fn outbound(case: &Case<'_>) -> Result<Reply, BoxError> {
    let id: i64 = user_id(case.label, case.seed).parse()?;
    let message = unique(&case.before["mail"]["messages"], "id", &json!(id))?;
    let queue = rows(&case.before["queue"])?
        .iter()
        .filter(|q| q["message_pk"] == id)
        .max_by_key(|q| q["queued_at"].as_str());
    let subject = message["subject"]
        .as_str()
        .ok_or("missing sent subject")?
        .replace(' ', "_");
    let raw = message["raw_ref"].as_str().ok_or("missing raw reference")?;
    let url = format!(
        "{}/{}/{raw}/{subject}.eml",
        case.jmap_base.ok_or("missing JMAP base")?,
        case.a.mailbox
    );
    let key = raw.strip_prefix("raw-").ok_or("invalid sent fixture")?;
    let (status, recipients) = delivery(case, &format!("<{key}@trace.test>"), id, queue)?;
    Ok(Reply::json(
        200,
        json!({"direction":"outbound","auth":{},"raw":{"url":url,"sizeBytes":0},
        "overallStatus":status,"recipients":recipients}),
    ))
}

// Recipients are ordered by the severity of their current state. A missing
// history for a terminal queue is distinct from a recipient still waiting.
fn delivery(
    case: &Case<'_>,
    message: &str,
    pk: i64,
    user_queue: Option<&Value>,
) -> Result<(&'static str, Vec<Value>), BoxError> {
    let (overall, expected): (&str, &[(&str, &str)]) = match message {
        "<out1@trace.test>" => (
            "delivered",
            &[("r2", "bounced"), ("r3", "queued"), ("r1", "delivered")],
        ),
        "<out2@trace.test>" => ("queued", &[("p1", "queued")]),
        "<out3@trace.test>" => ("delivered", &[]),
        "<out4@trace.test>" => ("deferred", &[("u2", "deferred"), ("u1", "delivered")]),
        "<out5@trace.test>" => (
            "deferred",
            &[("d1", "deferred"), ("d2", "deferred"), ("d3", "queued")],
        ),
        "<out6@trace.test>" => ("bounced", &[("b1", "bounced")]),
        "<out7@trace.test>" => match copy_case(case.label) {
            None => ("queued", &[]),
            Some("delivered") => ("delivered", &[("copy", "delivered"); 2]),
            Some("sending") => ("sending", &[("copy", "queued"), ("copy", "delivered")]),
            Some("pending") => ("queued", &[("copy", "queued"); 2]),
            Some("deferred" | "deferred-ack-last") => ("deferred", &[("copy", "deferred"); 2]),
            Some("retry") => ("queued", &[("copy", "deferred"); 2]),
            Some("bounce" | "bounce-ack-last") => ("bounced", &[("copy", "bounced")]),
            Some("hold" | "recovered" | "reset" | "bare") => {
                ("uncertain", &[("copy", "uncertain"); 2])
            }
            Some("ordinary" | "near-miss") => ("deferred", &[("copy", "deferred")]),
            _ => return Err("unexpected recipient detail for copy fixture".into()),
        },
        "<out8@trace.test>" => ("sending", &[("s2", "queued"), ("s1", "delivered")]),
        "<dup@trace.test>" => ("queued", &[("new1", "queued"), ("new2", "queued")]),
        _ => return Err("unrecognized delivery fixture".into()),
    };
    let mut recipients: Vec<Value> = vec![];
    for &(local, status) in expected {
        let email = format!("{local}@ext.test");
        let first = !recipients.iter().any(|r| r["email"] == email);
        let carries_history = if copy_case(case.label) == Some("sending") {
            status == "delivered"
        } else {
            first
        };
        let mut attempts = vec![];
        for row in rows(&case.before["attempts"])?
            .iter()
            .filter(|a| carries_history && a["message_pk"] == pk && a["recipient_email"] == email)
        {
            attempts.push(json!({
                "n":row["attempt_number"],"at":utc(&row["attempted_at"])?,"mxHost":row["mx_host"],
                "smtpCode":row["smtp_code"],"smtpText":row["smtp_text"],"outcome":row["outcome"],"tls":row["tls"]
            }));
        }
        // The last 250 belongs to the accepted copy that left the queue.
        let latest = if matches!(
            copy_case(case.label),
            Some("bounce-ack-last" | "deferred-ack-last")
        ) {
            &Value::Null
        } else {
            attempts.last().unwrap_or(&Value::Null)
        };
        let delivered = match (status, user_queue) {
            ("delivered", Some(q)) if !q["delivered_at"].is_null() => {
                json!(utc(&q["delivered_at"])?)
            }
            ("delivered", _) => latest["at"].clone(),
            _ => Value::Null,
        };
        let next = match (status, user_queue) {
            ("deferred", Some(q)) => json!(utc(&q["next_attempt_at"])?),
            _ => Value::Null,
        };
        recipients.push(
            json!({"email":email,"status":status,"mxHost":latest["mxHost"],
            "deliveredAt":delivered,"nextAttemptAt":next,"lastSmtpCode":latest["smtpCode"],
            "lastSmtpText":latest["smtpText"],"attempts":attempts}),
        );
    }
    Ok((overall, recipients))
}

/// The fixtures below describe the hops from origin to destination, with
/// explicit UTC instants and delays independent of the production parser.
fn hop(
    index: usize,
    from: &str,
    by: &str,
    date: &str,
    timestamp: Option<&str>,
    delay: Option<i64>,
) -> Value {
    let line = received(from, by, date);
    let text = line
        .trim_end()
        .strip_prefix("Received: ")
        .expect("fixture line");
    json!({"index":index,"fromHost":from,"byHost":by,"withProtocol":"ESMTPS","ip":"203.0.113.5",
        "rdns":format!("mx.{from}"),"timestamp":timestamp,"delayMs":delay,"tlsActive":true,
        "isOurInfra":by=="mail.test","parseOk":true,"rawLine":text})
}

fn inbound(label: &str) -> Result<Reply, BoxError> {
    let day = "Mon, 02 Oct 2026 10:00:00 +0000";
    let ten = "2026-10-02T10:00:00Z";
    let mut total = None;
    let mut slowest = None;
    let hops: Vec<Value> = match label {
        "other" | "missing" | "negative-id" => return Ok(Reply::problem(404, "email not found")),
        "bad-id" | "float-id" | "huge-id" => return Ok(Reply::problem(400, "invalid email ID")),
        "inbound-no-listener"
        | "plus-id"
        | "inbound-non200"
        | "inbound-server-error"
        | "inbound-empty"
        | "inbound-no-received"
        | "inbound-hostile"
        | "inbound-space-start"
        | "inbound-invalid-utf8"
        | "inbound-year-overflow" => Vec::new(),
        "inbound-big" => vec![hop(0, "first.example", "mail.test", day, Some(ten), None)],
        "inbound-folded" => vec![
            json!({"index":0,"fromHost":"a.example","byHost":"mailserver","withProtocol":"ESMTP",
            "ip":"10.0.0.1","rdns":"x.example","timestamp":ten,"delayMs":null,"tlsActive":false,
            "isOurInfra":true,"parseOk":true,"rawLine":format!("from a.example (x.example [10.0.0.1]) by mailserver with ESMTP id 7; {day}")}),
        ],
        "inbound-body-non-utf8" => vec![
            json!({"index":0,"fromHost":"a.example","byHost":"mailserver","withProtocol":"SMTP",
            "timestamp":ten,"delayMs":null,"tlsActive":false,"isOurInfra":true,"parseOk":true,
            "rawLine":format!("from a.example by mailserver with SMTP; {day}")}),
        ],
        "inbound-long-line" => vec![
            json!({"index":0,"fromHost":"a".repeat(253),"timestamp":null,
            "delayMs":null,"tlsActive":false,"isOurInfra":false,"parseOk":true,
            "rawLine":format!("from {}","a".repeat(4096-5))}),
        ],
        "inbound-dates" => {
            total = Some(10_000);
            slowest = Some(4);
            vec![
                hop(
                    0,
                    "h5.example",
                    "h4.example",
                    "Mon, 02 Oct 2026 10:00:00.5 -0700 (PDT)",
                    Some("2026-10-02T17:00:00.5Z"),
                    None,
                ),
                hop(
                    1,
                    "h4.example",
                    "h3.example",
                    "2 Oct 26 10:00 EST",
                    Some(ten),
                    Some(-25_200_500),
                ),
                hop(2, "h3.example", "h2.example", "garbage", None, None),
                hop(
                    3,
                    "h2.example",
                    "h1.example",
                    "Mon, 02 Oct 2026 09:59:50 +0000",
                    Some("2026-10-02T09:59:50Z"),
                    None,
                ),
                hop(4, "h1.example", "mail.test", day, Some(ten), Some(10_000)),
            ]
        }
        "inbound-many" => {
            // Only the first 100 header lines are retained. Their times go
            // back a minute per hop except for the rollover from :00 to :59.
            total = Some(3_540_000);
            slowest = Some(40);
            (0..100)
                .map(|i| {
                    let n = 99 - i;
                    let minute = n % 60;
                    let delay = match i {
                        0 => None,
                        40 => Some(3_540_000),
                        _ => Some(-60_000),
                    };
                    hop(
                        i,
                        &format!("h{n}.example"),
                        "mail.test",
                        &format!("Mon, 02 Oct 2026 10:{minute:02}:00 +0000"),
                        Some(&format!("2026-10-02T10:{minute:02}:00Z")),
                        delay,
                    )
                })
                .collect()
        }
        "inbound-success" | "inbound-cookie" | "inbound-subject" | "inbound-nosubject"
        | "inbound-redirect" => {
            total = Some(3_603_000);
            slowest = Some(1);
            vec![
                hop(
                    0,
                    "origin.example",
                    "relay.example",
                    "Mon, 02 Oct 2026 10:00:00 +0100",
                    Some("2026-10-02T09:00:00Z"),
                    None,
                ),
                hop(
                    1,
                    "relay.example",
                    "edge.test",
                    "Mon, 02 Oct 2026 10:00:02 +0000",
                    Some("2026-10-02T10:00:02Z"),
                    Some(3_602_000),
                ),
                hop(
                    2,
                    "edge.test",
                    "mail.test",
                    "Mon, 02 Oct 2026 10:00:03 +0000",
                    Some("2026-10-02T10:00:03Z"),
                    Some(1000),
                ),
            ]
        }
        _ => return Err(format!("unknown inbound fixture {label}").into()),
    };
    let mut result = json!({"direction":"inbound","hopCount":hops.len(),"totalTransitMs":total,
        "slowestHopIndex":slowest,"hops":hops});
    if label == "inbound-many" {
        result["truncated"] = json!(true);
    }
    Ok(Reply::json(200, result))
}
