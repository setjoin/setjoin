//! A08 (#979) exercises the mail, task and reminder reducers together.
//! Requires psql and a privileged disposable TEST_DB_DSN with V020 or later.
//! Each case rolls back its fixtures and all work produced by the reminder scan.

use serde_json::{json, Value};
use setjoin_contracts::rfc3339::parse_strict;
use setjoin_pg::rls_preflight::{dsn_username, extract_dsn_password, percent_decode};
use std::io::Write;
use std::process::{Command, Stdio};

// Keep the disposable lane's single-host connection URI out of argv and diagnostics.
fn database(uri: &str) -> Option<Command> {
    let uri_body = uri
        .strip_prefix("postgresql://")
        .or_else(|| uri.strip_prefix("postgres://"))?;
    let (location, query) = uri_body.split_once('?').unwrap_or((uri_body, ""));
    let (authority, name) = location.split_once('/')?;
    let endpoint = authority.rsplit('@').next()?;
    let (host, port) = if let Some(ip) = endpoint.strip_prefix('[') {
        let (host, suffix) = ip.split_once(']')?;
        let port = match suffix {
            "" => "5432",
            _ => suffix.strip_prefix(':')?,
        };
        (host, port)
    } else {
        endpoint.split_once(':').unwrap_or((endpoint, "5432"))
    };
    let host = percent_decode(host);
    if host.is_empty() || host.contains(',') || name.is_empty() || name.contains('/') {
        return None;
    }
    let mut cmd = Command::new("psql");
    cmd.args(["-X", "-qAtw", "-v", "ON_ERROR_STOP=1", "-f", "-"])
        .env_remove("TEST_DB_DSN")
        .env_remove("PGSERVICE")
        .env_remove("PGHOSTADDR")
        .env_remove("PGOPTIONS")
        .env("PGHOST", host)
        .env("PGPORT", port.parse::<u16>().ok()?.to_string())
        .env("PGDATABASE", percent_decode(name))
        .env("PGCONNECT_TIMEOUT", "15");
    if let Some(user) = dsn_username(uri) {
        cmd.env("PGUSER", user);
    }
    if let Some(value) = extract_dsn_password(uri) {
        cmd.env("PGPASSWORD", value);
    }
    for option in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = option.split_once('=')?;
        let variable = match key {
            "user" | "password" => continue,
            "sslmode" => "PGSSLMODE",
            "sslrootcert" => "PGSSLROOTCERT",
            "connect_timeout" => "PGCONNECT_TIMEOUT",
            "application_name" => "PGAPPNAME",
            _ => return None,
        };
        cmd.env(variable, percent_decode(value));
    }
    Some(cmd)
}

// now() is constant throughout the transaction. Use the exact received instant
// from Email/get as the partition key for Task/set.
const MAIL: &str = r#"
BEGIN;
SET LOCAL statement_timeout = '30s';
SET LOCAL TIME ZONE 'UTC';
SELECT mk_account('a08') AS mb \gset
INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr,
                      size_bytes, thread_id, raw_ref, received_at, is_read)
VALUES (:mb, get_tag_id('Inbox', :mb), '<source@a08.test>', 'Private subject',
        'sender@a08.test', 100, 'thread-a08', 'raw-a08', now(), true)
RETURNING id AS mid \gset
SELECT tag_message(:mid, now(), 'Inbox', :mb, 'deliver', true) AS tagged \gset
SELECT jmap_email_get(:mb, ARRAY[:mid::bigint], ARRAY['receivedAt','keywords'])
    #> '{list,0}' AS mail \gset
SELECT jsonb_build_object('follow', jsonb_build_object(
    'title', 'Review proposal', 'linkedMessageId', :'mail'::jsonb->>'id',
    'linkedMessageReceivedAt', :'mail'::jsonb->>'receivedAt',
    'dueAt', now() + interval '1 hour', 'reminderAt', now() - interval '1 minute'
)) AS request \gset
SELECT 'source', :'mail'::jsonb;
SELECT 'input', :'request'::jsonb->'follow';
"#;

fn exercise(steps: &str) -> Value {
    let uri = std::env::var("TEST_DB_DSN").expect("disposable test database required");
    let mut child = database(uri.trim())
        .expect("expected a single-host PostgreSQL test URI")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start psql");
    let mut input = child.stdin.take().expect("psql input");
    let write = writeln!(input, "{MAIL}\n{steps}\nROLLBACK;");
    drop(input);
    let output = child.wait_with_output().expect("finish psql");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "A08 failed at {}",
        stderr
            .lines()
            .find(|line| line.starts_with("psql:<stdin>:"))
            .unwrap_or("database connection or setup")
    );
    write.expect("send complete fixture");
    let mut rows = json!({});
    for line in std::str::from_utf8(&output.stdout).expect("UTF-8").lines() {
        let (step, data) = line.split_once('|').expect("named reducer response");
        assert!(rows.get(step).is_none(), "duplicate observation {step}");
        rows[step] = serde_json::from_str(data).expect("JSON reducer response");
    }
    rows
}

fn state(response: &Value, key: &str) -> u64 {
    response[key].as_str().unwrap().parse().unwrap()
}

#[test]
fn create_requires_the_live_mailbox_and_exact_received_instant() {
    let r = exercise(
        r#"
SELECT mk_account('a08other') AS other \gset
SELECT 'foreign', jmap_task_set_create(:other, :'request'::jsonb);
SELECT 'missing', jmap_task_set_create(:mb, :'request'::jsonb #- '{follow,linkedMessageReceivedAt}');
SELECT 'stale', jmap_task_set_create(:mb, jsonb_set(:'request'::jsonb,
    '{follow,linkedMessageReceivedAt}', to_jsonb(now() + interval '1 microsecond')));
SELECT jmap_task_set_create(:mb, :'request'::jsonb) AS made \gset
SELECT 'made', :'made'::jsonb;
SELECT 'retry', jmap_task_set_create(:mb, :'request'::jsonb);
SELECT 'own', jmap_task_get(:mb);
SELECT 'delta', jmap_task_changes(:mb, :'made'::jsonb->>'oldState');
SELECT 'hidden', jmap_task_get(:other, ARRAY[(:'made'::jsonb #>> '{created,follow,id}')::bigint]);
"#,
    );
    for (step, reason) in [
        ("foreign", "notFound"),
        ("missing", "notFound"),
        ("stale", "notFound"),
        ("retry", "alreadyExists"),
    ] {
        assert_eq!(r[step]["notCreated"]["follow"]["type"], reason, "{step}");
        assert_eq!(r[step]["created"], json!({}));
        assert_eq!(state(&r[step], "newState"), state(&r[step], "oldState"));
    }
    let id = r["made"]["created"]["follow"]["id"].as_str().unwrap();
    assert!(state(&r["made"], "newState") > state(&r["made"], "oldState"));
    assert_eq!(r["own"]["state"], r["made"]["newState"]);
    assert_eq!(r["delta"]["newState"], r["own"]["state"]);
    assert_eq!(r["delta"]["created"], json!([id.parse::<i64>().unwrap()]));
    assert_eq!(r["own"]["list"].as_array().unwrap().len(), 1);
    let task = &r["own"]["list"][0];
    assert_eq!(task["id"], id);
    assert_eq!(task["status"], "needs-action");
    assert_eq!(task["title"], "Review proposal");
    assert_eq!(task["linkedMessageId"], r["source"]["id"].as_str().unwrap());
    assert_eq!(task["linkedMessageReceivedAt"], r["source"]["receivedAt"]);
    for key in ["linkedMessageReceivedAt", "dueAt", "reminderAt"] {
        assert!(parse_strict(task[key].as_str().unwrap()).is_some());
        assert_eq!(task[key], r["input"][key]);
    }
    assert!(task.get("sourceDedupKey").is_none());
    assert!(task.get("source_dedup_key").is_none());
    assert_eq!(r["hidden"]["list"], json!([]));
    assert_eq!(r["hidden"]["notFound"], json!([id]));
}

#[test]
fn snoozing_past_the_deadline_keeps_one_wakeup_until_completion() {
    let r = exercise(
        r#"
SELECT jmap_task_set_create(:mb, :'request'::jsonb) #>> '{created,follow,id}' AS tid \gset
SELECT count(*) AS scanned FROM scan_due_reminders() \gset
SELECT 'delivery', scheduled_action_remind(a) FROM scheduled_actions a
WHERE mailbox_id = :mb AND action_kind = 'remind' AND payload->>'source_type' = 'task';
SELECT reminders_get(:mb, 1, ARRAY['task']) AS active \gset
SELECT 'active', :'active'::jsonb;
SELECT :'active'::jsonb #>> '{list,0,id}' AS rid \gset
SELECT 'snooze', reminder_snooze(:mb, :rid, now() + interval '2 hours', ARRAY['task']);
SELECT 'sleeping', reminders_get(:mb);
SELECT 'retry', reminder_snooze(:mb, :rid, now() + interval '2 hours', ARRAY['task']);
SELECT 'again', reminders_get(:mb);
SELECT 'wakeups', jsonb_agg(fire_at) FROM scheduled_actions
WHERE mailbox_id = :mb AND action_kind = 'remind' AND payload @> jsonb_build_object(
    'kind','snooze_wakeup','source_type','task','source_id',:tid,'reminder_id',:rid);
SELECT 'done', jmap_task_set_update(:mb,
    jsonb_build_object(:'tid', jsonb_build_object('status','completed')));
SELECT 'closed', jmap_task_get(:mb, ARRAY[:tid::bigint]);
SELECT 'pending', count(*) FROM scheduled_actions WHERE mailbox_id = :mb
    AND action_kind = 'remind' AND status IN ('pending','enqueued');
SELECT 'dismissed', to_jsonb(dismissed_at IS NOT NULL) FROM reminders
WHERE mailbox_id = :mb AND id = :rid AND source_type = 'task' AND source_id = :tid;
"#,
    );
    assert_eq!(r["delivery"]["note"], "fired");
    assert_eq!(r["snooze"]["snoozed"], true);
    assert_eq!(r["snooze"]["reminderId"], r["active"]["list"][0]["id"]);
    assert_eq!(r["sleeping"]["list"], json!([]));
    assert!(state(&r["sleeping"], "state") > state(&r["active"], "state"));
    assert_eq!(r["retry"], r["snooze"]);
    assert_eq!(r["again"], r["sleeping"]);
    assert_eq!(r["wakeups"], json!([r["snooze"]["until"]]));
    assert_eq!(r["done"]["notUpdated"], json!({}));
    assert_eq!(r["closed"]["list"][0]["status"], "completed");
    assert_eq!(r["closed"]["list"][0]["dueAt"], r["input"]["dueAt"]);
    assert_eq!(r["pending"], 0);
    assert_eq!(r["dismissed"], true);
}

#[test]
fn reminder_retries_and_task_completion_reconcile_with_the_mail_flag() {
    let r = exercise(
        r#"
SELECT 'arm', jmap_email_set_update(:mb, jsonb_build_object(:'mid', jsonb_build_object(
    'keywords/$flagged', true, 'flagDueAt', :'request'::jsonb #>> '{follow,dueAt}',
    'flagReminderAt', :'request'::jsonb #>> '{follow,reminderAt}')));
SELECT jmap_task_set_create(:mb, :'request'::jsonb) #>> '{created,follow,id}' AS tid \gset
SELECT 'open', jmap_task_get(:mb, ARRAY[:tid::bigint]);
SELECT 'before', reminders_get(:mb);
SELECT count(*) AS scanned FROM scan_due_reminders() \gset
SELECT count(*) AS rescanned FROM scan_due_reminders() \gset
SELECT 'queue', jsonb_agg(payload ORDER BY payload->>'source_type')
FROM scheduled_actions WHERE mailbox_id = :mb AND action_kind = 'remind';
SELECT 'fire', jsonb_agg(scheduled_action_remind(a)->>'note')
FROM scheduled_actions a WHERE mailbox_id = :mb AND action_kind = 'remind';
SELECT 'active', reminders_get(:mb);
SELECT 'retry', jsonb_agg(scheduled_action_remind(a)->>'note')
FROM scheduled_actions a WHERE mailbox_id = :mb AND action_kind = 'remind';
SELECT 'again', reminders_get(:mb);

-- Attach an independently created task to the same mail before completing the first.
SELECT jmap_task_set_create(:mb, '{"other":{"title":"Check budget"}}')
    #>> '{created,other,id}' AS second \gset
SELECT 'link', jmap_task_set_update(:mb, jsonb_build_object(:'second',
    (:'request'::jsonb->'follow') - 'title' - 'reminderAt'));
SELECT 'done', jmap_task_set_update(:mb,
    jsonb_build_object(:'tid', jsonb_build_object('status','completed')));
SELECT 'completed', jmap_task_get(:mb, ARRAY[:tid::bigint]);
SELECT jmap_email_get(:mb, ARRAY[:mid::bigint],
    ARRAY['keywords','flagDueAt','flagReminderAt']) AS kept \gset
SELECT 'kept', :'kept'::jsonb;
SELECT 'remaining', reminders_get(:mb);
SELECT 'cancel', jmap_task_set_update(:mb,
    jsonb_build_object(:'second', jsonb_build_object('status','cancelled')));
SELECT 'closed', jmap_task_get(:mb, ARRAY[:second::bigint]);
SELECT 'cleared', jmap_email_get(:mb, ARRAY[:mid::bigint],
    ARRAY['keywords','flagDueAt','flagReminderAt']);
SELECT 'delta', jmap_email_changes(:mb, :'kept'::jsonb->>'state');
SELECT 'after', reminders_get(:mb);
SELECT 'pending', count(*) FROM scheduled_actions WHERE mailbox_id = :mb
    AND action_kind = 'remind' AND status IN ('pending','enqueued');
"#,
    );
    let mid = r["source"]["id"].as_str().unwrap();
    let tid = r["open"]["list"][0]["id"].as_str().unwrap();
    assert_eq!(r["source"]["keywords"]["$flagged"], false);
    assert_eq!(r["arm"]["updated"].get(mid), Some(&Value::Null));
    assert!(state(&r["arm"], "newState") > state(&r["arm"], "oldState"));
    assert_eq!(r["before"]["list"], json!([]));
    assert_eq!(r["queue"].as_array().unwrap().len(), 2);
    for (i, kind, id) in [(0, "flag", mid), (1, "task", tid)] {
        let payload = &r["queue"][i];
        assert_eq!(payload["source_type"], kind);
        assert_eq!(payload["source_id"], id.parse::<i64>().unwrap());
        assert_eq!(payload["fire_at"], r["input"]["reminderAt"]);
    }
    assert!(r["queue"][0].get("title").is_none());
    assert!(r["queue"][0].get("body").is_none());
    assert_eq!(r["fire"], json!(["fired", "fired"]));
    assert_eq!(r["retry"], json!(["already fired", "already fired"]));
    assert_eq!(r["active"], r["again"]);
    assert!(state(&r["active"], "state") > state(&r["before"], "state"));
    let active = r["active"]["list"].as_array().unwrap();
    assert_eq!(active.len(), 2);
    let task = active.iter().find(|v| v["sourceType"] == "task").unwrap();
    let flag = active.iter().find(|v| v["sourceType"] == "flag").unwrap();
    assert_eq!(task["sourceId"], tid);
    assert_eq!(task["title"], "Review proposal");
    assert_eq!(flag["sourceId"], mid);
    assert_eq!(flag["title"], "Private subject");

    for step in ["link", "done", "cancel"] {
        assert_eq!(r[step]["notUpdated"], json!({}), "{step}");
        assert!(state(&r[step], "newState") > state(&r[step], "oldState"));
    }
    let completed = &r["completed"]["list"][0];
    assert_eq!(completed["status"], "completed");
    assert!(parse_strict(completed["completedAt"].as_str().unwrap()).is_some());
    assert_eq!(completed["dueAt"], r["input"]["dueAt"]);
    assert!(state(&r["remaining"], "state") > state(&r["active"], "state"));
    assert_eq!(r["remaining"]["list"], json!([flag]));
    let kept = &r["kept"]["list"][0];
    assert_eq!(kept["keywords"]["$flagged"], true);
    assert_eq!(kept["flagDueAt"], r["input"]["dueAt"]);
    assert_eq!(kept["flagReminderAt"], r["input"]["reminderAt"]);

    assert_eq!(r["closed"]["list"][0]["status"], "cancelled");
    let cleared = &r["cleared"]["list"][0];
    assert_eq!(cleared["id"], mid);
    assert_eq!(cleared["keywords"]["$seen"], true);
    assert_eq!(cleared["keywords"]["$flagged"], false);
    for key in ["flagDueAt", "flagReminderAt"] {
        assert_eq!(cleared.get(key), Some(&Value::Null));
    }
    assert!(state(&r["cleared"], "state") > state(&r["kept"], "state"));
    assert_eq!(r["delta"]["newState"], r["cleared"]["state"]);
    assert_eq!(r["delta"]["updated"], json!([mid.parse::<i64>().unwrap()]));
    assert!(state(&r["after"], "state") > state(&r["remaining"], "state"));
    assert_eq!(r["after"]["list"], json!([]));
    assert_eq!(r["pending"], 0);
}
