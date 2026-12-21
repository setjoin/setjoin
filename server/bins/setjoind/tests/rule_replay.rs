//! #766. Real login, live personal drafts and durable narrowed programs.
use crate::{
    host_fixture as common,
    rules_session::{connect, finish_rule_case, start_server, Session},
};
use futures_util::FutureExt;
use reqwest::Method;
use serde_json::{json, Value};
use setjoin_conformance::fixture::{self, Account};
use setjoin_contracts::ids::{MailboxId, MessageId};
use setjoin_edge_contract::{ProblemDetails, RuleProtectionReason, RuleReplayResult};
use setjoin_rules::hygiene::{triage, Dismissals, ManualEvent, Message, Organization, Replay};
use std::panic::AssertUnwindSafe;
use std::time::{Duration, Instant, SystemTime};
use tokio_postgres::{Client, Row};

const PREVIEW: &str = "/api/settings/rules/replay";

impl Session {
    async fn rules(&self, method: Method, path: &str, body: &Value, status: u16) -> Value {
        let request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .header("sec-fetch-site", "same-origin");
        let request = if body.is_null() {
            request
        } else {
            request
                .header("content-type", "application/json")
                .body(body.to_string())
        };
        let reply = request.send().await.unwrap();
        let actual = reply.status().as_u16();
        let mime = reply
            .headers()
            .get("content-type")
            .map(|h| h.to_str().unwrap().to_owned());
        let text = reply.text().await.unwrap();
        assert!(
            !text.contains("private-"),
            "raw message or program text returned by {path}"
        );
        assert_eq!(actual, status, "{path}: {text}");
        if status == 204 {
            assert!(text.is_empty());
            return Value::Null;
        }
        if status >= 400 {
            assert!(mime.unwrap().starts_with("application/problem+json"));
            let problem: ProblemDetails = serde_json::from_str(&text).unwrap();
            assert_eq!(problem.status, i32::from(status));
            assert!(!text.contains("matchCount"));
        } else {
            assert!(mime.unwrap().starts_with("application/json"));
        }
        serde_json::from_str(&text).unwrap()
    }

    async fn preview(&self, draft: &Value) -> Value {
        let body = self.rules(Method::POST, PREVIEW, draft, 200).await;
        let typed: RuleReplayResult = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(typed).unwrap(), body);
        body
    }
}

async fn seed(db: &Client, a: &Account, name: &str) -> String {
    assert_ne!(a.user, a.mailbox);
    let email: String = db
        .query_one("SELECT email FROM mailboxes WHERE id=$1", &[&a.mailbox])
        .await
        .unwrap()
        .get(0);
    db.execute(
        "UPDATE messages SET subject=$3, body_text='private-body',
            from_addr='order@example.test', is_flagged=true, thread_id='replay-766'
        WHERE mailbox_id=$1 AND id=$2",
        &[&a.mailbox, &a.two_labels, &name],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE messages SET subject='Reminder', body_text='private-body',
            from_addr='team@example.test', thread_id='reminder-766'
        WHERE mailbox_id=$1 AND id=$2",
        &[&a.mailbox, &a.inbox_only],
    )
    .await
    .unwrap();
    email
}

async fn assert_scoped(app_dsn: &str, owner: &Account, other: &Account) {
    let mut app = connect(app_dsn).await;
    let tx = app
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .unwrap();
    tx.query_one(
        "SELECT set_config('app.current_mailbox_id',$1,true),
                         set_config('app.current_user_id',$2,true)",
        &[&owner.mailbox.to_string(), &owner.user.to_string()],
    )
    .await
    .unwrap();
    let row = tx
        .query_one(
            "SELECT current_user='setjoin_app', relforcerowsecurity,
        (SELECT count(*) FROM public.messages WHERE mailbox_id=$1),
        public.rule_personal_replay($2, '[]', '[]')->>'totalScanned'
        FROM pg_catalog.pg_class WHERE oid='public.messages'::regclass",
            &[&other.mailbox, &owner.mailbox],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0) && row.get::<_, bool>(1));
    assert_eq!(row.get::<_, i64>(2), 0);
    assert_eq!(row.get::<_, String>(3), "2");
    let err = tx
        .query_one(
            "SELECT public.rule_personal_replay($1,'[]','[]')",
            &[&other.mailbox],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code().unwrap().code(), "42501");
    tx.rollback().await.unwrap();
}

async fn counts(db: &Client, a: &Account) -> String {
    db.query_one(
        "SELECT jsonb_build_array(
        (SELECT count(*) FROM public.rules WHERE mailbox_id=$1),
        (SELECT count(*) FROM public.rule_applications WHERE mailbox_id=$1),
        (SELECT count(*) FROM public.mailbox_audit_log WHERE mailbox_id=$1),
        (SELECT count(*) FROM public.message_trace WHERE details->>'mailbox_id'=($1::bigint)::text),
        (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM public.messages m WHERE mailbox_id=$1)
    )::text",
        &[&a.mailbox],
    )
    .await
    .unwrap()
    .get(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn personal_rule_drafts_are_scoped_read_only_and_narrowable() {
    let dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let db = connect(&dsn).await;
    let a = fixture::account(&db, "replay766-owner").await.unwrap();
    let b = fixture::account(&db, "replay766-other").await.unwrap();
    let password = "PreviewLogin766!";
    let email = seed(&db, &a, "Order").await;
    let other = seed(&db, &b, "Order from neighbor").await;
    assert_eq!(common::seed_test_user(&dsn, &email, password).await, a.user);
    assert_eq!(common::seed_test_user(&dsn, &other, password).await, b.user);
    db.execute(
        "INSERT INTO public.user_sender_list(user_id,sender,list_type)
        VALUES ($1,'Order@example.test','safe')",
        &[&a.user],
    )
    .await
    .unwrap();
    db.execute("INSERT INTO public.rule_applications(mailbox_id,message_id,received_at,
           rule_id,rescued_at,rescue_kind,sender_hash)
        SELECT mailbox_id,id,received_at,42,now(),'inbox',public.rule_sender_hash(mailbox_id,from_addr)
        FROM public.messages WHERE mailbox_id=$1 AND id=$2", &[&a.mailbox,&a.two_labels]).await.unwrap();
    db.execute(
        "UPDATE public.messages SET is_answered=true WHERE mailbox_id=$1 AND id=$2",
        &[&a.mailbox, &a.two_labels],
    )
    .await
    .unwrap();
    assert_scoped(&app_dsn, &a, &b).await;
    let tmp = tempfile::tempdir().unwrap();
    let (mut child, addr) = start_server(tmp.path(), &app_dsn, Some(5000));
    let owner = Session::login(addr, &email, password).await;
    let neighbor = Session::login(addr, &other, password).await;

    let before = counts(&db, &a).await;
    let state = fixture::snapshot(&db, a.mailbox).await.unwrap();
    let conditions = json!({"operator":"OR","conditions":[
        {"field":"subject","op":"starts_with","value":"Order"},
        {"operator":"AND","conditions":[
            {"field":"subject","op":"equals","value":"Reminder"},
            {"field":"body","op":"contains","value":"body"}
        ]}
    ]});
    let mut draft = json!({"conditions": conditions, "actions":[{"type":"archive"}]});
    let base = owner.preview(&draft).await;
    assert_eq!(base["totalScanned"], 2);
    assert_eq!(base["matchCount"], 2);
    assert_eq!(base["hurtCount"], 1);
    assert_eq!(base["hurtMatches"][0]["messageId"], a.two_labels);
    assert_eq!(
        base["hurtMatches"][0]["reasons"],
        json!(["replied", "marked", "trusted", "rescued"])
    );
    let independent = neighbor.preview(&draft).await;
    assert_eq!(independent["totalScanned"], 2);
    assert_eq!(independent["hurtMatches"][0]["messageId"], b.two_labels);
    assert_eq!(independent["hurtMatches"][0]["reasons"], json!(["marked"]));
    assert!(!base.to_string().contains("neighbor"));

    for key in ["userId", "mailboxId", "messageId", "trusted", "protected"] {
        let mut forged = draft.clone();
        forged[key] = json!(b.mailbox);
        owner.rules(Method::POST, PREVIEW, &forged, 400).await;
    }
    for condition in [
        json!({"field":"protected","op":"is_true","value":false}),
        json!({"field":"body","op":"matches_regex","value":"[private-pattern"}),
        json!({"field":"body","op":"equals","value":"x".repeat(16<<10)}),
        json!(vec![json!({"field":"protected","op":"is_true"}); 21]),
    ] {
        let invalid = json!({"conditions":condition,"actions":draft["actions"]});
        owner.rules(Method::POST, PREVIEW, &invalid, 400).await;
    }
    owner
        .rules(
            Method::POST,
            PREVIEW,
            &json!({"conditions":[],"actions":"x".repeat(64<<10)}),
            413,
        )
        .await;

    db.batch_execute("BEGIN; LOCK TABLE public.rule_applications IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let start = Instant::now();
    owner.rules(Method::POST, PREVIEW, &draft, 503).await;
    assert!(
        start.elapsed() < Duration::from_millis(3500),
        "the pool deadline is five seconds"
    );
    db.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(owner.preview(&draft).await, base);

    let narrowed = json!([conditions, base["suggestedException"]]);
    draft["conditions"] = narrowed.clone();
    let preview = owner.preview(&draft).await;
    assert_eq!(preview["matchCount"], 1);
    assert_eq!(preview["sampleMatches"][0]["messageId"], a.inbox_only);
    assert_eq!(preview["hurtCount"], 0);
    assert_eq!(preview["suggestedException"], Value::Null);
    assert_eq!(
        counts(&db, &a).await,
        before,
        "preview changed mailbox data"
    );
    assert_eq!(fixture::snapshot(&db, a.mailbox).await.unwrap(), state);

    draft["name"] = json!("Narrowed");
    let created = owner
        .rules(Method::POST, "/api/settings/rules", &draft, 201)
        .await;
    let rules = owner
        .rules(Method::GET, "/api/settings/rules-list", &Value::Null, 200)
        .await;
    let saved = rules
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == created["id"])
        .unwrap();
    assert_eq!(saved["conditions"], narrowed);
    let edited = json!({"conditions": saved["conditions"],"actions":[{"type":"delete"}]});
    assert_eq!(owner.preview(&edited).await, preview);

    child.send_sigterm();
    assert!(child.wait_exit(Duration::from_secs(15)).unwrap().success());
    assert!(!child.read_stderr().contains("private-"));
    assert!(!child.read_stdout().contains("private-"));
    fixture::remove(&db, &a).await.unwrap();
    fixture::remove(&db, &b).await.unwrap();
}

#[tokio::test]
async fn header_candidates_match_saved_delivery_on_the_same_messages() {
    let dsn = common::test_db_dsn();
    let db = connect(&dsn).await;
    let worker = connect(&common::worker_db_dsn()).await;
    let tmp = tempfile::tempdir().unwrap();
    let mut child = None;
    let a = fixture::account(&db, "headers846").await.unwrap();
    let exercise = AssertUnwindSafe(exercise_headers(
        &db,
        &worker,
        &a,
        &dsn,
        tmp.path(),
        &mut child,
    ))
    .catch_unwind()
    .await;
    finish_rule_case(exercise, child, &db, &[&a], None).await;
}

async fn exercise_headers(
    db: &Client,
    worker: &Client,
    a: &Account,
    owner_database: &str,
    directory: &std::path::Path,
    child: &mut Option<common::OwnedChild>,
) {
    let email: String = db
        .query_one(
            "SELECT email FROM mailboxes WHERE id=$1 AND user_id=$2",
            &[&a.mailbox, &a.user],
        )
        .await
        .unwrap()
        .get(0);
    let password = "HeaderPreview846!";
    assert_eq!(
        common::seed_test_user(owner_database, &email, password).await,
        a.user
    );
    let (server, addr) = start_server(directory, &common::app_db_dsn(), None);
    *child = Some(server);
    let owner = Session::login(addr, &email, password).await;

    let list = json!({
        "conditions": [{"field": "list_id", "op": "equals", "value": "news.example"}],
        "actions": [{"type": "flag"}]
    });
    let recipient = json!({
        "conditions": [{"field": "to_or_cc", "op": "equals", "value": email}],
        "actions": [{"type": "mark_read"}]
    });
    for (name, draft) in [("List", &list), ("Recipient", &recipient)] {
        let mut rule = draft.clone();
        rule["name"] = json!(name);
        rule["enabled"] = json!(true);
        owner
            .rules(Method::POST, "/api/settings/rules", &rule, 201)
            .await;
    }

    // The envelope recipient appears second in the matching To and Cc lists.
    let target = json!({"email": email.to_uppercase()});
    let visible = json!([{"email": "first@example.test"}, target]).to_string();
    let hidden = json!([target]).to_string();
    let display = json!([{"name": email, "email": "other@example.test"}]).to_string();
    let mut ids = Vec::new();
    for (label, header, to, cc, bcc) in [
        ("bare", "news.example", visible.as_str(), "[]", "[]"),
        ("envelope", "News <NEWS.Example>", "[]", "[]", "[]"),
        ("cc", "other.example", "[]", visible.as_str(), "[]"),
        ("bcc", "other.example", "[]", "[]", hidden.as_str()),
        ("display", "other.example", display.as_str(), "[]", "[]"),
    ] {
        let id: i64 = worker
            .query_one(
                "SELECT public.deliver('raw-header', $1, 'news@example.test', 'News', $2,
                    $3::text::jsonb, $4::text::jsonb, $5::text::jsonb, $6, NULL, NULL,
                    'private-body', NULL, 100, FALSE, now(), 'pass', 'pass', 'pass',
                    0.0, NULL, p_list_id => $7)",
                &[
                    &format!("<{label}-{}@headers.test>", a.mailbox),
                    &email,
                    &to,
                    &cc,
                    &bcc,
                    &label,
                    &header,
                ],
            )
            .await
            .unwrap()
            .get(0);
        ids.push(id);
    }
    let effects = db
        .query_one(
            r#"SELECT array_agg(id ORDER BY id) FILTER (WHERE is_flagged),
                    array_agg(id ORDER BY id) FILTER (WHERE is_read),
                    array_agg(id ORDER BY id), array_agg(received_at ORDER BY id),
                    array_agg(list_id ORDER BY id), array_agg(from_addr ORDER BY id),
                    array_agg(to_char(received_at AT TIME ZONE 'UTC',
                        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') ORDER BY id),
                    statement_timestamp()
             FROM public.messages WHERE mailbox_id=$1 AND id=ANY($2)"#,
            &[&a.mailbox, &ids],
        )
        .await
        .unwrap();
    let before = counts(db, a).await;
    for (draft, saved, expected) in [
        (&list, effects.get::<_, Vec<i64>>(0), [ids[0], ids[1]]),
        (&recipient, effects.get::<_, Vec<i64>>(1), [ids[0], ids[2]]),
    ] {
        assert_eq!(saved, expected);
        let preview = owner.preview(draft).await;
        assert_eq!(preview["matchCount"], 2);
        let mut matches: Vec<_> = preview["sampleMatches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["messageId"].as_i64().unwrap())
            .collect();
        matches.sort_unstable();
        assert_eq!(matches, saved);
    }
    assert_triage_previews(&owner, a, &ids, &effects).await;
    assert!(before == counts(db, a).await, "preview changed the mailbox");
}

// Only the manual Archive clicks are synthetic. The delivery identities and
// protection signals below come from the same five persisted messages as #846.
async fn assert_triage_previews(owner: &Session, account: &Account, ids: &[i64], effects: &Row) {
    let mailbox = MailboxId::new(account.mailbox).unwrap();
    assert!(account.user > 0 && account.user != account.mailbox);
    let delivered: Vec<i64> = effects.get(2);
    let received: Vec<SystemTime> = effects.get(3);
    let lists: Vec<String> = effects.get(4);
    let senders: Vec<String> = effects.get(5);
    let wire_times: Vec<String> = effects.get(6);
    let as_of: SystemTime = effects.get(7);
    assert_eq!(ids.len(), 5);
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(delivered == ids);
    assert_eq!(received.len(), 5);
    assert!(received.iter().all(|&at| at <= as_of));
    assert!(
        lists
            == [
                "news.example",
                "news.example",
                "other.example",
                "other.example",
                "other.example"
            ]
    );
    assert_eq!(senders.len(), 5);
    assert!(senders.iter().all(|s| s == "news@example.test"));
    assert_eq!(wire_times.len(), 5);

    let event = |index: usize| ManualEvent {
        message: Message {
            mailbox,
            id: MessageId::new(delivered[index]).unwrap(),
            received_at: received[index],
            list_id: Some(&lists[index]),
            from_addr: &senders[index],
        },
        at: as_of,
        action: Organization::Archive,
    };
    let dismissals = Dismissals::new();
    // The protected list has only two messages. A third with the same
    // sender qualifies the trigger without manufacturing another List-ID hit.
    for (trigger, history, list, positions, protected) in [
        (4, [2, 3], "other.example", &[2_usize, 3, 4][..], false),
        (1, [0, 2], "news.example", &[0_usize, 1][..], true),
    ] {
        let trigger = event(trigger);
        let history = history.map(event);
        assert!(triage(
            as_of,
            trigger,
            &[history[0], history[0], trigger],
            &dismissals
        )
        .is_none());
        let probes = triage(as_of, trigger, &history, &dismissals).unwrap();
        let input = &probes.inputs()[0];
        let body = serde_json::to_value(input).unwrap();
        assert!(
            body == json!({
                "conditions": {"field":"list_id","op":"equals","value":list},
                "actions": [{"type":"archive"}]
            })
        );
        let result: RuleReplayResult = serde_json::from_value(owner.preview(&body).await).unwrap();
        assert_eq!(
            result.total_scanned, 7,
            "two fixture messages and five deliveries"
        );
        let expected: Vec<_> = positions
            .iter()
            .map(|&i| (ids[i], wire_times[i].as_str()))
            .collect();
        let mut samples: Vec<_> = result
            .sample_matches
            .iter()
            .map(|m| {
                assert!(m.from_addr == "news@example.test");
                (m.message_id, m.received_at.as_str())
            })
            .collect();
        samples.sort_unstable();
        assert!(samples == expected);
        assert_eq!(result.match_count, if protected { 2 } else { 3 });
        assert_eq!(result.hurt_count, if protected { 2 } else { 0 });
        if protected {
            let mut collisions: Vec<_> = result
                .hurt_matches
                .iter()
                .map(|m| {
                    assert!(m.from_addr == "news@example.test");
                    assert!(m.reasons == [RuleProtectionReason::Marked]);
                    (m.message_id, m.received_at.as_str())
                })
                .collect();
            collisions.sort_unstable();
            assert!(collisions == expected);
            assert!(
                serde_json::to_value(&result.suggested_exception).unwrap()
                    == json!({
                        "operator":"NOT", "conditions":[{"field":"protected","op":"is_true"}]
                    })
            );
        } else {
            assert!(result.hurt_matches.is_empty());
            assert!(result.suggested_exception.is_none());
        }

        // Bind one response to the request just made. The wire does not
        // attest a mailbox, evaluation timestamp or shared replay snapshot.
        let report = Replay {
            mailbox,
            as_of,
            days: 90,
            input,
            result: &result,
        };
        if protected {
            assert!(probes.suggestion(&[report]).is_none());
        } else {
            assert!(probes.suggestion(&[report]) == Some(input));
            let mut changed = input.clone();
            changed.actions[0].r#type = "flag".into();
            // The distinct actor number is solely an invalid in-memory binding.
            for invalid in [
                Replay {
                    mailbox: MailboxId::new(account.user).unwrap(),
                    ..report
                },
                Replay {
                    as_of: as_of.checked_sub(Duration::from_secs(1)).unwrap(),
                    ..report
                },
                Replay {
                    input: &changed,
                    ..report
                },
            ] {
                assert!(probes.suggestion(&[invalid]).is_none());
            }
        }
    }
}
