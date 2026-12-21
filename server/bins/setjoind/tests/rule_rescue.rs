//! #767. Real login, JMAP writes and committed delivery effects across two tenants.
use crate::{
    host_fixture as common,
    rules_session::{connect, start_server, Session},
};
use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_conformance::fixture::{self, Account};
use setjoin_contracts::ids::MailboxId;
use setjoin_edge_contract::{RuleConditionProgram, RunOn};
use setjoin_rules::health::{diagnose, Finding, PersonalRule};
use std::panic::AssertUnwindSafe;
use std::time::Duration;
use tokio_postgres::Client;

async fn archive_rule(db: &Client, a: &Account) -> String {
    assert_ne!(a.user, a.mailbox);
    db.execute(
        "INSERT INTO rules (mailbox_id, name, actions) VALUES ($1,'archive','[{\"type\":\"archive\"}]')",
        &[&a.mailbox],
    ).await.unwrap();
    db.query_one("SELECT email FROM mailboxes WHERE id=$1", &[&a.mailbox])
        .await
        .unwrap()
        .get(0)
}

async fn deliver(db: &Client, email: &str) -> i64 {
    db.query_one(
        "SELECT deliver('raw-rescue', '<duplicate@shop.test>', 'Buyer@Shop.test', 'Customer', $1,
         '[]', '[]', '[]', 'order', NULL, NULL, 'body', NULL, 100, FALSE, now(),
         'pass', 'pass', 'pass', 0.0, NULL)",
        &[&email],
    )
    .await
    .unwrap()
    .get(0)
}

impl Session {
    async fn call(&self, method: &str, args: Value) -> Value {
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [[method, args, "c"]]
        });
        let response: Value = self
            .client
            .post(format!("{}/jmap", self.base))
            .bearer_auth(&self.token)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(response["methodResponses"][0][0], method, "{response}");
        response["methodResponses"][0][1].clone()
    }

    async fn update(&self, a: &Account, message: i64, update: Value) {
        let id = message.to_string();
        let result = self
            .call(
                "Email/set",
                json!({
                    "accountId":a.mailbox.to_string(), "update": {&id:update}
                }),
            )
            .await;
        assert!(result["updated"].get(&id).is_some(), "{result}");
    }
}

async fn effects(db: &Client, a: &Account, other: &Account, matched: i64, rescued: i64) -> i64 {
    let row = db.query_one(
        "SELECT match_count, last_matched_at IS NOT NULL, rescue_count,
            (SELECT count(*) FROM rule_applications WHERE mailbox_id=$1 AND rescued_at IS NOT NULL),
            (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id=$1 AND actor_user_id=$2 AND action='rule.rescue'),
            id, mailbox_id, enabled, priority, run_on, conditions::text, stop_processing,
            ARRAY(SELECT DISTINCT rule_id FROM rule_applications WHERE mailbox_id=$1)
         FROM rules WHERE mailbox_id=$1 AND name='archive'",
        &[&a.mailbox, &a.user],
    ).await.unwrap();
    assert_eq!(row.get::<_, i64>(0), matched);
    assert!(row.get::<_, bool>(1));
    for idx in 2..=4 {
        assert_eq!(row.get::<_, i64>(idx), rescued, "effect column {idx}");
    }

    // The owner connection supplies committed evidence. The two app transactions
    // below independently verify which of these rules each mailbox can see.
    let rule_id: i64 = row.get(5);
    assert!(rule_id > 0);
    // The counters must belong to the actual rule behind every delivery.
    assert_eq!(row.get::<_, Vec<i64>>(12), [rule_id]);
    assert_eq!(row.get::<_, i64>(6), a.mailbox);
    assert_eq!(row.get::<_, &str>(9), "server");
    let conditions: RuleConditionProgram = serde_json::from_str(row.get(10)).unwrap();
    let mailbox = MailboxId::new(a.mailbox).unwrap();
    let rule = PersonalRule {
        mailbox,
        id: rule_id,
        enabled: row.get(7),
        priority: row.get(8),
        run_on: RunOn::Server,
        conditions: &conditions,
        stop_processing: row.get(11),
        enabled_for: None,
        match_count: row.get(0),
        rescue_count: row.get(2),
        dismissed: false,
    };
    let findings = diagnose(mailbox, std::slice::from_ref(&rule)).unwrap();
    if (matched, rescued) == (4, 3) {
        assert_eq!(findings, [Finding::HighRegret { rule_id }]);
        let foreign = MailboxId::new(other.mailbox).unwrap();
        assert!(diagnose(foreign, &[rule]).unwrap().is_empty());
    } else {
        assert!(findings.is_empty());
    }
    rule_id
}

async fn assert_replay_scope(app_dsn: &str, a: &Account, b: &Account) {
    let mut app = connect(app_dsn).await;
    for (tenant, foreign, expected) in [(a, b, true), (b, a, false)] {
        let tx = app.transaction().await.unwrap();
        tx.query_one("SELECT set_config('app.current_mailbox_id',$1,true), set_config('app.current_user_id',$2,true)",
            &[&tenant.mailbox.to_string(), &tenant.user.to_string()]).await.unwrap();
        let row = tx.query_one(
            "SELECT current_user='setjoin_app', rule_was_rescued($1,NULL,NULL,' BUYER@SHOP.TEST '),
             rule_was_rescued($2,NULL,NULL,'buyer@shop.test'), rule_was_rescued($1,NULL,NULL,'other@shop.test'),
             (SELECT count(*) FROM rule_applications WHERE mailbox_id=$1),
             (SELECT relrowsecurity AND relforcerowsecurity FROM pg_catalog.pg_class
                WHERE oid='public.rules'::regclass),
             pg_catalog.row_security_active('public.rules'::regclass),
             (SELECT id FROM public.rules WHERE mailbox_id=$1 AND name='archive' AND NOT is_transport_rule),
             (SELECT count(*) FROM public.rules WHERE mailbox_id=$3 AND name='archive' AND NOT is_transport_rule),
             ARRAY(SELECT DISTINCT rule_id FROM public.rule_applications WHERE mailbox_id=$1)",
            &[&tenant.mailbox, &a.mailbox, &foreign.mailbox],
        ).await.unwrap();
        assert!(row.get::<_, bool>(0));
        assert_eq!(row.get::<_, bool>(1), expected);
        assert_eq!(row.get::<_, bool>(2), expected);
        assert!(!row.get::<_, bool>(3));
        assert_eq!(row.get::<_, i64>(4), if expected { 3 } else { 1 });
        assert!(row.get::<_, bool>(5));
        assert!(row.get::<_, bool>(6));
        let owned_id: i64 = row.get(7);
        assert!(owned_id > 0);
        assert_eq!(row.get::<_, i64>(8), 0);
        // The scoped app connection must agree on the delivery and the rule.
        assert_eq!(row.get::<_, Vec<i64>>(9), [owned_id]);
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn jmap_returns_and_submitted_replies_rescue_only_live_owned_applications() {
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let db = connect(&owner_dsn).await;
    let a = fixture::account(&db, "rule-owner").await.unwrap();
    let b = fixture::account(&db, "rule-neighbor").await.unwrap();
    let email = archive_rule(&db, &a).await;
    let other_email = archive_rule(&db, &b).await;
    let password = "RescueTestLogin123!";
    assert_eq!(
        common::seed_test_user(&owner_dsn, &email, password).await,
        a.user
    );
    let worker = connect(&common::worker_db_dsn()).await;
    assert_eq!(
        worker
            .query_one("SELECT current_user", &[])
            .await
            .unwrap()
            .get::<_, String>(0),
        "setjoin_worker"
    );
    let patch = deliver(&worker, &email).await;
    let map = deliver(&worker, &email).await;
    let parent = deliver(&worker, &email).await;
    let expired = deliver(&worker, &email).await;
    let foreign = deliver(&worker, &other_email).await;
    db.execute(
        "UPDATE rule_applications SET applied_at=now()-interval '168 hours'
        WHERE mailbox_id=$1 AND message_id=$2",
        &[&a.mailbox, &expired],
    )
    .await
    .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mut child = None;
    let exercise = AssertUnwindSafe(async {
        effects(&db, &a, &b, 4, 0).await;
        let (host, addr) = start_server(tmp.path(), &app_dsn, None);
        child = Some(host);
        let session = Session::login(addr, &email, password).await;
        let account = a.mailbox.to_string();
        let inbox = a.inbox.to_string();
        let patch_doc = json!({format!("mailboxIds/{inbox}"):true});
        let map_doc = json!({"mailboxIds":{&inbox:true}});
        tokio::join!(
            session.update(&a, patch, patch_doc.clone()),
            session.update(&a, patch, patch_doc.clone())
        );
        session.update(&a, map, map_doc.clone()).await;
        session.update(&a, expired, map_doc.clone()).await;
        let denied = session
            .call(
                "Email/set",
                json!({
                    "accountId":account,"update":{foreign.to_string():patch_doc}
                }),
            )
            .await;
        assert_eq!(
            denied["notUpdated"][foreign.to_string()]["type"],
            "notFound",
            "{denied}"
        );
        effects(&db, &a, &b, 4, 2).await;
        let b_rule = effects(&db, &b, &a, 1, 0).await;

        let drafts: i64 = db
            .query_one("SELECT get_tag_id('Drafts',$1)", &[&a.mailbox])
            .await
            .unwrap()
            .get(0);
        let create = json!({
            "accountId": account,
            "create": {"reply": {
                "mailboxIds": {drafts.to_string(): true},
                "from": [{"email": email}],
                "to": [{"email": "buyer@shop.test"}],
                "subject": "Re: order",
                "inReplyTo": parent.to_string(),
                "bodyValues": {"text": {"value": "Reply", "partId": "text"}}
            }}
        });
        let draft = session.call("Email/set", create).await;
        let draft_id = draft["created"]["reply"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{draft}"));
        effects(&db, &a, &b, 4, 2).await;
        let send = session
            .call(
                "EmailSubmission/set",
                json!({
                    "accountId":account, "create":{"send":{"emailId":draft_id}}
                }),
            )
            .await;
        assert!(send["created"]["send"]["id"].is_string(), "{send}");
        session.update(&a, parent, map_doc).await;
        let a_rule = effects(&db, &a, &b, 4, 3).await;
        assert_eq!(
            db.query_one(
                "SELECT rescue_kind FROM rule_applications
        WHERE mailbox_id=$1 AND message_id=$2",
                &[&a.mailbox, &parent]
            )
            .await
            .unwrap()
            .get::<_, String>(0),
            "reply"
        );

        assert_ne!(a_rule, b_rule);
        assert_replay_scope(&app_dsn, &a, &b).await;
    })
    .catch_unwind()
    .await;

    finish_rule_case(exercise, child, &db, &[&a, &b], Some(&a)).await;
}

// Both rule fixtures exercise the real host. Keep cleanup on the test task and
// resume the original assertion failure only after every owned resource is handled.
pub(super) async fn finish_rule_case(
    exercise: std::thread::Result<()>,
    child: Option<common::OwnedChild>,
    db: &Client,
    accounts: &[&Account],
    queued_owner: Option<&Account>,
) {
    let mut failed = Vec::new();
    if let Some(mut child) = child {
        let stopped = std::panic::catch_unwind(AssertUnwindSafe(move || {
            child.send_sigterm();
            assert!(child.wait_exit(Duration::from_secs(15)).unwrap().success());
        }));
        if stopped.is_err() {
            failed.push("host shutdown");
        }
    }
    if let Some(a) = queued_owner {
        let deleted = AssertUnwindSafe(db.execute(
            "DELETE FROM outbound_queue WHERE mailbox_id=$1",
            &[&a.mailbox],
        ))
        .catch_unwind()
        .await;
        if !matches!(deleted, Ok(Ok(_))) {
            failed.push("outbound queue");
        }
    }
    for account in accounts {
        let removed = AssertUnwindSafe(fixture::remove(db, account))
            .catch_unwind()
            .await;
        if !matches!(removed, Ok(Ok(()))) {
            failed.push("account removal");
        }
    }
    if let Err(panic) = exercise {
        if !failed.is_empty() {
            eprintln!("additional rule test cleanup failures {failed:?}");
        }
        std::panic::resume_unwind(panic);
    }
    assert!(failed.is_empty(), "rule test cleanup failures {failed:?}");
}
