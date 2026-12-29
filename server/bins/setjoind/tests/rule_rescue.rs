//! #767 and #804. Real login, JMAP writes and committed delivery effects across two tenants.
use crate::{
    host_fixture as common,
    rules_session::{connect, finish_rule_case, start_server, Session},
};
use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_conformance::fixture::{self, Account};
use setjoin_contracts::ids::MailboxId;
use setjoin_edge_contract::{RuleConditionProgram, RunOn};
use setjoin_rules::health::{diagnose, Finding, PersonalRule};
use std::panic::AssertUnwindSafe;
use tokio_postgres::{Client, GenericClient};

async fn archive_rule(db: &Client, a: &Account) -> (String, i64) {
    assert_ne!(a.user, a.mailbox);
    let id = db
        .query_one(
            "INSERT INTO rules (mailbox_id, name, actions)
             VALUES ($1,'archive','[{\"type\":\"archive\"}]') RETURNING id",
            &[&a.mailbox],
        )
        .await
        .unwrap()
        .get(0);
    let email = db
        .query_one("SELECT email FROM mailboxes WHERE id=$1", &[&a.mailbox])
        .await
        .unwrap()
        .get(0);
    (email, id)
}

async fn delivery_worker() -> Client {
    let worker = connect(&common::worker_db_dsn()).await;
    assert_eq!(
        worker
            .query_one("SELECT current_user", &[])
            .await
            .unwrap()
            .get::<_, String>(0),
        "setjoin_worker"
    );
    worker
}

async fn deliver(db: &impl GenericClient, email: &str) -> i64 {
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

async fn effects(
    db: &Client,
    a: &Account,
    other: &Account,
    matched: i64,
    rescued: i64,
    expected: &[Finding],
) -> i64 {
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

    // Diagnose the committed owner projection, including the persisted counters.
    let rule_id: i64 = row.get(5);
    assert!(rule_id > 0);
    // The counters must belong to the actual rule behind every delivery.
    assert_eq!(row.get::<_, Vec<i64>>(12), [rule_id]);
    assert_eq!(row.get::<_, i64>(6), a.mailbox);
    assert!(row.get::<_, bool>(7));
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
    let foreign = MailboxId::new(other.mailbox).unwrap();
    let rules = std::slice::from_ref(&rule);
    for _ in 0..2 {
        assert_eq!(diagnose(mailbox, rules).unwrap(), expected);
        assert!(diagnose(foreign, rules).unwrap().is_empty());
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
    let (email, rule_id) = archive_rule(&db, &a).await;
    let (other_email, _) = archive_rule(&db, &b).await;
    let password = "RescueTestLogin123!";
    assert_eq!(
        common::seed_test_user(&owner_dsn, &email, password).await,
        a.user
    );
    let worker = delivery_worker().await;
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
        effects(&db, &a, &b, 4, 0, &[]).await;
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
        effects(&db, &a, &b, 4, 2, &[]).await;
        let b_rule = effects(&db, &b, &a, 1, 0, &[]).await;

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
        effects(&db, &a, &b, 4, 2, &[]).await;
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
        let expected = [Finding::HighRegret { rule_id }];
        let a_rule = effects(&db, &a, &b, 4, 3, &expected).await;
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

// All applications in this case are fresh deliveries. Check their identities
// independently of the rule counters, including which messages reached Inbox.
async fn delivery_state(
    db: &impl GenericClient,
    a: &Account,
    messages: &[i64],
    returned: usize,
) -> (String, i64) {
    let row = db
        .query_one(
            "SELECT to_jsonb(r)::text,
                (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id=$1),
                (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id=$1 AND action='rule.match'),
                (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id=$1 AND action='rule.rescue'),
                (SELECT count(*) FROM rule_applications WHERE mailbox_id=$1),
                ARRAY(SELECT DISTINCT x.message_id FROM rule_applications x
                      JOIN messages m ON m.mailbox_id=x.mailbox_id AND m.id=x.message_id
                                     AND m.received_at=x.received_at
                      WHERE x.mailbox_id=$1 AND x.rule_id=r.id AND x.sweep_id IS NULL
                        AND x.applied_at > now()-interval '168 hours' ORDER BY x.message_id),
                ARRAY(SELECT message_id FROM rule_applications WHERE mailbox_id=$1
                      AND rescued_at IS NOT NULL AND rescue_kind='inbox' ORDER BY message_id),
                ARRAY(SELECT m.id FROM messages m JOIN message_tags t
                      ON t.message_id=m.id AND t.received_at=m.received_at
                      WHERE m.mailbox_id=$1 AND t.tag_id=$2 ORDER BY m.id)
             FROM rules r WHERE r.mailbox_id=$1",
            &[&a.mailbox, &a.inbox],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(2), messages.len() as i64);
    assert_eq!(row.get::<_, i64>(3), returned as i64);
    assert_eq!(row.get::<_, i64>(4), messages.len() as i64);
    let mut delivered = messages.to_vec();
    delivered.sort_unstable();
    assert_eq!(row.get::<_, Vec<i64>>(5), delivered);
    let mut rescued = messages[..returned].to_vec();
    rescued.sort_unstable();
    assert_eq!(row.get::<_, Vec<i64>>(6), rescued);
    let mut inbox = vec![a.two_labels, a.inbox_only];
    inbox.extend(rescued);
    inbox.sort_unstable();
    assert_eq!(row.get::<_, Vec<i64>>(7), inbox);
    (row.get(0), row.get(1))
}

#[tokio::test]
async fn committed_regret_at_three_of_thirty() {
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let db = connect(&owner_dsn).await;
    let mut worker = delivery_worker().await;
    let tmp = tempfile::tempdir().unwrap();
    let mut child = None;
    let mut fixtures = Vec::new();
    let exercise = AssertUnwindSafe(async {
        for label in ["regret-owner", "regret-neighbor"] {
            fixtures.push(fixture::account(&db, label).await.unwrap());
        }
        let (a, b) = (&fixtures[0], &fixtures[1]);
        assert_ne!(a.user, b.user);
        assert_ne!(a.mailbox, b.mailbox);
        let (email, rule_id) = archive_rule(&db, a).await;
        let (other_email, other_rule) = archive_rule(&db, b).await;
        assert_ne!(rule_id, other_rule);
        let password = format!("{:032x}", rand::random::<u128>());
        assert_eq!(
            common::seed_test_user(&owner_dsn, &email, &password).await,
            a.user
        );
        let (host, addr) = start_server(tmp.path(), &app_dsn, None);
        child = Some(host);
        let session = Session::login(addr, &email, &password).await;
        let inbox = json!({format!("mailboxIds/{}", a.inbox): true});
        let foreign = [deliver(&worker, &other_email).await];
        let check = async |messages: &[i64], matched: i64, rescued: usize, expected: &[Finding]| {
            let before = delivery_state(&db, a, messages, rescued).await;
            let neighbor = delivery_state(&db, b, &foreign, 0).await;
            assert_eq!(
                effects(&db, a, b, matched, rescued as i64, expected).await,
                rule_id
            );
            assert_eq!(effects(&db, b, a, 1, 0, &[]).await, other_rule);
            assert_eq!(delivery_state(&db, a, messages, rescued).await, before);
            assert_eq!(delivery_state(&db, b, &foreign, 0).await, neighbor);
        };

        let mut messages = Vec::new();
        for _ in 0..20 {
            messages.push(deliver(&worker, &email).await);
        }
        for &id in &messages[..2] {
            session.update(a, id, inbox.clone()).await;
        }
        check(&messages, 20, 2, &[]).await;
        for _ in 0..10 {
            messages.push(deliver(&worker, &email).await);
        }
        check(&messages, 30, 2, &[]).await;
        let expected = [Finding::HighRegret { rule_id }];
        for _ in 0..2 {
            session.update(a, messages[2], inbox.clone()).await;
            check(&messages, 30, 3, &expected).await;
        }
        messages.push(deliver(&worker, &email).await);
        check(&messages, 31, 3, &[]).await;

        let tx = worker.transaction().await.unwrap();
        let rolled_back = deliver(&tx, &email).await;
        let mut pending = messages.clone();
        pending.push(rolled_back);
        delivery_state(&tx, a, &pending, 3).await;
        tx.rollback().await.unwrap();
        let row = db
            .query_one(
                "SELECT NOT EXISTS (SELECT 1 FROM messages WHERE mailbox_id=$1 AND id=$2),
                        NOT EXISTS (SELECT 1 FROM rule_applications WHERE mailbox_id=$1 AND message_id=$2)",
                &[&a.mailbox, &rolled_back],
            )
            .await
            .unwrap();
        assert!(row.get::<_, bool>(0) && row.get::<_, bool>(1));
        check(&messages, 31, 3, &[]).await;
    })
    .catch_unwind()
    .await;

    // finish_rule_case resumes assertion failures. Check removal on that path too.
    let accounts: Vec<_> = fixtures.iter().collect();
    let result = AssertUnwindSafe(finish_rule_case(exercise, child, &db, &accounts, None))
        .catch_unwind()
        .await;
    for account in accounts {
        let row = db
            .query_one(
                "SELECT (SELECT count(*) FROM rules WHERE mailbox_id=$1),
                        (SELECT count(*) FROM rule_applications WHERE mailbox_id=$1)",
                &[&account.mailbox],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 0);
        assert_eq!(row.get::<_, i64>(1), 0);
    }
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
