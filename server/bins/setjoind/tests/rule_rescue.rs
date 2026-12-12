//! #767. Real login, JMAP writes and committed delivery effects across two tenants.
use crate::common;
use serde_json::{json, Value};
use setjoin_conformance::fixture::{self, Account};
use std::{net::SocketAddr, path::Path, process::Command, time::Duration};
use tokio_postgres::{Client, NoTls};

async fn connect(dsn: &str) -> Client {
    let (db, connection) = tokio_postgres::connect(dsn, NoTls).await.unwrap();
    tokio::spawn(connection);
    db
}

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

fn start_server(dir: &Path, app_dsn: &str) -> (common::OwnedChild, SocketAddr) {
    let (notify_path, notify_sock) = common::bind_notify_socket(dir);
    let addr = common::free_addr();
    let mut cmd = Command::new(common::setjoind_bin());
    cmd.env_clear()
        .arg("--subsystems=http,auth")
        .env("DB_DSN", app_dsn)
        .env("DB_DIRECT_DSN", app_dsn)
        .env("DB_WORKER_DSN", common::worker_db_dsn())
        .env("CONFIG_PATH", common::temp_config_file(dir))
        .env("NOTIFY_SOCKET", notify_path)
        .env("GATEWAY_LISTEN", addr.to_string())
        .env("JWT_SECRET", common::TEST_JWT_SECRET)
        .env("JWT_SIGNING_ALG", "ES256")
        .env("DB_ENCRYPTION_KEY", common::TEST_DB_ENC_KEY)
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY);
    let mut child = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut child, "READY=1", Duration::from_secs(20));
    (child, addr)
}

struct Session {
    client: reqwest::Client,
    endpoint: String,
    token: String,
}

impl Session {
    async fn login(addr: SocketAddr, email: &str, password: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let login: Value = client
            .post(format!("http://{addr}/auth/login"))
            .header("content-type", "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(json!({"email":email, "password":password}).to_string())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        Self {
            client,
            endpoint: format!("http://{addr}/jmap"),
            token: login["access_token"].as_str().unwrap().into(),
        }
    }

    async fn call(&self, method: &str, args: Value) -> Value {
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [[method, args, "c"]]
        });
        let response: Value = self
            .client
            .post(&self.endpoint)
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

async fn effects(db: &Client, a: &Account, matched: i64, rescued: i64) {
    let row = db.query_one(
        "SELECT match_count, last_matched_at IS NOT NULL, rescue_count,
            (SELECT count(*) FROM rule_applications WHERE mailbox_id=$1 AND rescued_at IS NOT NULL),
            (SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id=$1 AND actor_user_id=$2 AND action='rule.rescue')
         FROM rules WHERE mailbox_id=$1 AND name='archive'",
        &[&a.mailbox, &a.user],
    ).await.unwrap();
    assert_eq!(row.get::<_, i64>(0), matched);
    assert!(row.get::<_, bool>(1));
    for idx in 2..=4 {
        assert_eq!(row.get::<_, i64>(idx), rescued, "effect column {idx}");
    }
}

async fn assert_replay_scope(app_dsn: &str, a: &Account, b: &Account) {
    let mut app = connect(app_dsn).await;
    for (tenant, expected) in [(a, true), (b, false)] {
        let tx = app.transaction().await.unwrap();
        tx.query_one("SELECT set_config('app.current_mailbox_id',$1,true), set_config('app.current_user_id',$2,true)",
            &[&tenant.mailbox.to_string(), &tenant.user.to_string()]).await.unwrap();
        let row = tx.query_one(
            "SELECT current_user='setjoin_app', rule_was_rescued($1,NULL,NULL,' BUYER@SHOP.TEST '),
             rule_was_rescued($2,NULL,NULL,'buyer@shop.test'), rule_was_rescued($1,NULL,NULL,'other@shop.test'),
             (SELECT count(*) FROM rule_applications WHERE mailbox_id=$1)",
            &[&tenant.mailbox, &a.mailbox],
        ).await.unwrap();
        assert!(row.get::<_, bool>(0));
        assert_eq!(row.get::<_, bool>(1), expected);
        assert_eq!(row.get::<_, bool>(2), expected);
        assert!(!row.get::<_, bool>(3));
        assert_eq!(row.get::<_, i64>(4), if expected { 3 } else { 1 });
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
    effects(&db, &a, 4, 0).await;

    let tmp = tempfile::tempdir().unwrap();
    let (mut child, addr) = start_server(tmp.path(), &app_dsn);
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
    effects(&db, &a, 4, 2).await;
    effects(&db, &b, 1, 0).await;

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
    effects(&db, &a, 4, 2).await;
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
    effects(&db, &a, 4, 3).await;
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

    assert_replay_scope(&app_dsn, &a, &b).await;

    child.send_sigterm();
    assert!(child.wait_exit(Duration::from_secs(15)).unwrap().success());
    db.execute(
        "DELETE FROM outbound_queue WHERE mailbox_id=$1",
        &[&a.mailbox],
    )
    .await
    .unwrap();
    fixture::remove(&db, &a).await.unwrap();
    fixture::remove(&db, &b).await.unwrap();
}
