//! E01 / V015 (#998, ARCH-045) end-to-end DB-backed HTTP tests for Quick Notes
//! and zero-copy live-authorized mail refs through `NotesRoute`.
//!
//! Uses safe historical timestamp `"2024-06-15T09:00:00Z"` and unwind-safe
//! cleanup restoring `feature.notes = false`.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use setjoin_authz::{principals::TxFactory, token::KeySource};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{notes::NotesRoute, Body, ClientIdentity, Intercept, RequestContext};
use setjoin_pg::{AdminWorkerPool, AppPool};
use std::net::Ipv4Addr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TEST_ISSUER: &str = "https://auth.notes-e01.test";
const TEST_KID: &str = "es256-notes-e01";
const MAIL_TS: &str = "2024-06-15T09:00:00Z";

fn test_keypair() -> &'static EcdsaKeyPair {
    static KP: OnceLock<EcdsaKeyPair> = OnceLock::new();
    KP.get_or_init(|| {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("pkcs8");
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .expect("keypair")
    })
}

struct TestKeys(setjoin_authz::es256::VerifyingKey);

impl TestKeys {
    fn new() -> Self {
        Self(
            setjoin_authz::es256::VerifyingKey::from_sec1(test_keypair().public_key().as_ref())
                .expect("verifying key"),
        )
    }
}

impl KeySource for TestKeys {
    async fn key(&self, kid: &str) -> Option<setjoin_authz::es256::VerifyingKey> {
        (kid == TEST_KID).then_some(self.0)
    }
}

fn sign_jwt(uid: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"es256-notes-e01"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": TEST_ISSUER,
            "aud": "mailserver-gateway",
            "typ": "access",
            "uid": uid,
            "email": format!("u{uid}@notes-e01.test"),
            "iat": now - 5,
            "exp": now + 300,
        })
        .to_string(),
    );
    let signing_input = format!("{header}.{payload}");
    let rng = ring::rand::SystemRandom::new();
    let sig = test_keypair()
        .sign(&rng, signing_input.as_bytes())
        .expect("sign");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn doc(text: &str) -> Value {
    json!({
        "type": "doc",
        "content": [{
            "type": "paragraph",
            "content": [{ "type": "text", "text": text }]
        }]
    })
}

fn op_key(seed: u16) -> String {
    let mut bytes = [
        0x92, 0x00, 0x01, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    bytes[14] = (seed >> 8) as u8;
    bytes[15] = (seed & 0xff) as u8;
    setjoin_notes::uuid_text(bytes)
}

fn test_ctx() -> RequestContext {
    RequestContext {
        identity: ClientIdentity {
            client_ip: Ipv4Addr::LOCALHOST.into(),
            proto: "https",
        },
    }
}

fn build_req(
    method: Method,
    uri: &str,
    token: Option<&str>,
    idem: Option<&str>,
    body: Option<Bytes>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(key) = idem {
        builder = builder.header("idempotency-key", key);
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let full = match body {
        Some(bytes) => Full::new(bytes),
        None => Full::new(Bytes::new()),
    };
    builder
        .body(BodyExt::boxed(full.map_err(|never| match never {})))
        .expect("request")
}

async fn call_json(
    route: &NotesRoute<TestKeys>,
    method: Method,
    uri: &str,
    token: Option<&str>,
    idem: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let raw = body.map(|v| Bytes::from(v.to_string()));
    let req = build_req(method, uri, token, idem, raw);
    let resp: Response<Body> = route.handle(req, test_ctx()).await;
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    if bytes.is_empty() {
        return (status, Value::Null);
    }
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn patient_app(dsn: &str, size: usize) -> AppPool {
    let patient = Duration::from_secs(30);
    AppPool::from_dsn_with(
        dsn,
        size,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .expect("app pool")
}

async fn set_toggle(owner: &tokio_postgres::Client, enabled: bool) {
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.notes', $1) \
             ON CONFLICT(key) DO UPDATE SET enabled = $1",
            &[&enabled],
        )
        .await
        .expect("set feature.notes");
}

async fn set_entitlement(owner: &tokio_postgres::Client, user_id: i64, app: &str, enabled: bool) {
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, $2, $3) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = $3",
            &[&user_id, &app, &enabled],
        )
        .await
        .expect("set entitlement");
}

async fn cleanup_e01(
    owner: &tokio_postgres::Client,
    alice: &fixture::Account,
    bob: &fixture::Account,
    inserted_msgs: &[(i64, i64)],
    inserted_quarantine: &[(i64, i64, i64)],
    original_toggle: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(err) = owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.notes', $1) \
             ON CONFLICT(key) DO UPDATE SET enabled = $1",
            &[&original_toggle],
        )
        .await
    {
        errors.push(format!("restore feature.notes: {err}"));
    }
    for (qid, mid, mbid) in inserted_quarantine {
        if let Err(err) = owner
            .execute(
                "DELETE FROM quarantined_messages WHERE id = $1 AND message_id = $2 AND mailbox_id = $3",
                &[qid, mid, mbid],
            )
            .await
        {
            errors.push(format!("delete quarantined_messages({qid}): {err}"));
        }
    }
    for (mid, mbid) in inserted_msgs {
        if let Err(err) = owner
            .execute(
                "DELETE FROM messages WHERE id = $1 AND mailbox_id = $2 AND received_at = $3::text::timestamptz",
                &[mid, mbid, &MAIL_TS],
            )
            .await
        {
            errors.push(format!("delete messages({mid}): {err}"));
        }
    }
    for (label, acct) in [("alice", alice), ("bob", bob)] {
        let uid = acct.user;
        if let Err(err) = owner
            .batch_execute(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; \
                 DELETE FROM notes_audit_log WHERE actor_user_id = {uid} \
                   OR notebook_id IN (SELECT id FROM notes_notebooks WHERE owner_user_id = {uid}); \
                 DELETE FROM admin_audit_log WHERE user_id = {uid}; \
                 COMMIT;"
            ))
            .await
        {
            let _ = owner.batch_execute("ROLLBACK").await;
            errors.push(format!("audit cleanup({label}): {err}"));
        }
        if let Err(err) = owner.execute("SELECT notes_purge_user($1)", &[&uid]).await {
            errors.push(format!("notes_purge_user({label}): {err}"));
        }
        if let Err(err) = owner
            .execute(
                "DELETE FROM user_app_entitlements WHERE user_id = $1 AND app IN ('notes','mail')",
                &[&uid],
            )
            .await
        {
            errors.push(format!("entitlement cleanup({label}): {err}"));
        }
        if let Err(err) = fixture::remove(owner, acct).await {
            errors.push(format!("fixture::remove({label}): {err}"));
        }
    }
    errors
}

#[tokio::test]
async fn notes_e01_quick_notes_and_zero_copy_mail_refs_end_to_end() {
    let Some(db) = Db::for_case("notes-e01") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let app_dsn = db.app_dsn();
    let worker_dsn = db.worker.as_deref().expect("DB_WORKER_DSN");

    let app_pool = patient_app(app_dsn, 4);
    let worker_pool = AdminWorkerPool::from_dsn(worker_dsn, 2).expect("worker pool");
    let tx_factory = TxFactory::without_listener(app_pool.clone(), Some(worker_pool));
    let route = NotesRoute {
        transfers: None,
        exec: app_pool,
        keys: Arc::new(TestKeys::new()),
        issuer: TEST_ISSUER.to_owned(),
        tx_factory,
    };

    let original_toggle: bool = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.notes'",
            &[],
        )
        .await
        .expect("read toggle")
        .map(|row| row.get(0))
        .unwrap_or(false);

    let alice = fixture::account(&owner, "ne01a")
        .await
        .expect("alice account");
    let bob = fixture::account(&owner, "ne01b")
        .await
        .expect("bob account");
    let alice_tok = sign_jwt(alice.user);
    let bob_tok = sign_jwt(bob.user);

    let msg1_id: i64 = 998501;
    let msg2_id: i64 = 998502;
    let quar_id: i64 = 998951;
    let inserted_msgs: Arc<std::sync::Mutex<Vec<(i64, i64)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let inserted_quar: Arc<std::sync::Mutex<Vec<(i64, i64, i64)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let msgs_tracker = inserted_msgs.clone();
    let quar_tracker = inserted_quar.clone();

    let result = AssertUnwindSafe(async {
        set_entitlement(&owner, alice.user, "notes", true).await;
        set_entitlement(&owner, alice.user, "mail", true).await;
        set_entitlement(&owner, bob.user, "notes", true).await;
        set_entitlement(&owner, bob.user, "mail", true).await;

        owner
            .execute(
                "INSERT INTO mailbox_lifecycle (mailbox_id, binding_state, bound_user_id, access_state) \
                 VALUES ($1, 'bound', $2, 'active'), ($3, 'bound', $4, 'active') \
                 ON CONFLICT (mailbox_id) DO UPDATE SET binding_state='bound', bound_user_id=EXCLUDED.bound_user_id, access_state='active'",
                &[&alice.mailbox, &alice.user, &bob.mailbox, &bob.user],
            )
            .await
            .expect("lifecycle");

        owner
            .execute(
                "INSERT INTO messages (id, mailbox_id, folder_id, message_id, subject, from_addr, from_name, body_text, thread_id, raw_ref, received_at) \
                 VALUES ($1, $2, get_tag_id('Inbox', $2), '<ne01-1@test>', 'Board memo', 'ceo@test.example', 'CEO', 'Prepare slides by Friday.', 'th-ne01-1', 'raw-ne01-1', $3::text::timestamptz), \
                        ($4, $2, get_tag_id('Inbox', $2), '<ne01-2@test>', 'Budget sheet', 'cfo@test.example', 'CFO', 'Review headcount lines.', 'th-ne01-2', 'raw-ne01-2', $3::text::timestamptz)",
                &[&msg1_id as &(dyn tokio_postgres::types::ToSql + Sync), &alice.mailbox, &MAIL_TS, &msg2_id],
            )
            .await
            .expect("seed messages");
        {
            let mut guard = msgs_tracker.lock().expect("msgs tracker");
            guard.push((msg1_id, alice.mailbox));
            guard.push((msg2_id, alice.mailbox));
        }

        // Default-OFF: all 6 E01 routes return 404.
        set_toggle(&owner, false).await;
        for (method, uri, body) in [
            (Method::GET, "/api/notes/quick".to_owned(), None),
            (Method::POST, "/api/notes/quick".to_owned(), Some(json!({"title":"Off"}))),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg1_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::GET,
                format!("/api/notes/by-mail?mailboxId={}&messageId={msg1_id}&receivedAt={MAIL_TS}", alice.mailbox),
                None,
            ),
            (
                Method::POST,
                "/api/notes/00000000-0000-4000-8000-000000000001/mail-refs".to_owned(),
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg1_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::DELETE,
                "/api/notes/00000000-0000-4000-8000-000000000001/mail-refs/00000000-0000-4000-8000-000000000002".to_owned(),
                None,
            ),
        ] {
            let (st, _) = call_json(&route, method, &uri, Some(&alice_tok), Some(&op_key(1)), body.as_ref()).await;
            assert_eq!(st, 404, "default-OFF must 404 on {uri}");
        }

        // Enable feature.notes for live tests (restored in cleanup_e01).
        set_toggle(&owner, true).await;

        // Whitespace-only category rejected on search.
        let (st, body) = call_json(&route, Method::GET, "/api/notes/search?category=%20%09%20", Some(&alice_tok), None, None).await;
        assert_eq!(st, 400);
        assert_eq!(body["code"], "notes_invalid_query");
        let (st, body) = call_json(&route, Method::GET, "/api/notes/search?q=%20&category=%20", Some(&alice_tok), None, None).await;
        assert_eq!(st, 400);
        assert_eq!(body["code"], "notes_invalid_query");

        // E01-01: POST /api/notes/quick/from-mail creates quick note, second returns existing.
        let (st, created) = call_json(
            &route,
            Method::POST,
            "/api/notes/quick/from-mail",
            Some(&alice_tok),
            Some(&op_key(10)),
            Some(&json!({
                "mailboxId": alice.mailbox,
                "messageId": msg1_id,
                "receivedAt": MAIL_TS,
                "title": "Board follow-up",
                "content": doc("Draft outline"),
                "categories": ["Board", " Q3 "],
                "color": "green"
            })),
        )
        .await;
        assert_eq!(st, 201, "from-mail create: {created}");
        assert_eq!(created["outcome"], "created");
        let page1 = created["pageId"].as_str().expect("pageId").to_owned();
        let ref1 = created["refId"].as_str().expect("refId").to_owned();

        let (st, existing) = call_json(
            &route,
            Method::POST,
            "/api/notes/quick/from-mail",
            Some(&alice_tok),
            Some(&op_key(11)),
            Some(&json!({
                "mailboxId": alice.mailbox,
                "messageId": msg1_id,
                "receivedAt": MAIL_TS
            })),
        )
        .await;
        assert_eq!(st, 200, "from-mail existing: {existing}");
        assert_eq!(existing["outcome"], "existing");
        assert_eq!(existing["pageId"], page1);
        assert_eq!(existing["refId"], ref1);

        // E01-02: GET /api/notes/by-mail resolves live mail metadata.
        let (st, by_mail) = call_json(
            &route,
            Method::GET,
            &format!("/api/notes/by-mail?mailboxId={}&messageId={msg1_id}&receivedAt={MAIL_TS}", alice.mailbox),
            Some(&alice_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "by-mail: {by_mail}");
        assert_eq!(by_mail["id"], page1);
        assert_eq!(by_mail["mailRefs"][0]["id"], ref1);
        assert_eq!(by_mail["mailRefs"][0]["state"], "available");
        assert_eq!(by_mail["mailRefs"][0]["subject"], "Board memo");
        assert_eq!(by_mail["mailRefs"][0]["fromAddr"], "ceo@test.example");
        assert_eq!(by_mail["mailRefs"][0]["snippet"], "Prepare slides by Friday.");

        // Bob cannot see Alice's page via by-mail or quick list.
        let (st, _) = call_json(
            &route,
            Method::GET,
            &format!("/api/notes/by-mail?mailboxId={}&messageId={msg1_id}&receivedAt={MAIL_TS}", alice.mailbox),
            Some(&bob_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 404);
        let (st, bob_quick) = call_json(&route, Method::GET, "/api/notes/quick", Some(&bob_tok), None, None).await;
        assert_eq!(st, 200);
        assert_eq!(bob_quick["items"], json!([]));

        // Category-only search projects categories/color/createdAt with zero mail metadata.
        let (st, search) = call_json(&route, Method::GET, "/api/notes/search?category=board", Some(&alice_tok), None, None).await;
        assert_eq!(st, 200, "search: {search}");
        assert_eq!(search["items"][0]["pageId"], page1);
        assert_eq!(search["items"][0]["color"], "green");
        assert_eq!(search["items"][0]["categories"], json!(["Board", "Q3"]));
        assert!(search["items"][0]["createdAt"].is_string());
        assert!(search["items"][0].get("mailRefs").is_none());

        // E01-03: Create second quick note, attach msg2 (201), repeat (200 unchanged), conflict on page1 (409 notes_mail_ref_conflict).
        let (st, p2) = call_json(
            &route,
            Method::POST,
            "/api/notes/quick",
            Some(&alice_tok),
            Some(&op_key(12)),
            Some(&json!({"title": "Second quick", "content": doc("Notes"), "categories": ["Finance"], "color": "blue"})),
        )
        .await;
        assert_eq!(st, 201, "quick create: {p2}");
        let page2 = p2["pageId"].as_str().expect("pageId").to_owned();

        let (st, att) = call_json(
            &route,
            Method::POST,
            &format!("/api/notes/{page2}/mail-refs"),
            Some(&alice_tok),
            Some(&op_key(13)),
            Some(&json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
        )
        .await;
        assert_eq!(st, 201, "attach: {att}");
        assert_eq!(att["outcome"], "attached");

        let (st, unch) = call_json(
            &route,
            Method::POST,
            &format!("/api/notes/{page2}/mail-refs"),
            Some(&alice_tok),
            Some(&op_key(14)),
            Some(&json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
        )
        .await;
        assert_eq!(st, 200, "unchanged attach: {unch}");
        assert_eq!(unch["outcome"], "unchanged");

        let (st, conflict) = call_json(
            &route,
            Method::POST,
            &format!("/api/notes/{page1}/mail-refs"),
            Some(&alice_tok),
            Some(&op_key(15)),
            Some(&json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
        )
        .await;
        assert_eq!(st, 409, "cross-page attach conflict: {conflict}");
        assert_eq!(conflict["code"], "notes_mail_ref_conflict");

        // E01-04: Quarantine msg1 -> tombstone preserves note-side id & omits all mail metadata -> detach works.
        owner
            .execute(
                "INSERT INTO quarantined_messages (id, message_id, mailbox_id, original_tag, reason, reason_type) \
                 VALUES ($1, $2, $3, 'Inbox', 'e01 test', 'dlp')",
                &[&quar_id, &msg1_id, &alice.mailbox],
            )
            .await
            .expect("quarantine");
        {
            let mut guard = quar_tracker.lock().expect("quar tracker");
            guard.push((quar_id, msg1_id, alice.mailbox));
        }

        let (st, qlist) = call_json(&route, Method::GET, "/api/notes/quick?category=board", Some(&alice_tok), None, None).await;
        assert_eq!(st, 200, "quick list tombstone: {qlist}");
        assert_eq!(
            qlist["items"][0]["mailRefs"][0],
            json!({"id": ref1, "state": "inaccessible"})
        );

        let (st, revoked_page) = call_json(
            &route,
            Method::GET,
            &format!("/api/notes/{page1}"),
            Some(&alice_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "note readable after source revocation: {revoked_page}");
        assert_eq!(revoked_page["title"], "Board follow-up");
        assert_eq!(revoked_page["content"], doc("Draft outline"));
        assert_eq!(
            revoked_page["mailRefs"][0],
            json!({"id": ref1, "state": "inaccessible"})
        );

        let (st, _) = call_json(
            &route,
            Method::GET,
            &format!("/api/notes/by-mail?mailboxId={}&messageId={msg1_id}&receivedAt={MAIL_TS}", alice.mailbox),
            Some(&alice_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 404);

        let (st, detached) = call_json(
            &route,
            Method::DELETE,
            &format!("/api/notes/{page1}/mail-refs/{ref1}"),
            Some(&alice_tok),
            Some(&op_key(16)),
            None,
        )
        .await;
        assert_eq!(st, 200, "detach tombstone: {detached}");
        assert_eq!(detached["outcome"], "detached");

        let (st, after) = call_json(&route, Method::GET, &format!("/api/notes/{page1}"), Some(&alice_tok), None, None).await;
        assert_eq!(st, 200);
        assert_eq!(after["mailRefs"], json!([]));

        // Negative-path validation coverage across all 6 E01 routes and search.
        let long_cat = "c".repeat(65);
        for uri in [
            format!("/api/notes/search?category={long_cat}"),
            "/api/notes/quick?bad=%ZZ".to_owned(),
            "/api/notes/quick?unknown=1".to_owned(),
            "/api/notes/quick?limit=1&limit=2".to_owned(),
            "/api/notes/quick?limit=0".to_owned(),
            "/api/notes/quick?limit=101".to_owned(),
            "/api/notes/quick?limit=nope".to_owned(),
            "/api/notes/quick?cursor=bad".to_owned(),
            "/api/notes/by-mail?bad=%ZZ".to_owned(),
            "/api/notes/by-mail?unknown=1".to_owned(),
            "/api/notes/by-mail?mailboxId=1".to_owned(),
            format!("/api/notes/by-mail?mailboxId=abc&messageId=1&receivedAt={MAIL_TS}"),
            format!("/api/notes/by-mail?mailboxId=1&messageId=xyz&receivedAt={MAIL_TS}"),
            format!("/api/notes/by-mail?mailboxId=0&messageId=1&receivedAt={MAIL_TS}"),
        ] {
            let (st, _) = call_json(&route, Method::GET, &uri, Some(&alice_tok), None, None).await;
            assert_eq!(st, 400, "expected 400 on GET {uri}");
        }
        let (st, valid_q) = call_json(
            &route,
            Method::GET,
            "/api/notes/quick?limit=1",
            Some(&alice_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "quick limit=1: {valid_q}");

        for (method, uri, idem, body) in [
            (
                Method::POST,
                "/api/notes/quick".to_owned(),
                None,
                Some(json!({"title":"No key"})),
            ),
            (
                Method::POST,
                "/api/notes/quick".to_owned(),
                Some(op_key(90)),
                Some(json!({"bogus": true})),
            ),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                None,
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg1_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                Some(op_key(91)),
                Some(json!({"bogus": true})),
            ),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                Some(op_key(92)),
                Some(json!({"mailboxId": 0, "messageId": msg1_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                Some(op_key(93)),
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg1_id, "receivedAt": "bad-ts"})),
            ),
            (
                Method::POST,
                format!("/api/notes/{page1}/mail-refs"),
                None,
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::POST,
                format!("/api/notes/{page1}/mail-refs"),
                Some(op_key(94)),
                Some(json!({"bogus": true})),
            ),
            (
                Method::POST,
                "/api/notes/not-a-uuid/mail-refs".to_owned(),
                Some(op_key(95)),
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::POST,
                format!("/api/notes/{page1}/mail-refs"),
                Some(op_key(96)),
                Some(json!({"mailboxId": 0, "messageId": msg2_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::DELETE,
                format!("/api/notes/{page1}/mail-refs/{ref1}"),
                None,
                None,
            ),
            (
                Method::DELETE,
                format!("/api/notes/not-a-uuid/mail-refs/{ref1}"),
                Some(op_key(97)),
                None,
            ),
            (
                Method::DELETE,
                format!("/api/notes/{page1}/mail-refs/not-a-uuid"),
                Some(op_key(98)),
                None,
            ),
        ] {
            let (st, _) = call_json(
                &route,
                method.clone(),
                &uri,
                Some(&alice_tok),
                idem.as_deref(),
                body.as_ref(),
            )
            .await;
            assert_eq!(st, 400, "expected 400 on {method} {uri}");
        }
    })
    .catch_unwind()
    .await;

    let msgs_to_clean = inserted_msgs
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone());
    let quar_to_clean = inserted_quar
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone());
    let cleanup_errors = cleanup_e01(
        &owner,
        &alice,
        &bob,
        &msgs_to_clean,
        &quar_to_clean,
        original_toggle,
    )
    .await;
    match result {
        Ok(()) => {
            assert!(
                cleanup_errors.is_empty(),
                "notes_e01 cleanup errors: {}",
                cleanup_errors.join("; ")
            );
        }
        Err(panic) => {
            if !cleanup_errors.is_empty() {
                eprintln!(
                    "notes_e01 cleanup errors during unwind: {}",
                    cleanup_errors.join("; ")
                );
            }
            std::panic::resume_unwind(panic);
        }
    }
}
