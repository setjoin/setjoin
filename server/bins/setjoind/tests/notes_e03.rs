//! E03 / V012 (#999) end-to-end DB-backed integration tests for `NotesRoute`
//! (`setjoin-http-adapters`) and `setjoin-notes` against PostgreSQL.
//!
//! Runs in-process with zero fixed ports, zero fixed `/tmp` paths, and zero
//! containers so it executes cleanly in parallel nextest shards.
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
use setjoin_pg::{AdminWorkerPool, AppPool, CommandOutcome, Rejection};
use std::net::Ipv4Addr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TEST_ISSUER: &str = "https://auth.notes-e03.test";
const TEST_KID: &str = "es256-notes-e03";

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
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"es256-notes-e03"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": TEST_ISSUER,
            "aud": "mailserver-gateway",
            "typ": "access",
            "uid": uid,
            "email": format!("u{uid}@notes-e03.test"),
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

fn op_bytes(seed: u16) -> [u8; 16] {
    let mut bytes = [
        0x91, 0x00, 0x01, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    bytes[14] = (seed >> 8) as u8;
    bytes[15] = (seed & 0xff) as u8;
    bytes
}

fn op_key(seed: u16) -> String {
    setjoin_notes::uuid_text(op_bytes(seed))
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
    builder = builder.header("x-request-id", "notes-e03-req");
    let full = match body {
        Some(bytes) => {
            builder = builder.header("content-type", "application/json");
            Full::new(bytes)
        }
        None => Full::new(Bytes::new()),
    };
    builder
        .body(full.map_err(|never| match never {}).boxed())
        .expect("build request")
}

async fn read_json(resp: Response<Body>) -> (u16, Value) {
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("json response")
    };
    (status, value)
}

async fn call_json(
    route: &NotesRoute<TestKeys>,
    method: Method,
    uri: &str,
    token: Option<&str>,
    idem: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let payload = body.map(|v| Bytes::from(serde_json::to_vec(v).expect("encode json")));
    let req = build_req(method, uri, token, idem, payload);
    let resp = route.handle(req, test_ctx()).await;
    read_json(resp).await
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
        .expect("set feature.notes toggle");
}

async fn set_entitlement(owner: &tokio_postgres::Client, user_id: i64, enabled: bool) {
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'notes', $2) \
             ON CONFLICT(user_id, app) DO UPDATE SET enabled = $2",
            &[&user_id, &enabled],
        )
        .await
        .expect("set notes entitlement");
}

async fn cleanup_notes_e03(
    owner: &tokio_postgres::Client,
    alice: &fixture::Account,
    bob: &fixture::Account,
    original_toggle: bool,
    original_audit_level: &str,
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
    if let Err(err) = owner
        .execute(
            "UPDATE audit_policy SET level = $1 WHERE id = 1",
            &[&original_audit_level],
        )
        .await
    {
        errors.push(format!("restore audit_policy: {err}"));
    }
    for (label, acct) in [("alice", alice), ("bob", bob)] {
        let uid = acct.user;
        // Delete append-only audit rows before notes_purge_user so notebook_id matches
        // any row linked to notebooks owned by this fixture user.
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
                "DELETE FROM notes_operation_receipts WHERE owner_user_id = $1",
                &[&uid],
            )
            .await
        {
            errors.push(format!("notes_operation_receipts({label}): {err}"));
        }
        if let Err(err) = owner
            .execute(
                "DELETE FROM user_app_entitlements WHERE user_id = $1 AND app = 'notes'",
                &[&uid],
            )
            .await
        {
            errors.push(format!("user_app_entitlements({label}): {err}"));
        }
        if let Err(err) = fixture::remove(owner, acct).await {
            errors.push(format!("fixture::remove({label}): {err}"));
        }
    }
    errors
}

#[tokio::test]
async fn notes_e03_http_and_domain_end_to_end() {
    let Some(db) = Db::for_case("notes_e03") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let app_dsn = db.app_dsn();
    let worker_dsn = db.worker.as_deref().expect("DB_WORKER_DSN");

    let exec = patient_app(app_dsn, 4);
    let admin_pool = AdminWorkerPool::from_dsn(worker_dsn, 2).expect("worker pool");
    let tx_factory = TxFactory::without_listener(exec.clone(), Some(admin_pool));
    let keys = Arc::new(TestKeys::new());
    let route = NotesRoute {
        transfers: None,
        exec: exec.clone(),
        keys: keys.clone(),
        issuer: TEST_ISSUER.to_owned(),
        tx_factory: tx_factory.clone(),
    };

    let original_toggle: bool = owner
        .query_one(
            "SELECT enabled FROM public.feature_toggles WHERE key = 'feature.notes'",
            &[],
        )
        .await
        .expect("query feature.notes toggle")
        .get(0);
    let original_audit_level: String = owner
        .query_one("SELECT level FROM audit_policy WHERE id = 1", &[])
        .await
        .expect("audit policy query")
        .get(0);

    let alice = fixture::account(&owner, "notes-e03-alice")
        .await
        .expect("alice fixture");
    let bob = match fixture::account(&owner, "notes-e03-bob").await {
        Ok(acct) => acct,
        Err(err) => {
            let _ = fixture::remove(&owner, &alice).await;
            panic!("bob fixture: {err}");
        }
    };
    let alice_tok = sign_jwt(alice.user);
    let bob_tok = sign_jwt(bob.user);

    let result = AssertUnwindSafe(async {
        // 1. Intercept trait metadata checks.
    assert!(route.requires_session(&build_req(
        Method::GET,
        "/api/notes/notebooks",
        None,
        None,
        None
    )));
    assert!(route.matches(&build_req(
        Method::GET,
        "/api/notes/notebooks",
        None,
        None,
        None
    )));
    assert!(!route.matches(&build_req(
        Method::PUT,
        "/api/notes/notebooks",
        None,
        None,
        None
    )));
    assert!(!route.matches(&build_req(Method::GET, "/api/notes", None, None, None)));
    let valid_headers = build_req(
        Method::GET,
        "/api/notes/notebooks",
        Some(&alice_tok),
        None,
        None,
    )
    .headers()
    .clone();
    assert!(route.admits_member(valid_headers, "GET").await);
    assert!(!route.admits_member(hyper::HeaderMap::new(), "GET").await);

    // Direct handle calls for unmatched method/path return 404 problem.
    let (status, _) = call_json(
        &route,
        Method::PUT,
        "/api/notes/notebooks",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = call_json(&route, Method::GET, "/api/notes", None, None, None).await;
    assert_eq!(status, 404);

    // 2. Unauthenticated -> 401.
    let (status, _) = call_json(
        &route,
        Method::GET,
        "/api/notes/notebooks",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 401);

    // 3. Feature flag must be seeded default OFF -> 404 notes_not_found.
    assert!(
        !original_toggle,
        "feature.notes must be seeded default OFF"
    );
    let (status, body) = call_json(
        &route,
        Method::GET,
        "/api/notes/notebooks",
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(body["code"], "notes_not_found");

    // 4. Feature flag ON, missing entitlement -> 403 + app_blocked audit (under full policy).
    owner
        .execute("UPDATE audit_policy SET level = 'full' WHERE id = 1", &[])
        .await
        .expect("enable full audit policy");
    set_toggle(&owner, true).await;
    let (status, body) = call_json(
        &route,
        Method::GET,
        "/api/notes/notebooks",
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(body["type"], "https://setjoin.com/errors/forbidden");
    let blocked_count: i64 = owner
        .query_one(
            "SELECT count(*) FROM admin_audit_log WHERE user_id = $1 AND action = 'app_blocked' AND notes = 'notes'",
            &[&alice.user],
        )
        .await
        .expect("audit query")
        .get(0);
    owner
        .execute(
            "UPDATE audit_policy SET level = $1 WHERE id = 1",
            &[&original_audit_level],
        )
        .await
        .expect("restore audit policy");
    assert!(blocked_count >= 1);

    // Explicit disabled entitlement -> 403.
    set_entitlement(&owner, alice.user, false).await;
    let (status, _) = call_json(
        &route,
        Method::GET,
        "/api/notes/notebooks",
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 403);

    // Enable Notes entitlement for Alice and Bob.
    set_entitlement(&owner, alice.user, true).await;
    set_entitlement(&owner, bob.user, true).await;

    // 5. Notebooks: list empty, create validations, create, replay, conflict, rename.
    let (status, list) = call_json(
        &route,
        Method::GET,
        "/api/notes/notebooks",
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(list["notebooks"], json!([]));

    // Missing Idempotency-Key -> 400.
    let (status, body) = call_json(
        &route,
        Method::POST,
        "/api/notes/notebooks",
        Some(&alice_tok),
        None,
        Some(&json!({"title": "Work"})),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["code"], "notes_invalid_request");

    // Invalid JSON -> 400; trailing JSON -> 400; oversized body -> 413.
    let req = build_req(
        Method::POST,
        "/api/notes/notebooks",
        Some(&alice_tok),
        Some(&op_key(1)),
        Some(Bytes::from_static(b"{not-json")),
    );
    let (status, _) = read_json(route.handle(req, test_ctx()).await).await;
    assert_eq!(status, 400);
    let req = build_req(
        Method::POST,
        "/api/notes/notebooks",
        Some(&alice_tok),
        Some(&op_key(1)),
        Some(Bytes::from_static(br#"{"title":"A"}{"extra":1}"#)),
    );
    let (status, _) = read_json(route.handle(req, test_ctx()).await).await;
    assert_eq!(status, 400);
    let big = Bytes::from(vec![b' '; 512 * 1024 + 1]);
    let req = build_req(
        Method::POST,
        "/api/notes/notebooks",
        Some(&alice_tok),
        Some(&op_key(1)),
        Some(big),
    );
    let (status, body) = read_json(route.handle(req, test_ctx()).await).await;
    assert_eq!(status, 413);
    assert_eq!(body["code"], "notes_document_too_large");

    // Empty title -> 400 notes_invalid_title.
    let (status, body) = call_json(
        &route,
        Method::POST,
        "/api/notes/notebooks",
        Some(&alice_tok),
        Some(&op_key(2)),
        Some(&json!({"title": "   "})),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["code"], "notes_invalid_title");

    // Create notebook 1 & replay & conflict.
    let (status, nb1) = call_json(
        &route,
        Method::POST,
        "/api/notes/notebooks",
        Some(&alice_tok),
        Some(&op_key(10)),
        Some(&json!({"title": "Work"})),
    )
    .await;
    assert_eq!(status, 201);
    let nb1_id = nb1["id"].as_str().expect("nb1 id").to_owned();
    assert_eq!(nb1["title"], "Work");

    let (status, nb1_replay) = call_json(
        &route,
        Method::POST,
        "/api/notes/notebooks",
        Some(&alice_tok),
        Some(&op_key(10)),
        Some(&json!({"title": "Work"})),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(nb1_replay["id"], nb1_id);

    let (status, body) = call_json(
        &route,
        Method::POST,
        "/api/notes/notebooks",
        Some(&alice_tok),
        Some(&op_key(10)),
        Some(&json!({"title": "Different"})),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], "notes_idempotency_conflict");

    // Rename notebook 1 & validation errors.
    let (status, _) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/notebooks/{nb1_id}"),
        Some(&alice_tok),
        None,
        Some(&json!({"title": "Work 2"})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/notebooks/{nb1_id}"),
        Some(&alice_tok),
        Some(&op_key(11)),
        Some(&json!({"title": ""})),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["code"], "notes_invalid_title");
    let (status, renamed) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/notebooks/{nb1_id}"),
        Some(&alice_tok),
        Some(&op_key(12)),
        Some(&json!({"title": "Work Renamed"})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(renamed["title"], "Work Renamed");

    // Bad UUID on notebook rename/delete -> 400.
    let (status, _) = call_json(
        &route,
        Method::PATCH,
        "/api/notes/notebooks/not-a-uuid",
        Some(&alice_tok),
        Some(&op_key(13)),
        Some(&json!({"title": "X"})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::DELETE,
        "/api/notes/notebooks/not-a-uuid",
        Some(&alice_tok),
        Some(&op_key(14)),
        None,
    )
    .await;
    assert_eq!(status, 400);

    // 6. Sections: create, tree, rename, validation errors.
    let (status, _) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/notebooks/{nb1_id}/sections"),
        Some(&alice_tok),
        None,
        Some(&json!({"title": "Projects"})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, sec1) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/notebooks/{nb1_id}/sections"),
        Some(&alice_tok),
        Some(&op_key(20)),
        Some(&json!({"title": "Projects"})),
    )
    .await;
    assert_eq!(status, 201);
    let sec1_id = sec1["id"].as_str().expect("sec1 id").to_owned();

    let (status, sec2) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/notebooks/{nb1_id}/sections"),
        Some(&alice_tok),
        Some(&op_key(21)),
        Some(&json!({"title": "Archive"})),
    )
    .await;
    assert_eq!(status, 201);
    let sec2_id = sec2["id"].as_str().expect("sec2 id").to_owned();

    let (status, _) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/sections/{sec1_id}"),
        Some(&alice_tok),
        None,
        Some(&json!({"title": "Active"})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, sec1_r) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/sections/{sec1_id}"),
        Some(&alice_tok),
        Some(&op_key(22)),
        Some(&json!({"title": "Active"})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(sec1_r["title"], "Active");

    // Bad section UUIDs -> 400.
    let (status, _) = call_json(
        &route,
        Method::POST,
        "/api/notes/notebooks/not-a-uuid/sections",
        Some(&alice_tok),
        Some(&op_key(23)),
        Some(&json!({"title": "S"})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::PATCH,
        "/api/notes/sections/not-a-uuid",
        Some(&alice_tok),
        Some(&op_key(24)),
        Some(&json!({"title": "S"})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::DELETE,
        "/api/notes/sections/not-a-uuid",
        Some(&alice_tok),
        Some(&op_key(25)),
        None,
    )
    .await;
    assert_eq!(status, 400);

    // Tree read.
    let (status, tree) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/notebooks/{nb1_id}/tree"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(tree["sections"].as_array().unwrap().len(), 2);

    // Delete non-empty notebook -> 409 notes_notebook_not_empty.
    let (status, body) = call_json(
        &route,
        Method::DELETE,
        &format!("/api/notes/notebooks/{nb1_id}"),
        Some(&alice_tok),
        Some(&op_key(26)),
        None,
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], "notes_notebook_not_empty");

    // 7. Pages: create (root, child, positioned), get, save, unchanged, conflict copy.
    let (status, _) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/sections/{sec1_id}/pages"),
        Some(&alice_tok),
        None,
        Some(&json!({"title": "NoKey"})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/sections/{sec1_id}/pages"),
        Some(&alice_tok),
        Some(&op_key(30)),
        Some(&json!({"title": "Bad", "content": {"type": "heading", "content": []}})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::POST,
        "/api/notes/sections/not-a-uuid/pages",
        Some(&alice_tok),
        Some(&op_key(31)),
        Some(&json!({"title": "Bad"})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/sections/{sec1_id}/pages"),
        Some(&alice_tok),
        Some(&op_key(32)),
        Some(&json!({"title": "BadParent", "parentPageId": "not-a-uuid"})),
    )
    .await;
    assert_eq!(status, 400);

    // Default empty page.
    let (status, p1) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/sections/{sec1_id}/pages"),
        Some(&alice_tok),
        Some(&op_key(33)),
        Some(&json!({})),
    )
    .await;
    assert_eq!(status, 201);
    let p1_id = p1["id"].as_str().expect("p1 id").to_owned();

    // Child page with content.
    let (status, p2) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/sections/{sec1_id}/pages"),
        Some(&alice_tok),
        Some(&op_key(34)),
        Some(&json!({
            "title": "Alpha Design",
            "content": doc("alpha searchable body token"),
            "parentPageId": p1_id
        })),
    )
    .await;
    assert_eq!(status, 201);
    let p2_id = p2["id"].as_str().expect("p2 id").to_owned();

    // Positioned sibling page before p1.
    let (status, p3) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/sections/{sec1_id}/pages"),
        Some(&alice_tok),
        Some(&op_key(35)),
        Some(&json!({
            "title": "Beta Notes",
            "content": doc("alpha beta searchable token"),
            "beforePageId": p1_id
        })),
    )
    .await;
    assert_eq!(status, 201);
    let p3_id = p3["id"].as_str().expect("p3 id").to_owned();

    // Get page 2.
    let (status, got_p2) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/{p2_id}"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(got_p2["title"], "Alpha Design");
    assert_eq!(got_p2["revision"], 1);
    let p2_tree_ver = got_p2["treeVersion"].as_i64().unwrap();

    // Save validations: missing key, omitted color, baseRevision < 1, invalid color/doc/title/cat.
    let (status, _) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/{p2_id}"),
        Some(&alice_tok),
        None,
        Some(&json!({
            "baseRevision": 1,
            "title": "X",
            "content": doc("x"),
            "categories": [],
            "color": "yellow"
        })),
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/{p2_id}"),
        Some(&alice_tok),
        Some(&op_key(40)),
        Some(&json!({
            "baseRevision": 1,
            "title": "X",
            "content": doc("x"),
            "categories": []
        })),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["code"], "notes_invalid_request");
    for bad_body in [
        json!({"baseRevision": 0, "title": "X", "content": doc("x"), "categories": [], "color": "yellow"}),
        json!({"baseRevision": 1, "title": "X", "content": doc("x"), "categories": [], "color": "red"}),
        json!({"baseRevision": 1, "title": "X", "content": {"type": "heading", "content": []}, "categories": [], "color": null}),
        json!({"baseRevision": 1, "title": "a".repeat(201), "content": doc("x"), "categories": [], "color": null}),
        json!({"baseRevision": 1, "title": "X", "content": doc("x"), "categories": ["c".repeat(65)], "color": null}),
    ] {
        let (status, _) = call_json(
            &route,
            Method::PATCH,
            &format!("/api/notes/{p2_id}"),
            Some(&alice_tok),
            Some(&op_key(41)),
            Some(&bad_body),
        )
        .await;
        assert_eq!(status, 400, "{bad_body}");
    }

    // Save page 2 with color "yellow" -> revision 2.
    let (status, saved) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/{p2_id}"),
        Some(&alice_tok),
        Some(&op_key(42)),
        Some(&json!({
            "baseRevision": 1,
            "title": "Alpha Design v2",
            "content": doc("alpha searchable body token updated"),
            "categories": ["Work", "Design"],
            "color": "yellow"
        })),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(saved["outcome"], "saved");
    assert_eq!(saved["revision"], 2);

    // Identical save -> unchanged.
    let (status, unchanged) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/{p2_id}"),
        Some(&alice_tok),
        Some(&op_key(43)),
        Some(&json!({
            "baseRevision": 2,
            "title": "Alpha Design v2",
            "content": doc("alpha searchable body token updated"),
            "categories": ["Work", "Design"],
            "color": "yellow"
        })),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(unchanged["outcome"], "unchanged");

    // Stale baseRevision (1 != 2) -> 409 conflict_copy with extras.
    let (status, conflict) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/{p2_id}"),
        Some(&alice_tok),
        Some(&op_key(44)),
        Some(&json!({
            "baseRevision": 1,
            "title": "Alpha Stale Edit",
            "content": doc("alpha stale content"),
            "categories": ["Work"],
            "color": null
        })),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(conflict["code"], "notes_revision_conflict");
    assert_eq!(conflict["currentRevision"], 2);
    let conflict_id = conflict["conflictCopyId"]
        .as_str()
        .expect("conflictCopyId")
        .to_owned();
    assert_eq!(conflict["conflictCopyRevision"], 1);

    // Verify conflict copy exists and clears color.
    let (status, copy_doc) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/{conflict_id}"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(copy_doc["color"], Value::Null);
    assert_eq!(copy_doc["conflictOfPageId"], p2_id);

    // 8. Move: same-section reorder, tree conflict, cross-section move, cycle rejected.
    let (status, _) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p3_id}/move"),
        Some(&alice_tok),
        None,
        Some(&json!({"targetSectionId": sec1_id})),
    )
    .await;
    assert_eq!(status, 400);

    // Stale expectedTreeVersion -> 409 notes_tree_conflict.
    let (status, tree_conflict) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p3_id}/move"),
        Some(&alice_tok),
        Some(&op_key(50)),
        Some(&json!({
            "targetSectionId": sec1_id,
            "afterPageId": p1_id,
            "expectedTreeVersion": p2_tree_ver.saturating_sub(1)
        })),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(tree_conflict["code"], "notes_tree_conflict");

    // Get current section tree versions.
    let (_, tree_now) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/notebooks/{nb1_id}/tree"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    let sec1_ver = tree_now["sections"][0]["treeVersion"].as_i64().unwrap();
    let sec2_ver = tree_now["sections"][1]["treeVersion"].as_i64().unwrap();

    // Cross-section move with expectedSource/TargetTreeVersion.
    let (status, moved) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p3_id}/move"),
        Some(&alice_tok),
        Some(&op_key(51)),
        Some(&json!({
            "targetSectionId": sec2_id,
            "expectedSourceTreeVersion": sec1_ver,
            "expectedTargetTreeVersion": sec2_ver
        })),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(moved["outcome"], "moved");
    assert_eq!(moved["sectionId"], sec2_id);
    let sec1_ver_after = moved["sourceTreeVersion"]
        .as_i64()
        .expect("sourceTreeVersion");
    assert_eq!(sec1_ver_after, sec1_ver + 1);

    // Moving p1 under its own child p2 -> 400 notes_invalid_move.
    let (status, cycle_body) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p1_id}/move"),
        Some(&alice_tok),
        Some(&op_key(52)),
        Some(&json!({
            "targetSectionId": sec1_id,
            "targetParentPageId": p2_id,
            "expectedTreeVersion": sec1_ver_after
        })),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(cycle_body["code"], "notes_invalid_move");

    // Bad UUIDs on move -> 400.
    let (status, _) = call_json(
        &route,
        Method::POST,
        "/api/notes/not-a-uuid/move",
        Some(&alice_tok),
        Some(&op_key(53)),
        Some(&json!({"targetSectionId": sec1_id})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p3_id}/move"),
        Some(&alice_tok),
        Some(&op_key(54)),
        Some(&json!({"targetSectionId": "not-a-uuid"})),
    )
    .await;
    assert_eq!(status, 400);

    // 9. Copy: default title and custom title.
    let (status, _) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p3_id}/copy"),
        Some(&alice_tok),
        None,
        Some(&json!({"targetSectionId": sec2_id})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, copied1) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p3_id}/copy"),
        Some(&alice_tok),
        Some(&op_key(60)),
        Some(&json!({"targetSectionId": sec2_id})),
    )
    .await;
    assert_eq!(status, 201);
    let copied1_id = copied1["id"].as_str().expect("copied1 id").to_owned();
    let (status, copied2) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p2_id}/copy"),
        Some(&alice_tok),
        Some(&op_key(61)),
        Some(&json!({
            "targetSectionId": sec2_id,
            "targetParentPageId": copied1_id,
            "title": "Alpha Copy"
        })),
    )
    .await;
    assert_eq!(status, 201);
    let copied2_id = copied2["id"].as_str().expect("copied2 id").to_owned();

    // Bad copy inputs -> 400.
    let (status, _) = call_json(
        &route,
        Method::POST,
        "/api/notes/not-a-uuid/copy",
        Some(&alice_tok),
        Some(&op_key(62)),
        Some(&json!({"targetSectionId": sec2_id})),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::POST,
        &format!("/api/notes/{p2_id}/copy"),
        Some(&alice_tok),
        Some(&op_key(63)),
        Some(&json!({"targetSectionId": "not-a-uuid"})),
    )
    .await;
    assert_eq!(status, 400);

    // 10. Search: pagination, filters, and invalid query errors.
    for bad_uri in [
        "/api/notes/search",
        "/api/notes/search?foo=bar&q=alpha",
        "/api/notes/search?q=alpha&q=beta",
        "/api/notes/search?q=alpha&limit=0",
        "/api/notes/search?q=alpha&limit=101",
        "/api/notes/search?q=alpha&limit=abc",
        "/api/notes/search?q=%20%20",
        "/api/notes/search?q=alpha&cursor=bad",
        "/api/notes/search?q=alpha&%ZZ=1",
    ] {
        let (status, body) =
            call_json(&route, Method::GET, bad_uri, Some(&alice_tok), None, None).await;
        assert_eq!(status, 400, "{bad_uri}");
        assert_eq!(body["code"], "notes_invalid_query", "{bad_uri}");
    }

    let (status, page1) = call_json(
        &route,
        Method::GET,
        "/api/notes/search?q=alpha&limit=1",
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(page1["items"].as_array().unwrap().len(), 1);
    let cursor = page1["nextCursor"].as_str().expect("nextCursor");
    let encoded_cursor =
        url::form_urlencoded::byte_serialize(cursor.as_bytes()).collect::<String>();
    let (status, page2) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/search?q=alpha&limit=1&cursor={encoded_cursor}"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert_ne!(page1["items"][0]["pageId"], page2["items"][0]["pageId"]);

    let (status, filtered) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/search?q=alpha&notebookId={nb1_id}&sectionId={sec1_id}&category=work"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(!filtered["items"].as_array().unwrap().is_empty());

    // 11. Cross-user isolation: Bob gets uniform 404 on Alice's resources and empty search.
    let (status, body) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/notebooks/{nb1_id}/tree"),
        Some(&bob_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(body["code"], "notes_not_found");
    let (status, body) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/{p2_id}"),
        Some(&bob_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(body["code"], "notes_not_found");
    let (status, bob_search) = call_json(
        &route,
        Method::GET,
        "/api/notes/search?q=alpha",
        Some(&bob_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(bob_search["items"], json!([]));
    for (method, uri, key, body) in [
        (
            Method::PATCH,
            format!("/api/notes/notebooks/{nb1_id}"),
            70,
            Some(json!({"title": "Steal"})),
        ),
        (
            Method::DELETE,
            format!("/api/notes/notebooks/{nb1_id}"),
            71,
            None,
        ),
        (
            Method::POST,
            format!("/api/notes/notebooks/{nb1_id}/sections"),
            72,
            Some(json!({"title": "Steal"})),
        ),
        (
            Method::PATCH,
            format!("/api/notes/sections/{sec1_id}"),
            73,
            Some(json!({"title": "Steal"})),
        ),
        (
            Method::DELETE,
            format!("/api/notes/sections/{sec1_id}"),
            74,
            None,
        ),
        (
            Method::POST,
            format!("/api/notes/sections/{sec1_id}/pages"),
            75,
            Some(json!({"title": "Steal"})),
        ),
        (
            Method::PATCH,
            format!("/api/notes/{p2_id}"),
            76,
            Some(
                json!({"baseRevision": 1, "title": "Steal", "content": doc("x"), "categories": [], "color": null}),
            ),
        ),
        (
            Method::POST,
            format!("/api/notes/{p2_id}/move"),
            77,
            Some(json!({"targetSectionId": sec2_id})),
        ),
        (
            Method::POST,
            format!("/api/notes/{p2_id}/copy"),
            78,
            Some(json!({"targetSectionId": sec2_id})),
        ),
        (Method::DELETE, format!("/api/notes/{p2_id}"), 79, None),
    ] {
        let (status, resp) = call_json(
            &route,
            method,
            &uri,
            Some(&bob_tok),
            Some(&op_key(key)),
            body.as_ref(),
        )
        .await;
        assert_eq!(status, 404, "{uri}");
        assert_eq!(resp["code"], "notes_not_found", "{uri}");
    }

    // 12. Direct `setjoin_notes::quick_page_create` (E01 seam) + quick container protection (BZ342).
    let auth_req = build_req(
        Method::GET,
        "/api/notes/notebooks",
        Some(&alice_tok),
        None,
        None,
    );
    let alice_auth = setjoin_http_adapters::deny::admit(
        &exec,
        &*keys,
        TEST_ISSUER,
        &auth_req,
        setjoin_http_adapters::deny::Scope::User,
    )
    .await
    .expect("alice auth");
    let alice_principal = tx_factory
        .mint_user_from_authorized(&alice_auth, "127.0.0.1")
        .await
        .expect("alice principal");

    // Validation rejections in quick_page_create.
    assert!(matches!(
        setjoin_notes::quick_page_create(
            &tx_factory,
            &alice_principal,
            &"t".repeat(201),
            &doc("q"),
            &[],
            None,
            op_bytes(80),
            None,
            None,
        )
        .await,
        CommandOutcome::RolledBack(Rejection::Body(_))
    ));
    assert!(matches!(
        setjoin_notes::quick_page_create(
            &tx_factory,
            &alice_principal,
            "Bad Doc",
            &json!({"type": "heading", "content": []}),
            &[],
            None,
            op_bytes(81),
            None,
            None,
        )
        .await,
        CommandOutcome::RolledBack(Rejection::Body(_))
    ));
    assert!(matches!(
        setjoin_notes::quick_page_create(
            &tx_factory,
            &alice_principal,
            "Bad Color",
            &doc("q"),
            &[],
            Some("red"),
            op_bytes(82),
            None,
            None,
        )
        .await,
        CommandOutcome::RolledBack(Rejection::Body(_))
    ));
    assert!(matches!(
        setjoin_notes::quick_page_create(
            &tx_factory,
            &alice_principal,
            "Bad Cat",
            &doc("q"),
            &["c".repeat(65)],
            None,
            op_bytes(83),
            None,
            None,
        )
        .await,
        CommandOutcome::RolledBack(Rejection::Body(_))
    ));

    let quick_res = setjoin_notes::quick_page_create(
        &tx_factory,
        &alice_principal,
        "Quick Note",
        &doc("quick searchable token"),
        &["Inbox".to_owned()],
        Some("blue"),
        op_bytes(84),
        Some("notes-e03-quick"),
        Some("127.0.0.1"),
    )
    .await;
    let CommandOutcome::Committed(quick_val) = quick_res else {
        panic!("expected committed quick page, got {quick_res:?}");
    };
    let quick_page_id = quick_val["id"].as_str().unwrap().to_owned();
    let quick_nb_id = quick_val["notebookId"].as_str().unwrap().to_owned();
    let quick_sec_id = quick_val["sectionId"].as_str().unwrap().to_owned();

    // Quick page is readable via page_get and search, hidden from standard notebooks/tree.
    let (status, qpage) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/{quick_page_id}"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(qpage["containerKind"], "quick_notes");
    let (status, qsearch) = call_json(
        &route,
        Method::GET,
        "/api/notes/search?q=quick%20searchable",
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(qsearch["items"][0]["pageId"], quick_page_id);
    let (status, _) = call_json(
        &route,
        Method::GET,
        &format!("/api/notes/notebooks/{quick_nb_id}/tree"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 404);

    // Quick container rename/delete -> 409 notes_quick_container_protected.
    let (status, body) = call_json(
        &route,
        Method::PATCH,
        &format!("/api/notes/notebooks/{quick_nb_id}"),
        Some(&alice_tok),
        Some(&op_key(85)),
        Some(&json!({"title": "Nope"})),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], "notes_quick_container_protected");
    let (status, body) = call_json(
        &route,
        Method::DELETE,
        &format!("/api/notes/sections/{quick_sec_id}"),
        Some(&alice_tok),
        Some(&op_key(86)),
        None,
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], "notes_quick_container_protected");

    // 13. Deletion lifecycle: section_not_empty (409), delete pages, delete sections, delete notebook.
    let (status, body) = call_json(
        &route,
        Method::DELETE,
        &format!("/api/notes/sections/{sec2_id}"),
        Some(&alice_tok),
        Some(&op_key(90)),
        None,
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], "notes_section_not_empty");

    let (status, _) = call_json(
        &route,
        Method::DELETE,
        &format!("/api/notes/{copied2_id}"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 400);
    for (idx, pid) in [
        copied2_id.as_str(),
        copied1_id.as_str(),
        p3_id.as_str(),
        conflict_id.as_str(),
        p1_id.as_str(), // cascades child p2
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _) = call_json(
            &route,
            Method::DELETE,
            &format!("/api/notes/{pid}"),
            Some(&alice_tok),
            Some(&op_key(91 + idx as u16)),
            None,
        )
        .await;
        assert_eq!(status, 200, "delete {pid}");
    }

    let (status, _) = call_json(
        &route,
        Method::DELETE,
        &format!("/api/notes/sections/{sec1_id}"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 400);
    for (idx, sid) in [sec1_id.as_str(), sec2_id.as_str()].into_iter().enumerate() {
        let (status, _) = call_json(
            &route,
            Method::DELETE,
            &format!("/api/notes/sections/{sid}"),
            Some(&alice_tok),
            Some(&op_key(100 + idx as u16)),
            None,
        )
        .await;
        assert_eq!(status, 204, "delete section {sid}");
    }

    let (status, _) = call_json(
        &route,
        Method::DELETE,
        &format!("/api/notes/notebooks/{nb1_id}"),
        Some(&alice_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call_json(
        &route,
        Method::DELETE,
        &format!("/api/notes/notebooks/{nb1_id}"),
        Some(&alice_tok),
        Some(&op_key(105)),
        None,
    )
    .await;
    assert_eq!(status, 204);

    // 14. Additional malformed-JSON and invalid-UUID/title boundary coverage across endpoints.
    for (method, uri, key) in [
        (Method::PATCH, format!("/api/notes/notebooks/{nb1_id}"), 110),
        (
            Method::POST,
            format!("/api/notes/notebooks/{nb1_id}/sections"),
            111,
        ),
        (Method::PATCH, format!("/api/notes/sections/{sec1_id}"), 112),
        (
            Method::POST,
            format!("/api/notes/sections/{sec1_id}/pages"),
            113,
        ),
        (Method::PATCH, format!("/api/notes/{p1_id}"), 114),
        (Method::POST, format!("/api/notes/{p1_id}/move"), 115),
        (Method::POST, format!("/api/notes/{p1_id}/copy"), 116),
    ] {
        let req = build_req(
            method,
            &uri,
            Some(&alice_tok),
            Some(&op_key(key)),
            Some(Bytes::from_static(b"{")),
        );
        let (status, _) = read_json(route.handle(req, test_ctx()).await).await;
        assert_eq!(status, 400, "malformed json {uri}");
    }
    for (method, uri, key, body) in [
        (
            Method::POST,
            format!("/api/notes/notebooks/{nb1_id}/sections"),
            120,
            Some(json!({"title": "   "})),
        ),
        (
            Method::PATCH,
            format!("/api/notes/sections/{sec1_id}"),
            121,
            Some(json!({"title": "   "})),
        ),
        (
            Method::POST,
            format!("/api/notes/sections/{sec1_id}/pages"),
            122,
            Some(json!({"title": "t".repeat(201)})),
        ),
        (
            Method::POST,
            format!("/api/notes/sections/{sec1_id}/pages"),
            123,
            Some(json!({"beforePageId": "not-a-uuid"})),
        ),
        (
            Method::POST,
            format!("/api/notes/sections/{sec1_id}/pages"),
            124,
            Some(json!({"afterPageId": "not-a-uuid"})),
        ),
        (
            Method::PATCH,
            "/api/notes/not-a-uuid".to_owned(),
            125,
            Some(
                json!({"baseRevision": 1, "title": "X", "content": doc("x"), "categories": [], "color": null}),
            ),
        ),
        (
            Method::POST,
            format!("/api/notes/{p1_id}/move"),
            126,
            Some(json!({"targetSectionId": sec1_id, "targetParentPageId": "not-a-uuid"})),
        ),
        (
            Method::POST,
            format!("/api/notes/{p1_id}/move"),
            127,
            Some(json!({"targetSectionId": sec1_id, "beforePageId": "not-a-uuid"})),
        ),
        (
            Method::POST,
            format!("/api/notes/{p1_id}/move"),
            128,
            Some(json!({"targetSectionId": sec1_id, "afterPageId": "not-a-uuid"})),
        ),
        (
            Method::POST,
            format!("/api/notes/{p1_id}/copy"),
            129,
            Some(json!({"targetSectionId": sec1_id, "targetParentPageId": "not-a-uuid"})),
        ),
        (
            Method::POST,
            format!("/api/notes/{p1_id}/copy"),
            130,
            Some(json!({"targetSectionId": sec1_id, "title": "t".repeat(201)})),
        ),
        (
            Method::DELETE,
            "/api/notes/not-a-uuid".to_owned(),
            131,
            None,
        ),
    ] {
        let (status, _) = call_json(
            &route,
            method,
            &uri,
            Some(&alice_tok),
            Some(&op_key(key)),
            body.as_ref(),
        )
        .await;
        assert_eq!(status, 400, "invalid input {uri}");
    }
    assert!(setjoin_notes::search(
        &tx_factory,
        &alice_principal,
        &setjoin_notes::SearchQuery {
            q: "alpha",
            notebook_id: None,
            section_id: None,
            category: None,
            limit: 0,
            cursor: None,
        },
    )
    .await
    .is_err());
    })
    .catch_unwind()
    .await;

    let cleanup_errors =
        cleanup_notes_e03(&owner, &alice, &bob, original_toggle, &original_audit_level).await;
    match result {
        Ok(()) => {
            assert!(
                cleanup_errors.is_empty(),
                "notes_e03 cleanup errors: {}",
                cleanup_errors.join("; ")
            );
        }
        Err(panic) => {
            if !cleanup_errors.is_empty() {
                eprintln!(
                    "notes_e03 cleanup errors during unwind: {}",
                    cleanup_errors.join("; ")
                );
            }
            std::panic::resume_unwind(panic);
        }
    }
}
