// Shared by Notes HTTP integration suites.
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

const MAIL_TS: &str = "2024-06-15T09:00:00Z";
const TEST_ISSUER: &str = "https://auth.notes-e01.test";
const TEST_KID: &str = "es256-notes-e01";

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

async fn cleanup_notes(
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
