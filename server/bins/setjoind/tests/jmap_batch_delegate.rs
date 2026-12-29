//! Wave 1 (#356) integration tests:
//! 1. HTTP transport errors (`400` `notJSON`/`notRequest`/`limit`/`unknownCapability`),
//!    10 MB `JMAP_BODY_CAP`, and authentication before body validation.
//! 2. Multi-call HTTP batches, `#resultReference`, `createdIds`, 0-call envelope parity,
//!    and distinct per-call `OperationId`s.
//! 3. Ordered preflight before Call 0 (zero partial writes / zero Rust audits).
//! 4. Non-Family delegated accounts permission matrix under V090 FORCE-RLS (`setjoin_app`).
use crate::{common, jmap_checks as wire};

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use http_body_util::BodyExt;
use hyper::Request;
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use setjoin_conformance::fixture::{self, Account};
use setjoin_conformance::harness::Db;
use setjoin_http_adapters::jmap::jwks::{jwk, Jwks};
use setjoin_http_adapters::jmap::limit::{EdgeLimit, Limiter};
use setjoin_http_adapters::jmap::{JmapCommands, JmapRoute, JmapServices};
use setjoin_pg::AppPool;
use setjoind::RouteTable;
use tokio::sync::Mutex;
use tokio_postgres::types::Type;
use tokio_postgres::Client;

use common::{full, BoxError};

static SERIAL: Mutex<()> = Mutex::const_new(());
const KID: &str = "test-es256-wave1";
const TOGGLES: [&str; 3] = [
    "feature.device_trust_enforcement",
    "feature.conditional_access",
    "feature.device_lockdown",
];

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn public(key: &SigningKey) -> setjoin_http_adapters::jmap::token::VerifyingKey {
    setjoin_http_adapters::jmap::token::VerifyingKey::from_sec1(
        key.verifying_key().to_sec1_point(false).as_bytes(),
    )
    .unwrap()
}

fn sign(key: &SigningKey, header: &Value, claims: &Value) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::signature::Signer;
    let h = URL_SAFE_NO_PAD.encode(header.to_string());
    let p = URL_SAFE_NO_PAD.encode(claims.to_string());
    let sig: p256::ecdsa::Signature = key.sign(format!("{h}.{p}").as_bytes());
    format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

struct Env {
    owner: Client,
    exec: AppPool,
    db: Db,
    gateway: std::net::SocketAddr,
    upstream_hits: Arc<AtomicUsize>,
    key: SigningKey,
    a: Account,
    b: Account,
    saved: Vec<(String, Option<bool>)>,
}

async fn env(db: Db) -> Env {
    let owner = db.connect().await.expect("owner connection");
    let mut saved = Vec::new();
    for key in TOGGLES {
        let rows = owner
            .query_typed(
                "SELECT enabled FROM feature_toggles WHERE key = $1",
                &[(&key, Type::TEXT)],
            )
            .await
            .unwrap();
        saved.push((key.to_owned(), rows.first().map(|r| r.get(0))));
        owner
            .query_typed(
                "INSERT INTO feature_toggles (key, enabled) VALUES ($1, FALSE) \
                 ON CONFLICT (key) DO UPDATE SET enabled = FALSE",
                &[(&key, Type::TEXT)],
            )
            .await
            .unwrap();
    }
    let a = fixture::account(&owner, "w1-a").await.expect("fixture a");
    let b = fixture::account(&owner, "w1-b").await.expect("fixture b");

    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let upstream = common::fake_upstream(move |_req| {
        counter.fetch_add(1, Ordering::SeqCst);
        async {
            hyper::Response::builder()
                .status(299)
                .body(full("from go"))
                .unwrap()
        }
    })
    .await;

    let key = SigningKey::from_slice(&[0x33; 32]).unwrap();
    let doc = json!({ "keys": [jwk(KID, &public(&key))] })
        .to_string()
        .into_bytes();
    let jwks = Arc::new(Jwks::with_fetch(Box::new(move || {
        let doc = doc.clone();
        Box::pin(async move { Ok(doc) })
    })));
    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).expect("pool");
    let worker = setjoin_pg::WorkerPool::from_dsn(&db.dsn, 2).expect("worker pool");
    let services = Arc::new(JmapServices::new(
        worker.clone(),
        "mail.test".into(),
        52_428_800,
    ));
    let denylist = common::loaded_denylist(&db).await.unwrap();
    let commands = Arc::new({
        let __tx_app = exec.clone();
        JmapCommands {
            tx_factory: crate::common::tx_factory_with(&__tx_app, &Some(&worker)),
            services: Some(services),
            exec: __tx_app,
            worker: Some(worker),
            denylist: Some(denylist.clone()),
            keys: jwks.clone(),
            issuer: "mailserver".into(),
        }
    });
    let route = JmapRoute::new(commands.clone());
    let worker_db = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2).unwrap();
    let gate = Arc::new(
        setjoin_authz::policy_gate::PolicyGate::from_tx_factory(
            setjoin_authz::principals::TxFactory::without_listener(
                exec.clone(),
                Some(worker_db.admin_pool()),
            ),
            jwks,
            "mailserver",
        )
        .with_denylist(denylist)
        .with_guest_allowlist(Arc::new(
            setjoin_http_adapters::http_gate::GatewayGuestAllowlist,
        )),
    );
    gate.engine().initialize().await;
    let ws = setjoin_http_adapters::jmap::push::WebSocketRoute::new(commands, db.direct.clone())
        .with_policy_gate(gate.clone())
        .without_sync_hub();
    let routes = RouteTable::default()
        .with(route)
        .with(ws)
        .with_policy_gate(setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::new(gate));
    let gateway = common::gateway_limited(
        upstream,
        routes,
        EdgeLimit::for_front_door(Limiter::new(600, 60)),
    )
    .await;
    Env {
        owner,
        exec,
        db,
        gateway,
        upstream_hits: hits,
        key,
        a,
        b,
        saved,
    }
}

impl Env {
    fn token(&self, user: i64) -> String {
        let claims = json!({
            "uid": user,
            "email": format!("u{user}@test"),
            "typ": "access",
            "jti": format!("jti-{user}"),
            "fam": format!("fam-{user}"),
            "iss": "mailserver",
            "aud": ["mailserver-gateway"],
            "iat": now() - 10,
            "exp": now() + 600,
        });
        sign(
            &self.key,
            &json!({"alg": "ES256", "kid": KID, "typ": "JWT"}),
            &claims,
        )
    }

    async fn post_raw(&self, auth: Option<&str>, body: &str) -> (u16, String, String, bool) {
        let before = self.upstream_hits.load(Ordering::SeqCst);
        let mut builder = Request::post("/jmap")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json");
        if let Some(token) = auth {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let req = builder.body(full(body.to_owned())).unwrap();
        let resp = common::send(self.gateway, req).await;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let bytes = common::body_bytes(resp).await;
        let hit = self.upstream_hits.load(Ordering::SeqCst) > before;
        (
            status,
            content_type,
            String::from_utf8(bytes.to_vec()).unwrap(),
            hit,
        )
    }

    async fn post(&self, token: &str, body: &str) -> (u16, String, bool) {
        let (status, _, text, hit) = self.post_raw(Some(token), body).await;
        (status, text, hit)
    }

    async fn grant(&self, target_mailbox: i64, delegate_user: i64, granted_by: i64, perm: &str) {
        self.owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2",
                &[&target_mailbox, &delegate_user],
            )
            .await
            .unwrap();
        self.owner
            .execute(
                "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) VALUES ($1, $2, $3, $4)",
                &[&target_mailbox, &delegate_user, &perm, &granted_by],
            )
            .await
            .unwrap();
    }

    async fn revoke(&self, target_mailbox: i64, delegate_user: i64) {
        self.owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2",
                &[&target_mailbox, &delegate_user],
            )
            .await
            .unwrap();
    }

    async fn set_suspended(&self, mailbox: i64, suspended: bool) {
        self.owner
            .execute(
                "UPDATE mailboxes SET enabled = $2 WHERE id = $1",
                &[&mailbox, &!suspended],
            )
            .await
            .unwrap();
        let state = if suspended { "suspended" } else { "active" };
        self.owner
            .execute(
                "UPDATE mailbox_lifecycle SET access_state = $2, generation = generation + 1, \
                 updated_at = statement_timestamp() \
                 WHERE mailbox_id = $1 AND binding_state IN ('bound', 'shared')",
                &[&mailbox, &state],
            )
            .await
            .unwrap();
    }

    async fn is_read(&self, message: i64) -> bool {
        self.owner
            .query_typed(
                "SELECT is_read FROM messages WHERE id = $1",
                &[(&message, Type::INT8)],
            )
            .await
            .unwrap()[0]
            .get(0)
    }

    async fn audit_rows(&self, mailbox: i64) -> i64 {
        self.owner
            .query_typed(
                "SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = $1",
                &[(&mailbox, Type::INT8)],
            )
            .await
            .unwrap()[0]
            .get(0)
    }

    async fn close(mut self) {
        for (key, value) in &self.saved {
            match value {
                Some(v) => {
                    self.owner
                        .query_typed(
                            "INSERT INTO feature_toggles (key, enabled) VALUES ($1, $2) \
                             ON CONFLICT (key) DO UPDATE SET enabled = EXCLUDED.enabled",
                            &[(key, Type::TEXT), (v, Type::BOOL)],
                        )
                        .await
                        .unwrap();
                }
                None => {
                    self.owner
                        .query_typed(
                            "DELETE FROM feature_toggles WHERE key = $1",
                            &[(key, Type::TEXT)],
                        )
                        .await
                        .unwrap();
                }
            }
        }
        let _ = self.set_suspended(self.a.mailbox, false).await;
        let _ = self.set_suspended(self.b.mailbox, false).await;
        for mb in [self.a.mailbox, self.b.mailbox] {
            for table in ["outbound_queue_hot", "outbound_queue"] {
                let _ = self
                    .owner
                    .query_typed(
                        &format!("DELETE FROM {table} WHERE mailbox_id=$1"),
                        &[(&mb, Type::INT8)],
                    )
                    .await;
            }
        }
        let _ = self
            .owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = ANY($1)",
                &[&vec![self.a.mailbox, self.b.mailbox]],
            )
            .await;
        // S/MIME edits and attachment teardown can capture append-only versions.
        // Restore normal triggers before the fixture removes messages and accounts.
        let tx = self.owner.transaction().await.unwrap();
        tx.batch_execute("SET LOCAL session_replication_role = replica")
            .await
            .unwrap();
        // The revoke race commits the real reducer's audit and revocation bell.
        tx.execute(
            "DELETE FROM admin_audit_log WHERE user_id=$1 AND action='mailbox_delegate_revoked' \
             AND target_type='mailbox_delegate' AND target_id=$2",
            &[&self.b.user, &self.b.mailbox],
        )
        .await
        .unwrap();
        tx.execute(
            "WITH revoked AS (DELETE FROM scope_revocations WHERE user_id=$1 AND scope_kind='mailbox' \
             AND scope_id=$2 AND reason='delegate_revoked' RETURNING id) \
             DELETE FROM notify_intents n USING revoked r WHERE n.channel='scope_revoked' AND n.payload=r.id::text",
            &[&self.a.user, &self.b.mailbox],
        ).await.unwrap();
        for account in [&self.a, &self.b] {
            tx.execute(
                "DELETE FROM public.recoverable_item_versions \
                 WHERE mailbox_id = $1 AND user_id = $2 AND tenant_id = $3",
                &[&account.mailbox, &account.user, &account.domain],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        fixture::remove(&self.owner, &self.a).await.unwrap();
        fixture::remove(&self.owner, &self.b).await.unwrap();
    }
}

trait CatchUnwindCompat: std::future::Future + Sized {
    fn catch_unwind_compat(self) -> CatchUnwind<Self> {
        CatchUnwind(Box::pin(self))
    }
}
impl<F: std::future::Future> CatchUnwindCompat for std::panic::AssertUnwindSafe<F> {}
struct CatchUnwind<F: std::future::Future>(std::pin::Pin<Box<F>>);
impl<F: std::future::Future> std::future::Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let fut = self.0.as_mut();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.poll(cx))) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(v)) => std::task::Poll::Ready(Ok(v)),
            Err(p) => std::task::Poll::Ready(Err(p)),
        }
    }
}

macro_rules! wave1_case {
    ($name:ident, |$e:ident| $body:block) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<(), BoxError> {
            let Some(db) = Db::for_case(stringify!($name)) else {
                return Ok(());
            };
            let _serial = SERIAL.lock().await;
            let $e = env(db).await;
            let result = std::panic::AssertUnwindSafe(async { $body })
                .catch_unwind_compat()
                .await;
            $e.close().await;
            if let Err(p) = result {
                std::panic::resume_unwind(p);
            }
            Ok(())
        }
    };
}

#[path = "jmap_batch_delegate/result_references.rs"]
mod result_references;

wave1_case!(http_transport_errors_and_auth_first_forwarding, |e| {
    // 1. Auth-first: unauthenticated or unsupported JWTs answer native 401 before body parsing,
    // while Basic credentials still forward untouched (#355).
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/unsupported-tokens.json")).unwrap();
    let hs256 = vectors["hs256"].as_str().unwrap();
    for (label, auth, body) in [
        ("missing auth + bad json", None, "{"),
        ("garbage token + bad json", Some("a.b.c"), "{"),
        ("hs256 token + null", Some(hs256), "null"),
    ] {
        let (status, _, _, hit) = e.post_raw(auth, body).await;
        assert_eq!((status, hit), (401, false), "{label}");
    }
    let before = e.upstream_hits.load(Ordering::SeqCst);
    let basic_req = Request::post("/jmap")
        .header("host", "mail.test")
        .header("origin", "http://mail.test")
        .header("content-type", "application/json")
        .header("authorization", "Basic dXNlcjpwYXNz")
        .body(full("{".to_owned()))
        .unwrap();
    let basic_resp = common::send(e.gateway, basic_req).await;
    assert_eq!(basic_resp.status().as_u16(), 401);
    assert_eq!(
        basic_resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some(r#"Negotiate, Bearer realm="mailserver""#)
    );
    assert_eq!(e.upstream_hits.load(Ordering::SeqCst), before);

    let token = e.token(e.a.user);

    // RFC 8620 §3.6.1 distinguishes invalid I-JSON from a bad Request shape.
    for bad in [
        "{",
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[]} extra"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[],"method\u0043alls":[]}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[],"extra":"\ud800"}"#,
    ] {
        let (status, ct, text, hit) = e.post_raw(Some(&token), bad).await;
        assert_eq!(
            (status, ct.as_str(), hit),
            (400, "application/problem+json", false),
            "{bad}"
        );
        assert!(text.ends_with('\n'));
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            doc,
            crate::jmap_checks::problem("notJSON", 400, "invalid JSON in request body")
        );
    }

    for bad in [
        "[1]",
        "null",
        r#"{"using":"core","methodCalls":[]}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":{}}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{}]]}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[[null,{},"id"]]}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{},null]]}"#,
        r#"{"using":[null],"methodCalls":[]}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[],"createdIds":null}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[],"createdIds":{"a":null}}"#,
    ] {
        let (status, ct, text, hit) = e.post_raw(Some(&token), bad).await;
        assert_eq!(
            (status, ct.as_str(), hit),
            (400, "application/problem+json", false),
            "{bad}"
        );
        assert!(text.ends_with('\n'));
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            doc,
            crate::jmap_checks::problem("notRequest", 400, "invalid JMAP request")
        );
    }

    // The byte cap is enforced before JSON decoding.
    let huge = " ".repeat(10_000_001);
    let (status, ct, text, hit) = e.post_raw(Some(&token), &huge).await;
    assert_eq!(
        (status, ct.as_str(), hit),
        (400, "application/problem+json", false)
    );
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        doc,
        wire::limit("maxSizeRequest", "request exceeds 10,000,000 bytes")
    );

    // 4. null / empty using -> 400 notRequest.
    for req in ["{}", r#"{"using":[],"methodCalls":[]}"#] {
        let (status, ct, text, hit) = e.post_raw(Some(&token), req).await;
        assert_eq!(
            (status, ct.as_str(), hit),
            (400, "application/problem+json", false),
            "{req}"
        );
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["type"], "urn:ietf:params:jmap:error:notRequest");
        assert_eq!(doc["detail"], "'using' array must not be empty");
    }

    // An explicitly empty batch is valid. An absent array is not.
    for req in [
        r#"{"using":["urn:ietf:params:jmap:core"]}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":null}"#,
        r#"{"using":["urn:ietf:params:jmap:core"],"MethodCalls":[]}"#,
    ] {
        let (status, ct, text, hit) = e.post_raw(Some(&token), req).await;
        assert_eq!(
            (status, ct.as_str(), hit),
            (400, "application/problem+json", false),
            "{req}"
        );
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["type"], "urn:ietf:params:jmap:error:notRequest");
        assert_eq!(doc["detail"], "'methodCalls' array is required");
    }

    // The entire request fails on the 33rd call.
    let calls: Vec<_> = (0..33)
        .map(|i| json!(["Core/echo", {}, format!("c{i}")]))
        .collect();
    let over32 = json!({"using": ["urn:ietf:params:jmap:core"], "methodCalls": calls}).to_string();
    let (status, ct, text, hit) = e.post_raw(Some(&token), &over32).await;
    assert_eq!(
        (status, ct.as_str(), hit),
        (400, "application/problem+json", false)
    );
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        doc,
        wire::limit(
            "maxCallsInRequest",
            "maxCallsInRequest of 32 exceeded (33 calls)"
        )
    );

    // 6. Undeclared capability -> 400 unknownCapability.
    let missing_cap = json!({
        "using": ["urn:ietf:params:jmap:core"],
        "methodCalls": [["Email/get", {"accountId": e.a.mailbox.to_string()}, "c0"]]
    })
    .to_string();
    let (status, ct, text, hit) = e.post_raw(Some(&token), &missing_cap).await;
    assert_eq!(
        (status, ct.as_str(), hit),
        (400, "application/problem+json", false)
    );
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["type"], "urn:ietf:params:jmap:error:unknownCapability");
});

wave1_case!(http_multicall_batch_result_ref_and_created_ids, |e| {
    let token = e.token(e.a.user);
    let mb = e.a.mailbox.to_string();

    // 0-call HTTP envelope: always includes methodResponses: [], no @type / requestId / createdIds.
    let (status, empty_body, hit) = e
        .post(
            &token,
            r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[]}"#,
        )
        .await;
    assert_eq!((status, hit), (200, false));
    assert!(empty_body.ends_with('\n'));
    let empty_doc: Value = serde_json::from_str(&empty_body).unwrap();
    assert_eq!(empty_doc["methodResponses"], json!([]));
    assert!(empty_doc.get("@type").is_none());
    assert!(empty_doc.get("requestId").is_none());
    assert!(empty_doc.get("createdIds").is_none());

    // Multi-call batch: Email/query -> Email/get (#ids) -> Mailbox/set (create -> createdIds)
    // -> two Email/set updates -> Core/echo (HTML client_id).
    let batch = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [
            ["Email/query", {"accountId": mb, "filter": {"inMailbox": e.a.inbox.to_string()}}, "q0"],
            ["Email/get", {"accountId": mb, "#ids": {"resultOf": "q0", "name": "Email/query", "path": "/ids"}, "properties": ["id"]}, "g0"],
            ["Mailbox/set", {"accountId": mb, "create": {"k1": {"name": "Wave1Folder"}}}, "m0"],
            ["Email/set", {"accountId": mb, "update": {e.a.inbox_only.to_string(): {"keywords": {"$seen": true}}}}, "u0"],
            ["Email/set", {"accountId": mb, "update": {e.a.two_labels.to_string(): {"keywords": {"$flagged": true}}}}, "u1"],
            ["Core/echo", {"ok": true}, "<a>"]
        ]
    })
    .to_string();
    let before_receipts = common::operation_receipts(&e.owner).await.unwrap();
    let before_audits = e.audit_rows(e.a.mailbox).await;
    let (status, body, hit) = e.post(&token, &batch).await;
    assert_eq!((status, hit), (200, false));
    assert!(
        body.contains(r#""<a>""#),
        "the call ID is ordinary JSON text"
    );
    let doc: Value = serde_json::from_str(&body).unwrap();
    let resps = doc["methodResponses"].as_array().unwrap();
    assert_eq!(resps.len(), 6);
    assert_eq!(resps[0][0], "Email/query");
    assert_eq!(resps[1][0], "Email/get");
    assert_eq!(resps[1][1]["list"].as_array().unwrap().len(), 2);
    assert_eq!(resps[2][0], "Mailbox/set");
    let created_mb = resps[2][1]["created"]["k1"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(doc["createdIds"]["k1"], created_mb);
    assert_eq!(resps[3][0], "Email/set");
    assert_eq!(resps[4][0], "Email/set");
    assert!(
        resps[4][1]["updated"]
            .as_object()
            .is_some_and(|m| m.get(&e.a.two_labels.to_string()) == Some(&Value::Null)),
        "second mutator in batch must commit with its own OperationId: {body}"
    );
    assert_eq!(resps[5][0], "Core/echo");
    assert!(e.is_read(e.a.inbox_only).await);

    assert_eq!(
        common::operation_receipts(&e.owner).await.unwrap(),
        before_receipts
    );
    assert_eq!(
        e.audit_rows(e.a.mailbox).await,
        before_audits + 3,
        "Email/get + two Email/set calls write 3 mailbox_audit_log rows"
    );
    let distinct_email_ops: i64 = e
        .owner
        .query_one(
            "SELECT count(DISTINCT details->>'operation') \
             FROM mailbox_audit_log \
             WHERE mailbox_id = $1 AND action = 'email_set' AND details ? 'operation'",
            &[&e.a.mailbox],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        distinct_email_ops, 2,
        "two Email/set mutators in one batch must record 2 distinct OperationIds"
    );
});

enum Rejection {
    OversizedCall,
    OversizedRequest,
    TooManyCalls,
    Undeclared,
    Unsupported,
    UnsupportedEmpty,
}

/// RFC 8620 §§3.3, 3.6.1. Even unused capabilities must be supported.
/// A request-wide error must leave preceding mutators entirely untouched.
/// Method-level errors are covered separately below and retain their effects.
async fn assert_rejected_batch(e: &Env, websocket: bool, rejection: Rejection) {
    use crate::jmap_mail as mail;
    let mailbox = e.a.mailbox.to_string();
    let message = e.a.inbox_only;
    assert!(!e.is_read(message).await);
    let scope = mail::push_scope(&[&e.a, &e.b]);
    let watch = scope
        .watch(&e.db, &e.owner, &mail::channels(&e.a, &e.b))
        .await
        .unwrap();
    let mut using = vec!["urn:ietf:params:jmap:mail"];
    let mut calls = vec![
        json!(["Email/set",{"accountId":mailbox,"update":{message.to_string():{"keywords":{"$seen":true}}}},"first"]),
    ];
    let mut expected = match rejection {
        Rejection::OversizedCall => {
            let mut args = json!({"accountId":mailbox,"padding":""});
            args["padding"] = json!("x".repeat(2_000_001 - args.to_string().len()));
            calls.push(json!(["Email/get", args, "second"]));
            wire::limit(
                "maxSizeMethodArguments",
                "method arguments exceed 2,000,000 bytes",
            )
        }
        Rejection::OversizedRequest => {
            wire::limit("maxSizeRequest", "request exceeds 10,000,000 bytes")
        }
        Rejection::TooManyCalls => {
            calls.extend(
                (1..=32).map(|i| json!(["Email/get",{"accountId":mailbox,"ids":[]},i.to_string()])),
            );
            wire::limit(
                "maxCallsInRequest",
                "maxCallsInRequest of 32 exceeded (33 calls)",
            )
        }
        Rejection::Undeclared => {
            calls.push(json!(["Core/echo",{"input":"undeclared"},"second"]));
            wire::problem(
                "unknownCapability",
                400,
                "Capability not declared in 'using': urn:ietf:params:jmap:core",
            )
        }
        Rejection::Unsupported => {
            using.push("urn:example:unsupported");
            wire::problem(
                "unknownCapability",
                400,
                "Unsupported capability in 'using'",
            )
        }
        Rejection::UnsupportedEmpty => {
            using = vec!["urn:example:unsupported"];
            calls.clear();
            wire::problem(
                "unknownCapability",
                400,
                "Unsupported capability in 'using'",
            )
        }
    };
    let mut batch = json!({"using":using, "methodCalls":calls});
    if websocket {
        batch["@type"] = json!("Request");
        batch["id"] = json!("reject-whole-batch");
        expected["@type"] = json!("RequestError");
        expected["requestId"] = json!("reject-whole-batch");
    }
    let mut body = batch.to_string();
    if matches!(rejection, Rejection::OversizedRequest) {
        body.push_str(&" ".repeat(10_000_001 - body.len()));
    }
    assert_batch(e, websocket, body, expected).await;
    watch
        .finish(&scope, &e.owner)
        .await
        .unwrap()
        .verify()
        .unwrap();
}

async fn assert_batch(e: &Env, websocket: bool, body: String, expected: Value) {
    let actual = send_batch(e, websocket, body, expected.get("type").is_some()).await;
    assert_eq!(actual, expected);
}

async fn send_batch(e: &Env, websocket: bool, body: String, problem: bool) -> Value {
    send_batch_as(e, e.a.user, websocket, body, problem).await
}

async fn send_batch_as(e: &Env, user: i64, websocket: bool, body: String, problem: bool) -> Value {
    let token = e.token(user);
    if websocket {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
        let mut request = format!("ws://{}/jmap/ws", e.gateway)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("cookie", format!("access_token={token}").parse().unwrap());
        let (mut socket, response) = tokio_tungstenite::connect_async(request).await.unwrap();
        wire::push::upgrade(&response).unwrap();
        socket.send(Message::Text(body.into())).await.unwrap();
        let reply = serde_json::from_str(&wire::push::text(&mut socket).await.unwrap()).unwrap();
        socket.close(None).await.unwrap();
        reply
    } else {
        let (status, ct, body, hit) = e.post_raw(Some(&token), &body).await;
        let (wanted_status, wanted_type) = if problem {
            (400, "application/problem+json")
        } else {
            (200, "application/json")
        };
        assert_eq!(
            (status, ct.as_str(), hit),
            (wanted_status, wanted_type, false)
        );
        serde_json::from_str(&body).unwrap()
    }
}

async fn method_responses(e: &Env, websocket: bool, calls: Value) -> Vec<Value> {
    method_responses_as(e, e.a.user, websocket, calls).await
}

async fn method_responses_as(e: &Env, user: i64, websocket: bool, calls: Value) -> Vec<Value> {
    let mut batch = json!({
        "using": ["urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
        "methodCalls": calls
    });
    if websocket {
        batch["@type"] = json!("Request");
        batch["id"] = json!("mail-batch");
    }
    let response = send_batch_as(e, user, websocket, batch.to_string(), false).await;
    if websocket {
        assert_eq!(response["@type"], "Response");
        assert_eq!(response["requestId"], "mail-batch");
    }
    let replies = response["methodResponses"].as_array().unwrap();
    assert_eq!(replies.len(), calls.as_array().unwrap().len(), "{response}");
    for (reply, call) in replies.iter().zip(calls.as_array().unwrap()) {
        assert_eq!(reply[2], call[2]);
    }
    replies.clone()
}

wave1_case!(
    preflight_accepts_advertised_limits_on_both_transports,
    |e| {
        // Exact boundaries in octets. Internal whitespace counts toward the raw
        // arguments, and trailing whitespace counts toward the entire request.
        let calls = (0..32)
            .map(|i| json!(["Core/echo", {}, i.to_string()]))
            .collect::<Vec<_>>();
        let mut batch = json!({
            "using":[
                "urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail","urn:ietf:params:jmap:calendars",
                "urn:ietf:params:jmap:contacts","urn:ietf:params:jmap:tasks","urn:ietf:params:jmap:submission",
                "urn:setjoin:params:jmap:reminders","urn:ietf:params:jmap:blob","urn:setjoin:params:jmap:mail"
            ],
            "methodCalls":calls
        });
        let session = wire::session(&e.owner, e.a.user, e.a.mailbox)
            .await
            .unwrap();
        for websocket in [false, true] {
            if websocket {
                batch["@type"] = json!("Request");
                batch["id"] = json!("boundary");
            }
            let args = format!("{{{}}}", " ".repeat(1_999_998));
            let mut body = batch.to_string().replacen("{}", &args, 1);
            body.push_str(&" ".repeat(10_000_000 - body.len()));
            let expected = wire::answer(
                &session,
                websocket.then_some("boundary"),
                json!(calls),
                None,
            );
            assert_batch(&e, websocket, body, expected).await;
        }
    }
);
wave1_case!(preflight_http_too_many_calls, |e| {
    assert_rejected_batch(&e, false, Rejection::TooManyCalls).await;
});
wave1_case!(preflight_websocket_too_many_calls, |e| {
    assert_rejected_batch(&e, true, Rejection::TooManyCalls).await;
});
wave1_case!(preflight_http_oversized_request, |e| {
    assert_rejected_batch(&e, false, Rejection::OversizedRequest).await;
});
wave1_case!(preflight_websocket_oversized_request, |e| {
    assert_rejected_batch(&e, true, Rejection::OversizedRequest).await;
});

// RFC 8620 §3.6.2. An unknown method has no capability to declare.
// Its own failure must leave subsequent method results in order.
async fn assert_unknown_method(e: &Env, websocket: bool) {
    let mut request = json!({
        "using":["urn:ietf:params:jmap:mail"],
        "methodCalls":[["Unknown/get",{},"unknown"],["Email/get",[1],"args"]]
    });
    if websocket {
        request["@type"] = json!("Request");
        request["id"] = json!("methods");
    }
    let session = wire::session(&e.owner, e.a.user, e.a.mailbox)
        .await
        .unwrap();
    let calls = json!([
        ["error", wire::problem("unknownMethod", 400, ""), "unknown"],
        [
            "error",
            wire::problem("invalidArguments", 400, "args must be a JSON object"),
            "args"
        ]
    ]);
    let expected = wire::answer(&session, websocket.then_some("methods"), calls, None);
    assert_batch(e, websocket, request.to_string(), expected).await;
}

wave1_case!(preflight_unknown_method_http, |e| {
    assert_unknown_method(&e, false).await;
});
wave1_case!(preflight_unknown_method_websocket, |e| {
    assert_unknown_method(&e, true).await;
});

wave1_case!(mail_entitlement_is_per_call_on_http_and_websocket, |e| {
    e.owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'mail',false) \
             ON CONFLICT(user_id,app) DO UPDATE SET enabled=false",
            &[&e.a.user],
        )
        .await
        .unwrap();
    let session = wire::session(&e.owner, e.a.user, e.a.mailbox)
        .await
        .unwrap();
    for websocket in [false, true] {
        let mut request = json!({
            "using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail",
                     "urn:ietf:params:jmap:submission","urn:setjoin:params:jmap:mail",
                     "urn:ietf:params:jmap:blob"],
            "methodCalls":[
                ["Email/get",{"accountId":e.b.mailbox.to_string()},"foreign"],
                ["Identity/get",{},"identity"],
                ["MailDraft/open",{},"draft"],
                ["QuickStep/apply",{},"vendor"],
                ["Blob/lookup",{},"attachment"],
                ["VacationResponse/set",{},"vacation"],
                ["Core/echo",{"ok":true},"echo"]
            ]
        });
        if websocket {
            request["@type"] = json!("Request");
            request["id"] = json!("mixed");
        }
        let denied = wire::problem("forbidden", 500, "access to this app is not permitted");
        let calls = json!([
            ["error",denied,"foreign"],["error",denied,"identity"],
            ["error",denied,"draft"],["error",denied,"vendor"],
            ["error",denied,"attachment"],["error",denied,"vacation"],
            ["Core/echo",{"ok":true},"echo"]
        ]);
        let expected = wire::answer(&session, websocket.then_some("mixed"), calls, None);
        assert_batch(&e, websocket, request.to_string(), expected).await;
    }
});

// ARCH-042 §2. RFC 8620 §3.6.2 keeps a retired method local to its own call.
wave1_case!(retired_mail_methods_on_http_and_websocket, |e| {
    let session = wire::session(&e.owner, e.a.user, e.a.mailbox)
        .await
        .unwrap();
    for websocket in [false, true] {
        let mut request = json!({
            "using":["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls":[
                ["Continuity/get", {}, "get"],
                ["Core/echo", {"n":1}, "before"],
                ["Continuity/present", {}, "present"],
                ["Email/recoveryReceipt", {"ids":[]}, "receipt"],
                ["Core/echo", {"n":2}, "after"]
            ]
        });
        if websocket {
            request["@type"] = json!("Request");
            request["id"] = json!("retired");
        }
        let unknown = wire::problem("unknownMethod", 400, "");
        let calls = json!([
            ["error", unknown, "get"],
            ["Core/echo", {"n":1}, "before"],
            ["error", unknown, "present"],
            ["error", unknown, "receipt"],
            ["Core/echo", {"n":2}, "after"]
        ]);
        let expected = wire::answer(&session, websocket.then_some("retired"), calls, None);
        assert_batch(&e, websocket, request.to_string(), expected).await;
    }
});

// RFC 8887 §§4.3.3–4.3.4. An empty string is still a supplied id.
async fn assert_ws_correlation(e: &Env, id: Option<&str>) {
    let session = wire::session(&e.owner, e.a.user, e.a.mailbox)
        .await
        .unwrap();
    for (calls, mut expected) in [
        (
            json!([["Core/echo", {}, false]]),
            wire::problem("notRequest", 400, "invalid JMAP request"),
        ),
        (
            json!(vec![json!(["Core/echo", {}, "c"]); 33]),
            wire::limit(
                "maxCallsInRequest",
                "maxCallsInRequest of 32 exceeded (33 calls)",
            ),
        ),
        (
            json!([]),
            json!({"@type":"Response","sessionState":session}),
        ),
    ] {
        let mut request =
            json!({"@type":"Request","using":["urn:ietf:params:jmap:core"],"methodCalls":calls});
        if expected.get("type").is_some() {
            expected["@type"] = json!("RequestError");
        }
        if let Some(id) = id {
            request["id"] = json!(id);
            expected["requestId"] = json!(id);
        }
        assert_batch(e, true, request.to_string(), expected).await;
    }
}
wave1_case!(preflight_websocket_empty_request_id, |e| {
    assert_ws_correlation(&e, Some("")).await;
});
wave1_case!(preflight_websocket_absent_request_id, |e| {
    assert_ws_correlation(&e, None).await;
});

wave1_case!(preflight_http_undeclared_capability, |e| {
    assert_rejected_batch(&e, false, Rejection::Undeclared).await;
});
wave1_case!(preflight_http_oversized_call, |e| {
    assert_rejected_batch(&e, false, Rejection::OversizedCall).await;
});
wave1_case!(preflight_websocket_undeclared_capability, |e| {
    assert_rejected_batch(&e, true, Rejection::Undeclared).await;
});
wave1_case!(preflight_websocket_oversized_call, |e| {
    assert_rejected_batch(&e, true, Rejection::OversizedCall).await;
});
wave1_case!(preflight_http_unsupported_capability_before_write, |e| {
    assert_rejected_batch(&e, false, Rejection::Unsupported).await;
});
wave1_case!(
    preflight_websocket_unsupported_capability_before_write,
    |e| {
        assert_rejected_batch(&e, true, Rejection::Unsupported).await;
    }
);
wave1_case!(preflight_http_unsupported_capability_empty_batch, |e| {
    assert_rejected_batch(&e, false, Rejection::UnsupportedEmpty).await;
});
wave1_case!(
    preflight_websocket_unsupported_capability_empty_batch,
    |e| {
        assert_rejected_batch(&e, true, Rejection::UnsupportedEmpty).await;
    }
);

wave1_case!(
    preflight_prevents_partial_writes_when_later_call_defers,
    |e| {
        let token = e.token(e.a.user);
        let mb = e.a.mailbox.to_string();

        // Case A (#356 Wave 3): Email/set (seen) followed by Email/set with #create ref
        // commits the read flag and returns invalidResultReference for the second call.
        let req_create = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [
            ["Email/set", {"accountId": mb, "update": {e.a.inbox_only.to_string(): {"keywords": {"$seen": true}}}}, "c0"],
            ["Email/set", {"accountId": mb, "#create": {"resultOf": "c0", "name": "Email/set", "path": "/created"}}, "c1"]
        ]
    })
    .to_string();
        let (status, body_a, hit) = e.post(&token, &req_create).await;
        assert_eq!((status, hit), (200, false));
        assert!(e.is_read(e.a.inbox_only).await);
        let doc_a: Value = serde_json::from_str(&body_a).unwrap();
        assert_eq!(doc_a["methodResponses"][0][0], "Email/set");
        assert_eq!(doc_a["methodResponses"][1][0], "error");
        assert_eq!(
            doc_a["methodResponses"][1][1]["type"],
            "urn:ietf:params:jmap:error:invalidResultReference"
        );
        e.owner
            .execute(
                "UPDATE messages SET is_read = FALSE WHERE id = $1 AND mailbox_id = $2",
                &[&e.a.inbox_only, &e.a.mailbox],
            )
            .await
            .unwrap();

        // Case A2 (#356 Wave 3): Email/set followed by EmailSubmission/set with #create ref
        // commits the read flag and returns invalidResultReference for the second call.
        let req_sub_ref = json!({
            "using": ["urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [
                ["Email/set", {"accountId": mb, "update": {e.a.inbox_only.to_string(): {"keywords": {"$seen": true}}}}, "c0"],
                ["EmailSubmission/set", {"accountId": mb, "#create": {"resultOf": "c0", "name": "Email/set", "path": "/created"}}, "c1"]
            ]
        })
        .to_string();
        let (status, body_a2, hit) = e.post(&token, &req_sub_ref).await;
        assert_eq!((status, hit), (200, false));
        assert!(e.is_read(e.a.inbox_only).await);
        let doc_a2: Value = serde_json::from_str(&body_a2).unwrap();
        assert_eq!(doc_a2["methodResponses"][0][0], "Email/set");
        assert_eq!(doc_a2["methodResponses"][1][0], "error");
        assert_eq!(
            doc_a2["methodResponses"][1][1]["type"],
            "urn:ietf:params:jmap:error:invalidResultReference"
        );
        e.owner
            .execute(
                "UPDATE messages SET is_read = FALSE WHERE id = $1 AND mailbox_id = $2",
                &[&e.a.inbox_only, &e.a.mailbox],
            )
            .await
            .unwrap();

        // Case B (#328 Wave 2b): Email/set followed by EmailSubmission/set targeting message with
        // has_attachments=true runs through the same batch executor.
        e.owner
            .execute(
                "UPDATE messages SET has_attachments = TRUE WHERE id = $1 AND mailbox_id = $2",
                &[&e.a.two_labels, &e.a.mailbox],
            )
            .await
            .unwrap();
        let req_attach = json!({
        "using": ["urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
        "methodCalls": [
            ["Email/set", {"accountId": mb, "update": {e.a.inbox_only.to_string(): {"keywords": {"$seen": true}}}}, "c0"],
            ["EmailSubmission/set", {"accountId": mb, "create": {"s1": {"emailId": e.a.two_labels.to_string()}}}, "c1"]
        ]
    })
    .to_string();
        let (status, _, hit) = e.post(&token, &req_attach).await;
        assert_eq!((status, hit), (200, false));
        assert!(e.is_read(e.a.inbox_only).await);

        // Reset inbox_only $seen, then Case C (#328 Wave 2b): Email/set followed by Email/get (#ids)
        // in mailbox with smime-encrypted message runs NATIVELY and returns decryptState='no_key'.
        e.owner
            .execute(
                "UPDATE messages SET is_read = FALSE WHERE id = $1 AND mailbox_id = $2",
                &[&e.a.inbox_only, &e.a.mailbox],
            )
            .await
            .unwrap();
        let audit_before_c = e.audit_rows(e.a.mailbox).await;
        e.owner
        .execute(
            "UPDATE messages SET crypto_type = 'smime-encrypted' WHERE id = $1 AND mailbox_id = $2",
            &[&e.a.two_labels, &e.a.mailbox],
        )
        .await
        .unwrap();
        let req_enc_ref = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [
            ["Email/set", {"accountId": mb, "update": {e.a.inbox_only.to_string(): {"keywords": {"$seen": true}}}}, "c0"],
            ["Email/query", {"accountId": mb, "filter": {"inMailbox": e.a.inbox.to_string()}}, "q0"],
            ["Email/get", {"accountId": mb, "#ids": {"resultOf": "q0", "name": "Email/query", "path": "/ids"}}, "g0"]
        ]
    })
    .to_string();
        let (status, body_c, hit) = e.post(&token, &req_enc_ref).await;
        assert_eq!((status, hit), (200, false));
        assert!(e.is_read(e.a.inbox_only).await);
        assert!(e.audit_rows(e.a.mailbox).await > audit_before_c);
        let doc_c: Value = serde_json::from_str(&body_c).unwrap();
        let list_c = doc_c["methodResponses"][2][1]["list"].as_array().unwrap();
        let encrypted_id = e.a.two_labels.to_string();
        let enc_entry = list_c
            .iter()
            .find(|item| item["id"] == encrypted_id)
            .expect("encrypted email present in Email/get");
        assert_eq!(enc_entry["decryptState"], "no_key");
    }
);

// #924. The filter refines an authorized mailbox. It never supplies a grant.
wave1_case!(all_mail_delegation_requires_a_live_read_grant, |e| {
    let principal = e.token(e.a.user);
    let account = e.b.mailbox.to_string();
    let archive = fixture::message(&e.owner, e.b.mailbox, e.b.inbox, &[], false)
        .await
        .unwrap();
    let trash: i64 = e
        .owner
        .query_one(
            "SELECT id FROM tags WHERE mailbox_id=$1 AND name='Trash'",
            &[&e.b.mailbox],
        )
        .await
        .unwrap()
        .get(0);
    fixture::message(&e.owner, e.b.mailbox, e.b.inbox, &[trash], false)
        .await
        .unwrap();
    let query = json!(["Email/query", {"accountId":account,"filter":{"inAllMail":true}}, "q"]);
    let direct = json!(["Email/get", {"accountId":account,"ids":[archive.to_string()],"properties":["id"]}, "g"]);
    let read_page = json!(["Email/get", {
        "accountId":account,
        "#ids":{"resultOf":"q","name":"Email/query","path":"/ids"},
        "properties":["id"]
    }, "g"]);
    let request = |get: &Value| {
        json!({
            "using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls":[query,get]
        })
        .to_string()
    };
    for phase in ["denied", "allowed", "revoked"] {
        if phase == "allowed" {
            e.grant(e.b.mailbox, e.a.user, e.b.user, "read").await;
        } else if phase == "revoked" {
            e.revoke(e.b.mailbox, e.a.user).await;
        }
        let allowed = phase == "allowed";
        let before = e.audit_rows(e.b.mailbox).await;
        let body = request(if allowed { &read_page } else { &direct });
        let (status, raw, hit) = e.post(&principal, &body).await;
        assert_eq!((status, hit), (200, false), "{phase}");
        let response: Value = serde_json::from_str(&raw).unwrap();
        let replies = response["methodResponses"].as_array().unwrap();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0][2], "q");
        assert_eq!(replies[1][2], "g");
        if allowed {
            let ids = [archive, e.b.inbox_only, e.b.two_labels].map(|id| id.to_string());
            assert_eq!(replies[0][0], "Email/query");
            assert_eq!(replies[0][1]["accountId"], account);
            assert_eq!(replies[0][1]["total"], 3);
            assert_eq!(replies[0][1]["position"], 0);
            assert_eq!(replies[0][1]["ids"], json!(ids));
            assert_eq!(replies[1][0], "Email/get");
            assert_eq!(replies[1][1]["accountId"], account);
            let list = replies[1][1]["list"].as_array().unwrap();
            assert_eq!(list.len(), 3);
            for (row, expected) in list.iter().zip(ids) {
                assert_eq!(row["id"], expected);
            }
            assert_eq!(e.audit_rows(e.b.mailbox).await, before + 1);
        } else {
            for reply in replies {
                assert_eq!(reply[0], "error");
                assert_eq!(
                    reply[1]["type"],
                    "urn:ietf:params:jmap:error:accountNotFound"
                );
                assert!(reply[1].get("ids").is_none() && reply[1].get("list").is_none());
            }
            assert_eq!(e.audit_rows(e.b.mailbox).await, before);
        }
    }
});

#[path = "jmap_batch_delegate/mailbox_tree.rs"]
mod mailbox_tree;

async fn mailbox_state(e: &Env, mailbox: i64) -> String {
    e.owner
        .query_one(
            "SELECT jmap_mailbox_state::text FROM mailboxes WHERE id = $1",
            &[&mailbox],
        )
        .await
        .unwrap()
        .get(0)
}

async fn snoozes(e: &Env, mailbox: i64) -> Vec<(i64, String)> {
    e.owner
        .query(
            "SELECT (payload->>'message_id')::bigint, fire_at::text FROM scheduled_actions \
             WHERE mailbox_id = $1 AND action_kind = 'snooze' ORDER BY id",
            &[&mailbox],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect()
}

#[path = "jmap_batch_delegate/email_set.rs"]
mod email_set;

wave1_case!(conditional_sets_lock_and_isolate_snooze_errors, |e| {
    let account = e.a.mailbox.to_string();
    let ordinary = e.a.inbox_only.to_string();
    let snoozed = e.a.two_labels.to_string();
    let foreign = e.b.inbox_only.to_string();
    for websocket in [false, true] {
        let before = fixture::snapshot(&e.owner, e.a.mailbox).await.unwrap();
        let other = fixture::snapshot(&e.owner, e.b.mailbox).await.unwrap();
        let tags = mailbox_state(&e, e.a.mailbox).await;
        let audits = e.audit_rows(e.a.mailbox).await;
        let actions = snoozes(&e, e.a.mailbox).await;
        let state = before.email_state.to_string();
        let stale = format!("0{state}");
        let seen = !before.is_read[&e.a.inbox_only];
        let future = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(2)).to_string();
        let label = format!("Conditional {websocket}");
        let calls = json!([
            ["Email/set", {"accountId":account,"ifInState":stale,
                "update":{ordinary.clone():{"keywords":{"$seen":seen}}}}, "seen"],
            ["Email/set", {"accountId":account,"ifInState":stale,
                "create":{"draft":{"subject":"must not commit"}},
                "update":{snoozed.clone():{"snoozeUntil":future}},"destroy":[ordinary]}, "mixed"],
            ["Mailbox/set", {"accountId":account,"ifInState":format!("0{tags}"),
                "create":{"x":{"name":label}}}, "mailbox"],
            ["Identity/set", {"accountId":account,"ifInState":tags,
                "update":{"1":{"name":"invalid"}}}, "identity"]
        ]);
        let rejected = method_responses(&e, websocket, calls).await;
        for reply in &rejected[..3] {
            assert_eq!(reply[0], "error", "{reply}");
            assert_eq!(reply[1]["type"], "urn:ietf:params:jmap:error:stateMismatch");
        }
        assert_eq!(rejected[3][0], "error");
        assert_eq!(
            rejected[3][1]["type"],
            "urn:ietf:params:jmap:error:invalidArguments"
        );
        assert_eq!(
            fixture::snapshot(&e.owner, e.a.mailbox).await.unwrap(),
            before
        );
        assert_eq!(mailbox_state(&e, e.a.mailbox).await, tags);
        assert_eq!(e.audit_rows(e.a.mailbox).await, audits);
        assert_eq!(snoozes(&e, e.a.mailbox).await, actions);

        let calls = json!([
            ["Mailbox/set", {"accountId":account,"ifInState":tags,
                "create":{"x":{"name":label}}}, "mailbox"],
            ["Email/set", {"accountId":account,"ifInState":state,
                "update":{ordinary.clone():{"keywords":{"$seen":seen}}}}, "seen"],
            ["Email/set", {"accountId":account,"ifInState":state,
                "update":{ordinary.clone():{"keywords":{"$seen":!seen}}}}, "stale-retry"]
        ]);
        let accepted = method_responses(&e, websocket, calls).await;
        assert_eq!(accepted[0][0], "Mailbox/set", "{accepted:?}");
        assert!(accepted[0][1]["created"]["x"]["id"].is_string());
        assert_eq!(accepted[0][1]["oldState"], tags);
        assert_ne!(accepted[0][1]["newState"], tags);
        assert_eq!(
            accepted[0][1]["newState"],
            mailbox_state(&e, e.a.mailbox).await
        );
        assert_eq!(accepted[1][0], "Email/set", "{accepted:?}");
        assert_eq!(accepted[1][1]["oldState"], state);
        assert_eq!(accepted[1][1]["updated"], json!({ordinary.clone():null}));
        assert_eq!(accepted[2][0], "error");
        assert_eq!(
            accepted[2][1]["type"],
            "urn:ietf:params:jmap:error:stateMismatch"
        );
        let after_seen = fixture::snapshot(&e.owner, e.a.mailbox).await.unwrap();
        assert_eq!(after_seen.is_read[&e.a.inbox_only], seen);
        let current = after_seen.email_state.to_string();
        assert_eq!(accepted[1][1]["newState"], current);
        assert_eq!(e.audit_rows(e.a.mailbox).await, audits + 1);

        let calls = json!([["Email/set", {
            "accountId":account,"ifInState":current,
            "update":{
                snoozed.clone():{"snoozeUntil":future},
                ordinary.clone():{"snoozeUntil":"2001-01-01T00:00:00Z"},
                foreign.clone():{"snoozeUntil":future}
            }
        }, "snooze"]]);
        let replies = method_responses(&e, websocket, calls).await;
        assert_eq!(replies[0][0], "Email/set", "{replies:?}");
        let result = &replies[0][1];
        assert_eq!(result["oldState"], current);
        assert_eq!(result["updated"], json!({snoozed.clone():null}));
        assert_eq!(result["notUpdated"][&ordinary]["type"], "invalidArguments");
        assert_eq!(result["notUpdated"][&foreign]["type"], "notFound");
        let after = fixture::snapshot(&e.owner, e.a.mailbox).await.unwrap();
        assert_eq!(after.email_state, after_seen.email_state + 1);
        assert_eq!(result["newState"], after.email_state.to_string());
        assert_eq!(e.audit_rows(e.a.mailbox).await, audits + 2);
        let scheduled = snoozes(&e, e.a.mailbox).await;
        assert_eq!(scheduled.len(), 1);
        assert_eq!(scheduled[0].0, e.a.two_labels);
        assert_eq!(
            fixture::snapshot(&e.owner, e.b.mailbox).await.unwrap(),
            other
        );
    }
});

fn identity_scope(e: &Env) -> crate::jmap_effects::Scope {
    let mut scope = crate::jmap_mail::push_scope(&[&e.a, &e.b]);
    scope.mailbox(&[
        "aliases",
        "mailbox_address_claims",
        "mailbox_delegates",
        "scheduled_actions",
        "outbound_queue",
        "outbound_queue_hot",
    ]);
    scope.include("recipient_smime_certs", "owner_user_id=ANY($2)");
    scope
}

async fn add_identity_alias(e: &Env, account: &Account, name: &str) -> i64 {
    e.owner.query_one(
        "INSERT INTO aliases(mailbox_id,domain_id,email,display_name,signature,reply_to)
         SELECT id,domain_id,$3::text || '-' || id::text || '@oracle.test',$3,'Initial','old@oracle.test'
         FROM mailboxes WHERE id=$1 AND user_id=$2 RETURNING id",
        &[&account.mailbox, &account.user, &name],
    ).await.unwrap().get(0)
}

wave1_case!(identity_changes_after_alias_edit_on_both_transports, |e| {
    let mailbox = e.a.mailbox.to_string();
    let primary = format!("i{}", e.a.user);
    let alias_id = add_identity_alias(&e, &e.a, "Edited").await;
    let alias = format!("a{alias_id}");
    let foreign = format!("a{}", add_identity_alias(&e, &e.b, "Foreign").await);
    add_identity_alias(&e, &e.a, "Untouched").await;
    let scope = identity_scope(&e);
    let mut channels = crate::jmap_mail::channels(&e.a, &e.b).to_vec();
    channels.extend(scope.mailboxes.iter().map(|id| format!("identity:{id}")));
    let resync = wire::problem(
        "cannotCalculateChanges",
        400,
        "client must resync (sinceState too old)",
    );
    let unchanged = |state: &str| {
        json!({"oldState":state,"newState":state,
        "hasMoreChanges":false,"created":[],"updated":[],"destroyed":[]})
    };
    for websocket in [false, true] {
        let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
        let name = if websocket {
            "WebSocket edit"
        } else {
            "HTTP edit"
        };
        let since = |call| json!({"resultOf":call,"name":"Identity/get","path":"/state"});
        let get = json!({"accountId":mailbox, "ids":[primary,alias,foreign],
            "properties":["id","name","signature","replyTo","isDefault"]});
        let calls = json!([
            ["Identity/get",get,"before"],
            ["Identity/changes",{"accountId":mailbox,"#sinceState":since("before")},"unchanged"],
            ["Identity/set",{"accountId":mailbox,"update":{
                alias.clone():{"name":name,"signature":name,"replyTo":"new@oracle.test"},
                foreign.clone():{"name":"Denied"}
            }},"edit"],
            ["Identity/changes",{"accountId":mailbox,"#sinceState":since("before")},"stale"],
            ["Identity/changes",{"accountId":mailbox,"sinceState":""},"empty"],
            ["Identity/changes",{"accountId":mailbox,"sinceState":"9223372036854775807"},"future"],
            ["Identity/changes",{"accountId":e.b.mailbox.to_string(),"sinceState":""},"foreign"],
            ["Identity/get",get,"after"],
            ["Identity/changes",{"accountId":mailbox,"#sinceState":since("after")},"current"]
        ]);
        let replies = method_responses(&e, websocket, calls).await;
        let mut effects = watch.finish(&scope, &e.owner).await.unwrap();
        let user = json!({"id":e.a.user});
        let key = json!({"mailbox_id":e.a.mailbox,"id":alias_id});
        let previous = effects.original("aliases", key.clone()).unwrap();
        let prior_user = effects.original("users", user.clone()).unwrap();
        let stamp = effects
            .stamp(&effects.committed("aliases", key.clone()).unwrap()["updated_at"])
            .unwrap();
        let token = |value: &Value| {
            value
                .as_str()
                .unwrap()
                .parse::<jiff::Timestamp>()
                .unwrap()
                .as_microsecond()
                .to_string()
        };
        let old = token(&prior_user["updated_at"]);
        let current = token(&stamp);
        assert_ne!(old, current);
        effects
            .patch(
                "aliases",
                key,
                json!({"display_name":name,"signature":name,
            "reply_to":"new@oracle.test","updated_at":stamp}),
            )
            .unwrap();
        effects
            .patch("users", user, json!({"updated_at":stamp}))
            .unwrap();
        let address = previous["email"].as_str().unwrap().to_ascii_lowercase();
        effects
            .bump(
                "mailbox_address_claims",
                json!({"mailbox_id":e.a.mailbox,
            "normalized_address":address,"address_kind":"alias"}),
                "generation",
                1,
            )
            .unwrap();
        effects.verify().unwrap();

        let primary_item = json!({"id":primary,"name":prior_user["display_name"],"isDefault":true});
        let prior_alias = json!({"id":alias,"isDefault":false,"name":previous["display_name"],
            "signature":previous["signature"],"replyTo":previous["reply_to"]});
        let edited = json!({"id":alias,"isDefault":false,"name":name,"signature":name,"replyTo":"new@oracle.test"});
        assert_eq!(
            replies[0],
            json!(["Identity/get",{"state":old,"list":[primary_item,prior_alias],"notFound":[foreign]},"before"])
        );
        assert_eq!(
            replies[1],
            json!(["Identity/changes", unchanged(&old), "unchanged"])
        );
        assert_eq!(
            replies[2],
            json!(["Identity/set",{"updated":{alias.clone():{"id":alias}},
            "notUpdated":{foreign.clone():{"type":"notFound","description":"Alias not found or not owned by this account"}}},"edit"])
        );
        for reply in &replies[3..6] {
            assert_eq!(reply[0], "error");
            assert_eq!(reply[1], resync);
        }
        assert_eq!(replies[6][0], "error");
        assert_eq!(
            replies[6][1],
            wire::problem(
                "accountNotFound",
                400,
                "accountId does not match authenticated user"
            )
        );
        assert_eq!(
            replies[7],
            json!(["Identity/get",{"state":current,"list":[primary_item,edited],"notFound":[foreign]},"after"])
        );
        assert_eq!(
            replies[8],
            json!(["Identity/changes", unchanged(&current), "current"])
        );
    }

    // The session's seconds still fit in bigint. Identity's microseconds overflow.
    e.owner
        .execute(
            "UPDATE users SET updated_at='294260-01-01 00:00:00+00' WHERE id=$1",
            &[&e.a.user],
        )
        .await
        .unwrap();
    for websocket in [false, true] {
        let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
        let replies = method_responses(
            &e,
            websocket,
            json!([
                ["Identity/changes",{"accountId":mailbox,"sinceState":"0"},"changes"],
                ["Identity/get",{"accountId":mailbox},"get"]
            ]),
        )
        .await;
        assert_eq!(
            replies[0],
            json!([
                "error",
                wire::problem("serverFail", 500, "user not found"),
                "changes"
            ])
        );
        assert_eq!(
            replies[1],
            json!([
                "error",
                wire::problem("serverFail", 500, "identity unavailable"),
                "get"
            ])
        );
        watch
            .finish(&scope, &e.owner)
            .await
            .unwrap()
            .verify()
            .unwrap();
    }
});

// RFC 8621 §7.3 compares the immutable Identity/get selector, including
// an alias the user later retires. Exercise actual creation on both mounts.
async fn schedule_identity(
    e: &Env,
    account: &Account,
    websocket: bool,
    identity: &str,
    explicit: bool,
    day: &str,
) -> String {
    let mailbox = account.mailbox.to_string();
    let found = method_responses_as(
        e,
        account.user,
        websocket,
        json!([["Identity/get",{"accountId":mailbox,"ids":[identity],
            "properties":["email"]},"sender"]]),
    )
    .await;
    assert_eq!(found[0][0], "Identity/get", "{found:?}");
    let sender = &found[0][1]["list"][0];
    assert_eq!(sender["id"], identity);
    let from = sender["email"].as_str().unwrap();
    let id = identity_draft(e, account, from).await;
    let mut entry = json!({"emailId":id.to_string(), "sendAt":day});
    if explicit {
        entry["identityId"] = sender["id"].clone();
    }
    let replies = method_responses_as(
        e,
        account.user,
        websocket,
        json!([["EmailSubmission/set",{"accountId":mailbox,"create":{"s":entry}},"schedule"]]),
    )
    .await;
    assert_eq!(replies[0][0], "EmailSubmission/set", "{replies:?}");
    assert_eq!(replies[0][1]["notCreated"], json!({}), "{replies:?}");
    let created = &replies[0][1]["created"]["s"];
    assert_eq!(created["id"], id.to_string());
    assert_eq!(created["undoStatus"], "pending");
    id.to_string()
}

async fn identity_draft(e: &Env, account: &Account, from: &str) -> i64 {
    let drafts: i64 = e
        .owner
        .query_one("SELECT get_tag_id('Drafts',$1)", &[&account.mailbox])
        .await
        .unwrap()
        .get(0);
    let id = fixture::message(&e.owner, account.mailbox, drafts, &[drafts], true)
        .await
        .unwrap();
    assert_eq!(
        e.owner
            .execute(
                "UPDATE messages SET is_draft=true, submission_handed_off=false,
                 from_addr=$3, to_addrs='[{\"email\":\"receiver@outside.test\"}]',
                 cc_addrs='[]',bcc_addrs='[]' WHERE mailbox_id=$1 AND id=$2",
                &[&account.mailbox, &id, &from],
            )
            .await
            .unwrap(),
        1
    );
    id
}

async fn pending_submission(e: &Env, account: &Account, id: i64, day: &str) {
    e.owner
        .query_one(
            "SELECT enqueue_scheduled_action('send',$3::text::timestamptz,
            jsonb_build_object('message_id',id,'received_at',received_at),mailbox_id)
         FROM messages WHERE mailbox_id=$1 AND id=$2",
            &[&account.mailbox, &id, &day],
        )
        .await
        .unwrap();
}

wave1_case!(
    submission_identity_filters_and_totals_on_both_transports,
    |e| {
        assert_ne!(e.a.user, e.a.mailbox);
        let mailbox = e.a.mailbox.to_string();
        let primary = format!("i{}", e.a.user);
        let alias = format!("a{}", add_identity_alias(&e, &e.a, "Alias").await);
        let first =
            schedule_identity(&e, &e.a, false, &primary, true, "2099-01-02T03:04:05Z").await;
        let second =
            schedule_identity(&e, &e.a, true, &primary, false, "2099-01-03T03:04:05Z").await;
        pending_submission(&e, &e.b, e.b.inbox_only, "2099-01-01T03:04:05Z").await;
        let state = fixture::snapshot(&e.owner, e.a.mailbox)
            .await
            .unwrap()
            .email_state
            .to_string();
        let scope = identity_scope(&e);
        let page = |position, total, ids: Value| {
            json!({"accountId":mailbox,
        "queryState":state,"canCalculateChanges":false,"position":position,"total":total,"ids":ids})
        };
        for websocket in [false, true] {
            let watch = scope
                .watch(&e.db, &e.owner, &crate::jmap_mail::channels(&e.a, &e.b))
                .await
                .unwrap();
            let mut calls = vec![
                json!(["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[primary]}},"owned"]),
                json!(["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[alias,primary,primary]},
                "limit":1,"position":1},"page"]),
                json!(["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[primary],
                "emailIds":[second],"undoStatus":"pending"}},"email"]),
                json!(["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[primary],
                "before":"2099-01-03T00:00:00Z"}},"date"]),
                json!(["EmailSubmission/query",{"accountId":mailbox,"filter":[]},"invalid"]),
            ];
            for ids in [
                json!([alias]),
                json!([mailbox]),
                json!([format!("i{}", e.a.mailbox)]),
                json!([format!("i{}", e.b.user)]),
                json!([format!("d{}", e.a.mailbox)]),
                json!([format!("i0{}", e.a.user)]),
                json!([]),
                json!([primary, null]),
                json!(["a9\0"]),
                json!([e.a.mailbox]),
                json!(primary),
                Value::Null,
            ] {
                calls.push(json!(["EmailSubmission/query",{"accountId":mailbox,
                "filter":{"identityIds":ids}},format!("none-{}", calls.len())]));
            }
            let replies = method_responses(&e, websocket, Value::Array(calls)).await;
            for (index, expected) in [
                page(0, 2, json!([first, second])),
                page(1, 2, json!([second])),
                page(0, 1, json!([second])),
                page(0, 1, json!([first])),
            ]
            .into_iter()
            .enumerate()
            {
                assert_eq!(replies[index][0], "EmailSubmission/query");
                assert_eq!(replies[index][1], expected);
            }
            assert_eq!(
                replies[4],
                json!([
                    "error",
                    wire::problem("invalidArguments", 400, "filter must be an object"),
                    "invalid"
                ])
            );
            for reply in &replies[5..] {
                assert_eq!(reply[0], "EmailSubmission/query");
                assert_eq!(reply[1], page(0, 0, json!([])));
            }
            watch
                .finish(&scope, &e.owner)
                .await
                .unwrap()
                .verify()
                .unwrap();
        }
    }
);

// Same-person admission allows an alias to repeat the primary address.
// RFC 8621 §7.3 still distinguishes the two Identity/get IDs.
wave1_case!(
    submission_identity_distinguishes_alias_at_primary_address,
    |e| {
        let mailbox = e.a.mailbox.to_string();
        let primary = format!("i{}", e.a.user);
        let alias_id: i64 = e
            .owner
            .query_one(
                "INSERT INTO aliases(mailbox_id,domain_id,email,is_primary)
                 SELECT id,domain_id,email,false FROM mailboxes
                 WHERE id=$1 AND user_id=$2 AND is_primary RETURNING id",
                &[&e.a.mailbox, &e.a.user],
            )
            .await
            .unwrap()
            .get(0);
        let alias = format!("a{alias_id}");
        let named_alias =
            schedule_identity(&e, &e.a, false, &alias, true, "2099-01-01T00:00:00Z").await;
        let named_primary =
            schedule_identity(&e, &e.a, true, &primary, true, "2099-01-02T00:00:00Z").await;
        let omitted =
            schedule_identity(&e, &e.a, true, &alias, false, "2099-01-03T00:00:00Z").await;
        let scope = identity_scope(&e);
        for websocket in [false, true] {
            let watch = scope
                .watch(&e.db, &e.owner, &crate::jmap_mail::channels(&e.a, &e.b))
                .await
                .unwrap();
            let replies = method_responses(
                &e,
                websocket,
                json!([
                    ["Identity/get",{"accountId":mailbox,"ids":[primary,alias],"properties":["email"]},"same"],
                    ["EmailSubmission/get",{"accountId":mailbox,"ids":[named_alias,named_primary,omitted],
                        "properties":["identityId"]},"get"],
                    ["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[alias]}},"alias"],
                    ["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[primary]},
                        "position":1,"limit":1},"primary"]
                ]),
            )
            .await;
            let same = replies[0][1]["list"].as_array().unwrap();
            assert_eq!(same.len(), 2);
            assert_eq!(same[0]["id"], primary);
            assert_eq!(same[1]["id"], alias);
            assert!(same[0]["email"].is_string());
            assert_eq!(same[0]["email"], same[1]["email"]);
            assert_eq!(
                replies[1][1]["list"],
                json!([
                    {"id":named_alias,"identityId":alias},
                    {"id":named_primary,"identityId":primary},
                    {"id":omitted,"identityId":primary}
                ])
            );
            assert_eq!(replies[1][1]["notFound"], json!([]));
            assert_eq!(replies[2][1]["total"], 1);
            assert_eq!(replies[2][1]["ids"], json!([named_alias]));
            assert_eq!(replies[3][1]["total"], 2);
            assert_eq!(replies[3][1]["position"], 1);
            assert_eq!(replies[3][1]["ids"], json!([omitted]));
            watch
                .finish(&scope, &e.owner)
                .await
                .unwrap()
                .verify()
                .unwrap();
        }
    }
);

wave1_case!(
    submission_alias_identity_survives_replacement_on_both_transports,
    |e| {
        let mailbox = e.a.mailbox.to_string();
        let primary = format!("i{}", e.a.user);
        let alias_id = add_identity_alias(&e, &e.a, "Original").await;
        let alias = format!("a{alias_id}");
        let foreign = format!("a{}", add_identity_alias(&e, &e.b, "Foreign").await);
        let legacy = e.a.inbox_only.to_string();
        pending_submission(&e, &e.a, e.a.inbox_only, "2099-01-01T03:04:05Z").await;
        let first = schedule_identity(&e, &e.a, false, &alias, true, "2099-01-02T03:04:05Z").await;
        let middle =
            schedule_identity(&e, &e.a, true, &primary, true, "2099-01-03T03:04:05Z").await;
        let last = schedule_identity(&e, &e.a, true, &alias, false, "2099-01-04T03:04:05Z").await;
        let before = method_responses(
            &e,
            false,
            json!([["EmailSubmission/query",{"accountId":mailbox,
            "filter":{"identityIds":[alias]}},"alias"]]),
        )
        .await;
        assert_eq!(before[0][1]["ids"], json!([first, last]));
        assert_eq!(before[0][1]["total"], 2);
        assert_eq!(
            e.owner
                .execute(
                    "DELETE FROM aliases WHERE id=$1 AND mailbox_id=$2",
                    &[&alias_id, &e.a.mailbox],
                )
                .await
                .unwrap(),
            1
        );
        let replacement = format!("a{}", add_identity_alias(&e, &e.a, "Original").await);
        assert_ne!(replacement, alias);
        let scope = identity_scope(&e);
        for websocket in [false, true] {
            let watch = scope
                .watch(&e.db, &e.owner, &crate::jmap_mail::channels(&e.a, &e.b))
                .await
                .unwrap();
            let replies = method_responses(
            &e,
            websocket,
            json!([
                ["EmailSubmission/get",{"accountId":mailbox,
                    "ids":[legacy,first,first,middle,last,"99999999999","99999999999","bad","bad"],
                    "properties":["identityId"]},"identities"],
                ["EmailSubmission/get",{"accountId":mailbox,"ids":[first]},"default"],
                ["EmailSubmission/get",{"accountId":mailbox,"ids":[first],"properties":["emailId"]},"email"],
                ["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[alias,alias]},
                    "position":1,"limit":1},"alias-page"],
                ["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[primary]}},"primary"],
                ["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[primary,alias,"a9\0"]}},"all"],
                ["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[replacement,foreign]}},"others"],
                ["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[alias]},
                    "position":2,"limit":1},"past-end"],
                ["EmailSubmission/query",{"accountId":mailbox,
                    "filter":{"identityIds":[alias],"emailIds":[middle,last],"undoStatus":"pending"}},"combined"],
                ["EmailSubmission/query",{"accountId":mailbox},"unfiltered"]
            ]),
        )
        .await;
            assert_eq!(replies[0][0], "EmailSubmission/get");
            assert_eq!(
                replies[0][1]["list"],
                json!([
                    {"id":legacy},{"id":first,"identityId":alias},
                    {"id":middle,"identityId":primary},{"id":last,"identityId":alias}
                ])
            );
            assert_eq!(replies[0][1]["notFound"], json!(["99999999999", "bad"]));
            assert_eq!(
                replies[1][1]["list"],
                json!([{
                    "id":first,"emailId":first,"identityId":alias,"undoStatus":"pending",
                    "sendAt":"2099-01-02T03:04:05+00:00","undoSendBefore":null
                }])
            );
            assert_eq!(replies[2][1]["list"], json!([{"id":first,"emailId":first}]));
            for (reply, (position, total, ids)) in replies[3..].iter().zip([
                (1, 2, json!([last])),
                (0, 1, json!([middle])),
                (0, 3, json!([first, middle, last])),
                (0, 0, json!([])),
                (2, 2, json!([])),
                (0, 1, json!([last])),
                (0, 4, json!([legacy, first, middle, last])),
            ]) {
                assert_eq!(reply[0], "EmailSubmission/query", "{reply}");
                assert_eq!(reply[1]["position"], position);
                assert_eq!(reply[1]["total"], total);
                assert_eq!(reply[1]["ids"], ids);
            }
            watch
                .finish(&scope, &e.owner)
                .await
                .unwrap()
                .verify()
                .unwrap();
        }
    }
);

wave1_case!(
    submission_identity_rechecks_replacement_and_reads_committed_cancellation,
    |e| {
        let mailbox = e.a.mailbox.to_string();
        let alias = add_identity_alias(&e, &e.a, "Race").await;
        let address = format!("Race-{mailbox}@oracle.test");
        let draft = identity_draft(&e, &e.a, &address).await.to_string();
        let mut editor = e.db.connect().await.unwrap();
        let replacement = editor.transaction().await.unwrap();
        let blocker: i32 = replacement
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            replacement
                .execute(
                    "DELETE FROM aliases WHERE mailbox_id=$1 AND id=$2",
                    &[&e.a.mailbox, &alias],
                )
                .await
                .unwrap(),
            1
        );
        let next: i64 = replacement
            .query_one(
                "INSERT INTO aliases(mailbox_id,domain_id,email) VALUES($1,$2,$3) RETURNING id",
                &[&e.a.mailbox, &e.a.domain, &address],
            )
            .await
            .unwrap()
            .get(0);
        assert_ne!(next, alias);
        let create = |id| {
            json!([["EmailSubmission/set",{"accountId":mailbox,"create":{
        "s":{"emailId":draft,"identityId":format!("a{id}"),"sendAt":"2099-03-04T05:06:07Z"}
    }},"submit"]])
        };
        // The old row is still visible during preparation. Wait until the
        // worker itself reaches the parent/alias locks before committing.
        let request = method_responses(&e, false, create(alias));
        tokio::pin!(request);
        let waiting = async {
            loop {
                let row = e
                    .owner
                    .query_one(
                        "SELECT EXISTS (SELECT FROM pg_stat_activity
                 WHERE datname=current_database() AND wait_event_type='Lock'
                   AND $1=ANY(pg_blocking_pids(pid)) AND query=$2)",
                        &[&blocker, &setjoin_jmap::sql::SUBMISSION_SET.sql],
                    )
                    .await
                    .unwrap();
                if row.get::<_, bool>(0) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            premature = &mut request => panic!("submission escaped the alias lock: {premature:?}"),
            result = tokio::time::timeout(std::time::Duration::from_secs(7), waiting) => {
                result.expect("submission did not reach the worker lock");
            }
        }
        replacement.commit().await.unwrap();
        let stale = request.await;
        assert_eq!(stale[0][1]["created"], json!({}));
        assert_eq!(stale[0][1]["notCreated"]["s"]["type"], "invalidProperties");
        assert_eq!(stale[0][1]["oldState"], stale[0][1]["newState"]);
        let empty = method_responses(
            &e,
            true,
            json!([["EmailSubmission/query",{"accountId":mailbox},"empty"]]),
        )
        .await;
        assert_eq!(empty[0][1]["total"], 0);
        let scheduled = method_responses(&e, true, create(next)).await;
        assert_eq!(scheduled[0][1]["created"]["s"]["id"], draft);
        let calls = json!([
            ["EmailSubmission/get",{"accountId":mailbox,"ids":[draft,draft],"properties":["identityId"]},"get"],
            ["EmailSubmission/query",{"accountId":mailbox,"filter":{"identityIds":[format!("a{next}")]}},"query"]
        ]);
        let before = method_responses(&e, false, calls.clone()).await;
        assert_eq!(
            before[0][1]["list"],
            json!([{"id":draft,"identityId":format!("a{next}")}])
        );
        assert_eq!(before[0][1]["notFound"], json!([]));
        assert_eq!(before[1][1]["ids"], json!([draft]));
        assert_eq!(before[1][1]["total"], 1);
        let cancel = editor.transaction().await.unwrap();
        let id = draft.parse::<i64>().unwrap();
        let canceled: bool = cancel
            .query_one(
                "SELECT (public.message_cancel($1,$2)->>'cancelled')::boolean",
                &[&e.a.mailbox, &id],
            )
            .await
            .unwrap()
            .get(0);
        assert!(canceled);
        let during = method_responses(&e, true, calls.clone()).await;
        assert_eq!(during, before);
        cancel.commit().await.unwrap();
        let after = method_responses(&e, false, calls).await;
        assert_eq!(after[0][1]["list"], json!([]));
        assert_eq!(after[0][1]["notFound"], json!([draft]));
        assert_eq!(after[1][1]["ids"], json!([]));
        assert_eq!(after[1][1]["total"], 0);
        assert_eq!(after[0][1]["state"], after[1][1]["queryState"]);
        assert_ne!(before[0][1]["state"], after[0][1]["state"]);
    }
);

wave1_case!(
    delegated_submissions_do_not_disclose_personal_identities,
    |e| {
        let account = e.b.mailbox.to_string();
        let alias = format!("a{}", add_identity_alias(&e, &e.b, "Personal").await);
        let owned = schedule_identity(&e, &e.b, false, &alias, true, "2099-01-01T03:04:05Z").await;
        let scope = identity_scope(&e);
        for websocket in [false, true] {
            for mode in ["send_as", "send_on_behalf"] {
                e.grant(e.b.mailbox, e.a.user, e.b.user, mode).await;
                let sender = if mode == "send_as" { &e.b } else { &e.a };
                let from: String = e
                    .owner
                    .query_one(
                        "SELECT email::text FROM mailboxes WHERE id=$1 AND user_id=$2",
                        &[&sender.mailbox, &sender.user],
                    )
                    .await
                    .unwrap()
                    .get(0);
                let mut batch = json!({
                    "using":["urn:ietf:params:jmap:submission","urn:setjoin:params:jmap:mail"],
                    "methodCalls":[["EmailSubmission/set",{"accountId":account,"create":{"s":{
                        "delegateMode":mode,"sendAt":"2099-01-02T03:04:05Z",
                        "inlineEmail":{"from":[{"email":from}],"to":[{"email":"user@outside.test"}],
                            "subject":"Delegate","bodyValues":{"text":{"value":"pending"}}}
                    }}},"schedule"]]
                });
                if websocket {
                    batch["@type"] = json!("Request");
                    batch["id"] = json!("inline");
                }
                let sent = send_batch(&e, websocket, batch.to_string(), false).await;
                let created = &sent["methodResponses"][0][1]["created"]["s"];
                assert_eq!(created["undoStatus"], "pending", "{sent}");
                let staged = created["id"].as_str().unwrap();
                let watch = scope
                    .watch(&e.db, &e.owner, &crate::jmap_mail::channels(&e.a, &e.b))
                    .await
                    .unwrap();
                let calls = json!([
                    ["EmailSubmission/get",{"accountId":account,"ids":[owned,staged]},"meta"],
                    ["EmailSubmission/query",{"accountId":account},"all"],
                    ["EmailSubmission/query",{"accountId":account,"filter":{"identityIds":[
                        alias,account,format!("i{}",e.a.user),format!("i{}",e.b.user)
                    ]}},"private"],
                    ["Email/get",{"accountId":account,"ids":[owned,staged]},"body"]
                ]);
                let replies = method_responses(&e, websocket, calls.clone()).await;
                assert_eq!(
                    replies[0][1]["list"],
                    json!([
                        {"id":owned,"emailId":owned,"undoStatus":"pending",
                            "sendAt":"2099-01-01T03:04:05+00:00","undoSendBefore":null},
                        {"id":staged,"emailId":staged,"undoStatus":"pending",
                            "sendAt":"2099-01-02T03:04:05+00:00","undoSendBefore":null}
                    ])
                );
                assert_eq!(replies[0][1]["notFound"], json!([]));
                assert_eq!(replies[1][1]["total"], 2);
                assert_eq!(replies[1][1]["ids"], json!([owned, staged]));
                assert_eq!(replies[2][1]["total"], 0);
                assert_eq!(replies[2][1]["ids"], json!([]));
                assert_eq!(
                    replies[3][1]["type"],
                    "urn:ietf:params:jmap:error:forbidden"
                );
                watch
                    .finish(&scope, &e.owner)
                    .await
                    .unwrap()
                    .verify()
                    .unwrap();
                let undo = method_responses(
                    &e,
                    websocket,
                    json!([
                        ["EmailSubmission/cancel",{"accountId":account,"emailId":staged},"undo"]
                    ]),
                )
                .await;
                assert_eq!(undo[0][1]["restore"], "memory", "{undo:?}");
                e.revoke(e.b.mailbox, e.a.user).await;
                for denied in method_responses(&e, websocket, json!([calls[0], calls[2]])).await {
                    assert_eq!(
                        denied[1]["type"],
                        "urn:ietf:params:jmap:error:accountNotFound"
                    );
                }
            }
        }
    }
);

wave1_case!(send_only_mail_read_boundaries_on_both_transports, |e| {
    pending_submission(&e, &e.b, e.b.inbox_only, "2099-01-03T03:04:05Z").await;
    let scope = identity_scope(&e);
    let mb = e.b.mailbox.to_string();
    let id = e.b.inbox_only.to_string();
    let inbox = e.b.inbox.to_string();
    let calls = json!([
        ["Mailbox/get", {"accountId":mb,"ids":[inbox],"properties":[
            "myRights","totalEmails","unreadEmails","totalThreads","unreadThreads"
        ]}, "rights"],
        ["EmailSubmission/get", {"accountId":mb,"ids":[]}, "submissions"],
        ["EmailSubmission/query", {"accountId":mb}, "submission-ids"],
        ["EmailSubmission/query", {"accountId":mb,"filter":{"identityIds":[
            format!("i{}",e.a.user),format!("i{}",e.b.user),mb
        ]}}, "personal-ids"],
        ["Email/get", {"accountId":mb,"ids":[id]}, "email"],
        ["Email/query", {"accountId":mb,"filter":{"inMailbox":inbox}}, "inbox"],
        ["Email/query", {"accountId":mb}, "query"],
        ["Email/changes", {"accountId":mb,"sinceState":"0"}, "delta"],
        ["Email/deletedQuery", {"accountId":mb}, "deleted"],
        ["Thread/get", {"accountId":mb}, "threads"],
        ["Thread/changes", {"accountId":mb,"sinceState":"0"}, "thread-delta"],
        ["SearchSnippet/get", {"accountId":mb,"emailIds":[id],"filter":{"text":"test"}}, "text"],
        ["Mailbox/query", {"accountId":mb}, "tags"],
        ["Mailbox/changes", {"accountId":mb,"sinceState":"0"}, "tag-delta"]
    ]);
    for websocket in [false, true] {
        for permission in ["send_as", "send_on_behalf"] {
            e.grant(e.b.mailbox, e.a.user, e.b.user, permission).await;
            let before = e.audit_rows(e.b.mailbox).await;
            let watch = scope
                .watch(&e.db, &e.owner, &crate::jmap_mail::channels(&e.a, &e.b))
                .await
                .unwrap();
            let replies = method_responses(&e, websocket, calls.clone()).await;
            watch
                .finish(&scope, &e.owner)
                .await
                .unwrap()
                .verify()
                .unwrap();
            assert_eq!(replies[0][0], "Mailbox/get", "{replies:?}");
            let item = &replies[0][1]["list"][0];
            assert_eq!(item["id"], inbox);
            assert_eq!(item["myRights"]["maySubmit"], true);
            assert_eq!(item["myRights"]["mayReadItems"], false);
            assert_eq!(item.as_object().unwrap().len(), 2, "{item}");
            assert_eq!(replies[1][0], "EmailSubmission/get");
            assert_eq!(replies[2][0], "EmailSubmission/query");
            assert_eq!(replies[2][1]["ids"], json!([id]));
            assert_eq!(replies[2][1]["total"], 1);
            assert_eq!(replies[3][0], "EmailSubmission/query");
            assert_eq!(replies[3][1]["ids"], json!([]));
            assert_eq!(replies[3][1]["total"], 0);
            for reply in &replies[4..] {
                assert_eq!(reply[0], "error", "{permission} {reply}");
                assert_eq!(reply[1]["type"], "urn:ietf:params:jmap:error:forbidden");
                for field in ["list", "ids", "state", "newState", "queryState"] {
                    assert!(reply[1].get(field).is_none(), "{reply}");
                }
            }
            assert_eq!(e.audit_rows(e.b.mailbox).await, before);
            e.revoke(e.b.mailbox, e.a.user).await;
            let revoked =
                method_responses(&e, websocket, json!([calls[0], calls[1], calls[3]])).await;
            for reply in revoked {
                assert_eq!(reply[0], "error");
                assert_eq!(
                    reply[1]["type"],
                    "urn:ietf:params:jmap:error:accountNotFound"
                );
            }
        }
        for permission in ["read", "full_access"] {
            e.grant(e.b.mailbox, e.a.user, e.b.user, permission).await;
            let denied = method_responses(&e, websocket, json!([calls[2], calls[3]])).await;
            for reply in denied {
                assert_eq!(reply[0], "error");
                assert_eq!(reply[1]["type"], "urn:ietf:params:jmap:error:forbidden");
            }
            e.revoke(e.b.mailbox, e.a.user).await;
        }
    }
});

wave1_case!(non_family_delegated_matrix_under_force_rls, |e| {
    let delegate_token = e.token(e.a.user);
    let target_mb = e.b.mailbox.to_string();

    // Helper closures for method calls.
    let call = |using: &[&str], method: &str, args: Value| {
        json!({"using": using, "methodCalls": [[method, args, "c0"]]}).to_string()
    };

    // 1. No grant -> accountNotFound.
    let (_, body, hit) = e
        .post(
            &delegate_token,
            &call(
                &["urn:ietf:params:jmap:mail"],
                "Email/get",
                json!({"accountId": target_mb, "ids": [e.b.inbox_only.to_string()]}),
            ),
        )
        .await;
    assert!(!hit);
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["methodResponses"][0][0], "error");
    assert_eq!(
        doc["methodResponses"][0][1]["type"],
        "urn:ietf:params:jmap:error:accountNotFound"
    );

    // 2. A read grant permits content and Seen. Other mutations and submission remain forbidden.
    e.grant(e.b.mailbox, e.a.user, e.b.user, "read").await;

    for (using, method, args) in [
        (
            vec!["urn:ietf:params:jmap:mail"],
            "Email/get",
            json!({"accountId": target_mb, "ids": [e.b.inbox_only.to_string()]}),
        ),
        (
            vec!["urn:ietf:params:jmap:mail"],
            "Email/query",
            json!({"accountId": target_mb, "filter": {"inMailbox": e.b.inbox.to_string()}}),
        ),
        (
            vec!["urn:ietf:params:jmap:mail"],
            "Email/changes",
            json!({"accountId": target_mb, "sinceState": "0"}),
        ),
        (
            vec!["urn:ietf:params:jmap:mail"],
            "Mailbox/get",
            json!({"accountId": target_mb}),
        ),
        (
            vec!["urn:ietf:params:jmap:mail"],
            "Email/deletedQuery",
            json!({"accountId": target_mb}),
        ),
    ] {
        let (status, body, hit) = e.post(&delegate_token, &call(&using, method, args)).await;
        assert_eq!((status, hit), (200, false), "read perm on {method}");
        let doc: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(doc["methodResponses"][0][0], method, "{body}");
    }

    // Verify audit actor_user_id = delegate (a.user) and mailbox_id = target (b.mailbox).
    let audit_actor: i64 = e
        .owner
        .query_one(
            "SELECT actor_user_id FROM mailbox_audit_log WHERE mailbox_id = $1 ORDER BY id DESC LIMIT 1",
            &[&e.b.mailbox],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(audit_actor, e.a.user);

    for (using, method, args) in [
        (
            vec!["urn:ietf:params:jmap:mail"],
            "Email/set",
            json!({"accountId": target_mb, "update": {e.b.inbox_only.to_string(): {"keywords": {"$seen": true, "$flagged": true}}}}),
        ),
        (
            vec!["urn:ietf:params:jmap:mail"],
            "Mailbox/set",
            json!({"accountId": target_mb, "create": {"m1": {"name": "Blocked"}}}),
        ),
        (
            vec!["urn:ietf:params:jmap:submission"],
            "EmailSubmission/get",
            json!({"accountId": target_mb}),
        ),
        (
            vec!["urn:ietf:params:jmap:submission"],
            "EmailSubmission/set",
            json!({"accountId": target_mb, "create": {"s1": {"emailId": e.b.inbox_only.to_string()}}}),
        ),
        (
            vec!["urn:ietf:params:jmap:submission"],
            "Identity/set",
            json!({"accountId": target_mb, "create": {"i1": {"name": "x"}}}),
        ),
    ] {
        let (status, body, hit) = e.post(&delegate_token, &call(&using, method, args)).await;
        assert_eq!((status, hit), (200, false), "read perm blocks {method}");
        let doc: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(doc["methodResponses"][0][0], "error", "{method}: {body}");
        assert_eq!(
            doc["methodResponses"][0][1]["type"],
            "urn:ietf:params:jmap:error:forbidden"
        );
        assert_eq!(doc["methodResponses"][0][1]["status"], 500);
    }
    assert!(!e.is_read(e.b.inbox_only).await);

    // 3. Grant = "send_on_behalf": EmailSubmission/* admitted, Email/set & Identity/set still forbidden.
    e.grant(e.b.mailbox, e.a.user, e.b.user, "send_on_behalf")
        .await;
    let (status, body, hit) = e
        .post(
            &delegate_token,
            &call(
                &["urn:ietf:params:jmap:submission"],
                "EmailSubmission/get",
                json!({"accountId": target_mb}),
            ),
        )
        .await;
    assert_eq!((status, hit), (200, false));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][0],
        "EmailSubmission/get"
    );

    let (status, body, hit) = e
        .post(
            &delegate_token,
            &call(&["urn:ietf:params:jmap:submission"], "EmailSubmission/set", json!({"accountId": target_mb, "create": {"s1": {"emailId": e.b.inbox_only.to_string()}}})),
        )
        .await;
    assert_eq!((status, hit), (200, false));
    let sub_doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        sub_doc["methodResponses"][0][0], "EmailSubmission/set",
        "{body}"
    );

    let (_, body, hit) = e
        .post(
            &delegate_token,
            &call(&["urn:ietf:params:jmap:mail"], "Email/set", json!({"accountId": target_mb, "update": {e.b.inbox_only.to_string(): {"keywords": {"$seen": true}}}})),
        )
        .await;
    assert!(!hit);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][1]["type"],
        "urn:ietf:params:jmap:error:forbidden"
    );

    // 4. Replacing send_on_behalf with full_access permits mutation but revokes submission.
    e.grant(e.b.mailbox, e.a.user, e.b.user, "full_access")
        .await;
    let (status, body, hit) = e
        .post(
            &delegate_token,
            &call(&["urn:ietf:params:jmap:mail"], "Email/set", json!({"accountId": target_mb, "update": {e.b.inbox_only.to_string(): {"keywords": {"$seen": true}}}})),
        )
        .await;
    assert_eq!((status, hit), (200, false));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][0],
        "Email/set"
    );
    assert!(e.is_read(e.b.inbox_only).await);

    for (method, args) in [
        ("EmailSubmission/get", json!({"accountId": target_mb})),
        (
            "EmailSubmission/set",
            json!({"accountId": target_mb, "create": {"s1": {"emailId": e.b.inbox_only.to_string()}}}),
        ),
    ] {
        let (status, body, hit) = e
            .post(
                &delegate_token,
                &call(&["urn:ietf:params:jmap:submission"], method, args),
            )
            .await;
        assert_eq!((status, hit), (200, false), "{method}");
        let doc: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(doc["methodResponses"][0][0], "error", "{method}: {body}");
        assert_eq!(
            doc["methodResponses"][0][1]["type"],
            "urn:ietf:params:jmap:error:forbidden"
        );
    }

    let (_, body, hit) = e
        .post(
            &delegate_token,
            &call(
                &["urn:ietf:params:jmap:submission"],
                "Identity/set",
                json!({"accountId": target_mb, "create": {"i1": {"name": "x"}}}),
            ),
        )
        .await;
    assert!(!hit);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][1]["type"],
        "urn:ietf:params:jmap:error:forbidden"
    );

    // 5. Personal Gate enforcement on Identity/get (#261) and retired Email/recoveryReceipt.
    let (status, body, hit) = e
        .post(
            &delegate_token,
            &call(
                &["urn:ietf:params:jmap:submission"],
                "Identity/get",
                json!({"accountId": target_mb}),
            ),
        )
        .await;
    assert_eq!((status, hit), (200, false));
    let id_get_doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(id_get_doc["methodResponses"][0][0], "error", "{body}");
    assert_eq!(
        id_get_doc["methodResponses"][0][1]["type"], "urn:ietf:params:jmap:error:forbidden",
        "{body}"
    );

    let (status, body, hit) = e
        .post(
            &delegate_token,
            &call(
                &["urn:ietf:params:jmap:mail"],
                "Email/recoveryReceipt",
                json!({"accountId": "not-an-id", "ids": ["1"]}),
            ),
        )
        .await;
    assert_eq!((status, hit), (200, false));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][1]["type"],
        "urn:ietf:params:jmap:error:unknownMethod"
    );

    // 6. Delegated Email/get on smime-encrypted message executes natively under target_auth,
    // using the delegate's ($actor) keystore -> no_key (never borrows target owner's keys).
    e.owner
        .execute(
            "UPDATE messages SET crypto_type = 'smime-encrypted' WHERE id = $1 AND mailbox_id = $2",
            &[&e.b.two_labels, &e.b.mailbox],
        )
        .await
        .unwrap();
    let (status, body6, hit) = e
        .post(
            &delegate_token,
            &call(
                &["urn:ietf:params:jmap:mail"],
                "Email/get",
                json!({"accountId": target_mb, "ids": [e.b.two_labels.to_string()]}),
            ),
        )
        .await;
    assert_eq!((status, hit), (200, false));
    let doc6: Value = serde_json::from_str(&body6).unwrap();
    assert_eq!(
        doc6["methodResponses"][0][1]["list"][0]["decryptState"],
        "no_key"
    );

    // 7. Suspended target mailbox -> forbidden (500).
    e.set_suspended(e.b.mailbox, true).await;
    let (_, body, hit) = e
        .post(
            &delegate_token,
            &call(
                &["urn:ietf:params:jmap:mail"],
                "Mailbox/get",
                json!({"accountId": target_mb}),
            ),
        )
        .await;
    assert!(!hit);
    let susp_doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        susp_doc["methodResponses"][0][1]["type"],
        "urn:ietf:params:jmap:error:forbidden"
    );
    assert_eq!(susp_doc["methodResponses"][0][1]["status"], 500);
    e.set_suspended(e.b.mailbox, false).await;

    // 8. Revoked grant -> accountNotFound.
    e.revoke(e.b.mailbox, e.a.user).await;
    let (_, body, hit) = e
        .post(
            &delegate_token,
            &call(
                &["urn:ietf:params:jmap:mail"],
                "Mailbox/get",
                json!({"accountId": target_mb}),
            ),
        )
        .await;
    assert!(!hit);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][1]["type"],
        "urn:ietf:params:jmap:error:accountNotFound"
    );
});

wave1_case!(
    delegated_seen_batches_match_rights_and_commit_exact_effects,
    |e| {
        use crate::jmap_mail::{self as mail, Seen};
        use setjoin_contracts::ids::{ActorId, MailboxId};
        let account = e.b.mailbox.to_string();
        let message = e.b.two_labels.to_string();
        let other = e.b.inbox_only.to_string();
        let foreign = e.a.inbox_only.to_string();
        let tx = common::tx_factory(&e.exec, None);
        let scope = mail::push_scope(&[&e.a, &e.b]);
        let channels = mail::channels(&e.a, &e.b);
        // The expected changes belong to B's messages and tags but are audited to A.
        let delegated = Account {
            user: e.a.user,
            ..e.b.clone()
        };
        for websocket in [false, true] {
            e.grant(e.b.mailbox, e.a.user, e.b.user, "read").await;
            let principal = tx
                .mint_capability_mailbox(
                    ActorId::new(e.a.user).unwrap(),
                    MailboxId::new(e.b.mailbox).unwrap(),
                    "",
                    "",
                )
                .await
                .unwrap();
            assert!(principal.require_set_seen().is_ok());
            assert!(principal.require_mutate().is_err());
            let read = principal.require_read().unwrap();
            let initial = fixture::snapshot(&e.owner, e.b.mailbox)
                .await
                .unwrap()
                .email_state
                .to_string();
            let mixed = json!([
                ["Mailbox/get", {"accountId":account,"ids":[e.b.inbox.to_string()],"properties":["myRights"]}, "rights"],
                ["Email/set", {"accountId":account,"update":{message.clone():{"keywords":{"$seen":true,"$flagged":true}}}}, "mixed"],
                ["Email/set", {"accountId":account,"ifInState":format!("0{initial}"),
                    "update":{message.clone():{"keywords/$seen":true}}}, "opaque"],
                ["Email/set", {"accountId":account,"ifInState":initial,
                    "update":{message.clone():{"keywords":{"$seen":true}}}}, "seen"],
                ["Email/set", {"accountId":account,"ifInState":initial,
                    "update":{message.clone():{"keywords/$seen":false}}}, "stale"],
                ["Email/set", {"accountId":account,"update":{message.clone():{"keywords/$seen":false},
                    other.clone():{"keywords/$flagged":true}}}, "mixed-items"],
                ["Email/set", {"accountId":account,"update":{message.clone():{
                    "keywords/$seen":false,"mailboxIds":{e.b.label.to_string():true}}}}, "move"],
                ["Email/set", {"accountId":account,"create":{"x":{"subject":"blocked"}},
                    "update":{message.clone():{"keywords/$seen":false}}}, "create"],
                ["Email/set", {"accountId":account,"destroy":[other],
                    "update":{message.clone():{"keywords/$seen":false}}}, "destroy"],
                ["Email/set", {"accountId":account,"update":{message.clone():{"keywords":{"$seen":""}}}}, "malformed"]
            ]);
            let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
            let replies = method_responses(&e, websocket, mixed).await;
            assert_eq!(replies[0][0], "Mailbox/get", "{replies:?}");
            let rights = &replies[0][1]["list"][0]["myRights"];
            assert_eq!(rights["maySetSeen"], true);
            assert_eq!(rights["maySetKeywords"], false);
            for index in [1, 5, 6, 7, 8, 9] {
                assert_eq!(replies[index][0], "error", "{:?}", replies[index]);
                assert_eq!(
                    replies[index][1]["type"],
                    "urn:ietf:params:jmap:error:forbidden"
                );
            }
            for index in [2, 4] {
                assert_eq!(replies[index][0], "error");
                assert_eq!(
                    replies[index][1]["type"],
                    "urn:ietf:params:jmap:error:stateMismatch"
                );
            }
            let mut effects = watch.finish(&scope, &e.owner).await.unwrap();
            let expected =
                mail::seen(&mut effects, &delegated, e.b.two_labels, Seen::Set(true)).unwrap();
            assert_eq!(replies[3], json!(["Email/set", expected, "seen"]));
            effects.verify().unwrap();
            let operation = effects
                .allocated(
                    "mailbox_audit_log",
                    json!({"mailbox_id":e.b.mailbox,"actor_user_id":e.a.user,"action":"email_set"}),
                )
                .unwrap();
            let operation = parse_op_hex(operation["details"]["operation"].as_str().unwrap());
            assert_eq!(
                setjoin_jmap::lookup_set_seen(&tx, &read, operation)
                    .await
                    .unwrap(),
                setjoin_jmap::OperationLookup::Committed
            );
            let current = expected["newState"].clone();
            for (id, patch, action) in [
                (
                    message.clone(),
                    json!({"keywords/$seen":true}),
                    Seen::Set(true),
                ),
                (
                    foreign.clone(),
                    json!({"keywords":{"$seen":true}}),
                    Seen::Missing,
                ),
                (
                    message.clone(),
                    json!({"keywords/$seen":null}),
                    Seen::Set(false),
                ),
            ] {
                let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
                let calls = json!([["Email/set",{"accountId":account,"ifInState":current,
                "update":{id.clone():patch}}, "change"]]);
                let replies = method_responses(&e, websocket, calls).await;
                let mut effects = watch.finish(&scope, &e.owner).await.unwrap();
                let expected =
                    mail::seen(&mut effects, &delegated, id.parse().unwrap(), action).unwrap();
                assert_eq!(replies, [json!(["Email/set", expected, "change"])]);
                effects.verify().unwrap();
            }
            // One call includes a real change, a no-op and a foreign ID. Only
            // the changed message advances state, and the call has one audit.
            let change = !websocket;
            let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
            let calls = json!([["Email/set", {"accountId":account, "ifInState":null, "update":{
                other.clone():{"keywords/$seen":change},
                message.clone():{"keywords":{"$seen":false}},
                foreign.clone():{"keywords/$seen":true}
            }}, "multi"]]);
            let replies = method_responses(&e, websocket, calls).await;
            let mut effects = watch.finish(&scope, &e.owner).await.unwrap();
            let mut expected =
                mail::seen(&mut effects, &delegated, e.b.inbox_only, Seen::Set(change)).unwrap();
            expected["updated"][&message] = Value::Null;
            expected["notUpdated"][&foreign] = json!({"type":"notFound"});
            assert_eq!(replies, [json!(["Email/set", expected, "multi"])]);
            effects.verify().unwrap();
            e.revoke(e.b.mailbox, e.a.user).await;
            assert_eq!(
                setjoin_jmap::lookup_set_seen(&tx, &read, operation)
                    .await
                    .unwrap_err()
                    .sqlstate
                    .as_deref(),
                Some("BZ006")
            );
        }
    }
);

wave1_case!(seen_requires_live_read_grant_on_both_transports, |e| {
    use crate::jmap_mail::{self as mail, Seen};
    let scope = mail::push_scope(&[&e.a, &e.b]);
    let channels = mail::channels(&e.a, &e.b);
    let delegated = Account {
        user: e.a.user,
        ..e.b.clone()
    };
    let call = |value: bool| {
        json!([["Email/set",{"accountId":e.b.mailbox.to_string(),
        "update": {e.b.inbox_only.to_string():{"keywords":{"$seen":value}}}}, "set"]])
    };
    for websocket in [false, true] {
        for grant in [
            None,
            Some("send_as"),
            Some("send_on_behalf"),
            Some("manage_calendar"),
            Some("read"),
        ] {
            if let Some(permission) = grant {
                e.grant(e.b.mailbox, e.a.user, e.b.user, permission).await;
            } else {
                e.revoke(e.b.mailbox, e.a.user).await;
            }
            if grant == Some("read") {
                e.set_suspended(e.b.mailbox, true).await;
            }
            let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
            let replies = method_responses(&e, websocket, call(true)).await;
            assert_eq!(replies[0][0], "error", "{grant:?}: {replies:?}");
            let kind = if grant.is_none() {
                "accountNotFound"
            } else {
                "forbidden"
            };
            assert_eq!(
                replies[0][1]["type"],
                format!("urn:ietf:params:jmap:error:{kind}")
            );
            watch
                .finish(&scope, &e.owner)
                .await
                .unwrap()
                .verify()
                .unwrap();
        }
        e.set_suspended(e.b.mailbox, false).await;
        for permission in ["full_access", "read"] {
            e.grant(e.b.mailbox, e.a.user, e.b.user, permission).await;
            for flag in [true, false] {
                let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
                let replies = method_responses(&e, websocket, call(flag)).await;
                let mut effects = watch.finish(&scope, &e.owner).await.unwrap();
                let expected =
                    mail::seen(&mut effects, &delegated, e.b.inbox_only, Seen::Set(flag)).unwrap();
                assert_eq!(replies, [json!(["Email/set", expected, "set"])]);
                effects.verify().unwrap();
            }
        }
    }
});

async fn blocked_seen_writer(observer: &Client, blocker: i32) -> i32 {
    const WAITING: &str = "SELECT pid FROM pg_stat_activity WHERE datname=current_database() \
        AND usename='setjoin_app' AND wait_event_type='Lock' AND query=$2 \
        AND $1=ANY(pg_blocking_pids(pid))";
    tokio::time::timeout(std::time::Duration::from_secs(7), async {
        loop {
            if let Some(row) = observer
                .query_opt(WAITING, &[&blocker, &setjoin_jmap::set_seen::SET_SEEN])
                .await
                .unwrap()
            {
                return row.get(0);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the Seen command must wait for the uncommitted revoke")
}

wave1_case!(
    seen_rechecks_revocation_after_lock_and_cancels_without_publication,
    |e| {
        let mut owner = e.db.connect().await.unwrap();
        for websocket in [false, true] {
            for cancel in [true, false] {
                let permission = if websocket { "full_access" } else { "read" };
                e.grant(e.b.mailbox, e.a.user, e.b.user, permission).await;
                let before = fixture::snapshot(&e.owner, e.b.mailbox).await.unwrap();
                let audits = e.audit_rows(e.b.mailbox).await;
                let mut events = e.db.listen(&format!("tag:{}", e.b.mailbox)).await.unwrap();
                let revoke = owner.transaction().await.unwrap();
                let blocker: i32 = revoke
                    .query_one("SELECT pg_backend_pid()", &[])
                    .await
                    .unwrap()
                    .get(0);
                revoke
                    .execute(
                        "SELECT mailbox_delegate_revoke($1,$2,$3)",
                        &[&e.b.user, &e.b.mailbox, &e.a.user],
                    )
                    .await
                    .unwrap();
                // The grant is still visible to admission. Force the command to reach
                // the same mailbox lock before committing or rolling back the revoke.
                let calls = json!([["Email/set", {"accountId":e.b.mailbox.to_string(),
                "ifInState":before.email_state.to_string(),
                "update":{e.b.two_labels.to_string():{"keywords/$seen":true}}}, "blocked"]]);
                let request = method_responses(&e, websocket, calls);
                tokio::pin!(request);
                let waiter = tokio::select! {
                    response = &mut request => panic!("Seen completed before the revoke settled: {response:?}"),
                    pid = blocked_seen_writer(&e.owner,blocker) => pid,
                };
                let (replies, kind) = if cancel {
                    const CANCEL: &str = "SELECT pg_cancel_backend(pid) FROM pg_stat_activity \
                        WHERE pid=$1 AND datname=current_database() AND usename='setjoin_app' \
                        AND wait_event_type='Lock' AND query=$3 AND $2=ANY(pg_blocking_pids(pid))";
                    let cancelled: bool = e
                        .owner
                        .query_one(
                            CANCEL,
                            &[&waiter, &blocker, &setjoin_jmap::set_seen::SET_SEEN],
                        )
                        .await
                        .unwrap()
                        .get(0);
                    assert!(cancelled);
                    let replies = request.await;
                    revoke.rollback().await.unwrap();
                    (replies, "serverFail")
                } else {
                    revoke.commit().await.unwrap();
                    (request.await, "accountNotFound")
                };
                assert_eq!(replies[0][0], "error", "{replies:?}");
                assert_eq!(
                    replies[0][1]["type"],
                    format!("urn:ietf:params:jmap:error:{kind}")
                );
                assert_eq!(
                    fixture::snapshot(&e.owner, e.b.mailbox).await.unwrap(),
                    before
                );
                assert_eq!(e.audit_rows(e.b.mailbox).await, audits);
                assert!(events.drain(&e.owner).await.unwrap().is_empty());
            }
        }
    }
);

wave1_case!(
    seen_rejects_mismatched_operation_authority_before_writing,
    |e| {
        use setjoin_authz::principals::SetSeenUpdates;
        use setjoin_contracts::{
            authority::ResourceScope,
            command::CommandEnvelope,
            ids::{ActorId, Digest, Generation, MailboxId, MessageId, OperationId},
        };
        e.grant(e.b.mailbox, e.a.user, e.b.user, "read").await;
        let tx = common::tx_factory(&e.exec, None);
        let principal = tx
            .mint_capability_mailbox(
                ActorId::new(e.a.user).unwrap(),
                MailboxId::new(e.b.mailbox).unwrap(),
                "",
                "",
            )
            .await
            .unwrap();
        let cap = principal.require_set_seen().unwrap();
        let envelope = CommandEnvelope {
            authority: setjoin_jmap::ports::JmapScope::from_principal(&principal).authority(),
            operation: OperationId([0x51; 16]),
            binding: setjoin_db::lifecycle::accepted_contract(),
            payload_digest: Digest([42; 32]),
            command: SetSeenUpdates {
                flags: [(MessageId::new(e.b.two_labels).unwrap(), true)].into(),
                if_in_state: None,
            },
        };
        let scope = crate::jmap_mail::push_scope(&[&e.a, &e.b]);
        let watch = scope
            .watch(&e.db, &e.owner, &crate::jmap_mail::channels(&e.a, &e.b))
            .await
            .unwrap();
        for change in ["actor", "scope", "generation", "operation", "binding"] {
            let mut wrong = envelope.clone();
            match change {
                "actor" => wrong.authority.actor = ActorId::new(e.b.user).unwrap(),
                "scope" => {
                    wrong.authority.scope =
                        ResourceScope::Mailbox(MailboxId::new(e.a.mailbox).unwrap())
                }
                "generation" => {
                    wrong.authority.generation = Generation(principal.generation().0 + 1)
                }
                "operation" => wrong.operation = OperationId([0; 16]),
                _ => wrong.binding.major += 1,
            }
            let outcome = tx
                .run_mailbox_set_seen(
                    &cap,
                    &wrong,
                    std::time::Instant::now() + std::time::Duration::from_secs(5),
                )
                .await;
            assert!(
                matches!(
                    outcome,
                    setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Authority(_))
                ),
                "{change}: {outcome:?}"
            );
        }
        watch
            .finish(&scope, &e.owner)
            .await
            .unwrap()
            .verify()
            .unwrap();
    }
);

fn parse_op_hex(hex: &str) -> setjoin_contracts::ids::OperationId {
    assert_eq!(hex.len(), 32, "operation hex length");
    let mut bytes = [0u8; 16];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex byte");
    }
    setjoin_contracts::ids::OperationId(bytes)
}

wave1_case!(wave2a_email_set_multiphase_and_ownership_gate, |e| {
    let token = e.token(e.a.user);
    let mb = e.a.mailbox.to_string();
    let inbox_tag = e.a.inbox.to_string();
    let tx_factory = common::tx_factory(&e.exec, None);
    let principal = tx_factory
        .mint_capability_primary_mailbox(
            setjoin_contracts::ids::ActorId::new(e.a.user).unwrap(),
            "",
            "127.0.0.1",
        )
        .await
        .unwrap();
    let read_cap = principal.require_read().unwrap();

    // Seed an owned blob (via blob_user_charges for user A) and a foreign blob (user B).
    let own_sha = "a1".repeat(32);
    let foreign_sha = "b2".repeat(32);
    let duplicate_sha = "c3".repeat(32);
    for (sha, user) in [
        (&own_sha, e.a.user),
        (&foreign_sha, e.b.user),
        (&duplicate_sha, e.b.user),
    ] {
        e.owner
            .query_typed(
                "INSERT INTO blobs(sha256, minio_ref, size_bytes, content_type) \
                 VALUES ($1, $1, 5, 'text/plain') ON CONFLICT DO NOTHING",
                &[(&sha, Type::TEXT)],
            )
            .await
            .unwrap();
        e.owner
            .query_typed(
                "INSERT INTO blob_user_charges(blob_sha256, user_id, size_bytes) \
                 VALUES ($1, $2, 5) ON CONFLICT (blob_sha256) DO UPDATE SET user_id = EXCLUDED.user_id",
                &[(&sha, Type::TEXT), (&user, Type::INT8)],
            )
            .await
            .unwrap();
    }

    // A also uploaded one of B's files. Deduplication leaves the charge
    // with B while recording A's verified upload separately.
    let upload = e
        .owner
        .query_typed(
            "SELECT blob_upload_account($1, $2, 'blobs/' || $2, 5, 'text/plain', 60, 0, \
                'tmp/blob-upload/0123456789abcdef0123456789abcdef')->>'result'",
            &[(&e.a.user, Type::INT8), (&duplicate_sha, Type::TEXT)],
        )
        .await
        .unwrap();
    assert_eq!(upload[0].get::<_, String>(0), "dedup");

    // 1. Both personal uploads succeed. The foreign-only attachment is forbidden.
    let audit0 = e.audit_rows(e.a.mailbox).await;
    let initial = fixture::snapshot(&e.owner, e.a.mailbox).await.unwrap();
    let create_req = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [[
            "Email/set",
            {
                "accountId": mb,
                "ifInState": initial.email_state.to_string(),
                "create": {
                    "c_own": {
                        "mailboxIds": { inbox_tag.clone(): true },
                        "subject": "Owned attach",
                        "bodyValues": { "text": { "value": "hi" } },
                        "attachments": [{ "blobId": own_sha, "type": "text/plain", "size": 5 }]
                    },
                    "c_duplicate": {
                        "mailboxIds": { inbox_tag.clone(): true },
                        "subject": "Uploaded again",
                        "bodyValues": { "text": { "value": "hi" } },
                        "attachments": [{ "blobId": duplicate_sha, "type": "text/plain", "size": 5 }]
                    },
                    "c_foreign": {
                        "mailboxIds": { inbox_tag.clone(): true },
                        "subject": "Foreign attach",
                        "bodyValues": { "text": { "value": "no" } },
                        "attachments": [{ "blobId": foreign_sha, "type": "text/plain", "size": 5 }]
                    }
                }
            },
            "c0"
        ]]
    })
    .to_string();
    let (status, body, hit) = e.post(&token, &create_req).await;
    assert_eq!((status, hit), (200, false));
    let doc: Value = serde_json::from_str(&body).unwrap();
    let res = &doc["methodResponses"][0][1];
    assert_eq!(res["oldState"], initial.email_state.to_string());
    assert!(res["created"]["c_own"]["id"].as_str().is_some(), "{doc}");
    assert_eq!(res["notCreated"]["c_foreign"]["type"], "forbidden", "{doc}");
    assert!(doc["createdIds"]["c_own"].is_string(), "{doc}");
    assert!(res["created"]["c_duplicate"]["id"].is_string(), "{doc}");
    assert_eq!(
        doc["createdIds"]["c_duplicate"], res["created"]["c_duplicate"]["id"],
        "{doc}"
    );
    assert_eq!(e.audit_rows(e.a.mailbox).await, audit0 + 1);

    // 2. All-stripped create STILL executes jmap_email_set_create("{}") and writes audit row.
    let all_denied_req = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [[
            "Email/set",
            {
                "accountId": mb,
                "create": {
                    "c_bad": {
                        "mailboxIds": { inbox_tag.clone(): true },
                        "subject": "Denied",
                        "attachments": [{ "blobId": foreign_sha }]
                    }
                }
            },
            "c0"
        ]]
    })
    .to_string();
    let (status, body, hit) = e.post(&token, &all_denied_req).await;
    assert_eq!((status, hit), (200, false));
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["methodResponses"][0][1]["notCreated"]["c_bad"]["type"], "forbidden",
        "{doc}"
    );
    assert!(
        doc["methodResponses"][0][1]["newState"].is_string(),
        "{doc}"
    );
    assert_eq!(e.audit_rows(e.a.mailbox).await, audit0 + 2);

    // 3. Q1 updated shapes (RFC 8620 §5.3 object {"<id>": null}, #263):
    // 3a. Pure ordinary update -> updated object.
    let pure_ord_req = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [[
            "Email/set",
            {
                "accountId": mb,
                "update": { e.a.inbox_only.to_string(): { "keywords": { "$flagged": true } } }
            },
            "c0"
        ]]
    })
    .to_string();
    let (status, body, hit) = e.post(&token, &pure_ord_req).await;
    assert_eq!((status, hit), (200, false));
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["methodResponses"][0][1]["updated"],
        json!({ e.a.inbox_only.to_string(): Value::Null }),
        "{doc}"
    );

    // 3b. Ordinary + all-failed snooze -> updated remains object + notUpdated has failed snooze.
    let future = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(2))
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let ord_plus_bad_snooze = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [[
            "Email/set",
            {
                "accountId": mb,
                "update": {
                    e.a.inbox_only.to_string(): { "keywords": { "$flagged": false } },
                    "not-an-id": { "snoozeUntil": future }
                }
            },
            "c0"
        ]]
    })
    .to_string();
    let (status, body, hit) = e.post(&token, &ord_plus_bad_snooze).await;
    assert_eq!((status, hit), (200, false));
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["methodResponses"][0][1]["updated"],
        json!({ e.a.inbox_only.to_string(): Value::Null }),
        "{doc}"
    );
    assert_eq!(
        doc["methodResponses"][0][1]["notUpdated"]["not-an-id"]["type"], "invalidArguments",
        "{doc}"
    );

    // 3c. Pure snooze -> updated object {"<id>": null}.
    let pure_snooze = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [[
            "Email/set",
            {
                "accountId": mb,
                "update": { e.a.two_labels.to_string(): { "snoozeUntil": future } }
            },
            "c0"
        ]]
    })
    .to_string();
    let (status, body, hit) = e.post(&token, &pure_snooze).await;
    assert_eq!((status, hit), (200, false));
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["methodResponses"][0][1]["updated"],
        json!({ e.a.two_labels.to_string(): Value::Null }),
        "{doc}"
    );

    // 3d. Mixed ordinary + successful snooze -> RFC 8620 object preserving both IDs.
    let mixed_ord_snooze = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [[
            "Email/set",
            {
                "accountId": mb,
                "update": {
                    e.a.inbox_only.to_string(): { "keywords": { "$flagged": true } },
                    e.a.two_labels.to_string(): { "snoozeUntil": future }
                }
            },
            "c0"
        ]]
    })
    .to_string();
    let (status, body, hit) = e.post(&token, &mixed_ord_snooze).await;
    assert_eq!((status, hit), (200, false));
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        doc["methodResponses"][0][1]["updated"],
        json!({
            e.a.inbox_only.to_string(): Value::Null,
            e.a.two_labels.to_string(): Value::Null,
        }),
        "{doc}"
    );

    // 4. Mixed create + update + destroy (with malformed destroy ID) in one locked tx.
    let created_id = res["created"]["c_own"]["id"].as_str().unwrap().to_owned();
    let audit_before_mixed = e.audit_rows(e.a.mailbox).await;
    let mixed_cud = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [[
            "Email/set",
            {
                "accountId": mb,
                "create": {
                    "c2": {
                        "mailboxIds": { inbox_tag: true },
                        "subject": "Batch C2",
                        "bodyValues": { "text": { "value": "c2" } }
                    }
                },
                "update": { e.a.inbox_only.to_string(): { "keywords": { "$flagged": false } } },
                "destroy": [created_id, "bad-destroy"]
            },
            "c0"
        ]]
    })
    .to_string();
    let (status, body, hit) = e.post(&token, &mixed_cud).await;
    assert_eq!((status, hit), (200, false));
    let doc: Value = serde_json::from_str(&body).unwrap();
    let mres = &doc["methodResponses"][0][1];
    assert!(mres["created"]["c2"]["id"].is_string(), "{doc}");
    assert_eq!(
        mres["updated"],
        json!({ e.a.inbox_only.to_string(): Value::Null }),
        "{doc}"
    );
    assert_eq!(
        mres["notDestroyed"]["bad-destroy"]["type"], "notFound",
        "{doc}"
    );
    assert_eq!(e.audit_rows(e.a.mailbox).await, audit_before_mixed + 1);

    // 5. Zero-phase {accountId} and destroy: [] both record email_set audit rows with operation,
    // and lookup_set_seen recovers Committed for them.
    let audit_before_zero = e.audit_rows(e.a.mailbox).await;
    for req_body in [
        json!({"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":mb},"c0"]]}).to_string(),
        json!({"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":mb,"destroy":[]},"c0"]]}).to_string(),
    ] {
        let (status, _, hit) = e.post(&token, &req_body).await;
        assert_eq!((status, hit), (200, false));
    }
    assert_eq!(e.audit_rows(e.a.mailbox).await, audit_before_zero + 2);
    let op_rows = e
        .owner
        .query_typed(
            "SELECT details->>'operation' FROM mailbox_audit_log \
             WHERE mailbox_id = $1 AND action = 'email_set' AND details ? 'operation' \
             ORDER BY id DESC LIMIT 3",
            &[(&e.a.mailbox, Type::INT8)],
        )
        .await
        .unwrap();
    assert_eq!(op_rows.len(), 3);
    for row in op_rows {
        let op = parse_op_hex(row.get::<_, &str>(0));
        let found = setjoin_jmap::lookup_set_seen(&tx_factory, &read_cap, op)
            .await
            .unwrap();
        assert_eq!(found, setjoin_jmap::OperationLookup::Committed);
    }

    // Cleanup test-only rows created in this test.
    let _ = e
        .owner
        .query_typed(
            "DELETE FROM scheduled_actions WHERE mailbox_id = $1",
            &[(&e.a.mailbox, Type::INT8)],
        )
        .await;
    let _ = e
        .owner
        .execute(
            "DELETE FROM blobs WHERE sha256 = ANY($1)",
            &[&vec![own_sha, foreign_sha]],
        )
        .await;
});

wave1_case!(wave2b_smime_attachments_and_decrypt_on_read, |e| {
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeMap;

    const ENC_KEY: &str = "wave2b-smime-audit-key-32-bytes!";

    let objects: Arc<std::sync::Mutex<BTreeMap<String, Vec<u8>>>> =
        Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    let s3_state = objects.clone();
    let s3_addr = common::fake_upstream(move |req| {
        let s3_state = s3_state.clone();
        async move {
            if req.uri().query() == Some("location=") {
                return hyper::Response::builder()
                    .header("content-type", "application/xml")
                    .body(full("<LocationConstraint>us-east-1</LocationConstraint>"))
                    .unwrap();
            }
            let key = req
                .uri()
                .path()
                .strip_prefix("/mailblobs/")
                .unwrap_or(req.uri().path())
                .to_owned();
            if *req.method() == hyper::Method::PUT {
                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                s3_state.lock().unwrap().insert(key, bytes.to_vec());
                return hyper::Response::builder()
                    .status(200)
                    .body(full(""))
                    .unwrap();
            }
            let map = s3_state.lock().unwrap();
            match map.get(&key) {
                Some(bytes) => hyper::Response::builder()
                    .status(200)
                    .header("content-length", bytes.len().to_string())
                    .body(full(bytes.clone()))
                    .unwrap(),
                None => hyper::Response::builder()
                    .status(404)
                    .body(full("NoSuchKey"))
                    .unwrap(),
            }
        }
    })
    .await;

    let doc = json!({ "keys": [jwk(KID, &public(&e.key))] })
        .to_string()
        .into_bytes();
    let jwks = Arc::new(Jwks::with_fetch(Box::new(move || {
        let doc = doc.clone();
        Box::pin(async move { Ok(doc) })
    })));
    let exec = setjoin_pg::AppPool::from_dsn(e.db.app.as_deref().unwrap_or(&e.db.dsn), 4).unwrap();
    // Pool size 1 forces connection reuse across actor transitions, verifying
    // transaction-local AUDIT_SCOPE and actor-scoped key isolation.
    let worker_dsn = std::env::var("DB_WORKER_DSN").unwrap_or_else(|_| e.db.dsn.clone());
    let worker = setjoin_pg::WorkerPool::from_dsn(&worker_dsn, 1)
        .unwrap()
        .with_audit_keys(ENC_KEY.into(), String::new());
    let store = Arc::new(
        setjoin_worker_adapters::blob_store::S3Store::new(
            &format!("http://{s3_addr}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )
        .unwrap(),
    );

    let denylist = Arc::new(setjoin_authz::session_denylist::SessionDenylist::new(
        worker.admin_pool(),
    ));
    denylist.refresh_once().await.unwrap();
    let mut services_no_store = JmapServices::new(worker.clone(), "mail.test".into(), 52_428_800);
    services_no_store.store = None;
    let route_no_store = JmapRoute::new(Arc::new({
        let __tx_app = exec.clone();
        let __tx_worker = Some(worker.clone());
        JmapCommands {
            tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
            services: Some(Arc::new(services_no_store)),
            exec: __tx_app,
            worker: __tx_worker,
            denylist: Some(denylist.clone()),
            keys: jwks.clone(),
            issuer: "mailserver".into(),
        }
    }));
    let unused_upstream_1 = common::fake_upstream(|_| async {
        hyper::Response::builder()
            .status(299)
            .body(full("unused"))
            .unwrap()
    })
    .await;
    let gw_no_store = common::gateway(
        unused_upstream_1,
        "",
        RouteTable::default().with(route_no_store),
    )
    .await;

    // V017 authorizes the draft sender before the signer checks for a store.
    e.owner
        .query_one(
            "UPDATE messages m SET from_addr = mb.email FROM mailboxes mb \
             WHERE m.id = $1 AND m.mailbox_id = $2 AND mb.id = m.mailbox_id AND mb.user_id = $3 \
             RETURNING m.id",
            &[&e.a.inbox_only, &e.a.mailbox, &e.a.user],
        )
        .await
        .unwrap();

    // 1. Fail-closed signSMIME: missing S3Store rejects creation into notCreated (never unsigned).
    let token_a = e.token(e.a.user);
    let token_b = e.token(e.b.user);
    let post_gw = |addr: std::net::SocketAddr, tok: String, body: String| async move {
        let req = Request::post("/jmap")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("x-requested-with", "XMLHttpRequest")
            .header("authorization", format!("Bearer {tok}"))
            .body(full(body))
            .unwrap();
        let resp = common::send(addr, req).await;
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    };

    let sign_req = json!({
        "using": ["urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
        "methodCalls": [[
            "EmailSubmission/set",
            {
                "accountId": e.a.mailbox.to_string(),
                "create": {"s1": {"emailId": e.a.inbox_only.to_string(), "signSMIME": true}}
            },
            "c0"
        ]]
    })
    .to_string();
    let (st, raw) = post_gw(gw_no_store, token_a.clone(), sign_req.clone()).await;
    assert_eq!(st, 200);
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        doc["methodResponses"][0][1]["notCreated"]["s1"]["type"],
        "smime_sign_failed"
    );
    assert!(doc["methodResponses"][0][1]["created"]["s1"].is_null());

    // 2. Wire full S3 + tight decrypt limiter (limit = 2) gateway.
    let mut services = JmapServices::new(worker.clone(), "mail.test".into(), 52_428_800);
    services.store = Some(store);
    services.decrypt_limiter = Some(Arc::new(Limiter::new(2, 60)));
    let route = JmapRoute::new(Arc::new(JmapCommands {
        tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker)),
        services: Some(Arc::new(services)),
        exec,
        worker: Some(worker),
        denylist: Some(denylist),
        keys: jwks,
        issuer: "mailserver".into(),
    }));
    let unused_upstream_2 = common::fake_upstream(|_| async {
        hyper::Response::builder()
            .status(299)
            .body(full("unused"))
            .unwrap()
    })
    .await;
    let gw = common::gateway(unused_upstream_2, "", RouteTable::default().with(route)).await;

    // Resolve emails of fixture users a and b.
    let email_a: String = e
        .owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&e.a.user])
        .await
        .unwrap()
        .get(0);
    let email_b: String = e
        .owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&e.b.user])
        .await
        .unwrap()
        .get(0);

    let (cert_a_pem, key_a_pem) =
        setjoin_smtp::smime::generate_rsa_smime_identity(&email_a, Some(true));
    let (cert_b_pem, key_b_pem) =
        setjoin_smtp::smime::generate_rsa_smime_identity(&email_b, Some(true));

    // Seed cert+key for a and b encrypted under ENC_KEY.
    for (uid, cpem, kpem) in [
        (e.a.user, &cert_a_pem, &key_a_pem),
        (e.b.user, &cert_b_pem, &key_b_pem),
    ] {
        e.owner
            .query_typed(
                "INSERT INTO user_smime_certs (user_id, label, cert_pem, private_key_enc, issued_at, expires_at, is_default) \
                 VALUES ($1, 'w2b', $2, pgp_sym_encrypt($3, $4), now() - interval '1 hour', now() + interval '24 hours', TRUE)",
                &[(&uid, Type::INT8), (cpem, Type::TEXT), (kpem, Type::TEXT), (&ENC_KEY, Type::TEXT)],
            )
            .await
            .unwrap();
    }

    // Grant delegate b full access on a's mailbox.
    e.owner
        .execute(
            "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
             VALUES ($1, $2, 'full_access', $3) ON CONFLICT (mailbox_id, user_id, permission) DO NOTHING",
            &[&e.a.mailbox, &e.b.user, &e.a.user],
        )
        .await
        .unwrap();

    // Seed attachment + inline draft body for a's inbox_only message.
    let att_bytes = b"WAVE2B-ATTACHMENT-PAYLOAD";
    let att_sha = format!("{:x}", Sha256::digest(att_bytes));
    objects
        .lock()
        .unwrap()
        .insert(att_sha.clone(), att_bytes.to_vec());
    let inline_draft = format!(
        "From: {email_a}\r\nTo: {email_b}\r\nSubject: Wave2b S/MIME Attach\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nConfidential attachment body\r\n"
    );
    let to_addrs_json = json!([{"email": email_b}]).to_string();
    let msg_recv: std::time::SystemTime = e
        .owner
        .query_one(
            "UPDATE messages SET from_addr = $1, to_addrs = $2::text::jsonb, raw_ref = $3, has_attachments = TRUE, is_read = FALSE \
             WHERE id = $4 AND mailbox_id = $5 RETURNING received_at",
            &[&email_a, &to_addrs_json, &inline_draft, &e.a.inbox_only, &e.a.mailbox],
        )
        .await
        .unwrap()
        .get(0);
    let inserted_blob = e
        .owner
        .execute(
            "INSERT INTO blobs (sha256, minio_ref, size_bytes, content_type) VALUES ($1, $1, $2, 'application/pdf') ON CONFLICT DO NOTHING",
            &[&att_sha, &(att_bytes.len() as i64)],
        )
        .await
        .unwrap();
    e.owner
        .execute(
            "INSERT INTO message_attachments (message_id, received_at, blob_sha256, filename, content_type, disposition, size_bytes) \
             VALUES ($1, $2, $3, 'secret.pdf', 'application/pdf', 'attachment', $4)",
            &[&e.a.inbox_only, &msg_recv, &att_sha, &(att_bytes.len() as i64)],
        )
        .await
        .unwrap();

    // 3. Attachment-bearing EmailSubmission/set with signSMIME + encryptSMIME.
    let sign_enc_req = json!({
        "using": ["urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
        "methodCalls": [[
            "EmailSubmission/set",
            {
                "accountId": e.a.mailbox.to_string(),
                "create": {"s1": {"emailId": e.a.inbox_only.to_string(), "signSMIME": true, "encryptSMIME": true}}
            },
            "c0"
        ]]
    })
    .to_string();
    let (st, raw) = post_gw(gw, token_a.clone(), sign_enc_req).await;
    assert_eq!(st, 200);
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert!(
        doc["methodResponses"][0][1]["created"]["s1"].is_object(),
        "expected sign+encrypt attachment submission created: {doc}"
    );

    let sent_id: i64 = doc["methodResponses"][0][1]["created"]["s1"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    // Fetch Sent copy raw_ref + verify size_bytes updated & independently decrypt + verify CMS signature.
    let sent_row = e
        .owner
        .query_one(
            "SELECT raw_ref, size_bytes FROM messages WHERE id = $1 AND mailbox_id = $2",
            &[&sent_id, &e.a.mailbox],
        )
        .await
        .unwrap();
    let q_raw_ref: String = sent_row.get(0);
    let updated_size: i64 = sent_row.get(1);
    let uploaded_wire = objects
        .lock()
        .unwrap()
        .get(&q_raw_ref)
        .expect("encrypted S3 blob uploaded")
        .clone();
    assert_eq!(updated_size, uploaded_wire.len() as i64);

    let dk_a = setjoin_smtp::smime::parse_decrypt_candidate(&cert_a_pem, &key_a_pem).unwrap();
    let dk_b = setjoin_smtp::smime::parse_decrypt_candidate(&cert_b_pem, &key_b_pem).unwrap();
    let der = setjoin_smtp::smime::decode_enveloped_der(&uploaded_wire).unwrap();
    let inner_signed_a = setjoin_smtp::smime::decrypt_multi(&der, &[dk_a]).unwrap();
    let inner_signed = setjoin_smtp::smime::decrypt_multi(&der, &[dk_b]).unwrap();
    assert_eq!(inner_signed_a, inner_signed);
    let verified_entity =
        setjoin_smtp::smime::verify_multipart_signed_with_cert(&inner_signed, &cert_a_pem)
            .expect("detached CMS signature must verify with sender cert");
    let verified_str = String::from_utf8_lossy(&verified_entity);
    assert!(verified_str.contains("multipart/mixed"), "{verified_str}");
    assert!(verified_str.contains("Confidential attachment body"));
    assert!(verified_str.contains("secret.pdf"), "{verified_str}");
    let att_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, att_bytes);
    assert!(verified_str.contains(&att_b64), "{verified_str}");

    // 3b. Fail-closed numeric emailId + soft notCreated lease rejection restores draft size_bytes.
    let bad_email_id_req = json!({
        "using": ["urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
        "methodCalls": [[
            "EmailSubmission/set",
            {
                "accountId": e.a.mailbox.to_string(),
                "create": {"s1": {"emailId": 123, "signSMIME": true}}
            },
            "c_num"
        ]]
    })
    .to_string();
    let (st, raw_num) = post_gw(gw, token_a.clone(), bad_email_id_req).await;
    assert_eq!(st, 200);
    let doc_num: Value = serde_json::from_str(&raw_num).unwrap();
    assert!(doc_num["methodResponses"][0][1]["notCreated"]["s1"].is_object());
    assert!(doc_num["methodResponses"][0][1]["created"]["s1"].is_null());

    e.owner
        .execute(
            "UPDATE messages SET from_addr = $1, to_addrs = $2::text::jsonb, raw_ref = $3, size_bytes = 42 WHERE id = $4 AND mailbox_id = $5",
            &[&email_a, &to_addrs_json, &inline_draft, &e.a.two_labels, &e.a.mailbox],
        )
        .await
        .unwrap();
    let lease_fail_req = json!({
        "using": ["urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
        "methodCalls": [[
            "EmailSubmission/set",
            {
                "accountId": e.a.mailbox.to_string(),
                "create": {
                    "s1": {
                        "emailId": e.a.two_labels.to_string(),
                        "signSMIME": true,
                        "draftSessionId": "00000000-0000-0000-0000-000000000001",
                        "draftLeaseEpoch": 1,
                        "draftRevision": 1
                    }
                }
            },
            "c_lease"
        ]]
    })
    .to_string();
    let (st, raw_lease) = post_gw(gw, token_a.clone(), lease_fail_req).await;
    assert_eq!(st, 200);
    let doc_lease: Value = serde_json::from_str(&raw_lease).unwrap();
    assert!(doc_lease["methodResponses"][0][1]["notCreated"]["s1"].is_object());
    assert!(doc_lease["methodResponses"][0][1]["created"]["s1"].is_null());
    let preserved_size: i64 = e
        .owner
        .query_one(
            "SELECT size_bytes FROM messages WHERE id = $1 AND mailbox_id = $2",
            &[&e.a.two_labels, &e.a.mailbox],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(preserved_size, 42);

    // 4. Email/get decrypt-on-read: encrypt multi-byte payload straddling 256-byte boundary ONLY for owner `a`.
    let mut pt_256 = vec![b'x'; 255];
    pt_256.extend_from_slice("😀after-boundary".as_bytes());
    let cert_a = setjoin_smtp::smime::parse_cert_pem(&cert_a_pem).unwrap();
    let enc_for_a = setjoin_smtp::smime::encrypt_message(
        &pt_256,
        &[cert_a],
        setjoin_smtp::smime::EncryptAlgorithm::Aes256Gcm,
    )
    .unwrap();
    let enc_key = format!("{:x}", Sha256::digest(&enc_for_a));
    objects.lock().unwrap().insert(enc_key.clone(), enc_for_a);
    e.owner
        .execute(
            "UPDATE messages SET crypto_type = 'smime-encrypted', raw_ref = $1, body_text = NULL, body_html = '<p>keep</p>' WHERE id = $2 AND mailbox_id = $3",
            &[&enc_key, &e.a.two_labels, &e.a.mailbox],
        )
        .await
        .unwrap();

    // 4a. Delegate `b` (holding `b`'s own cert/key + write grant on `a`'s mailbox) calls Email/get ->
    //     MUST use $actor (b)'s key (yielding wrong_key) and NEVER borrow owner a's key!
    let get_enc_req = json!({
        "using": ["urn:ietf:params:jmap:mail"],
        "methodCalls": [["Email/get", {"accountId": e.a.mailbox.to_string(), "ids": [e.a.two_labels.to_string()]}, "g0"]]
    })
    .to_string();
    let (st, raw_del) = post_gw(gw, token_b, get_enc_req.clone()).await;
    assert_eq!(st, 200);
    let doc_del: Value = serde_json::from_str(&raw_del).unwrap();
    let del_item = &doc_del["methodResponses"][0][1]["list"][0];
    assert_eq!(del_item["decryptState"], "wrong_key");
    assert!(del_item["bodyText"].is_null());

    // 4b. Owner `a` calls Email/get on the reused size-1 worker connection (charges 1 of 2 budget):
    //     decryptState=decrypted, 256-byte preview sliced pre-lossy, bodyHTML preserved,
    //     email_decrypt_read audit row recorded with real mailbox_id + actor_user_id + message_id.
    let (st, raw_a1) = post_gw(gw, token_a.clone(), get_enc_req.clone()).await;
    assert_eq!(st, 200);
    let doc_a1: Value = serde_json::from_str(&raw_a1).unwrap();
    let a1_item = &doc_a1["methodResponses"][0][1]["list"][0];
    assert_eq!(a1_item["decryptState"], "decrypted");
    assert_eq!(a1_item["bodyHTML"], "<p>keep</p>");
    assert_eq!(a1_item["preview"], format!("{}\u{FFFD}", "x".repeat(255)));
    assert!(a1_item["bodyText"]
        .as_str()
        .unwrap()
        .ends_with("😀after-boundary"));
    let dec_audits: i64 = e
        .owner
        .query_one(
            "SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = $1 AND actor_user_id = $2 AND action = 'email_decrypt_read' AND message_id = $3",
            &[&e.a.mailbox, &e.a.user, &e.a.two_labels],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(dec_audits, 1);

    // 4c. 2nd decrypt for `a` succeeds, 3rd hits per-user decrypt budget -> decryptState=error without S3 read.
    let (st, raw_a2) = post_gw(gw, token_a.clone(), get_enc_req.clone()).await;
    assert_eq!(st, 200);
    let doc_a2: Value = serde_json::from_str(&raw_a2).unwrap();
    assert_eq!(
        doc_a2["methodResponses"][0][1]["list"][0]["decryptState"],
        "decrypted"
    );

    let (st, raw_a3) = post_gw(gw, token_a, get_enc_req).await;
    assert_eq!(st, 200);
    let doc_a3: Value = serde_json::from_str(&raw_a3).unwrap();
    assert_eq!(
        doc_a3["methodResponses"][0][1]["list"][0]["decryptState"],
        "error"
    );
    assert!(doc_a3["methodResponses"][0][1]["list"][0]["bodyText"].is_null());

    // Cleanup extra seeded rows so fixture::remove tears down cleanly.
    let _ = e
        .owner
        .execute(
            "DELETE FROM mailbox_delegates WHERE mailbox_id = $1",
            &[&e.a.mailbox],
        )
        .await;
    let _ = e
        .owner
        .execute(
            "DELETE FROM message_attachments a USING messages m \
             WHERE a.blob_sha256 = $1 AND m.mailbox_id IN ($2, $3) \
               AND (m.id, m.received_at) = (a.message_id, a.received_at)",
            &[&att_sha, &e.a.mailbox, &e.b.mailbox],
        )
        .await;
    if inserted_blob == 1 {
        e.owner
            .execute("DELETE FROM blobs WHERE sha256 = $1", &[&att_sha])
            .await
            .unwrap();
    }
    let _ = e
        .owner
        .execute(
            "DELETE FROM outbound_queue WHERE mailbox_id = $1",
            &[&e.a.mailbox],
        )
        .await;
    let _ = e
        .owner
        .execute(
            "DELETE FROM user_smime_certs WHERE user_id IN ($1, $2)",
            &[&e.a.user, &e.b.user],
        )
        .await;
});

wave1_case!(
    submission_errors_describe_public_arguments_in_call_order,
    |e| {
        let token = e.token(e.a.user);
        let account = e.a.mailbox.to_string();
        let request = json!({
            "using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:submission"],
            "methodCalls":[
                ["EmailSubmission/get",{"accountId":account,"ids":["1",2]},"items"],
                ["EmailSubmission/query",{"accountId":account,"limit":2.5},"limit"],
                ["EmailSubmission/set",{"accountId":account,"create":[]},"create"],
                ["EmailSubmission/cancel",{"accountId":account,"emailId":true},"id"],
                ["Core/echo",{"text":"<&>"},"echo"],
            ]
        });
        let fail = |detail: &str, id: &str| {
            json!(["error",{
        "type":"urn:ietf:params:jmap:error:invalidArguments","status":400,"detail":detail
    },id])
        };
        let before = e.audit_rows(e.a.mailbox).await;
        let (status, text, hit) = e.post(&token, &request.to_string()).await;
        assert_eq!((status, hit), (200, false));
        let reply: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            reply["methodResponses"],
            json!([
                fail("ids[1] must be a string","items"),
                fail("limit must be an integer","limit"),
                fail("create must be a JSON object","create"),
                fail("emailId must be a string","id"),
                ["Core/echo",{"text":"<&>"},"echo"]
            ])
        );
        assert_eq!(e.audit_rows(e.a.mailbox).await, before);
    }
);

wave1_case!(submission_dlp_block_precedes_external_approval_hold, |e| {
    use futures_util::FutureExt;

    let token = e.token(e.a.user);
    let account = e.a.mailbox.to_string();
    let email_a: String = e
        .owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&e.a.user])
        .await
        .unwrap()
        .get(0);
    let domain_id: i64 = e
        .owner
        .query_one(
            "SELECT domain_id FROM mailboxes WHERE id = $1",
            &[&e.a.mailbox],
        )
        .await
        .unwrap()
        .get(0);

    let saved_toggles = e
        .owner
        .query(
            "SELECT key, enabled FROM feature_toggles WHERE key IN ('approval.mail_external', 'feature.dlp')",
            &[],
        )
        .await
        .unwrap();
    e.owner
        .batch_execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key IN ('approval.mail_external', 'feature.dlp')",
        )
        .await
        .unwrap();

    let mut policy_id: Option<i64> = None;
    let mut dlp_id: Option<i64> = None;
    let mut clean_draft_id: Option<i64> = None;
    let mut blocked_draft_id: Option<i64> = None;

    let outcome = std::panic::AssertUnwindSafe(async {
        let p_id: i64 = e
            .owner
            .query_one(
                "INSERT INTO approval_policies(consumer_type, name, priority, conditions, requires_approval, approver_spec) \
                 VALUES ('mail.external_send', 'jmap-dlp-hold', 10, '{\"external\":true}', TRUE, jsonb_build_object('kind', 'named', 'user_id', $1::bigint)) \
                 RETURNING id",
                &[&e.b.user],
            )
            .await
            .unwrap()
            .get(0);
        policy_id = Some(p_id);

        let d_id: i64 = e
            .owner
            .query_one(
                "INSERT INTO dlp_policies(domain_id, name, enabled, priority, action, keywords, applies_to_all) \
                 VALUES ($1, 'jmap-dlp-block', TRUE, -10, 'block', ARRAY['DLPBLOCK843'], TRUE) RETURNING id",
                &[&domain_id],
            )
            .await
            .unwrap()
            .get(0);
        dlp_id = Some(d_id);

        let c_draft: i64 = e
            .owner
            .query_one(
                "INSERT INTO messages(mailbox_id, folder_id, message_id, subject, from_addr, from_name, \
                   to_addrs, cc_addrs, bcc_addrs, body_text, thread_id, raw_ref, received_at, is_draft) \
                 VALUES ($1, (SELECT id FROM tags WHERE mailbox_id = $1 AND name = 'Drafts'), \
                   '<jmap-clean-843@test>', 'Clean external hold', $2, 'User A', \
                   '[{\"email\":\"ext@outside.invalid\"}]'::jsonb, '[]'::jsonb, '[]'::jsonb, \
                   'ordinary clean text', 'th-jmap-clean-843', 'raw/jmap-clean-843', now(), TRUE) \
                 RETURNING id",
                &[&e.a.mailbox, &email_a],
            )
            .await
            .unwrap()
            .get(0);
        clean_draft_id = Some(c_draft);
        e.owner
            .execute(
                "INSERT INTO message_tags(message_id, received_at, tag_id, added_by, is_primary) \
                 SELECT m.id, m.received_at, t.id, 'test', TRUE FROM messages m, tags t \
                 WHERE m.mailbox_id = $2 AND m.id = $1 AND t.mailbox_id = $2 AND t.name = 'Drafts'",
                &[&c_draft, &e.a.mailbox],
            )
            .await
            .unwrap();

        let b_draft: i64 = e
            .owner
            .query_one(
                "INSERT INTO messages(mailbox_id, folder_id, message_id, subject, from_addr, from_name, \
                   to_addrs, cc_addrs, bcc_addrs, body_text, thread_id, raw_ref, received_at, is_draft) \
                 VALUES ($1, (SELECT id FROM tags WHERE mailbox_id = $1 AND name = 'Drafts'), \
                   '<jmap-dlp-843@test>', 'Blocked DLPBLOCK843', $2, 'User A', \
                   '[{\"email\":\"ext@outside.invalid\"}]'::jsonb, '[]'::jsonb, '[]'::jsonb, \
                   'secret body', 'th-jmap-dlp-843', 'raw/jmap-dlp-843', now(), TRUE) \
                 RETURNING id",
                &[&e.a.mailbox, &email_a],
            )
            .await
            .unwrap()
            .get(0);
        blocked_draft_id = Some(b_draft);
        e.owner
            .execute(
                "INSERT INTO message_tags(message_id, received_at, tag_id, added_by, is_primary) \
                 SELECT m.id, m.received_at, t.id, 'test', TRUE FROM messages m, tags t \
                 WHERE m.mailbox_id = $2 AND m.id = $1 AND t.mailbox_id = $2 AND t.name = 'Drafts'",
                &[&b_draft, &e.a.mailbox],
            )
            .await
            .unwrap();

        // Clean external control enters external approval hold.
        let clean_req = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [[
                "EmailSubmission/set",
                {
                    "accountId": account,
                    "create": {
                        "c1": { "emailId": c_draft.to_string() }
                    }
                },
                "sub_clean"
            ]]
        });
        let (clean_status, clean_raw, _) = e.post(&token, &clean_req.to_string()).await;
        assert_eq!(clean_status, 200);
        let clean_doc: Value = serde_json::from_str(&clean_raw).unwrap();
        assert!(
            clean_doc["methodResponses"][0][1]["created"]["c1"].is_object(),
            "expected clean external control to enter approval hold, got: {clean_doc}"
        );
        let clean_held: i64 = e
            .owner
            .query_one(
                "SELECT count(*) FROM approval_requests WHERE requester_user_id = $1 AND consumer_type = 'mail.external_send'",
                &[&e.a.user],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(clean_held, 1, "clean external control must create 1 approval request");

        // Blocked submission fails specifically with DLP error without creating a second approval request.
        let blocked_req = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [[
                "EmailSubmission/set",
                {
                    "accountId": account,
                    "create": {
                        "s1": { "emailId": b_draft.to_string() }
                    }
                },
                "sub_dlp"
            ]]
        });
        let (status, raw, _) = e.post(&token, &blocked_req.to_string()).await;
        assert_eq!(status, 200);
        let doc: Value = serde_json::from_str(&raw).unwrap();
        let err_obj = &doc["methodResponses"][0][1]["notCreated"]["s1"];
        assert!(
            err_obj.is_object(),
            "expected notCreated for DLP-blocked external submission, got: {doc}"
        );
        let err_type = err_obj["type"].as_str().unwrap_or("");
        let err_desc = err_obj["description"].as_str().unwrap_or("").to_ascii_lowercase();
        assert!(
            err_type == "invalidArguments" && err_desc.contains("message blocked by dlp policy"),
            "expected invalidArguments + DLP rejection description, got: {err_obj}"
        );
        assert!(
            doc["methodResponses"][0][1]["created"]["s1"].is_null(),
            "blocked submission must not enter created/heldForApproval: {doc}"
        );

        let held_count: i64 = e
            .owner
            .query_one(
                "SELECT count(*) FROM approval_requests WHERE requester_user_id = $1 AND consumer_type = 'mail.external_send'",
                &[&e.a.user],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            held_count, 1,
            "DLP block must add zero approval requests beyond the clean control hold"
        );
        let draft_alive: i64 = e
            .owner
            .query_one(
                "SELECT count(*) FROM messages WHERE id = $1 AND mailbox_id = $2 AND is_draft",
                &[&b_draft, &e.a.mailbox],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            draft_alive, 1,
            "JMAP draft must stay intact after DLP rejection"
        );
    })
    .catch_unwind()
    .await;

    // Guaranteed scoped teardown: clean test artifacts and propagate DB cleanup errors.
    e.owner
        .execute(
            "DELETE FROM notify_intents \
             WHERE channel = 'approval_created' \
               AND (payload::jsonb->>'request_id')::bigint IN ( \
                   SELECT id FROM approval_requests WHERE requester_user_id = $1 AND consumer_type = 'mail.external_send' \
               )",
            &[&e.a.user],
        )
        .await
        .expect("cleanup notify_intents");
    e.owner
        .execute(
            "DELETE FROM approval_requests WHERE requester_user_id = $1 AND consumer_type = 'mail.external_send'",
            &[&e.a.user],
        )
        .await
        .expect("cleanup approval_requests");
    for mid in clean_draft_id.into_iter().chain(blocked_draft_id) {
        e.owner
            .execute(
                "DELETE FROM message_tags mt USING tags t \
                 WHERE mt.tag_id = t.id AND t.mailbox_id = $1 AND mt.message_id = $2",
                &[&e.a.mailbox, &mid],
            )
            .await
            .expect("cleanup message_tags");
        e.owner
            .execute(
                "DELETE FROM messages WHERE mailbox_id = $1 AND id = $2",
                &[&e.a.mailbox, &mid],
            )
            .await
            .expect("cleanup draft message");
    }
    if let Some(d_id) = dlp_id {
        e.owner
            .execute("DELETE FROM dlp_policies WHERE id = $1", &[&d_id])
            .await
            .expect("cleanup dlp_policies");
    }
    if let Some(p_id) = policy_id {
        e.owner
            .execute("DELETE FROM approval_policies WHERE id = $1", &[&p_id])
            .await
            .expect("cleanup approval_policies");
    }
    for row in saved_toggles {
        let k: String = row.get(0);
        let en: bool = row.get(1);
        e.owner
            .execute(
                "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                &[&en, &k],
            )
            .await
            .expect("restore feature_toggles");
    }
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
});
