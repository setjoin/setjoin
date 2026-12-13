//! Native Drive response and renewal contracts at the gateway.
use crate::common;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use common::BoxError;
use http_body_util::BodyExt;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::{Intercept, TrustedProxies};
use setjoind::{Gateway, RouteTable};
use std::sync::Arc;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
struct Server {
    addr: std::net::SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}
impl Server {
    async fn close(mut self) {
        let _ = self.stop.take().unwrap().send(());
        let _ = (&mut self.task).await;
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
struct NativeFixture {
    exec: setjoin_pg::AppPool,
    worker: setjoin_pg::WorkerPool,
    keys: Arc<setjoin_authz::jwks::Jwks>,
    secret: String,
    chain: Arc<setjoin_authz::auth_chain::Chain>,
    denylist: Arc<setjoin_authz::session_denylist::SessionDenylist>,
}

impl NativeFixture {
    async fn new(
        db: &Db,
        keys: Arc<setjoin_authz::jwks::Jwks>,
        secret: &str,
    ) -> Result<Self, BoxError> {
        let exec = common::patient_exec(db.app_dsn(), 4)?;
        let worker = common::patient_worker(db.worker_dsn(), 2)?;
        let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
        chain.reload(&exec).await?;
        Ok(Self {
            exec,
            worker,
            keys,
            secret: secret.to_owned(),
            chain,
            denylist: common::loaded_denylist(db).await?,
        })
    }

    fn token_route(
        &self,
        threat: Option<Arc<dyn setjoin_threat::ThreatGate>>,
    ) -> setjoin_http_adapters::drive_native::NativeTokenRoute<setjoin_authz::jwks::Jwks> {
        let tx = common::tx_factory(&self.exec, Some(&self.worker));
        let basic = setjoin_http_adapters::dav_auth::DavBasicAuth {
            chain: Some(self.chain.clone()),
            threat,
            ..Default::default()
        };
        let gate = common::dav_policy_gate(
            &tx,
            self.keys.clone(),
            "mailserver",
            &basic,
            self.denylist.clone(),
        );
        setjoin_http_adapters::drive_native::NativeTokenRoute::new(
            self.exec.clone(),
            self.keys.clone(),
            "mailserver".into(),
            Some(&self.secret),
        )
        .with_tx_factory(tx)
        .with_basic_auth(basic)
        .with_policy_gate(gate)
    }

    fn routes(&self) -> RouteTable {
        let routes = RouteTable::default().with(self.token_route(None));
        routes.with(setjoin_http_adapters::drive::core::CoreRoute {
            tx_factory: common::tx_factory(&self.exec, Some(&self.worker)),
            exec: self.exec.clone(),
            worker: self.worker.clone(),
            keys: self.keys.clone(),
            issuer: "mailserver".into(),
            store: None,
        })
    }
}

async fn start(routes: RouteTable) -> Server {
    let gateway = Gateway::new(
        setjoind::Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: std::time::Duration::from_secs(30),
            edge_limit: Some(
                setjoin_http_adapters::jmap::limit::EdgeLimit::for_front_door(
                    setjoin_http_adapters::jmap::limit::Limiter::new(60000, 60),
                ),
            ),
        },
        routes,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(gateway.serve_until(listener, async {
        let _ = rx.await;
    }));
    Server {
        addr,
        stop: Some(tx),
        task,
    }
}
async fn wire_case(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    payload: &str,
    kind: &str,
) -> Result<String, BoxError> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("x-request-id", "drive-native")
        .header("host", "mail.idlogin3.test")
        .header(
            "origin",
            if kind == "csrf" {
                "https://evil.test"
            } else {
                "http://mail.idlogin3.test"
            },
        )
        .header("content-type", "application/json");
    if kind == "basic-disabled" {
        request = request.header("authorization", "Basic dXNlcjpwYXNzd29yZA==");
    } else if kind == "cookie" {
        request = request.header("cookie", format!("access_token=\"{token}\""));
    } else {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = common::send(addr, request.body(common::full(payload.to_owned()))?).await;
    let status = response.status().as_u16();
    let h = response.headers().clone();
    let bytes = common::body_bytes(response).await;
    let mut extra = vec![];
    let refusal = match kind {
        "unconfigured" => Some((
            500,
            check::problem(500, "", "native-token minting is not configured"),
        )),
        "usage-path" => {
            extra.push(("content-language", "en"));
            Some((
                400,
                check::problem(400, "/drive/spaces/bad/tree", "invalid space id"),
            ))
        }
        "csrf" => {
            let mut p = check::problem(403, "", "CSRF validation failed");
            p["title"] = json!("csrf_failed");
            Some((403, p))
        }
        "revoked" => {
            let mut p = check::problem(401, "", "Session has been revoked. Sign in again.");
            p["title"] = json!("session_revoked");
            Some((401, p))
        }
        "device" | "empty-device" => Some((
            403,
            check::problem(
                403,
                "",
                "native tokens are unavailable to device-bound sessions",
            ),
        )),
        "expired" | "wrong-type" | "reset-token" | "force-change" | "invalid-token"
        | "other-scope" | "basic-disabled" => {
            extra.push(("www-authenticate", "Negotiate, Bearer realm=\"mailserver\""));
            Some((401, check::problem(401, "", "Unauthorized")))
        }
        _ => None,
    };
    if let Some((wanted, problem)) = refusal {
        check::reply(status, &h, &bytes, wanted, Some("application/problem+json"))?;
        check::api_headers(&h, "drive-native", &extra)?;
        check::same("Drive response", &problem, &serde_json::from_slice(&bytes)?)?;
    } else {
        check::reply(status, &h, &bytes, 200, Some("application/json"))?;
        check::api_headers(&h, "drive-native", &[])?;
        assert!(serde_json::from_slice::<Value>(&bytes)?["token"].is_string());
    }
    Ok(String::from_utf8(bytes.to_vec())?)
}
fn observe(
    raw: &str,
    secret: &str,
    user: i64,
    email: &str,
    source: &Value,
    now: i64,
    source_expiry: i64,
) -> Result<(), BoxError> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        if let Some(token) = v["token"].as_str() {
            let verifier = setjoin_authz::profile_jwt::ProfileKeys::drive_native(secret.as_bytes());
            let c = Value::Object(
                verifier
                    .validate(token, "mailserver", "mailserver-gateway", now as f64, true)
                    .ok_or("invalid scoped token signature")?,
            );
            let h: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token.split('.').next().unwrap())?)?;
            if c["uid"] != user
                || c["email"] != email
                || c["typ"] != "access"
                || c["scp"] != "drive"
                || c["jti"] != source["jti"]
                || c["fam"] != source["fam"]
            {
                return Err("scoped token did not inherit the proven source".into());
            }
            let expiry = c["exp"].as_i64().ok_or("missing expiry")?;
            let iat = c["iat"].as_i64().ok_or("missing iat")?;
            if expiry != source_expiry.min(iat + 43200) || !(now..=now + 30).contains(&iat) {
                return Err("derived token outlived source or has wrong issue time".into());
            }
            let expires = v["expiresAt"].as_str().ok_or("missing expiresAt")?;
            if expires.parse::<jiff::Timestamp>()?.as_second() != expiry {
                return Err("wire expiry disagrees with token".into());
            }
            let mut expected = json!({"uid":user,"email":email,"typ":"access","scp":"drive","iss":"mailserver","aud":["mailserver-gateway"],"iat":iat,"exp":expiry});
            for key in ["act", "jti", "fam", "acct"] {
                if let Some(value) = source.get(key) {
                    expected[key] = value.clone();
                }
            }
            check::same("Drive claims", &expected, &c)?;
            check::same(
                "Drive header",
                &json!({"alg":"HS256","kid":"mailserver-drive-native-1","typ":"JWT"}),
                &h,
            )?;
            let expires = jiff::Timestamp::from_second(expiry)?.to_string();
            let expected = format!(
                "{{\"token\":{},\"expiresAt\":{}}}\n",
                json!(token),
                json!(expires)
            );
            if raw != expected {
                return Err("unexpected native response or expiry".into());
            }
        }
    }
    Ok(())
}

// Compare complete, ordered row sets without transferring signing material to the test process.
async fn persisted(c: &tokio_postgres::Client, users: &[i64]) -> Result<Vec<u8>, BoxError> {
    Ok(c.query_one("SELECT digest(jsonb_build_array(
        (SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)) FROM sessions t WHERE user_id=ANY($1)),
        (SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)) FROM oauth_tokens t WHERE user_id=ANY($1)),
        (SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)) FROM signing_keys t)
    )::text,'sha256')",&[&users]).await?.get(0))
}
async fn run(kind: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDLOGIN3-Drive").expect("assigned DB required");
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    let a = fixture::account(&c, "idlogin3-drive-a").await?;
    let b = fixture::account(&c, "idlogin3-drive-b").await?;
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await?
        .get(0);
    let (source_user, source_email) = if kind == "cross-tenant" {
        (
            b.user,
            c.query_one("SELECT email FROM users WHERE id=$1", &[&b.user])
                .await?
                .get::<_, String>(0),
        )
    } else {
        (a.user, email.clone())
    };
    if kind == "revoked" {
        c.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES($1,'jti','idlogin3-drive-source','fixture',now(),now()+interval '1 hour')",&[&a.user]).await?;
    }
    let basic = if kind == "basic-disabled" {
        let old = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.disable_basic_auth'",
                &[],
            )
            .await?
            .map(|r| r.get::<_, bool>(0));
        c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.disable_basic_auth',true) ON CONFLICT(key) DO UPDATE SET enabled=true",&[]).await?;
        Some(old)
    } else {
        None
    };
    let flag = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.drive'",
            &[],
        )
        .await?
        .map(|r| r.get::<_, bool>(0));
    c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.drive',true) ON CONFLICT(key) DO UPDATE SET enabled=true",&[]).await?;
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;
    let secret = f["secret"].as_str().unwrap();
    let jwks = common::fake_upstream(|_| async {
        Response::builder()
            .header("content-type", "application/json")
            .body(common::full(
                include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice(),
            ))
            .unwrap()
    })
    .await;
    let keys = Arc::new(
        setjoin_authz::jwks::Jwks::new(format!("http://{jwks}/.well-known/jwks.json").parse()?)?
            .with_profile_keys(setjoin_authz::profile_jwt::ProfileKeys::drive_native(
                secret.as_bytes(),
            )),
    );
    let configured = if kind == "unconfigured" { "" } else { secret };
    let native_fixture = NativeFixture::new(&db, keys.clone(), configured).await?;
    let server = start(native_fixture.routes()).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let source_expiry = if kind == "twelve-hour" {
        now + 86400
    } else if kind == "expired" {
        now - 1
    } else {
        now + 3600
    };
    let mut claims = json!({"uid":source_user,"email":source_email,"typ":"access","jti":"idlogin3-drive-source","fam":"33300000-0000-4000-8000-000000000001","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"nbf":now,"exp":source_expiry,"amr":["pwd"],"acr":"aal1"});
    match kind {
        "wrong-type" => claims["typ"] = json!("refresh"),
        "reset-token" => claims["typ"] = json!("password_reset"),
        "force-change" => claims["typ"] = json!("force_pw_change"),
        "device" => claims["device"] = json!({"id":"device-fingerprint"}),
        "empty-device" => claims["device"] = json!({}),
        "actor" => claims["act"] = json!(b.user),
        "no-iat" => {
            claims.as_object_mut().unwrap().remove("iat");
        }
        "no-family" => {
            claims.as_object_mut().unwrap().remove("fam");
        }
        "no-jti" => {
            claims.as_object_mut().unwrap().remove("jti");
        }
        "other-scope" => claims["scp"] = json!("mail-attachment"),
        _ => {}
    }
    let _ = secret;
    let mut token = common::sign_test_es256(&claims);
    if kind == "invalid-token" {
        token = "not-a-token".into();
    }
    let payload = if kind == "invalid-input" {
        "{not-json".into()
    } else {
        json!({"user_id":if kind=="cross-tenant"{a.user}else{b.user},"lifetime":99999999})
            .to_string()
    };
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        let users = [a.user, b.user];
        let before = persisted(&c, &users).await?;
        let mut changes = db.listen("drive").await?;
        let verify = |raw: &str| {
            observe(
                raw,
                secret,
                source_user,
                &source_email,
                &claims,
                now,
                source_expiry,
            )
        };
        let path = "/api/drive/native-token";
        if matches!(kind, "interchange" | "renewal") {
            let issuer = if kind == "interchange" {
                Some(start(native_fixture.routes()).await)
            } else {
                None
            };
            let addr = issuer.as_ref().map_or(server.addr, |s| s.addr);
            let first = wire_case(addr, "POST", path, &token, &payload, kind).await?;
            verify(&first)?;
            token = serde_json::from_str::<Value>(&first)?["token"]
                .as_str()
                .ok_or("missing first response")?
                .to_owned();
            if let Some(peer) = issuer {
                peer.close().await;
            }
            assert!(
                before == persisted(&c, &users).await?,
                "unexpected initial state change"
            );
        }
        let raw = wire_case(server.addr, "POST", path, &token, &payload, kind).await?;
        verify(&raw)?;
        if kind == "usage" {
            let scoped = serde_json::from_str::<Value>(&raw)?["token"]
                .as_str()
                .ok_or("missing minted credential")?
                .to_owned();
            wire_case(
                server.addr,
                "GET",
                "/api/drive/spaces/bad/tree",
                &scoped,
                "",
                "usage-path",
            )
            .await?;
            assert!(
                setjoin_authz::token::verify(&scoped, "mailserver", now as f64, &*keys)
                    .await
                    .is_none()
            );
        }
        assert!(
            before == persisted(&c, &users).await?,
            "unexpected persisted state change"
        );
        assert!(changes.drain(&c).await?.is_empty());
        let response = common::send(
            server.addr,
            Request::builder()
                .uri("/_gateway/metrics")
                .body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        assert!(setjoin_conformance::active_metrics(&text));
        Ok::<(), BoxError>(())
    })
    .catch_unwind()
    .await;
    server.close().await;
    if let Some(on) = flag {
        c.execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.drive'",
            &[&on],
        )
        .await?;
    } else {
        c.execute("DELETE FROM feature_toggles WHERE key='feature.drive'", &[])
            .await?;
    }
    c.execute(
        "DELETE FROM session_revocations WHERE user_id=ANY($1::bigint[])",
        &[&vec![a.user, b.user]],
    )
    .await?;
    if let Some(old) = basic {
        if let Some(on) = old {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.disable_basic_auth'",
                &[&on],
            )
            .await?;
        } else {
            c.execute(
                "DELETE FROM feature_toggles WHERE key='feature.disable_basic_auth'",
                &[],
            )
            .await?;
        }
    }
    fixture::remove(&c, &a).await?;
    fixture::remove(&c, &b).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
#[tokio::test]
async fn drive_native_success() {
    run("success").await.unwrap();
}

#[tokio::test]
async fn drive_native_unconfigured_signer_uses_request_problem() {
    run("unconfigured")
        .await
        .expect("HTTP denial and unchanged state");
}

#[tokio::test]
async fn drive_native_renewal() {
    run("renewal").await.unwrap();
}

#[tokio::test]
async fn drive_native_usage() {
    run("usage").await.unwrap();
}

#[tokio::test]
async fn drive_native_cross_tenant() {
    run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn drive_native_invalid_input() {
    run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn drive_native_twelve_hour() {
    run("twelve-hour").await.unwrap();
}
#[tokio::test]
async fn drive_native_expired() {
    run("expired").await.unwrap();
}
#[tokio::test]
async fn drive_native_wrong_type() {
    run("wrong-type").await.unwrap();
}
#[tokio::test]
async fn drive_native_reset_token() {
    run("reset-token").await.unwrap();
}
#[tokio::test]
async fn drive_native_force_change() {
    run("force-change").await.unwrap();
}
#[tokio::test]
async fn drive_native_invalid_token() {
    run("invalid-token").await.unwrap();
}
#[tokio::test]
async fn drive_native_cookie() {
    run("cookie").await.unwrap();
}
#[tokio::test]
async fn drive_native_device() {
    run("device").await.unwrap();
}
#[tokio::test]
async fn drive_native_empty_device() {
    run("empty-device").await.unwrap();
}
#[tokio::test]
async fn drive_native_actor() {
    run("actor").await.unwrap();
}
#[tokio::test]
async fn drive_native_no_iat() {
    run("no-iat").await.unwrap();
}
#[tokio::test]
async fn drive_native_no_family() {
    run("no-family").await.unwrap();
}
#[tokio::test]
async fn drive_native_no_jti() {
    run("no-jti").await.unwrap();
}
#[tokio::test]
async fn drive_native_other_scope() {
    run("other-scope").await.unwrap();
}
#[tokio::test]
async fn drive_native_revoked() {
    run("revoked").await.unwrap();
}
#[tokio::test]
async fn drive_native_csrf() {
    run("csrf").await.unwrap();
}

#[tokio::test]
async fn drive_native_interchange() {
    run("interchange").await.unwrap();
}

#[tokio::test]
async fn drive_native_basic_disabled() {
    run("basic-disabled").await.unwrap();
}

mod basic_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use futures_util::FutureExt;
    use setjoin_threat::{ConnectionMeta, ThreatAction, ThreatGate};
    use sha2::{Digest, Sha256};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };

    struct MockThreat {
        action: ThreatAction,
        delay: std::time::Duration,
        intercepts: Mutex<Vec<ConnectionMeta>>,
        records: Mutex<Vec<(ConnectionMeta, bool, i64)>>,
    }

    impl MockThreat {
        fn new(action: ThreatAction, delay: std::time::Duration) -> Arc<Self> {
            Arc::new(Self {
                action,
                delay,
                intercepts: Mutex::new(Vec::new()),
                records: Mutex::new(Vec::new()),
            })
        }
    }

    impl ThreatGate for MockThreat {
        fn intercept<'a>(
            &'a self,
            meta: &'a ConnectionMeta,
        ) -> futures_util::future::BoxFuture<'a, (ThreatAction, std::time::Duration)> {
            Box::pin(async move {
                self.intercepts.lock().unwrap().push(meta.clone());
                (self.action, self.delay)
            })
        }
        fn record_result<'a>(
            &'a self,
            meta: &'a ConnectionMeta,
            success: bool,
            user_id: i64,
        ) -> futures_util::future::BoxFuture<'a, ()> {
            Box::pin(async move {
                self.records
                    .lock()
                    .unwrap()
                    .push((meta.clone(), success, user_id));
            })
        }
        fn evaluate_post_auth<'a>(
            &'a self,
            _meta: &'a mut ConnectionMeta,
        ) -> futures_util::future::BoxFuture<'a, (ThreatAction, String)> {
            Box::pin(async move { (ThreatAction::Allow, String::new()) })
        }
    }

    fn basic_header(email: &str, secret: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{email}:{secret}")))
    }

    fn token_hash(token: &str) -> String {
        Sha256::digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    async fn start_native(upstream: Option<std::net::SocketAddr>, routes: RouteTable) -> Server {
        let gateway = Gateway::new(
            setjoind::Config {
                trusted_proxies: TrustedProxies::parse("").unwrap(),
                upstream_header_timeout: std::time::Duration::from_secs(30),
                edge_limit: Some(
                    setjoin_http_adapters::jmap::limit::EdgeLimit::for_front_door(
                        setjoin_http_adapters::jmap::limit::Limiter::new(60000, 60),
                    ),
                ),
            },
            routes,
        )
        .unwrap();
        let gateway = crate::common::with_auth_probe(gateway, upstream);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(gateway.serve_until(listener, async {
            let _ = rx.await;
        }));
        Server {
            addr,
            stop: Some(tx),
            task,
        }
    }

    async fn send_auth(
        addr: std::net::SocketAddr,
        auth: Option<&str>,
    ) -> Result<(u16, Option<String>, String), BoxError> {
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/drive/native-token")
            .header("host", "mail.idlogin3.test")
            .header("origin", "http://mail.idlogin3.test")
            .header("content-type", "application/json");
        if let Some(auth) = auth {
            req = req.header("authorization", auth);
        }
        let resp = common::send(addr, req.body(common::full("{}"))?).await;
        let status = resp.status().as_u16();
        let www = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = String::from_utf8(resp.into_body().collect().await?.to_bytes().to_vec())?;
        Ok((status, www, body))
    }

    async fn with_fixture<F, Fut>(f: F) -> Result<(), BoxError>
    where
        F: FnOnce(
            std::sync::Arc<tokio_postgres::Client>,
            NativeFixture,
            fixture::Account,
            String,
        ) -> Fut,
        Fut: std::future::Future<Output = Result<(), BoxError>>,
    {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("IDLOGIN3-Drive-Basic") else {
            return Ok(());
        };
        let c = Arc::new(db.connect().await?);
        let a = fixture::account(&c, "idlogin3-drive-basic").await?;
        let email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let saved_basic = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.disable_basic_auth'",
                &[],
            )
            .await?
            .map(|r| r.get::<_, bool>(0));
        let saved_drive = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.drive'",
                &[],
            )
            .await?
            .map(|r| r.get::<_, bool>(0));
        c.execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.disable_basic_auth',false),('feature.drive',true) ON CONFLICT(key) DO UPDATE SET enabled=excluded.enabled",
            &[],
        )
        .await?;
        let keys_json: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-login/keys.json"
        ))?;
        let secret = keys_json["secret"].as_str().unwrap().to_owned();
        let jwks = common::fake_upstream(|_| async {
            Response::builder()
                .header("content-type", "application/json")
                .body(common::full(
                    include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice(),
                ))
                .unwrap()
        })
        .await;
        let keys = Arc::new(
            setjoin_authz::jwks::Jwks::new(
                format!("http://{jwks}/.well-known/jwks.json").parse()?,
            )?
            .with_profile_keys(setjoin_authz::profile_jwt::ProfileKeys::drive_native(
                secret.as_bytes(),
            )),
        );
        let native_fixture = NativeFixture::new(&db, keys, &secret).await?;
        let res =
            std::panic::AssertUnwindSafe(f(c.clone(), native_fixture, a.clone(), email.clone()))
                .catch_unwind()
                .await;
        for (key, saved) in [
            ("feature.disable_basic_auth", saved_basic),
            ("feature.drive", saved_drive),
        ] {
            if let Some(on) = saved {
                c.execute(
                    "UPDATE feature_toggles SET enabled=$1 WHERE key=$2",
                    &[&on, &key],
                )
                .await?;
            } else {
                c.execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                    .await?;
            }
        }
        c.execute(
            "DELETE FROM auth_event_log WHERE user_id=$1 OR lower(email)=lower($2)",
            &[&a.user, &email],
        )
        .await?;
        c.execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&a.user])
            .await?;
        c.execute("DELETE FROM app_passwords WHERE user_id=$1", &[&a.user])
            .await?;
        fixture::remove(&c, &a).await?;
        match res {
            Ok(inner) => inner,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    #[tokio::test]
    async fn drive_native_basic_app_password_mints_12h_token() -> Result<(), BoxError> {
        with_fixture(|c, native_fixture, a, email| async move {
            let app_token = "drive-basic-app-pw-1";
            c.execute(
                "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'drive','drive',$2)",
                &[&a.user, &token_hash(app_token)],
            )
            .await?;
            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let route = native_fixture.token_route(Some(threat.clone()));
            let mut basic_headers = hyper::HeaderMap::new();
            basic_headers.insert(
                hyper::header::AUTHORIZATION,
                basic_header(&email, app_token).parse()?,
            );
            assert!(
                !route.admits_member(basic_headers, "http").await,
                "admits_member stays JWT/cookie only"
            );
            assert!(threat.intercepts.lock().unwrap().is_empty());
            assert!(threat.records.lock().unwrap().is_empty());

            let server = start_native(None, RouteTable::default().with(route)).await;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;
            let (status, _, body) =
                send_auth(server.addr, Some(&basic_header(&email, app_token))).await?;
            assert_eq!(status, 200, "body: {body}");
            let v: Value = serde_json::from_str(&body)?;
            let minted = v["token"].as_str().ok_or("missing token")?;
            let verifier = setjoin_authz::profile_jwt::ProfileKeys::drive_native(native_fixture.secret.as_bytes());
            let claims = verifier
                .validate(minted, "mailserver", "mailserver-gateway", now as f64, true)
                .ok_or("invalid minted token")?;
            assert_eq!(claims["uid"], a.user);
            assert_eq!(claims["email"], email);
            assert_eq!(claims["scp"], "drive");
            assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 43200);
            assert!(!claims.contains_key("act"));

            let intercepts = threat.intercepts.lock().unwrap().clone();
            assert_eq!(intercepts.len(), 1);
            assert_eq!(intercepts[0].protocol, "http");
            assert_eq!(intercepts[0].username, email);
            let records = threat.records.lock().unwrap().clone();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].0.protocol, "http");
            assert!(records[0].1);
            assert_eq!(records[0].2, a.user);

            let metrics = String::from_utf8(
                common::body_bytes(
                    common::send(server.addr, Request::get("/_gateway/metrics").body(common::full(""))?).await,
                )
                .await
                .to_vec(),
            )?;
            assert!(setjoin_conformance::active_metrics(&metrics));
            server.close().await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn drive_native_basic_account_password_refused() -> Result<(), BoxError> {
        with_fixture(|c, native_fixture, a, email| async move {
            let pw = "drive-Account-Password1";
            let hash = bcrypt::hash_with_result(pw, 4)
                .unwrap()
                .format_for_version(bcrypt::Version::TwoA);
            c.execute("UPDATE users SET password_hash=$1 WHERE id=$2", &[&hash, &a.user])
                .await?;
            let app_token = "drive-basic-app-pw-guest";
            c.execute(
                "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'drive','drive',$2)",
                &[&a.user, &token_hash(app_token)],
            )
            .await?;

            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let route = native_fixture.token_route(Some(threat.clone()));
            let server = start_native(None, RouteTable::default().with(route)).await;

            // Account password refused
            let (status, www, _) = send_auth(server.addr, Some(&basic_header(&email, pw))).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));

            // TOTP user's account password refused
            c.execute("UPDATE users SET totp_enabled=true WHERE id=$1", &[&a.user])
                .await?;
            let (status, www, _) = send_auth(server.addr, Some(&basic_header(&email, pw))).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
            c.execute("UPDATE users SET totp_enabled=false WHERE id=$1", &[&a.user])
                .await?;

            // Guest app password refused
            c.execute(
                "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,'guest@test','inviter@test',$2,'active')",
                &[&a.user, &a.domain],
            )
            .await?;
            let (status, www, _) =
                send_auth(server.addr, Some(&basic_header(&email, app_token))).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
            c.execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&a.user])
                .await?;

            // Invalid / missing Basic header never calls ThreatGate or writes auth_event_log
            let intercepts_before = threat.intercepts.lock().unwrap().len();
            let events_before: i64 = c
                .query_one(
                    "SELECT count(*) FROM auth_event_log WHERE user_id=$1 OR lower(email)=lower($2)",
                    &[&a.user, &email],
                )
                .await?
                .get(0);
            for bad in [None, Some("Basic !!!"), Some("Basic dXNlcg=="), Some("basic dXNlcjpwYXNz")] {
                let (status, www, _) = send_auth(server.addr, bad).await?;
                assert_eq!(status, 401, "header {bad:?}");
                assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
            }
            assert_eq!(threat.intercepts.lock().unwrap().len(), intercepts_before);

            // basic_allowed=false -> 401 without ThreatGate or auth_event_log
            c.execute(
                "UPDATE feature_toggles SET enabled=true WHERE key='feature.disable_basic_auth'",
                &[],
            )
            .await?;
            native_fixture.chain.reload(&native_fixture.exec).await?;
            let (status, www, _) =
                send_auth(server.addr, Some(&basic_header(&email, app_token))).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
            assert_eq!(threat.intercepts.lock().unwrap().len(), intercepts_before);
            let events_after: i64 = c
                .query_one(
                    "SELECT count(*) FROM auth_event_log WHERE user_id=$1 OR lower(email)=lower($2)",
                    &[&a.user, &email],
                )
                .await?
                .get(0);
            assert_eq!(events_after, events_before);
            server.close().await;

            // Missing ThreatGate (None) -> fail closed 503 when basic_allowed=true
            c.execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.disable_basic_auth'",
                &[],
            )
            .await?;
            native_fixture.chain.reload(&native_fixture.exec).await?;
            let no_threat = native_fixture.token_route(None);
            let server = start_native(None, RouteTable::default().with(no_threat)).await;
            let (status, _, _) =
                send_auth(server.addr, Some(&basic_header(&email, app_token))).await?;
            assert_eq!(status, 503);
            server.close().await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn drive_native_basic_threat_gate_and_negotiate() -> Result<(), BoxError> {
        with_fixture(|c, native_fixture, a, email| async move {
            let app_token = "drive-basic-app-pw-threat";
            c.execute(
                "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'drive','drive',$2)",
                &[&a.user, &token_hash(app_token)],
            )
            .await?;

            for (action, delay) in [
                (ThreatAction::Reject, std::time::Duration::ZERO),
                (ThreatAction::Tarpitted, std::time::Duration::from_millis(40)),
                (ThreatAction::RateLimited, std::time::Duration::ZERO),
            ] {
                let threat = MockThreat::new(action, delay);
                let route = native_fixture.token_route(Some(threat.clone()));
                let server = start_native(None, RouteTable::default().with(route)).await;
                let started = std::time::Instant::now();
                let (status, www, _) =
                    send_auth(server.addr, Some(&basic_header(&email, app_token))).await?;
                assert_eq!(status, 401, "{action:?}");
                assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
                if !delay.is_zero() {
                    assert!(started.elapsed() >= std::time::Duration::from_millis(30));
                }
                assert!(threat.records.lock().unwrap().is_empty(), "blocked request must not record_result");
                let events: i64 = c
                    .query_one(
                        "SELECT count(*) FROM auth_event_log WHERE user_id=$1 OR lower(email)=lower($2)",
                        &[&a.user, &email],
                    )
                    .await?
                    .get(0);
                assert_eq!(events, 0, "blocked request must not verify password");
                server.close().await;
            }

            // Negotiate handled natively (401 with challenge, zero fallback calls when Kerberos disabled)
            let fallback_hits = Arc::new(AtomicUsize::new(0));
            let hits = fallback_hits.clone();
            let fallback = common::fake_upstream(move |_| {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(218)
                        .body(common::full("unexpected negotiation"))
                        .unwrap()
                }
            })
            .await;
            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let route = native_fixture.token_route(Some(threat.clone()));
            let server = start_native(Some(fallback), RouteTable::default().with(route)).await;
            let (status, www, _) = send_auth(server.addr, Some("Negotiate YII=")).await?;
            assert_eq!(status, 401);
            assert_eq!(
                www.as_deref(),
                Some("Negotiate, Bearer realm=\"mailserver\"")
            );
            assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
            assert!(threat.intercepts.lock().unwrap().is_empty());
            server.close().await;
            Ok(())
        })
        .await
    }
}
