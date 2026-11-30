//! #333 native Drive credential: actual front door, frozen Go wire authority.
use crate::common;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use common::BoxError;
use http_body_util::BodyExt;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, golden, harness::Db};
use setjoin_gateway::{
    Body, BoxFuture, Gateway, Intercept, RequestContext, RouteTable, TrustedProxies,
};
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
struct StatusMutant<R>(R);
impl<R: Intercept> Intercept for StatusMutant<R> {
    fn requires_session(&self, r: &Request<Body>) -> bool {
        self.0.requires_session(r)
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        self.0.matches(r)
    }
    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        self.0.admits_member(h, s)
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let f = self.0.handle(r, c);
        Box::pin(async move {
            let mut r = f.await;
            *r.status_mut() = hyper::StatusCode::from_u16(599).unwrap();
            r
        })
    }
}
async fn native_routes(
    exec: setjoin_pg::AppPool,
    keys: Arc<setjoin_authz::jwks::Jwks>,
    secret: &str,
    mutant: bool,
) -> RouteTable {
    let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
    chain.reload(&exec).await.unwrap();
    let route = setjoin_gateway::drive_native::NativeTokenRoute::new(
        exec.clone(),
        keys.clone(),
        "mailserver".into(),
        Some(secret),
    )
    .with_chain(Some(chain));
    let routes = if mutant {
        RouteTable::proxy_all().with(StatusMutant(route))
    } else {
        RouteTable::proxy_all().with(route)
    };
    routes.with({
        let __tx_app = exec.clone();
        let __tx_worker =
            setjoin_pg::WorkerPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 1).unwrap();
        setjoin_gateway::drive::core::CoreRoute {
            tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
            exec: __tx_app,
            worker: __tx_worker,
            keys,
            issuer: "mailserver".into(),
            store: None,
        }
    })
}
async fn start(upstream: Option<std::net::SocketAddr>, routes: RouteTable) -> Server {
    let mut inv: Value = serde_json::from_str(setjoin_gateway::inventory::BUNDLED).unwrap();
    for r in inv["routes"].as_array_mut().unwrap() {
        if r["path"] == "/drive/native-token" || (upstream.is_some() && r["family"] == "F14") {
            r["state"] = json!(if upstream.is_some() { "OFF" } else { "ON" });
            r["upstream"] = json!(if upstream.is_some() {
                "go-mail"
            } else {
                "local-rust"
            });
        }
    }
    let gateway = Gateway::new(
        setjoin_gateway::Config {
            upstream: upstream.map(|a| format!("http://{a}").parse().unwrap()),
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: std::time::Duration::from_secs(30),
            edge_limit: Some(setjoin_gateway::jmap::limit::EdgeLimit::for_front_door(
                setjoin_gateway::jmap::limit::Limiter::new(60000, 60),
            )),
        },
        routes,
    )
    .unwrap()
    .with_inventory(&inv.to_string())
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
#[allow(dead_code)]
async fn wire(
    addr: std::net::SocketAddr,
    path: &str,
    token: &str,
    payload: &str,
) -> Result<(u16, Value, String), BoxError> {
    wire_method(addr, "POST", path, token, payload).await
}
async fn wire_method(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    payload: &str,
) -> Result<(u16, Value, String), BoxError> {
    wire_case(addr, method, path, token, payload, "").await
}
async fn wire_case(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    payload: &str,
    kind: &str,
) -> Result<(u16, Value, String), BoxError> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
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
    let mut headers = serde_json::Map::new();
    for name in [
        "content-type",
        "cache-control",
        "www-authenticate",
        "x-content-type-options",
    ] {
        if let Some(v) = response.headers().get(name) {
            headers.insert(name.into(), json!(v.to_str()?));
        }
    }
    let raw = String::from_utf8(response.into_body().collect().await?.to_bytes().to_vec())?;
    Ok((status, json!(headers), raw))
}
fn observe(
    raw: &mut String,
    secret: &str,
    user: i64,
    email: &str,
    source: &Value,
    now: i64,
    source_expiry: i64,
    label: &str,
) -> Result<(Option<Value>, Option<Value>), BoxError> {
    let mut issued = None;
    let mut header = None;
    if let Ok(v) = serde_json::from_str::<Value>(&raw) {
        if let Some(token) = v["token"].as_str() {
            let verifier = setjoin_authz::legacy_jwt::LegacyKeys::new(
                secret.as_bytes(),
                &["mailserver-drive-native-1"],
                None,
            )?;
            let mut c = Value::Object(
                verifier
                    .validate(token, "mailserver", "mailserver-gateway", now as f64)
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
            *raw = raw
                .replace(token, "<verified-scoped-token>")
                .replace(expires, "<timestamp>");
            c["uid"] = json!(label);
            c["email"] = json!(if label == "<foreign>" {
                "foreign@idlogin3.test"
            } else {
                "actor@idlogin3.test"
            });
            c["iat"] = json!("<timestamp>");
            if c.get("act").is_some() {
                c["act"] = json!("<acting-admin>");
            }
            c["exp"] = json!(if expiry == source_expiry {
                "<source-expiry>"
            } else {
                "<12-hour-cap>"
            });
            issued = Some(c);
            header = Some(h);
        }
    }
    Ok((issued, header))
}
async fn run(kind: &str, mutant: bool) -> Result<(), BoxError> {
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
    let (source_user, source_email, label) = if kind == "cross-tenant" {
        (
            b.user,
            c.query_one("SELECT email FROM users WHERE id=$1", &[&b.user])
                .await?
                .get::<_, String>(0),
            "<foreign>",
        )
    } else {
        (a.user, email.clone(), "<actor>")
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
    let s3 = common::fake_upstream(|_| async { Response::new(common::full("")) }).await;
    let go = common::go_oracle::start_unscoped_with_env(
        &db,
        s3,
        "gofree-idlogin3-drive",
        &[("JWT_SECRET", secret.to_owned())],
    )
    .await?;
    if mutant && go.is_some() {
        return Err("mutants cannot record".into());
    }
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
            .with_legacy_keys(setjoin_authz::legacy_jwt::LegacyKeys::new(
                secret.as_bytes(),
                &["authserver-hmac-1", "mailserver-drive-native-1"],
                None,
            )?),
    );
    let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
    let server = start(
        go.as_ref().map(|g| g.address),
        native_routes(exec.clone(), keys.clone(), secret, mutant).await,
    )
    .await;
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
    let mut token = setjoin_authz::legacy_jwt::sign_hs256(secret.as_bytes(), &claims.to_string());
    if kind == "invalid-token" {
        token = "not-a-token".into();
    }
    let payload = if kind == "invalid-input" {
        "{not-json".into()
    } else {
        json!({"user_id":if kind=="cross-tenant"{a.user}else{b.user},"lifetime":99999999})
            .to_string()
    };
    let result=async{
  if kind=="interchange" {
    // The first credential is always minted by Rust, including Go recording.
    let native=start(None,native_routes(exec.clone(),keys.clone(),secret,false).await).await;
    let(_,_,mut raw)=wire(native.addr,"/api/drive/native-token",&token,&payload).await?;
    token=serde_json::from_str::<Value>(&raw)?["token"].as_str().ok_or("Rust mint missing token")?.to_owned();
    observe(&mut raw,secret,source_user,&source_email,&claims,now,source_expiry,label)?;
    native.close().await;
  }
  let before=c.query_one("SELECT (SELECT count(*) FROM sessions WHERE user_id=ANY($1::bigint[])),(SELECT count(*) FROM oauth_tokens WHERE user_id=ANY($1::bigint[])),(SELECT jsonb_agg(to_jsonb(k))::text FROM signing_keys k)",&[&vec![a.user,b.user]]).await?;
  let first=if kind=="renewal" {
    let(status,headers,mut raw)=wire_case(server.addr,"POST","/api/drive/native-token",&token,&payload,kind).await?;
    token=serde_json::from_str::<Value>(&raw)?["token"].as_str().ok_or("first mint missing token")?.to_owned();
    let(c,h)=observe(&mut raw,secret,source_user,&source_email,&claims,now,source_expiry,label)?;
    Some(json!({"response":{"status":status,"headers":headers,"body":raw},"issued_claims":c,"issued_header":h}))
  }else{None};
  let(status,headers,mut raw)=wire_case(server.addr,"POST","/api/drive/native-token",&token,&payload,kind).await?;
  let usage=if kind=="usage" {
    let scoped=serde_json::from_str::<Value>(&raw)?["token"].as_str().ok_or("missing minted credential")?.to_owned();
    let(status,headers,body)=wire_method(server.addr,"GET","/api/drive/spaces/bad/tree",&scoped,"").await?;
    let outside=if go.is_some(){wire_method(server.addr,"GET","/api/user/quota",&scoped,"").await?.0<400}else{setjoin_authz::token::verify(&scoped,"mailserver",now as f64,&*keys).await.is_some()};
    Some(json!({"drive_response":{"status":status,"headers":headers,"body":body},"outside_scope_admitted":outside}))
  }else{None};
  let (issued,header)=observe(&mut raw,secret,source_user,&source_email,&claims,now,source_expiry,label)?;
  if !mutant && kind=="success" && status!=200{return Err(format!("Go/native tracer returned {status}: {raw}").into());}
  let after=c.query_one("SELECT (SELECT count(*) FROM sessions WHERE user_id=ANY($1::bigint[])),(SELECT count(*) FROM oauth_tokens WHERE user_id=ANY($1::bigint[])),(SELECT jsonb_agg(to_jsonb(k))::text FROM signing_keys k)",&[&vec![a.user,b.user]]).await?;
  for index in 0..2 {if before.get::<_,i64>(index)!=after.get::<_,i64>(index){return Err("mint changed session/token rows".into());}}
  if before.get::<_,Option<String>>(2)!=after.get::<_,Option<String>>(2){return Err("mint rotated signing keys".into());}
  let mut doc=json!({"format":1,"go_source":"d431c0ecdbb362809c3fdba781a395712612bf61","route":"POST /drive/native-token","case":format!("drive-native-{kind}"),"observation":{"request":{"method":"POST","path":"/drive/native-token","body":payload.replace(&format!("\"user_id\":{}",b.user),"\"user_id\":\"<foreign>\"").replace(&format!("\"user_id\":{}",a.user),"\"user_id\":\"<actor>\"")},"response":{"status":status,"headers":headers,"body":raw},"effects":[],"audit":[],"notify":[]}});
  if let Some(usage)=usage{doc["observation"]["usage"]=usage;}
  if let Some(first)=first{doc["observation"]["first_mint"]=first;}
  if let Some(c)=issued{doc["observation"]["issued_claims"]=c;doc["observation"]["issued_header"]=header.unwrap();}
  let file=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../tests/conformance/identity-token/goldens/drive-native-{kind}.json"));
  if go.is_some()&&!file.exists(){golden::record(&file,&doc)?;}
  let expected:Value=if kind=="actor"{common::security_expected(file.parent().unwrap().parent().unwrap(),&file,&doc)}else{serde_json::from_str(&std::fs::read_to_string(file)?)?};if mutant{let error=golden::compare(&expected,&doc).err().ok_or("status mutant survived")?;if !error.contains("/observation/response/status"){return Err(format!("wrong mutant rejection: {error}").into());}println!("MUTANT-REJECTED: POST /drive/native-token :: status");}else{golden::compare(&expected,&doc)?;}
  if go.is_none(){let response=common::send(server.addr,Request::builder().uri("/_gateway/metrics").body(common::full(""))?).await;let text=String::from_utf8(common::body_bytes(response).await.to_vec())?;if !text.contains("setjoin_gateway_proxied_to_go_total 0"){return Err("native replay used Go".into());}}
  println!("GOLDEN-REPLAY: POST /drive/native-token :: drive-native-{kind}");Ok::<(),BoxError>(())
 }.await;
    server.close().await;
    drop(go);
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
    result
}
#[tokio::test]
async fn drive_native_success() {
    run("success", false).await.unwrap();
}

#[tokio::test]
async fn drive_native_renewal() {
    run("renewal", false).await.unwrap();
}

#[tokio::test]
async fn drive_native_usage() {
    run("usage", false).await.unwrap();
}

#[tokio::test]
async fn drive_native_status_mutant() {
    run("success", true).await.unwrap();
}
#[tokio::test]
async fn drive_native_cross_tenant() {
    run("cross-tenant", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_invalid_input() {
    run("invalid-input", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_twelve_hour() {
    run("twelve-hour", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_expired() {
    run("expired", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_wrong_type() {
    run("wrong-type", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_reset_token() {
    run("reset-token", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_force_change() {
    run("force-change", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_invalid_token() {
    run("invalid-token", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_cookie() {
    run("cookie", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_device() {
    run("device", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_empty_device() {
    run("empty-device", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_actor() {
    run("actor", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_no_iat() {
    run("no-iat", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_no_family() {
    run("no-family", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_no_jti() {
    run("no-jti", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_other_scope() {
    run("other-scope", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_revoked() {
    run("revoked", false).await.unwrap();
}
#[tokio::test]
async fn drive_native_csrf() {
    run("csrf", false).await.unwrap();
}

#[tokio::test]
async fn drive_native_interchange() {
    run("interchange", false).await.unwrap();
}

#[tokio::test]
async fn drive_native_basic_disabled() {
    run("basic-disabled", false).await.unwrap();
}

mod basic_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use futures_util::FutureExt;
    use setjoin_gateway::dav_auth::DavBasicAuth;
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
            setjoin_gateway::Config {
                upstream: upstream.map(|a| format!("http://{a}").parse().unwrap()),
                trusted_proxies: TrustedProxies::parse("").unwrap(),
                upstream_header_timeout: std::time::Duration::from_secs(30),
                edge_limit: Some(setjoin_gateway::jmap::limit::EdgeLimit::for_front_door(
                    setjoin_gateway::jmap::limit::Limiter::new(60000, 60),
                )),
            },
            routes,
        )
        .unwrap()
        .with_inventory(setjoin_gateway::inventory::BUNDLED)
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
            setjoin_pg::AppPool,
            Arc<setjoin_authz::jwks::Jwks>,
            String,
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
            .with_legacy_keys(setjoin_authz::legacy_jwt::LegacyKeys::new(
                secret.as_bytes(),
                &["authserver-hmac-1", "mailserver-drive-native-1"],
                None,
            )?),
        );
        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
        let res = std::panic::AssertUnwindSafe(f(
            c.clone(),
            exec,
            keys,
            secret,
            a.clone(),
            email.clone(),
        ))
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
        with_fixture(|c, exec, keys, secret, a, email| async move {
            let app_token = "drive-basic-app-pw-1";
            c.execute(
                "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'drive','drive',$2)",
                &[&a.user, &token_hash(app_token)],
            )
            .await?;
            let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
            chain.reload(&exec).await.unwrap();
            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let dsn = std::env::var("DB_WORKER_DSN")
                .or_else(|_| std::env::var("TEST_DB_DSN"))
                .unwrap_or_else(|_| std::env::var("DB_DSN").unwrap());
            let worker = common::patient_worker(&dsn, 2)?;
            let tx = common::tx_factory(&exec, Some(&worker));
            let route = setjoin_gateway::drive_native::NativeTokenRoute::new(
                exec.clone(),
                keys.clone(),
                "mailserver".into(),
                Some(&secret),
            )
            .with_tx_factory(tx)
            .with_basic_auth(DavBasicAuth {
                chain: Some(chain),
                password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                threat: Some(threat.clone()),
                runtime: None,
                kerberos: None,
            });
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

            let server = start_native(None, RouteTable::proxy_all().with(route)).await;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;
            let (status, _, body) =
                send_auth(server.addr, Some(&basic_header(&email, app_token))).await?;
            assert_eq!(status, 200, "body: {body}");
            let v: Value = serde_json::from_str(&body)?;
            let minted = v["token"].as_str().ok_or("missing token")?;
            let verifier = setjoin_authz::legacy_jwt::LegacyKeys::new(
                secret.as_bytes(),
                &["mailserver-drive-native-1"],
                None,
            )?;
            let claims = verifier
                .validate(minted, "mailserver", "mailserver-gateway", now as f64)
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
            assert!(metrics.lines().any(|l| l == "setjoin_gateway_proxied_to_go_total 0"));
            server.close().await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn drive_native_basic_account_password_refused() -> Result<(), BoxError> {
        with_fixture(|c, exec, keys, secret, a, email| async move {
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

            let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
            chain.reload(&exec).await.unwrap();
            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let dsn = std::env::var("DB_WORKER_DSN")
                .or_else(|_| std::env::var("TEST_DB_DSN"))
                .unwrap_or_else(|_| std::env::var("DB_DSN").unwrap());
            let worker = common::patient_worker(&dsn, 2)?;
            let tx = common::tx_factory(&exec, Some(&worker));
            let route = setjoin_gateway::drive_native::NativeTokenRoute::new(
                exec.clone(),
                keys.clone(),
                "mailserver".into(),
                Some(&secret),
            )
            .with_tx_factory(tx)
            .with_basic_auth(DavBasicAuth {
                chain: Some(chain.clone()),
                password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                threat: Some(threat.clone()),
                runtime: None,
                kerberos: None,
            });
            let server = start_native(None, RouteTable::proxy_all().with(route)).await;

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
            chain.reload(&exec).await.unwrap();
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
            chain.reload(&exec).await.unwrap();
            let no_threat = setjoin_gateway::drive_native::NativeTokenRoute::new(
                exec,
                keys,
                "mailserver".into(),
                Some(&secret),
            )
            .with_chain(Some(chain));
            let server = start_native(None, RouteTable::proxy_all().with(no_threat)).await;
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
        with_fixture(|c, exec, keys, secret, a, email| async move {
            let app_token = "drive-basic-app-pw-threat";
            c.execute(
                "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'drive','drive',$2)",
                &[&a.user, &token_hash(app_token)],
            )
            .await?;
            let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
            chain.reload(&exec).await.unwrap();

            for (action, delay) in [
                (ThreatAction::Reject, std::time::Duration::ZERO),
                (ThreatAction::Tarpitted, std::time::Duration::from_millis(40)),
                (ThreatAction::RateLimited, std::time::Duration::ZERO),
            ] {
                let threat = MockThreat::new(action, delay);
                let route = setjoin_gateway::drive_native::NativeTokenRoute::new(
                    exec.clone(),
                    keys.clone(),
                    "mailserver".into(),
                    Some(&secret),
                )
                .with_basic_auth(DavBasicAuth {
                    chain: Some(chain.clone()),
                    password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                    threat: Some(threat.clone()),
                    runtime: None,
                kerberos: None,
                });
                let server = start_native(None, RouteTable::proxy_all().with(route)).await;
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

            // Negotiate handled natively (401 with challenge, zero Go forwards when Kerberos disabled)
            let go_hits = Arc::new(AtomicUsize::new(0));
            let hits = go_hits.clone();
            let go = common::fake_upstream(move |_| {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(218)
                        .body(common::full("go-negotiate"))
                        .unwrap()
                }
            })
            .await;
            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let route = setjoin_gateway::drive_native::NativeTokenRoute::new(
                exec,
                keys,
                "mailserver".into(),
                Some(&secret),
            )
            .with_basic_auth(DavBasicAuth {
                chain: Some(chain),
                password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                threat: Some(threat.clone()),
                runtime: None,
                kerberos: None,
            });
            let server = start_native(Some(go), RouteTable::proxy_all().with(route)).await;
            let (status, www, _) = send_auth(server.addr, Some("Negotiate YII=")).await?;
            assert_eq!(status, 401);
            assert_eq!(
                www.as_deref(),
                Some("Negotiate, Bearer realm=\"mailserver\"")
            );
            assert_eq!(go_hits.load(Ordering::SeqCst), 0);
            assert!(threat.intercepts.lock().unwrap().is_empty());
            server.close().await;
            Ok(())
        })
        .await
    }
}
