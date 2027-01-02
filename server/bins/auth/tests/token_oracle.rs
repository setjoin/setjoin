//! HTTP and committed state for token administration, policies, devices
//! and operator reload. Exercise every declared listener with fresh accounts.
#[path = "common/webauthn_commit.rs"]
mod commit;
use commit::{CommitCut, Publication};
#[path = "token_oracle/bootstrap.rs"]
mod bootstrap;
use crate::common;
#[path = "token_oracle/impersonate.rs"]
mod impersonate;
#[path = "token_oracle/stores.rs"]
mod stores;
#[path = "token_oracle/webpush.rs"]
mod webpush;
use http_body_util::BodyExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Gateway, RouteTable};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Err = Box<dyn std::error::Error + Send + Sync>;
struct Server {
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    addr: std::net::SocketAddr,
}
impl Server {
    async fn close(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        let _ = (&mut self.task).await;
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
type AuthRequests = Arc<std::sync::Mutex<Vec<(String, String)>>>;

use common::{
    factors,
    http::{fresh_id, timestamp},
};
use factors::problem;
#[path = "token_oracle/outcome.rs"]
mod outcome;
#[path = "token_oracle/reload.rs"]
mod reload;
type Expected = (u16, Value, Value);

async fn observed_auth_server(server: Arc<AuthServer>, observed: Option<AuthRequests>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        tokio::pin!(rx);
        loop {
            tokio::select! {
             _=&mut rx=>break,
             accepted=listener.accept()=>{
              let (stream,peer)=accepted.unwrap();let server=server.clone();let observed=observed.clone();
              connections.spawn(async move {
               let service=hyper::service::service_fn(move |mut req:Request<hyper::body::Incoming>|{
                if let Some(seen) = &observed {
                    seen.lock().unwrap().push((req.method().to_string(), req.uri().path().to_owned()));
                }
                let server=server.clone();req.extensions_mut().insert(setjoin_auth::ConnectionMeta{peer,tls:false});
                async move {
                 let response=server.handle(req.map(|b|b.map_err(std::io::Error::other).boxed())).await;
                 Ok::<_,std::convert::Infallible>(response)
                }
               });
               let _=hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new()).serve_connection(hyper_util::rt::TokioIo::new(stream),service).await;
              });
             }
            }
        }
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    });
    Server {
        stop: Some(tx),
        task,
        addr,
    }
}
async fn request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    payload: String,
    headers: &[(&str, &str)],
) -> Result<(u16, Value, String), Err> {
    let client: hyper_util::client::legacy::Client<_, setjoin_auth::Body> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("user-agent", "IDLOGIN3 oracle");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        req = req.header("host", "auth.idlogin3.test");
    }
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        req = req.header("content-type", "application/json");
    }
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = client.request(req.body(body(payload))?).await?;

    common::http::receive(resp, method).await
}

struct Seed {
    a: fixture::Account,
    b: fixture::Account,
    email: String,
    foreign: String,
    tou: Option<i64>,
}
impl Seed {
    async fn create(c: &tokio_postgres::Client) -> Result<Self, Err> {
        let a = fixture::account(c, "idlogin3-actor").await?;
        let b = fixture::account(c, "idlogin3-foreign").await?;
        let email = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let foreign = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&b.user])
            .await?
            .get(0);
        for (client, secret) in [
            ("idlogin3-client-a", "secret-a"),
            ("idlogin3-client-b", "secret-b"),
        ] {
            c.execute(
                "INSERT INTO oidc_clients(id,name,secret,redirect_uris) VALUES($1,$1,$2,'{}')",
                &[&client, &bcrypt::hash(secret, 4)?],
            )
            .await?;
        }
        use sha2::{Digest, Sha256};
        for (user, client, token) in [
            (a.user, "idlogin3-client-a", "idlogin3-token-a"),
            (b.user, "idlogin3-client-b", "idlogin3-token-b"),
        ] {
            c.execute("INSERT INTO oauth_tokens(user_id,client_id,token_hash,token_type,scope,issued_at,expires_at) VALUES($1,$2,$3,'access',ARRAY['mail.read','profile'],'2026-01-02T03:04:05Z','2100-01-02T03:04:05Z')",&[&user,&client,&Sha256::digest(token.as_bytes()).to_vec()]).await?;
        }
        Ok(Self {
            a,
            b,
            email,
            foreign,
            tou: None,
        })
    }
    async fn cleanup(&self, c: &tokio_postgres::Client) -> Result<(), Err> {
        if let Some(id) = self.tou {
            c.execute("DELETE FROM terms_of_use WHERE id=$1", &[&id])
                .await?;
        }
        fixture::remove(c, &self.a).await?;
        fixture::remove(c, &self.b).await?;
        c.execute(
            "DELETE FROM oidc_clients WHERE id IN ('idlogin3-client-a','idlogin3-client-b')",
            &[],
        )
        .await?;
        Ok(())
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Mount {
    Auth,
    Gateway,
    Api,
    Outer,
}

async fn run(route: &str, kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    mounted(route, kind, Mount::Auth).await?;
    if matches!(route, "accept" | "pending" | "webpush" | "impersonate") {
        mounted(route, kind, Mount::Gateway).await?;
    }
    if matches!(route, "impersonate" | "pending" | "accept") {
        mounted(route, kind, Mount::Api).await?;
    }
    if matches!(route, "webpush" | "impersonate") {
        // On /auth/... the normal gateway may select the direct registration.
        // Select the compiled outer registrations too, without changing them.
        mounted(route, kind, Mount::Outer).await?;
    }
    Ok(())
}

async fn mounted(route: &str, kind: &str, mount: Mount) -> Result<(), Err> {
    exercise(route, kind, mount, None).await
}

async fn exercise(
    route: &str,
    kind: &str,
    mount: Mount,
    loss: Option<(&'static str, &'static str, CommitCut)>,
) -> Result<(), Err> {
    let db = Db::for_case("IDLOGIN3-http").expect("database required");
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('identity-http-fixtures',0))",
        &[],
    )
    .await?;
    common::signing_key(&c).await;
    let published = route == "version" && kind.starts_with("published");
    if published {
        c.batch_execute("CREATE TABLE client_versions(version text,sha256 text,release_notes text,file_path text,release_date timestamptz,platform text,app text); GRANT SELECT ON client_versions TO setjoin_app; INSERT INTO client_versions VALUES('2.4.1','abc123','Read <this>','installer.zip','2026-01-02T03:04:05Z','oracle','mail')").await?;
    }
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;

    let receipts = common::receipt_ids(&c).await;
    let mut seed = Seed::create(&c).await?;
    let saved_rate = if route == "webpush" {
        let old = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
                &[],
            )
            .await?
            .map(|r| r.get::<_, bool>(0));
        c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",&[]).await?;
        Some(old)
    } else {
        None
    };

    let saved_jit = if route == "impersonate" && matches!(kind, "inactive-grant" | "jit-disabled") {
        let old = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='rbac.jit'",
                &[],
            )
            .await?
            .map(|r| r.get::<_, bool>(0));
        c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('rbac.jit',$1) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
            &[&(kind=="inactive-grant")]).await?;
        Some(old)
    } else {
        None
    };
    let result=async{
        if matches!(route,"pending"|"accept"){
            let s=&mut seed;
        let id:i64=c.query_one("INSERT INTO terms_of_use(name,body_md) VALUES('idlogin3-policy','# Policy\nRead <this> & agree') RETURNING id",&[]).await?.get(0);
        s.tou = Some(id);
        if kind == "cross-tenant" {
            c.execute(
                "INSERT INTO terms_of_use_acceptance(user_id,tou_id,version) VALUES($1,$2,1)",
                &[&s.b.user, &id],
            )
            .await?;
        }
    }

        match route{
            "scim"=>seed.scim_seed(&c).await?,
            "impersonate"=>seed.impersonation_seed(&c,kind).await?,
            "bootstrap"=>seed.bootstrap_seed(&c,&keys).await?,
            "webpush"=>seed.webpush_seed(&c).await?,
            _=>{}
        }
        let secret=keys["secret"].as_str().unwrap();
        let reload=(route=="reload").then(||reload::ConfigFile::new(secret)).transpose()?;
        let mut cfg=if reload.is_some(){Config::from_env()?}else{Config::for_secret(secret.into())};
        cfg.dsn=db.app_dsn().to_owned();
        cfg.worker_dsn=Some(db.worker_dsn().to_owned());
        cfg.internal_api_key=reload::INITIAL.into();
        cfg.signing_alg="ES256".into();
        cfg.db_encryption_key="22".repeat(32);
        if route=="webpush"{
            for key in ["threat_feed","geo_block","spray_detect","captcha","tarpit"]{
                cfg.threat.overrides.insert(format!("feature.{key}"), false);
            }
        }
    if route == "bootstrap" && kind == "revoked" {
        // The process-local snapshot is read at start, so the revocation must exist first.
        c.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES($1,'jti','idlogin3-actor','fixture',now(),now()+interval '1 hour')",&[&seed.a.user]).await?;
    }

        let (exec,mut publication) = if let Some((sql,action,cut))=loss {
            let (pool,proxy)=Publication::pool(&db,&mut cfg,sql,route=="scim",cut).await?;
            (pool,Some((action,proxy)))
        } else {
            (setjoin_pg::AppPool::from_dsn(db.app_dsn(),4).map_err(|e|e.0)?,None)
        };
        let auth=common::listener::auth_server(Arc::new(AuthServer::load(exec.clone(),cfg).await?.with_threat_gate(db.worker_dsn()).await?)).await;
        let gw=gateway_front_door(auth.addr,exec,mount).await;
        let result=async{
    if route == "revoke" && !matches!(kind, "client-own" | "client-other" | "internal-other") {
        c.execute(
            "UPDATE oauth_tokens SET client_id=NULL WHERE user_id=$1",
            &[&seed.a.user],
        )
        .await?;
    }
    let (method, path, mut payload) = match route {
        "discovery" => ("GET", "/.well-known/setjoin".to_owned(), String::new()),
        "version" => ("GET", "/api/v1/version".to_owned(), String::new()),
        "introspect" => (
            "POST",
            "/auth/introspect".to_owned(),
            if kind == "invalid-input" {
                "{}".into()
            } else if kind == "client-basic" {
                "token=idlogin3-token-a".into()
            } else {
                json!({"token":"idlogin3-token-a"}).to_string()
            },
        ),
        "revoke" => (
            "POST",
            "/auth/revoke".to_owned(),
            if kind == "invalid-input" {
                "token=".into()
            } else {
                "token=idlogin3-token-a".into()
            },
        ),
        "impersonate" => (
            "POST",
            format!(
                "/auth/admin/users/{}/impersonate",
                if kind == "invalid-input" {
                    "bad".to_owned()
                } else if kind == "self" {
                    seed.a.user.to_string()
                } else if kind == "missing" {
                    "99999999".into()
                } else {
                    seed.b.user.to_string()
                }
            ),
            "{not-json".into(),
        ),
        "bootstrap" => ("POST","/device/register".into(),json!({"fingerprint":"idlogin3-fingerprint-0123456789abcdef","platform":"desktop","os_version":"oracle-os","app_version":"1.2.3","device_name":"Oracle device","user_id":seed.b.user}).to_string()),
        "webpush" => ("POST","/auth/device/register".into(),json!({"provider":"webpush","push_token":json!({"endpoint":"https://push.idlogin3.test/send","keys":{"auth":"test-auth","p256dh":"test-key"}}).to_string(),"device_name":"Oracle subscription","device_public_key":"ignored-for-webpush","reauth_token":"ignored-for-webpush","user_id":seed.b.user}).to_string()),
        "pending" => ("GET", "/terms/pending".into(), String::new()),
        "accept" => (
            "POST",
            "/terms/accept".into(),
            if kind == "invalid-input" {
                "{}".into()
            } else {
                json!({"tou_id":seed.tou.unwrap(),"version":1,"user_id":seed.b.user}).to_string()
            },
        ),
        "scim" => (
            "POST",
            "/auth/scim/disable".into(),
            if kind == "invalid-input" {
                "{}".into()
            } else {
                json!({"user_id":seed.a.user}).to_string()
            },
        ),
        "reload" => (
            "POST",
            "/admin/reload".into(),
            if kind == "invalid-input" {
                "{not-json".into()
            } else {
                String::new()
            },
        ),
        _ => panic!("unknown route"),
    };
    if route == "introspect" {
        payload = match kind {
            "client-post" => {
                "token=idlogin3-token-a&client_id=idlogin3-client-a&client_secret=secret-a".into()
            }
            "client-cross" => {
                "token=idlogin3-token-a&client_id=idlogin3-client-b&client_secret=secret-b".into()
            }
            "bad-secret" => {
                "token=idlogin3-token-a&client_id=idlogin3-client-a&client_secret=wrong".into()
            }
            "invalid-form" => "token=%ZZ".into(),
            "json-type" => "{\"token\":42}".into(),
            "duplicate-null" => "{\"TOKEN\":\"idlogin3-token-a\",\"token\":null}".into(),
            "trailing-value" => "{\"token\":\"idlogin3-token-a\"} not-json".into(),
            "unknown-number" => "{\"token\":\"idlogin3-token-a\",\"ignored\":1e10000}".into(),
            "unknown" => "{\"token\":\"unknown\"}".into(),
            _ => payload,
        };
        let uid = seed.a.user;
        match kind {
            "disabled" => {
                c.execute("UPDATE users SET enabled=false WHERE id=$1", &[&uid])
                    .await?;
            }
            "revoked" => {
                c.execute(
                    "UPDATE oauth_tokens SET revoked_at=now() WHERE user_id=$1",
                    &[&uid],
                )
                .await?;
            }
            "expired" => {
                c.execute(
                    "UPDATE oauth_tokens SET expires_at='2020-01-01' WHERE user_id=$1",
                    &[&uid],
                )
                .await?;
            }
            "app-password" => {
                c.execute("UPDATE oauth_tokens SET token_type='app_password',client_id=NULL,scope='{}',expires_at=NULL WHERE user_id=$1",&[&uid]).await?;
            }
            _ => {}
        }
    }
    if matches!(route, "pending" | "accept") {
        let tou = seed.tou.unwrap();
        if matches!(kind, "accepted" | "head") {
            c.execute(
                "INSERT INTO terms_of_use_acceptance(user_id,tou_id,version) VALUES($1,$2,1)",
                &[&seed.a.user, &tou],
            )
            .await?;
        }
        if kind == "disabled-tou" {
            c.execute("UPDATE terms_of_use SET enabled=false WHERE id=$1", &[&tou])
                .await?;
        }
        if route == "accept" {
            payload = match kind {
                "stale" => json!({"tou_id":tou,"version":2}).to_string(),
                "missing" => json!({"tou_id":99999999,"version":1}).to_string(),
                "overflow" => json!({"tou_id":tou,"version":9223372036854775807i64}).to_string(),
                "invalid-type" => json!({"tou_id":"bad","version":1}).to_string(),
                _ => payload,
            };
        }
    }
    if route == "scim" {
        payload = match kind {
            "external" => json!({"external_id":"idlogin3-external-a"}).to_string(),
            "external-missing" => json!({"external_id":"unknown"}).to_string(),
            "missing-user" => json!({"user_id":99999999}).to_string(),
            "negative-user" => json!({"user_id":-1}).to_string(),
            "invalid-type" => json!({"user_id":"bad"}).to_string(),
            "precedence" => {
                json!({"user_id":seed.b.user,"external_id":"idlogin3-external-a"})
                    .to_string()
            }
            _ => payload,
        };
    }
    if route == "webpush" {
        let normal = payload.clone();
        let mut value: Value = serde_json::from_str(&normal)?;
        let mut sub: Value = serde_json::from_str(value["push_token"].as_str().unwrap())?;
        let endpoint = match kind {
            "http" => Some("http://push.idlogin3.test/send"),
            "localhost" => Some("https://api.localhost/send"),
            "private-ip" => Some("https://127.0.0.1/send"),
            "mapped-ip" => Some("https://[::ffff:127.0.0.1]/send"),
            "numeric-host" => Some("https://2130706433/send"),
            "documentation-ip" => Some("https://203.0.113.1/send"),
            "bad-url" => Some("https://push.idlogin3.test/%zz"),
            _ => None,
        };
        if let Some(endpoint) = endpoint {
            sub["endpoint"] = json!(endpoint);
            value["push_token"] = json!(sub.to_string());
        }
        payload = match kind {
            "invalid-input" | "null" => {
                if kind == "null" {
                    "null".into()
                } else {
                    "{}".into()
                }
            }
            "malformed" => "{bad".into(),
            "field-type" => {
                value["provider"] = json!(42);
                value.to_string()
            }
            "provider" => {
                value["provider"] = json!("invalid");
                value.to_string()
            }
            "subscription-json" => {
                value["push_token"] = json!("{bad");
                value.to_string()
            }
            "missing-endpoint" => {
                value["push_token"] = json!("{}");
                value.to_string()
            }
            "subscription-trailing" => {
                value["push_token"] = json!(sub.to_string() + " {}");
                value.to_string()
            }
            "subscription-limit" => {
                value["push_token"] = json!("a".repeat(8193));
                value.to_string()
            }
            "oversized" => {
                value["ignored"] = json!("a".repeat(65536));
                value.to_string()
            }
            "trailing" => normal + " {}",
            _ => value.to_string(),
        };
    }
    if route == "bootstrap" {
        let normal = payload.clone();
        let mut value: Value = serde_json::from_str(&normal)?;
        payload = match kind {
            "invalid-input" => "{}".into(),
            "malformed" => "{bad".into(),
            "unicode-surrogate" => normal.replacen('{', r#"{"ignored":"\ud800","#, 1),
            "trailing" => normal + " {}",
            "null" => "null".into(),
            "short-fingerprint" => {
                value["fingerprint"] = json!("short");
                value.to_string()
            }
            "long-fingerprint" => {
                value["fingerprint"] = json!("a".repeat(513));
                value.to_string()
            }
            "field-type" => {
                value["fingerprint"] = json!(123);
                value.to_string()
            }
            "oversized" => {
                value["ignored"] = json!("a".repeat((1 << 20) + 100));
                value.to_string()
            }
            _ => normal,
        };
        if kind == "revoked" && route != "bootstrap" {
            c.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES($1,'jti','idlogin3-actor','fixture',now(),now()+interval '1 hour')",&[&seed.a.user]).await?;
        }
    }
    let uri = if published {
        format!(
            "{path}?client={}&platform=oracle&app=mail",
            match kind {
                "published-blocked" => "1.9.0",
                "published-up-to-date" => "3.0.0",
                "published-update-available" => "2.3.7",
                "published-malformed" => "bad",
                _ => "2.2.0",
            }
        )
    } else if kind == "invalid-input" {
        format!("{path}?user_id=not-a-number")
    } else {
        path.clone()
    };

        if route=="revoke"{
            payload=match kind{
                "unknown"=>"token=unknown".into(),
                "client-own"=>"token=idlogin3-token-a&client_id=idlogin3-client-a&client_secret=secret-a".into(),
                "client-other"=>"token=idlogin3-token-a&client_id=idlogin3-client-b&client_secret=secret-b".into(),
                _=>payload,
            };
        }
    let foreign_token={let s=&seed;
      let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
      let claims=json!({"uid":s.b.user,"email":s.foreign,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"exp":now+3600,"jti":"idlogin3-foreign"});
      format!("Bearer {}",crate::common::sign_es256_fixture(&claims.to_string()))
    };
    let actor_token={let s=&seed;
      let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
      let mut claims=json!({"uid":s.a.user,"email":s.email,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"exp":now+3600,"jti":"idlogin3-actor"});
      if route=="impersonate" && kind!="non-admin" {claims["admin"]=json!(true);}
      if route=="bootstrap" && kind=="bound"{claims["cnf"]=json!({"jkt":"unproven-device-key"});}
      if kind=="wrong-type"{claims["typ"]=json!("refresh");}
      if kind=="expired-token"{claims["exp"]=json!(now-1);}
      format!("Bearer {}",crate::common::sign_es256_fixture(&claims.to_string()))
    };
    let cookie = {let t=&actor_token;
        let token = t.strip_prefix("Bearer ").unwrap();
        match kind {
            "quoted-cookie" => format!("access_token=\"{token}\""),
            "duplicate-cookie" => format!("access_token={token}; access_token=invalid"),
            _ => format!("access_token={token}"),
        }
    };
    let headers = if route == "bootstrap" && kind == "cookie" {
        vec![("cookie", cookie.as_str())]
    } else if route == "pending"
        && matches!(
            kind,
            "quoted-cookie" | "duplicate-cookie" | "empty-bearer-cookie"
        )
    {
        let mut h = vec![("cookie", cookie.as_str())];
        if kind == "empty-bearer-cookie" {
            h.push(("authorization", "Bearer "));
        }
        h
    } else if matches!(route, "scim" | "reload") {
        vec![(
            "authorization",
            if kind == "cross-tenant" {
                foreign_token.as_str()
            } else {
                "Bearer idlogin3-internal-test-key"
            },
        )]
    } else if matches!(
        route,
        "pending" | "accept" | "impersonate" | "bootstrap" | "webpush"
    ) {
        let mut h = vec![(
            "authorization",
            if route == "impersonate" && kind == "cross-tenant" {
                foreign_token.as_str()
            } else if kind == "unauthenticated" {
                "Bearer invalid"
            } else {
                actor_token.as_str()
            },
        )];
        if kind == "csrf" {
            h.push(("origin", "https://evil.test"));
        }
        h
    } else if route == "revoke" {
        let mut h = vec![("content-type", "application/x-www-form-urlencoded")];
        if !matches!(kind, "client-own" | "client-other" | "no-client-proof") {
            h.push((
                "authorization",
                if kind == "cross-tenant" {
                    foreign_token.as_str()
                } else {
                    "Bearer idlogin3-internal-test-key"
                },
            ));
        }
        h
    } else if route == "introspect" && kind == "client-basic" {
        vec![
            (
                "authorization",
                "Basic aWRsb2dpbjMtY2xpZW50LWE6c2VjcmV0LWE=",
            ),
            ("content-type", "application/x-www-form-urlencoded"),
        ]
    } else if route == "introspect"
        && matches!(
            kind,
            "client-post" | "client-cross" | "bad-secret" | "invalid-form"
        )
    {
        vec![("content-type", "application/x-www-form-urlencoded")]
    } else if route == "introspect" {
        vec![(
            "authorization",
            if kind == "cross-tenant" {
                foreign_token.as_str()
            } else {
                "Bearer idlogin3-internal-test-key"
            },
        )]
    } else if kind == "cross-tenant" {
        vec![("authorization", "Bearer foreign-invalid-token")]
    } else {
        vec![]
    };

        let uri=if mount==Mount::Api{format!("/api{uri}")}else{uri};
        let mut headers=headers;
        headers.push(("x-request-id","auth-contract"));
        let method=if kind=="head"{"HEAD"}else{method};
        if let Some(file)=&reload{file.prepare(kind)?;}
  if route=="scim" && kind=="fault" {
      c.batch_execute(&format!("CREATE FUNCTION idlogin3_scim_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.user_id={} THEN RAISE EXCEPTION 'idlogin3 injected write failure'; END IF; RETURN NEW; END;$$;CREATE TRIGGER idlogin3_scim_fail BEFORE UPDATE ON oauth_tokens FOR EACH ROW EXECUTE FUNCTION idlogin3_scim_fail();",seed.a.user)).await?;
    }
  if route=="bootstrap" && kind=="fault"{c.batch_execute(&format!("CREATE FUNCTION idlogin3_event_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF EXISTS(SELECT 1 FROM devices WHERE id=NEW.device_id AND user_id={}) THEN RAISE EXCEPTION 'idlogin3 injected event failure'; END IF;RETURN NEW;END;$$;CREATE TRIGGER idlogin3_event_fail BEFORE INSERT ON device_events FOR EACH ROW EXECUTE FUNCTION idlogin3_event_fail();",seed.a.user)).await?;}

        let scenario=Scenario{seed:&seed,c:&c,route,kind,mount,path:&path,
            started:jiff::Timestamp::now().as_second(),payload:&payload};
        let mut revoke=db.listen("session_revoke").await?;
        let mut audit=db.listen(&format!("audit:{}",seed.a.user)).await?;
        let mut foreign_audit=db.listen(&format!("audit:{}",seed.b.user)).await?;
        let since:String=c.query_one("SELECT clock_timestamp()::text",&[]).await?.get(0);
        let mut before=seed.snapshot(&c,&since).await?;
        let mut last_jti=None;
        for step in 0..if kind=="repeat"{2}else{1}{
            let reply=request(gw.addr,method,&uri,payload.clone(),&headers).await?;
            let lost=match publication.take(){
                Some((action,proxy))=>Some((action,proxy.committed().await?)),
                None=>None,
            };
            let after=if lost.is_some() {
                seed.snapshot(&db.connect().await?,&since).await?
            }else{
                seed.snapshot(&c,&since).await?
            };
            let mut wanted=before;
            let mut notices=Notices::default();
            let expected=if let Some((action,committed))=lost {
                if committed {
                    if route=="bootstrap" {
                        scenario.interrupted_registration(&mut wanted,&after)?;
                    } else {
                        // Reuse all success-side row, audit and notification checks.
                        scenario.expected(step,&reply,&mut wanted,&after,&mut notices,&mut last_jti).await?;
                    }
                }
                problem(503,&path,&format!("{action} outcome unavailable."))
            } else {
                scenario.expected(step,&reply,&mut wanted,&after,&mut notices,&mut last_jti).await?
            };
            factors::verify(&path,reply,expected)?;
            check::same("committed state",&wanted,&after)?;
            notices.check(revoke.drain(&c).await?,audit.drain(&c).await?,foreign_audit.drain(&c).await?)?;
            before=after;
        }
        if let Some(file)=&reload{
            file.verify(gw.addr,&scenario).await?;
            let restored=seed.snapshot(&c,&since).await?;
            check::same("after reload probes",&before,&restored)?;
            Notices::default().check(revoke.drain(&c).await?,audit.drain(&c).await?,foreign_audit.drain(&c).await?)?;
        }
        assert_native_metrics(gw.addr).await?;
        Ok::<(),Err>(())
        }.await;
        gw.close().await;
        auth.close().await;
        result
    }.await;
    if route == "scim" && kind == "fault" {
        c.batch_execute("DROP TRIGGER IF EXISTS idlogin3_scim_fail ON oauth_tokens;DROP FUNCTION IF EXISTS idlogin3_scim_fail()").await?;
    }
    if route == "bootstrap" && kind == "fault" {
        c.batch_execute("DROP TRIGGER IF EXISTS idlogin3_event_fail ON device_events;DROP FUNCTION IF EXISTS idlogin3_event_fail()").await?;
    }
    if published {
        c.batch_execute("DROP TABLE client_versions").await?;
    }
    if let Some(old) = saved_jit {
        if let Some(on) = old {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='rbac.jit'",
                &[&on],
            )
            .await?;
        } else {
            c.execute("DELETE FROM feature_toggles WHERE key='rbac.jit'", &[])
                .await?;
        }
    }
    if let Some(old) = saved_rate {
        if let Some(on) = old {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.rate_limit'",
                &[&on],
            )
            .await?;
        } else {
            c.execute(
                "DELETE FROM feature_toggles WHERE key='feature.rate_limit'",
                &[],
            )
            .await?;
        }
    }

    match route {
        "webpush" => seed.webpush_cleanup(&c).await?,
        "bootstrap" => seed.bootstrap_cleanup(&c).await?,
        "impersonate" => seed.impersonation_cleanup(&c).await?,
        "scim" => seed.scim_cleanup(&c).await?,
        _ => {}
    }
    common::assert_receipts_unchanged(&c, &receipts).await;
    seed.cleanup(&c).await?;
    result
}

struct Scenario<'a> {
    seed: &'a Seed,
    c: &'a tokio_postgres::Client,
    route: &'a str,
    kind: &'a str,
    mount: Mount,
    path: &'a str,
    started: i64,
    payload: &'a str,
}

#[derive(Default)]
struct Notices {
    revoke: Vec<Value>,
    audit: Vec<Value>,
}
impl Notices {
    fn check(
        self,
        revoke: Vec<String>,
        audit: Vec<String>,
        foreign: Vec<String>,
    ) -> Result<(), Err> {
        for (name, wanted, actual) in [
            ("revoke", self.revoke, revoke),
            ("audit", self.audit, audit),
            ("other principal", vec![], foreign),
        ] {
            let values: Vec<Value> = actual
                .iter()
                .map(|s| serde_json::from_str(s))
                .collect::<Result<_, _>>()?;
            check::same(name, &json!(wanted), &json!(values))?;
        }
        Ok(())
    }
}

macro_rules! cases {
    ($route:literal,$ok:ident,$cross:ident,$invalid:ident) => {
        #[tokio::test]
        async fn $ok() {
            run($route, "success").await.unwrap();
        }
        #[tokio::test]
        async fn $cross() {
            run($route, "cross-tenant").await.unwrap();
        }
        #[tokio::test]
        async fn $invalid() {
            run($route, "invalid-input").await.unwrap();
        }
    };
}
cases!(
    "discovery",
    discovery_success,
    discovery_cross_tenant,
    discovery_invalid_input
);

cases!(
    "version",
    version_success,
    version_cross_tenant,
    version_invalid_input
);

#[tokio::test]
async fn version_published() {
    run("version", "published").await.unwrap();
}

#[tokio::test]
async fn version_published_blocked() {
    run("version", "published-blocked").await.unwrap();
}
#[tokio::test]
async fn version_published_up_to_date() {
    run("version", "published-up-to-date").await.unwrap();
}
#[tokio::test]
async fn version_published_update_available() {
    run("version", "published-update-available").await.unwrap();
}
#[tokio::test]
async fn version_published_malformed() {
    run("version", "published-malformed").await.unwrap();
}

cases!(
    "introspect",
    introspect_success,
    introspect_cross_tenant,
    introspect_invalid_input
);

#[tokio::test]
async fn introspect_client_basic() {
    run("introspect", "client-basic").await.unwrap();
}

#[tokio::test]
async fn introspect_client_post() {
    run("introspect", "client-post").await.unwrap();
}

#[tokio::test]
async fn introspect_client_cross() {
    run("introspect", "client-cross").await.unwrap();
}

#[tokio::test]
async fn introspect_bad_secret() {
    run("introspect", "bad-secret").await.unwrap();
}

#[tokio::test]
async fn introspect_invalid_form() {
    run("introspect", "invalid-form").await.unwrap();
}

#[tokio::test]
async fn introspect_json_type() {
    run("introspect", "json-type").await.unwrap();
}

#[tokio::test]
async fn introspect_duplicate_null() {
    run("introspect", "duplicate-null").await.unwrap();
}

#[tokio::test]
async fn introspect_trailing_value() {
    run("introspect", "trailing-value").await.unwrap();
}

#[tokio::test]
async fn introspect_unknown_number() {
    run("introspect", "unknown-number").await.unwrap();
}

#[tokio::test]
async fn introspect_unknown() {
    run("introspect", "unknown").await.unwrap();
}

#[tokio::test]
async fn introspect_disabled() {
    run("introspect", "disabled").await.unwrap();
}

#[tokio::test]
async fn introspect_revoked() {
    run("introspect", "revoked").await.unwrap();
}

#[tokio::test]
async fn introspect_expired() {
    run("introspect", "expired").await.unwrap();
}

#[tokio::test]
async fn introspect_app_password() {
    run("introspect", "app-password").await.unwrap();
}

cases!(
    "revoke",
    revoke_success,
    revoke_cross_tenant,
    revoke_invalid_input
);

#[tokio::test]
async fn revoke_repeat() {
    run("revoke", "repeat").await.unwrap();
}

#[tokio::test]
async fn revoke_client_own() {
    run("revoke", "client-own").await.unwrap();
}

#[tokio::test]
async fn revoke_client_other() {
    run("revoke", "client-other").await.unwrap();
}

#[tokio::test]
async fn revoke_internal_other() {
    run("revoke", "internal-other").await.unwrap();
}

#[tokio::test]
async fn revoke_unknown() {
    run("revoke", "unknown").await.unwrap();
}

cases!(
    "pending",
    pending_success,
    pending_cross_tenant,
    pending_invalid_input
);

cases!(
    "accept",
    accept_success,
    accept_cross_tenant,
    accept_invalid_input
);
#[tokio::test]
async fn accept_repeat() {
    run("accept", "repeat").await.unwrap();
}

#[tokio::test]
async fn pending_accepted() {
    run("pending", "accepted").await.unwrap();
}

#[tokio::test]
async fn pending_wrong_type() {
    run("pending", "wrong-type").await.unwrap();
}

#[tokio::test]
async fn pending_expired_token() {
    run("pending", "expired-token").await.unwrap();
}

#[tokio::test]
async fn pending_unauthenticated() {
    run("pending", "unauthenticated").await.unwrap();
}

#[tokio::test]
async fn accept_csrf() {
    run("accept", "csrf").await.unwrap();
}

#[tokio::test]
async fn accept_wrong_type() {
    run("accept", "wrong-type").await.unwrap();
}

#[tokio::test]
async fn accept_expired_token() {
    run("accept", "expired-token").await.unwrap();
}

#[tokio::test]
async fn accept_unauthenticated() {
    run("accept", "unauthenticated").await.unwrap();
}

#[tokio::test]
async fn accept_stale() {
    run("accept", "stale").await.unwrap();
}

#[tokio::test]
async fn accept_missing() {
    run("accept", "missing").await.unwrap();
}

#[tokio::test]
async fn accept_overflow() {
    run("accept", "overflow").await.unwrap();
}

#[tokio::test]
async fn accept_invalid_type() {
    run("accept", "invalid-type").await.unwrap();
}

#[tokio::test]
async fn accept_disabled_tou() {
    run("accept", "disabled-tou").await.unwrap();
}

#[tokio::test]
async fn pending_head() {
    run("pending", "head").await.unwrap();
}

cases!("scim", scim_success, scim_cross_tenant, scim_invalid_input);
#[tokio::test]
async fn scim_repeat() {
    run("scim", "repeat").await.unwrap();
}

#[tokio::test]
async fn scim_external() {
    run("scim", "external").await.unwrap();
}

#[tokio::test]
async fn scim_external_missing() {
    run("scim", "external-missing").await.unwrap();
}

#[tokio::test]
async fn scim_missing_user() {
    run("scim", "missing-user").await.unwrap();
}

#[tokio::test]
async fn scim_negative_user() {
    run("scim", "negative-user").await.unwrap();
}

#[tokio::test]
async fn scim_invalid_type() {
    run("scim", "invalid-type").await.unwrap();
}

#[tokio::test]
async fn scim_precedence() {
    run("scim", "precedence").await.unwrap();
}

#[tokio::test]
async fn scim_fault() {
    run("scim", "fault").await.unwrap();
}

cases!(
    "reload",
    reload_success,
    reload_cross_tenant,
    reload_invalid_input
);
#[tokio::test]
async fn reload_repeat() {
    run("reload", "repeat").await.unwrap();
}

#[tokio::test]
async fn reload_rotation() {
    run("reload", "rotation").await.unwrap();
}

#[tokio::test]
async fn reload_restoration_failure_does_not_poison_next_case() {
    // A rejected document during restoration leaves the published config
    // intact. A second fixture must still start cleanly.
    run("reload", "failed-restore").await.unwrap();
    run("reload", "success").await.unwrap();
}

#[tokio::test]
async fn pending_quoted_cookie() {
    run("pending", "quoted-cookie").await.unwrap();
}
#[tokio::test]
async fn pending_duplicate_cookie() {
    run("pending", "duplicate-cookie").await.unwrap();
}
#[tokio::test]
async fn pending_empty_bearer_cookie() {
    run("pending", "empty-bearer-cookie").await.unwrap();
}

#[tokio::test]
async fn impersonate_success() {
    run("impersonate", "success").await.unwrap();
}

#[tokio::test]
async fn impersonate_cross_tenant() {
    run("impersonate", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn impersonate_invalid_input() {
    run("impersonate", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn impersonate_missing_permission() {
    run("impersonate", "missing-permission").await.unwrap();
}
#[tokio::test]
async fn impersonate_domain_scope() {
    run("impersonate", "domain-scope").await.unwrap();
}
#[tokio::test]
async fn impersonate_peer() {
    run("impersonate", "peer").await.unwrap();
}
#[tokio::test]
async fn impersonate_self() {
    run("impersonate", "self").await.unwrap();
}
#[tokio::test]
async fn impersonate_missing() {
    run("impersonate", "missing").await.unwrap();
}
#[tokio::test]
async fn impersonate_expired_grant() {
    run("impersonate", "expired-grant").await.unwrap();
}
#[tokio::test]
async fn impersonate_inactive_grant() {
    run("impersonate", "inactive-grant").await.unwrap();
}
#[tokio::test]
async fn impersonate_disabled() {
    run("impersonate", "disabled").await.unwrap();
}
#[tokio::test]
async fn impersonate_non_admin() {
    run("impersonate", "non-admin").await.unwrap();
}
#[tokio::test]
async fn impersonate_csrf() {
    run("impersonate", "csrf").await.unwrap();
}
#[tokio::test]
async fn impersonate_wrong_type() {
    run("impersonate", "wrong-type").await.unwrap();
}
#[tokio::test]
async fn impersonate_unauthenticated() {
    run("impersonate", "unauthenticated").await.unwrap();
}

#[tokio::test]
async fn bootstrap_success() {
    run("bootstrap", "success").await.unwrap();
}

#[tokio::test]
async fn bootstrap_cross_tenant() {
    run("bootstrap", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn bootstrap_invalid_input() {
    run("bootstrap", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn bootstrap_repeat() {
    run("bootstrap", "repeat").await.unwrap();
}
#[tokio::test]
async fn bootstrap_malformed() {
    run("bootstrap", "malformed").await.unwrap();
}
#[tokio::test]
async fn bootstrap_null() {
    run("bootstrap", "null").await.unwrap();
}
#[tokio::test]
async fn bootstrap_trailing() {
    run("bootstrap", "trailing").await.unwrap();
}
#[tokio::test]
async fn bootstrap_short_fingerprint() {
    run("bootstrap", "short-fingerprint").await.unwrap();
}
#[tokio::test]
async fn bootstrap_long_fingerprint() {
    run("bootstrap", "long-fingerprint").await.unwrap();
}
#[tokio::test]
async fn bootstrap_field_type() {
    run("bootstrap", "field-type").await.unwrap();
}
#[tokio::test]
async fn bootstrap_oversized() {
    run("bootstrap", "oversized").await.unwrap();
}
#[tokio::test]
async fn bootstrap_wrong_type() {
    run("bootstrap", "wrong-type").await.unwrap();
}
#[tokio::test]
async fn bootstrap_unauthenticated() {
    run("bootstrap", "unauthenticated").await.unwrap();
}
#[tokio::test]
async fn bootstrap_cookie() {
    run("bootstrap", "cookie").await.unwrap();
}
#[tokio::test]
async fn bootstrap_csrf() {
    run("bootstrap", "csrf").await.unwrap();
}
#[tokio::test]
async fn bootstrap_revoked() {
    run("bootstrap", "revoked").await.unwrap();
}
#[tokio::test]
async fn bootstrap_bound() {
    run("bootstrap", "bound").await.unwrap();
}
#[tokio::test]
async fn bootstrap_fault() {
    run("bootstrap", "fault").await.unwrap();
}

#[tokio::test]
async fn webpush_success() {
    run("webpush", "success").await.unwrap();
}

#[tokio::test]
async fn webpush_cross_tenant() {
    run("webpush", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn webpush_invalid_input() {
    run("webpush", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn webpush_repeat() {
    run("webpush", "repeat").await.unwrap();
}
#[tokio::test]
async fn webpush_null() {
    run("webpush", "null").await.unwrap();
}
#[tokio::test]
async fn webpush_malformed() {
    run("webpush", "malformed").await.unwrap();
}
#[tokio::test]
async fn webpush_field_type() {
    run("webpush", "field-type").await.unwrap();
}
#[tokio::test]
async fn webpush_provider() {
    run("webpush", "provider").await.unwrap();
}
#[tokio::test]
async fn webpush_subscription_json() {
    run("webpush", "subscription-json").await.unwrap();
}
#[tokio::test]
async fn webpush_missing_endpoint() {
    run("webpush", "missing-endpoint").await.unwrap();
}
#[tokio::test]
async fn webpush_subscription_trailing() {
    run("webpush", "subscription-trailing").await.unwrap();
}
#[tokio::test]
async fn webpush_subscription_limit() {
    run("webpush", "subscription-limit").await.unwrap();
}
#[tokio::test]
async fn webpush_oversized() {
    run("webpush", "oversized").await.unwrap();
}
#[tokio::test]
async fn webpush_trailing() {
    run("webpush", "trailing").await.unwrap();
}
#[tokio::test]
async fn webpush_http() {
    run("webpush", "http").await.unwrap();
}
#[tokio::test]
async fn webpush_localhost() {
    run("webpush", "localhost").await.unwrap();
}
#[tokio::test]
async fn webpush_private_ip() {
    run("webpush", "private-ip").await.unwrap();
}
#[tokio::test]
async fn webpush_mapped_ip() {
    run("webpush", "mapped-ip").await.unwrap();
}
#[tokio::test]
async fn webpush_numeric_host() {
    run("webpush", "numeric-host").await.unwrap();
}
#[tokio::test]
async fn webpush_documentation_ip() {
    run("webpush", "documentation-ip").await.unwrap();
}
#[tokio::test]
async fn webpush_bad_url() {
    run("webpush", "bad-url").await.unwrap();
}
#[tokio::test]
async fn webpush_csrf() {
    run("webpush", "csrf").await.unwrap();
}
#[tokio::test]
async fn webpush_wrong_type() {
    run("webpush", "wrong-type").await.unwrap();
}
#[tokio::test]
async fn webpush_unauthenticated() {
    run("webpush", "unauthenticated").await.unwrap();
}

#[tokio::test]
async fn reload_failed_config() {
    run("reload", "failed-config").await.unwrap();
}
#[tokio::test]
async fn impersonate_repeat() {
    run("impersonate", "repeat").await.unwrap();
}

#[tokio::test]
async fn bootstrap_unicode_surrogate() {
    run("bootstrap", "unicode-surrogate").await.unwrap();
}

#[tokio::test]
async fn impersonate_eligible_grant_with_jit_disabled() {
    run("impersonate", "jit-disabled").await.unwrap();
}

#[tokio::test]
async fn revoke_no_client_proof() {
    run("revoke", "no-client-proof").await.unwrap();
}

async fn gateway_front_door(
    auth: std::net::SocketAddr,
    exec: setjoin_pg::AppPool,
    mount: Mount,
) -> Server {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let jwks = serde_json::to_vec(&fixture["jwks"]).unwrap();
    let keys = setjoin_http_adapters::jmap::jwks::Jwks::with_fetch(Box::new(move || {
        let jwks = jwks.clone();
        Box::pin(async move { Ok(jwks) })
    }));
    let gate = Arc::new(
        setjoin_authz::policy_gate::PolicyGate::new(exec.clone(), Arc::new(keys), "mailserver")
            .with_guest_allowlist(Arc::new(
                setjoin_http_adapters::http_gate::GatewayGuestAllowlist,
            )),
    );
    let table = RouteTable::default()
        .with_policy_gate(setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::new(gate));
    let table = if mount == Mount::Auth {
        RouteTable::default()
    } else {
        table
    };
    let gw = Gateway::new(
        setjoind::Config {
            upstream_header_timeout: std::time::Duration::from_secs(30),
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            edge_limit: Some(
                setjoin_http_adapters::jmap::limit::EdgeLimit::for_front_door(
                    setjoin_http_adapters::jmap::limit::Limiter::new(60000, 60),
                ),
            ),
        },
        table,
    )
    .unwrap();
    let gw = match mount {
        Mount::Auth => gw.with_auth_routes(),
        Mount::Outer => gw.with_edge_routes(|r| r.scope.gateway()),
        Mount::Gateway | Mount::Api => gw,
    };
    let gw = gw
        .with_rust_auth_upstream(format!("http://{auth}").parse().unwrap())
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(gw.serve_until(listener, async {
        let _ = rx.await;
    }));
    Server {
        stop: Some(tx),
        task,
        addr,
    }
}

fn sign_member_token(
    _secret: &str,
    user: i64,
    email: &str,
    extra: Option<(&str, Value)>,
    exp_offset: i64,
    typ: &str,
) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut claims = json!({
        "uid": user,
        "email": email,
        "typ": typ,
        "iss": "mailserver",
        "aud": ["mailserver-gateway"],
        "iat": now,
        "exp": now + exp_offset,
        "jti": format!("gw363-{}", uuid::Uuid::new_v4()),
    });
    if let Some((k, v)) = extra {
        claims[k] = v;
    }
    format!(
        "Bearer {}",
        crate::common::sign_es256_fixture(&claims.to_string())
    )
}

async fn setup_terms_gateway_fixture(
    c: &tokio_postgres::Client,
    db: &Db,
    observed: Option<AuthRequests>,
) -> Result<(String, Seed, i64, Server, Server, Vec<String>), Err> {
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('identity-http-fixtures',0))",
        &[],
    )
    .await?;
    common::signing_key(c).await;
    let receipts = common::receipt_ids(c).await;
    let mut seed = Seed::create(c).await?;
    let tou: i64 = c
        .query_one(
            "INSERT INTO terms_of_use(name,body_md) VALUES('gw363-policy','# Policy\nAgree') RETURNING id",
            &[],
        )
        .await?
        .get(0);
    seed.tou = Some(tou);
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;
    let secret = keys["secret"].as_str().unwrap().to_owned();
    let mut cfg = Config::for_secret(secret.clone());
    cfg.dsn = db.app_dsn().to_owned();
    cfg.worker_dsn = Some(db.worker_dsn().to_owned());
    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?;
    let auth = observed_auth_server(
        Arc::new(AuthServer::load(exec.clone(), cfg).await?),
        observed,
    )
    .await;
    let gw = gateway_front_door(auth.addr, exec, Mount::Gateway).await;
    Ok((secret, seed, tou, auth, gw, receipts))
}

async fn cleanup_terms_gateway(
    c: &tokio_postgres::Client,
    seed: &Seed,
    receipts: &[String],
) -> Result<(), Err> {
    seed.cleanup(c).await?;
    common::assert_receipts_unchanged(c, receipts).await;
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('identity-http-fixtures',0))",
        &[],
    )
    .await?;
    Ok(())
}

async fn assert_native_metrics(addr: std::net::SocketAddr) -> Result<(), Err> {
    let (_, _, metrics) = request(addr, "GET", "/_gateway/metrics", String::new(), &[]).await?;
    if !setjoin_conformance::active_metrics(&metrics) {
        return Err(format!("invalid host metrics {metrics}").into());
    }
    Ok(())
}

#[tokio::test]
async fn terms_gateway_pending_and_api_alias() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("GW363-terms-pending").expect("database required");
    let c = db.connect().await?;
    let (secret, seed, _, auth, gw, receipts) = setup_terms_gateway_fixture(&c, &db, None).await?;
    let token = sign_member_token(&secret, seed.a.user, &seed.email, None, 3600, "access");
    let expired = sign_member_token(&secret, seed.a.user, &seed.email, None, -10, "access");
    let refresh = sign_member_token(&secret, seed.a.user, &seed.email, None, 3600, "refresh");

    let res = async {
        for path in ["/terms/pending", "/api/terms/pending"] {
            let (status, headers, raw) = request(
                gw.addr,
                "GET",
                path,
                String::new(),
                &[("authorization", &token), ("host", "mail.test")],
            )
            .await?;
            assert_eq!(status, 200, "GET {path}: {raw}");
            assert_eq!(headers["cache-control"], "no-store");
            assert_eq!(headers["x-content-type-options"], "nosniff");
            let parsed: Value = serde_json::from_str(&raw)?;
            assert!(parsed
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "gw363-policy"));

            let (head_status, head_headers, head_raw) = request(
                gw.addr,
                "HEAD",
                path,
                String::new(),
                &[("authorization", &token), ("host", "mail.test")],
            )
            .await?;
            assert_eq!(head_status, 200);
            assert!(head_raw.is_empty());
            assert_eq!(
                head_headers["content-length"],
                raw.len().to_string(),
                "HEAD {path}"
            );

            for (label, bad, want) in [
                ("missing", "Bearer invalid", 401),
                ("expired", expired.as_str(), 401),
                ("wrong-type", refresh.as_str(), 403),
            ] {
                let (st, _, body) = request(
                    gw.addr,
                    "GET",
                    path,
                    String::new(),
                    &[("authorization", bad), ("host", "mail.test")],
                )
                .await?;
                assert_eq!(st, want, "{path} {label}: {body}");
            }
        }
        assert_native_metrics(gw.addr).await?;
        Ok::<(), Err>(())
    }
    .await;

    gw.close().await;
    auth.close().await;
    cleanup_terms_gateway(&c, &seed, &receipts).await?;
    res
}

#[tokio::test]
async fn terms_gateway_accept_and_api_alias() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("GW363-terms-accept").expect("database required");
    let c = db.connect().await?;
    let (secret, seed, tou, auth, gw, receipts) =
        setup_terms_gateway_fixture(&c, &db, None).await?;
    let token = sign_member_token(&secret, seed.a.user, &seed.email, None, 3600, "access");
    let tou2: i64 = c
        .query_one(
            "INSERT INTO terms_of_use(name,body_md) VALUES('gw363-policy-2','# Policy 2') RETURNING id",
            &[],
        )
        .await?
        .get(0);

    let res = async {
        let (st_unauth, _, _) = request(
            gw.addr,
            "POST",
            "/api/terms/accept",
            json!({"tou_id": tou, "version": 1}).to_string(),
            &[("host", "mail.test"), ("origin", "http://mail.test")],
        )
        .await?;
        assert_eq!(st_unauth, 401);

        let (st_stale, _, stale_body) = request(
            gw.addr,
            "POST",
            "/api/terms/accept",
            json!({"tou_id": tou, "version": 2}).to_string(),
            &[
                ("authorization", &token),
                ("host", "mail.test"),
                ("origin", "http://mail.test"),
            ],
        )
        .await?;
        assert_eq!(
            st_stale, 409,
            "stale version should return BZ102 409: {stale_body}"
        );

        let (st_ok_root, headers_root, _) = request(
            gw.addr,
            "POST",
            "/terms/accept",
            json!({"tou_id": tou, "version": 1}).to_string(),
            &[
                ("authorization", &token),
                ("host", "mail.test"),
                ("origin", "http://mail.test"),
            ],
        )
        .await?;
        assert_eq!(st_ok_root, 204);
        assert_eq!(headers_root["cache-control"], "no-store");
        assert_eq!(headers_root["x-content-type-options"], "nosniff");

        let (st_ok_api, headers_api, _) = request(
            gw.addr,
            "POST",
            "/api/terms/accept",
            json!({"tou_id": tou2, "version": 1}).to_string(),
            &[
                ("authorization", &token),
                ("host", "mail.test"),
                ("origin", "http://mail.test"),
            ],
        )
        .await?;
        assert_eq!(st_ok_api, 204);
        assert_eq!(headers_api["cache-control"], "no-store");

        c.execute(
            "UPDATE terms_of_use SET enabled=false WHERE id=$1",
            &[&tou2],
        )
        .await?;
        let (st_disabled, _, _) = request(
            gw.addr,
            "POST",
            "/api/terms/accept",
            json!({"tou_id": tou2, "version": 1}).to_string(),
            &[
                ("authorization", &token),
                ("host", "mail.test"),
                ("origin", "http://mail.test"),
            ],
        )
        .await?;
        assert_eq!(st_disabled, 409);

        assert_native_metrics(gw.addr).await?;
        Ok::<(), Err>(())
    }
    .await;

    gw.close().await;
    auth.close().await;
    c.execute("DELETE FROM terms_of_use WHERE id=$1", &[&tou2])
        .await?;
    cleanup_terms_gateway(&c, &seed, &receipts).await?;
    res
}

#[tokio::test]
async fn terms_gateway_outer_csrf() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("GW363-terms-csrf").expect("database required");
    let c = db.connect().await?;
    let (secret, seed, tou, auth, gw, receipts) =
        setup_terms_gateway_fixture(&c, &db, None).await?;
    let token = sign_member_token(&secret, seed.a.user, &seed.email, None, 3600, "access");

    let res = async {
        for path in ["/terms/accept", "/api/terms/accept"] {
            let (st, headers, raw) = request(
                gw.addr,
                "POST",
                path,
                json!({"tou_id": tou, "version": 1}).to_string(),
                &[
                    ("authorization", &token),
                    ("host", "mail.test"),
                    ("origin", "https://evil.test"),
                ],
            )
            .await?;
            assert_eq!(st, 403, "CSRF on {path}: {raw}");
            assert_eq!(headers["cache-control"], "no-store");
            assert_eq!(headers["x-content-type-options"], "nosniff");
            assert!(raw.contains("csrf_failed"), "unexpected CSRF body: {raw}");
        }
        let rows: i64 = c
            .query_one(
                "SELECT count(*) FROM terms_of_use_acceptance WHERE user_id=$1 AND tou_id=$2",
                &[&seed.a.user, &tou],
            )
            .await?
            .get(0);
        assert_eq!(rows, 0, "outer CSRF must block before authserverd runs");
        assert_native_metrics(gw.addr).await?;
        Ok::<(), Err>(())
    }
    .await;

    gw.close().await;
    auth.close().await;
    cleanup_terms_gateway(&c, &seed, &receipts).await?;
    res
}

#[tokio::test]
async fn terms_gateway_rate_limit() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("GW363-terms-ratelimit").expect("database required");
    let c = db.connect().await?;
    let (secret, seed, tou, auth, gw, receipts) =
        setup_terms_gateway_fixture(&c, &db, None).await?;
    let token = sign_member_token(&secret, seed.a.user, &seed.email, None, 3600, "access");

    let res = async {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let remaining = 900 - now % 900;
        if remaining <= 30 {
            tokio::time::sleep(std::time::Duration::from_secs(remaining + 1)).await;
        }
        for i in 0..20 {
            let path = if i % 2 == 0 {
                "/terms/pending"
            } else {
                "/api/terms/pending"
            };
            let (st, _, raw) = request(
                gw.addr,
                "GET",
                path,
                String::new(),
                &[("authorization", &token), ("host", "mail.test")],
            )
            .await?;
            assert_eq!(st, 200, "request #{i} {path}: {raw}");
        }
        let (st_pending, headers, body) = request(
            gw.addr,
            "GET",
            "/api/terms/pending",
            String::new(),
            &[("authorization", &token), ("host", "mail.test")],
        )
        .await?;
        assert_eq!(st_pending, 429, "21st request must 429: {body}");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert!(body.contains("rate limit exceeded"));

        let (st_accept, _, accept_body) = request(
            gw.addr,
            "POST",
            "/api/terms/accept",
            json!({"tou_id": tou, "version": 1}).to_string(),
            &[
                ("authorization", &token),
                ("host", "mail.test"),
                ("origin", "http://mail.test"),
            ],
        )
        .await?;
        assert_eq!(
            st_accept, 429,
            "shared authLimit bucket must 429: {accept_body}"
        );
        assert_native_metrics(gw.addr).await?;
        Ok::<(), Err>(())
    }
    .await;

    gw.close().await;
    auth.close().await;
    cleanup_terms_gateway(&c, &seed, &receipts).await?;
    res
}

#[tokio::test]
async fn terms_gateway_guest_admission() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("GW363-terms-guest").expect("database required");
    let c = db.connect().await?;
    let (secret, seed, tou, auth, gw, receipts) =
        setup_terms_gateway_fixture(&c, &db, None).await?;
    let guest_token = sign_member_token(
        &secret,
        seed.a.user,
        &seed.email,
        Some(("acct", json!("guest"))),
        3600,
        "access",
    );
    let old_feature = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .map(|r| r.get::<_, bool>(0));

    let res = async {
        for path in ["/terms/pending", "/api/terms/pending"] {
            let (st, _, raw) = request(
                gw.addr,
                "GET",
                path,
                String::new(),
                &[("authorization", &guest_token), ("host", "mail.test")],
            )
            .await?;
            assert_eq!(st, 401, "inactive guest claim on {path}: {raw}");
        }

        c.execute(
            "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,$2,'inviter@idlogin3.test',$3,'active')",
            &[&seed.a.user, &seed.email, &seed.a.domain],
        )
        .await?;
        c.execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.guest_accounts',true) ON CONFLICT(key) DO UPDATE SET enabled=true",
            &[],
        )
        .await?;

        for (method, path, payload) in [
            ("GET", "/terms/pending", String::new()),
            ("GET", "/api/terms/pending", String::new()),
            (
                "POST",
                "/terms/accept",
                json!({"tou_id": tou, "version": 1}).to_string(),
            ),
            (
                "POST",
                "/api/terms/accept",
                json!({"tou_id": tou, "version": 1}).to_string(),
            ),
        ] {
            let (st, _, raw) = request(
                gw.addr,
                method,
                path,
                payload,
                &[
                    ("authorization", &guest_token),
                    ("host", "mail.test"),
                    ("origin", "http://mail.test"),
                ],
            )
            .await?;
            assert_eq!(st, 404, "active guest {method} {path}: {raw}");
        }
        assert_native_metrics(gw.addr).await?;
        Ok::<(), Err>(())
    }
    .await;

    gw.close().await;
    auth.close().await;
    c.execute(
        "DELETE FROM guest_accounts WHERE user_id=$1",
        &[&seed.a.user],
    )
    .await?;
    if let Some(prev) = old_feature {
        c.execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
            &[&prev],
        )
        .await?;
    } else {
        c.execute(
            "DELETE FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?;
    }
    cleanup_terms_gateway(&c, &seed, &receipts).await?;
    res
}

#[tokio::test]
async fn terms_gateway_dpop_bound_handled_natively() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("GW363-terms-dpop").expect("database required");
    let c = db.connect().await?;

    let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let (secret, seed, tou, auth, gw, receipts) =
        setup_terms_gateway_fixture(&c, &db, Some(seen.clone())).await?;
    let key = common::dpop::key(71);
    let (_, jkt) = common::dpop::jwk_and_jkt(&key);
    let bound = sign_member_token(
        &secret,
        seed.a.user,
        &seed.email,
        Some(("cnf", json!({"jkt": jkt}))),
        3600,
        "access",
    );
    let raw_token = bound.strip_prefix("Bearer ").unwrap();

    let res = async {
        for (method, path, payload) in [
            ("GET", "/terms/pending", String::new()),
            ("GET", "/api/terms/pending", String::new()),
            (
                "POST",
                "/terms/accept",
                json!({"tou_id": tou, "version": 1}).to_string(),
            ),
            (
                "POST",
                "/api/terms/accept",
                json!({"tou_id": tou, "version": 1}).to_string(),
            ),
        ] {
            let (st, hs, raw) = request(
                gw.addr,
                method,
                path,
                payload,
                &[
                    ("authorization", &bound),
                    ("host", "mail.test"),
                    ("origin", "http://mail.test"),
                ],
            )
            .await?;
            common::dpop::assert_dpop_401(
                st,
                hs.get("www-authenticate").and_then(|v| v.as_str()),
                &raw,
            );
            let requests = std::mem::take(&mut *seen.lock().unwrap());
            // The public /api mount is removed before dispatch to the auth listener.
            let auth_path = path.strip_prefix("/api").unwrap_or(path);
            assert_eq!(
                requests,
                [(method.to_owned(), auth_path.to_owned())],
                "{method} {path}"
            );
        }

        let (get_proof, _) = common::dpop::proof(
            &key,
            "GET",
            "http://mail.test/terms/pending",
            Some(raw_token),
            "gw363-pending-1",
        );
        let (st, _, raw) = request(
            gw.addr,
            "GET",
            "/terms/pending",
            String::new(),
            &[
                ("authorization", &bound),
                ("dpop", &get_proof),
                ("host", "mail.test"),
                ("origin", "http://mail.test"),
            ],
        )
        .await?;
        assert_eq!(st, 200, "GET /terms/pending with valid DPoP: {raw}");

        let (post_proof, _) = common::dpop::proof(
            &key,
            "POST",
            "http://mail.test/terms/accept",
            Some(raw_token),
            "gw363-accept-1",
        );
        let (st, _, raw) = request(
            gw.addr,
            "POST",
            "/terms/accept",
            json!({"tou_id": tou, "version": 1}).to_string(),
            &[
                ("authorization", &bound),
                ("dpop", &post_proof),
                ("host", "mail.test"),
                ("origin", "http://mail.test"),
            ],
        )
        .await?;
        assert_eq!(st, 204, "POST /terms/accept with valid DPoP: {raw}");
        assert_eq!(
            *seen.lock().unwrap(),
            [
                ("GET".into(), "/terms/pending".into()),
                ("POST".into(), "/terms/accept".into())
            ]
        );
        assert_native_metrics(gw.addr).await?;
        Ok::<(), Err>(())
    }
    .await;

    gw.close().await;
    auth.close().await;
    cleanup_terms_gateway(&c, &seed, &receipts).await?;
    res
}

async fn send_direct_dpop(
    server: &AuthServer,
    tls: bool,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    payload: &str,
) -> (u16, Option<String>, String) {
    send_dpop_from(
        server,
        "192.0.2.10:44444",
        tls,
        method,
        path,
        headers,
        payload,
    )
    .await
}

async fn send_dpop_from(
    server: &AuthServer,
    peer: &str,
    tls: bool,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    payload: &str,
) -> (u16, Option<String>, String) {
    let mut b = Request::builder().method(method).uri(path);
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        b = b.header("host", "auth.idlogin3.test");
    }
    if !payload.is_empty()
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        b = b.header("content-type", "application/json");
    }
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(body(payload.to_owned())).unwrap();
    req.extensions_mut().insert(setjoin_auth::ConnectionMeta {
        peer: peer.parse().unwrap(),
        tls,
    });
    let resp = server.handle(req).await;
    let status = resp.status().as_u16();
    let www = resp
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body_text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    (status, www, body_text)
}

#[tokio::test]
async fn dpop_issuance_bound_routes_and_uri_edge_cases() {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDLOGIN3-dpop").expect("database required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('identity-http-fixtures',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let saved_rate = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    c.execute(
        "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",
        &[],
    )
    .await
    .unwrap();
    let seed = Seed::create(&c).await.unwrap();
    let tou_id: i64 = c
        .query_one(
            "INSERT INTO terms_of_use(name,body_md) VALUES('idlogin3-dpop-policy','# Policy') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let secret = keys["secret"].as_str().unwrap();

    let result: Result<(), Err> = async {
        seed.impersonation_seed(&c, "success").await?;
        let mut cfg = Config::for_secret(secret.into());
        cfg.trusted_proxies.push("192.0.2.10/32".parse()?);
        cfg.dsn = db.app_dsn().to_owned();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
        cfg.db_encryption_key = "22".repeat(32);
        cfg.signing_alg = "ES256".into();
        for key in [
            "threat_feed",
            "geo_block",
            "spray_detect",
            "captcha",
            "tarpit",
        ] {
            cfg.threat.overrides.insert(format!("feature.{key}"), false);
        }
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?;
        let srv = Arc::new(
            AuthServer::load(exec, cfg)
                .await?
                .with_threat_gate(db.worker_dsn())
                .await?,
        );

        let key_a = common::dpop::key(11);
        let (_, jkt_a) = common::dpop::jwk_and_jkt(&key_a);
        let wrong_key = common::dpop::key(22);
        let token = common::dpop::bound_admin_access_jwt(
            secret,
            seed.a.user,
            &seed.email,
            "dpop-idlogin3-actor",
            &jkt_a,
        );
        let auth = format!("Bearer {token}");

        // 1. All DPoP rejection classes on GET /terms/pending -> 401 dpop_admission + WWW-Authenticate.
        let (s, w, b) = send_direct_dpop(
            &srv,
            false,
            "GET",
            "/terms/pending",
            &[("authorization", &auth)],
            "",
        )
        .await;
        common::dpop::assert_dpop_401(s, w.as_deref(), &b);

        for (label, bad_proof) in [
            ("malformed", "not-a-jwt".to_owned()),
            (
                "wrong-typ",
                common::dpop::proof_custom(
                    &key_a,
                    "JWT",
                    "GET",
                    "http://auth.idlogin3.test/terms/pending",
                    Some(&token),
                    "j-typ",
                    common::dpop::now(),
                )
                .0,
            ),
            (
                "wrong-htm",
                common::dpop::proof(
                    &key_a,
                    "POST",
                    "http://auth.idlogin3.test/terms/pending",
                    Some(&token),
                    "j-htm",
                )
                .0,
            ),
            (
                "wrong-htu",
                common::dpop::proof(
                    &key_a,
                    "GET",
                    "http://auth.idlogin3.test/other",
                    Some(&token),
                    "j-htu",
                )
                .0,
            ),
            (
                "stale-iat",
                common::dpop::proof_custom(
                    &key_a,
                    "dpop+jwt",
                    "GET",
                    "http://auth.idlogin3.test/terms/pending",
                    Some(&token),
                    "j-stale",
                    common::dpop::now() - 180,
                )
                .0,
            ),
            (
                "future-iat",
                common::dpop::proof_custom(
                    &key_a,
                    "dpop+jwt",
                    "GET",
                    "http://auth.idlogin3.test/terms/pending",
                    Some(&token),
                    "j-future",
                    common::dpop::now() + 180,
                )
                .0,
            ),
            (
                "wrong-key",
                common::dpop::proof(
                    &wrong_key,
                    "GET",
                    "http://auth.idlogin3.test/terms/pending",
                    Some(&token),
                    "j-wkey",
                )
                .0,
            ),
            (
                "wrong-ath",
                common::dpop::proof(
                    &key_a,
                    "GET",
                    "http://auth.idlogin3.test/terms/pending",
                    Some("other-access-token"),
                    "j-ath",
                )
                .0,
            ),
            (
                "missing-ath",
                common::dpop::proof(
                    &key_a,
                    "GET",
                    "http://auth.idlogin3.test/terms/pending",
                    None,
                    "j-noath",
                )
                .0,
            ),
        ] {
            let (s, w, b) = send_direct_dpop(
                &srv,
                false,
                "GET",
                "/terms/pending",
                &[("authorization", &auth), ("dpop", &bad_proof)],
                "",
            )
            .await;
            assert_eq!(s, 401, "{label}: {b}");
            common::dpop::assert_dpop_401(s, w.as_deref(), &b);
        }

        // Failed proof followed by valid proof succeeds; replaying the valid proof fails.
        let (good_p, _) = common::dpop::proof(
            &key_a,
            "GET",
            "http://auth.idlogin3.test/terms/pending",
            Some(&token),
            "j-replay-once",
        );
        let (s, w, b) = send_direct_dpop(
            &srv,
            false,
            "GET",
            "/terms/pending",
            &[
                ("authorization", &auth),
                ("dpop", &good_p),
                ("dpop", &good_p),
            ],
            "",
        )
        .await;
        common::dpop::assert_dpop_401(s, w.as_deref(), &b);
        let (s, _, b) = send_direct_dpop(
            &srv,
            false,
            "GET",
            "/terms/pending",
            &[("authorization", &auth), ("dpop", &good_p)],
            "",
        )
        .await;
        assert_eq!(s, 200, "valid proof after failure: {b}");

        let (s, w, b) = send_direct_dpop(
            &srv,
            false,
            "GET",
            "/terms/pending",
            &[("authorization", &auth), ("dpop", &good_p)],
            "",
        )
        .await;
        common::dpop::assert_dpop_401(s, w.as_deref(), &b);

        // 2. Concurrent replay over TCP: exactly 1 succeeds (200) and 1 fails (401 dpop_admission).
        let tcp = common::listener::auth_server(srv.clone()).await;
        let (conc_p, _) = common::dpop::proof(
            &key_a,
            "GET",
            "http://auth.idlogin3.test/terms/pending",
            Some(&token),
            "j-concurrent-replay",
        );
        let conc_headers = [("authorization", auth.as_str()), ("dpop", conc_p.as_str())];
        let (r1, r2) = tokio::join!(
            request(
                tcp.addr,
                "GET",
                "/terms/pending",
                String::new(),
                &conc_headers,
            ),
            request(
                tcp.addr,
                "GET",
                "/terms/pending",
                String::new(),
                &conc_headers,
            ),
        );
        tcp.close().await;
        let r1 = r1?;
        let r2 = r2?;
        let (win, lose) = if r1.0 == 200 { (r1, r2) } else { (r2, r1) };
        assert_eq!(win.0, 200, "one concurrent request must win");
        common::dpop::assert_dpop_401(lose.0, lose.1["www-authenticate"].as_str(), &lose.2);

        // 3. Remaining issuance.rs routes: /auth/admin/users/{id}/impersonate, /auth/device/register (webpush), /terms/accept.
        let imp_path = format!("/auth/admin/users/{}/impersonate", seed.b.user);
        let imp_uri = format!("http://auth.idlogin3.test{imp_path}");
        let (s, w, b) = send_direct_dpop(
            &srv,
            false,
            "POST",
            &imp_path,
            &[("authorization", &auth)],
            "{}",
        )
        .await;
        common::dpop::assert_dpop_401(s, w.as_deref(), &b);
        let (p, _) = common::dpop::proof(&key_a, "POST", &imp_uri, Some(&token), "j-imp");
        let (s, _, b) = send_direct_dpop(
            &srv,
            false,
            "POST",
            &imp_path,
            &[("authorization", &auth), ("dpop", &p)],
            "{}",
        )
        .await;
        assert_eq!(s, 200, "impersonate with DPoP: {b}");

        let webpush_body = json!({
            "provider": "webpush",
            "push_token": json!({
                "endpoint": "https://push.idlogin3.test/send",
                "keys": {"auth": "test-auth", "p256dh": "test-key"}
            }).to_string(),
            "device_name": "DPoP Webpush"
        })
        .to_string();
        let (s, w, b) = send_direct_dpop(
            &srv,
            false,
            "POST",
            "/auth/device/register",
            &[("authorization", &auth)],
            &webpush_body,
        )
        .await;
        common::dpop::assert_dpop_401(s, w.as_deref(), &b);
        let (p, _) = common::dpop::proof(
            &key_a,
            "POST",
            "http://auth.idlogin3.test/auth/device/register",
            Some(&token),
            "j-webpush",
        );
        let (s, _, b) = send_direct_dpop(
            &srv,
            false,
            "POST",
            "/auth/device/register",
            &[("authorization", &auth), ("dpop", &p)],
            &webpush_body,
        )
        .await;
        assert_eq!(s, 204, "webpush with DPoP: {b}");

        let accept_body = json!({"tou_id": tou_id, "version": 1}).to_string();
        let (s, w, b) = send_direct_dpop(
            &srv,
            false,
            "POST",
            "/terms/accept",
            &[("authorization", &auth)],
            &accept_body,
        )
        .await;
        common::dpop::assert_dpop_401(s, w.as_deref(), &b);
        let (p, _) = common::dpop::proof(
            &key_a,
            "POST",
            "http://auth.idlogin3.test/terms/accept",
            Some(&token),
            "j-accept",
        );
        let (s, _, b) = send_direct_dpop(
            &srv,
            false,
            "POST",
            "/terms/accept",
            &[("authorization", &auth), ("dpop", &p)],
            &accept_body,
        )
        .await;
        assert_eq!(s, 204, "accept with DPoP: {b}");

        // 4. htu edge cases: ports, bracketed IPv6, TLS, X-Forwarded-Proto/Host sanitization, stripped query.
        let (p, _) = common::dpop::proof(
            &key_a,
            "GET",
            "http://auth.idlogin3.test:8443/terms/pending",
            Some(&token),
            "j-port",
        );
        let (s, _, b) = send_direct_dpop(
            &srv,
            false,
            "GET",
            "/terms/pending?next=%2Fmail",
            &[
                ("authorization", &auth),
                ("host", "auth.idlogin3.test:8443"),
                ("dpop", &p),
            ],
            "",
        )
        .await;
        assert_eq!(s, 200, "explicit port + stripped query: {b}");

        let (p, _) = common::dpop::proof(
            &key_a,
            "GET",
            "http://[::1]:8443/terms/pending",
            Some(&token),
            "j-ipv6",
        );
        let (s, _, b) = send_direct_dpop(
            &srv,
            false,
            "GET",
            "/terms/pending",
            &[
                ("authorization", &auth),
                ("host", "[::1]:8443"),
                ("dpop", &p),
            ],
            "",
        )
        .await;
        assert_eq!(s, 200, "bracketed IPv6 host: {b}");

        let (p, _) = common::dpop::proof(
            &key_a,
            "GET",
            "https://auth.idlogin3.test/terms/pending",
            Some(&token),
            "j-tls",
        );
        let (s, _, b) = send_direct_dpop(
            &srv,
            true,
            "GET",
            "/terms/pending",
            &[("authorization", &auth), ("dpop", &p)],
            "",
        )
        .await;
        assert_eq!(s, 200, "tls=true defaults to https: {b}");

        let (p, _) = common::dpop::proof(
            &key_a,
            "GET",
            "https://edge.idlogin3.test:9443/terms/pending",
            Some(&token),
            "j-xf",
        );
        let forwarded = [
            ("authorization", auth.as_str()),
            ("x-forwarded-proto", "HTTPS"),
            ("x-forwarded-host", "edge.idlogin3.test:9443"),
            ("dpop", p.as_str()),
        ];
        let (s, w, b) = send_dpop_from(
            &srv,
            "192.0.2.11:44444",
            false,
            "GET",
            "/terms/pending",
            &forwarded,
            "",
        )
        .await;
        common::dpop::assert_dpop_401(s, w.as_deref(), &b);
        let (s, _, b) =
            send_direct_dpop(&srv, false, "GET", "/terms/pending", &forwarded, "").await;
        assert_eq!(s, 200, "valid x-forwarded-proto/host: {b}");

        let (p, _) = common::dpop::proof(
            &key_a,
            "GET",
            "http://auth.idlogin3.test/terms/pending",
            Some(&token),
            "j-bad-xf",
        );
        let (s, _, b) = send_direct_dpop(
            &srv,
            false,
            "GET",
            "/terms/pending",
            &[
                ("authorization", &auth),
                ("x-forwarded-proto", "ftp"),
                ("x-forwarded-host", "evil.test, auth.idlogin3.test"),
                ("dpop", &p),
            ],
            "",
        )
        .await;
        assert_eq!(
            s, 200,
            "invalid x-forwarded-* falls back to Host/scheme: {b}"
        );

        // Bootstrap /device/register aligned to dpop_client_facing_uri (tls=true -> https).
        let dev_body = json!({
            "fingerprint": "dpop-bootstrap-0123456789abcdef0",
            "platform": "desktop",
            "device_name": "DPoP Bootstrap"
        })
        .to_string();
        let (p, _) = common::dpop::proof(
            &key_a,
            "POST",
            "https://auth.idlogin3.test/device/register",
            Some(&token),
            "j-boot",
        );
        let (s, _, b) = send_direct_dpop(
            &srv,
            true,
            "POST",
            "/device/register",
            &[("authorization", &auth), ("dpop", &p)],
            &dev_body,
        )
        .await;
        assert_eq!(s, 201, "bootstrap device/register with DPoP tls=true: {b}");

        Ok(())
    }
    .await;

    let _ = c
        .execute("DELETE FROM devices WHERE user_id=$1", &[&seed.a.user])
        .await;
    let _ = seed.webpush_cleanup(&c).await;
    let _ = seed.impersonation_cleanup(&c).await;
    let _ = c
        .execute("DELETE FROM terms_of_use WHERE id=$1", &[&tou_id])
        .await;
    let _ = seed.cleanup(&c).await;
    if let Some(prev) = saved_rate {
        c.execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',$1) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
            &[&prev],
        )
        .await
        .unwrap();
    } else {
        c.execute(
            "DELETE FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await
        .unwrap();
    }
    result.unwrap();
}

macro_rules! lost_identity_commit {
    ($test:ident, $route:literal, $sql:literal, $action:literal) => {
        #[tokio::test]
        async fn $test() -> Result<(), Err> {
            let _serial = SERIAL.lock().await;
            for cut in [CommitCut::BeforeCommit, CommitCut::AfterCommit] {
                exercise($route, "success", Mount::Auth, Some(($sql, $action, cut))).await?;
            }
            Ok(())
        }
    };
}

lost_identity_commit!(
    lost_terms_acceptance,
    "accept",
    "record_tou_acceptance(",
    "Acceptance"
);
lost_identity_commit!(
    lost_device_registration,
    "bootstrap",
    "rust_identity_device_register(",
    "Device registration"
);
lost_identity_commit!(
    lost_webpush_registration,
    "webpush",
    "rust_identity_webpush_register(",
    "Device registration"
);
lost_identity_commit!(
    lost_session_revocation,
    "scim",
    "revoke_user_sessions(",
    "Session revocation"
);
