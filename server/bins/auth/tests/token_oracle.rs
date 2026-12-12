//! Frozen Go -> actual Rust front door recording; native replay has no Go upstream.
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
use setjoin_conformance::{fixture, golden, harness::Db};
use setjoind::{Gateway, RouteTable};
use setjoin_http_adapters::TrustedProxies;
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
async fn auth_server(server: Arc<AuthServer>, mutant: bool) -> Server {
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
              let (stream,peer)=accepted.unwrap();let server=server.clone();
              connections.spawn(async move {
               let service=hyper::service::service_fn(move |mut req:Request<hyper::body::Incoming>|{
                let server=server.clone();req.extensions_mut().insert(setjoin_auth::ConnectionMeta{peer,tls:false});
                async move {
                 let mut response=server.handle(req.map(|b|b.map_err(std::io::Error::other).boxed())).await;
                 if mutant {*response.status_mut()=hyper::StatusCode::from_u16(599).unwrap();}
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
async fn gateway(auth: std::net::SocketAddr, record: Option<String>) -> Server {
    let mut inventory: Value = serde_json::from_str(setjoind::inventory::BUNDLED).unwrap();
    inventory["routes"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["listener"] == "auth");
    for r in inventory["routes"].as_array_mut().unwrap() {
        r["state"] = json!(if record.is_some() { "OFF" } else { "ON" });
        r["upstream"] = json!(if record.is_some() {
            "go-auth"
        } else {
            "rust-auth"
        });
    }
    let gw = Gateway::new(
        setjoind::Config {
            upstream: record.as_ref().map(|u| u.parse().unwrap()),
            upstream_header_timeout: std::time::Duration::from_secs(30),
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            edge_limit: Some(setjoin_http_adapters::jmap::limit::EdgeLimit::for_front_door(
                setjoin_http_adapters::jmap::limit::Limiter::new(60000, 60),
            )),
        },
        RouteTable::proxy_all(),
    )
    .unwrap()
    .with_inventory(&inventory.to_string())
    .unwrap();
    let gw = if let Some(url) = record {
        gw.with_auth_upstream(url.parse().unwrap()).unwrap()
    } else {
        gw.with_rust_auth_upstream(format!("http://{auth}").parse().unwrap())
            .unwrap()
    };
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
    let status = resp.status().as_u16();
    let mut hs = serde_json::Map::new();
    for name in [
        "content-type",
        "cache-control",
        "set-cookie",
        "x-content-type-options",
        "www-authenticate",
    ] {
        if let Some(v) = resp.headers().get(name) {
            hs.insert(name.into(), json!(v.to_str()?));
        }
    }
    if method == "HEAD" {
        if let Some(v) = resp.headers().get("content-length") {
            hs.insert("content-length".into(), json!(v.to_str()?));
        }
    }
    let raw = String::from_utf8(resp.into_body().collect().await?.to_bytes().to_vec())?;
    Ok((status, Value::Object(hs), raw))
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
            c.execute("INSERT INTO oauth_tokens(user_id,client_id,token_hash,token_type,scope,issued_at,expires_at) VALUES($1,$2,$3,'access',ARRAY['mail.read','profile'],'2026-01-02T03:04:05Z','2036-01-02T03:04:05Z')",&[&user,&client,&Sha256::digest(token.as_bytes()).to_vec()]).await?;
        }
        Ok(Self {
            a,
            b,
            email,
            foreign,
            tou: None,
        })
    }
    fn normalize_text(&self, s: String) -> String {
        let out = s
            .replace(
                &format!("/auth/admin/users/{}/impersonate", self.a.user),
                "/auth/admin/users/{id}/impersonate",
            )
            .replace(
                &format!("/auth/admin/users/{}/impersonate", self.b.user),
                "/auth/admin/users/{id}/impersonate",
            )
            .replace(&self.email, "actor@idlogin3.test")
            .replace(&self.foreign, "foreign@idlogin3.test")
            .replace(
                &format!("\"sub\":\"{}\"", self.a.user),
                "\"sub\":\"<actor>\"",
            )
            .replace(
                &format!("\"sub\":\"{}\"", self.b.user),
                "\"sub\":\"<foreign>\"",
            );
        let mut out = out;
        for (id, label) in [(self.a.user, "<actor>"), (self.b.user, "<foreign>")] {
            for end in [",", "}"] {
                out = out.replace(
                    &format!("\"user_id\":{id}{end}"),
                    &format!("\"user_id\":\"{label}\"{end}"),
                );
            }
        }
        if let Some(id) = self.tou {
            out.replace(&format!("\"id\":{id},"), "\"id\":\"<tou>\",")
                .replace(&format!("\"tou_id\":{id},"), "\"tou_id\":\"<tou>\",")
        } else {
            out
        }
    }
    async fn effects(&self, c: &tokio_postgres::Client) -> Result<Value, Err> {
        let raw:String=c.query_one("SELECT COALESCE(jsonb_agg(jsonb_build_object('owner',CASE WHEN user_id=$1 THEN 'actor' ELSE 'foreign' END,'client',client_id,'hash',encode(token_hash,'hex'),'revoked',revoked_at IS NOT NULL) ORDER BY user_id,id),'[]')::text FROM oauth_tokens WHERE user_id=ANY($2::bigint[])",&[&self.a.user,&vec![self.a.user,self.b.user]]).await?.get(0);
        Ok(json!({"oauth":serde_json::from_str::<Value>(&raw)?}))
    }
    async fn rows(&self, c: &tokio_postgres::Client) -> Result<Value, Err> {
        let raw:String=c.query_one("SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY user_id,id),'[]')::text FROM oauth_tokens t WHERE user_id=ANY($1::bigint[])",&[&vec![self.a.user,self.b.user]]).await?.get(0);
        let mut rows: Value = serde_json::from_str(&raw)?;
        for row in rows.as_array_mut().unwrap() {
            let a = row["user_id"] == self.a.user;
            row["user_id"] = json!(if a { "<actor>" } else { "<foreign>" });
            row["id"] = json!(if a { "<token-a>" } else { "<token-b>" });
            if !row["revoked_at"].is_null() {
                row["revoked_at"] = json!("<timestamp>");
            }
        }
        Ok(rows)
    }
    async fn tou_rows(&self, c: &tokio_postgres::Client) -> Result<Value, Err> {
        let raw:String=c.query_one("SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY user_id,tou_id),'[]')::text FROM terms_of_use_acceptance t WHERE tou_id=$1 AND user_id=ANY($2::bigint[])",&[&self.tou,&vec![self.a.user,self.b.user]]).await?.get(0);
        let mut rows: Value = serde_json::from_str(&raw)?;
        for row in rows.as_array_mut().unwrap() {
            row["user_id"] = json!(if row["user_id"] == self.a.user {
                "<actor>"
            } else {
                "<foreign>"
            });
            row["tou_id"] = json!("<tou>");
            if !row["accepted_at"].is_null() {
                row["accepted_at"] = json!("<timestamp>");
            }
        }
        Ok(rows)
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
fn corpus() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/identity-token/goldens")
}
async fn run(route: &str, kind: &str, mutant: bool) -> Result<(), Err> {
    run_mode(route, kind, if mutant { Some("status") } else { None }).await
}
async fn run_mode(route: &str, kind: &str, mutation: Option<&str>) -> Result<(), Err> {
    let mutant = mutation == Some("status");
    // Owner-approved security divergences 2026-11-05 (#495): these frozen-Go
    // observations are replaced by reviewed expectations (identity-token/divergences.json).
    let protected = matches!(
        (route, kind),
        ("bootstrap", "revoked")
            | ("bootstrap", "bound")
            | ("impersonate", "domain-scope")
            | ("webpush", "http")
            | ("webpush", "repeat")
    );
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDLOGIN3-http").expect("database required");
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    assert!(
        mutation.is_none() || std::env::var_os("GOFREE_RECORD_UPSTREAM").is_none(),
        "mutants cannot record"
    );
    common::signing_key(&c).await;
    let published = route == "version" && kind.starts_with("published");
    if published {
        c.batch_execute("CREATE TABLE client_versions(version text,sha256 text,release_notes text,file_path text,release_date timestamptz,platform text,app text); GRANT SELECT ON client_versions TO setjoin_app; INSERT INTO client_versions VALUES('2.4.1','abc123','Read <this>','installer.zip','2026-01-02T03:04:05Z','oracle','mail')").await?;
    }
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;
    let mut seed = if matches!(
        route,
        "introspect"
            | "revoke"
            | "pending"
            | "accept"
            | "scim"
            | "reload"
            | "impersonate"
            | "bootstrap"
            | "webpush"
    ) {
        Some(Seed::create(&c).await?)
    } else {
        None
    };
    if matches!(route, "pending" | "accept") {
        let s = seed.as_mut().unwrap();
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
    if route == "scim" {
        let s = seed.as_ref().unwrap();
        if let Err(error) = s.scim_seed(&c).await {
            s.scim_cleanup(&c).await?;
            s.cleanup(&c).await?;
            return Err(error);
        }
    }
    if route == "impersonate" {
        let s = seed.as_ref().unwrap();
        if let Err(error) = s.impersonation_seed(&c, kind).await {
            s.impersonation_cleanup(&c).await?;
            s.cleanup(&c).await?;
            return Err(error);
        }
    }
    if route == "bootstrap" {
        seed.as_ref().unwrap().bootstrap_seed(&c, &keys).await?;
    }
    if route == "webpush" {
        seed.as_ref().unwrap().webpush_seed(&c).await?;
    }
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
    let old_enc = std::env::var_os("DB_ENCRYPTION_KEY");
    if route == "webpush" {
        std::env::set_var("DB_ENCRYPTION_KEY", "22".repeat(32));
    }
    let mut cfg = Config::for_secret(keys["secret"].as_str().unwrap().into());
    if seed.is_some() {
        let old = std::env::var_os("JWT_SECRET");
        std::env::set_var("JWT_SECRET", keys["secret"].as_str().unwrap());
        let old_key = std::env::var_os("INTERNAL_API_KEY");
        std::env::set_var("INTERNAL_API_KEY", "idlogin3-internal-test-key");
        cfg = Config::from_env()?;
        if let Some(v) = old {
            std::env::set_var("JWT_SECRET", v);
        } else {
            std::env::remove_var("JWT_SECRET");
        }
        if let Some(v) = old_key {
            std::env::set_var("INTERNAL_API_KEY", v);
        } else {
            std::env::remove_var("INTERNAL_API_KEY");
        }
    }
    if route == "webpush" {
        for key in [
            "threat_feed",
            "geo_block",
            "spray_detect",
            "captcha",
            "tarpit",
        ] {
            cfg.threat.overrides.insert(format!("feature.{key}"), false);
        }
        if let Some(v) = old_enc {
            std::env::set_var("DB_ENCRYPTION_KEY", v);
        } else {
            std::env::remove_var("DB_ENCRYPTION_KEY");
        }
    }
    let reload_env = if route == "reload" {
        let old = (
            std::env::var_os("JWT_SECRET"),
            std::env::var_os("INTERNAL_API_KEY"),
        );
        std::env::set_var("JWT_SECRET", keys["secret"].as_str().unwrap());
        std::env::set_var("INTERNAL_API_KEY", "idlogin3-internal-test-key");
        Some(old)
    } else {
        None
    };
    let operator_file = if route == "reload" && matches!(kind, "rotation" | "failed-config") {
        let old = std::env::var_os("SETJOIN_CONFIG");
        let owned = std::env::var_os("GOFREE_RELOAD_CONFIG").is_none();
        let file = std::env::var_os("GOFREE_RELOAD_CONFIG")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!(
                    "gofree-idlogin3-reload-{}.yaml",
                    uuid::Uuid::new_v4()
                ))
            });
        std::fs::write(&file, "internal:\n  api_key: idlogin3-internal-test-key\n")?;
        std::env::set_var("SETJOIN_CONFIG", &file);
        std::env::remove_var("INTERNAL_API_KEY");
        Some((file, old, owned))
    } else {
        None
    };
    if route == "bootstrap" && kind == "revoked" {
        // The process-local snapshot is read at start, so the revocation must exist first.
        c.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES($1,'jti','idlogin3-actor','fixture',now(),now()+interval '1 hour')",&[&seed.as_ref().unwrap().a.user]).await?;
    }
    let exec =
        setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).map_err(|e| e.0)?;
    let auth = auth_server(
        Arc::new(
            AuthServer::load(exec, cfg)
                .await?
                .with_threat_gate(&db.dsn)
                .await?,
        ),
        mutant,
    )
    .await;
    let record = std::env::var("GOFREE_RECORD_UPSTREAM").ok();
    assert!(!mutant || record.is_none(), "mutants cannot record");
    let gw = gateway(auth.addr, record.clone()).await;
    if route == "revoke" && !matches!(kind, "client-own" | "client-other" | "internal-other") {
        c.execute(
            "UPDATE oauth_tokens SET client_id=NULL WHERE user_id=$1",
            &[&seed.as_ref().unwrap().a.user],
        )
        .await?;
    }
    let notify_original = if mutation == Some("no-notify") {
        let original: String = c
            .query_one(
                "SELECT pg_get_functiondef('app_notify(text,text)'::regprocedure)",
                &[],
            )
            .await?
            .get(0);
        Some(original)
    } else {
        None
    };
    let before_rows = if route == "webpush" {
        Some(seed.as_ref().unwrap().webpush_rows(&c).await?)
    } else if route == "bootstrap" {
        Some(
            seed.as_ref()
                .unwrap()
                .bootstrap_rows(&c, &keys, None)
                .await?,
        )
    } else if route == "impersonate" {
        Some(seed.as_ref().unwrap().impersonation_rows(&c).await?)
    } else if route == "scim" {
        Some(seed.as_ref().unwrap().stores(&c).await?)
    } else if route == "accept" {
        Some(seed.as_ref().unwrap().tou_rows(&c).await?)
    } else if route == "revoke" {
        Some(seed.as_ref().unwrap().rows(&c).await?)
    } else {
        None
    };
    let mut notified = if matches!(route, "revoke" | "accept" | "scim") {
        Some(db.listen("session_revoke").await?)
    } else {
        None
    };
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
                    seed.as_ref().unwrap().a.user.to_string()
                } else if kind == "missing" {
                    "99999999".into()
                } else {
                    seed.as_ref().unwrap().b.user.to_string()
                }
            ),
            "{not-json".into(),
        ),
        "bootstrap" => ("POST","/device/register".into(),json!({"fingerprint":"idlogin3-fingerprint-0123456789abcdef","platform":"desktop","os_version":"oracle-os","app_version":"1.2.3","device_name":"Oracle device","user_id":seed.as_ref().unwrap().b.user}).to_string()),
        "webpush" => ("POST","/auth/device/register".into(),json!({"provider":"webpush","push_token":json!({"endpoint":"https://push.idlogin3.test/send","keys":{"auth":"test-auth","p256dh":"test-key"}}).to_string(),"device_name":"Oracle subscription","device_public_key":"ignored-for-webpush","reauth_token":"ignored-for-webpush","user_id":seed.as_ref().unwrap().b.user}).to_string()),
        "pending" => ("GET", "/terms/pending".into(), String::new()),
        "accept" => (
            "POST",
            "/terms/accept".into(),
            if kind == "invalid-input" {
                "{}".into()
            } else {
                json!({"tou_id":seed.as_ref().unwrap().tou.unwrap(),"version":1,"user_id":seed.as_ref().unwrap().b.user}).to_string()
            },
        ),
        "scim" => (
            "POST",
            "/auth/scim/disable".into(),
            if kind == "invalid-input" {
                "{}".into()
            } else {
                json!({"user_id":seed.as_ref().unwrap().a.user}).to_string()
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
        let uid = seed.as_ref().unwrap().a.user;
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
        let seed = seed.as_ref().unwrap();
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
                json!({"user_id":seed.as_ref().unwrap().b.user,"external_id":"idlogin3-external-a"})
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
            c.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES($1,'jti','idlogin3-actor','fixture',now(),now()+interval '1 hour')",&[&seed.as_ref().unwrap().a.user]).await?;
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
    let path = if route == "impersonate" {
        "/auth/admin/users/{id}/impersonate".to_owned()
    } else {
        path
    };
    let foreign_token=seed.as_ref().map(|s|{
      let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
      let claims=json!({"uid":s.b.user,"email":s.foreign,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"exp":now+3600,"jti":"idlogin3-foreign"});
      format!("Bearer {}",crate::common::sign_es256_fixture(&claims.to_string()))
    });
    let actor_token=seed.as_ref().map(|s|{
      let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
      let mut claims=json!({"uid":s.a.user,"email":s.email,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"exp":now+3600,"jti":"idlogin3-actor"});
      if route=="impersonate" && kind!="non-admin" {claims["admin"]=json!(true);}
      if route=="bootstrap" && kind=="bound"{claims["cnf"]=json!({"jkt":"unproven-device-key"});}
      if kind=="wrong-type"{claims["typ"]=json!("refresh");}
      if kind=="expired-token"{claims["exp"]=json!(now-1);}
      format!("Bearer {}",crate::common::sign_es256_fixture(&claims.to_string()))
    });
    let cookie = actor_token.as_ref().map(|t| {
        let token = t.strip_prefix("Bearer ").unwrap();
        match kind {
            "quoted-cookie" => format!("access_token=\"{token}\""),
            "duplicate-cookie" => format!("access_token={token}; access_token=invalid"),
            _ => format!("access_token={token}"),
        }
    });
    let headers = if route == "bootstrap" && kind == "cookie" {
        vec![("cookie", cookie.as_deref().unwrap())]
    } else if route == "pending"
        && matches!(
            kind,
            "quoted-cookie" | "duplicate-cookie" | "empty-bearer-cookie"
        )
    {
        let mut h = vec![("cookie", cookie.as_deref().unwrap())];
        if kind == "empty-bearer-cookie" {
            h.push(("authorization", "Bearer "));
        }
        h
    } else if matches!(route, "scim" | "reload") {
        vec![(
            "authorization",
            if kind == "cross-tenant" {
                foreign_token.as_deref().unwrap()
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
                foreign_token.as_deref().unwrap()
            } else if kind == "unauthenticated" {
                "Bearer invalid"
            } else {
                actor_token.as_deref().unwrap()
            },
        )];
        if kind == "csrf" {
            h.push(("origin", "https://evil.test"));
        }
        h
    } else if route == "revoke" {
        let mut h = vec![("content-type", "application/x-www-form-urlencoded")];
        if !matches!(kind, "client-own" | "client-other") {
            h.push((
                "authorization",
                if kind == "cross-tenant" {
                    foreign_token.as_deref().unwrap()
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
                foreign_token.as_deref().unwrap()
            } else {
                "Bearer idlogin3-internal-test-key"
            },
        )]
    } else if kind == "cross-tenant" {
        vec![("authorization", "Bearer foreign-invalid-token")]
    } else {
        vec![]
    };
    let request_headers = headers.clone();
    let result=async {
  if let Some((file,_,_))=&operator_file {std::fs::write(file,if kind=="failed-config"{"internal:\n  api_key: idlogin3-rotated-test-key\njwt:\n  expiry: 0s\n"}else{"internal:\n  api_key: idlogin3-rotated-test-key\n"})?;}
  if mutation==Some("no-notify"){c.batch_execute("CREATE OR REPLACE FUNCTION app_notify(p_channel text,p_payload text) RETURNS void LANGUAGE plpgsql AS $$BEGIN RETURN; END;$$").await?;}
  if route=="scim" && kind=="fault" {
      c.batch_execute(&format!("CREATE FUNCTION gofree_idlogin3_scim_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.user_id={} THEN RAISE EXCEPTION 'idlogin3 injected write failure'; END IF; RETURN NEW; END;$$;CREATE TRIGGER gofree_idlogin3_scim_fail BEFORE UPDATE ON oauth_tokens FOR EACH ROW EXECUTE FUNCTION gofree_idlogin3_scim_fail();",seed.as_ref().unwrap().a.user)).await?;
    }
  if route=="bootstrap" && kind=="fault"{c.batch_execute(&format!("CREATE FUNCTION gofree_idlogin3_event_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF EXISTS(SELECT 1 FROM devices WHERE id=NEW.device_id AND user_id={}) THEN RAISE EXCEPTION 'idlogin3 injected event failure'; END IF;RETURN NEW;END;$$;CREATE TRIGGER gofree_idlogin3_event_fail BEFORE INSERT ON device_events FOR EACH ROW EXECUTE FUNCTION gofree_idlogin3_event_fail();",seed.as_ref().unwrap().a.user)).await?;}
  let (status,mut headers,mut raw)=request(gw.addr,if kind=="head"{"HEAD"}else{method},&uri,payload.clone(),&headers).await?;
  let bootstrap_secret=if route=="bootstrap" {seed.as_ref().unwrap().bootstrap_response(&mut raw)?}else{None};
  let token_claims=if route=="impersonate" && headers.get("set-cookie").is_some() {Some(seed.as_ref().unwrap().impersonation_cookie(&mut headers,&keys)?)}else{None};
  let raw=seed.as_ref().map_or_else(||raw.clone(),|s|s.normalize_text(raw.clone()));
  let repeat=if kind=="repeat"{
      let original=if route=="bootstrap"{Some(c.query_one("SELECT hmac_secret_enc FROM devices WHERE user_id=$1",&[&seed.as_ref().unwrap().a.user]).await?.get::<_,Vec<u8>>(0))}else{None};
      let(status,mut headers,mut raw)=request(gw.addr,method,&uri,payload.clone(),&request_headers).await?;
      if route=="impersonate"&&headers.get("set-cookie").is_some(){seed.as_ref().unwrap().impersonation_cookie(&mut headers,&keys)?;}
      if route=="bootstrap" {
          let secret=seed.as_ref().unwrap().bootstrap_response(&mut raw)?.ok_or("repeat did not return registration")?;
          if !secret.is_empty(){return Err("repeat re-emitted the device trust root".into());}
          let after:Vec<u8>=c.query_one("SELECT hmac_secret_enc FROM devices WHERE user_id=$1",&[&seed.as_ref().unwrap().a.user]).await?.get(0);
          if Some(after)!=original{return Err("repeat changed encrypted trust root".into());}
      }
      Some(json!({"status":status,"headers":headers,"body":seed.as_ref().map_or_else(||raw.clone(),|s|s.normalize_text(raw.clone()))}))
  }else{None};
  let mut effects=if let Some(s)=&seed{s.effects(&c).await?}else{json!({})};
  if route=="accept"{effects["acceptance"]=seed.as_ref().unwrap().tou_rows(&c).await?;}
  let mut notify=if let Some(n)=&mut notified{json!(n.drain(&c).await?)}else{json!([])};
  let audit=if route=="scim"{seed.as_ref().unwrap().scim_audit(&c).await?}else{json!([])};
  if route=="scim" {effects=seed.as_ref().unwrap().stores(&c).await?;for payload in notify.as_array_mut().unwrap(){let mut v:Value=serde_json::from_str(payload.as_str().unwrap())?;seed.as_ref().unwrap().normalize_store(&mut v);*payload=json!(v.to_string());}}
  let mut actual=json!({"format":1,"go_source":"d431c0ecdbb362809c3fdba781a395712612bf61","route":format!("{method} {path}"),"case":format!("{route}-{kind}"),"observation":{"request":{"method":method,"path":path,"body":seed.as_ref().map_or_else(||payload.clone(),|s|s.normalize_text(payload.clone()))},"response":{"status":status,"headers":headers,"body":raw},"effects":effects,"audit":audit,"notify":notify}});
  if let Some(claims)=token_claims {actual["observation"]["issued_claims"]=claims;}
  if let Some(repeat)=repeat {actual["observation"]["repeat_response"]=repeat;}
  if operator_file.is_some() {
    let mut probes=Vec::new();
    for (uri,payload,ctype) in [
      ("/auth/introspect","{\"token\":\"idlogin3-token-a\"}","application/json"),
      ("/auth/revoke","token=unknown","application/x-www-form-urlencoded"),
      ("/auth/scim/disable","{\"external_id\":\"unknown\"}","application/json"),
      ("/admin/reload","","application/json")
    ] {
      for (label,key) in [("old","idlogin3-internal-test-key"),("new","idlogin3-rotated-test-key")] {
        let bearer=format!("Bearer {key}");
        let(status,headers,raw)=request(gw.addr,"POST",uri,payload.into(),&[("authorization",&bearer),("content-type",ctype)]).await?;
        probes.push(json!({"path":uri,"key":label,"response":{"status":status,"headers":headers,"body":seed.as_ref().unwrap().normalize_text(raw)}}));
      }
    }
    actual["observation"]["rotation_probes"]=json!(probes);
  }

  if let Some(before)=&before_rows {
    let after=if route=="webpush"{seed.as_ref().unwrap().webpush_rows(&c).await?}else if route=="bootstrap"{seed.as_ref().unwrap().bootstrap_rows(&c,&keys,bootstrap_secret.as_deref()).await?}else if route=="impersonate"{seed.as_ref().unwrap().impersonation_rows(&c).await?}else if route=="scim"{seed.as_ref().unwrap().stores(&c).await?}else if route=="accept"{seed.as_ref().unwrap().tou_rows(&c).await?}else{seed.as_ref().unwrap().rows(&c).await?};
    let effects=if matches!(route,"scim"|"bootstrap"){json!(before.as_object().unwrap().iter().map(|(table,value)|json!({"table":table,"before":value,"after":after[table]})).collect::<Vec<_>>())}else{json!([{"table":if route=="accept"{"terms_of_use_acceptance"}else if route=="impersonate"{"audit_log"}else if route=="webpush"{"push_devices"}else{"oauth_tokens"},"before":before,"after":after}])};
    let rows=json!({"format":1,"go_source":"d431c0ecdbb362809c3fdba781a395712612bf61","route":format!("{method} {path}"),"case":format!("{route}-{kind}-row-effects"),"effects":effects});
    let file=corpus().join(format!("{route}-{kind}-rows.json"));
    if record.is_some()&&!file.exists(){golden::record(&file,&rows)?;}
    let expected:Value=common::expected(&file,protected,&rows);
    golden::compare(&expected,&rows)?;
  }
  if route=="reload"{
    let rows=json!({"format":1,"go_source":"d431c0ecdbb362809c3fdba781a395712612bf61","route":format!("{method} {path}"),"case":format!("{route}-{kind}-row-effects"),"effects":[]});
    let file=corpus().join(format!("{route}-{kind}-rows.json"));if record.is_some()&&!file.exists(){golden::record(&file,&rows)?;}golden::compare(&serde_json::from_str::<Value>(&std::fs::read_to_string(file)?)?,&rows)?;
  }
  let golden=corpus().join(format!("{route}-{kind}.json"));
  if record.is_some()&&!golden.exists(){golden::record(&golden,&actual)?;}
  let expected:Value=common::expected(&golden,protected,&actual);
  if let Some(mutation)=mutation {
   let field=if mutation=="no-notify"{"/observation/notify"}else{"/observation/response/status"};
   let error=golden::compare(&expected,&actual).err().ok_or("planted mutant survived its oracle")?;
   if !error.contains(field){return Err(format!("wrong mutant rejection: {error}").into());}
   println!("MUTANT-REJECTED: {method} {path} :: {mutation}");
  }else{golden::compare(&expected,&actual)?;println!("GOLDEN-REPLAY: {method} {path} :: {route}-{kind}");}
  if record.is_none(){
   let (_,_,metrics)=request(gw.addr,"GET","/_gateway/metrics",String::new(),&[]).await?;
   if !metrics.contains("setjoin_gateway_proxied_to_go_total 0"){return Err(format!("unexpected Go hop: {metrics}").into());}
  }
  Ok::<(),Err>(())
 }.await;
    // A failed HTTP restoration must not skip server, environment or fixture
    // teardown and turn subsequent oracle cases into duplicate-client failures.
    let restoration = async {
        if let Some((file, _, _)) = &operator_file {
            std::fs::write(file, "internal:\n  api_key: idlogin3-internal-test-key\n")?;
            let (status, _, _) = request(
                gw.addr,
                "POST",
                "/admin/reload",
                String::new(),
                &[("authorization", "Bearer idlogin3-rotated-test-key")],
            )
            .await?;
            if !matches!(status, 200 | 401) {
                return Err(format!("operator key restoration failed: {status}").into());
            }
        }
        Ok::<(), Err>(())
    }
    .await;
    gw.close().await;
    auth.close().await;
    if let Some(original) = notify_original {
        c.batch_execute(&original).await?;
    }
    if route == "scim" && kind == "fault" {
        c.batch_execute("DROP TRIGGER IF EXISTS gofree_idlogin3_scim_fail ON oauth_tokens;DROP FUNCTION IF EXISTS gofree_idlogin3_scim_fail()").await?;
    }
    if route == "bootstrap" && kind == "fault" {
        c.batch_execute("DROP TRIGGER IF EXISTS gofree_idlogin3_event_fail ON device_events;DROP FUNCTION IF EXISTS gofree_idlogin3_event_fail()").await?;
    }
    if published {
        c.batch_execute("DROP TABLE client_versions").await?;
    }
    if let Some((file, old, owned)) = operator_file {
        if let Some(v) = old {
            std::env::set_var("SETJOIN_CONFIG", v)
        } else {
            std::env::remove_var("SETJOIN_CONFIG")
        }
        if owned {
            std::fs::remove_file(file)?;
        }
    }
    if let Some((secret, key)) = reload_env {
        if let Some(v) = secret {
            std::env::set_var("JWT_SECRET", v)
        } else {
            std::env::remove_var("JWT_SECRET")
        }
        if let Some(v) = key {
            std::env::set_var("INTERNAL_API_KEY", v)
        } else {
            std::env::remove_var("INTERNAL_API_KEY")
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
    if let Some(s) = seed {
        if route == "webpush" {
            s.webpush_cleanup(&c).await?;
        }
        if route == "bootstrap" {
            s.bootstrap_cleanup(&c).await?;
        }
        if route == "impersonate" {
            s.impersonation_cleanup(&c).await?;
        }
        if route == "scim" {
            s.scim_cleanup(&c).await?;
        }
        s.cleanup(&c).await?;
    }
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    match (result, restoration) {
        (Ok(()), restored) => restored,
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(restoration)) => Err(format!("{error}; {restoration}").into()),
    }
}
macro_rules! cases {
    ($route:literal,$ok:ident,$cross:ident,$invalid:ident,$mutant:ident) => {
        #[tokio::test]
        async fn $ok() {
            run($route, "success", false).await.unwrap();
        }
        #[tokio::test]
        async fn $cross() {
            run($route, "cross-tenant", false).await.unwrap();
        }
        #[tokio::test]
        async fn $invalid() {
            run($route, "invalid-input", false).await.unwrap();
        }
        #[tokio::test]
        async fn $mutant() {
            run($route, "success", true).await.unwrap();
        }
    };
}
cases!(
    "discovery",
    discovery_success,
    discovery_cross_tenant,
    discovery_invalid_input,
    discovery_status_mutant
);

cases!(
    "version",
    version_success,
    version_cross_tenant,
    version_invalid_input,
    version_status_mutant
);

#[tokio::test]
async fn version_published() {
    run("version", "published", false).await.unwrap();
}

#[tokio::test]
async fn version_published_blocked() {
    run("version", "published-blocked", false).await.unwrap();
}
#[tokio::test]
async fn version_published_up_to_date() {
    run("version", "published-up-to-date", false).await.unwrap();
}
#[tokio::test]
async fn version_published_update_available() {
    run("version", "published-update-available", false)
        .await
        .unwrap();
}
#[tokio::test]
async fn version_published_malformed() {
    run("version", "published-malformed", false).await.unwrap();
}

cases!(
    "introspect",
    introspect_success,
    introspect_cross_tenant,
    introspect_invalid_input,
    introspect_status_mutant
);

#[tokio::test]
async fn introspect_client_basic() {
    run("introspect", "client-basic", false).await.unwrap();
}

#[tokio::test]
async fn introspect_client_post() {
    run("introspect", "client-post", false).await.unwrap();
}

#[tokio::test]
async fn introspect_client_cross() {
    run("introspect", "client-cross", false).await.unwrap();
}

#[tokio::test]
async fn introspect_bad_secret() {
    run("introspect", "bad-secret", false).await.unwrap();
}

#[tokio::test]
async fn introspect_invalid_form() {
    run("introspect", "invalid-form", false).await.unwrap();
}

#[tokio::test]
async fn introspect_json_type() {
    run("introspect", "json-type", false).await.unwrap();
}

#[tokio::test]
async fn introspect_duplicate_null() {
    run("introspect", "duplicate-null", false).await.unwrap();
}

#[tokio::test]
async fn introspect_trailing_value() {
    run("introspect", "trailing-value", false).await.unwrap();
}

#[tokio::test]
async fn introspect_unknown_number() {
    run("introspect", "unknown-number", false).await.unwrap();
}

#[tokio::test]
async fn introspect_unknown() {
    run("introspect", "unknown", false).await.unwrap();
}

#[tokio::test]
async fn introspect_disabled() {
    run("introspect", "disabled", false).await.unwrap();
}

#[tokio::test]
async fn introspect_revoked() {
    run("introspect", "revoked", false).await.unwrap();
}

#[tokio::test]
async fn introspect_expired() {
    run("introspect", "expired", false).await.unwrap();
}

#[tokio::test]
async fn introspect_app_password() {
    run("introspect", "app-password", false).await.unwrap();
}

cases!(
    "revoke",
    revoke_success,
    revoke_cross_tenant,
    revoke_invalid_input,
    revoke_status_mutant
);

#[tokio::test]
async fn revoke_repeat() {
    run("revoke", "repeat", false).await.unwrap();
}

#[tokio::test]
async fn revoke_client_own() {
    run("revoke", "client-own", false).await.unwrap();
}

#[tokio::test]
async fn revoke_client_other() {
    run("revoke", "client-other", false).await.unwrap();
}

#[tokio::test]
async fn revoke_internal_other() {
    run("revoke", "internal-other", false).await.unwrap();
}

#[tokio::test]
async fn revoke_unknown() {
    run("revoke", "unknown", false).await.unwrap();
}

cases!(
    "pending",
    pending_success,
    pending_cross_tenant,
    pending_invalid_input,
    pending_status_mutant
);

cases!(
    "accept",
    accept_success,
    accept_cross_tenant,
    accept_invalid_input,
    accept_status_mutant
);
#[tokio::test]
async fn accept_repeat() {
    run("accept", "repeat", false).await.unwrap();
}

#[tokio::test]
async fn pending_accepted() {
    run("pending", "accepted", false).await.unwrap();
}

#[tokio::test]
async fn pending_wrong_type() {
    run("pending", "wrong-type", false).await.unwrap();
}

#[tokio::test]
async fn pending_expired_token() {
    run("pending", "expired-token", false).await.unwrap();
}

#[tokio::test]
async fn pending_unauthenticated() {
    run("pending", "unauthenticated", false).await.unwrap();
}

#[tokio::test]
async fn accept_csrf() {
    run("accept", "csrf", false).await.unwrap();
}

#[tokio::test]
async fn accept_wrong_type() {
    run("accept", "wrong-type", false).await.unwrap();
}

#[tokio::test]
async fn accept_expired_token() {
    run("accept", "expired-token", false).await.unwrap();
}

#[tokio::test]
async fn accept_unauthenticated() {
    run("accept", "unauthenticated", false).await.unwrap();
}

#[tokio::test]
async fn accept_stale() {
    run("accept", "stale", false).await.unwrap();
}

#[tokio::test]
async fn accept_missing() {
    run("accept", "missing", false).await.unwrap();
}

#[tokio::test]
async fn accept_overflow() {
    run("accept", "overflow", false).await.unwrap();
}

#[tokio::test]
async fn accept_invalid_type() {
    run("accept", "invalid-type", false).await.unwrap();
}

#[tokio::test]
async fn accept_disabled_tou() {
    run("accept", "disabled-tou", false).await.unwrap();
}

#[tokio::test]
async fn pending_head() {
    run("pending", "head", false).await.unwrap();
}

cases!(
    "scim",
    scim_success,
    scim_cross_tenant,
    scim_invalid_input,
    scim_status_mutant
);
#[tokio::test]
async fn scim_repeat() {
    run("scim", "repeat", false).await.unwrap();
}

#[tokio::test]
async fn scim_external() {
    run("scim", "external", false).await.unwrap();
}

#[tokio::test]
async fn scim_external_missing() {
    run("scim", "external-missing", false).await.unwrap();
}

#[tokio::test]
async fn scim_missing_user() {
    run("scim", "missing-user", false).await.unwrap();
}

#[tokio::test]
async fn scim_negative_user() {
    run("scim", "negative-user", false).await.unwrap();
}

#[tokio::test]
async fn scim_invalid_type() {
    run("scim", "invalid-type", false).await.unwrap();
}

#[tokio::test]
async fn scim_precedence() {
    run("scim", "precedence", false).await.unwrap();
}

#[tokio::test]
async fn scim_fault() {
    run("scim", "fault", false).await.unwrap();
}

#[tokio::test]
async fn scim_no_notify_mutant() {
    run_mode("scim", "success", Some("no-notify"))
        .await
        .unwrap();
}

cases!(
    "reload",
    reload_success,
    reload_cross_tenant,
    reload_invalid_input,
    reload_status_mutant
);
#[tokio::test]
async fn reload_repeat() {
    run("reload", "repeat", false).await.unwrap();
}

#[tokio::test]
async fn reload_rotation() {
    run("reload", "rotation", false).await.unwrap();
}

#[tokio::test]
async fn reload_restoration_failure_does_not_poison_next_case() {
    // The status mutant also changes the operator-key restoration response.
    // Keep reporting that failure, but the next real HTTP replay must be able
    // to create and use its fixtures without duplicate-client collisions.
    let error = run("reload", "rotation", true).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("operator key restoration failed: 599"),
        "unexpected failure: {error}"
    );
    run("reload", "success", false).await.unwrap();
}

#[tokio::test]
async fn pending_quoted_cookie() {
    run("pending", "quoted-cookie", false).await.unwrap();
}
#[tokio::test]
async fn pending_duplicate_cookie() {
    run("pending", "duplicate-cookie", false).await.unwrap();
}
#[tokio::test]
async fn pending_empty_bearer_cookie() {
    run("pending", "empty-bearer-cookie", false).await.unwrap();
}

#[tokio::test]
async fn impersonate_success() {
    run("impersonate", "success", false).await.unwrap();
}

#[tokio::test]
async fn impersonate_cross_tenant() {
    run("impersonate", "cross-tenant", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_invalid_input() {
    run("impersonate", "invalid-input", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_status_mutant() {
    run("impersonate", "success", true).await.unwrap();
}
#[tokio::test]
async fn impersonate_missing_permission() {
    run("impersonate", "missing-permission", false)
        .await
        .unwrap();
}
#[tokio::test]
async fn impersonate_domain_scope() {
    run("impersonate", "domain-scope", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_peer() {
    run("impersonate", "peer", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_self() {
    run("impersonate", "self", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_missing() {
    run("impersonate", "missing", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_expired_grant() {
    run("impersonate", "expired-grant", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_inactive_grant() {
    run("impersonate", "inactive-grant", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_disabled() {
    run("impersonate", "disabled", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_non_admin() {
    run("impersonate", "non-admin", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_csrf() {
    run("impersonate", "csrf", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_wrong_type() {
    run("impersonate", "wrong-type", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_unauthenticated() {
    run("impersonate", "unauthenticated", false).await.unwrap();
}

#[tokio::test]
async fn bootstrap_success() {
    run("bootstrap", "success", false).await.unwrap();
}

#[tokio::test]
async fn bootstrap_cross_tenant() {
    run("bootstrap", "cross-tenant", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_invalid_input() {
    run("bootstrap", "invalid-input", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_status_mutant() {
    run("bootstrap", "success", true).await.unwrap();
}
#[tokio::test]
async fn bootstrap_repeat() {
    run("bootstrap", "repeat", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_malformed() {
    run("bootstrap", "malformed", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_null() {
    run("bootstrap", "null", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_trailing() {
    run("bootstrap", "trailing", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_short_fingerprint() {
    run("bootstrap", "short-fingerprint", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_long_fingerprint() {
    run("bootstrap", "long-fingerprint", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_field_type() {
    run("bootstrap", "field-type", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_oversized() {
    run("bootstrap", "oversized", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_wrong_type() {
    run("bootstrap", "wrong-type", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_unauthenticated() {
    run("bootstrap", "unauthenticated", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_cookie() {
    run("bootstrap", "cookie", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_csrf() {
    run("bootstrap", "csrf", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_revoked() {
    run("bootstrap", "revoked", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_bound() {
    run("bootstrap", "bound", false).await.unwrap();
}
#[tokio::test]
async fn bootstrap_fault() {
    run("bootstrap", "fault", false).await.unwrap();
}

#[tokio::test]
async fn webpush_success() {
    run("webpush", "success", false).await.unwrap();
}

#[tokio::test]
async fn webpush_cross_tenant() {
    run("webpush", "cross-tenant", false).await.unwrap();
}
#[tokio::test]
async fn webpush_invalid_input() {
    run("webpush", "invalid-input", false).await.unwrap();
}
#[tokio::test]
async fn webpush_status_mutant() {
    run("webpush", "success", true).await.unwrap();
}
#[tokio::test]
async fn webpush_repeat() {
    run("webpush", "repeat", false).await.unwrap();
}
#[tokio::test]
async fn webpush_null() {
    run("webpush", "null", false).await.unwrap();
}
#[tokio::test]
async fn webpush_malformed() {
    run("webpush", "malformed", false).await.unwrap();
}
#[tokio::test]
async fn webpush_field_type() {
    run("webpush", "field-type", false).await.unwrap();
}
#[tokio::test]
async fn webpush_provider() {
    run("webpush", "provider", false).await.unwrap();
}
#[tokio::test]
async fn webpush_subscription_json() {
    run("webpush", "subscription-json", false).await.unwrap();
}
#[tokio::test]
async fn webpush_missing_endpoint() {
    run("webpush", "missing-endpoint", false).await.unwrap();
}
#[tokio::test]
async fn webpush_subscription_trailing() {
    run("webpush", "subscription-trailing", false)
        .await
        .unwrap();
}
#[tokio::test]
async fn webpush_subscription_limit() {
    run("webpush", "subscription-limit", false).await.unwrap();
}
#[tokio::test]
async fn webpush_oversized() {
    run("webpush", "oversized", false).await.unwrap();
}
#[tokio::test]
async fn webpush_trailing() {
    run("webpush", "trailing", false).await.unwrap();
}
#[tokio::test]
async fn webpush_http() {
    run("webpush", "http", false).await.unwrap();
}
#[tokio::test]
async fn webpush_localhost() {
    run("webpush", "localhost", false).await.unwrap();
}
#[tokio::test]
async fn webpush_private_ip() {
    run("webpush", "private-ip", false).await.unwrap();
}
#[tokio::test]
async fn webpush_mapped_ip() {
    run("webpush", "mapped-ip", false).await.unwrap();
}
#[tokio::test]
async fn webpush_numeric_host() {
    run("webpush", "numeric-host", false).await.unwrap();
}
#[tokio::test]
async fn webpush_documentation_ip() {
    run("webpush", "documentation-ip", false).await.unwrap();
}
#[tokio::test]
async fn webpush_bad_url() {
    run("webpush", "bad-url", false).await.unwrap();
}
#[tokio::test]
async fn webpush_csrf() {
    run("webpush", "csrf", false).await.unwrap();
}
#[tokio::test]
async fn webpush_wrong_type() {
    run("webpush", "wrong-type", false).await.unwrap();
}
#[tokio::test]
async fn webpush_unauthenticated() {
    run("webpush", "unauthenticated", false).await.unwrap();
}

#[tokio::test]
async fn reload_failed_config() {
    run("reload", "failed-config", false).await.unwrap();
}
#[tokio::test]
async fn impersonate_repeat() {
    run("impersonate", "repeat", false).await.unwrap();
}

#[tokio::test]
async fn bootstrap_unicode_surrogate() {
    run("bootstrap", "unicode-surrogate", false).await.unwrap();
}

async fn gateway_front_door(
    auth: std::net::SocketAddr,
    go_upstream: Option<std::net::SocketAddr>,
    exec: setjoin_pg::AppPool,
    secret: &str,
) -> Server {
    let _ = secret;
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
            .with_guest_allowlist(Arc::new(setjoin_http_adapters::http_gate::GatewayGuestAllowlist)),
    );
    let table = RouteTable::proxy_all()
        .with_policy_gate(setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::new(gate));
    let gw = Gateway::new(
        setjoind::Config {
            upstream: go_upstream.map(|addr| format!("http://{addr}").parse().unwrap()),
            upstream_header_timeout: std::time::Duration::from_secs(30),
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            edge_limit: Some(setjoin_http_adapters::jmap::limit::EdgeLimit::for_front_door(
                setjoin_http_adapters::jmap::limit::Limiter::new(60000, 60),
            )),
        },
        table,
    )
    .unwrap()
    .with_inventory(setjoind::inventory::BUNDLED)
    .unwrap()
    .with_rust_auth_upstream(format!("http://{auth}").parse().unwrap())
    .unwrap();
    let gw = if let Some(addr) = go_upstream {
        gw.with_auth_upstream(format!("http://{addr}").parse().unwrap())
            .unwrap()
    } else {
        gw
    };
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
    go_auth: Option<std::net::SocketAddr>,
) -> Result<(String, Seed, i64, Server, Server, Vec<String>), Err> {
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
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
    let cfg = Config::for_secret(secret.clone());
    let exec =
        setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).map_err(|e| e.0)?;
    let auth = auth_server(Arc::new(AuthServer::load(exec.clone(), cfg).await?), false).await;
    let gw = gateway_front_door(auth.addr, go_auth, exec, &secret).await;
    Ok((secret, seed, tou, auth, gw, receipts))
}

async fn cleanup_terms_gateway(
    c: &tokio_postgres::Client,
    seed: &Seed,
    receipts: &[String],
) -> Result<(), Err> {
    seed.cleanup(c).await?;
    common::restore_receipts(c, receipts).await;
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    Ok(())
}

async fn assert_zero_go_hops(addr: std::net::SocketAddr) -> Result<(), Err> {
    let (_, _, metrics) = request(addr, "GET", "/_gateway/metrics", String::new(), &[]).await?;
    if !metrics.contains("setjoin_gateway_proxied_to_go_total 0") {
        return Err(format!("unexpected Go hop: {metrics}").into());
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
        assert_zero_go_hops(gw.addr).await?;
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

        assert_zero_go_hops(gw.addr).await?;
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
        assert_zero_go_hops(gw.addr).await?;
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
        assert_zero_go_hops(gw.addr).await?;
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
        assert_zero_go_hops(gw.addr).await?;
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
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = oneshot::channel();
    let seen_srv = seen.clone();
    let mock_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        tokio::pin!(stop_rx);
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap();
                    let seen_conn = seen_srv.clone();
                    conns.spawn(async move {
                        let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let seen_req = seen_conn.clone();
                            async move {
                                let method = req.method().as_str().to_owned();
                                let uri = req.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or("").to_owned();
                                seen_req.lock().unwrap().push((method, uri));
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder().status(599).body(body("")).unwrap()
                                )
                            }
                        });
                        let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    });
    let mock_go = Server {
        stop: Some(stop_tx),
        task: mock_task,
        addr: mock_addr,
    };

    let (secret, seed, tou, auth, gw, receipts) =
        setup_terms_gateway_fixture(&c, &db, Some(mock_go.addr)).await?;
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
            assert!(
                seen.lock().unwrap().is_empty(),
                "{method} {path} without DPoP proof must fail natively without forwarding to Go"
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
        assert!(
            seen.lock().unwrap().is_empty(),
            "DPoP terms routes must execute natively with zero Go hops"
        );
        assert_zero_go_hops(gw.addr).await?;
        Ok::<(), Err>(())
    }
    .await;

    gw.close().await;
    auth.close().await;
    mock_go.close().await;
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
        peer: "127.0.0.1:44444".parse().unwrap(),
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
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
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
        let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
            .map_err(|e| e.0)?;
        let srv = Arc::new(
            AuthServer::load(exec, cfg)
                .await?
                .with_threat_gate(&db.dsn)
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
        let tcp = auth_server(srv.clone(), false).await;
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
        let (s, _, b) = send_direct_dpop(
            &srv,
            false,
            "GET",
            "/terms/pending",
            &[
                ("authorization", &auth),
                ("x-forwarded-proto", "HTTPS"),
                ("x-forwarded-host", "edge.idlogin3.test:9443"),
                ("dpop", &p),
            ],
            "",
        )
        .await;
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
