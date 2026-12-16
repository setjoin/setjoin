//! Client certificate status from request metadata and a real loopback TLS peer.
use crate::{
    common,
    mailsec_oracle::{
        checks::{time, Effects, Reply, Window, REQUEST_ID},
        smime,
    },
};
use common::BoxError;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_admin_adapters::mail_security::MailSecurityRoute;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext, TrustedProxies};
use setjoin_pg::{AppPool, WorkerPool};
use setjoind::{Config, Gateway, RouteTable};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio_rustls::rustls::pki_types::CertificateDer;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// Transport metadata lets expiry cases exercise the public route without
// depending on which historical dates a TLS handshake can negotiate.
struct Transport {
    route: MailSecurityRoute<setjoin_http_adapters::jmap::jwks::Jwks>,
    leaf: Option<setjoin_tls::PeerCertificate>,
}
impl Intercept for Transport {
    fn matches(&self, r: &Request<Body>) -> bool {
        self.route.matches(r)
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        if let Some(leaf) = &self.leaf {
            r.extensions_mut().insert(leaf.clone());
        }
        self.route.handle(r, c)
    }
}

fn certificate(case: &str) -> Result<String, BoxError> {
    Ok(match case {
        "valid" => {
            include_str!("../../../../tests/conformance/mail-security/smime-certs/a.pem").into()
        }
        "expired" => {
            include_str!("../../../../tests/conformance/mail-security/smime-certs/old.pem").into()
        }
        "future" => {
            include_str!("../../../../tests/conformance/mail-security/smime-certs/future.pem")
                .into()
        }
        "none" => String::new(),
        "expiring" | "expires-today" | "valid-31days" => {
            let hours = match case {
                "expiring" => 30 * 24 + 12,
                "expires-today" => 12,
                _ => 31 * 24 + 12,
            };
            let now = SystemTime::now();
            let mut params = rcgen::CertificateParams::new(vec![])?;
            params.not_before = (now - Duration::from_secs(86400)).into();
            params.not_after = (now + Duration::from_secs(hours * 3600)).into();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "DIVFIX <&> client");
            params.self_signed(&rcgen::KeyPair::generate()?)?.pem()
        }
        _ => return Err(format!("unknown certificate status case {case}").into()),
    })
}

// Expected status comes from the named lifecycle case. Read the public
// certificate separately for the exact expiry second and subject name.
fn expected_status(case: &str, pem: &str) -> Result<Value, BoxError> {
    if case == "none" {
        return Ok(json!({"status":"none"}));
    }
    let info = smime::material(pem)?;
    let (status, days) = match case {
        "valid" | "future" | "valid-31days" | "tls-peer" => ("valid", None),
        "expired" => ("expired", None),
        "expires-today" => ("expiring", Some(0)),
        "expiring" => ("expiring", Some(30)),
        _ => return Err(format!("unknown peer status case {case}").into()),
    };
    if case == "tls-peer" && info.subject_cn != "DIVFIX TLS client" {
        return Err("unexpected synthetic peer subject".into());
    }
    let mut answer = json!({
        "status":status,"subject_cn":info.subject_cn,
        "expires_at":jiff::Timestamp::from_second(info.not_after)?.to_string()
    });
    if let Some(n) = days {
        answer["expires_in_days"] = json!(n);
    }
    Ok(answer)
}

// The HTTPS gateway has a stricter connect-src directive than HTTP.
fn verify_tls_status(
    status: u16,
    headers: &hyper::HeaderMap,
    bytes: &[u8],
    expected: &Value,
) -> Result<(), BoxError> {
    use setjoin_conformance::check;
    const HTTPS_POLICY:&str="default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; \
        style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self'; \
        connect-src 'self' wss: https:; media-src 'self' blob: http://127.0.0.1:*; object-src 'self' blob:; \
        base-uri 'self'; form-action 'self'; frame-src 'self'; frame-ancestors 'none';";
    check::reply(status, headers, bytes, 200, Some("application/json"))?;
    let required=[
        ("x-request-id",REQUEST_ID),
        ("x-content-type-options","nosniff"),
        ("x-frame-options","DENY"),
        ("referrer-policy","strict-origin-when-cross-origin"),
        ("cross-origin-opener-policy","same-origin"),
        ("permissions-policy","camera=(self), microphone=(self), autoplay=(self), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()"),
        ("content-security-policy",HTTPS_POLICY),
        ("strict-transport-security","max-age=63072000; includeSubDomains; preload"),
        ("cache-control","no-store")
    ];
    for (name, value) in required {
        check::header(headers, name, Some(value))?;
    }
    let date = headers.get("date").ok_or("missing date")?.to_str()?;
    httpdate::parse_http_date(date)?;
    check::header(headers, "date", Some(date))?;
    // reply() has also checked the unique Content-Length and Content-Type.
    if headers.len() != required.len() + 3 {
        return Err("unexpected TLS response headers".into());
    }
    let actual: Value = setjoin_http_wire::input::parse_json(bytes)?;
    check::same("TLS peer certificate status", expected, &actual)?;
    Ok(())
}

struct Read {
    before: Value,
    window: Window,
    start: jiff::Timestamp,
}

impl Read {
    async fn begin(
        db: &Db,
        owner: &tokio_postgres::Client,
        account: &fixture::Account,
    ) -> Result<Self, BoxError> {
        let before = smime::snapshot(owner).await?;
        let window = Window::listen(db, owner, account, None).await?;
        let start = time(owner).await?;
        Ok(Self {
            before,
            window,
            start,
        })
    }

    async fn unchanged(self, owner: &tokio_postgres::Client) -> Result<(), BoxError> {
        let end = time(owner).await?;
        let after = smime::snapshot(owner).await?;
        Effects::unchanged(&self.before)
            .verify(owner, &after, self.start..=end, self.window, None)
            .await
    }
}

pub async fn status(case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("divfix-status") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "divfix-status").await?;
    let result = async {
        let pem = certificate(case)?;
        let expected = expected_status(case, &pem)?;
        let leaf = if pem.is_empty() {
            None
        } else {
            let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes())?;
            Some(setjoin_tls::PeerCertificate(CertificateDer::from(
                block.contents,
            )))
        };
        let exec = AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2).map_err(|e| e.0)?;
        let worker = WorkerPool::from_dsn(&db.dsn, 2).map_err(|e| e.0)?;
        let route = MailSecurityRoute::new(
            exec,
            worker,
            Arc::new(common::recovery_keys()),
            "mailserver".into(),
        );
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::default(),
                upstream_header_timeout: Duration::from_secs(30),
                edge_limit: None,
            },
            RouteTable::default().with(Transport { route, leaf }),
        )?;
        let read = Read::begin(&db, &owner, &a).await?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(gateway.serve_until(listener, async {
            let _ = stopped.await;
        }));
        let response = common::send(
            addr,
            Request::get("/api/user/cert-status")
                .header(
                    "authorization",
                    format!("Bearer {}", common::recovery_token(a.user)),
                )
                .header("x-request-id", REQUEST_ID)
                .body(common::full(""))?,
        )
        .await;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = common::body_bytes(response).await;
        let _ = stop.send(());
        server.await?;
        Reply::json(200, expected).verify(status, &headers, &bytes)?;
        read.unchanged(&owner).await
    }
    .await;
    fixture::remove(&owner, &a).await?;
    result
}

/// A real optional-client-auth handshake must supply the leaf to the HTTP route.
pub async fn tls_peer_status(configured: bool) -> Result<(), BoxError> {
    tls_peer_status_with_roots(configured, false).await
}
pub async fn tls_without_client_roots() -> Result<(), BoxError> {
    tls_peer_status_with_roots(true, true).await
}
// Tests run serially. Restore the native-root loader's environment even on error.
struct RootEnvironment(Vec<(&'static str, Option<std::ffi::OsString>)>);
impl RootEnvironment {
    fn empty(folder: &std::path::Path) -> std::io::Result<Self> {
        let file = folder.join("empty-roots.pem");
        let dir = folder.join("empty-roots");
        std::fs::write(&file, "")?;
        std::fs::create_dir(&dir)?;
        let mut saved = Self(Vec::new());
        for (name, value) in [("SSL_CERT_FILE", file), ("SSL_CERT_DIR", dir)] {
            saved.0.push((name, std::env::var_os(name)));
            std::env::set_var(name, value);
        }
        Ok(saved)
    }
}
impl Drop for RootEnvironment {
    fn drop(&mut self) {
        for (key, value) in self.0.drain(..) {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}
async fn tls_peer_status_with_roots(configured: bool, empty_roots: bool) -> Result<(), BoxError> {
    use http_body_util::BodyExt;
    use hyper_util::rt::TokioIo;
    use tokio_rustls::rustls::{
        self,
        pki_types::{PrivatePkcs8KeyDer, ServerName},
    };
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("divfix-tls-peer") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "divfix-tls-peer").await?;
    let directory = tempfile::Builder::new().prefix("mail-peer-").tempdir()?;
    let folder = directory.path();
    let prior = if configured {
        owner.query_opt("SELECT enabled,config_json::text,updated_at::text FROM auth_methods WHERE slug='certificate'", &[]).await?
    } else {
        None
    };
    let result = async {
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()])?;
        params.distinguished_name.push(rcgen::DnType::CommonName, "DIVFIX TLS client");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth, rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.self_signed(&key)?;
        std::fs::write(folder.join("cert.pem"), cert.pem())?;
        std::fs::write(folder.join("key.pem"), key.serialize_pem())?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone())?;
        let verifier = if configured {
            let config = json!({"ca_bundle_path": folder.join(if empty_roots { "missing-ca.pem" } else { "cert.pem" }), "crl_paths": []}).to_string();
            owner.execute("INSERT INTO auth_methods(slug,name,enabled,config_json) VALUES('certificate','DIVFIX test',true,$1::text::jsonb) ON CONFLICT(slug) DO UPDATE SET enabled=true,config_json=excluded.config_json", &[&config]).await?;
            let exec = AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2).map_err(|e| e.0)?;
            let _environment = if empty_roots { Some(RootEnvironment::empty(folder)?) } else { None };
            setjoind::tls_runtime::client_verifier(Some(&exec)).await?
        } else {
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), setjoin_tls::standard_server_provider()).allow_unauthenticated().build()?
        };
        let frontend = setjoin_tls::Frontend::from_env_with_client_verifier(&|name| match name {
            "TLS_CERT_FILE" => Some(folder.join("cert.pem").display().to_string()),
            "TLS_KEY_FILE" => Some(folder.join("key.pem").display().to_string()),
            _ => None,
        }, verifier)?.ok_or("missing TLS frontend")?;
        let exec = AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2).map_err(|e| e.0)?;
        let worker = WorkerPool::from_dsn(&db.dsn, 2).map_err(|e| e.0)?;
        let route = MailSecurityRoute::new(exec, worker, Arc::new(common::recovery_keys()), "mailserver".into());
        let gateway = Gateway::new(Config { trusted_proxies: TrustedProxies::default(), upstream_header_timeout: Duration::from_secs(30), edge_limit: None }, RouteTable::default().with(route))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(gateway.serve_tls_until(listener, frontend, async { let _ = stopped.await; }));
        let result = async {
            for with_cert in if empty_roots { [false, true] } else { [true, false] } {
                let read=Read::begin(&db,&owner,&a).await?;
                let builder = rustls::ClientConfig::builder_with_provider(setjoin_tls::client_provider())
                    .with_safe_default_protocol_versions()?.with_root_certificates(roots.clone());
                let config = if with_cert {
                    builder.with_client_auth_cert(vec![cert.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())?
                } else { builder.with_no_client_auth() };
                let stream = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("localhost")?, tokio::net::TcpStream::connect(addr).await?).await;
                let stream = match stream {
                    Err(_) if empty_roots && with_cert => {
                        read.unchanged(&owner).await?;
                        continue;
                    }
                    value => value?,
                };
                let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
                let driver = tokio::spawn(driver);
                let response = sender.send_request(Request::get("/api/user/cert-status")
                    .header("host", "localhost")
                    .header("authorization", format!("Bearer {}", common::recovery_token(a.user)))
                    .header("x-request-id",REQUEST_ID)
                    // Neither this spoof nor proxy identity headers supply TLS metadata.
                    .header("x-ssl-client-cert", "forged client")
                    .header("x-forwarded-client-cert", "forged client")
                    .body(common::full(""))?).await;
                if empty_roots && with_cert {
                    let rejected = response.is_err();
                    drop(sender);
                    let _ = driver.await?;
                    if !rejected { return Err("untrusted peer accepted with an empty root pool".into()) }
                    read.unchanged(&owner).await?;
                    continue;
                }
                let response = response?;
                let (parts,body)=response.into_parts();
                let bytes=body.collect().await?.to_bytes();
                let expected=if with_cert{
                    expected_status("tls-peer",&cert.pem())?
                }else{
                    expected_status("none","")?
                };
                verify_tls_status(parts.status.as_u16(),&parts.headers,&bytes,&expected)?;
                read.unchanged(&owner).await?;
                drop(sender);
                driver.await??;
            }
            Ok::<_, BoxError>(())
        }.await;
        let _ = stop.send(());
        server.await?;
        result
    }.await;
    if configured {
        if let Some(row) = prior {
            let enabled: bool = row.get(0);
            let config: String = row.get(1);
            let updated: String = row.get(2);
            owner.execute("UPDATE auth_methods SET enabled=$1,config_json=$2::text::jsonb,updated_at=$3::text::timestamptz WHERE slug='certificate'", &[&enabled,&config,&updated]).await?;
        } else {
            owner
                .execute("DELETE FROM auth_methods WHERE slug='certificate'", &[])
                .await?;
        }
    }
    directory.close()?;
    fixture::remove(&owner, &a).await?;
    result
}
