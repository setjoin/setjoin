//! HTTP transport for the standalone identity process. See DOX.md.
#[cfg(feature = "in-process-authority")]
pub mod authority;
pub mod ca;
mod captcha;
mod config;
mod device;
mod dpop;
pub mod exchange_revocation_wiring;
mod guest_invite;
mod http_threat;
mod ingress;
mod issuance;
mod oidc;
mod possession;
mod push;
mod recovery;
mod revocations;
mod rp;
mod saml;
pub mod token_fence;
mod totp;
mod webauthn;
#[cfg(feature = "in-process-authority")]
pub use authority::InProcessAuthAuthority;
use bytes::Bytes;
pub use ca::CaListener;
pub use config::{Config, SigningSelection};
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::body::Body as _;
use hyper::{Method, Request, Response};
use serde_json::{json, Value};
use setjoin_identity::login;
use std::sync::Arc;
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, std::io::Error>;
/// Heap-allocates an async future inside its own non-inlined stack frame so
/// debug builds (`opt-level=0`) never accumulate sibling branch futures onto
/// the caller's stack (keeps `setjoin-auth` within 2 MiB Linux thread stacks).
#[inline(never)]
pub(crate) fn boxed<'a, T, F>(
    make: impl FnOnce() -> F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>
where
    F: std::future::Future<Output = T> + Send + 'a,
{
    Box::pin(make())
}
#[inline(never)]
fn boxed_local<'a, T, F>(
    make: impl FnOnce() -> F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + 'a>>
where
    F: std::future::Future<Output = T> + 'a,
{
    Box::pin(make())
}
pub use setjoin_http_wire::problem;
pub fn body(text: impl Into<Bytes>) -> Body {
    Full::new(text.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Build a pure-rustls TLS acceptor backed by [`setjoin_tls::ReloadingPem`]
/// with an explicit PQC toggle so certificate renewals take effect on new
/// handshakes without restarting `setjoin-auth` or `setjoind` (#559, #750).
pub fn load_reloading_tls_config_with_pqc(
    cert_path: &str,
    key_path: &str,
    pqc: bool,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    let mut tls = setjoin_tls::reloading_server_config_raw(
        std::path::Path::new(cert_path),
        std::path::Path::new(key_path),
        pqc,
    )?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(tls)))
}

pub(crate) fn finish_response(
    builder: hyper::http::response::Builder,
    payload: Body,
) -> Response<Body> {
    builder.body(payload).unwrap_or_else(|_| {
        let mut fallback = Response::new(body("internal server error\n"));
        *fallback.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
        fallback
    })
}

pub(crate) fn status_no_body(status: u16) -> Response<Body> {
    let mut response = Response::new(body(""));
    *response.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    response
}

pub(crate) fn set_header(headers: &mut hyper::HeaderMap, name: &'static str, value: &str) -> bool {
    let Ok(header_name) = hyper::header::HeaderName::from_bytes(name.as_bytes()) else {
        return false;
    };
    let Ok(header_value) = hyper::header::HeaderValue::from_str(value) else {
        return false;
    };
    headers.insert(header_name, header_value);
    true
}

pub(crate) fn append_header(
    headers: &mut hyper::HeaderMap,
    name: &'static str,
    value: &str,
) -> bool {
    let Ok(header_name) = hyper::header::HeaderName::from_bytes(name.as_bytes()) else {
        return false;
    };
    let Ok(header_value) = hyper::header::HeaderValue::from_str(value) else {
        return false;
    };
    headers.append(header_name, header_value);
    true
}

pub(crate) fn set_content_length_head(response: &mut Response<Body>) {
    if let Some(length) = response.body().size_hint().exact() {
        set_header(
            response.headers_mut(),
            "content-length",
            &length.to_string(),
        );
    }
    *response.body_mut() = body("");
}

pub(crate) fn csrf_forbidden() -> Response<Body> {
    finish_response(
        Response::builder()
            .status(403)
            .header("content-type", "application/problem+json"),
        body(problem::middleware(
            403,
            "csrf_failed",
            "CSRF validation failed",
        )),
    )
}

pub(crate) fn transition_conflict(path: &str) -> Response<Body> {
    finish_response(
        Response::builder()
            .status(409)
            .header("content-type", "application/problem+json")
            .header("cache-control", "no-store"),
        body(
            problem::Problem::new(
                409,
                "Sign-in is temporarily fenced while identity transition security effects converge.",
            )
            .kind("https://setjoin.com/errors/conflict")
            .instance(path)
            .body(),
        ),
    )
}

/// Build a pure-rustls TLS acceptor backed by [`setjoin_tls::ReloadingPem`] so
/// certificate renewals take effect on new handshakes without restarting
/// `setjoin-auth` or `setjoind` (#559, #750).
pub fn load_reloading_tls_config(
    cert_path: &str,
    key_path: &str,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    load_reloading_tls_config_with_pqc(cert_path, key_path, setjoin_tls::pqc_enabled())
}
/// Shared request limit for all JSON routes (#491).
fn body_cap() -> usize {
    1 << 20
}
/// Shared `KeySource` combining `setjoin-auth`'s rotating EC [`KeySet`] with
/// optional SM2 profile keys for [`setjoin_authz::policy_runtime::PolicyRuntime`].
#[derive(Clone)]
pub struct AuthKeySource {
    pub keys: Arc<setjoin_authz::signing_keys::KeySet>,
    pub profile: Option<setjoin_authz::profile_jwt::ProfileKeys>,
}

impl setjoin_authz::token::KeySource for AuthKeySource {
    fn profile_keys(&self) -> Option<&setjoin_authz::profile_jwt::ProfileKeys> {
        self.profile.as_ref()
    }

    async fn key(&self, kid: &str) -> Option<setjoin_authz::es256::VerifyingKey> {
        setjoin_authz::token::KeySource::key(self.keys.as_ref(), kid).await
    }
}

#[derive(Clone)]
struct ClientOrigin {
    scheme: &'static str,
    forwarded_host: Option<hyper::header::HeaderValue>,
}

impl ClientOrigin {
    fn direct(req: &Request<Body>) -> Self {
        let tls = req
            .extensions()
            .get::<ConnectionMeta>()
            .is_some_and(|m| m.tls);
        Self {
            scheme: if tls { "https" } else { "http" },
            forwarded_host: None,
        }
    }

    fn csrf_context(&self, req: &Request<Body>) -> (hyper::HeaderMap, &'static str) {
        let mut headers = req.headers().clone();
        if let Some(host) = &self.forwarded_host {
            headers.insert("host", host.clone());
        }
        (headers, self.scheme)
    }
}

enum LoginFlow {
    WebauthnBegin,
    WebauthnFinish,
    SamlAcs,
    RpCallback,
}

pub struct AuthServer {
    saml: Option<Arc<setjoin_identity::saml::Registry>>,
    rp: Option<Arc<setjoin_identity::rp::Registry>>,
    oidc_key: Option<setjoin_identity::oidc::SigningKey>,
    oidc_cipher: Option<setjoin_identity::oidc::CodeCipher>,
    webauthn: Option<setjoin_identity::webauthn::RelyingParty>,
    internal_key: std::sync::RwLock<String>,
    app_pool: setjoin_pg::AppPool,
    auth_db: setjoin_pg::AuthDb,
    /// Strictly request-role (`setjoin_app`, `NOBYPASSRLS`) database handle for
    /// paths that require zero `BYPASSRLS` authority (org-global feature flags,
    /// `SECURITY DEFINER` credential lookup reducers, and invoker-rights
    /// device check-in parity).
    app_db: setjoin_pg::AuthDb,
    pre_auth_pool: Option<setjoin_pg::AdminWorkerPool>,
    ca_signin_worker: Option<setjoin_pg::AdminWorkerPool>,
    policy_runtime: Option<Arc<setjoin_authz::policy_runtime::PolicyRuntime<AuthKeySource>>>,
    _policy_stop: Option<tokio::sync::watch::Sender<bool>>,
    device_resolver: setjoin_authz::device::DeviceResolver,
    keys: Option<Arc<setjoin_authz::signing_keys::KeySet>>,
    legacy: Option<setjoin_authz::profile_jwt::ProfileKeys>,
    config: Config,
    revocations: revocations::Revocations,
    dpop_replay: setjoin_authz::dpop::ReplayCache,
    forgot_password: bool,
    recovery_ip: setjoin_identity::push::IpBudget,
    recovery_worker: Option<setjoin_pg::AuthDb>,
    guest_worker: Option<setjoin_pg::AuthDb>,
    geo: Option<Arc<setjoin_authz::geoip::CountryDb>>,
    push_ip: setjoin_identity::push::IpBudget,
    native_push: setjoin_identity::push_delivery::Dispatch,
    /// Shared threat and conditional access gate, watcher-fed in production.
    gate: Option<Arc<setjoin_threat::Gate>>,
    /// HTTP admission for embeddings that run their own CA listener.
    local_http_gate: Option<Arc<setjoin_threat::Gate>>,
    /// Fallback CA policy engine when `ThreatGate` is absent (#351).
    ca_engine: Arc<setjoin_authz::policy::eval::Engine>,
    /// Captcha tokens already accepted by this process (#349 single-use).
    captcha_used: captcha::UsedSet,
    /// True when running in-process alongside `http` inside `setjoind` (#543).
    unified: bool,
    /// Startup RLS/PG-version posture (#545). Defaults to `None` in constructors.
    boot_posture: Option<Arc<setjoin_pg::rls_preflight::BootPosture>>,
    /// Post-commit AD password write-back connector (#301), enabled when `AD_SYNC_ENABLED=true`.
    ad_writeback: Option<Arc<dyn setjoin_directory_sync::ad::AdPasswordWriteback>>,
}
impl AuthServer {
    fn oidc_cors(&self, req: &Request<Body>, mut reply: Response<Body>) -> Response<Body> {
        let origin = dpop::single_header(req, "origin").unwrap_or("");
        let allowed = !origin.is_empty()
            && (origin.eq_ignore_ascii_case(&format!("https://{}", self.config.oidc_hostname))
                || self
                    .config
                    .oidc_origins
                    .split(',')
                    .map(|s| s.trim().trim_end_matches('/'))
                    .any(|s| s.eq_ignore_ascii_case(origin)));
        if req.method() == Method::OPTIONS
            && req.headers().contains_key("access-control-request-method")
        {
            reply = finish_response(
                Response::builder().status(204).header(
                    "vary",
                    "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
                ),
                body(""),
            );
            let method = dpop::single_header(req, "access-control-request-method");
            let headers_ok = req
                .headers()
                .get_all("access-control-request-headers")
                .iter()
                .all(|h| {
                    h.to_str().is_ok_and(|s| {
                        s.split(',').all(|s| {
                            matches!(
                                s.trim().to_ascii_lowercase().as_str(),
                                "origin"
                                    | "accept"
                                    | "accept-language"
                                    | "authorization"
                                    | "content-type"
                                    | "x-requested-with"
                            )
                        })
                    })
                });
            if allowed && matches!(method, Some("GET" | "HEAD" | "POST")) && headers_ok {
                reply.headers_mut().insert(
                    "access-control-allow-origin",
                    req.headers()["origin"].clone(),
                );
                reply.headers_mut().insert(
                    "access-control-allow-methods",
                    req.headers()["access-control-request-method"].clone(),
                );
                for h in req.headers().get_all("access-control-request-headers") {
                    if !h.is_empty() {
                        reply
                            .headers_mut()
                            .append("access-control-allow-headers", h.clone());
                    }
                }
            }
        } else {
            reply
                .headers_mut()
                .insert("vary", hyper::header::HeaderValue::from_static("Origin"));
            if allowed && matches!(req.method(), &Method::GET | &Method::HEAD | &Method::POST) {
                reply.headers_mut().insert(
                    "access-control-allow-origin",
                    req.headers()["origin"].clone(),
                );
                reply.headers_mut().insert(
                    "access-control-expose-headers",
                    hyper::header::HeaderValue::from_static("Location, Content-Length"),
                );
            }
        }
        reply
    }
    pub fn new(app_pool: setjoin_pg::AppPool) -> Self {
        setjoin_tls::install_default_provider();
        let app_db = setjoin_pg::AuthDb::app_only(app_pool.clone());
        let auth_db = app_db.clone();
        let pre_auth_pool = None;
        let device_resolver = setjoin_authz::device::DeviceResolver::new(
            app_pool.clone(),
            Vec::new(),
            setjoin_config_secret::CryptoProfile::Standard,
        );
        let ca_engine = Arc::new(setjoin_authz::policy::eval::Engine::new(app_pool.clone()));
        Self {
            saml: None,
            rp: None,
            oidc_key: None,
            oidc_cipher: None,
            webauthn: None,
            internal_key: std::sync::RwLock::new(String::new()),
            app_pool,
            auth_db,
            app_db,
            pre_auth_pool,
            ca_signin_worker: None,
            policy_runtime: None,
            _policy_stop: None,
            device_resolver,
            keys: None,
            legacy: None,
            config: Config::for_secret(String::new()),
            revocations: Default::default(),
            dpop_replay: Default::default(),
            forgot_password: false,
            recovery_ip: Default::default(),
            recovery_worker: None,
            guest_worker: None,
            geo: None,
            push_ip: Default::default(),
            native_push: Default::default(),
            gate: None,
            local_http_gate: None,
            ca_engine,
            captcha_used: Default::default(),
            unified: false,
            boot_posture: None,
            ad_writeback: None,
        }
    }
    /// Construct an [`AuthServer`] with explicit request and worker pools.
    pub fn new_with_worker(
        app_pool: setjoin_pg::AppPool,
        admin_pool: setjoin_pg::AdminWorkerPool,
    ) -> Self {
        let mut s = Self::new(app_pool.clone());
        s.auth_db = setjoin_pg::AuthDb::from_pools(app_pool, admin_pool.clone());
        s.ca_signin_worker = Some(admin_pool.clone());
        s.pre_auth_pool = Some(admin_pool);
        s
    }

    /// Contract-gated dual-pool database authority for `setjoin-identity`.
    pub fn auth_db(&self) -> &setjoin_pg::AuthDb {
        &self.auth_db
    }

    /// Borrow the underlying long-lived request `AppPool`.
    pub fn app_pool(&self) -> &setjoin_pg::AppPool {
        &self.app_pool
    }

    /// Unified [`setjoin_authz::policy_runtime::PolicyRuntime`] when loaded with
    /// an `AdminWorkerPool` (#679).
    pub fn policy_runtime(
        &self,
    ) -> Option<&Arc<setjoin_authz::policy_runtime::PolicyRuntime<AuthKeySource>>> {
        self.policy_runtime.as_ref()
    }

    /// Unified [`setjoin_authz::policy_gate::PolicyGate`] constructed from the
    /// shared `PolicyRuntime` when loaded with an `AdminWorkerPool` (#679).
    pub fn policy_gate(
        &self,
    ) -> Option<&Arc<setjoin_authz::policy_gate::PolicyGate<AuthKeySource>>> {
        self.policy_runtime
            .as_ref()
            .map(|runtime| runtime.policy_gate())
    }

    pub async fn load(app_pool: setjoin_pg::AppPool, config: Config) -> Result<Self, String> {
        setjoin_tls::install_default_provider();
        Self::load_with_rp_http(
            app_pool,
            config,
            Arc::new(setjoin_identity::rp::SafeHttp::new()?),
        )
        .await
    }
    /// Load `AuthServer` with shared `DB_DSN` and `DB_WORKER_DSN` pools (#543).
    pub async fn load_shared(
        app_pool: setjoin_pg::AppPool,
        admin_pool: Option<setjoin_pg::AdminWorkerPool>,
        config: Config,
        unified: bool,
    ) -> Result<Self, String> {
        Self::load_shared_with_hub(app_pool, admin_pool, config, unified, None).await
    }

    /// Subscribe the policy runtime before the server starts admitting requests.
    pub async fn load_shared_with_hub(
        app_pool: setjoin_pg::AppPool,
        admin_pool: Option<setjoin_pg::AdminWorkerPool>,
        config: Config,
        unified: bool,
        hub: Option<setjoin_pg::ListenHub>,
    ) -> Result<Self, String> {
        let http = Arc::new(setjoin_identity::rp::SafeHttp::new()?);
        boxed(|| Self::load_inner(app_pool, admin_pool, config, http, unified, hub)).await
    }
    /// Embedding boundary for external IdP HTTPS only; it carries no identity authority.
    pub async fn load_with_rp_http(
        app_pool: setjoin_pg::AppPool,
        config: Config,
        http: Arc<dyn setjoin_identity::rp::Http>,
    ) -> Result<Self, String> {
        setjoin_tls::install_default_provider();
        boxed(|| Self::load_inner(app_pool, None, config, http, false, None)).await
    }
    async fn load_inner(
        app_pool: setjoin_pg::AppPool,
        shared_worker: Option<setjoin_pg::AdminWorkerPool>,
        config: Config,
        http: Arc<dyn setjoin_identity::rp::Http>,
        unified: bool,
        hub: Option<setjoin_pg::ListenHub>,
    ) -> Result<Self, String> {
        if config.secret.is_empty() || config.issuer.is_empty() {
            return Err("JWT secret and issuer required".into());
        }
        config.session_times()?;
        let app_pool = if !config.db_encryption_key.is_empty() || !config.audit_hmac_key.is_empty()
        {
            app_pool.with_audit_keys(
                config.db_encryption_key.clone(),
                config.audit_hmac_key.clone(),
            )
        } else {
            app_pool
        };
        let pem = if matches!(
            config.profile,
            setjoin_config_secret::CryptoProfile::Smx
                | setjoin_config_secret::CryptoProfile::Hybrid
        ) {
            config.sm2_pem.as_deref()
        } else {
            None
        };
        let legacy = if let Some(pem) = pem {
            Some(
                setjoin_authz::profile_jwt::ProfileKeys::from_pem(Some(pem), None)
                    .map_err(str::to_owned)?,
            )
        } else {
            None
        };
        let keys = setjoin_authz::signing_keys::KeySet::load_with_algorithm(
            &app_pool,
            config.secret.as_bytes(),
            config.profile,
            config.selected_ec_algorithm()?,
        )
        .await?;
        let worker_env = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let worker_dsn = config
            .worker_dsn
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(worker_env.as_deref());
        // The legacy pre-auth fallback must never authorize a sign-in log append.
        let explicit_worker = shared_worker.is_some()
            || worker_dsn.is_some_and(|dsn| !dsn.trim().is_empty() && dsn != config.dsn);
        let resolved_worker_dsn =
            worker_dsn.or_else(|| (!config.dsn.is_empty()).then_some(config.dsn.as_str()));
        let has_worker_pool = shared_worker.is_some() || resolved_worker_dsn.is_some();
        let admin_pool = match shared_worker {
            Some(w) => {
                if !config.db_encryption_key.is_empty() || !config.audit_hmac_key.is_empty() {
                    Some(w.with_audit_keys(
                        config.db_encryption_key.clone(),
                        config.audit_hmac_key.clone(),
                    ))
                } else {
                    Some(w)
                }
            }
            None => match resolved_worker_dsn {
                Some(dsn) => {
                    let p = setjoin_pg::AdminWorkerPool::from_dsn(dsn, 8).map_err(|e| e.0)?;
                    if !config.db_encryption_key.is_empty() || !config.audit_hmac_key.is_empty() {
                        Some(p.with_audit_keys(
                            config.db_encryption_key.clone(),
                            config.audit_hmac_key.clone(),
                        ))
                    } else {
                        Some(p)
                    }
                }
                None => None,
            },
        };
        let mut device_resolver = setjoin_authz::device::DeviceResolver::new(
            app_pool.clone(),
            config.secret.as_bytes().to_vec(),
            config.profile,
        );
        if let Some(ref admin) = admin_pool {
            device_resolver = device_resolver.with_worker(admin.clone());
        }
        let app_db = setjoin_pg::AuthDb::app_only(app_pool.clone());
        let auth_db = match &admin_pool {
            Some(admin) => setjoin_pg::AuthDb::from_pools(app_pool.clone(), admin.clone()),
            None => app_db.clone(),
        };
        let ca_signin_worker = admin_pool.as_ref().filter(|_| explicit_worker).cloned();
        let pre_auth_pool = admin_pool;
        // #458: fail closed at boot if `feature.forgot_password` cannot be read.
        let forgot_password = login::enabled(&auth_db, "feature.forgot_password")
            .await
            .map_err(|e| format!("load feature.forgot_password: {}", e.message))?;
        let ad_writeback: Option<Arc<dyn setjoin_directory_sync::ad::AdPasswordWriteback>> =
            if config.ad_sync_enabled {
                Some(Arc::new(setjoin_directory_sync::ad::AdWriteback::new(
                    auth_db.clone(),
                    config.ad_env.clone(),
                )))
            } else {
                None
            };
        let revocations =
            revocations::Revocations::load(config.worker_dsn.as_deref().or(worker_env.as_deref()))
                .await;
        let native_push = if config.vapid_private_key.is_empty() {
            Default::default()
        } else {
            setjoin_identity::push_delivery::Dispatch::from_env()
        };
        let recovery_worker = has_worker_pool.then(|| auth_db.clone());
        // #342: share the single long-lived AuthDb (`app_pool` + `admin_pool`).
        let guest_worker = has_worker_pool.then(|| auth_db.clone());
        match &guest_worker {
            Some(w) => {
                if let Err(e) = setjoin_identity::guest_invite::readiness(w).await {
                    eprintln!("setjoin-auth: guest invite acceptance degraded: {e}");
                }
            }
            None => eprintln!("setjoin-auth: guest invite acceptance degraded: no worker DSN"),
        }
        let geo = load_geoip(&config.geoip_path);
        let oidc_key = if config.oidc_enabled {
            let (private, public) = (
                config.oidc_private_key.clone(),
                config.oidc_public_key.clone(),
            );
            Some(
                tokio::task::spawn_blocking(move || {
                    setjoin_identity::oidc::SigningKey::load(&private, &public)
                })
                .await
                .map_err(|_| "OIDC key task failed")??,
            )
        } else {
            None
        };
        let saml = if config.saml_enabled
            && !config.saml_cert_file.is_empty()
            && !config.saml_key_file.is_empty()
        {
            match boxed(|| {
                setjoin_identity::saml::Registry::load(
                    auth_db.clone(),
                    &config.saml_cert_file,
                    &config.saml_key_file,
                    &config.db_encryption_key,
                    http.clone(),
                )
            })
            .await
            {
                Ok(registry) => Some(registry),
                Err(error) => {
                    eprintln!("SAML registrations failed closed: {error}");
                    None
                }
            }
        } else {
            None
        };
        let rp = if config.oidc_rp_enabled {
            Some(
                boxed(|| {
                    setjoin_identity::rp::Registry::load(
                        auth_db.clone(),
                        config.secret.as_bytes(),
                        http,
                    )
                })
                .await,
            )
        } else {
            None
        };
        let keys_arc = Arc::new(keys);
        let (policy_stop, pr_stop_rx) = tokio::sync::watch::channel(false);
        let (policy_runtime, ca_engine) = match &pre_auth_pool {
            Some(admin) => {
                let mut pr_cfg = setjoin_authz::policy_runtime::PolicyRuntimeConfig::new(
                    &config.dsn,
                    config.worker_dsn.as_deref().unwrap_or(""),
                    &config.issuer,
                )
                .with_direct_dsn(&config.direct_dsn)
                .with_managed_auth_chain(false)
                .with_device_secret(config.secret.as_bytes().to_vec(), config.profile);
                if let Some(ref geo_db) = geo {
                    pr_cfg = pr_cfg.with_geo(geo_db.clone());
                }
                let runtime = setjoin_authz::policy_runtime::PolicyRuntime::build_with_pools(
                    pr_cfg,
                    app_pool.clone(),
                    admin.clone(),
                    Arc::new(AuthKeySource {
                        keys: Arc::clone(&keys_arc),
                        profile: legacy.clone(),
                    }),
                    hub,
                    pr_stop_rx,
                )
                .await?;
                let engine = runtime.engine().clone();
                (Some(Arc::new(runtime)), engine)
            }
            None => {
                let engine = Arc::new(setjoin_authz::policy::eval::Engine::new(app_pool.clone()));
                engine.initialize().await;
                (None, engine)
            }
        };
        let agent_algorithm = keys_arc.active_algorithm();
        let server = Self {
            saml,
            rp,
            oidc_cipher: if config.oidc_enabled {
                Some(setjoin_identity::oidc::CodeCipher::new(
                    config.secret.as_bytes(),
                )?)
            } else {
                None
            },
            oidc_key,
            webauthn: setjoin_identity::webauthn::RelyingParty::new(
                config.secret.as_bytes(),
                &config.webauthn_rp_id,
                &config.webauthn_rp_name,
                &config.webauthn_rp_origin,
            )
            .ok(),
            internal_key: std::sync::RwLock::new(config.internal_api_key.clone()),
            revocations,
            dpop_replay: Default::default(),
            forgot_password,
            recovery_ip: Default::default(),
            recovery_worker,
            guest_worker,
            geo,
            push_ip: Default::default(),
            native_push,
            gate: None,
            local_http_gate: None,
            ca_engine,
            captcha_used: Default::default(),
            boot_posture: None,
            ad_writeback,
            app_pool,
            auth_db,
            app_db,
            pre_auth_pool,
            ca_signin_worker,
            policy_runtime,
            _policy_stop: Some(policy_stop),
            device_resolver,
            keys: Some(keys_arc),
            legacy,
            config,
            unified,
        };
        eprintln!(
            "setjoin-auth: JWT signing algorithm={}, agent signing algorithm={}",
            server.signing_alg(),
            agent_algorithm.as_str()
        );
        Ok(server)
    }
    /// Embedding/test seam (#342): replace the guest-invite worker executor; the
    /// configured audit keys are applied. Grants no identity authority.
    pub fn with_guest_worker(mut self, worker: setjoin_pg::AdminWorkerPool) -> Self {
        let w = if !self.config.db_encryption_key.is_empty()
            || !self.config.audit_hmac_key.is_empty()
        {
            worker.with_audit_keys(
                self.config.db_encryption_key.clone(),
                self.config.audit_hmac_key.clone(),
            )
        } else {
            worker
        };
        self.guest_worker = Some(setjoin_pg::AuthDb::from_pools(self.app_pool.clone(), w));
        self
    }
    /// Attach the shared threat gate (#349). main.rs passes the gate that the
    /// feature/CA watchers keep fresh.
    pub fn with_gate(mut self, gate: Arc<setjoin_threat::Gate>) -> Self {
        self.gate = Some(gate);
        self
    }
    /// Attach startup RLS/PG-version posture (#545). Defaults to `None` so
    /// existing unit/oracle harnesses remain untouched.
    pub fn with_boot_posture(
        mut self,
        boot_posture: Arc<setjoin_pg::rls_preflight::BootPosture>,
    ) -> Self {
        self.boot_posture = Some(boot_posture);
        self
    }
    /// Attach or override the AD password write-back connector (#301).
    pub fn with_ad_writeback(
        mut self,
        ad_writeback: Arc<dyn setjoin_directory_sync::ad::AdPasswordWriteback>,
    ) -> Self {
        self.ad_writeback = Some(ad_writeback);
        self
    }
    /// Embedding/test seam (#349): build and attach a gate from this server's
    /// threat configuration, with its request and worker pools on `dsn` and GeoIP
    /// from `geoip_path`. Grants no identity authority.
    pub async fn with_threat_gate(self, dsn: &str) -> Result<Self, Error> {
        self.with_threat_gate_dsns(dsn, dsn).await
    }
    /// [`Self::with_threat_gate`] with separate request and worker DSNs.
    pub async fn with_threat_gate_dsns(
        self,
        request_dsn: &str,
        worker_dsn: &str,
    ) -> Result<Self, Error> {
        let gate = self.load_threat_gate(request_dsn, worker_dsn).await?;
        Ok(self.with_gate(gate))
    }

    /// Keep the server's own CA engine and listeners while enforcing HTTP admission.
    /// An installed shared gate always takes precedence.
    pub async fn with_local_http_threat_gate_dsns(
        mut self,
        request_dsn: &str,
        worker_dsn: &str,
    ) -> Result<Self, Error> {
        self.local_http_gate = Some(self.load_threat_gate(request_dsn, worker_dsn).await?);
        Ok(self)
    }

    async fn load_threat_gate(
        &self,
        request_dsn: &str,
        worker_dsn: &str,
    ) -> Result<Arc<setjoin_threat::Gate>, Error> {
        let request = setjoin_pg::AppPool::from_dsn(request_dsn, 4).map_err(|e| e.0)?;
        let worker = setjoin_threat::WorkerPools::from_dsn(worker_dsn)?;
        let geo = if self.config.geoip_path.is_empty() {
            None
        } else {
            let bytes = std::fs::read(&self.config.geoip_path)?;
            Some(setjoin_authz::geoip::CountryDb::from_bytes(
                bytes, false, "",
            )?)
        };
        boxed_local(|| setjoin_threat::Gate::load(request, worker, self.config.threat.clone(), geo))
            .await
    }
    /// Embed a native provider transport without granting it identity authority.
    pub fn with_native_push(
        mut self,
        transport: impl setjoin_identity::push_delivery::NativeDelivery + 'static,
    ) -> Self {
        self.native_push = setjoin_identity::push_delivery::Dispatch::with_transport(transport);
        self
    }
    fn failure(status: u16, detail: &str, path: &str) -> Response<Body> {
        finish_response(
            Response::builder()
                .status(status)
                .header("content-type", "application/problem+json")
                .header("cache-control", "no-store"),
            body(problem::Problem::new(status, detail).instance(path).body()),
        )
    }
    fn json(status: u16, v: Value) -> Response<Body> {
        let text = setjoin_http_wire::json_line(&v);
        finish_response(
            Response::builder()
                .status(status)
                .header("content-type", "application/json"),
            body(text),
        )
    }
    fn wire_json(status: u16, text: String) -> Response<Body> {
        finish_response(
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .header("cache-control", "no-store"),
            body(text),
        )
    }
    fn client_ip(&self, req: &Request<Body>) -> std::net::IpAddr {
        if let Some(meta) = req
            .extensions()
            .get::<setjoin_authz::auth_authority::AuthRequestMeta>()
        {
            return meta.client_ip;
        }
        let peer = req.extensions().get::<ConnectionMeta>().map_or(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            |m| {
                // A dual-stack listener reports an IPv4 proxy as ::ffff:a.b.c.d; Go's
                // RemoteAddr prints the IPv4 form, so match on the canonical address.
                m.peer.ip().to_canonical()
            },
        );
        let trusted = if self.config.client_proxy == peer.to_string() {
            setjoin_authz::clientip::TrustedProxies::parse(&peer.to_string()).unwrap_or_default()
        } else {
            Default::default()
        };
        setjoin_authz::clientip::resolve(peer, req.headers(), &trusted).client_ip
    }
    fn mux_reply(req: &Request<Body>, allow: Option<&'static str>) -> Response<Body> {
        let text = if allow.is_some() {
            "Method Not Allowed\n"
        } else {
            "404 page not found\n"
        };
        let mut reply = Response::builder()
            .status(if allow.is_some() { 405 } else { 404 })
            .header("content-type", "text/plain; charset=utf-8")
            .header("x-content-type-options", "nosniff");
        if let Some(allow) = allow {
            reply = reply.header("allow", allow);
        }
        if req.method() == Method::HEAD {
            reply = reply.header("content-length", text.len());
        }
        finish_response(
            reply,
            body(if req.method() == Method::HEAD {
                ""
            } else {
                text
            }),
        )
    }
    fn mux_fallback(&self, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path();
        let allow = match path {
            "/api/v1/version"
            | "/.well-known/setjoin"
            | "/.well-known/jwks.json"
            | "/.well-known/oauth-authorization-server"
            | "/health"
            | "/ready"
            | "/auth/me"
            | "/auth/session/token"
            | "/auth/identity-links"
            | "/terms/pending" => Some("GET, HEAD"),
            "/auth/password-policy" => Some("GET"),
            "/auth/login"
            | "/auth/refresh"
            | "/auth/logout"
            | "/auth/mfa/reauth"
            | "/auth/mfa/possession/totp"
            | "/auth/mfa/possession/webauthn/begin"
            | "/auth/mfa/possession/webauthn/finish"
            | "/auth/mfa/push/send"
            | "/auth/mfa/approve"
            | "/auth/device/register"
            | "/device/register"
            | "/terms/accept"
            | "/auth/introspect"
            | "/auth/revoke" => Some("POST"),
            "/auth/forgot-password/begin"
            | "/auth/forgot-password/verify"
            | "/auth/forgot-password/reset"
                if self.forgot_password =>
            {
                Some("POST")
            }
            _ if !self.config.internal_api_key.is_empty()
                && setjoin_boot::INTERNAL_ONLY_AUTH_PATHS.contains(&path) =>
            {
                Some("POST")
            }
            "/auth/password" => Some("PUT"),
            _ if path
                .strip_prefix("/auth/admin/users/")
                .and_then(|s| s.strip_suffix("/impersonate"))
                .is_some_and(|s| !s.is_empty() && !s.contains('/')) =>
            {
                Some("POST")
            }
            _ if path
                .strip_prefix("/auth/identity-links/")
                .is_some_and(|s| !s.is_empty() && !s.contains('/')) =>
            {
                Some("DELETE")
            }
            _ => None,
        };
        Self::mux_reply(&req, allow)
    }
    pub async fn handle(&self, mut req: Request<Body>) -> Response<Body> {
        let origin = self.client_origin(&req);
        req.extensions_mut().insert(origin);
        boxed(|| self.prepare_access(&mut req)).await;
        let head = req.method() == Method::HEAD;
        let mut reply = boxed(|| self.handle_inner(req)).await;
        if head && !reply.body().is_end_stream() {
            set_content_length_head(&mut reply);
        }
        reply
    }
    async fn guarded_login(&self, req: Request<Body>, flow: LoginFlow) -> Response<Body> {
        let route = match flow {
            LoginFlow::SamlAcs => http_threat::Route::SamlAcs,
            _ => http_threat::Route::Anonymous,
        };
        let staged = match self.threat_stage(req, route).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = match flow {
            LoginFlow::WebauthnBegin => {
                Self::threat_unproven(boxed(|| self.webauthn_login_begin(req)).await)
            }
            LoginFlow::WebauthnFinish => boxed(|| self.webauthn_login_finish(req)).await,
            LoginFlow::SamlAcs => boxed(|| self.saml_request(req)).await,
            LoginFlow::RpCallback => boxed(|| self.rp_callback(req)).await,
        };
        let reply = if matches!(flow, LoginFlow::SamlAcs | LoginFlow::RpCallback)
            && reply.status() == 303
        {
            Self::threat_redirect(reply)
        } else {
            reply
        };
        self.threat_tail(admitted, reply).await
    }

    async fn handle_inner(&self, req: Request<Body>) -> Response<Body> {
        if req.uri().path() == "/auth/identity-links"
            && matches!(req.method(), &Method::GET | &Method::HEAD)
        {
            return boxed(|| self.saml_links(req)).await;
        }
        if req.uri().path().starts_with("/auth/identity-links/") && req.method() == Method::DELETE {
            return boxed(|| self.identity_unlink(req)).await;
        }
        if let Some(path) = req.uri().path().strip_prefix("/auth/saml/") {
            if req.method() == Method::POST
                && path
                    .strip_suffix("/acs")
                    .is_some_and(|id| !id.contains('/'))
            {
                return boxed(|| self.guarded_login(req, LoginFlow::SamlAcs)).await;
            }
            return boxed(|| self.saml_request(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/oidc/link" {
            return boxed(|| self.rp_link(req)).await;
        }
        if req.method() == Method::GET && req.uri().path() == "/auth/oidc/link/complete" {
            return boxed(|| self.rp_link_complete(req)).await;
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/auth/oidc/providers"
        {
            return self.rp_providers(req);
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/auth/oidc/login"
        {
            return self.rp_login(req);
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/auth/oidc/callback"
        {
            return boxed(|| self.guarded_login(req, LoginFlow::RpCallback)).await;
        }
        if req.uri().path() == "/oauth" && self.config.oidc_enabled {
            return self.oidc_bare_oauth(&req);
        }
        if req.uri().path().starts_with("/authorize/") && req.uri().path() != "/authorize/callback"
        {
            return Self::not_found();
        }
        if req.uri().path().starts_with("/oauth/")
            || matches!(req.uri().path(), "/userinfo" | "/revoke" | "/end_session")
        {
            return boxed(|| self.oidc_oauth(req)).await;
        }
        if req.uri().path() == "/authorize/callback" {
            return boxed(|| self.oidc_callback(req)).await;
        }
        if req.uri().path() == "/auth/oidc/op/complete" {
            return boxed(|| self.oidc_complete(req)).await;
        }
        if req.uri().path().starts_with("/auth/oidc/") {
            return Self::rp_namespace(req);
        }
        if req.uri().path() == "/authorize" {
            return boxed(|| self.oidc_authorize(req)).await;
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/.well-known/oauth-authorization-server"
        {
            let text = setjoin_identity::oidc::metadata(&self.config.oidc_hostname);
            let mut reply = Self::wire_json(200, text.clone());
            if req.method() == Method::HEAD {
                reply
                    .headers_mut()
                    .insert("content-length", text.len().into());
                *reply.body_mut() = body("");
            }
            return reply;
        }
        if req.uri().path() == "/keys" {
            return match &self.oidc_key {
                Some(key) => self.oidc_cors(
                    &req,
                    finish_response(
                        Response::builder().header("content-type", "application/json"),
                        body(key.jwks()),
                    ),
                ),
                None => Self::not_found(),
            };
        }
        if req.uri().path() == "/.well-known/openid-configuration" {
            return if let Some(key) = &self.oidc_key {
                // #306: serve the canonical discovery document for GET, HEAD, and POST
                // instead of advertising unsupported implicit/jwt-bearer/device capabilities.
                let text = key.discovery(&self.config.oidc_hostname);
                let mut reply = Response::builder()
                    .header("content-type", "application/json")
                    .header("vary", "Origin");
                if req.method() == Method::HEAD {
                    reply = reply.header("content-length", text.len());
                }
                self.oidc_cors(
                    &req,
                    finish_response(
                        reply,
                        body(if req.method() == Method::HEAD {
                            String::new()
                        } else {
                            text
                        }),
                    ),
                )
            } else {
                Self::not_found()
            };
        }
        if req.uri().path().starts_with("/.well-known/")
            && (!matches!(
                req.uri().path(),
                "/.well-known/setjoin"
                    | "/.well-known/jwks.json"
                    | "/.well-known/oauth-authorization-server"
            ) || (self.config.oidc_enabled && req.method() == Method::OPTIONS))
        {
            let reply = Self::mux_reply(&req, None);
            return if self.config.oidc_enabled {
                self.oidc_cors(&req, reply)
            } else {
                reply
            };
        }
        if req.method() == Method::POST
            && req.uri().path() == "/auth/mfa/possession/webauthn/finish"
        {
            return boxed(|| self.possession_webauthn_finish(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/mfa/possession/webauthn/begin"
        {
            return boxed(|| self.possession_webauthn_begin(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/forgot-password/verify" {
            return boxed(|| self.recovery_verify(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/forgot-password/begin" {
            return boxed(|| self.recovery_begin(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/mfa/push/send" {
            return boxed(|| self.push_send(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/mfa/approve" {
            return boxed(|| self.push_approve(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/push/status" {
            return boxed(|| self.push_status(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/push/verify" {
            return boxed(|| self.push_verify(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/backup-codes/verify" {
            return boxed(|| self.backup_verify(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/backup-codes/generate" {
            return boxed(|| self.generate_backups(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/mfa/possession/totp" {
            return boxed(|| self.possession_totp(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/mfa/reauth" {
            return boxed(|| self.password_grant(req)).await;
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/auth/push/vapid-key"
        {
            let mut reply =
                match setjoin_identity::push::vapid_public_key(&self.config.vapid_private_key) {
                    Some(key) => {
                        Self::wire_json(200, format!("{{\"vapid_public_key\":\"{key}\"}}\n"))
                    }
                    None => Self::push_named_problem(
                        404,
                        "push not configured",
                        "not-found",
                        req.uri().path(),
                    ),
                };
            if req.method() == Method::HEAD {
                set_content_length_head(&mut reply);
            }
            return reply;
        }
        if self.config.internal_api_key.is_empty()
            && setjoin_boot::INTERNAL_ONLY_AUTH_PATHS.contains(&req.uri().path())
        {
            return Self::mux_reply(&req, None);
        }
        if req.uri().path().starts_with("/auth/push/")
            || req.uri().path().starts_with("/auth/backup-codes/")
        {
            return Self::mfa_namespace(req);
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/device/register" {
            return boxed(|| self.webpush(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/device/register" {
            return boxed(|| self.bootstrap(req)).await;
        }
        if matches!(req.uri().path(), "/device/policy" | "/device/checkin") {
            return boxed(|| self.device_trust(req)).await;
        }
        if req.method() == Method::POST {
            if let Some(target) = req
                .uri()
                .path()
                .strip_prefix("/auth/admin/users/")
                .and_then(|s| s.strip_suffix("/impersonate"))
                .filter(|s| !s.contains('/'))
            {
                let target = target.to_owned();
                return boxed(|| self.impersonate(req, target)).await;
            }
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/introspect" {
            return boxed(|| self.introspect(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/revoke" {
            return boxed(|| self.revoke(req)).await;
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/terms/pending"
        {
            return boxed(|| self.pending(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/terms/accept" {
            return boxed(|| self.accept(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/scim/disable" {
            return boxed(|| self.scim_disable(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/agent/token" {
            return boxed(|| self.agent_token_mint(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/admin/reload" {
            return boxed(|| self.reload_http(req)).await;
        }
        if req.method() == Method::DELETE {
            if let Some(id) = req
                .uri()
                .path()
                .strip_prefix("/auth/webauthn/credential/")
                .filter(|s| !s.is_empty() && !s.contains('/'))
            {
                let id = id.to_owned();
                return boxed(|| self.webauthn_revoke(req, id)).await;
            }
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/webauthn/register/finish" {
            let req = match boxed(|| self.webauthn_ingress(req)).await {
                Ok(r) => r,
                Err(r) => return r,
            };
            return boxed(|| self.webauthn_register_finish(req)).await;
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/auth/webauthn/register/begin"
        {
            return boxed(|| self.webauthn_register_begin(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/webauthn/login/finish" {
            return boxed(|| self.guarded_login(req, LoginFlow::WebauthnFinish)).await;
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/auth/webauthn/login/begin"
        {
            return boxed(|| self.guarded_login(req, LoginFlow::WebauthnBegin)).await;
        }
        if req.method() == Method::PUT {
            if let Some(id) = req
                .uri()
                .path()
                .strip_prefix("/auth/webauthn/credential/")
                .and_then(|s| s.strip_suffix("/name"))
                .filter(|s| !s.is_empty() && !s.contains('/'))
            {
                let id = id.to_owned();
                return boxed(|| self.webauthn_name(req, id)).await;
            }
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/auth/webauthn/credentials"
        {
            return boxed(|| self.webauthn_list(req)).await;
        }
        if req.uri().path().starts_with("/auth/webauthn/") {
            return Self::webauthn_mux(req);
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/totp/enroll/confirm" {
            return boxed(|| self.totp_bootstrap_confirm(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/totp/verify" {
            return boxed(|| self.totp_verify(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/totp/enroll/setup" {
            return boxed(|| self.totp_bootstrap_setup(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/totp/confirm" {
            return boxed(|| self.totp_confirm(req)).await;
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && req.uri().path() == "/auth/totp/setup"
        {
            return boxed(|| self.totp_setup(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/totp/remove/begin" {
            return boxed(|| self.totp_begin(req)).await;
        }
        if req.method() == Method::POST && req.uri().path() == "/auth/totp/remove" {
            return boxed(|| self.totp_remove(req)).await;
        }
        if req.uri().path().starts_with("/auth/totp/") {
            let allow = match req.uri().path() {
                "/auth/totp/setup" => Some("GET, HEAD"),
                "/auth/totp/confirm"
                | "/auth/totp/verify"
                | "/auth/totp/enroll/setup"
                | "/auth/totp/enroll/confirm"
                | "/auth/totp/remove/begin"
                | "/auth/totp/remove" => Some("POST"),
                _ => None,
            };
            return Self::mux_reply(&req, allow);
        }
        if req.uri().path() == "/auth/guest-invite/accept" {
            return boxed(|| self.guest_invite(req)).await;
        }
        let head = req.method() == Method::HEAD;
        let path = req.uri().path().to_owned();
        if matches!(req.method(), &Method::GET | &Method::HEAD)
            && matches!(path.as_str(), "/auth/me" | "/auth/session/token")
        {
            return boxed(|| self.session_route(req)).await;
        }
        // Frozen gateway alias is forwarded unchanged to an unregistered Go path.
        if req.method() == Method::POST && path == "/auth/change-password" {
            return Self::not_found();
        }
        if req.method() == Method::POST && path == "/auth/forgot-password/reset" {
            return boxed(|| self.reset_password(req)).await;
        }
        if req.method() == Method::POST && path == "/auth/refresh" {
            return boxed(|| self.refresh(req)).await;
        }
        if req.method() == Method::PUT && path == "/auth/password" {
            return boxed(|| self.session_route(req)).await;
        }
        if req.method() == Method::POST && path == "/auth/logout" {
            return boxed(|| self.session_route(req)).await;
        }
        if req.method() == Method::POST && path == "/auth/login" {
            return boxed(|| self.login(req)).await;
        }
        if matches!(req.method(), &Method::GET | &Method::HEAD) {
            let mut response = match path.as_str() {
                "/api/v1/version" => {
                    let host = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("localhost");
                    match setjoin_identity::issuance::version(
                        &self.auth_db,
                        req.uri().query().unwrap_or(""),
                        host,
                    )
                    .await
                    {
                        Ok(body) => Self::wire_json(200, body),
                        Err(_) => Self::failure(500, "version check failed", &path),
                    }
                }
                "/.well-known/setjoin" => {
                    let host = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("localhost");
                    let mut r = Self::json(
                        200,
                        json!({"version":"2.5.0","jmap_session":format!("https://{host}/jmap/session"),"client_version":format!("https://{host}/api/v1/version"),"clients_base":format!("https://{host}/clients")}),
                    );
                    r.headers_mut().insert(
                        "cache-control",
                        hyper::header::HeaderValue::from_static("no-store"),
                    );
                    r
                }
                "/.well-known/jwks.json" => match &self.keys {
                    Some(keys) => finish_response(
                        Response::builder()
                            .header("content-type", "application/json")
                            .header("cache-control", "public, max-age=300"),
                        body(keys.jwks_json()),
                    ),
                    None => Self::failure(503, "signing keys unavailable", &path),
                },
                "/auth/password-policy" if head => {
                    let mut reply = Self::failure(405, "Method not allowed", &path);
                    set_header(reply.headers_mut(), "allow", "GET");
                    reply
                }
                "/auth/password-policy" => {
                    match setjoin_identity::password_policy(&self.auth_db).await {
                        Ok(p) => {
                            let mut r = Self::json(200, p);
                            r.headers_mut().insert(
                                "cache-control",
                                hyper::header::HeaderValue::from_static("no-store"),
                            );
                            r
                        }
                        Err(_) => Self::failure(
                            500,
                            "An internal error occurred. Please try again.",
                            &path,
                        ),
                    }
                }
                "/health" => {
                    let overall = self
                        .boot_posture
                        .as_deref()
                        .map_or("ok", |p| p.public_status());
                    let status = if overall == "error" { 503 } else { 200 };
                    finish_response(
                        Response::builder()
                            .status(status)
                            .header("content-type", "application/json"),
                        body(format!(r#"{{"status":"{overall}"}}"#)),
                    )
                }
                "/ready" => match self
                    .app_pool
                    .run_public_read_pipelined("SELECT 1", &[])
                    .await
                {
                    Ok(_) => Response::new(body("")),
                    Err(_) => finish_response(
                        Response::builder()
                            .status(503)
                            .header("content-type", "text/plain; charset=utf-8")
                            .header("x-content-type-options", "nosniff"),
                        body("not ready\n"),
                    ),
                },
                _ => return self.mux_fallback(req),
            };
            if head {
                if let Some(length) = response.body().size_hint().exact().filter(|n| *n > 0) {
                    set_header(
                        response.headers_mut(),
                        "content-length",
                        &length.to_string(),
                    );
                }
                *response.body_mut() = body("");
            }
            return response;
        }
        self.mux_fallback(req)
    }
    fn not_found() -> Response<Body> {
        finish_response(
            Response::builder()
                .status(404)
                .header("content-type", "text/plain; charset=utf-8")
                .header("x-content-type-options", "nosniff"),
            body("404 page not found\n"),
        )
    }
    fn json_no_store(status: u16, value: Value) -> Response<Body> {
        let mut r = Self::json(status, value);
        r.headers_mut().insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("no-store"),
        );
        r
    }
    async fn reset_password(&self, req: Request<Body>) -> Response<Body> {
        // Go registers the route only when feature.forgot_password is on at boot:
        // an unregistered pattern is the mux 404, outside the middleware.
        if !self.forgot_password {
            return Self::not_found();
        }
        let staged = match self.threat_stage(req, http_threat::Route::Reset).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.reset_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    /// Go threat.Middleware(CSRF(ForgotPasswordReset)), inner handler.
    async fn reset_admitted(&self, req: Request<Body>) -> Response<Body> {
        let (headers, scheme) = Self::csrf_context(&req);
        if !setjoin_authz::csrf::allows(&headers, scheme) {
            return csrf_forbidden();
        }
        let raw = match Limited::new(req.into_body(), body_cap()).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::json_no_store(400, json!({"error":"invalid JSON"})),
        };
        let input = match ingress::fields(&raw, &["email", "reset_token", "new_password"]) {
            Ok(v) => v,
            Err(_) => return Self::json_no_store(400, json!({"error":"invalid JSON"})),
        };
        let email = input.get("email").map_or("", String::as_str);
        let token = input.get("reset_token").map_or("", String::as_str);
        let password = input.get("new_password").map_or("", String::as_str);
        if email.is_empty() || token.is_empty() || password.is_empty() {
            return Self::json_no_store(
                400,
                json!({"error":"email, reset_token, and new_password are required"}),
            );
        }
        let Some(proof) = setjoin_identity::session::Session::verify(
            token,
            self.keys.as_deref(),
            self.legacy.as_ref(),
            &self.config.issuer,
        )
        .filter(|s| {
            s.text("typ") == "password_reset"
                && setjoin_authz::address::equal_fold(s.text("email"), email)
        }) else {
            return Self::json_no_store(401, json!({"error":"invalid or expired reset token"}));
        };
        let op = uuid::Uuid::new_v4();
        match setjoin_identity::password::reset(
            &self.auth_db,
            &proof,
            password,
            self.config.profile,
            setjoin_contracts::ids::OperationId(*op.as_bytes()),
        )
        .await
        {
            Ok(()) => Self::json_no_store(
                200,
                json!({"message":"Password has been reset. You may now sign in with your new password."}),
            ),
            Err(setjoin_identity::password::Failure::Reply(status, detail)) => {
                Self::json_no_store(status, json!({"error":detail}))
            }
            Err(setjoin_identity::password::Failure::Unknown(_)) => {
                Self::json_no_store(500, json!({"error":"internal error"}))
            }
        }
    }
    async fn refresh(&self, req: Request<Body>) -> Response<Body> {
        let staged = match self.threat_stage(req, http_threat::Route::Refresh).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.refresh_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    /// Go CSRF(Refresh) inside threat admission. No stamp: the tail keys
    /// the verified token's identity (divergence refresh-username-verified-token).
    async fn refresh_admitted(&self, req: Request<Body>) -> Response<Body> {
        use setjoin_pg::CommandOutcome;
        use sha2::{Digest, Sha256};
        let path = req.uri().path().to_owned();
        let (headers, scheme) = Self::csrf_context(&req);
        if !setjoin_authz::csrf::allows(&headers, scheme) {
            return csrf_forbidden();
        }
        let raw = match Limited::new(req.into_body(), body_cap()).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let token = match ingress::refresh_token(&raw) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let Some(session) = setjoin_identity::session::Session::verify(
            &token,
            self.keys.as_deref(),
            self.legacy.as_ref(),
            &self.config.issuer,
        )
        .filter(|s| s.text("typ") == "refresh") else {
            return Self::failure(401, "invalid or revoked refresh token", &path);
        };
        let hash = Sha256::digest(token.as_bytes()).to_vec();
        let operation = uuid::Uuid::new_v4();
        let op = setjoin_contracts::ids::OperationId(*operation.as_bytes());
        // #454 (owner Q1, Codex r1): the reducer's first call decides authority, revocation and
        // reuse (its revoke side effect included) and rotates nothing. Only a request it would
        // mint reads the risk claim, once across retries, before anything is signed or rotated.
        // A failed read (flag lookup included) is retryable: 503 + Retry-After, never 401.
        let mut risk: Option<Option<Value>> = None;
        for _ in 0..8 {
            let context = match session
                .refresh(
                    &self.auth_db,
                    &hash,
                    None,
                    None,
                    self.config.refresh_seconds,
                    &operation.to_string(),
                    op,
                )
                .await
            {
                CommandOutcome::Committed(c) if c["status"] == "mint" => c,
                _ => return Self::failure(401, "invalid or revoked refresh token", &path),
            };
            if risk.is_none() {
                match session.risk(&self.auth_db).await {
                    Ok(read) => risk = Some(read),
                    Err(_) => {
                        let mut r = Self::failure(
                            503,
                            "Token refresh temporarily unavailable. Please try again.",
                            &path,
                        );
                        r.headers_mut()
                            .insert("retry-after", hyper::header::HeaderValue::from_static("5"));
                        return r;
                    }
                }
            }
            let Ok((now, access_exp, refresh_exp)) = self.config.session_times() else {
                return Self::failure(500, "token issue failed", &path);
            };
            let family = context["family"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            let mut claims = json!({"uid":session.user(),"email":context["email"],"typ":"refresh","fam":family,"iss":self.config.issuer,"sub":session.user().to_string(),"aud":["mailserver-gateway"],"nbf":now,"iat":now,"exp":refresh_exp});
            let Some(auth_time) = Self::refresh_auth_time(session.claims()) else {
                return Self::failure(401, "invalid or revoked refresh token", &path);
            };
            claims["auth_time"] = json!(auth_time);
            for key in ["cnf", "device", "sif"] {
                if let Some(value) = session.claims().get(key).filter(|v| !v.is_null()) {
                    claims[key] = value.clone();
                }
            }
            let Ok(refresh_jti) = login::random_jti() else {
                return Self::failure(500, "token issue failed", &path);
            };
            claims["jti"] = json!(refresh_jti);
            let refresh = match self.sign_rotated_token(&claims, &path) {
                Ok(t) => t,
                Err(reply) => return reply,
            };
            let new_hash = Sha256::digest(refresh.as_bytes()).to_vec();
            claims["jti"] = json!(Self::access_jti(&new_hash));
            claims["typ"] = json!("access");
            claims["exp"] = json!(access_exp);
            if context["admin"] == true {
                claims["admin"] = json!(true);
            }
            if context["guest"] == true {
                claims["acct"] = json!("guest");
            }
            if let Some(Some(risk)) = &risk {
                claims["risk"] = risk.clone();
            }
            let access = match self.sign_rotated_token(&claims, &path) {
                Ok(t) => t,
                Err(reply) => return reply,
            };
            match session
                .refresh(
                    &self.auth_db,
                    &hash,
                    Some(&context),
                    Some(&new_hash),
                    self.config.refresh_seconds,
                    &family,
                    op,
                )
                .await
            {
                CommandOutcome::Committed(c) if c["status"] == "retry" => continue,
                CommandOutcome::Committed(c) if c["status"] == "mint" => {
                    return Self::json(
                        200,
                        json!({"access_token":access,"refresh_token":refresh,"expires_in":self.config.access_seconds}),
                    );
                }
                _ => return Self::failure(401, "invalid or revoked refresh token", &path),
            }
        }
        Self::failure(401, "invalid or revoked refresh token", &path)
    }
    fn sign_rotated_token(&self, claims: &Value, path: &str) -> Result<String, Response<Body>> {
        self.sign(claims)
            .map_err(|_| Self::failure(500, "token issue failed", path))
    }
    fn refresh_auth_time(claims: &serde_json::Map<String, Value>) -> Option<i64> {
        // Pin the original iat fallback before rotation advances iat for both tokens.
        claims
            .get("auth_time")
            .filter(|v| !v.is_null())
            .or_else(|| claims.get("iat"))?
            .as_i64()
            .filter(|&time| time > 0)
    }
    fn presented_access_token(headers: &hyper::HeaderMap) -> Option<String> {
        if let Some(token) = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .filter(|s| !s.is_empty())
        {
            return Some(token.to_owned());
        }
        for header in headers
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
        {
            for part in header.split(';') {
                // Go accepts a bare cookie name as an empty value. The first
                // valid access cookie wins, including an empty one.
                if part.trim() == "access_token" {
                    return None;
                }
                let part = part.trim();
                let Some((name, raw_value)) = part.split_once('=') else {
                    continue;
                };
                if name.trim() != "access_token" {
                    continue;
                }
                let Ok(mut cookie) = cookie::Cookie::parse(part) else {
                    continue;
                };
                // net/http trims the name and whole field, preserving value whitespace.
                cookie.set_value(raw_value);
                let value = cookie.value_trimmed();
                if cookie.name() != "access_token"
                    || !value
                        .bytes()
                        .all(|b| (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b';' | b'\\'))
                {
                    continue;
                }
                return (!value.is_empty()).then(|| value.to_owned());
            }
        }
        None
    }
    async fn session_route(&self, req: Request<Body>) -> Response<Body> {
        let recovery = req.uri().path() == "/auth/session/token";
        let presented = Self::presented_access_token(req.headers());
        let unauthorized = || {
            let mut r = Self::failure(401, "Unauthorized", "");
            if !recovery {
                r.headers_mut().insert(
                    "www-authenticate",
                    hyper::header::HeaderValue::from_static("Bearer realm=\"authserver\""),
                );
            }
            r
        };
        let Some(token) = presented.as_deref() else {
            return unauthorized();
        };
        let session = match self.verify_presented_access(&req, token, !recovery) {
            Ok(s) => s,
            Err(dpop::AccessError::Unauthorized) => return unauthorized(),
            Err(dpop::AccessError::WrongType) => {
                return Self::failure(403, "Invalid token type", "")
            }
            Err(dpop::AccessError::TokenBinding) => {
                return if recovery {
                    Self::failure(401, "Unauthorized", "")
                } else {
                    Self::dpop_admission_denied(req.uri().path())
                };
            }
        };
        let path = req.uri().path();
        if req.method() == Method::PUT && path == "/auth/password" {
            let (headers, scheme) = Self::csrf_context(&req);
            if !setjoin_authz::csrf::allows(&headers, scheme) {
                return csrf_forbidden();
            }
            // #301: local credential/history/revocation transaction commits first;
            // when AD write-back is enabled, best-effort post-commit write-back runs
            // for AD-synced users (`sync_source = 'ad'` with non-empty `ad_object_guid`).
            let path = path.to_owned();
            let raw = match Limited::new(req.into_body(), body_cap()).collect().await {
                Ok(b) => b.to_bytes(),
                Err(_) => return Self::failure(400, "invalid JSON", &path),
            };
            let input = match ingress::fields(&raw, &["old_password", "new_password"]) {
                Ok(v) => v,
                Err(_) => return Self::failure(400, "invalid JSON", &path),
            };
            let old = input.get("old_password").map_or("", String::as_str);
            let new = input.get("new_password").map_or("", String::as_str);
            let op = uuid::Uuid::new_v4();
            return match setjoin_identity::password::change(
                &self.auth_db,
                &session,
                old,
                new,
                self.config.profile,
                setjoin_contracts::ids::OperationId(*op.as_bytes()),
            )
            .await
            {
                Ok(()) => {
                    if let Some(ad) = &self.ad_writeback {
                        match setjoin_identity::password::ad_writeback_target(
                            &self.auth_db,
                            &session,
                        )
                        .await
                        {
                            Ok(Some(guid)) => {
                                match tokio::time::timeout(
                                    std::time::Duration::from_secs(30),
                                    ad.change_password(&guid, old, new),
                                )
                                .await
                                {
                                    Ok(Ok(())) => {}
                                    Ok(Err(err)) => {
                                        eprintln!(
                                            "setjoin-auth: AD password write-back failed user_id={}: {err}",
                                            session.user()
                                        );
                                    }
                                    Err(_) => {
                                        eprintln!(
                                            "setjoin-auth: AD password write-back timed out user_id={}",
                                            session.user()
                                        );
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                eprintln!(
                                    "setjoin-auth: AD write-back target lookup failed user_id={}: {}",
                                    session.user(),
                                    err.message
                                );
                            }
                        }
                    }
                    status_no_body(204)
                }
                Err(setjoin_identity::password::Failure::Reply(status, detail)) => {
                    Self::failure(status, &detail, &path)
                }
                Err(setjoin_identity::password::Failure::Unknown(_)) => {
                    Self::failure(500, "internal error", &path)
                }
            };
        }
        if req.method() == Method::POST && path == "/auth/logout" {
            let (headers, scheme) = Self::csrf_context(&req);
            if !setjoin_authz::csrf::allows(&headers, scheme) {
                return csrf_forbidden();
            }
            let op = uuid::Uuid::new_v4();
            let result = session
                .revoke(
                    &self.auth_db,
                    setjoin_contracts::ids::OperationId(*op.as_bytes()),
                )
                .await;
            return match result {
                setjoin_pg::CommandOutcome::Committed(_) => status_no_body(204),
                _ => Self::failure(503, "session revocation failed", path),
            };
        }
        let mut response = if let (true, Some(token)) = (recovery, presented) {
            Self::json(200, json!({"access_token": token}))
        } else {
            match session.me(&self.auth_db).await {
                Ok(v) => Self::json(200, v),
                Err(e) => Self::failure(503, e, path),
            }
        };
        if req.method() == Method::HEAD {
            set_content_length_head(&mut response);
        }
        response
    }
    /// Effective JWT signing algorithm for this auth server (#268).
    pub fn signing_alg(&self) -> &str {
        match (self.config.effective_signing_alg(), &self.keys) {
            ("SM2", _) => "SM2",
            (_, Some(keys)) => keys.active_algorithm().as_str(),
            (configured, None) => configured,
        }
    }

    /// Mint a 15-minute agent access JWT with the active EC key, even in SM2 mode.
    pub(crate) fn mint_agent_access_token(
        &self,
        req: &setjoin_authz::auth_authority::AgentTokenMintRequest,
    ) -> Result<
        setjoin_authz::auth_authority::AgentTokenMintResponse,
        setjoin_authz::auth_authority::AuthAuthorityError,
    > {
        use setjoin_authz::auth_authority::{AgentTokenMintResponse, AuthAuthorityError};

        if req.user_id <= 0
            || req.grant_id.is_empty()
            || req.client_id.is_empty()
            || req.resource.is_empty()
            || req.scopes.is_empty()
            // Each element must survive joining as one RFC 6749 §3.3 scope-token.
            || req.scopes.iter().any(|scope| {
                scope.is_empty()
                    || scope
                        .bytes()
                        .any(|b| !b.is_ascii_graphic() || matches!(b, b'"' | b'\\'))
            })
            || req.jti.is_empty()
        {
            return Err(AuthAuthorityError::Unauthorized(
                "invalid agent access token mint request".into(),
            ));
        }
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| AuthAuthorityError::Unavailable("EC signing keys unavailable".into()))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let ttl_secs: i64 = 900;
        let exp = now + ttl_secs;
        let claims = serde_json::json!({
            "iss": self.config.issuer,
            "sub": req.user_id.to_string(),
            "uid": req.user_id,
            "email": req.email,
            "typ": "agent_access",
            "aud": [req.resource],
            "act": {
                "grant_id": req.grant_id,
                "client_id": req.client_id,
            },
            "scope": req.scopes.join(" "),
            "jti": req.jti,
            "iat": now,
            "nbf": now,
            "exp": exp,
        });
        let access_token = keys
            .sign(&claims.to_string())
            .map_err(AuthAuthorityError::Internal)?;
        Ok(AgentTokenMintResponse {
            access_token,
            expires_in: ttl_secs,
        })
    }
    // Bind the signed access JTI to one refresh generation without exposing
    // the stored token hash. Preserve the 32-hex-character JTI wire format.
    fn access_jti(refresh_hash: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(refresh_hash))[..32].to_owned()
    }

    fn sign_session(
        &self,
        mut access: Value,
        refresh: &Value,
    ) -> Result<(String, String, String), String> {
        use sha2::{Digest, Sha256};
        let refresh = self.sign(refresh)?;
        let jti = Self::access_jti(&Sha256::digest(refresh.as_bytes()));
        access["jti"] = json!(jti);
        Ok((self.sign(&access)?, refresh, jti))
    }

    fn sign(&self, claims: &Value) -> Result<String, String> {
        let text = claims.to_string();
        if self.signing_alg() == "SM2" {
            if let Some(pem) = &self.config.sm2_pem {
                return setjoin_authz::profile_jwt::sign_sm2(pem, &text).map_err(str::to_owned);
            }
            return Err("SM2 signing requested without SM2_PRIVATE_KEY_FILE".into());
        }
        self.keys
            .as_ref()
            .ok_or("signing keys unavailable")?
            .sign(&text)
    }
    fn client_origin(&self, req: &Request<Body>) -> ClientOrigin {
        if let Some(meta) = req
            .extensions()
            .get::<setjoin_authz::auth_authority::AuthRequestMeta>()
        {
            return ClientOrigin {
                scheme: meta.proto,
                forwarded_host: None,
            };
        }
        let mut origin = ClientOrigin::direct(req);
        if req.extensions().get::<ConnectionMeta>().is_some_and(|m| {
            let peer = m.peer.ip().to_canonical();
            self.config.trust_proxy
                || self
                    .config
                    .trusted_proxies
                    .iter()
                    .any(|n| n.contains(&peer))
        }) {
            origin.scheme = dpop::single_header(req, "x-forwarded-proto")
                .and_then(dpop::forwarded_proto_token)
                .unwrap_or(origin.scheme);
            origin.forwarded_host = dpop::single_header(req, "x-forwarded-host")
                .and_then(dpop::sanitized_forwarded_host)
                .and_then(|host| host.parse().ok());
        }
        origin
    }

    // Sibling handlers with no server argument only consume the resolved origin.
    fn csrf_context(req: &Request<Body>) -> (hyper::HeaderMap, &'static str) {
        match req.extensions().get::<ClientOrigin>() {
            Some(origin) => origin.csrf_context(req),
            None => ClientOrigin::direct(req).csrf_context(req),
        }
    }

    fn secure_cookie(&self, req: &Request<Body>, scheme: &str) -> bool {
        self.config.cookie_secure
            || scheme == "https"
            || req
                .extensions()
                .get::<ConnectionMeta>()
                .is_some_and(|m| m.tls)
            || req
                .extensions()
                .get::<setjoin_authz::auth_authority::AuthRequestMeta>()
                .is_some_and(|m| m.tls)
    }

    fn csrf_failure(&self, req: &Request<Body>) -> Option<Response<Body>> {
        if req
            .extensions()
            .get::<setjoin_authz::auth_authority::AuthRequestMeta>()
            .is_some_and(|meta| meta.csrf_verified)
        {
            return None;
        }
        let (headers, scheme) = self.client_origin(req).csrf_context(req);
        (!setjoin_authz::csrf::allows(&headers, scheme)).then(csrf_forbidden)
    }

    async fn resolve_device(
        &self,
        user_id: i64,
        method: &str,
        uri: &str,
        headers: &hyper::HeaderMap,
        body: &[u8],
    ) -> setjoin_authz::device::Binding {
        self.device_resolver
            .resolve_for_user(
                user_id,
                setjoin_authz::device::DeviceRequest {
                    headers,
                    method,
                    uri,
                    body,
                },
            )
            .await
    }
    async fn login(&self, req: Request<Body>) -> Response<Body> {
        // #351/#454: CA & device-trust flags decide natively before admission; a
        // read error fails closed (500) before ThreatGate touches any budget.
        let (ca_enabled, dt_enabled) = match self.ca_flags().await {
            Ok(v) => v,
            Err(()) => return Self::failure(500, "internal error", req.uri().path()),
        };
        let staged = match self.threat_stage(req, http_threat::Route::Login).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.login_admitted(req, ca_enabled, dt_enabled)).await;
        self.threat_tail(admitted, reply).await
    }
    /// Go CSRF(Login): the handler behind threat admission.
    async fn login_admitted(
        &self,
        req: Request<Body>,
        ca_enabled: bool,
        dt_enabled: bool,
    ) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let (csrf_headers, scheme) = Self::csrf_context(&req);
        if !setjoin_authz::csrf::allows(&csrf_headers, scheme) {
            return csrf_forbidden();
        }
        let secure = self.secure_cookie(&req, scheme);
        let ip = self.client_ip(&req).to_string();
        let agent = req
            .headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let (parts, incoming) = req.into_parts();
        let raw = match Limited::new(incoming, 1 << 20).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let input = match ingress::login(&raw) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        if self.config.secret.is_empty() {
            return Self::failure(503, "signing keys unavailable", &path);
        }
        let proof = match login::verify(
            &self.auth_db,
            &input.email,
            &input.password,
            self.config.profile,
        )
        .await
        {
            Ok(Some(p)) => p,
            _ => {
                login::record_failure(&self.auth_db, &input.email, &ip).await;
                return Self::failure(401, "invalid credentials", &path);
            }
        };
        // Go resolves guest CA context even when CA policies are disabled.
        // Lookup failure must precede force-password/MFA token minting (Go auth.go:805-822).
        let is_guest = match login::guest_scope(&self.auth_db, &proof).await {
            Ok(g) => g,
            Err(_) => return Self::failure(503, "conditional access context unavailable", &path),
        };
        let uri = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        let device_binding = self
            .resolve_device(
                proof.user(),
                parts.method.as_str(),
                uri,
                &parts.headers,
                &raw,
            )
            .await;
        let cred_fence = proof.credential_fence();
        let pending_mint = ca::PendingMint {
            user_id: proof.user(),
            email: proof.email(),
            amr: &["pwd"],
            credential_fence: Some(&cred_fence),
            identity_fence: None,
        };
        let ca_policy_id = match boxed(|| {
            self.evaluate_ca(
                ca_enabled,
                self.ca_context(
                    proof.user(),
                    is_guest,
                    &ip,
                    &agent,
                    &device_binding,
                    "password",
                ),
                false,
                Some(&pending_mint),
                &path,
            )
        })
        .await
        {
            Ok(id) => id,
            Err(reply) => return reply,
        };
        let Ok((now, _, _)) = self.config.session_times() else {
            return Self::failure(500, "token issue failed", &path);
        };
        if proof.force_change {
            let claims = login::claims(
                &proof,
                "force_pw_change",
                "",
                "",
                &self.config.issuer,
                now,
                300,
                None,
            );
            return match self.sign(&claims) {
                Ok(token) => Self::threat_no_outcome(Self::json(
                    403,
                    json!({"status":"force_password_change","force_password_change":true,"force_token":token,"reason":"Administrator requires a password change before access is granted."}),
                )),
                Err(_) => Self::failure(500, "token issue failed", &path),
            };
        }
        match login::mfa_policy(&self.auth_db, &proof).await {
            Ok(policy) => {
                if policy["status"] == "enrollment_required" {
                    return Self::threat_challenge(
                        self.totp_login_challenge(&proof, Some(&policy), &path)
                            .await,
                    );
                }
                if proof.push {
                    return Self::threat_challenge(self.push_login_challenge(&proof, &path).await);
                }
                if proof.totp {
                    return Self::threat_challenge(
                        self.totp_login_challenge(&proof, None, &path).await,
                    );
                }
            }
            Err(_) => {
                return Self::failure(
                    503,
                    "MFA policy verification unavailable. Please try again.",
                    &path,
                )
            }
        }
        let domain = match login::domain_scope(&self.auth_db, &proof).await {
            Ok(d) => d,
            Err(_) => return Self::failure(500, "authorization scope resolution failed", &path),
        };
        let guest = match login::admission(&self.auth_db, &proof).await {
            Ok((true, guest)) => guest,
            Ok((false, _)) => return transition_conflict(&path),
            Err(login::AdmissionFailure::AccountType(_)) => {
                return Self::failure(500, "account type resolution failed", &path)
            }
            Err(_) => {
                return Self::failure(
                    500,
                    "identity transition admission resolution failed",
                    &path,
                )
            }
        };
        let dpop_jkt = match self.resolve_dpop_cnf(Some(&input.dpop), &path).await {
            Ok(jkt) => jkt,
            Err(reply) => return reply,
        };
        let family = uuid::Uuid::new_v4().to_string();
        let Ok(refresh_jti) = login::random_jti() else {
            return Self::failure(500, "token issue failed", &path);
        };
        let mut access_claims = login::claims(
            &proof,
            "access",
            "",
            &family,
            &self.config.issuer,
            now,
            self.config.access_seconds,
            domain,
        );
        match login::risk(&self.auth_db, &proof).await {
            Ok(Some(risk)) => access_claims["risk"] = risk,
            Ok(None) => {}
            Err(_) => return Self::failure(500, "token issue failed", &path),
        }
        // Go IssueInput.AccountType (auth.go:2005-2012): the access token only.
        if guest {
            access_claims["acct"] = Value::from("guest");
        }
        let mut refresh_claims = login::claims(
            &proof,
            "refresh",
            &refresh_jti,
            &family,
            &self.config.issuer,
            now,
            self.config.refresh_seconds,
            None,
        );
        if let Some(jkt) = &dpop_jkt {
            access_claims["cnf"] = json!({"jkt": jkt});
            refresh_claims["cnf"] = json!({"jkt": jkt});
        }
        let device_claim = self
            .resolve_device_claim(proof.user(), &agent, &ip, dt_enabled)
            .await;
        let (sif, persist) = self.session_controls(ca_policy_id).await;
        Self::apply_session_claims(
            &mut access_claims,
            &mut refresh_claims,
            now,
            device_claim.as_ref(),
            sif,
        );
        let Ok((access, refresh, jti)) = self.sign_session(access_claims, &refresh_claims) else {
            return Self::failure(500, "token issue failed", &path);
        };
        match login::mint(
            &self.auth_db,
            &proof,
            &refresh,
            self.config.refresh_seconds,
            &family,
        )
        .await
        {
            setjoin_pg::CommandOutcome::Committed(true) => {}
            setjoin_pg::CommandOutcome::Committed(false) => {
                return Self::failure(
                    401,
                    "Credentials changed during sign-in. Please authenticate again.",
                    &path,
                )
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(error))
                if error.sqlstate.as_deref() == Some("BZ235") =>
            {
                let hint: Value = error
                    .hint
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null);
                let remediation = hint["remediation"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Refresh current state, resolve the conflict, and retry.");
                return finish_response(
                    Response::builder()
                        .status(409)
                        .header("content-type", "application/problem+json")
                        .header("cache-control", "no-store"),
                    body(
                        problem::Problem::new(409, "conflict")
                            .kind("https://setjoin.com/problems/reducer/bz235")
                            .instance(&path)
                            .remediation(remediation)
                            .code("BZ235")
                            .retryable(false)
                            .body(),
                    ),
                );
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable) => {
                return Self::failure(503, "identity mint fence unavailable", &path)
            }
            setjoin_pg::CommandOutcome::RolledBack(_) => {
                return Self::failure(500, "An internal error occurred. Please try again.", &path)
            }
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                return Self::failure(503, "Token issuance outcome unavailable.", &path);
            }
        }
        login::record_success(
            &self.auth_db,
            &proof,
            &access,
            &jti,
            self.config.access_seconds,
            &ip,
            &agent,
        )
        .await;
        let mut response = Self::json(
            200,
            json!({"access_token":access,"refresh_token":refresh,"expires_in":self.config.access_seconds}),
        );
        if let Ok(cookie) = self.access_cookie_header(&access, secure, &persist, input.stay) {
            response.headers_mut().insert("set-cookie", cookie);
        }
        Self::threat_user(response, proof.user())
    }
}

#[derive(Clone, Copy)]
pub struct ConnectionMeta {
    pub peer: std::net::SocketAddr,
    pub tls: bool,
}

/// Binds one process-local listener, drains connections on shutdown, and owns
/// every connection task. No direct DB connection is repurposed for requests.
pub async fn serve_until(
    server: Arc<AuthServer>,
    listener: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    shutdown: impl std::future::Future<Output = ()>,
) {
    serve_until_with_hub(server, listener, tls, None, shutdown).await;
}

/// Same as [`serve_until`], optionally multiplexing SAML/RP/CA invalidation onto
/// a shared [`setjoin_pg::ListenHub`] (#543).
pub async fn serve_until_with_hub(
    server: Arc<AuthServer>,
    listener: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    hub: Option<&setjoin_pg::ListenHub>,
    shutdown: impl std::future::Future<Output = ()>,
) {
    // These subscriptions keep the native SSO & CA registries current for this server.
    let _saml_listener = match hub {
        Some(hub) => server.start_saml_listener_with_hub(hub).await,
        None => server.start_saml_listener().await,
    };
    let _rp_listener = match hub {
        Some(hub) => server.start_rp_listener_with_hub(hub).await,
        None => server.start_rp_listener().await,
    };
    let _ca_listener = match hub {
        Some(hub) => server.start_ca_listener_with_hub(hub).await,
        None => server.start_ca_listener(),
    };
    serve_http_until(server, listener, tls, shutdown).await;
}

/// Serve HTTP/TLS connections for an `AuthServer` whose background SAML/RP/CA
/// invalidation listeners are already owned by the caller (e.g. `setjoind`),
/// preventing duplicate `LISTEN` subscriptions (#543).
pub async fn serve_http_until(
    server: Arc<AuthServer>,
    listener: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    shutdown: impl std::future::Future<Output = ()>,
) {
    let mut tasks = tokio::task::JoinSet::new();
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { break; };
                let server = server.clone();
                let tls = tls.clone();
                let mut drain = drain_rx.clone();
                tasks.spawn(async move {
                    let meta = ConnectionMeta { peer, tls: tls.is_some() };
                    let stream: Box<dyn Io> = if let Some(tls) = tls {
                        match tokio::time::timeout(std::time::Duration::from_secs(30), tls.accept(stream)).await {
                            Ok(Ok(s)) => Box::new(s),
                            _ => return,
                        }
                    } else {
                        Box::new(stream)
                    };
                    let service = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                        let server = server.clone();
                        req.extensions_mut().insert(meta);
                        Box::pin(async move {
                            Ok::<_, std::convert::Infallible>(
                                server
                                    .handle(req.map(|b| b.map_err(std::io::Error::other).boxed()))
                                    .await,
                            )
                        }) as std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response<Body>, std::convert::Infallible>> + Send>>
                    });
                    let builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                    let conn = builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => {}
                        _ = drain.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
        }
    }
    drop(listener);
    let _ = drain_tx.send(true);
    // Go bounds shutdown at 30 seconds. Signal graceful shutdown to idle
    // keep-alive/HTTP2 connections and drain in-flight requests, then abort any
    // stragglers after the timeout.
    let drain = async { while tasks.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(30), drain).await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

fn load_geoip_result(path: &str) -> Result<setjoin_authz::geoip::CountryDb, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    setjoin_authz::geoip::CountryDb::from_bytes(bytes, false, "")
}

/// Load the optional MaxMind MMDB once at startup, logging any failure rather
/// than swallowing it silently (#383).
fn load_geoip(path: &str) -> Option<Arc<setjoin_authz::geoip::CountryDb>> {
    if path.is_empty() {
        return None;
    }
    match load_geoip_result(path) {
        Ok(db) => Some(Arc::new(db)),
        Err(error) => {
            eprintln!("setjoin-auth: GeoIP DB load failed ({path}): {error}");
            None
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
    use setjoin_authz::es256::EcAlgorithm;
    use setjoin_config_secret::CryptoProfile;

    pub(super) fn test_server(mut config: Config) -> AuthServer {
        if config.secret.is_empty() {
            config.secret = "unit-test-secret-at-least-32-bytes!".into();
        }
        let pool = setjoin_pg::AppPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 1)
            .expect("lazy pool");
        let mut s = AuthServer::new(pool);
        s.config = config;
        s
    }

    #[tokio::test]
    async fn webauthn_and_federation_logins_require_threat_admission() -> Result<(), Error> {
        let server = test_server(Config::for_secret(String::new()));
        for (method, path) in [
            (Method::GET, "/auth/webauthn/login/begin"),
            (Method::POST, "/auth/webauthn/login/finish"),
            (Method::POST, "/auth/saml/example/acs"),
            (Method::GET, "/auth/oidc/callback"),
        ] {
            let req = Request::builder().method(method).uri(path).body(body(""))?;
            let reply = server.handle(req).await;
            assert_eq!(reply.status(), 503, "{path}");
            let raw = reply.into_body().collect().await?.to_bytes();
            let error: Value = serde_json::from_slice(&raw)?;
            assert_eq!(error["detail"], "threat admission unavailable", "{path}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn oidc_cors_requires_one_origin() -> Result<(), Error> {
        let mut config = Config::for_secret(String::new());
        config.oidc_enabled = true;
        let origin = "https://client.example";
        config.oidc_origins = origin.into();
        let mut server = test_server(config);
        let dir = tempfile::tempdir()?;
        let private = dir.path().join("op.pem");
        let public = dir.path().join("public.pem");
        let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1)?;
        let key = openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group)?)?;
        std::fs::write(&private, key.private_key_to_pem_pkcs8()?)?;
        server.oidc_key = Some(setjoin_identity::oidc::SigningKey::load(
            private.to_str().unwrap(),
            public.to_str().unwrap(),
        )?);
        let keys = server.handle(Request::get("/keys").body(body(""))?).await;
        assert_eq!(keys.status(), 200);
        let jwks: Value = serde_json::from_slice(&keys.into_body().collect().await?.to_bytes())?;
        assert_eq!(jwks["keys"][0]["alg"], "ES384");
        assert_eq!(jwks["keys"][0]["crv"], "P-384");
        assert_eq!(server.signing_alg(), "ES256");
        for (first, extra, allowed) in [
            (origin, None, true),
            (origin, Some(origin), false),
            (origin, Some("https://other.example"), false),
            ("https://other.example", Some(origin), false),
            ("https://client.example, https://other.example", None, false),
            ("https://client.example https://other.example", None, false),
        ] {
            let mut get = Request::builder()
                .uri("/.well-known/openid-configuration")
                .header("origin", first);
            let mut preflight = Request::builder()
                .method(Method::OPTIONS)
                .uri("/oauth/token")
                .header("origin", first)
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "content-type");
            if let Some(value) = extra {
                get = get.header("origin", value);
                preflight = preflight.header("origin", value);
            }
            let get = server.handle(get.body(body(""))?).await;
            let preflight = server.handle(preflight.body(body(""))?).await;
            assert_eq!(get.status(), 200);
            assert_eq!(preflight.status(), 204);
            assert_eq!(get.headers()["vary"], "Origin");
            assert_eq!(
                preflight.headers()["vary"],
                "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
            );
            if allowed {
                assert_eq!(get.headers()["access-control-allow-origin"], origin);
                assert_eq!(preflight.headers()["access-control-allow-origin"], origin);
            } else {
                assert!(!get.headers().contains_key("access-control-allow-origin"));
                assert!(!get.headers().contains_key("access-control-expose-headers"));
                let headers = preflight.headers();
                assert!(!headers.contains_key("access-control-allow-origin"));
                assert!(!headers.contains_key("access-control-allow-methods"));
                assert!(!headers.contains_key("access-control-allow-headers"));
            }
            let doc: Value = serde_json::from_slice(&get.into_body().collect().await?.to_bytes())?;
            assert_eq!(
                doc["id_token_signing_alg_values_supported"],
                json!(["ES384"])
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn oidc_preflight_requires_one_requested_method() -> Result<(), Error> {
        let mut config = Config::for_secret(String::new());
        config.oidc_enabled = true;
        let origin = format!("https://{}", config.oidc_hostname);
        let server = test_server(config);
        for methods in [
            &["POST"][..],
            &[""],
            &["POST, DELETE"],
            &["POST", "DELETE"],
            &["POST", "POST"],
        ] {
            let mut request = Request::builder()
                .method(Method::OPTIONS)
                .uri("/oauth/token")
                .header("origin", origin.as_str())
                .header("access-control-request-headers", "content-type");
            for &method in methods {
                request = request.header("access-control-request-method", method);
            }
            let reply = server.handle(request.body(body(""))?).await;
            assert_eq!(reply.status(), 204);
            let headers = reply.headers();
            assert_eq!(
                headers["vary"],
                "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
            );
            if methods == ["POST"] {
                assert_eq!(headers["access-control-allow-origin"], origin.as_str());
                assert_eq!(headers["access-control-allow-methods"], "POST");
                assert_eq!(headers["access-control-allow-headers"], "content-type");
            } else {
                assert!(!headers.contains_key("access-control-allow-origin"));
                assert!(!headers.contains_key("access-control-allow-methods"));
                assert!(!headers.contains_key("access-control-allow-headers"));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn head_preserves_get_length_without_returning_a_body() -> Result<(), Error> {
        let server = test_server(Config::for_secret(String::new()));
        for (path, status) in [
            ("/keys", 404u16),
            ("/auth/saml/example/acs", 405),
            ("/auth/webauthn/credentials", 401),
            ("/auth/totp/setup", 503),
            ("/auth/oidc/providers", 200),
        ] {
            let request =
                |method: Method| Request::builder().method(method).uri(path).body(body(""));
            let get = server.handle(request(Method::GET)?).await;
            assert_eq!(get.status(), status, "{path}");
            let (mut parts, payload) = get.into_parts();
            let payload = payload.collect().await?.to_bytes();
            assert!(!payload.is_empty(), "{path}");
            parts.headers.insert("content-length", payload.len().into());

            let head = server.handle(request(Method::HEAD)?).await;
            assert_eq!(head.status(), status, "{path}");
            assert_eq!(head.headers(), &parts.headers, "{path}");
            let bytes = head.into_body().collect().await?.to_bytes();
            assert!(bytes.is_empty(), "{path}");
        }
        Ok(())
    }

    fn jwt_header(token: &str) -> Value {
        let raw = B64
            .decode(token.split('.').next().expect("header"))
            .expect("base64url header");
        serde_json::from_slice(&raw).expect("json header")
    }

    fn fixture_sm2_pem() -> String {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-login/keys.json"
        ))
        .expect("keys fixture");
        fixture["sm2_pem"].as_str().expect("sm2_pem").to_owned()
    }

    pub(super) fn sample_claims() -> Value {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        json!({
            "uid": 7,
            "email": "u@example.test",
            "typ": "access",
            "iss": "mailserver",
            "sub": "7",
            "aud": ["mailserver-gateway"],
            "iat": now,
            "nbf": now,
            "exp": now + 600,
        })
    }

    #[test]
    fn refresh_preserves_authentication_time_across_rotations() {
        let time = |v: Value| v.as_object().and_then(AuthServer::refresh_auth_time);
        assert_eq!(time(json!({"iat": 100})), Some(100));
        assert_eq!(time(json!({"iat": 200, "auth_time": 100})), Some(100));
        assert_eq!(time(json!({"iat": 200, "auth_time": 0})), None);
        assert_eq!(time(json!({"iat": 200, "auth_time": "invalid"})), None);
        assert_eq!(time(json!({})), None);
    }

    #[tokio::test]
    async fn refresh_signing_failure_is_a_server_error() -> Result<(), Error> {
        let server = test_server(Config::for_secret(String::new()));
        for kind in ["refresh", "access"] {
            let mut claims = sample_claims();
            claims["typ"] = json!(kind);
            let reply = server
                .sign_rotated_token(&claims, "/auth/refresh")
                .unwrap_err();
            assert_eq!(reply.status(), 500);
            assert!(!reply.headers().contains_key("set-cookie"));
            let raw = reply.into_body().collect().await?.to_bytes();
            let problem: Value = serde_json::from_slice(&raw)?;
            assert_eq!(
                problem,
                setjoin_conformance::check::problem(500, "/auth/refresh", "token issue failed")
            );
        }
        Ok(())
    }

    #[test]
    fn es384_session_and_recovery_tokens_use_the_reopened_key() {
        use setjoin_identity::session::Session;

        let mut server = test_server(Config::for_secret(String::new()));
        let keys = test_keys_for(EcAlgorithm::Es384, server.config.secret.as_bytes());
        server.keys = Some(Arc::new(keys));
        assert_eq!(server.signing_alg(), "ES384");

        let mut refresh = sample_claims();
        refresh["typ"] = json!("refresh");
        refresh["jti"] = json!("refresh-generation");
        let (access, refresh, jti) = server.sign_session(sample_claims(), &refresh).unwrap();
        let mut reset = sample_claims();
        reset["typ"] = json!("password_reset");
        reset["jti"] = json!("reset-once");
        reset["exp"] = json!(reset["iat"].as_i64().unwrap() + 300);
        let reset = server.sign(&reset).unwrap();
        for (raw, kind, expected_jti) in [
            (access, "access", jti.as_str()),
            (refresh, "refresh", "refresh-generation"),
            (reset, "password_reset", "reset-once"),
        ] {
            assert_eq!(
                jwt_header(&raw),
                json!({"alg":"ES384","kid":"k-test","typ":"JWT"})
            );
            let session =
                Session::verify(&raw, server.keys.as_deref(), None, "mailserver").unwrap();
            assert_eq!(session.user(), 7);
            assert_eq!(session.text("typ"), kind);
            assert_eq!(session.text("jti"), expected_jti);
            assert!(Session::verify(&raw, server.keys.as_deref(), None, "other").is_none());
        }
    }

    #[test]
    fn hybrid_keeps_the_active_ec_agent_key_when_session_signing_uses_sm2() {
        use setjoin_authz::auth_authority::AgentTokenMintRequest;

        let mut config = Config::for_secret(String::new());
        config.profile = CryptoProfile::Hybrid;
        config.sm2_pem = Some(fixture_sm2_pem());
        let mut server = test_server(config);
        let keys = test_keys_for(EcAlgorithm::Es384, server.config.secret.as_bytes());
        let jwk = &keys.jwks()["keys"][0];
        assert_eq!(jwk["crv"], "P-384");
        let mut point = vec![4];
        for coordinate in ["x", "y"] {
            point.extend(B64.decode(jwk[coordinate].as_str().unwrap()).unwrap());
        }
        server.keys = Some(Arc::new(keys));
        let request = AgentTokenMintRequest {
            user_id: 7,
            email: "u@example.test".into(),
            grant_id: "grant-7".into(),
            client_id: "agent-client".into(),
            resource: "https://agent.example.test".into(),
            scopes: vec!["mail.read".into(), "calendar.read".into()],
            jti: "agent-once".into(),
        };
        for (configured, session_alg) in [("", "SM2"), ("ES384", "ES384")] {
            server.config.signing_alg = configured.into();
            assert_eq!(server.signing_alg(), session_alg);
            assert_eq!(
                jwt_header(&server.sign(&sample_claims()).unwrap())["alg"],
                session_alg
            );
            let response = server.mint_agent_access_token(&request).unwrap();
            assert_eq!(response.expires_in, 900);
            let token = response.access_token;
            assert_eq!(
                jwt_header(&token),
                json!({"alg":"ES384","kid":"k-test","typ":"JWT"})
            );
            let (input, signature) = token.rsplit_once('.').unwrap();
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P384_SHA384_FIXED,
                &point,
            )
            .verify(input.as_bytes(), &B64.decode(signature).unwrap())
            .unwrap();
            let payload = input.split_once('.').unwrap().1;
            let claims: Value = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
            assert_eq!(claims["typ"], "agent_access");
            assert_eq!(claims["aud"], json!(["https://agent.example.test"]));
            assert_eq!(
                claims["act"],
                json!({"grant_id":"grant-7","client_id":"agent-client"})
            );
            assert_eq!(claims["scope"], "mail.read calendar.read");
            assert_eq!(
                claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
                900
            );
        }
    }

    #[test]
    fn hybrid_with_sm2_signs_sm2_and_reports_sm2_signing_alg() {
        let secret = "unit-test-secret-at-least-32-bytes!";
        let pem = fixture_sm2_pem();
        let mut cfg = Config::for_secret(secret.into());
        cfg.profile = CryptoProfile::Hybrid;
        cfg.sm2_pem = Some(pem.clone());
        let server = test_server(cfg);

        assert_eq!(server.signing_alg(), "SM2");
        let token = server.sign(&sample_claims()).expect("hybrid SM2 sign");
        let header = jwt_header(&token);
        assert_eq!(header["alg"], "SM2");
        assert_eq!(header["kid"], "authserver-sm2-1");

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let sm2_keys =
            setjoin_authz::profile_jwt::ProfileKeys::from_pem(Some(&pem), None).expect("sm2 keys");
        let claims = sm2_keys
            .validate(&token, "mailserver", "mailserver-gateway", now, false)
            .expect("SM2 token verifies");
        assert_eq!(claims["uid"], 7);

        let no_sm2 =
            setjoin_authz::profile_jwt::ProfileKeys::from_pem(None, Some(secret.as_bytes()))
                .expect("drive-only keys");
        assert!(
            no_sm2
                .validate(&token, "mailserver", "mailserver-gateway", now, true)
                .is_none(),
            "Hybrid+SM2 token must not verify without SM2 key"
        );
    }

    #[test]
    fn hybrid_without_sm2_and_standard_report_es256_and_reject_missing_keys() {
        let secret = "unit-test-secret-at-least-32-bytes!";
        let pem = fixture_sm2_pem();

        let mut hybrid_no_sm2 = Config::for_secret(secret.into());
        hybrid_no_sm2.profile = CryptoProfile::Hybrid;
        let server = test_server(hybrid_no_sm2);
        assert_eq!(server.signing_alg(), "ES256");
        assert_eq!(
            server.sign(&sample_claims()).unwrap_err(),
            "signing keys unavailable"
        );

        let mut standard_with_pem = Config::for_secret(secret.into());
        standard_with_pem.profile = CryptoProfile::Standard;
        standard_with_pem.sm2_pem = Some(pem);
        let server = test_server(standard_with_pem);
        assert_eq!(server.signing_alg(), "ES256");
        assert_eq!(
            server.sign(&sample_claims()).unwrap_err(),
            "signing keys unavailable"
        );
    }

    #[test]
    fn smx_signs_sm2_and_reports_sm2_signing_alg() {
        let secret = "at-least-16-chars";
        let pem = fixture_sm2_pem();
        let mut cfg = Config::for_secret(secret.into());
        cfg.profile = CryptoProfile::Smx;
        cfg.sm2_pem = Some(pem);
        let server = test_server(cfg);
        assert_eq!(server.signing_alg(), "SM2");
        let token = server.sign(&sample_claims()).expect("smx SM2 sign");
        assert_eq!(jwt_header(&token)["alg"], "SM2");
    }

    #[test]
    fn geoip_load_returns_error_on_missing_or_corrupt_file_and_none_via_loader() {
        assert!(load_geoip("").is_none());
        let missing = "/nonexistent/setjoin-test-geoip-missing.mmdb";
        assert!(load_geoip_result(missing).is_err());
        assert!(load_geoip(missing).is_none());

        let corrupt =
            std::env::temp_dir().join(format!("setjoin-geoip-corrupt-{}.mmdb", std::process::id()));
        std::fs::write(&corrupt, b"not a valid mmdb").unwrap();
        let err = load_geoip_result(corrupt.to_str().unwrap());
        let loaded = load_geoip(corrupt.to_str().unwrap());
        let _ = std::fs::remove_file(&corrupt);
        assert!(err.is_err());
        assert!(loaded.is_none());
    }

    fn gen_ec_cert_pair(
        cn: &str,
    ) -> (
        String,
        String,
        tokio_rustls::rustls::pki_types::CertificateDer<'static>,
    ) {
        use openssl::{
            asn1::Asn1Time,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            pkey::PKey,
            x509::{extension::SubjectAlternativeName, X509NameBuilder, X509},
        };
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        builder
            .set_not_before(&Asn1Time::from_unix(now - 60).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
        let key_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let cert_der =
            tokio_rustls::rustls::pki_types::CertificateDer::from(cert.to_der().unwrap());
        (cert_pem, key_pem, cert_der)
    }

    #[tokio::test]
    async fn reloading_tls_negotiates_x25519mlkem768_and_preserves_policy_and_hot_reload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::{
            self,
            crypto::aws_lc_rs,
            pki_types::{CertificateDer, ServerName},
            version::{TLS12, TLS13},
            CipherSuite, NamedGroup, ProtocolVersion,
        };

        let dir = std::env::temp_dir().join(format!("setjoin-auth-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let (c1, k1, der1) = gen_ec_cert_pair("auth1.localhost");
        std::fs::write(&cert_path, &c1).unwrap();
        std::fs::write(&key_path, &k1).unwrap();

        let acceptor =
            load_reloading_tls_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
                .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = acceptor.clone();
                        tokio::spawn(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let mut buf = [0u8; 4];
                                if tls.read_exact(&mut buf).await.is_ok() {
                                    let _ = tls.write_all(b"pong").await;
                                }
                            }
                        });
                    }
                }
            }
        });

        const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&TLS13];
        const TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&TLS12];

        let connect = |root: CertificateDer<'static>,
                       provider: Arc<rustls::crypto::CryptoProvider>,
                       versions: &'static [&'static rustls::SupportedProtocolVersion],
                       alpn: &[u8]| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root).unwrap();
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![alpn.to_vec()];
            async move {
                let tcp = tokio::net::TcpStream::connect(addr).await?;
                let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                    .connect(ServerName::try_from("localhost").unwrap(), tcp)
                    .await?;
                let ver = tls.get_ref().1.protocol_version().unwrap();
                let kx = tls
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .expect("kx group")
                    .name();
                let negotiated_alpn = tls.get_ref().1.alpn_protocol().map(|b| b.to_vec());
                let leaf = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
                Ok::<_, std::io::Error>((ver, kx, negotiated_alpn, leaf, tls))
            }
        };

        let (ver, kx, alpn, leaf, mut active) = connect(
            der1.clone(),
            setjoin_tls::hybrid_client_provider(),
            TLS13_ONLY,
            b"h2",
        )
        .await
        .unwrap();
        assert_eq!(ver, ProtocolVersion::TLSv1_3);
        assert_eq!(kx, NamedGroup::X25519MLKEM768);
        assert_eq!(alpn.as_deref(), Some(b"h2".as_slice()));
        assert_eq!(leaf, der1);

        let (ver, kx, alpn, _, _) = connect(
            der1.clone(),
            setjoin_tls::classical_client_provider(),
            TLS13_ONLY,
            b"http/1.1",
        )
        .await
        .unwrap();
        assert_eq!(ver, ProtocolVersion::TLSv1_3);
        assert_eq!(kx, NamedGroup::secp384r1);
        assert_eq!(alpn.as_deref(), Some(b"http/1.1".as_slice()));

        let mut p384 = aws_lc_rs::default_provider();
        p384.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1];
        let (ver, kx, _, _, _) = connect(der1.clone(), Arc::new(p384), TLS13_ONLY, b"h2")
            .await
            .unwrap();
        assert_eq!(ver, ProtocolVersion::TLSv1_3);
        assert_eq!(kx, NamedGroup::secp384r1);

        let mut tls12_chacha = aws_lc_rs::default_provider();
        tls12_chacha
            .cipher_suites
            .retain(|s| s.suite() == CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
        assert!(
            connect(der1, Arc::new(tls12_chacha), TLS12_ONLY, b"http/1.1")
                .await
                .is_err(),
            "setjoin-auth must refuse TLS 1.2 ChaCha20"
        );

        // Atomic PEM rotation preserves active connection and serves new leaf to new handshakes.
        let (c2, k2, der2) = gen_ec_cert_pair("auth2.localhost");
        let tmp_c = dir.join("cert.pem.new");
        let tmp_k = dir.join("key.pem.new");
        std::fs::write(&tmp_c, &c2).unwrap();
        std::fs::write(&tmp_k, &k2).unwrap();
        std::fs::rename(&tmp_k, &key_path).unwrap();
        std::fs::rename(&tmp_c, &cert_path).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

        active.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        active.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        let (_, _, _, leaf2, _) = connect(
            der2.clone(),
            setjoin_tls::hybrid_client_provider(),
            TLS13_ONLY,
            b"h2",
        )
        .await
        .unwrap();
        assert_eq!(leaf2, der2);

        let _ = stop_tx.send(true);
        let _ = srv.await;

        let acc_no_pqc = load_reloading_tls_config_with_pqc(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
            false,
        )
        .unwrap();
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let (stop2, mut rx2) = tokio::sync::watch::channel(false);
        let srv2 = tokio::spawn(async move {
            tokio::select! {
                _ = rx2.changed() => {}
                res = l2.accept() => {
                    if let Ok((tcp, _)) = res {
                        let _ = acc_no_pqc.accept(tcp).await;
                    }
                }
            }
        });
        let mut roots2 = rustls::RootCertStore::empty();
        roots2.add(der2).unwrap();
        let cfg2 =
            rustls::ClientConfig::builder_with_provider(setjoin_tls::hybrid_client_provider())
                .with_protocol_versions(TLS13_ONLY)
                .unwrap()
                .with_root_certificates(roots2)
                .with_no_client_auth();
        let tcp2 = tokio::net::TcpStream::connect(a2).await.unwrap();
        let tls2 = tokio_rustls::TlsConnector::from(Arc::new(cfg2))
            .connect(ServerName::try_from("localhost").unwrap(), tcp2)
            .await
            .unwrap();
        assert_eq!(
            tls2.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::secp384r1)
        );
        let _ = stop2.send(true);
        let _ = srv2.await;

        assert!(load_reloading_tls_config(
            dir.join("missing.pem").to_str().unwrap(),
            key_path.to_str().unwrap(),
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn response_and_header_helpers_fail_closed_without_panicking() {
        let resp = finish_response(
            Response::builder()
                .status(200)
                .header("location", "bad\r\nheader"),
            body("ok"),
        );
        assert_eq!(resp.status().as_u16(), 500);

        let mut headers = hyper::HeaderMap::new();
        assert!(!set_header(&mut headers, "set-cookie", "bad\r\nvalue"));
        assert!(!append_header(&mut headers, "set-cookie", "bad\nvalue"));
        assert!(headers.is_empty());
        assert!(set_header(&mut headers, "set-cookie", "ok=1; Path=/"));
        assert_eq!(headers.get("set-cookie").unwrap(), "ok=1; Path=/");
        assert_eq!(status_no_body(204).status().as_u16(), 204);
        assert_eq!(status_no_body(0).status().as_u16(), 500);
        assert_eq!(status_no_body(1000).status().as_u16(), 500);
    }

    pub(super) fn test_keys(secret: &[u8]) -> setjoin_authz::signing_keys::KeySet {
        test_keys_for(EcAlgorithm::Es256, secret)
    }

    fn test_keys_for(algorithm: EcAlgorithm, secret: &[u8]) -> setjoin_authz::signing_keys::KeySet {
        let rng = ring::rand::SystemRandom::new();
        let der =
            ring::signature::EcdsaKeyPair::generate_pkcs8(algorithm.signing_algorithm(), &rng)
                .unwrap();
        let enc = setjoin_config_secret::seal_column(der.as_ref(), secret, CryptoProfile::Standard)
            .unwrap();
        setjoin_authz::signing_keys::KeySet::from_sealed_for(algorithm, "k-test", &enc, secret)
            .unwrap()
    }

    #[tokio::test]
    async fn auth_server_app_pool_and_key_source_traits() {
        let s = test_server(Config::for_secret(String::new()));
        let _ = s.app_pool();
        let aks = AuthKeySource {
            keys: Arc::new(test_keys(s.config.secret.as_bytes())),
            profile: None,
        };
        assert!(setjoin_authz::token::KeySource::profile_keys(&aks).is_none());
        assert!(setjoin_authz::token::KeySource::key(&aks, "k-test")
            .await
            .is_some());
        assert!(setjoin_authz::token::KeySource::key(&aks, "missing")
            .await
            .is_none());
    }
}

#[cfg(test)]
mod proptest_test;
