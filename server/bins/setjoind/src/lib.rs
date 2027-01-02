//! `setjoind` — unified Setjoin server binary (#543).
//!
//! Composes `http`, `auth`, `protocols`, and `workers` in one process (default
//! `--subsystems=all`) or runs any selected subset (`--subsystems=http,protocols,workers`,
//! `--subsystems=auth`, `--subsystems=workers`, etc.) behind a single
//! [`AuthAuthority`] seam, one shared `DB_DIRECT_DSN` [`ListenHub`], strict
//! pre-bind schema verification, hardened systemd socket activation +
//! `sd_notify`, and a unified 30-second concurrent graceful shutdown drain.
//!
//! [`RouteTable`] resolves the compiled Edge registrations before selecting
//! local adapters or the Rust auth authority. The front door also owns
//! liveness ([`HEALTH_PATH`]) and operational metrics ([`setjoin_http_adapters::metrics::PATH`]).
//!
//! Listeners accept HTTP/1.1 and prior-knowledge h2c, plus native TLS 1.2/1.3
//! on an owned HTTPS descriptor. ALPN selects h2 or HTTP/1.1. Upgrades and
//! streaming responses remain supported within Go's listener deadlines;
//! upgraded sessions retain their application-owned lifetime.
//!
//! The gateway cannot mint an administrator from raw identity fields even
//! when its authz dependency enables pg principal construction.
//! ```compile_fail
//! use setjoin_contracts::ids::{ActorId, Generation};
//! fn issue(actor: ActorId) -> setjoin_pg::VerifiedAdmin {
//!     setjoin_pg::mint::admin(actor, Generation(1))
//! }
//! ```
//!
//! The mint witness is private to the packages that establish authority.
//! ```compile_fail,E0433
//! use setjoin_contracts::ids::{ActorId, Generation};
//! fn issue(actor: ActorId) -> setjoin_pg::VerifiedAdmin {
//!     setjoin_pg::mint::admin(setjoin_pg_mint::AUTHORITY, actor, Generation(1))
//! }
//! ```

mod exchange_backend;
pub(crate) mod exchange_mapi_cookies;
pub(crate) mod exchange_mapi_session;
#[cfg(feature = "route-tests")]
#[doc(hidden)]
pub use exchange_backend::{
    eas_provision,
    mapi_store::{
        directory::Clock as MapiClock, session_adapter::Pg17SessionExecutor, RetainedMapiStore,
        RetainedMapiTransport,
    },
};
#[cfg(feature = "route-tests")]
#[doc(hidden)]
pub fn p06_finalize_header_fence(response: &mut hyper::Response<Body>) -> bool {
    match response
        .extensions_mut()
        .remove::<exchange_mapi_session::PendingHeaderFence>()
    {
        Some(fence) => fence.finalize(response),
        None => true,
    }
}

#[cfg(feature = "route-tests")]
#[doc(hidden)]
#[allow(unused_imports)]
pub mod p06_harness {
    pub use crate::exchange_backend::{
        IsolatedTrialRuntime, ProductionExchangeBackend, TrialResourceBinding,
    };
    pub use crate::exchange_mapi_cookies::{
        capture_pre_auth, classify_trial_mapi_path, format_clear_cookie_headers,
        format_set_cookie_headers, MapiCookieEndpoint, PrivateMapiCookies,
    };
    pub use crate::exchange_mapi_session::{
        AllowedIdentity, ExecutorError, FixtureSpec, FreshnessError, FreshnessEvidence,
        IdentityBinding, IsolatedMapiExecutor, MapiSessionStore, OpEffect, ProposedSessionState,
        SessionView, StagedOpOutcome, SystemSessionClock, TrialGateCore, TrialLifecycleState,
        ValidatedIsolatedOp,
    };

    pub fn published_protocols(backend: &ProductionExchangeBackend) -> Option<(bool, bool, bool)> {
        backend
            .published_protocols()
            .map(|p| (p.ews, p.mapi_http, p.oab))
    }

    pub fn store_boot_id(store: &MapiSessionStore) -> [u8; 16] {
        store.boot_id()
    }

    pub fn reserve_op_for_test(
        store: &std::sync::Arc<MapiSessionStore>,
        dynamic_bytes: usize,
    ) -> Result<Box<dyn std::any::Any + Send>, hyper::StatusCode> {
        store
            .reserve_op(dynamic_bytes)
            .map(|r| Box::new(r) as Box<dyn std::any::Any + Send>)
    }

    pub async fn dispatch_mailbox(
        router: &setjoin_http_adapters::exchange_protocol_router::ExchangeProtocolRouter,
        backend: std::sync::Arc<ProductionExchangeBackend>,
        gate: Option<&dyn setjoin_http_adapters::http_gate::HttpPolicyGate>,
        req: hyper::Request<setjoin_http_adapters::Body>,
        ctx: &setjoin_http_adapters::RequestContext,
    ) -> hyper::Response<setjoin_http_adapters::Body> {
        let provider = crate::exchange_protocols::BoundProvider::Mailbox(backend);
        crate::exchange_protocols::dispatch(router, &provider, gate, req, ctx).await
    }
}

mod exchange_protocols;
pub use exchange_protocols::{
    parse_exchange_protocols, AuthAuthorityProtocolHost, ExchangeDenial, ExchangeHostProvider,
    ExchangeSession,
};
mod router;
pub use router::{Config, Gateway, HEALTH_PATH, PUBLIC_HEALTHZ_PATH};
pub use routes::RouteTable;
pub mod activation;
pub mod admission_guard_chain;
pub mod admission_http_adapter;
pub mod cert_monitor;
pub mod exchange_protocols_admin_http;
pub mod exchange_runtime_boot;
pub mod exchange_service_host;
pub mod exchange_service_wiring;
#[cfg(test)]
#[path = "../tests/exchange_tls.rs"]
mod exchange_tls;
pub mod exchange_trial_host;
pub mod http_limits;
pub mod imap_runtime;
pub mod jmap_admission_hook;
pub mod oidc_namespace;
pub mod routes;
pub mod runtime;
pub mod smtp_runtime;
pub mod stage_b;
pub mod tls_runtime;
mod unmatched;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use crate::activation::{Activated, SdNotify};
use crate::configuration::{Runtime as ConfigRuntime, Settings};
use crate::runtime::{
    run_with_options, shutdown_signal, spawn_listen_hub, DeferredTask, RuntimeOptions,
    DEFAULT_DRAIN_TIMEOUT,
};
use setjoin_auth::{AuthServer, InProcessAuthAuthority};
use setjoin_authz::auth_authority::{AuthAuthority, RemoteAuthAuthority};
use setjoin_authz::profile_jwt::ProfileKeys;
use setjoin_boot::Subsystems;
use setjoin_pg::{AdminWorkerPool, AppPool, ListenHub};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use setjoin_http_adapters::{
    acme, assist, blob_retention, caldav, calendar, carddav, catchall, chat, chat_b, chat_channels,
    chat_compliance, chat_unfurl, compliance, configuration, contacts, dav_auth, drive,
    drive_native, exchange, exchange_deletion, f15, f16, federation_typing, http_gate, jmap,
    link_protect, mailboxes, meet, meet_livekit, notes, proxy, retention_audit, rtc, search_facade,
    setup_control, subscription_sync, surface, Body, BoxError, BoxFuture, Intercept,
    RequestContext, TrustedProxies,
};

use setjoin_admin_adapters::{
    admin_access_reviews, admin_agent, admin_identity, admin_identity_v2,
    admin_identity_v2_upgrade, admin_org_policies, admin_scope_sets, admin_sod,
    admin_users_lifecycle, agent, approvals, auth_admin, conditional_access, devices,
    directory_sync, guests, identity_self_service, mail_security, mail_security_tls,
    mail_security_trace, mailbox_io, migration, migration_runner, offline, platform, platform_jobs,
    platform_storage, platform_terms, platform_updates, platform_webhooks, rules, scim,
    smime_trust, user_settings,
};

use setjoin_worker_adapters::{
    admin_job_workers, blob_cleanup, blob_store, booking_worker, cron_catalog,
    directory_sync_workers, dmarc_report, drive_workers, guest_worker, health_alerts, mail_workers,
    mdm_notify, meet_worker, notify_drain, push_drain, secevents, smtp_events, smtp_outbound,
    spam_trainer, supervisor, switch_observer, tls_rpt, user_risk_worker, webhook,
};

/// Exit code for invalid/conflicting CLI flags or subsystem specifications.
pub const EXIT_USAGE: u8 = 2;

/// Parsed CLI command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliAction {
    Version,
    Run(Subsystems),
}

/// Resolve CLI arguments, then SETJOIND_SUBSYSTEMS, then all subsystems.
///
/// Fails closed on:
/// - duplicate or conflicting `--subsystems` flags,
/// - unknown flags or positional arguments,
/// - unknown subsystem names, empty lists, or combining `all` with individual names.
pub fn parse_cli<I, S>(args: I, env_subsystems: Option<&str>) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter().skip(1);
    let mut flag_subsystems: Option<Subsystems> = None;
    let mut saw_version = false;

    while let Some(arg) = iter.next() {
        let arg = arg.as_ref();
        match arg {
            "--version" | "-V" => {
                if saw_version {
                    return Err("duplicate version flag is not allowed".into());
                }
                saw_version = true;
            }
            "--subsystems" => {
                if flag_subsystems.is_some() {
                    return Err("duplicate --subsystems flag is not allowed".into());
                }
                let value = iter
                    .next()
                    .ok_or_else(|| "--subsystems requires a value".to_string())?;
                flag_subsystems = Some(Subsystems::parse(value.as_ref())?);
            }
            other if other.starts_with("--subsystems=") => {
                if flag_subsystems.is_some() {
                    return Err("duplicate --subsystems flag is not allowed".into());
                }
                let value = &other["--subsystems=".len()..];
                flag_subsystems = Some(Subsystems::parse(value)?);
            }
            other => {
                return Err(format!("unknown argument: {other:?}"));
            }
        }
    }

    if saw_version {
        if flag_subsystems.is_some() {
            return Err("--version cannot be combined with --subsystems".into());
        }
        return Ok(CliAction::Version);
    }

    if let Some(subsystems) = flag_subsystems {
        return Ok(CliAction::Run(subsystems));
    }

    if let Some(raw_env) = env_subsystems {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            return Ok(CliAction::Run(Subsystems::parse(trimmed)?));
        }
    }

    Ok(CliAction::Run(Subsystems::ALL))
}

/// Socket-activated storage consumers must see the operator's explicit
/// retention choice. Defaults cannot establish that the unit got its environment.
fn validate_activated_storage(
    environment: &[(String, String)],
    settings: &Settings,
) -> Result<(), String> {
    let explicit_worm_env = environment
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("WORM_MODE") || k.eq_ignore_ascii_case("WORM__MODE"));
    let explicit_storage_env = environment.iter().any(|(k, v)| {
        !v.is_empty()
            && ([
                "S3_ENDPOINT",
                "S3__ENDPOINT",
                "S3_BUCKET",
                "S3__BUCKET",
                "S3_ACCESS_KEY",
                "S3_SECRET_KEY",
            ]
            .iter()
            .any(|name| k.eq_ignore_ascii_case(name))
                || matches!(
                    k.as_str(),
                    "MINIO_ENDPOINT" | "MINIO_BUCKET" | "MINIO_ACCESS_KEY" | "MINIO_SECRET_KEY"
                ))
    });
    if !explicit_worm_env {
        return Err("socket activation requires explicit WORM_MODE (empty when disabled) in the setjoind service environment".into());
    }
    if crate::compliance::WormConfig::from_settings(settings).mode_enabled && !explicit_storage_env
    {
        return Err("WORM_MODE requires explicit S3_*/MINIO_* storage settings in the setjoind service environment".into());
    }
    Ok(())
}

fn load_runtime_settings(environment: &[(String, String)]) -> Result<Settings, String> {
    let settings = Settings::load_ordered(environment)?;
    // Refuse explicit environment and file settings before publishing them.
    if settings.explicit("db.owner_dsn").is_some() {
        return Err("DB_OWNER_DSN must be absent from runtime units".into());
    }
    Ok(settings)
}

/// Main process entry point called by `bins/setjoind/src/main.rs`.
pub fn run_cli() -> ExitCode {
    setjoin_tls::install_default_provider();
    // A Unix executable name need not be UTF-8. Non-UTF-8 arguments cannot
    // match any valid selector and still produce the usual usage diagnostic.
    let args = std::env::args_os().map(|arg| arg.to_string_lossy().into_owned());
    // Leave malformed bytes for the startup environment check below.
    let env_subsystems = std::env::var("SETJOIND_SUBSYSTEMS").ok();
    let subsystems = match parse_cli(args, env_subsystems.as_deref()) {
        Ok(CliAction::Version) => {
            println!("setjoind {}", setjoin_schema::BUILD_VERSION);
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Run(subsystems)) => subsystems,
        Err(err) => {
            eprintln!("setjoind: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    // Capture and scrub NOTIFY_SOCKET immediately so child processes never inherit it.
    let invalid_scrubbed_env = [
        "NOTIFY_SOCKET",
        "LISTEN_PID",
        "LISTEN_FDS",
        "LISTEN_FDNAMES",
    ]
    .into_iter()
    .any(|key| std::env::var_os(key).is_some_and(|s| s.to_str().is_none()));
    let sd_notify = SdNotify::from_env_and_scrub();

    if let Some(error) = crate::routes::override_error_from_env() {
        eprintln!("setjoind: {error}");
        return ExitCode::FAILURE;
    }

    // Release N+1 (#560): refuse retired built-in ACME env vars before settings,
    // boot, DB pools, ListenHub, or any listener bind.
    if let Some(error) = crate::acme::retirement_error_from_env() {
        eprintln!("setjoind: {error}");
        return ExitCode::FAILURE;
    }

    // Consume activation before decoding settings so malformed descriptor
    // names retain their activation diagnostic. Own and mark inherited FDs before
    // building the Tokio runtime or running boot/schema checks, so FD 3+ is
    // never Tokio's own epoll/eventfd and any refusal closes every descriptor
    // with zero `accept()` calls.
    let captured = match crate::activation::capture_from_env() {
        Ok(captured) => captured,
        Err(err) => {
            eprintln!("setjoind: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = captured.validate_for_subsystems(subsystems) {
        drop(captured);
        eprintln!("setjoind: {err}");
        return ExitCode::FAILURE;
    }

    if invalid_scrubbed_env {
        eprintln!("setjoind: environment names and values must be UTF-8");
        return ExitCode::FAILURE;
    }
    let mut environment = Vec::new();
    for (name, value) in std::env::vars_os() {
        let (Ok(name), Ok(value)) = (name.into_string(), value.into_string()) else {
            eprintln!("setjoind: environment names and values must be UTF-8");
            return ExitCode::FAILURE;
        };
        environment.push((name, value));
    }
    let env_get = |k: &str| {
        environment
            .iter()
            .rev()
            .find(|(name, _)| name == k)
            .map(|(_, value)| value.as_str())
    };
    let settings = match load_runtime_settings(&environment) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("setjoind: {error}");
            return ExitCode::FAILURE;
        }
    };
    if env_get("SETJOIN_CONFIG").is_some_and(|path| !path.is_empty()) {
        if let Err(error) = settings.validate_for(subsystems) {
            eprintln!("setjoind: {error}");
            return ExitCode::FAILURE;
        }
    } else if subsystems.auth {
        if let Err(error) = settings.validate_credentials(true) {
            eprintln!("setjoind: {error}");
            return ExitCode::FAILURE;
        }
    }
    settings.install_startup_environment();

    if captured.is_active()
        && (subsystems.http || subsystems.protocols || subsystems.workers)
        && std::env::var("DB_DSN").is_ok_and(|dsn| !dsn.is_empty())
    {
        if let Err(error) = validate_activated_storage(&environment, &settings) {
            eprintln!("setjoind: {error}");
            return ExitCode::FAILURE;
        }
    }

    let configuration = match ConfigRuntime::new_ordered(environment, settings) {
        Ok(configuration) => Arc::new(configuration),
        Err(error) => {
            eprintln!("setjoind: {error}");
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            drop(captured);
            eprintln!("setjoind: {error}");
            return ExitCode::FAILURE;
        }
    };

    // Strict pre-bind schema check (`actual == expected`) BEFORE any listener binds.
    let boot_posture = match runtime.block_on(setjoin_boot::run_for_runtime_subsystems(subsystems))
    {
        Ok(posture) => Arc::new(posture),
        Err(refusal) => {
            drop(captured);
            return ExitCode::from(refusal.exit_code);
        }
    };

    let activated = match runtime.block_on(async { captured.into_activated() }) {
        Ok(activated) => activated,
        Err(err) => {
            eprintln!("setjoind: {err}");
            return ExitCode::FAILURE;
        }
    };

    let shutdown = CancellationToken::new();
    match runtime.block_on(run_subsystems(
        subsystems,
        configuration,
        activated,
        sd_notify,
        shutdown,
        boot_posture,
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("setjoind: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Build a [`RemoteAuthAuthority`] for non-`auth` edge nodes.
///
/// Never reads `JWT_SECRET` or `SM2_PRIVATE_KEY_FILE`: only public JWKS,
/// optional `DRIVE_NATIVE_TOKEN_SECRET`, and optional public-only
/// `SM2_PUBLIC_KEY_FILE` (`ProfileKeys::from_sm2_public_pem`).
fn build_remote_auth_authority(
    settings: &Settings,
) -> Result<Option<Arc<dyn AuthAuthority>>, String> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let Some(base_url) = env("AUTHSERVER_URL") else {
        return Ok(None);
    };
    let jwks_url = env("AUTHSERVER_JWKS_URL");
    let internal_key = settings.string("internal.api_key");
    let profile = env("CRYPTO_ALGORITHM_PROFILE").unwrap_or_default();
    let floor = if profile == "smx" { 16 } else { 32 };
    let drive_secret = env("DRIVE_NATIVE_TOKEN_SECRET").unwrap_or_default();
    if !drive_secret.is_empty() && drive_secret.len() < floor {
        return Err(format!(
            "DRIVE_NATIVE_TOKEN_SECRET must be at least {floor} characters"
        ));
    }
    let sm2_pub_pem = if matches!(profile.as_str(), "smx" | "hybrid") {
        env("SM2_PUBLIC_KEY_FILE")
            .map(std::fs::read_to_string)
            .transpose()
            .map_err(|_| "SM2_PUBLIC_KEY_FILE: unreadable key")?
    } else {
        None
    };
    let profile_keys = if !drive_secret.is_empty() || sm2_pub_pem.is_some() {
        Some(ProfileKeys::from_sm2_public_pem(
            sm2_pub_pem.as_deref(),
            (!drive_secret.is_empty()).then_some(drive_secret.as_bytes()),
        )?)
    } else {
        None
    };
    let remote =
        RemoteAuthAuthority::new(&base_url, jwks_url.as_deref(), internal_key, profile_keys)?;
    Ok(Some(Arc::new(remote)))
}

struct InProcessAuthBundle {
    authority: Arc<dyn AuthAuthority>,
    server: Arc<AuthServer>,
    config_listen: String,
    config_dsn: String,
    config_worker_dsn: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    shared_gate: Arc<setjoin_threat::Gate>,
    _watchers: setjoin_threat::Watchers,
    _saml_listener: Option<setjoin_identity::saml::Listener>,
    _rp_listener: Option<setjoin_identity::rp::Listener>,
    _ca_listener: Option<setjoin_auth::ca::CaListener>,
    auth_runtime: Option<setjoin_threat::RuntimeTasks>,
}

async fn init_in_process_auth(
    settings: &setjoin_boot::HostConfig,
    unified_with_http: bool,
    listen_hub: Option<&ListenHub>,
    boot_posture: Arc<setjoin_boot::BootPosture>,
) -> Result<InProcessAuthBundle, String> {
    let config = setjoin_auth::Config::from_host(settings, unified_with_http)?;

    let app_pool =
        AppPool::from_dsn(&config.dsn, 25).map_err(|e| format!("open auth request pool: {e}"))?;
    let admin_pool = config
        .worker_dsn
        .as_deref()
        .filter(|dsn| !dsn.trim().is_empty() && dsn.trim() != config.dsn.trim())
        .map(|dsn| AdminWorkerPool::from_dsn(dsn, 8))
        .transpose()
        .map_err(|e| format!("open auth worker pool: {e}"))?;
    let worker_pools =
        setjoin_threat::WorkerPools::from_dsns(&config.dsn, config.worker_dsn.as_deref())
            .map_err(|e| e.to_string())?;
    let geo = if config.geoip_path.is_empty() {
        None
    } else {
        match std::fs::read(&config.geoip_path)
            .map_err(|e| e.to_string())
            .and_then(|b| setjoin_authz::geoip::CountryDb::from_bytes(b, false, ""))
        {
            Ok(db) => Some(db),
            Err(error) => {
                eprintln!("auth GeoIP not loaded: {error}");
                None
            }
        }
    };
    let gate =
        setjoin_threat::Gate::load(app_pool.clone(), worker_pools, config.threat.clone(), geo)
            .await
            .map_err(|e| format!("auth threat gate init failed: {e}"))?;
    let watchers = if let Some(hub) = listen_hub {
        setjoin_threat::Watchers::start_with_hub(gate.clone(), hub)
            .await
            .map_err(|e| format!("auth threat watchers init failed: {e}"))?
    } else {
        setjoin_threat::Watchers::start(
            gate.clone(),
            &config.direct_dsn,
            &format!("setjoind-auth-{}", std::process::id()),
        )
        .await
        .map_err(|e| format!("auth threat watchers init failed: {e}"))?
    };

    let auth_runtime = if runtime::workers::listed("RUST_WORKERS_ON", "auth-runtime") {
        let tasks =
            setjoin_threat::RuntimeTasks::new(config.worker_dsn.as_deref().unwrap_or_default())
                .map_err(|e| e.to_string())?;
        eprintln!("auth-runtime armed: feed=30m token_gc=1m");
        Some(tasks)
    } else {
        None
    };

    let config_listen = config.listen.clone();
    let config_dsn = config.dsn.clone();
    let config_worker_dsn = config.worker_dsn.clone();
    let tls_cert = config.tls_cert.clone();
    let tls_key = config.tls_key.clone();

    let server = Arc::new(
        AuthServer::load_shared_with_hub(
            app_pool,
            admin_pool,
            config,
            unified_with_http,
            listen_hub.cloned(),
        )
        .await?
        .with_gate(gate.clone())
        .with_boot_posture(boot_posture),
    );
    let (saml_listener, rp_listener, ca_listener) = match listen_hub {
        Some(hub) => (
            server.start_saml_listener_with_hub(hub).await,
            server.start_rp_listener_with_hub(hub).await,
            server.start_ca_listener_with_hub(hub).await,
        ),
        None => (
            server.start_saml_listener().await,
            server.start_rp_listener().await,
            server.start_ca_listener(),
        ),
    };
    let authority: Arc<dyn AuthAuthority> = Arc::new(InProcessAuthAuthority::new(server.clone()));

    Ok(InProcessAuthBundle {
        authority,
        server,
        config_listen,
        config_dsn,
        config_worker_dsn,
        tls_cert,
        tls_key,
        shared_gate: gate,
        _watchers: watchers,
        _saml_listener: saml_listener,
        _rp_listener: rp_listener,
        _ca_listener: ca_listener,
        auth_runtime,
    })
}

fn build_auth_tls(
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> Result<Option<tokio_rustls::TlsAcceptor>, String> {
    let (Some(cert), Some(key)) = (cert_path, key_path) else {
        return Ok(None);
    };
    setjoin_auth::load_reloading_tls_config(cert, key).map(Some)
}

/// Compose and execute all enabled subsystems until shutdown.
pub async fn run_subsystems(
    subsystems: Subsystems,
    configuration: Arc<ConfigRuntime>,
    mut activated: Activated,
    sd_notify: SdNotify,
    shutdown: CancellationToken,
    boot_posture: Arc<setjoin_boot::BootPosture>,
) -> Result<(), String> {
    // Propagate every early return or dropped boot future to all child tasks.
    let _cancel_on_exit = shutdown.clone().drop_guard();
    if subsystems.is_empty() {
        return Err("at least one subsystem must be enabled".into());
    }
    activated.validate_for_subsystems(subsystems)?;
    if shutdown.is_cancelled() {
        return Ok(());
    }

    // Spawn ONE shared DB_DIRECT_DSN ListenHub for all subsystems in this process.
    let direct_dsn = runtime::shared_listen_hub_dsn(|name| std::env::var(name))?;
    let (listen_hub, _hub_guard) = direct_dsn
        .map(spawn_listen_hub)
        .transpose()
        .map_err(|e| format!("listen hub init failed: {e}"))?
        .unzip();
    if let Some(hub) = &listen_hub {
        let first_connection = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            result = tokio::time::timeout(Duration::from_secs(5), hub.wait_connected()) => result,
        };
        // IMAP must have a live policy and revocation feed before admitting
        // sessions. The same hub handles later reconnects.
        if (activated.imap.is_some() || activated.imaps.is_some())
            && !matches!(first_connection, Ok(Ok(())))
        {
            return Err("IMAP requires a live DB_DIRECT_DSN for policy notifications".into());
        }
    }

    // Auth-only mode (`--subsystems=auth`): bind standalone auth listener or Slot::Auth.
    if subsystems.auth && !subsystems.http && !subsystems.protocols && !subsystems.workers {
        let mut auth = init_in_process_auth(
            &configuration.startup_settings(),
            false,
            listen_hub.as_ref(),
            boot_posture.clone(),
        )
        .await?;
        let listener = match activated.auth.take() {
            Some(listener) => listener,
            None => TcpListener::bind(&auth.config_listen)
                .await
                .map_err(|e| format!("auth listen {}: {e}", auth.config_listen))?,
        };
        let tls = build_auth_tls(auth.tls_cert.as_deref(), auth.tls_key.as_deref())?;
        let bound = listener
            .local_addr()
            .map_err(|e| format!("auth listener address: {e}"))?;
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .map_err(|e| format!("SIGHUP registration: {e}"))?;
        // The standalone notification drain uses the resolved auth/YAML
        // configuration even when workers are on another node (#548).
        let resolved_worker = auth.config_worker_dsn.clone().or_else(|| {
            let s = configuration.startup_settings().string("db.worker_dsn");
            (!s.is_empty()).then_some(s)
        });
        let notify_pool = resolved_worker
            .as_deref()
            .map(|dsn| setjoin_pg::WorkerPool::from_dsn(dsn, 4))
            .transpose()
            .map_err(|e| format!("open notify worker pool: {e}"))?;
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let stop_signal = shutdown_signal()?;
        tokio::pin!(stop_signal);
        let mut active = tokio::task::JoinSet::new();
        if let Some(tasks) = auth.auth_runtime.take() {
            let stop = shutdown.clone();
            active.spawn(async move {
                tasks.run_until(stop.cancelled_owned()).await;
            });
        }
        if let Some(db) = notify_pool {
            let stop = shutdown.clone();
            let worker = crate::notify_drain::NotifyIntentDrain::new(db);
            active.spawn(async move {
                worker.run_standalone_auth(stop.cancelled_owned()).await;
            });
        }
        let serve_stop = shutdown.clone();
        let server = auth.server.clone();
        active.spawn(async move {
            // A listener that exits independently also stops its peers.
            let _on_exit = serve_stop.clone().drop_guard();
            setjoin_auth::serve_http_until(server, listener, tls, serve_stop.cancelled_owned())
                .await;
        });
        eprintln!("setjoind: auth listening on {bound}");
        let readiness = sd_notify.notify_ready_or_cancel(&shutdown);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = &mut stop_signal => break,
                sig = hup.recv() => {
                    if sig.is_none() {
                        break;
                    }
                    match auth.server.reload() {
                        Ok(()) => eprintln!("auth config reload: rearmed=[internal_api_key]"),
                        Err(error) => eprintln!("setjoind: auth reload failed: {error}"),
                    }
                }
            }
        }
        shutdown.cancel();
        let _ = sd_notify.notify_stopping();
        tokio::time::timeout(DEFAULT_DRAIN_TIMEOUT, async move {
            while let Some(result) = active.join_next().await {
                result.map_err(|err| format!("auth task join error: {err}"))?;
            }
            drop(auth);
            if let Some(hub) = listen_hub {
                hub.shutdown().await;
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "auth shutdown deadline expired")??;
        eprintln!("setjoind: shutting down");
        return readiness.map_err(|err| format!("sd_notify READY failed: {err}"));
    }

    // Co-located auth (when `subsystems.auth` is active alongside other subsystems)
    // OR RemoteAuthAuthority (when `subsystems.auth` is false).
    let (mut auth_bundle, auth_authority, shared_gate, standalone_auth_listener) =
        if subsystems.auth {
            let bundle = init_in_process_auth(
                &configuration.startup_settings(),
                subsystems.http,
                listen_hub.as_ref(),
                boot_posture.clone(),
            )
            .await?;
            let authority = bundle.authority.clone();
            let gate = bundle.shared_gate.clone();
            // In unified mode (`http` + `auth`), `auth` does NOT bind LISTEN_ADDR;
            // only bind standalone auth if `http` is disabled OR systemd explicitly
            // passed a dedicated `Slot::Auth` descriptor.
            let auth_listener = if !subsystems.http {
                Some(match activated.auth.take() {
                    Some(l) => l,
                    None => TcpListener::bind(&bundle.config_listen)
                        .await
                        .map_err(|e| format!("auth listen {}: {e}", bundle.config_listen))?,
                })
            } else {
                activated.auth.take()
            };
            (Some(bundle), Some(authority), Some(gate), auth_listener)
        } else {
            let remote = if subsystems.http || subsystems.protocols {
                build_remote_auth_authority(&configuration.startup_settings())?
            } else {
                None
            };
            (None, remote, None, None)
        };

    // If we have an explicit standalone auth listener alongside other subsystems
    // (e.g. `--subsystems=auth,workers` or explicit `Slot::Auth`), bind and build
    // TLS BEFORE `READY=1`, then pass the serve task into `RuntimeOptions::extra_tasks`
    // so it drains concurrently within the single 30-second shutdown budget BEFORE
    // `listen_hub` shuts down.
    // A failed boot drops these futures without accepting queued connections
    // or starting the drains.
    let mut extra_tasks: Vec<DeferredTask> = Vec::new();
    // Absorb `setjoin_threat::RuntimeTasks` into supervised graceful shutdown (#549).
    if let Some(tasks) = auth_bundle.as_mut().and_then(|b| b.auth_runtime.take()) {
        let stop = shutdown.clone();
        extra_tasks.push(Box::pin(async move {
            tasks.run_until(stop.cancelled_owned()).await;
        }));
    }
    if let (Some(bundle), Some(listener)) = (&auth_bundle, standalone_auth_listener) {
        let tls = build_auth_tls(bundle.tls_cert.as_deref(), bundle.tls_key.as_deref())?;
        let bound = listener
            .local_addr()
            .map_err(|e| format!("auth listener address: {e}"))?;
        eprintln!("setjoind: auth listening on {bound}");
        let server = bundle.server.clone();
        let stop = shutdown.clone();
        extra_tasks.push(Box::pin(async move {
            setjoin_auth::serve_http_until(server, listener, tls, stop.cancelled_owned()).await;
        }));
    }

    // Wave 2.1 (#548): run NotifyIntentDrain unconditionally whenever any
    // subsystem that can invoke app_notify is active, using resolved config DSN.
    let resolved_dsn = auth_bundle
        .as_ref()
        .map(|b| b.config_dsn.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let s = configuration.startup_settings().string("db.dsn");
            (!s.is_empty()).then_some(s)
        })
        .or_else(|| std::env::var("DB_DSN").ok().filter(|s| !s.is_empty()));
    let resolved_worker = auth_bundle
        .as_ref()
        .and_then(|b| b.config_worker_dsn.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let s = configuration.startup_settings().string("db.worker_dsn");
            (!s.is_empty()).then_some(s)
        })
        .or_else(|| {
            std::env::var("DB_WORKER_DSN")
                .ok()
                .filter(|s| !s.is_empty())
        });
    let enc_key = std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default();
    let hmac_key = std::env::var("AUDIT_HMAC_KEY").unwrap_or_default();
    let pool_size = || {
        std::env::var("GATEWAY_DB_POOL")
            .ok()
            .map_or(Ok(8), |v| v.parse::<usize>())
            .map_err(|e| format!("GATEWAY_DB_POOL: {e}"))
    };
    let keyed = !enc_key.is_empty() || !hmac_key.is_empty();
    let injected_worker_pool = resolved_worker
        .as_deref()
        .map(|dsn| {
            let pool = setjoin_pg::WorkerPool::from_dsn(dsn, pool_size()?.max(2))
                .map_err(|e| format!("open capability WorkerPool: {e}"))?;
            Ok::<_, String>(if keyed {
                pool.with_audit_keys(enc_key.clone(), hmac_key.clone())
            } else {
                pool
            })
        })
        .transpose()?;
    if !subsystems.workers {
        if let Some(pool) = injected_worker_pool.clone() {
            let stop = shutdown.clone();
            let drainer = crate::notify_drain::NotifyIntentDrain::new(pool);
            extra_tasks.push(Box::pin(async move {
                drainer.run_until(stop.cancelled_owned()).await;
            }));
        }
    }
    let injected_tx_factory = if let Some(dsn) = resolved_dsn
        .as_deref()
        .filter(|_| subsystems.http || subsystems.protocols)
    {
        let mut app_pool = setjoin_pg::AppPool::from_dsn(dsn, pool_size()?)
            .map_err(|e| format!("open capability AppPool: {e}"))?;
        if keyed {
            app_pool = app_pool.with_audit_keys(enc_key, hmac_key);
        }
        let (watch_tx, watch_rx) = tokio::sync::watch::channel(false);
        let (factory, listener) = setjoin_authz::policy_runtime::runtime_tx_factory(
            app_pool,
            injected_worker_pool
                .as_ref()
                .map(setjoin_pg::WorkerPool::admin_pool),
            listen_hub.as_ref(),
            watch_rx,
        )
        .await?;
        if let Some(handle) = listener {
            let stop = shutdown.clone();
            extra_tasks.push(Box::pin(async move {
                stop.cancelled().await;
                drop(watch_tx);
                let _ = handle.await;
            }));
        }
        Some(factory)
    } else {
        None
    };
    let options = RuntimeOptions {
        auth_authority,
        listen_hub,
        shared_threat_gate: shared_gate,
        extra_tasks,
        tx_factory: injected_tx_factory,
        worker_pool: injected_worker_pool,
        ..RuntimeOptions::new(subsystems, activated, sd_notify, shutdown, boot_posture)
    };

    let result = run_with_options(configuration, options).await;
    drop(auth_bundle);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_rejects_explicit_owner_before_installing_settings() {
        assert!(load_runtime_settings(&[]).is_ok());
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("host.yaml");
        std::fs::write(&config, "db:\n  owner_dsn: 'user=operator'\n").unwrap();
        for setting in [
            ("DB_OWNER_DSN".into(), String::new()),
            ("DB_OWNER_DSN".into(), "user=operator".into()),
            ("SETJOIN_CONFIG".into(), config.display().to_string()),
        ] {
            assert_eq!(
                load_runtime_settings(&[setting]).err().as_deref(),
                Some("DB_OWNER_DSN must be absent from runtime units")
            );
        }
    }

    #[test]
    fn cli_parses_subsystems_flag_equals_and_space_forms() {
        assert_eq!(
            parse_cli(["setjoind", "--subsystems=all"], None).unwrap(),
            CliAction::Run(Subsystems::ALL)
        );
        assert_eq!(
            parse_cli(["setjoind", "--subsystems", "http,protocols,workers"], None).unwrap(),
            CliAction::Run(Subsystems {
                http: true,
                auth: false,
                protocols: true,
                workers: true,
            })
        );
        assert_eq!(
            parse_cli(["setjoind", "--subsystems=auth"], None).unwrap(),
            CliAction::Run(Subsystems {
                http: false,
                auth: true,
                protocols: false,
                workers: false,
            })
        );
        assert_eq!(
            parse_cli(["setjoind", "--version"], None).unwrap(),
            CliAction::Version
        );
        assert_eq!(
            parse_cli(["setjoind", "-V"], None).unwrap(),
            CliAction::Version
        );
    }

    #[test]
    fn cli_env_and_default_selection() {
        assert_eq!(
            parse_cli(["setjoind"], Some("workers")).unwrap(),
            CliAction::Run(Subsystems {
                http: false,
                auth: false,
                protocols: false,
                workers: true,
            })
        );
        assert_eq!(
            parse_cli(["custom-host"], None).unwrap(),
            CliAction::Run(Subsystems::ALL)
        );
        // CLI flag overrides env var.
        assert_eq!(
            parse_cli(["setjoind", "--subsystems=http"], Some("workers")).unwrap(),
            CliAction::Run(Subsystems {
                http: true,
                auth: false,
                protocols: false,
                workers: false,
            })
        );
    }

    #[test]
    fn cli_fails_closed_on_duplicate_conflicting_or_unknown_flags() {
        assert!(parse_cli(["setjoind", "--subsystems=http", "--subsystems=auth"], None).is_err());
        assert!(parse_cli(
            ["setjoind", "--subsystems=http", "--subsystems", "http"],
            None
        )
        .is_err());
        assert!(parse_cli(["setjoind", "--subsystems"], None).is_err());
        assert!(parse_cli(["setjoind", "--subsystems=bogus"], None).is_err());
        assert!(parse_cli(["setjoind", "--subsystems=all,http"], None).is_err());
        assert!(parse_cli(["setjoind", "--unknown"], None).is_err());
        assert!(parse_cli(["setjoind", "--version", "--subsystems=all"], None).is_err());
        assert!(parse_cli(["setjoind"], Some("invalid_subsystem")).is_err());
    }
}
