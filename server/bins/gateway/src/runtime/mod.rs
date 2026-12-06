//! Reusable server runtime extracted from `bins/gateway/src/main.rs` (#543).
//!
//! Both `setjoin-server` (legacy wrapper) and `setjoind` (unified binary with
//! `--subsystems=all|http,auth,protocols,workers`) execute through
//! [`run_with_options`], parameterized by [`RuntimeOptions`].

pub mod routes;
pub mod workers;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use setjoin_authz::auth_authority::AuthAuthority;
use setjoin_boot::Subsystems;
use setjoin_pg::workers::WorkerDatabase;
use setjoin_pg::{ListenHub, ScopedExecutor};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::activation::{Activated, SdNotify};
use crate::{Config, Gateway, TrustedProxies};

/// Default unified graceful shutdown drain budget across all active subsystems.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Composition inputs for [`run_with_options`].
pub struct RuntimeOptions {
    pub subsystems: Subsystems,
    pub auth_authority: Option<Arc<dyn AuthAuthority>>,
    pub listen_hub: Option<ListenHub>,
    pub activated: Activated,
    pub sd_notify: SdNotify,
    pub shutdown: CancellationToken,
    pub allow_route_inventory_env: bool,
    /// Permit reading `JWT_SECRET` / `SM2_PRIVATE_KEY_FILE` in legacy JWKS mode.
    /// Set to `false` on non-`auth` `setjoind` nodes (#543).
    pub allow_private_keys: bool,
    pub shared_threat_gate: Option<Arc<setjoin_threat::Gate>>,
    pub reload_auth_on_sighup: bool,
    pub drain_timeout: Duration,
    /// Additional caller-owned tasks (e.g. standalone auth listener) to drain
    /// concurrently inside the single `drain_timeout` window before `listen_hub`
    /// tears down (#543).
    pub extra_tasks: Vec<tokio::task::JoinHandle<()>>,
    pub boot_posture: Arc<setjoin_boot::BootPosture>,
    /// Start `NotifyIntentDrain` unconditionally when `subsystems.workers` and
    /// `DB_DSN` are configured (true in `setjoind`, false in legacy `setjoin-server`
    /// which gates it on `RUST_WORKERS_ON=notify-intent-drain`).
    pub always_run_notify_drain: bool,
    /// Start the durable WorkQueue scheduled-action consumer automatically under
    /// `subsystems.workers` (false in legacy `setjoin-server` unless opted in via
    /// `RUST_WORKERS_ON=work-queue`).
    pub enable_work_queue: bool,
    /// Use distributed `SKIP LOCKED` `worker_schedules` leases instead of legacy
    /// session advisory locks (`SETJOIN_SCHEDULE_LEASES=on|off`).
    pub use_schedule_leases: bool,
    /// Run fail-closed `WorkerSupervisor::boot` `BYPASSRLS` check BEFORE `READY=1`
    /// whenever `subsystems.workers` is active with a database DSN (#549).
    pub require_worker_bypassrls: bool,
    /// Optional long-lived capability `TxFactory` injected by `setjoind`.
    pub tx_factory: Option<setjoin_authz::principals::TxFactory>,
    /// Optional long-lived `WorkerPool` injected by `setjoind`.
    pub worker_pool: Option<setjoin_pg::WorkerPool>,
}

impl RuntimeOptions {
    /// Legacy `setjoin-server` defaults.
    pub fn legacy(
        activated: Activated,
        sd_notify: SdNotify,
        boot_posture: Arc<setjoin_boot::BootPosture>,
    ) -> Self {
        let schedule_leases = matches!(
            std::env::var("SETJOIN_SCHEDULE_LEASES")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("on" | "true" | "1")
        );
        Self {
            subsystems: Subsystems::ALL,
            auth_authority: None,
            listen_hub: None,
            activated,
            sd_notify,
            shutdown: CancellationToken::new(),
            allow_route_inventory_env: true,
            allow_private_keys: true,
            shared_threat_gate: None,
            reload_auth_on_sighup: false,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            extra_tasks: Vec::new(),
            boot_posture,
            // Wave 2.1 (#548): run NotifyIntentDrain unconditionally in default
            // setjoin-server so app_notify never strands intents; honor the
            // legacy idle matrix (RUST_WORKERS_ON="" + GO_WORKERS_OFF=notify-intent-drain).
            always_run_notify_drain: !(std::env::var("RUST_WORKERS_ON").as_deref() == Ok("")
                && workers::listed("GO_WORKERS_OFF", crate::notify_drain::NAME)),
            enable_work_queue: false,
            use_schedule_leases: schedule_leases,
            require_worker_bypassrls: schedule_leases || workers::blob_cleanup_enabled(),
            tx_factory: None,
            worker_pool: None,
        }
    }
}

/// Legacy `setjoin-server` binary entry point (preserves 100% of existing
/// `bins/gateway` startup, validation, and CLI contracts).
pub fn run_legacy_cli() -> ExitCode {
    setjoin_tls::install_default_provider();
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--version")) {
        println!("setjoin-server {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let sd_notify = SdNotify::from_env_and_scrub();
    if let Some(err) = crate::acme::retirement_error_from_env() {
        eprintln!("setjoin-gateway: {err}");
        return ExitCode::FAILURE;
    }
    let environment: Vec<(String, String)> = std::env::vars().collect();
    let env_get = |k: &str| {
        environment
            .iter()
            .rev()
            .find(|(name, _)| name == k)
            .map(|(_, value)| value.as_str())
    };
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
    let socket_activated = env_get("LISTEN_PID")
        .is_some_and(|pid| pid == std::process::id().to_string())
        && env_get("LISTEN_FDS")
            .and_then(|fds| fds.parse::<usize>().ok())
            .is_some_and(|n| n > 0);
    let settings = match crate::configuration::Settings::load_ordered(&environment) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("setjoin-gateway: {error}");
            return ExitCode::FAILURE;
        }
    };
    if env_get("SETJOIN_CONFIG").is_some_and(|path| !path.is_empty()) {
        if let Err(error) = settings.validate() {
            eprintln!("setjoin-gateway: {error}");
            return ExitCode::FAILURE;
        }
    }
    settings.install_startup_environment();
    let db_backed = std::env::var("DB_DSN").ok().is_some_and(|s| !s.is_empty());
    if db_backed && socket_activated {
        if !explicit_worm_env {
            eprintln!(
                "setjoin-gateway: systemd-activated gateway requires explicit WORM_MODE (empty when disabled) in gateway.env; run upgrade.sh refresh-gateway-env before activating"
            );
            return ExitCode::FAILURE;
        }
        let worm = crate::compliance::WormConfig::from_settings(&settings);
        if worm.mode_enabled && !explicit_storage_env {
            eprintln!(
                "setjoin-gateway: WORM_MODE is enabled in gateway settings, but no S3_*/MINIO_* storage settings were loaded; run upgrade.sh refresh-gateway-env before activating"
            );
            return ExitCode::FAILURE;
        }
    }
    let configuration = match crate::configuration::Runtime::new_ordered(environment, settings) {
        Ok(configuration) => Arc::new(configuration),
        Err(error) => {
            eprintln!("setjoin-gateway: {error}");
            return ExitCode::FAILURE;
        }
    };
    // Capture + FD_CLOEXEC inherited systemd descriptors BEFORE building the
    // Tokio runtime so FD 3+ is never Tokio's own epoll/eventfd descriptor.
    let captured = match crate::activation::capture_from_env() {
        Ok(captured) => captured,
        Err(err) => {
            eprintln!("setjoin-gateway: {err}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("setjoin-gateway: {error}");
            return ExitCode::FAILURE;
        }
    };
    let boot_posture = match runtime.block_on(setjoin_boot::run()) {
        Ok(posture) => Arc::new(posture),
        Err(refusal) => {
            drop(captured);
            return ExitCode::from(refusal.exit_code);
        }
    };
    let activated = match runtime.block_on(async { captured.into_activated() }) {
        Ok(activated) => activated,
        Err(err) => {
            eprintln!("setjoin-gateway: {err}");
            return ExitCode::FAILURE;
        }
    };
    let options = RuntimeOptions::legacy(activated, sd_notify, boot_posture);
    match runtime.block_on(run_with_options(configuration, options)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("setjoin-gateway: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Run the selected non-standalone-auth subsystems (`http`, `protocols`,
/// `workers`) with shared [`AuthAuthority`], shared [`ListenHub`], socket
/// activation, `sd_notify`, and a unified concurrent graceful drain.
pub async fn run_with_options(
    configuration: Arc<crate::configuration::Runtime>,
    mut options: RuntimeOptions,
) -> Result<(), String> {
    setjoin_tls::install_default_provider();
    // Guard caller-provided extra_tasks (e.g. setjoind auth_runtime / standalone
    // auth listener) so any early boot failure cancels shutdown and aborts them
    // cleanly instead of leaving detached JoinHandles running.
    struct ExtraTasksGuard {
        shutdown: CancellationToken,
        handles: Vec<tokio::task::JoinHandle<()>>,
    }
    impl ExtraTasksGuard {
        fn take(mut self) -> Vec<tokio::task::JoinHandle<()>> {
            std::mem::take(&mut self.handles)
        }
    }
    impl Drop for ExtraTasksGuard {
        fn drop(&mut self) {
            if !self.handles.is_empty() {
                self.shutdown.cancel();
                for h in self.handles.drain(..) {
                    h.abort();
                }
            }
        }
    }
    let extra_tasks_guard = ExtraTasksGuard {
        shutdown: options.shutdown.clone(),
        handles: std::mem::take(&mut options.extra_tasks),
    };

    let subsystems = options.subsystems;
    if subsystems.is_empty() {
        return Err("at least one subsystem must be enabled".into());
    }
    options.activated.validate_for_subsystems(subsystems)?;
    if let Some(err) = crate::acme::retirement_error_from_env() {
        return Err(err);
    }
    if !options.allow_route_inventory_env
        && std::env::var("GATEWAY_ROUTE_INVENTORY")
            .ok()
            .is_some_and(|v| !v.is_empty())
    {
        return Err(
            "GATEWAY_ROUTE_INVENTORY is retired in setjoind; unified routing is always active"
                .into(),
        );
    }

    let mut reload_signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("SIGHUP registration: {e}"))?;
    let mut settings = configuration.startup_settings();
    let configuration_exec = std::env::var("DB_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|dsn| ScopedExecutor::from_dsn(&dsn, 2).map_err(|e| e.0))
        .transpose()?;
    configuration
        .refresh_proxies(configuration_exec.as_ref())
        .await;

    let listen = std::env::var("GATEWAY_LISTEN").unwrap_or_else(|_| "127.0.0.1:8090".into());
    if std::env::var("GATEWAY_UPSTREAM")
        .ok()
        .is_some_and(|v| !v.is_empty())
    {
        eprintln!(
            "setjoin-gateway: WARNING: GATEWAY_UPSTREAM is deprecated and ignored (Go mailserver forwarding has been removed)"
        );
    }
    let trusted = std::env::var("GATEWAY_TRUSTED_PROXIES").unwrap_or_default();
    match std::env::var("GATEWAY_ENABLED").as_deref() {
        Err(_) | Ok("") | Ok("true") | Ok("1") => {}
        Ok("false") | Ok("0") => {
            return Err(
                "GATEWAY_ENABLED=false is no longer supported; legacy Go proxy-all mode has been removed"
                    .into(),
            );
        }
        _ => return Err("GATEWAY_ENABLED must be true/false or 1/0".into()),
    }

    let activated = options.activated;
    if subsystems.http {
        crate::tls_runtime::guard_activation(
            &|name| std::env::var(name).ok(),
            activated.https.is_some(),
        )?;
    }
    let tls_frontend = if subsystems.http && activated.https.is_some() {
        let verifier = crate::tls_runtime::client_verifier(configuration_exec.as_ref()).await?;
        Some(
            setjoin_tls::Frontend::from_env_with_client_verifier(
                &|name| std::env::var(name).ok(),
                verifier,
            )?
            .ok_or(
                "the https descriptor requires TLS_CERT/TLS_KEY (or TLS_CERT_FILE/TLS_KEY_FILE)",
            )?,
        )
    } else {
        None
    };

    let federation = if subsystems.protocols {
        setjoin_federation::runtime::Runtime::prepare(activated.federation, &|name| {
            std::env::var(name).ok()
        })?
    } else {
        None
    };
    let federation_reaper = if subsystems.workers {
        setjoin_federation::runtime::reaper_from_env(&|name| std::env::var(name).ok())?
    } else {
        None
    };
    let webhook = if subsystems.http || subsystems.protocols || subsystems.workers {
        workers::webhook_dispatcher()?
    } else {
        None
    };
    let outbound = if subsystems.workers {
        crate::smtp_outbound::from_environment().await?
    } else {
        None
    };
    let migration_runner = if subsystems.workers {
        workers::migration_runner(webhook.as_ref()).await?
    } else {
        None
    };
    let session_worker = if subsystems.workers {
        workers::session_worker()?
    } else {
        None
    };
    let backup = if subsystems.workers {
        setjoin_backup::worker::Engine::from_environment()?
    } else {
        None
    };
    let recovery = if subsystems.workers && !options.use_schedule_leases {
        workers::recovery_worker()?
    } else {
        None
    };
    let recovery_cleanup_store = if subsystems.workers
        && options.use_schedule_leases
        && workers::listed("RUST_WORKERS_ON", crate::recovery_worker::NAME)
    {
        Some(Arc::new(crate::recovery_worker::S3Store::from_env()?))
    } else {
        None
    };
    let chat_reaper = if subsystems.workers && !options.use_schedule_leases {
        workers::chat_reaper()?
    } else {
        None
    };
    let chat_unfurl_reap_supervised = subsystems.workers
        && options.use_schedule_leases
        && workers::listed("RUST_WORKERS_ON", "chat-unfurl-reap");
    let booking_expiry = if subsystems.workers {
        workers::booking_expiry()?
    } else {
        None
    };
    let user_risk = if subsystems.workers {
        workers::user_risk_worker()?
    } else {
        None
    };
    let subscription_sync = if subsystems.workers {
        workers::subscription_sync()?
    } else {
        None
    };
    let (webhook_publications, webhook_retry) = if subsystems.workers {
        workers::webhook_workers(webhook.as_ref())?
    } else {
        (None, None)
    };
    let notify_drain = if subsystems.workers || options.always_run_notify_drain {
        workers::notify_drain_worker(options.always_run_notify_drain)?
    } else {
        None
    };
    let work_queue = if subsystems.workers {
        workers::work_queue_worker(options.enable_work_queue, options.listen_hub.clone()).await?
    } else {
        None
    };
    let secevents = if subsystems.workers {
        workers::secevents_worker()?
    } else {
        None
    };
    let tls_rpt = if subsystems.workers {
        workers::tls_rpt_worker()?
    } else {
        None
    };
    let smime_cache = Arc::new(setjoin_mail_security::smime::trust::TrustCache::new());
    let smtp_active =
        subsystems.protocols && (activated.smtp.is_some() || activated.smtps.is_some());
    let smime_trust = if smtp_active || subsystems.workers {
        workers::smime_trust_listener(smime_cache.clone(), smtp_active)?
    } else {
        smime_cache.set_cached(false);
        None
    };
    let spam_trainer = if subsystems.workers {
        workers::spam_trainer_worker()?
    } else {
        None
    };
    let mut push_drain = if subsystems.workers {
        workers::push_drain_worker()?.map(Arc::new)
    } else {
        None
    };
    let meet_reconcile = if subsystems.workers {
        workers::meet_reconcile_worker()?
    } else {
        None
    };
    let dmarc_report = if subsystems.workers {
        workers::dmarc_report_worker().await?
    } else {
        None
    };
    let approval = if subsystems.workers {
        workers::approval_worker()?
    } else {
        None
    };
    let guests = if subsystems.http || subsystems.workers {
        workers::guest_lifecycle()?
    } else {
        None
    };
    let drive_watch = if subsystems.workers {
        workers::drive_watch_worker()?
    } else {
        None
    };
    let drive_maintenance = if subsystems.workers {
        workers::drive_maintenance_worker()?
    } else {
        None
    };
    let drive_preview = if subsystems.workers {
        workers::drive_preview_worker()?
    } else {
        None
    };
    let blob_cleanup_store = if subsystems.workers {
        workers::blob_cleanup_store()?
    } else {
        None
    };
    let (mail_work, mailbox_lifecycle) = if subsystems.workers {
        workers::mail_worker_adapters(webhook.as_ref()).await?
    } else {
        (None, None)
    };
    let exchange_deletion = if subsystems.workers {
        workers::exchange_deletion_worker()?
    } else {
        None
    };
    let mut admin_jobs = if subsystems.workers {
        Some(workers::admin_job_workers()?)
    } else {
        None
    };
    let hub_reserve = if options.listen_hub.is_some() {
        Duration::from_secs(2)
    } else {
        Duration::ZERO
    };
    let promote_store = blob_cleanup_store.clone().or_else(|| {
        crate::recovery_worker::S3Store::from_env()
            .ok()
            .map(Arc::new)
    });
    let worm_enabled = matches!(
        crate::blob_retention::config(),
        crate::blob_retention::Config::On(_)
    );
    let search_caps = if subsystems.http || subsystems.workers {
        match configuration_exec.as_ref() {
            Some(exec) => setjoin_search::probe_pg_capabilities_exec(exec)
                .await
                .unwrap_or_default(),
            None => setjoin_search::PgSearchCapabilities::default(),
        }
    } else {
        setjoin_search::PgSearchCapabilities::default()
    };
    let mut search_runtime_raw = setjoin_search::SearchRuntime::from_env(search_caps);
    let tier2_search_enabled = search_runtime_raw.config().tier2_enabled;
    if tier2_search_enabled {
        let health = search_runtime_raw.health();
        if !health.is_healthy() {
            eprintln!(
                "setjoin-gateway: Tier-2 search enabled but degraded ({health:?}); falling back to Tier-1 PostgreSQL baseline"
            );
        }
    }
    let configured_workers = std::env::var("RUST_WORKERS_ON").unwrap_or_default();
    let need_supervisor = subsystems.workers
        && (options.require_worker_bypassrls
            || options.use_schedule_leases
            || work_queue.is_some()
            || promote_store.is_some()
            || recovery_cleanup_store.is_some()
            || chat_unfurl_reap_supervised
            || push_drain.is_some()
            || tier2_search_enabled
            || admin_jobs
                .as_ref()
                .is_some_and(|a| a.bulk.is_some() || a.eap.is_some()));

    // Wave 2.2 (#549): fail-closed WorkerSupervisor::boot() BYPASSRLS check
    // BEFORE spawning any worker task or signalling READY=1.
    let mut supervisor = if need_supervisor {
        let worker_dsn = std::env::var("DB_WORKER_DSN").unwrap_or_default();
        if options.worker_pool.is_some() || !worker_dsn.is_empty() {
            let owner_dsn = std::env::var("DB_OWNER_DSN").ok().filter(|s| !s.is_empty());
            let sup_drain = options
                .drain_timeout
                .saturating_sub(hub_reserve)
                .max(Duration::from_millis(200));
            let sup_cfg = crate::supervisor::SupervisorConfig::new(worker_dsn)
                .with_owner_dsn(owner_dsn)
                .with_audit_keys(
                    std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
                    std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
                )
                .with_listen_hub(options.listen_hub.clone())
                .with_drain_timeout(sup_drain)
                .with_worker_pool(options.worker_pool.clone());
            Some(crate::supervisor::WorkerSupervisor::boot(sup_cfg).await?)
        } else if (options.use_schedule_leases
            && requested_cron_tasks(&configured_workers, work_queue.is_some())
                .next()
                .is_some())
            || recovery_cleanup_store.is_some()
            || chat_unfurl_reap_supervised
            || !settings.string("db.dsn").is_empty()
        {
            return Err("DB_WORKER_DSN is required for scheduled workers".to_owned());
        } else {
            None
        }
    } else {
        None
    };

    // Wave 3.3 (#558): attach RemoteSearchEngine & WorkQueue on BOTH worker-bearing
    // and stateless HTTP-only follower nodes (`subsystems.http && !subsystems.workers`)
    // when Tier-2 search is enabled.
    let follower_worker_pool: Option<setjoin_pg::WorkerPool> = if tier2_search_enabled
        && supervisor.is_none()
        && subsystems.http
    {
        let pool = options.worker_pool.clone().or_else(|| {
            let fallback_dsn = std::env::var("DB_WORKER_DSN")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| std::env::var("DB_DSN").ok().filter(|s| !s.is_empty()));
            fallback_dsn.and_then(|dsn| setjoin_pg::WorkerPool::from_dsn(&dsn, 2).ok())
        });
        match pool {
            Some(pool) => match pool.verify_bypassrls().await {
                Ok(_) => Some(pool),
                Err(err) => {
                    eprintln!(
                        "setjoin-gateway: HTTP-only search worker pool failed BYPASSRLS verification ({err:?}); disabling follower leader discovery"
                    );
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };

    if tier2_search_enabled && !search_runtime_raw.config().rpc_secret.is_empty() {
        let resolver: Option<Arc<dyn setjoin_search::LeaderResolver>> = if let Some(url) =
            search_runtime_raw.config().leader_url_override.clone()
        {
            Some(Arc::new(setjoin_search::StaticLeaderResolver::new(url)))
        } else if let Some(sup) = supervisor.as_ref() {
            Some(Arc::new(setjoin_search::DbLeaderResolver::new(Arc::new(
                crate::supervisor::search_worker::WorkerPoolSearchDb::new(sup.ctx().pool.clone()),
            ))) as Arc<dyn setjoin_search::LeaderResolver>)
        } else {
            follower_worker_pool.as_ref().map(|pool| {
                Arc::new(setjoin_search::DbLeaderResolver::new(Arc::new(
                    crate::supervisor::search_worker::WorkerPoolSearchDb::new(pool.clone()),
                ))) as Arc<dyn setjoin_search::LeaderResolver>
            })
        };
        if let Some(resolver) = resolver {
            if let Ok(remote) = setjoin_search::RemoteSearchEngine::new(
                resolver,
                search_runtime_raw.config().rpc_secret.clone(),
                search_runtime_raw.config().query_timeout,
            ) {
                search_runtime_raw = search_runtime_raw.with_remote_tier2(Arc::new(remote));
            }
        }
    }
    let search_runtime = Arc::new(search_runtime_raw);
    let search_work_queue = if tier2_search_enabled {
        supervisor
            .as_ref()
            .map(|sup| sup.ctx().work_queue.clone())
            .or_else(|| {
                follower_worker_pool
                    .as_ref()
                    .map(|pool| setjoin_workqueue::WorkQueue::new(pool.clone()))
            })
    } else {
        None
    };
    let search_facade = if tier2_search_enabled {
        let explicit_app = std::env::var("DB_APP_DSN").ok().filter(|s| !s.is_empty());
        let facade_dsn = explicit_app
            .clone()
            .or_else(|| std::env::var("DB_DSN").ok().filter(|s| !s.is_empty()));
        match facade_dsn.and_then(|dsn| setjoin_pg::AppPool::from_dsn(&dsn, 4).ok()) {
            Some(pool) => {
                // Verify AppPool connectivity and non-bypass RLS posture at boot.
                let boot_ok = match setjoin_contracts::ids::ActorId::new(1) {
                    Ok(probe_actor) => {
                        let probe_principal = setjoin_pg::mint::user(
                            probe_actor,
                            setjoin_contracts::ids::Generation(1),
                        );
                        match pool.begin_user_read(&probe_principal).await {
                            Ok(mut tx) => {
                                let res = tx
                                    .query(
                                        "SELECT (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                                           FROM pg_catalog.pg_roles r WHERE r.rolname = current_user",
                                        &[],
                                    )
                                    .await;
                                let _ = tx.finish().await;
                                match res {
                                    Ok(rows) => {
                                        let non_bypass: bool = rows
                                            .first()
                                            .and_then(|r| r.try_get(0).ok())
                                            .unwrap_or(false);
                                        if !non_bypass {
                                            let role: String = rows
                                                .first()
                                                .and_then(|r| r.try_get(1).ok())
                                                .unwrap_or_else(|| "unknown".to_owned());
                                            eprintln!(
                                                "setjoin-gateway: Tier-2 search facade AppPool role '{role}' holds SUPERUSER/BYPASSRLS (configure DB_APP_DSN with a NOBYPASSRLS role); disabling Tier-2 facade and deferring to canonical Tier-1 PG"
                                            );
                                            false
                                        } else {
                                            true
                                        }
                                    }
                                    Err(err) => {
                                        eprintln!(
                                            "setjoin-gateway: Tier-2 search facade AppPool posture probe failed ({err:?}); disabling facade"
                                        );
                                        false
                                    }
                                }
                            }
                            Err(err) => {
                                eprintln!(
                                    "setjoin-gateway: Tier-2 search facade AppPool boot connect failed ({err:?}); disabling facade"
                                );
                                false
                            }
                        }
                    }
                    Err(_) => false,
                };
                if boot_ok {
                    Some(Arc::new(crate::search_facade::GatewaySearchFacade::new(
                        Arc::clone(&search_runtime),
                        pool,
                    )))
                } else {
                    None
                }
            }
            None => None,
        }
    } else {
        None
    };

    let cron = if subsystems.workers && !options.use_schedule_leases {
        workers::cron_scheduler(work_queue.is_some()).await?
    } else {
        None
    };
    if let Some(sup) = supervisor.as_mut() {
        let mut wq_consumer_spawned = false;
        let mut scheduled_tasks = build_supervised_schedule_tasks_with_extras(
            options.use_schedule_leases,
            &configured_workers,
            work_queue.is_some(),
            blob_cleanup_store.clone(),
            recovery_cleanup_store,
            chat_unfurl_reap_supervised,
        )?;
        if options.use_schedule_leases {
            scheduled_tasks.extend(crate::supervisor::schedule::agent_maintenance_tasks("UTC"));
        }
        if !scheduled_tasks.is_empty() {
            let runner = crate::supervisor::schedule::ScheduleRunner::new(
                scheduled_tasks,
                crate::supervisor::schedule::ScheduleRunnerConfig::default(),
            );
            runner.register_all(&sup.ctx().schedule_store).await?;
            sup.spawn("schedule-runner", move |ctx| runner.run(ctx));
        }
        // Durable staging promote recovery/verification (`BlobPromoteConsumer`) boots
        // whenever S3 storage is constructible (including default 127.0.0.1:9000) so
        // committed `blob.promote_recover` and `blob.promote_verify` intents never
        // stall unprocessed (#551). WORM arming and residual `blob.s3_reap_retry`
        // drain boot alongside when blob-cleanup, work-queue, or WORM is enabled (#549/#551).
        if let Some(store) = promote_store.clone() {
            let promote_consumer = crate::supervisor::worm::BlobPromoteConsumer::new(store.clone());
            sup.spawn("blob-promote-consumer", move |ctx| {
                promote_consumer.run(ctx)
            });
            if blob_cleanup_store.is_some() || work_queue.is_some() || worm_enabled {
                let worm_consumer = crate::supervisor::worm::WormArmConsumer::new(store.clone());
                sup.spawn("worm-arm-consumer", move |ctx| worm_consumer.run(ctx));
                let reap_consumer = crate::supervisor::worm::BlobReapRetryConsumer::new(store);
                sup.spawn("blob-reap-retry-consumer", move |ctx| {
                    reap_consumer.run(ctx)
                });
            }
            wq_consumer_spawned = true;
        }
        // Wave 3.2/3.3 (#557/#558): opt-in content-addressed extraction, SKIP LOCKED
        // single-writer search leader (indexing + lawful purge compaction), and
        // watermark-complete eDiscovery consumer (strictly OFF unless
        // SETJOIN_SEARCH_TIER2_ENABLED=true).
        if search_runtime.config().tier2_enabled {
            if let (Some(engine), Some(store)) = (search_runtime.tier2().cloned(), promote_store) {
                let single_flight = Arc::new(setjoin_search::ExtractionSingleFlight::default());
                let extract_consumer =
                    crate::supervisor::search_worker::SearchExtractConsumer::new(store.clone())
                        .with_single_flight(Arc::clone(&single_flight));
                sup.spawn("search-extract-consumer", move |ctx| {
                    extract_consumer.run(ctx)
                });
                let rpc_url = search_runtime
                    .config()
                    .node_rpc_url
                    .clone()
                    .unwrap_or_else(|| format!("http://{listen}"));
                // Start strictly non-leader until SearchLeaderElector acquires the lease.
                search_runtime.set_leader_active(false);
                let leader_elector = crate::supervisor::search_worker::SearchLeaderElector::new(
                    Arc::clone(&engine),
                    store,
                    rpc_url,
                    search_runtime.config().leader_lease_secs,
                )
                .with_single_flight(single_flight)
                .with_freshness_fence(search_runtime.freshness_fence().clone())
                .with_leader_gate(search_runtime.leader_gate());
                sup.spawn("search-leader-elector", move |ctx| leader_elector.run(ctx));
                let edisc_engine: Option<Arc<dyn setjoin_search::SearchEngine>> =
                    Some(Arc::clone(&engine) as Arc<dyn setjoin_search::SearchEngine>);
                let ediscovery_consumer =
                    crate::supervisor::search_worker::SearchEdiscoveryConsumer::new(edisc_engine)
                        .with_local_tantivy(engine);
                sup.spawn("search-ediscovery-consumer", move |ctx| {
                    ediscovery_consumer.run(ctx)
                });
                wq_consumer_spawned = true;
            }
        }
        // Wire durable WorkQueue + legacy SKIP LOCKED drain consumer for
        // bulk_role_jobs, eap_apply_jobs, and guest_notification_intents,
        // taking ownership so standalone loops are not duplicated.
        let sup_bulk = admin_jobs.as_mut().and_then(|a| a.bulk.take());
        let sup_eap = admin_jobs.as_mut().and_then(|a| a.eap.take());
        let sup_push = push_drain.take();
        if sup_bulk.is_some() || sup_eap.is_some() || sup_push.is_some() {
            let legacy_consumer =
                crate::supervisor::legacy::LegacyJobDrainConsumer::new(sup_bulk, sup_eap, sup_push);
            sup.spawn("legacy-job-drain", move |ctx| legacy_consumer.run(ctx));
            wq_consumer_spawned = true;
        }
        // Reclaim expired WorkQueue leases whenever supervised WorkQueue
        // consumers are active without the standalone `work-queue` worker.
        if wq_consumer_spawned && work_queue.is_none() {
            sup.spawn("work-reclaim-expired", |ctx| async move {
                let mut tick = tokio::time::interval(Duration::from_secs(10));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = ctx.cancel.cancelled() => return Ok(()),
                        _ = tick.tick() => {
                            let _ = ctx.work_queue.reclaim_expired(100).await;
                        }
                    }
                }
            });
        }
    }
    let ldap = if subsystems.http || subsystems.workers {
        workers::ldap_runtime()?
    } else {
        None
    };
    let ad = if subsystems.http || subsystems.workers {
        workers::ad_runtime()?
    } else {
        None
    };
    let identity_workers = if subsystems.workers {
        Some(workers::identity_workers()?)
    } else {
        None
    };

    let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
    let chain_config = if subsystems.http {
        std::env::var("DB_DSN")
            .ok()
            .filter(|s| !s.is_empty())
            .and_then(|dsn| {
                let direct = std::env::var("DB_DIRECT_DSN")
                    .ok()
                    .filter(|s| !s.is_empty());
                if options.listen_hub.is_some() || direct.is_some() {
                    Some((dsn, direct.unwrap_or_default()))
                } else {
                    None
                }
            })
    } else {
        None
    };

    if subsystems.http && settings.string("network.mode").is_empty() {
        settings.set_network_mode(crate::configuration::detect_network_mode().await);
    }

    let platform_storage = if subsystems.http || subsystems.workers {
        std::env::var("DB_DSN")
            .ok()
            .filter(|dsn| !dsn.is_empty())
            .map(|dsn| {
                Ok::<_, String>(Arc::new(
                    crate::platform_storage::Runtime::from_env()?.with_database(
                        WorkerDatabase::from_dsns(
                            &dsn,
                            std::env::var("DB_WORKER_DSN").ok().as_deref(),
                        )
                        .map_err(|e| e.to_string())?,
                    ),
                ))
            })
            .transpose()?
    } else {
        None
    };
    if let Some(storage) = &platform_storage {
        storage.recover().await;
    }

    let imap_on = subsystems.protocols && (activated.imap.is_some() || activated.imaps.is_some());
    let smtp_off = if subsystems.protocols {
        crate::smtp_runtime::required_off(
            activated.smtp.is_some(),
            activated.smtps.is_some(),
            activated.submission.is_some(),
        )
    } else {
        Vec::new()
    };
    let mut security_protocols = Vec::new();
    if imap_on {
        security_protocols.push("imap");
    }
    security_protocols.extend(smtp_off);

    let (threat_gate, _threat_watchers) = if let Some(gate) = options.shared_threat_gate {
        (Some(gate), None)
    } else if (subsystems.http || subsystems.protocols)
        && (!security_protocols.is_empty() || !settings.string("db.dsn").is_empty())
    {
        let label = if security_protocols.is_empty() {
            "http".to_owned()
        } else {
            security_protocols.join("-")
        };
        match crate::imap_runtime::load_security_with_hub(
            &settings,
            &label,
            options.listen_hub.as_ref(),
        )
        .await
        {
            Ok((gate, watchers)) => (Some(gate), Some(watchers)),
            Err(error) if !imap_on => {
                eprintln!("threat gate unavailable: {error}");
                (None, None)
            }
            Err(error) => return Err(error),
        }
    } else {
        (None, None)
    };

    let mut gateway_opt = None;
    let mut chain_ready: Option<(setjoin_pg::AppPool, String)> = None;
    let mut group_listener_stop = None;
    let shared_tx_factory = match options.tx_factory.clone() {
        Some(tx) => Some(tx),
        None if (subsystems.http || subsystems.protocols) && configuration_exec.is_some() => {
            let app_dsn = std::env::var("DB_DSN").map_err(|e| format!("DB_DSN: {e}"))?;
            let pool_size = std::env::var("GATEWAY_DB_POOL")
                .ok()
                .map_or(Ok(8), |v| v.parse::<usize>())
                .map_err(|e| format!("GATEWAY_DB_POOL: {e}"))?;
            let enc = std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default();
            let hmac = std::env::var("AUDIT_HMAC_KEY").unwrap_or_default();
            let app_pool = setjoin_pg::AppPool::from_dsn(&app_dsn, pool_size)
                .map_err(|e| format!("open request pool: {e}"))?
                .with_audit_keys(enc.clone(), hmac.clone());
            let worker = match options
                .worker_pool
                .clone()
                .or_else(|| supervisor.as_ref().map(|s| s.ctx().pool.clone()))
            {
                Some(pool) => pool,
                None => {
                    let dsn = std::env::var("DB_WORKER_DSN")
                        .map_err(|e| format!("DB_WORKER_DSN: {e}"))?;
                    setjoin_pg::WorkerPool::from_dsn(&dsn, pool_size)
                        .map_err(|e| format!("open worker pool: {e}"))?
                        .with_audit_keys(enc, hmac)
                }
            };
            if options.listen_hub.is_none() {
                if let Some(direct) = std::env::var("DB_DIRECT_DSN")
                    .ok()
                    .filter(|s| !s.is_empty())
                {
                    options.listen_hub = Some(
                        ListenHub::spawn(direct, options.shutdown.clone())
                            .map_err(|e| format!("open LISTEN hub: {e}"))?,
                    );
                }
            }
            let (tx, rx) = tokio::sync::watch::channel(false);
            let (factory, listener) = crate::policy_composition::runtime_tx_factory(
                app_pool,
                Some(&worker),
                options.listen_hub.as_ref(),
                rx,
            )
            .await?;
            group_listener_stop = listener.map(|handle| (tx, handle));
            Some(factory)
        }
        None => None,
    };
    if subsystems.http {
        let http_listen_addr = activated
            .http
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.to_string())
            .unwrap_or_else(|| listen.clone());
        let (route_table, edge_limit) = routes::build(
            &settings,
            routes::RouteDeps {
                configuration: configuration.clone(),
                denylist: session_worker.as_ref().map(|(d, _)| d.clone()),
                chain: chain_config.as_ref().map(|_| chain.clone()),
                threat: threat_gate.clone(),
                lifecycle: guests.clone(),
                ldap: ldap.clone(),
                ad: ad.clone(),
                subscription_sync: subscription_sync.clone(),
                migration_runner: migration_runner.clone(),
                webhook: webhook.clone(),
                federation: federation.as_ref().map(|runtime| runtime.service.clone()),
                platform_storage: platform_storage.clone(),
                auth_authority: options.auth_authority.clone(),
                listen_hub: options.listen_hub.clone(),
                allow_private_keys: options.allow_private_keys,
                boot_posture: options.boot_posture.clone(),
                search_facade: search_facade.clone(),
                search_work_queue,
                http_listen_addr: Some(http_listen_addr),
                tx_factory: shared_tx_factory.clone(),
            },
        )
        .await?;

        if let Some((dsn, direct)) = chain_config {
            let app_pool = match shared_tx_factory.as_ref() {
                Some(tx) => tx.app_pool().clone(),
                None => setjoin_pg::AppPool::from_dsn(&dsn, 2).map_err(|e| e.to_string())?,
            };
            let registry = app_pool
                .run_public_read_pipelined(
                    "SELECT mode::text FROM feature_toggle_registry_state WHERE singleton",
                    &[],
                )
                .await
                .map_err(|_| "feature registry unavailable at startup".to_owned())?;
            if !registry.first().is_some_and(|row| {
                matches!(row.get::<_, String>(0).as_str(), "observe" | "enforce")
            }) {
                return Err("feature registry unavailable at startup".into());
            }
            chain.reload(&app_pool).await?;
            chain_ready = Some((app_pool, direct));
        }

        let config = Config {
            upstream: None,
            trusted_proxies: TrustedProxies::parse(&trusted)
                .map_err(|e| format!("GATEWAY_TRUSTED_PROXIES: {e}"))?,
            upstream_header_timeout: match std::env::var("GATEWAY_UPSTREAM_HEADER_TIMEOUT_SECS") {
                Ok(v) if !v.is_empty() => Duration::from_secs(
                    v.parse()
                        .map_err(|e| format!("GATEWAY_UPSTREAM_HEADER_TIMEOUT_SECS: {e}"))?,
                ),
                _ => crate::proxy::DEFAULT_HEADER_TIMEOUT,
            },
            edge_limit,
        };
        let mut http_limits = crate::http_limits::HttpLimits::default();
        if let Ok(value) = std::env::var("GATEWAY_MAX_CONNECTIONS") {
            http_limits.max_connections = value
                .parse()
                .map_err(|e| format!("GATEWAY_MAX_CONNECTIONS: {e}"))?;
        }
        let mut gateway = Gateway::new(config, route_table)?
            .with_http_limits(http_limits)
            .map_err(|e| format!("GATEWAY_MAX_CONNECTIONS: {e}"))?
            .with_configuration(&configuration)
            .with_search_runtime(search_runtime.clone());
        if let Some(facade) = search_facade {
            gateway = gateway.with_search_facade(facade);
        }
        if let Some(authority) = options.auth_authority.clone() {
            gateway = gateway.with_auth_authority(authority);
        } else {
            let rust_auth = match std::env::var("GATEWAY_RUST_AUTH_UPSTREAM")
                .ok()
                .filter(|v| !v.is_empty())
            {
                Some(auth) => Some(("GATEWAY_RUST_AUTH_UPSTREAM", auth)),
                None => std::env::var("GATEWAY_AUTH_UPSTREAM")
                    .ok()
                    .filter(|v| !v.is_empty())
                    .map(|auth| {
                        eprintln!(
                            "setjoin-gateway: WARNING: GATEWAY_AUTH_UPSTREAM is deprecated; using it as GATEWAY_RUST_AUTH_UPSTREAM until gateway.env is refreshed"
                        );
                        ("GATEWAY_AUTH_UPSTREAM", auth)
                    }),
            };
            if let Some((var, auth)) = rust_auth {
                gateway = gateway
                    .with_rust_auth_upstream(auth.parse().map_err(|e| format!("{var}: {e}"))?)?;
            }
        }
        if options.allow_route_inventory_env {
            if let Ok(path) = std::env::var("GATEWAY_ROUTE_INVENTORY") {
                let json = std::fs::read_to_string(path)
                    .map_err(|e| format!("GATEWAY_ROUTE_INVENTORY: {e}"))?;
                let candidate = crate::inventory::Inventory::parse(&json)?;
                let qualified = crate::inventory::Inventory::parse(crate::inventory::BUNDLED)?;
                candidate.require_qualified(&qualified)?;
                gateway = gateway.with_inventory(&json)?;
            }
        }
        gateway_opt = Some(gateway);
    }

    let mut tls_workers = match tls_frontend.as_ref() {
        Some(frontend) => Some(
            crate::tls_runtime::start(frontend.clone(), &|name| std::env::var(name).ok()).await?,
        ),
        None => None,
    };

    let setup_control_ready = if subsystems.workers
        && workers::listed("RUST_WORKERS_ON", crate::setup_control::NAME)
    {
        let request = std::env::var("DB_DSN")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or("DB_DSN is required for setup-control")?;
        let worker = std::env::var("DB_WORKER_DSN").ok();
        let db = WorkerDatabase::from_dsns(&request, worker.as_deref())
            .map_err(|e| format!("DB_WORKER_DSN: {e}"))?;
        let path = std::env::var("SETJOIN_CONTROL_SOCKET")
            .map(|s| s.trim().to_owned())
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| crate::setup_control::DEFAULT_SOCKET.into());
        let token = std::env::var("SETJOIN_SETUP_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_owned();
        if token.is_empty() {
            eprintln!("setjoin-gateway: SETJOIN_SETUP_TOKEN is not configured; setup calls are refused until it is set");
        }
        let primary = match crate::setup_control::primary_from_env(&|n| std::env::var(n).ok()) {
            Ok(store) => Some(store),
            Err(e) => {
                eprintln!("setjoin-gateway: setup: primary storage driver init failed, restore unavailable: {e}");
                None
            }
        };
        let path = std::path::PathBuf::from(path);
        let socket = crate::setup_control::bind(&path)
            .map_err(|e| format!("setup control socket unavailable: {e}"))?;
        let control = Arc::new(crate::setup_control::Control { db, primary, token });
        eprintln!(
            "setjoin-gateway: local setup control socket ready path={}",
            path.display()
        );
        Some((socket, path, control))
    } else {
        None
    };

    let imap = if subsystems.protocols {
        crate::imap_runtime::start_with_tx_factory(
            activated.imap,
            activated.imaps,
            &|name| std::env::var(name).ok(),
            threat_gate
                .clone()
                .map(|gate| gate as Arc<dyn setjoin_imap::ThreatGate>),
            webhook.clone(),
            shared_tx_factory.clone(),
        )?
        .map(|rt| match options.listen_hub.clone() {
            Some(hub) => rt.with_listen_hub(hub),
            None => rt,
        })
    } else {
        None
    };
    let smtp = if subsystems.protocols {
        crate::smtp_runtime::start_or_log(crate::smtp_runtime::start_with_trust_cache_and_tx(
            activated.smtp,
            activated.smtps,
            activated.submission,
            &|name| std::env::var(name).ok(),
            threat_gate,
            webhook.clone(),
            smime_cache,
            shared_tx_factory,
        ))
        .map(|rt| match options.listen_hub.clone() {
            Some(hub) => rt.with_listen_hub(hub),
            None => rt,
        })
    } else {
        None
    };

    let http_listener = if subsystems.http {
        let listener = match activated.http {
            Some(listener) => listener,
            None => TcpListener::bind(&listen)
                .await
                .map_err(|e| format!("listen {listen}: {e}"))?,
        };
        let bound = listener
            .local_addr()
            .map_err(|e| format!("listener address: {e}"))?;
        eprintln!("setjoin-gateway: listening on {bound}");
        Some(listener)
    } else {
        None
    };

    // Start identity source runtime initial reconciliation BEFORE spawning loops/ready.
    let source_runtime = match identity_workers.as_ref().and_then(|iw| iw.runtime.clone()) {
        Some(runtime) => {
            runtime.start().await?;
            Some(runtime)
        }
        None => None,
    };

    // Unified root CancellationToken + JoinSet for all background tasks and protocol listeners.
    let root_stop = options.shutdown.clone();
    let mut bg_tasks: JoinSet<(&'static str, Result<(), String>)> = JoinSet::new();
    let (watch_stop_tx, watch_stop_rx) = tokio::sync::watch::channel(false);
    let hub_opt = options.listen_hub.clone();

    if let Some((watch_tx, handle)) = group_listener_stop {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            stop.cancelled().await;
            let _ = watch_tx.send(true);
            let _ = handle.await;
            ("group-resolver", Ok(()))
        });
    }

    if let Some((exec, direct)) = chain_ready {
        let stop = root_stop.clone();
        let hub = hub_opt.clone();
        bg_tasks.spawn(async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cancel_bridge = tokio::spawn(async move {
                stop.cancelled().await;
                let _ = tx.send(());
            });
            if let Some(hub) = hub {
                chain.listen_with_hub(exec, hub, rx).await;
            } else {
                chain.listen(exec, direct, rx).await;
            }
            cancel_bridge.abort();
            ("auth-chain", Ok(()))
        });
    }

    if let Some((socket, path, control)) = setup_control_ready {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            crate::setup_control::serve(socket, path, control, stop.cancelled_owned()).await;
            ("setup-control", Ok(()))
        });
    }

    if let Some((denylist, direct)) = session_worker {
        let stop = root_stop.clone();
        let hub = hub_opt.clone();
        bg_tasks.spawn(async move {
            let res = if let Some(hub) = hub {
                denylist.run_with_hub(hub, stop.cancelled_owned()).await
            } else {
                denylist.run(direct, stop.cancelled_owned()).await
            };
            ("session-worker", res.map_err(|e| e.to_string()))
        });
    }
    if let Some(engine) = backup {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            let res = engine.run(stop.cancelled_owned()).await;
            ("backup-worker", res.map_err(|e| e.to_string()))
        });
    }
    if let Some(worker) = recovery {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("recovery-worker", Ok(()))
        });
    }
    if subsystems.workers {
        let stop = root_stop.clone();
        let hub = hub_opt.clone();
        let direct = std::env::var("DB_DIRECT_DSN")
            .ok()
            .filter(|s| !s.is_empty());
        bg_tasks.spawn(async move {
            crate::mdm_notify::run_until(hub, direct, stop.cancelled_owned()).await;
            ("mdm-notify", Ok(()))
        });
    }
    if let Some(worker) = booking_expiry {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("booking-expiry", Ok(()))
        });
    }
    if let Some(worker) = user_risk {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("user-risk", Ok(()))
        });
    }
    if let Some(worker) = webhook_publications {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("webhook-publications", Ok(()))
        });
    }
    if let Some(worker) = webhook_retry {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("webhook-retry", Ok(()))
        });
    }
    if let Some(worker) = notify_drain {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("notify-intent-drain", Ok(()))
        });
    }
    if let Some(worker) = work_queue {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop).await;
            ("work-queue", Ok(()))
        });
    }
    if let Some(worker) = secevents {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("security-event-delivery", Ok(()))
        });
    }
    if let Some(worker) = dmarc_report {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("dmarc-report", Ok(()))
        });
    }
    if let Some(worker) = outbound {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("outbound-mail", Ok(()))
        });
    }
    if let Some(worker) = tls_rpt {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("tls-rpt-report", Ok(()))
        });
    }
    if let Some(worker) = smime_trust {
        let stop = root_stop.clone();
        let hub = hub_opt.clone();
        bg_tasks.spawn(async move {
            if let Some(hub) = hub {
                worker.run_with_hub(hub, stop.cancelled_owned()).await;
            } else {
                worker.run_until(stop.cancelled_owned()).await;
            }
            ("smime-trust-listener", Ok(()))
        });
    }
    if let Some((worker, direct)) = spam_trainer {
        let stop = root_stop.clone();
        let hub = hub_opt.clone();
        bg_tasks.spawn(async move {
            if let Some(hub) = hub {
                worker.run_with_hub(hub, stop.cancelled_owned()).await;
            } else {
                worker.run_until(direct, stop.cancelled_owned()).await;
            }
            ("spam-trainer", Ok(()))
        });
    }
    if let Some(worker) = meet_reconcile {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("meet-reconcile", Ok(()))
        });
    }
    if let Some(worker) = push_drain {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("push-intent-drain", Ok(()))
        });
    }
    if let Some(worker) = drive_maintenance {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("drive-maintenance", Ok(()))
        });
    }
    if let Some(worker) = drive_preview {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("drive-preview", Ok(()))
        });
    }
    if let Some(worker) = exchange_deletion {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("exchange-deletion", Ok(()))
        });
    }
    if let Some(worker) = mail_work {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("mail-work", Ok(()))
        });
    }
    if let Some(worker) = mailbox_lifecycle {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("mailbox-lifecycle", Ok(()))
        });
    }
    if let Some(worker) = subscription_sync {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("calendar-subscription-sync", Ok(()))
        });
    }
    if let Some(worker) = chat_reaper {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("chat-reaper", Ok(()))
        });
    }
    if let Some((worker, direct)) = approval {
        let stop = root_stop.clone();
        let hub = hub_opt.clone();
        bg_tasks.spawn(async move {
            if let Some(hub) = hub {
                worker.run_with_hub(hub, stop.cancelled_owned()).await;
            } else {
                worker.run_until(direct, stop.cancelled_owned()).await;
            }
            ("approval-worker", Ok(()))
        });
    }
    if subsystems.workers {
        if let Some(worker) =
            guests.filter(|_| workers::listed("RUST_WORKERS_ON", "guest-lifecycle"))
        {
            let stop = root_stop.clone();
            bg_tasks.spawn(async move {
                worker.run_until(stop.cancelled_owned()).await;
                ("guest-lifecycle", Ok(()))
            });
        }
    }
    if let Some((worker, direct)) = drive_watch {
        let stop = root_stop.clone();
        let hub = hub_opt.clone();
        bg_tasks.spawn(async move {
            if let Some(hub) = hub {
                worker.run_with_hub(hub, stop.cancelled_owned()).await;
            } else {
                worker.run_until(direct, stop.cancelled_owned()).await;
            }
            ("drive-watch", Ok(()))
        });
    }
    if subsystems.workers {
        if let Some(runtime) = ldap.filter(|_| workers::listed("RUST_WORKERS_ON", "ldap-sync")) {
            let stop = root_stop.clone();
            bg_tasks.spawn(async move {
                runtime.run_until(stop.cancelled_owned()).await;
                ("ldap-sync", Ok(()))
            });
        }
        if let Some(runtime) = ad
            .clone()
            .filter(|_| workers::listed("RUST_WORKERS_ON", "ad-sync"))
        {
            let stop = root_stop.clone();
            bg_tasks.spawn(async move {
                runtime.run_until(stop.cancelled_owned()).await;
                ("ad-sync", Ok(()))
            });
        }
        if let Some(iw) = &identity_workers {
            if let Some((runtime, direct)) = ad
                .filter(|_| workers::listed("RUST_WORKERS_ON", "ad-toggle-observer"))
                .zip(iw.direct.clone())
            {
                let stop = root_stop.clone();
                let hub = hub_opt.clone();
                bg_tasks.spawn(async move {
                    if let Some(hub) = hub {
                        setjoin_directory_sync::observers::run_observer_with_hub(
                            hub,
                            setjoin_directory_sync::observers::touches_ad,
                            move || runtime.wake.notify_one(),
                            stop.cancelled_owned(),
                        )
                        .await;
                    } else {
                        setjoin_directory_sync::observers::run_observer(
                            direct,
                            setjoin_directory_sync::observers::touches_ad,
                            move || runtime.wake.notify_one(),
                            stop.cancelled_owned(),
                        )
                        .await;
                    }
                    ("ad-toggle-observer", Ok(()))
                });
            }
            if let Some(runtime) = source_runtime {
                let stop = root_stop.clone();
                bg_tasks.spawn(async move {
                    runtime.run_until(stop.cancelled_owned()).await;
                    ("identity-source-runtime", Ok(()))
                });
            }
            if let Some(direct) = iw
                .direct
                .clone()
                .filter(|_| workers::listed("RUST_WORKERS_ON", "identity-toggle-observer"))
            {
                let stop = root_stop.clone();
                let trigger = iw.trigger.clone();
                let hub = hub_opt.clone();
                bg_tasks.spawn(async move {
                    if let Some(hub) = hub {
                        setjoin_directory_sync::observers::run_observer_with_hub(
                            hub,
                            setjoin_directory_sync::observers::touches_identity,
                            move || trigger.notify_one(),
                            stop.cancelled_owned(),
                        )
                        .await;
                    } else {
                        setjoin_directory_sync::observers::run_observer(
                            direct,
                            setjoin_directory_sync::observers::touches_identity,
                            move || trigger.notify_one(),
                            stop.cancelled_owned(),
                        )
                        .await;
                    }
                    ("identity-toggle-observer", Ok(()))
                });
            }
        }
    }
    if let Some(scheduler) = cron {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            let res = scheduler.run_until(stop.cancelled_owned()).await;
            ("cron-scheduler", res.map_err(|e| e.to_string()))
        });
    }
    if let Some(admin_jobs) = admin_jobs {
        if let Some(worker) = admin_jobs.bulk {
            let stop = root_stop.clone();
            bg_tasks.spawn(async move {
                worker.run_until(stop.cancelled_owned()).await;
                ("bulk-role-jobs", Ok(()))
            });
        }
        if let Some(worker) = admin_jobs.eap {
            let stop = root_stop.clone();
            bg_tasks.spawn(async move {
                worker.run_until(stop.cancelled_owned()).await;
                ("email-address-policy-jobs", Ok(()))
            });
        }
        if let Some(worker) = admin_jobs.operations {
            let stop = root_stop.clone();
            bg_tasks.spawn(async move {
                worker.run_until(stop.cancelled_owned()).await;
                ("identity-operations", Ok(()))
            });
        }
        if let Some(worker) = admin_jobs.transitions {
            let stop = root_stop.clone();
            bg_tasks.spawn(async move {
                worker.run_until(stop.cancelled_owned()).await;
                ("identity-transitions", Ok(()))
            });
        }
    }
    if let Some(runtime) = federation {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            runtime.run(stop).await;
            ("federation-listener", Ok(()))
        });
    }
    if let Some(worker) = federation_reaper {
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            worker.run_until(stop.cancelled_owned()).await;
            ("federation-residue-reap", Ok(()))
        });
    }
    if let Some(runtime) = imap {
        let rx = watch_stop_rx.clone();
        bg_tasks.spawn(async move {
            runtime.run(rx).await;
            ("imap-listener", Ok(()))
        });
    }
    if let Some(runtime) = smtp {
        let rx = watch_stop_rx.clone();
        bg_tasks.spawn(async move {
            runtime.run(rx).await;
            ("smtp-listener", Ok(()))
        });
    }

    // SIGHUP config reload task (reloads gateway config + co-located auth if present).
    {
        let stop = root_stop.clone();
        let reload_authority = options
            .reload_auth_on_sighup
            .then(|| options.auth_authority.clone())
            .flatten();
        bg_tasks.spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    signal = reload_signal.recv() => {
                        if signal.is_none() {
                            break;
                        }
                        match configuration.reload_for(subsystems, configuration_exec.as_ref()).await {
                            Ok(()) => eprintln!("setjoin-gateway: config reloaded successfully"),
                            Err(error) => eprintln!("setjoin-gateway: config reload failed, keeping old config: {error}"),
                        }
                        if let Some(authority) = &reload_authority {
                            match authority.reload().await {
                                Ok(()) => eprintln!("auth config reload: rearmed=[internal_api_key]"),
                                Err(error) => eprintln!("auth config reload failed: {error}"),
                            }
                        }
                    }
                }
            }
            ("config-reload", Ok(()))
        });
    }

    // All active listeners are bound and initialized; notify systemd READY=1.
    let _ = options.sd_notify.notify_ready();

    // Serve HTTP/HTTPS (or wait for shutdown when HTTP subsystem is disabled).
    let serve_stop = root_stop.clone();
    let serving = async move {
        match (gateway_opt, http_listener, activated.https, tls_frontend) {
            (Some(gateway), Some(listener), Some(https), Some(frontend)) => {
                let tls_gateway = gateway.clone();
                tokio::join!(
                    gateway.serve_until(listener, serve_stop.clone().cancelled_owned()),
                    tls_gateway.serve_tls_until(https, frontend, serve_stop.cancelled_owned()),
                );
            }
            (Some(gateway), Some(listener), _, _) => {
                gateway
                    .serve_until(listener, serve_stop.cancelled_owned())
                    .await;
            }
            _ => {
                serve_stop.cancelled().await;
            }
        }
    };
    tokio::pin!(serving);
    let mut serving_done = false;
    let mut tls_failure = None;
    tokio::select! {
        () = &mut serving => {
            serving_done = true;
            root_stop.cancel();
        },
        () = root_stop.cancelled() => {},
        () = workers::shutdown_signal() => {
            root_stop.cancel();
        },
        error = async {
            match tls_workers.as_mut() {
                Some(workers) => workers.failed().await,
                None => std::future::pending().await,
            }
        } => {
            tls_failure = Some(error);
            root_stop.cancel();
        },
    }

    // Unified single-deadline graceful shutdown (Wave 2.2 #549):
    //   T0          : STOPPING=1, cancel stop_claiming (stops new claims immediately)
    //   T0 -> T0+25s: cooperative settlement across HTTP, workers, extra_tasks, supervisor
    //   T0+25..28s  : abort stragglers, reap handles, release tracked safe leases
    //   <= T0+30s   : bounded ListenHub::shutdown() before hard exit ceiling
    let t0 = std::time::Instant::now();
    let hard_deadline = t0 + options.drain_timeout;
    let coop_budget = if options.drain_timeout >= Duration::from_secs(30) {
        Duration::from_secs(25)
    } else {
        options
            .drain_timeout
            .mul_f64(25.0 / 30.0)
            .max(Duration::from_millis(50))
    };

    let _ = options.sd_notify.notify_stopping();
    let _ = watch_stop_tx.send(true);
    let listen_hub_shutdown = options.listen_hub;
    let mut extra_tasks = extra_tasks_guard.take();

    let mut first_error: Option<String> = None;
    let sup_shutdown_handle =
        supervisor.map(|sup| tokio::spawn(async move { sup.shutdown().await }));

    let coop_result = tokio::time::timeout(coop_budget, async {
        let http_drain = async {
            if !serving_done {
                serving.await;
            }
        };
        let bg_drain = async {
            let mut bg_err: Option<String> = None;
            while let Some(joined) = bg_tasks.join_next().await {
                match joined {
                    Ok((_, Ok(()))) => {}
                    Ok((name, Err(err))) => {
                        if bg_err.is_none() {
                            bg_err = Some(format!("{name}: {err}"));
                        }
                    }
                    Err(err) => {
                        if bg_err.is_none() {
                            bg_err = Some(format!("background task join error: {err}"));
                        }
                    }
                }
            }
            bg_err
        };
        let extra_drain = async {
            while let Some(handle) = extra_tasks.pop() {
                let _ = handle.await;
            }
        };
        let storage_drain = async {
            if let Some(storage) = platform_storage {
                storage.shutdown().await;
            }
        };
        let tls_drain = async {
            if let Some(workers) = tls_workers {
                if let Err(err) = workers.shutdown().await {
                    eprintln!("setjoin-gateway: tls worker shutdown error: {err}");
                }
            }
        };
        let webhook_drain = async {
            if let Some(dispatcher) = &webhook {
                dispatcher.shutdown().await;
            }
        };
        let (_, bg_err, _, _, _, _) = tokio::join!(
            http_drain,
            bg_drain,
            extra_drain,
            storage_drain,
            tls_drain,
            webhook_drain
        );
        bg_err
    })
    .await;

    match coop_result {
        Ok(Some(err)) => first_error = Some(err),
        Ok(None) => {}
        Err(_) => {
            eprintln!(
                "setjoin-gateway: cooperative drain expired after {:?}; aborting remaining tasks within {:?} ceiling",
                coop_budget, options.drain_timeout
            );
            bg_tasks.abort_all();
            let reap_budget = hard_deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(Duration::from_secs(2));
            let _ = tokio::time::timeout(reap_budget, async {
                while bg_tasks.join_next().await.is_some() {}
                for handle in extra_tasks {
                    if !handle.is_finished() {
                        handle.abort();
                        let _ = handle.await;
                    }
                }
            })
            .await;
        }
    }

    // Await WorkerSupervisor shutdown (which handles its own abort + safe-lease release)
    // using the full remaining deadline minus the ListenHub teardown reserve (no 4s clamp).
    if let Some(handle) = sup_shutdown_handle {
        let sup_budget = hard_deadline
            .saturating_duration_since(std::time::Instant::now())
            .saturating_sub(hub_reserve);
        if let Err(error) = finish_supervisor_shutdown(handle, sup_budget).await {
            first_error.get_or_insert(error);
        }
    }

    // Tear down shared ListenHub before the hard 30s ceiling.
    if let Some(hub) = listen_hub_shutdown {
        let hub_budget = hard_deadline
            .saturating_duration_since(std::time::Instant::now())
            .min(Duration::from_secs(2));
        if !hub_budget.is_zero() {
            let _ = tokio::time::timeout(hub_budget, hub.shutdown()).await;
        }
    }

    if let Some(err) = first_error {
        eprintln!("setjoin-gateway: shutting down (with error: {err})");
        return Err(err);
    }

    eprintln!("setjoin-gateway: shutting down");
    tls_failure.map_or(Ok(()), Err)
}

async fn finish_supervisor_shutdown(
    mut handle: tokio::task::JoinHandle<Result<(), String>>,
    budget: Duration,
) -> Result<(), String> {
    match tokio::time::timeout(budget, &mut handle).await {
        Ok(result) => result.map_err(|err| format!("worker supervisor join error: {err}"))?,
        Err(_) => {
            handle.abort();
            Err("worker supervisor shutdown timed out before settlement completed".into())
        }
    }
}

fn requested_cron_tasks(
    configured_workers: &str,
    work_queue_active: bool,
) -> impl Iterator<Item = &str> {
    configured_workers
        .split(',')
        .map(str::trim)
        .filter_map(|name| name.strip_prefix("cron:"))
        .filter(move |name| !(work_queue_active && *name == "dispatch-scheduled-actions"))
}

/// Builds the distributed `worker_schedules` task list for `WorkerSupervisor`
/// (#549/#551). Decoupled from `!cron_specs.is_empty()` so supervised
/// `blob-cleanup` (Mark-and-Sweep GC) is registered even when `cron:*` is empty.
pub fn build_supervised_schedule_tasks<S: crate::recovery_worker::ObjectStore + 'static>(
    use_schedule_leases: bool,
    configured_workers: &str,
    work_queue_active: bool,
    blob_cleanup_store: Option<Arc<S>>,
) -> Result<Vec<crate::supervisor::schedule::ScheduledTask>, String> {
    build_supervised_schedule_tasks_with_extras::<S, S>(
        use_schedule_leases,
        configured_workers,
        work_queue_active,
        blob_cleanup_store,
        None,
        false,
    )
}

/// Extended [`build_supervised_schedule_tasks`] registering all remaining
/// `CronScheduler` tasks (`prune-rust-operation-receipts` auto-registration &
/// batched drain, `chat-unfurl-reap`, and `mail-recovery-cleanup`) under
/// `WorkerPool` and `SKIP LOCKED` schedule leases.
pub fn build_supervised_schedule_tasks_with_extras<
    S: crate::recovery_worker::ObjectStore + 'static,
    R: crate::recovery_worker::ObjectStore + 'static,
>(
    use_schedule_leases: bool,
    configured_workers: &str,
    work_queue_active: bool,
    blob_cleanup_store: Option<Arc<S>>,
    recovery_cleanup_store: Option<Arc<R>>,
    chat_unfurl_reap: bool,
) -> Result<Vec<crate::supervisor::schedule::ScheduledTask>, String> {
    let mut scheduled_tasks = Vec::new();
    if use_schedule_leases {
        let requested: Vec<_> =
            requested_cron_tasks(configured_workers, work_queue_active).collect();
        for name in &requested {
            scheduled_tasks.push(crate::supervisor::schedule::scheduled_task_for_cron(
                name, "UTC",
            )?);
        }
        if !requested.is_empty() && !requested.contains(&crate::cron_catalog::PRUNE_RECEIPTS_TASK) {
            scheduled_tasks.push(crate::supervisor::schedule::scheduled_task_for_cron(
                crate::cron_catalog::PRUNE_RECEIPTS_TASK,
                "UTC",
            )?);
        }
        scheduled_tasks.extend(crate::supervisor::schedule::wave2_maintenance_tasks("UTC"));
        if let Some(rec_store) = recovery_cleanup_store {
            scheduled_tasks.push(
                crate::supervisor::schedule::recovery_cleanup_scheduled_task(rec_store, "UTC"),
            );
        }
        if chat_unfurl_reap {
            scheduled_tasks
                .push(crate::supervisor::schedule::chat_unfurl_reap_scheduled_task("UTC"));
        }
    }
    if let Some(gc_store) = blob_cleanup_store {
        let handler: crate::supervisor::schedule::ScheduleCallback =
            Arc::new(move |task_ctx, _row, cancel| {
                let store = gc_store.clone();
                Box::pin(async move {
                    crate::blob_cleanup::run_supervised_tick(&task_ctx.pool, store, cancel).await
                })
            });
        scheduled_tasks.push(crate::supervisor::schedule::ScheduledTask {
            spec: setjoin_workqueue::ScheduleSpec {
                task_name: crate::blob_cleanup::NAME.to_owned(),
                schedule_spec: "@every 300s".to_owned(),
                timeout_secs: crate::blob_cleanup::SCHEDULE_TIMEOUT_SECS,
                schedule_tz: "UTC".to_owned(),
                credential: setjoin_workqueue::ScheduleCredential::Worker,
            },
            handler: crate::supervisor::schedule::ScheduleHandler::Callback {
                handler,
                safe_to_release: false,
            },
        });
    }
    Ok(scheduled_tasks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn interrupted_supervisor_settlement_is_a_shutdown_error() {
        let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _shutdown = shutdown;
            std::future::pending::<Result<(), String>>().await
        });
        let err = finish_supervisor_shutdown(handle, Duration::ZERO)
            .await
            .unwrap_err();
        assert!(
            err.contains("timed out before settlement completed"),
            "{err}"
        );
        assert!(stopped.await.is_err());
    }
}
