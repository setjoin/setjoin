//! Run the selected setjoind listeners and supervised tasks under one shutdown deadline.

mod ldap;
mod ldap_paged_signer;
pub mod routes;
mod srs_hmac_signer;
pub mod workers;

use std::sync::Arc;
use std::time::Duration;

use setjoin_authz::auth_authority::AuthAuthority;
use setjoin_boot::Subsystems;
use setjoin_pg::{AppPool, ListenHub};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::activation::{Activated, SdNotify};
use crate::exchange_runtime_boot::{ExchangeRuntimeBoot, ServiceBackend};
use crate::{Config, Gateway, TrustedProxies};

/// Default unified graceful shutdown drain budget across all active subsystems.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Owned by the runtime but not polled until every listener has bound and
/// all fallible startup checks have passed.
pub type DeferredTask = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Keep LISTEN available while workers settle, even when shutdown follows
/// READY immediately. The caller holds the guard through the host's lifetime
/// so a failed or dropped boot still closes the actor and its connection.
pub fn spawn_listen_hub(
    direct_dsn: String,
) -> Result<(ListenHub, tokio_util::sync::DropGuard), setjoin_pg::ListenHubError> {
    let stop = CancellationToken::new();
    let hub = ListenHub::spawn(direct_dsn, stop.clone())?;
    Ok((hub, stop.drop_guard()))
}

/// Install both handlers synchronously, before announcing readiness. Polling
/// the returned future later cannot lose a signal sent just after READY.
pub fn shutdown_signal() -> Result<impl std::future::Future<Output = ()>, String> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term =
        signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM registration: {e}"))?;
    let mut interrupt =
        signal(SignalKind::interrupt()).map_err(|e| format!("SIGINT registration: {e}"))?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// Composition inputs for [`run_with_options`].
pub struct RuntimeOptions {
    pub subsystems: Subsystems,
    /// Each optional HTTP service requires its own trusted host binding.
    pub stage_b: crate::stage_b::Services,
    pub exchange_protocols: setjoin_http_adapters::exchange_protocol_router::ProtocolSurfaceFlags,
    /// Legacy provider alone cannot satisfy the TLS service preflight.
    pub exchange_host_provider: Option<Arc<dyn crate::ExchangeHostProvider>>,
    pub exchange_backend: Option<ServiceBackend>,
    /// Independent, live customer/release bindings for SMTP cutover writes.
    /// Without a resolver, protected DATA defers while ordinary mail can flow.
    pub smtp_ews_approver_keys: Option<Arc<dyn setjoin_smtp::EwsApproverKeys>>,
    pub auth_authority: Option<Arc<dyn AuthAuthority>>,
    /// Use [`spawn_listen_hub`] so cancelling `shutdown` leaves LISTEN
    /// available until this runtime has drained its peers.
    pub listen_hub: Option<ListenHub>,
    pub activated: Activated,
    pub sd_notify: SdNotify,
    pub shutdown: CancellationToken,
    /// Permit reading `JWT_SECRET` / `SM2_PRIVATE_KEY_FILE` in legacy JWKS mode.
    /// Set to `false` on non-`auth` `setjoind` nodes (#543).
    pub allow_private_keys: bool,
    pub shared_threat_gate: Option<Arc<setjoin_threat::Gate>>,
    pub reload_auth_on_sighup: bool,
    pub drain_timeout: Duration,
    /// Additional tasks (e.g. a dedicated auth listener) to start and drain
    /// concurrently inside the single `drain_timeout` window before `listen_hub`
    /// tears down (#543).
    pub extra_tasks: Vec<DeferredTask>,
    pub boot_posture: Arc<setjoin_boot::BootPosture>,
    /// Optional long-lived capability `TxFactory` injected by `setjoind`.
    pub tx_factory: Option<setjoin_authz::principals::TxFactory>,
    /// Optional long-lived `WorkerPool` injected by `setjoind`.
    pub worker_pool: Option<setjoin_pg::WorkerPool>,
}

impl RuntimeOptions {
    /// Unified host defaults for exactly the selected subsystems.
    pub fn new(
        subsystems: Subsystems,
        activated: Activated,
        sd_notify: SdNotify,
        shutdown: CancellationToken,
        boot_posture: Arc<setjoin_boot::BootPosture>,
    ) -> Self {
        Self {
            subsystems,
            stage_b: Default::default(),
            exchange_protocols: Default::default(),
            exchange_host_provider: None,
            exchange_backend: None,
            smtp_ews_approver_keys: None,
            auth_authority: None,
            listen_hub: None,
            activated,
            sd_notify,
            shutdown,
            allow_private_keys: subsystems.auth,
            shared_threat_gate: None,
            reload_auth_on_sighup: subsystems.auth,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            extra_tasks: Vec::new(),
            boot_posture,
            tx_factory: None,
            worker_pool: None,
        }
    }
}

fn listener_setting(
    name: &str,
    setting: Result<String, std::env::VarError>,
) -> Result<Option<String>, String> {
    match setting {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} must be UTF-8")),
    }
}

pub(super) fn shared_listen_hub_dsn(
    get: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<String>, String> {
    let request = listener_setting("DB_DSN", get("DB_DSN"))?.filter(|dsn| !dsn.is_empty());
    let direct = listener_setting("DB_DIRECT_DSN", get("DB_DIRECT_DSN"))?;
    Ok(direct.filter(|dsn| !dsn.is_empty()).or(request))
}

fn listen_hub_plan(
    injected: bool,
    build_factory: bool,
    direct: impl FnOnce() -> Result<String, std::env::VarError>,
) -> Result<(Option<String>, Duration), String> {
    let local = if !injected && build_factory {
        listener_setting("DB_DIRECT_DSN", direct())?.filter(|dsn| !dsn.is_empty())
    } else {
        None
    };
    let reserve = if injected || local.is_some() {
        Duration::from_secs(2)
    } else {
        Duration::ZERO
    };
    Ok((local, reserve))
}

/// Run the selected non-standalone-auth subsystems (`http`, `protocols`,
/// `workers`) with shared [`AuthAuthority`], shared [`ListenHub`], socket
/// activation, `sd_notify`, and a unified concurrent graceful drain.
pub async fn run_with_options(
    configuration: Arc<crate::configuration::Runtime>,
    mut options: RuntimeOptions,
) -> Result<(), String> {
    setjoin_tls::install_default_provider();
    // Also cancel the host on early boot failure.
    let _cancel_on_exit = options.shutdown.clone().drop_guard();
    let subsystems = options.subsystems;
    if subsystems.is_empty() {
        return Err("at least one subsystem must be enabled".into());
    }
    options.activated.validate_for_subsystems(subsystems)?;
    if options.shutdown.is_cancelled() {
        return Ok(());
    }
    drain_deadline(std::time::Instant::now(), options.drain_timeout)?;
    if let Some(err) = crate::acme::retirement_error_from_env() {
        return Err(err);
    }
    if let Some(err) = crate::routes::override_error_from_env() {
        return Err(err.into());
    }
    let mut reload_signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("SIGHUP registration: {e}"))?;
    let mut settings = configuration.startup_settings();
    let approval_key = if subsystems.http || subsystems.workers {
        settings
            .approval_link_root()?
            .as_deref()
            .map(setjoin_approvals::email::LinkKey::derive)
            .transpose()?
    } else {
        None
    };
    let listener_env = |name: &str| listener_setting(name, std::env::var(name));
    let configuration_exec = listener_env("DB_DSN")?
        .filter(|s| !s.is_empty())
        .map(|dsn| AppPool::from_dsn(&dsn, 2).map_err(|e| e.0))
        .transpose()?;
    let listen = listener_env("GATEWAY_LISTEN")?
        .unwrap_or_else(|| format!("{}:8090", std::net::Ipv4Addr::LOCALHOST));
    let has_https = options.activated.https.is_some();
    if subsystems.http {
        crate::tls_runtime::guard_activation(&|name| std::env::var(name).ok(), has_https)?;
    }
    let tls_frontend = if subsystems.http && has_https {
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

    let backend = options.exchange_backend.take();
    let exchange = ExchangeRuntimeBoot::prepare(&mut options, tls_frontend.as_ref(), backend)?;
    let activated = options.activated;
    configuration
        .refresh_proxies(configuration_exec.as_ref())
        .await;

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
    let session_worker = if subsystems.workers || subsystems.http || subsystems.protocols {
        let sw = workers::session_worker(subsystems.auth)?;
        if let Some((ref denylist, _)) = sw {
            if let Err(err) = denylist.refresh_once().await {
                eprintln!("setjoind: initial session denylist load failed (failing closed): {err}");
            }
        }
        sw
    } else {
        None
    };
    let backup = if subsystems.workers {
        setjoin_backup::worker::Engine::from_environment()?
    } else {
        None
    };
    let chat_unfurl_reap_supervised =
        subsystems.workers && workers::listed("RUST_WORKERS_ON", "chat-unfurl-reap");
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
    let notify_drain = if subsystems.workers {
        workers::notify_drain_worker()?
    } else {
        None
    };
    let work_queue = if subsystems.workers {
        workers::work_queue_worker(options.listen_hub.clone()).await?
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
        workers::meet_reconcile_store()?
    } else {
        None
    };
    let dmarc_report = if subsystems.workers {
        workers::dmarc_report_worker().await?
    } else {
        None
    };
    let approval = if subsystems.workers {
        workers::approval_worker(approval_key.clone())?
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
    let build_factory = options.tx_factory.is_none()
        && (subsystems.http || subsystems.protocols)
        && configuration_exec.is_some();
    let (local_hub_dsn, hub_reserve) =
        listen_hub_plan(options.listen_hub.is_some(), build_factory, || {
            std::env::var("DB_DIRECT_DSN")
        })?;
    let promote_store = blob_cleanup_store
        .clone()
        .or_else(|| crate::blob_store::S3Store::from_env().ok().map(Arc::new));
    let worm_enabled = matches!(
        crate::blob_retention::config(),
        crate::blob_retention::Config::On(_)
    );
    let search_caps = if subsystems.http || subsystems.workers {
        match configuration_exec.as_ref() {
            Some(pool) => setjoin_search::probe_pg_capabilities_pool(pool)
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
                "setjoind: Tier-2 search enabled but degraded ({health:?}); falling back to Tier-1 PostgreSQL baseline"
            );
        }
    }
    let configured_workers = std::env::var("RUST_WORKERS_ON").unwrap_or_default();
    let switch_observer = subsystems
        .workers
        .then(crate::switch_observer::Observer::from_env)
        .flatten();
    // Wave 2.2 (#549): fail-closed WorkerSupervisor::boot() BYPASSRLS check
    // BEFORE spawning any worker task or signalling READY=1.
    let mut supervisor = if subsystems.workers {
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
        } else if requested_cron_tasks(&configured_workers, work_queue.is_some())
            .next()
            .is_some()
            || meet_reconcile.is_some()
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
        let pool = match &options.worker_pool {
            Some(pool) => Some(pool.clone()),
            None => std::env::var("DB_WORKER_DSN")
                .ok()
                .filter(|dsn| !dsn.is_empty())
                .map(|dsn| setjoin_pg::WorkerPool::from_dsn(&dsn, 2))
                .transpose()
                .map_err(|e| format!("DB_WORKER_DSN: {e}"))?,
        };
        match pool {
            Some(pool) => match pool.verify_bypassrls().await {
                Ok(_) => Some(pool),
                Err(err) => {
                    eprintln!(
                        "setjoind: HTTP-only search worker pool failed BYPASSRLS verification ({err:?}); disabling follower leader discovery"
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
                let boot_ok = match pool
                    .run_public_read_pipelined(
                        "SELECT (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                           FROM pg_catalog.pg_roles r WHERE r.rolname = current_user",
                        &[],
                    )
                    .await
                {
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
                                "setjoind: Tier-2 search facade AppPool role '{role}' holds SUPERUSER/BYPASSRLS (configure DB_APP_DSN with a NOBYPASSRLS role); disabling Tier-2 facade and deferring to canonical Tier-1 PG"
                            );
                            false
                        } else {
                            true
                        }
                    }
                    Err(err) => {
                        eprintln!(
                            "setjoind: Tier-2 search facade AppPool posture probe failed ({err:?}); disabling facade"
                        );
                        false
                    }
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

    // Validate and register schedules during preflight. No supervised task may
    // claim work or probe a sidecar until all listeners and services are ready.
    let schedule_runner = if let Some(sup) = supervisor.as_ref() {
        let mut scheduled_tasks = build_supervised_schedule_tasks_with_extras(
            true,
            &configured_workers,
            work_queue.is_some(),
            blob_cleanup_store.clone(),
            chat_unfurl_reap_supervised,
        )?;
        scheduled_tasks.extend(crate::supervisor::schedule::agent_maintenance_tasks("UTC"));
        if !scheduled_tasks.is_empty() {
            let runner = crate::supervisor::schedule::ScheduleRunner::new(
                scheduled_tasks,
                crate::supervisor::schedule::ScheduleRunnerConfig::default(),
            );
            runner.register_all(&sup.ctx().schedule_store).await?;
            Some(runner)
        } else {
            None
        }
    } else {
        None
    };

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
            .map(|_| {
                Ok::<_, String>(Arc::new(
                    crate::platform_storage::Runtime::from_env()?
                        .with_database(workers::worker_pool(4)?),
                ))
            })
            .transpose()?
    } else {
        None
    };
    if let Some(storage) = &platform_storage {
        storage.recover().await;
    }

    let gal_config = if subsystems.protocols {
        ldap::configure(configuration_exec.as_ref()).await?
    } else {
        None
    };
    let imap_on = subsystems.protocols && (activated.imap.is_some() || activated.imaps.is_some());
    let smtp_protocols = if subsystems.protocols {
        crate::smtp_runtime::active_protocols(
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
    if gal_config.is_some() {
        security_protocols.push("ldap");
    }
    security_protocols.extend(smtp_protocols);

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
            Err(error) if !imap_on && gal_config.is_none() => {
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
    let mut _local_hub_guard = None;
    let shared_tx_factory = match options.tx_factory.clone() {
        Some(tx) => Some(tx),
        None if build_factory => {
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
            if let Some(direct) = local_hub_dsn {
                let (hub, guard) =
                    spawn_listen_hub(direct).map_err(|e| format!("open LISTEN hub: {e}"))?;
                _local_hub_guard = Some(guard);
                options.listen_hub = Some(hub);
            }
            let (tx, rx) = tokio::sync::watch::channel(false);
            let (factory, listener) = setjoin_authz::policy_runtime::runtime_tx_factory(
                app_pool,
                Some(worker.admin_pool()),
                options.listen_hub.as_ref(),
                rx,
            )
            .await?;
            options.worker_pool = Some(worker);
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
        let (mut route_table, edge_limit) = routes::build(
            &settings,
            routes::RouteDeps {
                stage_b: std::mem::take(&mut options.stage_b),
                approval_key,
                configuration: configuration.clone(),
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
                worker_pool: options.worker_pool.clone(),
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

        let trusted = listener_env("GATEWAY_TRUSTED_PROXIES")?.unwrap_or_default();
        let config = Config {
            trusted_proxies: TrustedProxies::parse(&trusted)
                .map_err(|e| format!("GATEWAY_TRUSTED_PROXIES: {e}"))?,
            upstream_header_timeout: crate::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit,
        };
        let mut http_limits = crate::http_limits::HttpLimits::default();
        if let Some(value) = listener_env("GATEWAY_MAX_CONNECTIONS")? {
            http_limits.max_connections = value
                .parse()
                .map_err(|e| format!("GATEWAY_MAX_CONNECTIONS: {e}"))?;
        }
        if let Some(boot) = &exchange {
            boot.bind_routes(&mut route_table)?;
        }
        // Only ExchangeRuntimeBoot installs protocols on its TLS copy.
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
        let pool = workers::worker_pool(2)?;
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
            eprintln!("setjoind: SETJOIN_SETUP_TOKEN is not configured; setup calls are refused until it is set");
        }
        let primary = match crate::setup_control::primary_from_env(&|n| std::env::var(n).ok()) {
            Ok(store) => Some(store),
            Err(e) => {
                eprintln!(
                    "setjoind: setup: primary storage driver init failed, restore unavailable: {e}"
                );
                None
            }
        };
        let path = std::path::PathBuf::from(path);
        let socket = crate::setup_control::bind(&path)
            .map_err(|e| format!("setup control socket unavailable: {e}"))?;
        let control = Arc::new(crate::setup_control::Control {
            pool,
            primary,
            token,
        });
        eprintln!(
            "setjoind: local setup control socket ready path={}",
            path.display()
        );
        Some((socket, path, control))
    } else {
        None
    };

    let gal = if let Some(config) = gal_config {
        config
            .start(
                shared_tx_factory.as_ref(),
                options.worker_pool.as_ref(),
                threat_gate.clone(),
                session_worker
                    .as_ref()
                    .map(|(denylist, _)| denylist.as_ref()),
                options.listen_hub.as_ref(),
            )
            .await?
    } else {
        None
    };
    let imap = if subsystems.protocols {
        crate::imap_runtime::start_with_store(
            activated.imap,
            activated.imaps,
            &|name| std::env::var(name).ok(),
            threat_gate
                .clone()
                .map(|gate| gate as Arc<dyn setjoin_imap::ThreatGate>),
            webhook.clone(),
            shared_tx_factory.clone(),
            promote_store
                .clone()
                .map(|store| store as Arc<dyn crate::blob_store::ObjectStore>),
        )?
        .map(|rt| match options.listen_hub.clone() {
            Some(hub) => rt.with_listen_hub(hub),
            None => rt,
        })
    } else {
        None
    };
    let smtp = if subsystems.protocols {
        crate::smtp_runtime::start_or_log(crate::smtp_runtime::start_with_services(
            activated.smtp,
            activated.smtps,
            activated.submission,
            &|name| std::env::var(name).ok(),
            threat_gate,
            webhook.clone(),
            smime_cache,
            crate::smtp_runtime::ListenerServices {
                shared_tx: shared_tx_factory,
                ews_approver_keys: options.smtp_ews_approver_keys,
                ..Default::default()
            },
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
        eprintln!("setjoind: listening on {bound}");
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

    // Preserve normal process termination while async preflight can block.
    // From here through READY, registering handlers and launching peers is
    // synchronous, so no pending shutdown waits behind a startup operation.
    if options.shutdown.is_cancelled() {
        return Ok(());
    }
    let stop_signal = shutdown_signal()?;
    if let Some(sup) = supervisor.as_mut() {
        if let Some(observer) = switch_observer {
            sup.spawn("switch-readiness", move |ctx| observer.run(ctx));
        }
        workers::spawn_rules_retro(sup);
        if let Some(store) = meet_reconcile {
            let livekit = crate::meet_livekit::LiveKit::from_env();
            sup.spawn(crate::meet_worker::NAME, move |ctx| async move {
                crate::meet_worker::MeetReconcile::new(ctx.pool, livekit, Some(store))
                    .run_until(ctx.cancel.cancelled_owned())
                    .await;
                Ok(())
            });
        }
        if let Some(runner) = schedule_runner {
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
        }
        // Reclaim expired WorkQueue leases whenever supervised WorkQueue
        // consumers are active without the standalone `work-queue` worker.
        if work_queue.is_none() {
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
    if let Some(runtime) = gal {
        let rx = watch_stop_rx.clone();
        let stop = root_stop.clone();
        bg_tasks.spawn(async move {
            let result = runtime.run(rx).await;
            if result.is_err() {
                stop.cancel();
            }
            ("ldap-listener", result)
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
                            Ok(()) => eprintln!("setjoind: config reloaded successfully"),
                            Err(error) => eprintln!("setjoind: config reload failed, keeping old config: {error}"),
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

    // JoinSet retains ownership even when the cooperative join times out.
    // Dropping an individually awaited JoinHandle would detach its listener.
    for task in options.extra_tasks {
        bg_tasks.spawn(async move {
            task.await;
            ("host", Ok(()))
        });
    }
    // All active listeners are bound and initialized; notify systemd READY=1.
    let readiness = options.sd_notify.notify_ready_or_cancel(&root_stop);

    // Serve HTTP/HTTPS (or wait for shutdown when HTTP subsystem is disabled).
    let serve_stop = root_stop.clone();
    let serving = async move {
        let (Some(gateway), Some(listener)) = (gateway_opt, http_listener) else {
            return serve_stop.cancelled().await;
        };
        let tls_gateway = gateway.clone();
        tokio::join!(
            gateway.serve_until(listener, serve_stop.cancelled()),
            async {
                if let Some(boot) = exchange {
                    boot.serve_until(tls_gateway, serve_stop.cancelled()).await;
                } else if let (Some(https), Some(frontend)) = (activated.https, tls_frontend) {
                    tls_gateway
                        .serve_tls_until(https, frontend, serve_stop.cancelled())
                        .await;
                }
            },
        );
    };
    // The cooperative drain must own and drop the connection sets on timeout.
    let mut serving = Box::pin(serving);
    let mut serving_done = false;
    let mut tls_failure = None;
    tokio::select! {
        () = &mut serving => {
            serving_done = true;
            root_stop.cancel();
        },
        () = root_stop.cancelled() => {},
        () = stop_signal => {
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
    let hard_deadline = drain_deadline(t0, options.drain_timeout)?;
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
    let sup_shutdown_handle =
        supervisor.map(|sup| tokio::spawn(async move { sup.shutdown().await }));
    let tls_shutdown = async move {
        if let Some(workers) = tls_workers {
            workers.shutdown().await
        } else {
            Ok(())
        }
    };
    let hub_shutdown = options.listen_hub.map(|hub| {
        Box::pin(async move { hub.shutdown().await })
            as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
    });

    if let Some(err) = settle_drain(
        async move {
            if !serving_done {
                serving.await;
            }
        },
        &mut bg_tasks,
        async {
            if let Some(storage) = platform_storage {
                storage.shutdown().await;
            }
        },
        tls_shutdown,
        async {
            if let Some(dispatcher) = &webhook {
                dispatcher.shutdown().await;
            }
        },
        sup_shutdown_handle,
        hub_shutdown,
        options.drain_timeout,
        coop_budget,
        hard_deadline,
        hub_reserve,
        std::time::Instant::now,
    )
    .await
    {
        eprintln!("setjoind: shutting down (with error: {err})");
        return Err(err);
    }

    eprintln!("setjoind: shutting down");
    readiness.map_err(|err| format!("sd_notify READY failed: {err}"))?;
    tls_failure.map_or(Ok(()), Err)
}

const MAX_TLS_ABORT_REAP_WAIT: Duration = Duration::from_millis(50);

fn drain_deadline(
    start: std::time::Instant,
    timeout: Duration,
) -> Result<std::time::Instant, String> {
    start
        .checked_add(timeout)
        .ok_or_else(|| "unsupported shutdown drain timeout".into())
}

fn tls_abort_reap_budget(now: std::time::Instant, hard_deadline: std::time::Instant) -> Duration {
    hard_deadline
        .saturating_duration_since(now)
        .min(MAX_TLS_ABORT_REAP_WAIT)
}

#[allow(clippy::too_many_arguments)]
async fn settle_drain(
    http_drain: impl std::future::Future<Output = ()> + 'static,
    bg_tasks: &mut tokio::task::JoinSet<(&'static str, Result<(), String>)>,
    storage_drain: impl std::future::Future<Output = ()>,
    tls_shutdown: impl std::future::Future<Output = Result<(), String>> + Send + 'static,
    webhook_drain: impl std::future::Future<Output = ()>,
    sup_shutdown_handle: Option<tokio::task::JoinHandle<Result<(), String>>>,
    listen_hub_shutdown: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    drain_timeout: Duration,
    coop_budget: Duration,
    hard_deadline: std::time::Instant,
    hub_reserve: Duration,
    now: impl Fn() -> std::time::Instant,
) -> Option<String> {
    let mut first_error: Option<String> = None;
    let tls_error = Arc::new(std::sync::Mutex::new(None::<String>));
    let mut tls_handle = Some(tokio::spawn(tls_shutdown));

    // Charge shutdown setup to the cooperative window so it cannot consume the reap reserve.
    let coop_deadline = tokio::time::Instant::from_std(hard_deadline)
        .checked_sub(drain_timeout.saturating_sub(coop_budget))
        .unwrap_or_else(tokio::time::Instant::now);
    let coop_result = tokio::time::timeout_at(coop_deadline, async {
        let bg_drain = async {
            while let Some(joined) = bg_tasks.join_next().await {
                record_bg_join(&mut first_error, joined, false);
            }
        };
        let tls_slot = Arc::clone(&tls_error);
        let tls_handle_ref = &mut tls_handle;
        let tls_drain = async move {
            if let Some(handle) = tls_handle_ref.as_mut() {
                let msg = match handle.await {
                    Ok(Ok(())) => None,
                    Ok(Err(err)) => Some(format!("tls worker shutdown error: {err}")),
                    Err(err) => Some(format!("tls worker join error: {err}")),
                };
                *tls_handle_ref = None;
                if let Some(err) = msg {
                    eprintln!("setjoind: {err}");
                    *tls_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
                }
            }
        };
        tokio::join!(
            http_drain,
            bg_drain,
            storage_drain,
            tls_drain,
            webhook_drain
        );
    })
    .await;

    if let Some(err) = tls_error.lock().unwrap_or_else(|e| e.into_inner()).take() {
        first_error.get_or_insert(err);
    }

    if coop_result.is_err() {
        eprintln!(
            "setjoind: cooperative drain expired after {:?}; aborting remaining tasks within {:?} ceiling",
            coop_budget, drain_timeout
        );
        bg_tasks.abort_all();
        let reap_budget = hard_deadline
            .saturating_duration_since(now())
            .min(Duration::from_secs(2));
        if reap_budget.is_zero() {
            while let Some(joined) = bg_tasks.try_join_next() {
                record_bg_join(&mut first_error, joined, true);
            }
            if !bg_tasks.is_empty() {
                first_error.get_or_insert_with(|| {
                    "background task reap timed out before hard drain deadline".into()
                });
            }
        } else {
            let reaped = tokio::time::timeout(reap_budget, async {
                while let Some(joined) = bg_tasks.join_next().await {
                    record_bg_join(&mut first_error, joined, true);
                }
            })
            .await;
            if reaped.is_err() && !bg_tasks.is_empty() {
                first_error.get_or_insert_with(|| {
                    "background task reap timed out before hard drain deadline".into()
                });
            }
        }
    }

    // Never drop a still-pending TLS shutdown without bounded settlement and explicit reporting.
    if let Some(mut handle) = tls_handle.take() {
        let tls_budget = hard_deadline
            .saturating_duration_since(now())
            .saturating_sub(hub_reserve)
            .min(Duration::from_secs(2));
        if tls_budget.is_zero() {
            handle.abort();
            let reap = tls_abort_reap_budget(now(), hard_deadline);
            if !reap.is_zero() {
                let _ = tokio::time::timeout(reap, handle).await;
            }
            first_error.get_or_insert_with(|| {
                "tls worker shutdown skipped: hard drain deadline exceeded".into()
            });
        } else {
            match tokio::time::timeout(tls_budget, &mut handle).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(err))) => {
                    first_error.get_or_insert_with(|| format!("tls worker shutdown error: {err}"));
                }
                Ok(Err(err)) => {
                    first_error.get_or_insert_with(|| format!("tls worker join error: {err}"));
                }
                Err(_) => {
                    handle.abort();
                    let reap = tls_abort_reap_budget(now(), hard_deadline);
                    if !reap.is_zero() {
                        let _ = tokio::time::timeout(reap, handle).await;
                    }
                    first_error.get_or_insert_with(|| {
                        "tls worker shutdown timed out before hard drain deadline".into()
                    });
                }
            }
        }
    }

    // Await WorkerSupervisor shutdown (which handles its own abort + safe-lease release)
    // using the full remaining deadline minus the ListenHub teardown reserve (no 4s clamp).
    if let Some(handle) = sup_shutdown_handle {
        let sup_budget = hard_deadline
            .saturating_duration_since(now())
            .saturating_sub(hub_reserve);
        if let Err(error) = finish_supervisor_shutdown(handle, sup_budget).await {
            first_error.get_or_insert(error);
        }
    }

    // Tear down shared ListenHub before the hard 30s ceiling.
    if let Some(hub) = listen_hub_shutdown {
        let hub_budget = hard_deadline
            .saturating_duration_since(now())
            .min(Duration::from_secs(2));
        if hub_budget.is_zero() {
            first_error.get_or_insert_with(|| {
                "listen hub shutdown skipped: hard drain deadline exceeded".into()
            });
        } else if tokio::time::timeout(hub_budget, hub).await.is_err() {
            first_error.get_or_insert_with(|| {
                "listen hub shutdown timed out before hard drain deadline".into()
            });
        }
    }

    first_error
}

fn record_bg_join(
    first_error: &mut Option<String>,
    joined: Result<(&'static str, Result<(), String>), tokio::task::JoinError>,
    ignore_cancelled: bool,
) {
    match joined {
        Ok((_, Ok(()))) => {}
        Ok((name, Err(err))) => {
            first_error.get_or_insert_with(|| format!("{name}: {err}"));
        }
        Err(err) if ignore_cancelled && err.is_cancelled() => {}
        Err(err) => {
            first_error.get_or_insert_with(|| format!("background task join error: {err}"));
        }
    }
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
pub fn build_supervised_schedule_tasks<S: crate::blob_store::ObjectStore + 'static>(
    use_schedule_leases: bool,
    configured_workers: &str,
    work_queue_active: bool,
    blob_cleanup_store: Option<Arc<S>>,
) -> Result<Vec<crate::supervisor::schedule::ScheduledTask>, String> {
    build_supervised_schedule_tasks_with_extras(
        use_schedule_leases,
        configured_workers,
        work_queue_active,
        blob_cleanup_store,
        false,
    )
}

/// Extended [`build_supervised_schedule_tasks`] registering all remaining
/// `CronScheduler` tasks (`prune-rust-operation-receipts` auto-registration &
/// batched drain, and `chat-unfurl-reap`) under
/// `WorkerPool` and `SKIP LOCKED` schedule leases.
pub fn build_supervised_schedule_tasks_with_extras<S: crate::blob_store::ObjectStore + 'static>(
    use_schedule_leases: bool,
    configured_workers: &str,
    work_queue_active: bool,
    blob_cleanup_store: Option<Arc<S>>,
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
        if chat_unfurl_reap {
            scheduled_tasks
                .push(crate::supervisor::schedule::chat_unfurl_reap_scheduled_task("UTC"));
        }
    }
    if let Some(gc_store) = blob_cleanup_store {
        let handler: crate::supervisor::schedule::ScheduleCallback =
            Arc::new(move |task_ctx, row, cancel| {
                let store = gc_store.clone();
                Box::pin(async move {
                    crate::blob_cleanup::run_supervised_tick(
                        &task_ctx.pool,
                        &task_ctx.node_id,
                        &row,
                        store,
                        cancel,
                    )
                    .await
                    .map(|()| crate::supervisor::schedule::CallbackOutcome::Completed)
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

    #[cfg(unix)]
    #[test]
    fn listener_settings_only_default_when_absent() {
        use std::env::VarError;
        use std::os::unix::ffi::OsStringExt;

        for name in [
            "DB_DSN",
            "GATEWAY_LISTEN",
            "GATEWAY_TRUSTED_PROXIES",
            "GATEWAY_MAX_CONNECTIONS",
        ] {
            assert_eq!(listener_setting(name, Err(VarError::NotPresent)), Ok(None));
            assert_eq!(
                listener_setting(name, Ok(String::new())),
                Ok(Some(String::new()))
            );
            let invalid = std::ffi::OsString::from_vec(b"invalid-marker-\xff".to_vec());
            assert_eq!(
                listener_setting(name, Err(VarError::NotUnicode(invalid))),
                Err(format!("{name} must be UTF-8"))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn shared_listen_hub_rejects_malformed_dsns_before_fallback() {
        use std::env::VarError;
        use std::os::unix::ffi::OsStringExt;

        for invalid in ["DB_DSN", "DB_DIRECT_DSN"] {
            let result = shared_listen_hub_dsn(|name| {
                if name == invalid {
                    let bytes = std::ffi::OsString::from_vec(vec![0xff]);
                    Err(VarError::NotUnicode(bytes))
                } else {
                    Ok("valid".to_owned())
                }
            });
            assert_eq!(result, Err(format!("{invalid} must be UTF-8")));
        }
        for direct in [Err(VarError::NotPresent), Ok(String::new())] {
            let result = shared_listen_hub_dsn(|name| match name {
                "DB_DIRECT_DSN" => direct.clone(),
                _ => Ok("request".to_owned()),
            });
            assert_eq!(result, Ok(Some("request".to_owned())));
        }
        assert_eq!(
            shared_listen_hub_dsn(|name| Ok(name.to_owned())),
            Ok(Some("DB_DIRECT_DSN".to_owned()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn local_listen_hub_reserves_the_same_shutdown_time_as_an_injected_hub() {
        use std::env::VarError;
        use std::os::unix::ffi::OsStringExt;

        let direct = || Ok("direct".to_owned());
        let reserve = Duration::from_secs(2);
        assert_eq!(
            listen_hub_plan(false, true, direct),
            Ok((Some("direct".to_owned()), reserve))
        );
        assert_eq!(listen_hub_plan(true, true, direct), Ok((None, reserve)));
        assert_eq!(
            listen_hub_plan(false, false, direct),
            Ok((None, Duration::ZERO))
        );
        assert_eq!(
            listen_hub_plan(false, true, || Err(VarError::NotPresent)),
            Ok((None, Duration::ZERO))
        );
        let invalid = std::ffi::OsString::from_vec(vec![0xff]);
        assert_eq!(
            listen_hub_plan(false, true, || Err(VarError::NotUnicode(invalid))),
            Err("DB_DIRECT_DSN must be UTF-8".to_owned())
        );
    }

    #[test]
    fn drain_deadline_rejects_unrepresentable_timeouts() {
        let start = std::time::Instant::now();
        assert!(drain_deadline(start, Duration::MAX).is_err());
        assert_eq!(drain_deadline(start, Duration::ZERO), Ok(start));
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_setup_counts_toward_the_cooperative_drain_budget() {
        let mut bg_tasks = JoinSet::new();
        let start = tokio::time::Instant::now();
        let budget = Duration::from_secs(30);
        let cooperative = Duration::from_secs(25);
        let http_stopped = CancellationToken::new();
        let on_drop = http_stopped.clone().drop_guard();
        tokio::time::advance(Duration::from_secs(6)).await;
        let error = settle_drain(
            async move {
                let _guard = on_drop;
                std::future::pending::<()>().await;
            },
            &mut bg_tasks,
            std::future::ready(()),
            std::future::ready(Ok(())),
            std::future::ready(()),
            None,
            Some(Box::pin(async move {
                assert!(
                    http_stopped.is_cancelled(),
                    "HTTP still owned during hub shutdown"
                );
            })),
            budget,
            cooperative,
            (start + budget).into_std(),
            Duration::from_secs(2),
            || tokio::time::Instant::now().into_std(),
        )
        .await;
        assert_eq!(error, None);
        assert!((cooperative..=cooperative + Duration::from_millis(1)).contains(&start.elapsed()));
    }

    #[tokio::test(start_paused = true)]
    async fn cooperative_drain_cannot_outlive_the_original_hard_deadline() {
        let mut bg_tasks = JoinSet::new();
        let start = tokio::time::Instant::now();
        let budget = Duration::from_millis(10);
        tokio::time::advance(Duration::from_millis(6)).await;
        let error = settle_drain(
            std::future::pending(),
            &mut bg_tasks,
            std::future::ready(()),
            std::future::ready(Ok(())),
            std::future::ready(()),
            None,
            Some(Box::pin(std::future::ready(()))),
            budget,
            Duration::from_millis(50),
            (start + budget).into_std(),
            Duration::ZERO,
            || tokio::time::Instant::now().into_std(),
        )
        .await;
        assert_eq!(
            error.as_deref(),
            Some("listen hub shutdown skipped: hard drain deadline exceeded")
        );
        // Tokio timers round up to millisecond granularity.
        assert!((budget..=budget + Duration::from_millis(1)).contains(&start.elapsed()));
    }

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

    #[tokio::test]
    async fn drain_preserves_tls_shutdown_error_when_cooperative_drain_times_out() {
        let mut bg_tasks = tokio::task::JoinSet::new();
        bg_tasks.spawn(async {
            std::future::pending::<()>().await;
            ("stalled-peer", Ok(()))
        });
        let t0 = std::time::Instant::now();
        let err = settle_drain(
            std::future::ready(()),
            &mut bg_tasks,
            std::future::ready(()),
            std::future::ready(Err("injected tls worker failure".into())),
            std::future::ready(()),
            None,
            None,
            Duration::from_millis(200),
            Duration::from_millis(25),
            t0 + Duration::from_millis(200),
            Duration::from_secs(2),
            std::time::Instant::now,
        )
        .await
        .expect("completed TLS shutdown error must survive cooperative timeout");
        assert_eq!(
            err,
            "tls worker shutdown error: injected tls worker failure"
        );
    }

    #[tokio::test]
    async fn drain_isolates_listen_hub_hard_deadline_skip() {
        let mut bg_tasks = tokio::task::JoinSet::new();
        let t0 = std::time::Instant::now();
        let err = settle_drain(
            std::future::pending::<()>(),
            &mut bg_tasks,
            std::future::ready(()),
            std::future::ready(Ok(())),
            std::future::ready(()),
            None,
            Some(Box::pin(std::future::ready(()))),
            Duration::from_millis(15),
            Duration::from_millis(30),
            t0 + Duration::from_millis(15),
            Duration::from_secs(2),
            std::time::Instant::now,
        )
        .await
        .expect("exhausted hard deadline before ListenHub shutdown must fail");
        assert_eq!(
            err,
            "listen hub shutdown skipped: hard drain deadline exceeded"
        );
    }

    #[tokio::test]
    async fn drain_isolates_bg_reap_timeout_without_listen_hub() {
        let mut bg_tasks = tokio::task::JoinSet::new();
        bg_tasks.spawn(async {
            std::future::pending::<()>().await;
            ("stalled-task", Ok(()))
        });
        let t0 = std::time::Instant::now();
        let err = settle_drain(
            std::future::ready(()),
            &mut bg_tasks,
            std::future::ready(()),
            std::future::ready(Ok(())),
            std::future::ready(()),
            None,
            None,
            Duration::from_millis(15),
            Duration::from_millis(30),
            t0 + Duration::from_millis(15),
            Duration::from_secs(2),
            std::time::Instant::now,
        )
        .await
        .expect("zero reap budget with non-empty JoinSet must fail");
        assert_eq!(
            err,
            "background task reap timed out before hard drain deadline"
        );
    }

    #[tokio::test]
    async fn drain_reports_pending_tls_shutdown_timeout_when_peers_settle() {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let stop = tokio_util::sync::CancellationToken::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let _drop_signal = DropSignal(Some(dropped_tx));
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
            Ok(())
        });
        started_rx.await.expect("TLS test worker must start");
        let running = crate::tls_runtime::Running::from_tasks_for_test(stop, vec![worker]);

        let mut bg_tasks = tokio::task::JoinSet::new();
        let t0 = std::time::Instant::now();
        let err = settle_drain(
            std::future::ready(()),
            &mut bg_tasks,
            std::future::ready(()),
            running.shutdown(),
            std::future::ready(()),
            None,
            None,
            Duration::from_millis(60),
            Duration::from_millis(20),
            t0 + Duration::from_millis(60),
            Duration::ZERO,
            std::time::Instant::now,
        )
        .await
        .expect("pending TLS shutdown timing out before hard deadline must fail");
        assert_eq!(
            err,
            "tls worker shutdown timed out before hard drain deadline"
        );
        tokio::time::timeout(Duration::from_secs(1), dropped_rx)
            .await
            .expect("aborted Running::shutdown must abort and drop its child worker")
            .expect("child worker drop signal must fire");
    }

    #[test]
    fn tls_abort_reap_budget_clamps_to_remaining_deadline_and_cap() {
        let t0 = std::time::Instant::now();
        assert_eq!(tls_abort_reap_budget(t0, t0), Duration::ZERO);
        assert_eq!(
            tls_abort_reap_budget(t0 + Duration::from_millis(10), t0),
            Duration::ZERO
        );
        assert_eq!(
            tls_abort_reap_budget(t0, t0 + Duration::from_millis(20)),
            Duration::from_millis(20)
        );
        assert_eq!(
            tls_abort_reap_budget(t0, t0 + Duration::from_millis(45)),
            Duration::from_millis(45)
        );
        assert_eq!(
            tls_abort_reap_budget(t0, t0 + MAX_TLS_ABORT_REAP_WAIT),
            MAX_TLS_ABORT_REAP_WAIT
        );
        assert_eq!(
            tls_abort_reap_budget(t0, t0 + Duration::from_millis(200)),
            MAX_TLS_ABORT_REAP_WAIT
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn drain_skips_tls_reap_wait_when_hard_deadline_already_expired() {
        const STALL_LIMIT: Duration = Duration::from_secs(2);
        struct Gate {
            entered_tx: Option<std::sync::mpsc::Sender<()>>,
            allow_exit: std::sync::mpsc::Receiver<()>,
        }
        impl Drop for Gate {
            fn drop(&mut self) {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                tokio::task::block_in_place(|| {
                    let _ = self.allow_exit.recv_timeout(STALL_LIMIT);
                });
            }
        }

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (allow_exit_tx, allow_exit_rx) = std::sync::mpsc::channel();

        // Capture the gate before spawn so aborting before the first poll
        // still exercises the real cancellation destructor.
        let gate = Gate {
            entered_tx: Some(entered_tx),
            allow_exit: allow_exit_rx,
        };
        let mut bg_tasks = tokio::task::JoinSet::new();
        let t0 = std::time::Instant::now();
        let result = settle_drain(
            std::future::ready(()),
            &mut bg_tasks,
            std::future::ready(()),
            async move {
                let _gate = gate;
                let _ = ready_tx.send(());
                std::future::pending::<()>().await;
                Ok(())
            },
            async move {
                let _ = ready_rx.await;
            },
            None,
            None,
            Duration::from_millis(60),
            Duration::from_millis(20),
            t0,
            Duration::ZERO,
            std::time::Instant::now,
        )
        .await;
        let elapsed = t0.elapsed();
        let entered = entered_rx.recv_timeout(Duration::from_secs(1));
        let _ = allow_exit_tx.send(());
        let err = result
            .expect("already-expired hard deadline must fail without waiting on stalled drop");
        assert!(entered.is_ok(), "aborted TLS worker must enter Gate::drop");
        assert_eq!(
            err,
            "tls worker shutdown skipped: hard drain deadline exceeded"
        );
        assert!(
            elapsed < STALL_LIMIT,
            "expired hard deadline must return before stall limit {:?} (elapsed {elapsed:?})",
            STALL_LIMIT
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn drain_clamps_tls_reap_wait_to_positive_budget_under_50ms() {
        const STALL_LIMIT: Duration = Duration::from_secs(2);
        struct Gate {
            entered_tx: Option<std::sync::mpsc::Sender<()>>,
            allow_exit: std::sync::mpsc::Receiver<()>,
        }
        impl Drop for Gate {
            fn drop(&mut self) {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                tokio::task::block_in_place(|| {
                    let _ = self.allow_exit.recv_timeout(STALL_LIMIT);
                });
            }
        }

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (allow_exit_tx, allow_exit_rx) = std::sync::mpsc::channel();

        // Capture the gate before spawn so aborting before the first poll
        // still exercises the real cancellation destructor.
        let gate = Gate {
            entered_tx: Some(entered_tx),
            allow_exit: allow_exit_rx,
        };
        let mut bg_tasks = tokio::task::JoinSet::new();
        let t0 = std::time::Instant::now();
        let hard_budget = Duration::from_millis(80);
        let cooperative = Duration::from_millis(15);
        let reserve = Duration::from_millis(45);
        let after_tls = hard_budget - reserve;
        let samples = std::cell::Cell::new(0_u32);
        let reap_started = std::cell::Cell::new(None);
        // Script only the deadline observations. Tokio timers, the spawned
        // worker, its abort and the blocked drop all use real elapsed time.
        let clock = || {
            let n = samples.get().saturating_add(1);
            samples.set(n);
            if n == 3 {
                reap_started.set(Some(std::time::Instant::now()));
            }
            t0 + if n <= 2 { cooperative } else { after_tls }
        };
        let result = settle_drain(
            std::future::ready(()),
            &mut bg_tasks,
            std::future::ready(()),
            async move {
                let _gate = gate;
                let _ = ready_tx.send(());
                std::future::pending::<()>().await;
                Ok(())
            },
            async move {
                let _ = ready_rx.await;
            },
            None,
            None,
            hard_budget,
            cooperative,
            t0 + hard_budget,
            reserve,
            clock,
        )
        .await;
        let finished = std::time::Instant::now();
        let elapsed = finished.duration_since(t0);
        let entered = entered_rx.recv_timeout(Duration::from_secs(1));
        let _ = allow_exit_tx.send(());
        let err =
            result.expect("positive remaining hard deadline under 50ms must time out cleanly");
        assert!(
            entered.is_ok(),
            "aborted TLS shutdown must have entered Gate::drop during reap"
        );
        assert_eq!(
            samples.get(),
            3,
            "background, TLS and abort-reap checkpoints"
        );
        assert_eq!(
            hard_budget - cooperative - reserve,
            Duration::from_millis(20)
        );
        assert_eq!(
            tls_abort_reap_budget(t0 + after_tls, t0 + hard_budget),
            Duration::from_millis(45)
        );
        let waited = finished.duration_since(reap_started.get().expect("missing reap checkpoint"));
        assert!(
            waited >= Duration::from_millis(40),
            "positive TLS reap must wait for the blocked drop (waited {waited:?})"
        );
        assert_eq!(
            err,
            "tls worker shutdown timed out before hard drain deadline"
        );
        assert!(
            elapsed < STALL_LIMIT,
            "clamped reap wait must finish before stall limit {:?} (elapsed {elapsed:?})",
            STALL_LIMIT
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn drain_reports_positive_budget_bg_reap_timeout() {
        const STALL_LIMIT: Duration = Duration::from_secs(2);
        struct SlowDrop {
            entered_tx: Option<tokio::sync::oneshot::Sender<()>>,
            allow_exit: std::sync::mpsc::Receiver<()>,
        }
        impl Drop for SlowDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.entered_tx.take() {
                    let _ = tx.send(());
                }
                tokio::task::block_in_place(|| {
                    let _ = self.allow_exit.recv_timeout(STALL_LIMIT);
                });
            }
        }
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (allow_exit_tx, allow_exit_rx) = std::sync::mpsc::channel();
        let mut bg_tasks = tokio::task::JoinSet::new();
        bg_tasks.spawn(async move {
            let _guard = SlowDrop {
                entered_tx: Some(entered_tx),
                allow_exit: allow_exit_rx,
            };
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
            ("slow-drop", Ok(()))
        });
        ready_rx
            .await
            .expect("SlowDrop worker must hold guard before drain");
        let mut drain = tokio::spawn(async move {
            let t0 = std::time::Instant::now();
            settle_drain(
                std::future::ready(()),
                &mut bg_tasks,
                std::future::ready(()),
                std::future::ready(Ok(())),
                std::future::ready(()),
                None,
                None,
                Duration::from_millis(200),
                Duration::from_millis(10),
                t0 + Duration::from_millis(200),
                Duration::ZERO,
                std::time::Instant::now,
            )
            .await
        });
        entered_rx
            .await
            .expect("SlowDrop::drop must be entered when cooperative drain expires");
        let still_waiting = tokio::time::timeout(Duration::from_millis(25), &mut drain).await;
        assert!(
            still_waiting.is_err(),
            "settle_drain must actively wait inside positive reap_budget while SlowDrop is blocked"
        );
        let err = drain
            .await
            .expect("drain task must join")
            .expect("positive reap budget expiring before slow abort cleanup must fail");
        let _ = allow_exit_tx.send(());
        assert_eq!(
            err,
            "background task reap timed out before hard drain deadline"
        );
    }

    #[tokio::test]
    async fn drain_reports_positive_budget_listen_hub_timeout() {
        let mut bg_tasks = tokio::task::JoinSet::new();
        let t0 = std::time::Instant::now();
        let err = settle_drain(
            std::future::pending::<()>(),
            &mut bg_tasks,
            std::future::ready(()),
            std::future::ready(Ok(())),
            std::future::ready(()),
            None,
            Some(Box::pin(std::future::pending::<()>())),
            Duration::from_millis(70),
            Duration::from_millis(20),
            t0 + Duration::from_millis(70),
            Duration::ZERO,
            std::time::Instant::now,
        )
        .await
        .expect("positive ListenHub budget expiring must fail");
        assert_eq!(
            err,
            "listen hub shutdown timed out before hard drain deadline"
        );
    }
}
