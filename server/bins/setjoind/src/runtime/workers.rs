//! Worker construction and selection for the workers subsystem.

use std::sync::Arc;

use setjoin_authz::session_denylist::SessionDenylist;
use setjoin_pg::WorkerPool;

pub(super) fn spawn_rules_retro(supervisor: &mut crate::supervisor::WorkerSupervisor) {
    supervisor.spawn("rules-retro-worker", |ctx| {
        crate::supervisor::rules_retro_worker::RulesRetroWorker.run(ctx)
    });
}

pub(super) fn worker_pool(size: usize) -> Result<WorkerPool, String> {
    let dsn =
        std::env::var("DB_WORKER_DSN").map_err(|_| "DB_WORKER_DSN is required for workers")?;
    WorkerPool::from_dsn(&dsn, size).map_err(|e| format!("DB_WORKER_DSN: {e}"))
}

pub(crate) fn listed(var: &str, name: &str) -> bool {
    std::env::var(var)
        .unwrap_or_default()
        .split(',')
        .any(|s| s.trim() == name)
}

/// LDAP routes and the optional ldap-sync worker share one runtime (#380).
pub(super) fn ldap_runtime(
) -> Result<Option<Arc<crate::directory_sync_workers::LdapRuntime>>, String> {
    if std::env::var("DB_DSN").unwrap_or_default().is_empty() {
        if listed("RUST_WORKERS_ON", "ldap-sync") {
            return Err("DB_DSN is required for ldap-sync".into());
        }
        return Ok(None);
    }
    let db = worker_pool(4)?;
    Ok(Some(Arc::new(
        crate::directory_sync_workers::LdapRuntime::from_env(db),
    )))
}

/// Use WEBHOOK_SECRET_KEY, falling back to JWT_SECRET on installations that provide it.
pub(super) fn webhook_codec() -> setjoin_platform::webhook_secret::SecretCodec {
    let secret = std::env::var("WEBHOOK_SECRET_KEY")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("JWT_SECRET").ok().filter(|s| !s.is_empty()))
        .unwrap_or_default();
    setjoin_platform::webhook_secret::SecretCodec::new(
        secret.as_bytes(),
        setjoin_config_secret::CryptoProfile::parse(
            &std::env::var("CRYPTO_ALGORITHM_PROFILE").unwrap_or_default(),
        ),
    )
}

/// The AD routes and optional ad-sync worker share one runtime (#381). The boot
/// configuration determines whether sync can start. Disabled handlers still enforce their
/// auth and configuration checks.
pub(super) fn ad_runtime() -> Result<Option<Arc<crate::directory_sync_workers::AdRuntime>>, String>
{
    let wanted = ["ad-sync", "ad-toggle-observer"]
        .iter()
        .any(|name| listed("RUST_WORKERS_ON", name));
    if !crate::directory_sync_workers::ad_runtime::enabled_from_env() {
        if wanted {
            return Err("ad-sync and ad-toggle-observer need AD_SYNC_ENABLED=true in the resolved startup configuration".into());
        }
    }
    if std::env::var("DB_DSN").unwrap_or_default().is_empty() {
        if wanted {
            return Err("DB_DSN is required for ad-sync".into());
        }
        return Ok(None);
    }
    let db = worker_pool(4)?;
    Ok(Some(Arc::new(
        crate::directory_sync_workers::AdRuntime::from_env(db),
    )))
}

/// What the identity workers share: the direct DSN the observers listen on and
/// the coalesced trigger the identity runtime waits on.
pub(super) struct IdentityWorkers {
    pub(super) direct: Option<String>,
    pub(super) trigger: Arc<tokio::sync::Notify>,
    /// The catalog source manager when `identity-source-runtime` is Rust's.
    pub(super) runtime: Option<Arc<crate::directory_sync_workers::IdentitySourceRuntime>>,
}

/// Decode the identity source runtime settings owned by identity-admin.
pub(super) fn decode_source(
    codec: Option<&setjoin_config_secret::ConfigSecretCodec>,
    key: &str,
    kind: &str,
    envelope: &[u8],
) -> Result<crate::directory_sync_workers::SourceConfig, String> {
    setjoin_admin_identity::idv2_source::decode_runtime(codec, key, kind, envelope)
        .map(crate::directory_sync::source_config)
}

/// The identity-source-runtime catalog manager uses DB_WORKER_DSN (#400).
pub(super) fn identity_source_runtime(
) -> Result<Option<Arc<crate::directory_sync_workers::IdentitySourceRuntime>>, String> {
    if !listed("RUST_WORKERS_ON", "identity-source-runtime") {
        return Ok(None);
    }
    let db = worker_pool(4)?;
    Ok(Some(Arc::new(
        crate::directory_sync_workers::IdentitySourceRuntime::from_env(db, decode_source),
    )))
}

/// Admin identity jobs are selected independently with RUST_WORKERS_ON and use the worker
/// credential and deployment audit keys (#412). Identity transitions use LiveKit only when
/// LIVEKIT_API_KEY, LIVEKIT_API_SECRET and LIVEKIT_URL are all configured.
pub(super) struct AdminJobs {
    pub(super) bulk: Option<Arc<crate::admin_job_workers::BulkRoleJobs>>,
    pub(super) eap: Option<Arc<crate::admin_job_workers::EapJobs>>,
    pub(super) operations: Option<Arc<crate::admin_job_workers::IdentityOperations>>,
    pub(super) transitions: Option<Arc<crate::admin_job_workers::IdentityTransitions>>,
}

pub(super) fn admin_job_workers() -> Result<AdminJobs, String> {
    use crate::admin_job_workers as jobs;
    const NAMES: [&str; 4] = [
        "bulk-role-jobs",
        "email-address-policy-jobs",
        "identity-operations",
        "identity-transitions",
    ];
    if !NAMES.iter().any(|name| listed("RUST_WORKERS_ON", name)) {
        return Ok(AdminJobs {
            bulk: None,
            eap: None,
            operations: None,
            transitions: None,
        });
    }
    let db = worker_pool(4)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    let key = std::env::var("LIVEKIT_API_KEY").unwrap_or_default();
    let secret = std::env::var("LIVEKIT_API_SECRET").unwrap_or_default();
    let url = std::env::var("LIVEKIT_URL").unwrap_or_default();
    let rooms = (!key.is_empty() && !secret.is_empty() && !url.is_empty()).then(|| jobs::Rooms {
        endpoint: url,
        key,
        secret,
    });
    Ok(AdminJobs {
        bulk: listed("RUST_WORKERS_ON", "bulk-role-jobs")
            .then(|| Arc::new(jobs::BulkRoleJobs { db: db.clone() })),
        eap: listed("RUST_WORKERS_ON", "email-address-policy-jobs")
            .then(|| Arc::new(jobs::EapJobs::new(db.clone()))),
        operations: listed("RUST_WORKERS_ON", "identity-operations")
            .then(|| Arc::new(jobs::IdentityOperations::new(db.clone()))),
        transitions: listed("RUST_WORKERS_ON", "identity-transitions")
            .then(|| Arc::new(jobs::IdentityTransitions::new(db.clone(), rooms))),
    })
}

pub(super) fn identity_workers() -> Result<IdentityWorkers, String> {
    let observing = ["ad-toggle-observer", "identity-toggle-observer"]
        .iter()
        .any(|name| listed("RUST_WORKERS_ON", name));
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|s| !s.is_empty());
    if observing && direct.is_none() {
        return Err("DB_DIRECT_DSN is required for the toggle observers".into());
    }
    let runtime = identity_source_runtime()?;
    // The observer wakes a local manager only when one was selected.
    let trigger = runtime
        .as_ref()
        .map(|r| r.trigger.clone())
        .unwrap_or_default();
    Ok(IdentityWorkers {
        direct: direct.filter(|_| observing),
        trigger,
        runtime,
    })
}

pub(super) fn session_worker(auth: bool) -> Result<Option<(Arc<SessionDenylist>, String)>, String> {
    let configured = std::env::var("RUST_WORKERS_ON").unwrap_or_default();
    let names: Vec<_> = configured
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if names.iter().any(|name| {
        !(auth && *name == "auth-runtime")
            && !name.starts_with("cron:")
            && !matches!(
                *name,
                "session-denylist-refresh"
                    | "backup-engine"
                    | "mail-recovery-cleanup"
                    | "approval-notify"
                    | "guest-lifecycle"
                    | "chat-unfurl-reap"
                    | "booking-expiry"
                    | "user-risk"
                    | "mdm-notify"
                    | "calendar-subscription-sync"
                    | "notify-intent-drain"
                    | "security-event-delivery"
                    | "tls-rpt-report"
                    | "smime-trust-listener"
                    | "spam-trainer"
                    | "meet-reconcile"
                    | "dmarc-report"
                    | "push-intent-drain"
                    | "drive-watch"
                    | "drive-maintenance"
                    | "drive-preview"
                    | "blob-cleanup"
                    | "blob-gc"
                    | "exchange-assessment-deletion"
                    | "ldap-sync"
                    | "ad-sync"
                    | "ad-toggle-observer"
                    | "identity-toggle-observer"
                    | "identity-source-runtime"
                    | "identity-metrics"
                    | "bulk-role-jobs"
                    | "email-address-policy-jobs"
                    | "identity-operations"
                    | "identity-transitions"
                    | "mail-work"
                    | "mailbox-lifecycle"
                    | "migration-runner"
                    | "webhook-publications"
                    | "webhook-retry"
                    | "cert-monitor"
                    | "tls-ticket-keys"
                    | "http-tls"
                    | "http-h2c"
                    | "setup-control"
                    | "federation-residue-reap"
                    | "outbound-mail"
                    | "work-queue"
            )
    }) {
        return Err("RUST_WORKERS_ON contains an unknown worker".into());
    }
    if names.contains(&"tls-ticket-keys") {
        eprintln!(
            "setjoind: RUST_WORKERS_ON contains retired worker `tls-ticket-keys` (#560); ignoring (rustls now manages TLS session tickets in-process; remove tls-ticket-keys from RUST_WORKERS_ON)"
        );
    }
    let Some(_) = std::env::var("DB_DSN").ok().filter(|dsn| !dsn.is_empty()) else {
        return Ok(None);
    };
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|dsn| !dsn.is_empty())
        .ok_or("DB_DIRECT_DSN is required for the session listener")?;
    let db = worker_pool(4)?;
    Ok(Some((
        Arc::new(SessionDenylist::new(db.admin_pool())),
        direct,
    )))
}

pub(super) fn approval_worker(
    key: Option<setjoin_approvals::email::LinkKey>,
) -> Result<Option<(setjoin_approvals::notify::ApprovalNotify, String)>, String> {
    if !std::env::var("RUST_WORKERS_ON")
        .unwrap_or_default()
        .split(',')
        .any(|s| s.trim() == "approval-notify")
    {
        return Ok(None);
    }
    let worker = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("DB_WORKER_DSN is required for workers")?;
    let _ = WorkerPool::from_dsn(&worker, 1).map_err(|_| "invalid worker DSN")?;
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("DB_DIRECT_DSN is required for approval-notify")?;
    setjoin_pg::workers::DirectListener::validate_dsn(&direct).map_err(|_| "invalid direct DSN")?;
    let key = key.ok_or("APPROVAL_LINK_SECRET is required for approval-notify")?;
    let hostname =
        std::env::var("HOSTNAME").map_err(|_| "HOSTNAME is required for approval-notify")?;
    setjoin_http_wire::input::domain(&hostname)
        .map_err(|_| "invalid HOSTNAME for approval-notify")?;
    Ok(Some((
        setjoin_approvals::notify::ApprovalNotify::new(worker, key, format!("https://{hostname}")),
        direct,
    )))
}

pub(super) fn guest_lifecycle() -> Result<Option<Arc<crate::guest_worker::GuestLifecycle>>, String>
{
    let request = std::env::var("DB_DSN").ok().filter(|s| !s.is_empty());
    let requested = std::env::var("RUST_WORKERS_ON")
        .unwrap_or_default()
        .split(',')
        .any(|s| s.trim() == "guest-lifecycle");
    if request.is_none() {
        if requested {
            return Err("DB_DSN is required for guest-lifecycle".into());
        }
        return Ok(None);
    }
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    let key = std::env::var("LIVEKIT_API_KEY").unwrap_or_default();
    let secret = std::env::var("LIVEKIT_API_SECRET").unwrap_or_default();
    let url = std::env::var("LIVEKIT_URL").unwrap_or_default();
    let endpoint = if key.is_empty() || secret.is_empty() || url.is_empty() {
        None
    } else {
        Some(url)
    };
    Ok(Some(Arc::new(crate::guest_worker::GuestLifecycle {
        pool,
        endpoint,
        key,
        secret,
    })))
}

/// Run the booking expiry sweep only when booking-expiry is selected.
pub(super) fn booking_expiry() -> Result<Option<crate::booking_worker::BookingExpiry>, String> {
    if !listed("RUST_WORKERS_ON", "booking-expiry") {
        return Ok(None);
    }
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    Ok(Some(crate::booking_worker::BookingExpiry::new(pool)))
}

/// The user-risk worker runs the scoring reducer for each user (#314).
pub(super) fn user_risk_worker() -> Result<Option<crate::user_risk_worker::UserRisk>, String> {
    if !listed("RUST_WORKERS_ON", "user-risk") {
        return Ok(None);
    }
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    Ok(Some(crate::user_risk_worker::UserRisk::new(pool)))
}

/// The process's webhook dispatcher (#302): Rust handlers dispatch through it and the two
/// workers below drive its durable queue. Database-backed processes deliver with the worker credential.
pub(super) fn webhook_dispatcher() -> Result<Option<crate::webhook::Dispatcher>, String> {
    if std::env::var("DB_DSN").unwrap_or_default().is_empty() {
        return Ok(None);
    }
    let worker = std::env::var("DB_WORKER_DSN").ok();
    let pool = setjoin_pg::WorkerPool::from_dsn_with(
        worker.as_deref().unwrap_or_default(),
        16,
        crate::webhook::pool_timeouts(),
    )
    .map_err(|e| format!("DB_WORKER_DSN: {e}"))?;
    Ok(Some(crate::webhook::Dispatcher::new(
        pool,
        Some(webhook_codec()),
    )))
}

/// The webhook-publications and webhook-retry workers both write rows and send HTTP
/// requests. Delivery leases bound retries.
#[allow(clippy::type_complexity)]
pub(super) fn webhook_workers(
    dispatcher: Option<&crate::webhook::Dispatcher>,
) -> Result<
    (
        Option<crate::webhook::PublicationWorker>,
        Option<crate::webhook::RetryWorker>,
    ),
    String,
> {
    use crate::webhook::{PUBLICATIONS, RETRY};
    let wanted = |name| listed("RUST_WORKERS_ON", name);
    if (wanted(PUBLICATIONS) || wanted(RETRY)) && dispatcher.is_none() {
        return Err("DB_DSN is required for the webhook workers".into());
    }
    Ok((
        dispatcher
            .filter(|_| wanted(PUBLICATIONS))
            .map(|d| crate::webhook::PublicationWorker::new(d.clone())),
        dispatcher
            .filter(|_| wanted(RETRY))
            .map(|d| crate::webhook::RetryWorker::new(d.clone())),
    ))
}

/// Worker-bearing nodes always deliver notification intents once configured.
pub(super) fn notify_drain_worker() -> Result<Option<crate::notify_drain::NotifyIntentDrain>, String>
{
    let explicit = listed("RUST_WORKERS_ON", crate::notify_drain::NAME);
    if std::env::var("DB_DSN").unwrap_or_default().is_empty() {
        if explicit {
            return Err("DB_DSN is required for notify-intent-drain".into());
        }
        return Ok(None);
    }
    let pool = worker_pool(4)?;
    Ok(Some(crate::notify_drain::NotifyIntentDrain::new(pool)))
}

/// Durable WorkQueue consumer (`work-queue`, Wave 2.1 #548): promotes due
/// `scheduled_actions` to `'enqueued'` and executes `scheduled_action.*` items
/// atomically in one `WorkerTx`. Selected by `RUST_WORKERS_ON=work-queue`.
///
/// Verifies that the pool role holds `rolbypassrls OR rolsuper` before
/// activating so constrained-DSN setups never suppress legacy
/// `dispatch-scheduled-actions` without a working WorkQueue consumer.
pub(super) async fn work_queue_worker(
    listen_hub: Option<setjoin_pg::ListenHub>,
) -> Result<Option<setjoin_workqueue::WorkScheduledActionConsumer>, String> {
    let explicit = listed("RUST_WORKERS_ON", "work-queue");
    if !explicit {
        return Ok(None);
    }
    if std::env::var("DB_DSN").unwrap_or_default().is_empty() {
        if explicit {
            return Err("DB_DSN is required for work-queue".into());
        }
        return Ok(None);
    };
    let worker_dsn = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|s| !s.is_empty());
    let dsn = worker_dsn
        .as_deref()
        .ok_or("DB_WORKER_DSN is required for workers")?;
    let mut pool = setjoin_pg::WorkerPool::from_dsn(dsn, 8)
        .map_err(|e| format!("work-queue worker pool: {}", e.0))?;
    let (encryption, hmac) = (
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    if !encryption.is_empty() || !hmac.is_empty() {
        pool = pool.with_audit_keys(encryption, hmac);
    }
    let role_ok = match pool.begin_repeatable_read_only().await {
        Ok(mut tx) => {
            let res = tx
                .query(
                    "SELECT (rolbypassrls OR rolsuper) FROM pg_catalog.pg_roles WHERE rolname = current_user",
                    &[],
                )
                .await;
            tx.commit()
                .await
                .and(res)
                .ok()
                .and_then(|rows| rows.first().and_then(|r| r.try_get::<_, bool>(0).ok()))
                .unwrap_or(false)
        }
        Err(_) => false,
    };
    if !role_ok {
        if explicit {
            return Err(
                "work-queue requires a BYPASSRLS or superuser worker DSN (DB_WORKER_DSN)".into(),
            );
        }
        eprintln!(
            "work-queue: skipping auto-enable because worker DSN lacks BYPASSRLS; keeping legacy dispatch-scheduled-actions"
        );
        return Ok(None);
    }
    let queue = setjoin_workqueue::WorkQueue::new(pool);
    Ok(Some(setjoin_workqueue::WorkScheduledActionConsumer::new(
        queue,
        setjoin_workqueue::WorkConsumerConfig::default(),
        listen_hub,
    )))
}

/// The security-event-delivery worker has no production sink and leaves the outbox untouched
/// (#304). Its deny-all FORCE RLS policy requires the worker credential.
pub(super) fn secevents_worker() -> Result<Option<crate::secevents::SecurityEventDelivery>, String>
{
    use crate::secevents::NAME;
    if !listed("RUST_WORKERS_ON", NAME) {
        return Ok(None);
    }
    let pool = worker_pool(2)?;
    Ok(Some(crate::secevents::SecurityEventDelivery::new(
        pool, None,
    )))
}

/// The daily tls-rpt-report worker sends TLS reports by HTTP and deletes the sent sessions
/// (#323). It gets the organisation name from HOSTNAME.
pub(super) fn tls_rpt_worker() -> Result<Option<Arc<crate::tls_rpt::TlsRptReport>>, String> {
    use crate::tls_rpt::NAME;
    if !listed("RUST_WORKERS_ON", NAME) {
        return Ok(None);
    }
    let pool = worker_pool(2)?;
    Ok(Some(Arc::new(crate::tls_rpt::TlsRptReport::new(
        pool,
        std::env::var("HOSTNAME").unwrap_or_default(),
    ))))
}

/// Every process owning a trust cache needs its own invalidation listener (#526).
/// Native SMTP starts it automatically; the explicit worker name also admits it.
pub(super) fn smime_trust_listener(
    cache: Arc<setjoin_mail_security::smime::trust::TrustCache>,
    smtp_active: bool,
) -> Result<Option<Arc<crate::smime_trust::SmimeTrustListener>>, String> {
    use crate::smime_trust::{SmimeTrustListener, NAME};
    if !smtp_active && !listed("RUST_WORKERS_ON", NAME) {
        cache.set_cached(false);
        return Ok(None);
    }
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("DB_DIRECT_DSN is required for smime-trust-listener")?;
    Ok(Some(Arc::new(SmimeTrustListener::new(cache, direct))))
}

/// Resolve storage before starting supervised recording and room reconciliation.
/// The supervisor supplies the preflighted worker credential and audit keys.
pub(super) fn meet_reconcile_store() -> Result<Option<crate::recovery_worker::S3Store>, String> {
    listed("RUST_WORKERS_ON", crate::meet_worker::NAME)
        .then(crate::recovery_worker::S3Store::from_env)
        .transpose()
}

/// The daily dmarc-report worker queues aggregate reports and deletes sent rows (#324). It
/// checks feature.dmarc_reporting once at startup (default on) and uses the worker
/// credential for cross-tenant access.
pub(super) async fn dmarc_report_worker() -> Result<Option<crate::dmarc_report::DmarcReport>, String>
{
    use crate::dmarc_report::{DmarcReport, NAME};
    if !listed("RUST_WORKERS_ON", NAME) {
        return Ok(None);
    }
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| format!("dmarc-report: {}", e.message))?;
    let rows = match tx
        .query(
            "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.dmarc_reporting'),true)",
            &[],
        )
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(format!("dmarc-report: {}", e.message));
        }
    };
    tx.commit()
        .await
        .map_err(|e| format!("dmarc-report: {}", e.message))?;
    let enabled = rows.first().is_some_and(|r| r.get::<_, bool>(0));
    if !enabled {
        eprintln!("DMARC reporting disabled by feature toggle");
        return Ok(None);
    }
    let hostname = std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".into());
    Ok(Some(DmarcReport::new(pool, hostname)))
}

/// The push-intent-drain worker handles mail push, chat push and guest digest (#408). Queues
/// and push_devices require the worker credential. Audit keys supply the session encryption
/// key required by push_decrypt_token. The digest stores the message in object storage.
pub(super) fn push_drain_worker() -> Result<Option<crate::push_drain::PushIntentDrain>, String> {
    use crate::push_drain::{GuestDigest, PushIntentDrain, NAME};
    if !listed("RUST_WORKERS_ON", NAME) {
        return Ok(None);
    }
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    let (providers, statuses) = setjoin_push::build();
    for status in statuses {
        match status.state {
            "configured" => eprintln!(
                "push provider configured: {} {}",
                status.provider, status.detail
            ),
            "absent" => eprintln!("push provider absent: {}", status.provider),
            // The detail is configuration text, never a device token.
            _ => eprintln!(
                "push provider present but INVALID config: {} {}",
                status.provider, status.detail
            ),
        }
    }
    let hostname = std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into());
    let store = crate::recovery_worker::S3Store::from_env()
        .map_err(|e| format!("push-intent-drain needs the object store: {e}"))?;
    Ok(Some(PushIntentDrain::new(
        pool,
        providers,
        Some(GuestDigest {
            store: Arc::new(store),
            from_addr: format!("noreply@{hostname}"),
            from_name: "SetJoin".into(),
            webmail_url: format!("https://{hostname}"),
        }),
    )))
}

/// Drive sweeps, chunk queues and render queues use the cross-tenant worker credential.
/// The drive-maintenance worker requires storage and retention for its five-minute sweep,
/// chunk GC, orphan reap and WORM retry (#409).
pub(super) fn drive_maintenance_worker(
) -> Result<Option<crate::drive_workers::DriveMaintenance>, String> {
    use crate::drive_workers::{DriveMaintenance, MAINTENANCE};
    if !listed("RUST_WORKERS_ON", MAINTENANCE) {
        return Ok(None);
    }
    let pool = worker_pool(2)?;
    let store = crate::recovery_worker::S3Store::from_env()
        .map_err(|e| format!("drive-maintenance needs the object store: {e}"))?;
    Ok(Some(DriveMaintenance::new(pool, Arc::new(store), true)))
}

/// The drive-preview worker stays idle unless DRIVE_PREVIEW_CMD is configured (#409).
pub(super) fn drive_preview_worker() -> Result<Option<crate::drive_workers::DrivePreview>, String> {
    use crate::drive_workers::{DrivePreview, PREVIEW};
    if !listed("RUST_WORKERS_ON", PREVIEW) {
        return Ok(None);
    }
    let pool = worker_pool(2)?;
    let store = crate::recovery_worker::S3Store::from_env()
        .map_err(|e| format!("drive-preview needs the object store: {e}"))?;
    Ok(Some(DrivePreview::new(
        pool,
        Arc::new(store),
        std::env::var("DRIVE_PREVIEW_CMD").unwrap_or_default(),
    )))
}

/// Returns true when `blob-cleanup` (or its Wave 2.4 alias `blob-gc`) is enabled
/// in `RUST_WORKERS_ON` (#411/#551).
pub(super) fn blob_cleanup_enabled() -> bool {
    listed("RUST_WORKERS_ON", crate::blob_cleanup::NAME)
        || listed("RUST_WORKERS_ON", crate::blob_cleanup::ALIAS)
}

/// Resolves the shared S3 store for supervised `blob-cleanup` (Mark-and-Sweep GC)
/// when `blob-cleanup` or `blob-gc` is listed in `RUST_WORKERS_ON` (#551).
pub(super) fn blob_cleanup_store() -> Result<Option<Arc<crate::recovery_worker::S3Store>>, String> {
    if !blob_cleanup_enabled() {
        return Ok(None);
    }
    let store = crate::recovery_worker::S3Store::from_env()
        .map_err(|e| format!("blob-cleanup needs the object store: {e}"))?;
    Ok(Some(Arc::new(store)))
}

/// The calendar-subscription-sync worker runs the webcal refresh loop and the subscribe
/// route's detached first fetch.
pub(super) fn subscription_sync(
) -> Result<Option<Arc<crate::subscription_sync::SubscriptionSync>>, String> {
    if !listed("RUST_WORKERS_ON", "calendar-subscription-sync") {
        return Ok(None);
    }
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    Ok(Some(Arc::new(
        crate::subscription_sync::SubscriptionSync::new(pool),
    )))
}

/// The drive-watch worker fans out updates to per-user channels.
pub(super) fn drive_watch_worker(
) -> Result<Option<(setjoin_drive::watch::DriveWatch, String)>, String> {
    let listed = |var: &str| {
        std::env::var(var)
            .unwrap_or_default()
            .split(',')
            .any(|s| s.trim() == "drive-watch")
    };
    if !listed("RUST_WORKERS_ON") {
        return Ok(None);
    }
    let worker = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("DB_WORKER_DSN is required for workers")?;
    let _ = WorkerPool::from_dsn(&worker, 1).map_err(|_| "invalid worker DSN")?;
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("DB_DIRECT_DSN is required for drive-watch")?;
    Ok(Some((
        setjoin_drive::watch::DriveWatch::new(worker),
        direct,
    )))
}

/// Select shared-effect workers individually by name (#295).
pub(super) async fn mail_worker_adapters(
    dispatcher: Option<&crate::webhook::Dispatcher>,
) -> Result<
    (
        Option<crate::mail_workers::MailWork>,
        Option<crate::mail_workers::MailboxLifecycle>,
    ),
    String,
> {
    use crate::mail_workers::{MailWork, MailboxLifecycle};
    let work = listed("RUST_WORKERS_ON", "mail-work");
    let lifecycle = listed("RUST_WORKERS_ON", "mailbox-lifecycle");
    if !work && !lifecycle {
        return Ok((None, None));
    }
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    let dispatcher = dispatcher.ok_or("DB_DSN is required for mail workers")?;
    let mail_work = work.then(|| MailWork::new(pool.clone()).with_dispatcher(dispatcher.clone()));
    let mailbox_lifecycle = lifecycle.then(|| {
        MailboxLifecycle::new(pool)
            .with_dispatcher(dispatcher.clone())
            .with_media(
                &std::env::var("LIVEKIT_URL").unwrap_or_default(),
                &std::env::var("LIVEKIT_API_KEY").unwrap_or_default(),
                &std::env::var("LIVEKIT_API_SECRET").unwrap_or_default(),
            )
    });
    Ok((mail_work, mailbox_lifecycle))
}

/// Selecting migration-runner enables both the job runner and its control routes (#431).
/// Startup marks jobs interrupted by restart as failed.
pub(super) async fn migration_runner(
    dispatcher: Option<&crate::webhook::Dispatcher>,
) -> Result<Option<crate::migration::Runner>, String> {
    if !listed("RUST_WORKERS_ON", "migration-runner") {
        return Ok(None);
    }
    let worker_dsn = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|s| !s.is_empty());
    let keys = (
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    let db = setjoin_pg::WorkerPool::from_dsn(worker_dsn.as_deref().unwrap_or_default(), 4)
        .map_err(|e| format!("DB_WORKER_DSN: {}", e.0))?
        .with_audit_keys(keys.0.clone(), keys.1.clone());
    let store = crate::recovery_worker::S3Store::from_env()
        .map_err(|e| format!("migration-runner needs the object store: {e}"))?;
    let orchestrator =
        crate::migration_runner::Orchestrator::new(crate::migration_runner::Config {
            db,
            store: Arc::new(store),
            root: keys.0.clone(),
            dialer: crate::migration_runner::Dialer::system(),
            dispatcher: dispatcher.cloned(),
        });
    let recovered = orchestrator.recover_stuck().await?;
    if recovered > 0 {
        eprintln!("migration recovery: marked {recovered} stuck jobs as failed");
    }
    let worker = WorkerPool::from_dsn(
        worker_dsn
            .as_deref()
            .ok_or("DB_WORKER_DSN is required for workers")?,
        4,
    )
    .map_err(|e| format!("DB_WORKER_DSN: {}", e.0))?
    .with_audit_keys(keys.0, keys.1);
    Ok(Some(crate::migration::Runner {
        orchestrator,
        worker,
    }))
}

/// Each database and storage worker requires independent selection.
pub(super) fn exchange_deletion_worker(
) -> Result<Option<crate::exchange_deletion::DeletionWorker>, String> {
    use crate::exchange_deletion::{DeletionWorker, NAME};
    if !listed("RUST_WORKERS_ON", NAME) {
        return Ok(None);
    }
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    let store = crate::recovery_worker::S3Store::from_env()
        .map_err(|e| format!("exchange-assessment-deletion needs the object store: {e}"))?;
    let signer = crate::exchange::signer_from_env()?
        .ok_or("exchange-assessment-deletion needs the continuity signing key")?;
    Ok(Some(DeletionWorker::new(pool, Arc::new(store), signer)))
}
/// Subscribe only when the spam trainer is selected.
pub(super) fn spam_trainer_worker(
) -> Result<Option<(crate::spam_trainer::SpamTrainer, String)>, String> {
    use crate::spam_trainer::{SpamTrainer, NAME};
    if !listed("RUST_WORKERS_ON", NAME) {
        return Ok(None);
    }
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("DB_DIRECT_DSN is required for spam-trainer")?;
    let pool = worker_pool(2)?.with_audit_keys(
        std::env::var("DB_ENCRYPTION_KEY").unwrap_or_default(),
        std::env::var("AUDIT_HMAC_KEY").unwrap_or_default(),
    );
    let store = crate::recovery_worker::S3Store::from_env()?;
    Ok(Some((SpamTrainer::new(pool, Some(store)), direct)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn worker_builders_validate_required_env_vars() {
        let _guard = ENV_LOCK.lock().unwrap();
        let keys = [
            "DB_WORKER_DSN",
            "DB_DSN",
            "DB_DIRECT_DSN",
            "RUST_WORKERS_ON",
            "WEBHOOK_SECRET_KEY",
            "JWT_SECRET",
            "AD_SYNC_ENABLED",
        ];
        let saved: Vec<_> = keys.iter().map(|k| (*k, std::env::var(k).ok())).collect();
        for k in keys {
            unsafe {
                std::env::remove_var(k);
            }
        }

        assert!(worker_pool(2).is_err());
        assert!(!listed("RUST_WORKERS_ON", "booking-expiry"));
        assert!(ldap_runtime().unwrap().is_none());
        assert!(ad_runtime().unwrap().is_none());
        assert!(guest_lifecycle().unwrap().is_none());
        assert!(booking_expiry().unwrap().is_none());
        assert!(user_risk_worker().unwrap().is_none());
        assert!(webhook_dispatcher().unwrap().is_none());
        assert!(matches!(webhook_workers(None).unwrap(), (None, None)));
        assert!(exchange_deletion_worker().unwrap().is_none());
        assert!(spam_trainer_worker().unwrap().is_none());

        unsafe {
            std::env::set_var("JWT_SECRET", "jwt-sec");
            std::env::set_var("RUST_WORKERS_ON", "ldap-sync,ad-sync,guest-lifecycle,booking-expiry,user-risk,webhook-publications,exchange-assessment-deletion,spam-trainer");
        }
        let _ = webhook_codec();
        assert!(ldap_runtime().is_err());
        assert!(ad_runtime().is_err());
        assert!(guest_lifecycle().is_err());
        assert!(booking_expiry().is_err());
        assert!(user_risk_worker().is_err());
        assert!(webhook_workers(None).is_err());
        assert!(exchange_deletion_worker().is_err());
        assert!(spam_trainer_worker().is_err());

        let extra_keys = ["DB_ENCRYPTION_KEY", "AUDIT_HMAC_KEY", "HOSTNAME"];
        let saved_extra: Vec<_> = extra_keys
            .iter()
            .map(|k| (*k, std::env::var(k).ok()))
            .collect();
        unsafe {
            std::env::set_var("DB_DSN", "postgres://u:p@127.0.0.1:1/db");
        }
        assert!(ldap_runtime().is_err());
        assert!(webhook_dispatcher().is_err());
        assert!(guest_lifecycle().is_err());

        unsafe {
            std::env::set_var("DB_WORKER_DSN", "postgres://u:p@127.0.0.1:1/db");
            std::env::set_var("DB_DIRECT_DSN", "postgres://u:p@127.0.0.1:1/db");
            std::env::set_var("HOSTNAME", "mail.unit.test");
            std::env::set_var(
                "RUST_WORKERS_ON",
                "identity-source-runtime,bulk-role-jobs,email-address-policy-jobs,                 identity-operations,identity-transitions,booking-expiry,user-risk,                 security-event-delivery,tls-rpt-report,meet-reconcile,push-drain,                 drive-maintenance,drive-preview,calendar-subscription-sync,notify-drain,                 approval-notify,webhook-publications",
            );
        }
        assert!(identity_source_runtime().is_ok());
        assert!(admin_job_workers().is_ok());
        assert!(identity_workers().is_ok());
        assert!(approval_worker(None).is_err());
        assert!(approval_worker(Some(
            setjoin_approvals::email::LinkKey::derive(&[0x42; 32]).unwrap()
        ))
        .is_ok());
        assert!(booking_expiry().is_ok());
        assert!(user_risk_worker().is_ok());
        assert!(secevents_worker().is_ok());
        assert!(tls_rpt_worker().is_ok());
        assert!(subscription_sync().is_ok());
        assert!(meet_reconcile_store().unwrap().is_some());
        assert!(push_drain_worker().is_ok());
        let _ = notify_drain_worker();
        let _ = drive_maintenance_worker();
        let _ = drive_preview_worker();
        let _ = drive_watch_worker();
        let _ = session_worker(false);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let disp = webhook_dispatcher().unwrap();
            let _ = webhook_workers(disp.as_ref());
            let _ = mail_worker_adapters(disp.as_ref()).await;
            let _ = migration_runner(disp.as_ref()).await;
            let _ = work_queue_worker(None).await;
        });

        unsafe {
            std::env::set_var(
                "DB_WORKER_DSN",
                "postgres://u:p@127.0.0.1:1/db?connect_timeout=1",
            );
            std::env::set_var(
                "RUST_WORKERS_ON",
                "dmarc-report,mail-work,mailbox-lifecycle,migration-runner,drive-watch,blob-cleanup,session-denylist-refresh,mail-work-queue",
            );
        }
        let _ = blob_cleanup_enabled();
        let _ = blob_cleanup_store();
        let _ = drive_watch_worker();
        let _ = session_worker(false);
        rt.block_on(async {
            let disp = webhook_dispatcher().unwrap();
            let _ = webhook_workers(disp.as_ref());
            let _ = mail_worker_adapters(disp.as_ref()).await;
            let _ = migration_runner(disp.as_ref()).await;
            let _ = dmarc_report_worker().await;
            let _ = work_queue_worker(None).await;
        });

        for (k, v) in saved_extra {
            match v {
                Some(val) => unsafe { std::env::set_var(k, val) },
                None => unsafe { std::env::remove_var(k) },
            }
        }
        for (k, v) in saved {
            match v {
                Some(val) => unsafe { std::env::set_var(k, val) },
                None => unsafe { std::env::remove_var(k) },
            }
        }
    }
}
