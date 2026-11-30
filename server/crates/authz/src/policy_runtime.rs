//! Composition-root runtime builder hoisted into `setjoin-authz` (#678).
//!
//! Wires `AppPool` (`DB_DSN` / `setjoin_app`, `NOBYPASSRLS`), `AdminWorkerPool`
//! (`DB_WORKER_DSN` / `setjoin_worker`, `BYPASSRLS`), shared `GroupResolver`,
//! `SessionDenylist`, `DeviceCache`, `policy::eval::Engine`, `TxFactory`, and
//! unified `PolicyGate<K>` over `ListenHub` (`DirectListener` fallback when no
//! shared hub is supplied), with zero `WorkerPool` dependency.

use crate::{
    auth_chain::Chain,
    device::DeviceResolver,
    device_cache::DeviceCache,
    geoip::CountryDb,
    groups::GroupResolver,
    kerberos::KerberosValidator,
    policy::eval::Engine,
    policy_gate::{EdgeLimiter, GuestAllowlist, PolicyGate, ThreatAdapter},
    principals::TxFactory,
    session_denylist::SessionDenylist,
    token::KeySource,
};
use setjoin_config_secret::CryptoProfile;
use setjoin_pg::{workers::DirectListener, AdminWorkerPool, AppPool, ListenHub};
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinHandle};

/// Harmonized scoped attachment-transfer token secret resolution:
/// prefers `MAIL_ATTACHMENT_TOKEN_SECRET`, then `JWT_MAIL_ATTACHMENT_SECRET`,
/// then falls back to `JWT_SECRET` in co-located / legacy deployments.
pub fn attachment_secrets_from_env() -> (Vec<u8>, Option<Vec<u8>>) {
    let env = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
    let current = env("MAIL_ATTACHMENT_TOKEN_SECRET")
        .or_else(|| env("JWT_MAIL_ATTACHMENT_SECRET"))
        .or_else(|| env("JWT_SECRET"))
        .unwrap_or_default()
        .into_bytes();
    let previous = env("MAIL_ATTACHMENT_TOKEN_PREVIOUS_SECRET")
        .or_else(|| env("JWT_MAIL_ATTACHMENT_PREVIOUS_SECRET"))
        .map(String::into_bytes);
    (current, previous)
}

/// Scoped device-HMAC envelope key (`DEVICE_HMAC_KEY`), falling back to
/// `JWT_SECRET` in co-located / legacy deployments.
pub fn device_hmac_key_from_env() -> Vec<u8> {
    std::env::var("DEVICE_HMAC_KEY")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("JWT_SECRET").ok().filter(|s| !s.is_empty()))
        .unwrap_or_default()
        .into_bytes()
}

/// Configuration inputs for [`PolicyRuntime::build`].
#[derive(Clone)]
pub struct PolicyRuntimeConfig {
    pub app_dsn: String,
    pub app_pool_size: usize,
    pub worker_dsn: String,
    pub worker_pool_size: usize,
    pub direct_dsn: Option<String>,
    pub encryption_key: Option<String>,
    pub audit_hmac_key: Option<String>,
    pub effect_concurrency: Option<usize>,
    pub issuer: String,
    pub attachment_secret: Vec<u8>,
    pub attachment_previous_secret: Option<Vec<u8>>,
    pub device_hmac_key: Vec<u8>,
    pub crypto_profile: CryptoProfile,
    pub geo: Option<Arc<CountryDb>>,
    pub auth_chain: Option<Arc<Chain>>,
    pub manage_auth_chain: bool,
    pub kerberos: Option<Arc<dyn KerberosValidator>>,
    pub threat: Option<Arc<dyn ThreatAdapter>>,
    pub edge_limiter: Option<Arc<dyn EdgeLimiter>>,
    pub guest_allowlist: Option<Arc<dyn GuestAllowlist>>,
}

impl PolicyRuntimeConfig {
    pub fn new(
        app_dsn: impl Into<String>,
        worker_dsn: impl Into<String>,
        issuer: impl Into<String>,
    ) -> Self {
        Self {
            app_dsn: app_dsn.into(),
            app_pool_size: 8,
            worker_dsn: worker_dsn.into(),
            worker_pool_size: 4,
            direct_dsn: None,
            encryption_key: None,
            audit_hmac_key: None,
            effect_concurrency: None,
            issuer: issuer.into(),
            attachment_secret: Vec::new(),
            attachment_previous_secret: None,
            device_hmac_key: Vec::new(),
            crypto_profile: CryptoProfile::Standard,
            geo: None,
            auth_chain: None,
            manage_auth_chain: false,
            kerberos: None,
            threat: None,
            edge_limiter: None,
            guest_allowlist: None,
        }
    }

    pub fn with_direct_dsn(mut self, direct_dsn: impl Into<String>) -> Self {
        let dsn = direct_dsn.into();
        self.direct_dsn = (!dsn.trim().is_empty()).then_some(dsn);
        self
    }

    pub fn with_audit_keys(
        mut self,
        encryption_key: impl Into<String>,
        audit_hmac_key: impl Into<String>,
    ) -> Self {
        self.encryption_key = Some(encryption_key.into());
        self.audit_hmac_key = Some(audit_hmac_key.into());
        self
    }

    pub fn with_pool_sizes(mut self, app_size: usize, worker_size: usize) -> Self {
        self.app_pool_size = app_size.max(1);
        self.worker_pool_size = worker_size.max(1);
        self
    }

    pub fn with_effect_concurrency(mut self, max_concurrent: usize) -> Self {
        self.effect_concurrency = Some(max_concurrent.max(1));
        self
    }

    pub fn with_attachment_secrets(mut self, current: Vec<u8>, previous: Option<Vec<u8>>) -> Self {
        self.attachment_secret = current;
        self.attachment_previous_secret = previous;
        self
    }

    pub fn with_attachment_secrets_from_env(mut self) -> Self {
        let (current, previous) = attachment_secrets_from_env();
        self.attachment_secret = current;
        self.attachment_previous_secret = previous;
        self
    }

    pub fn with_device_secret(mut self, master: Vec<u8>, profile: CryptoProfile) -> Self {
        self.device_hmac_key = master;
        self.crypto_profile = profile;
        self
    }

    pub fn with_device_secret_from_env(mut self, profile: CryptoProfile) -> Self {
        self.device_hmac_key = device_hmac_key_from_env();
        self.crypto_profile = profile;
        self
    }

    pub fn with_geo(mut self, geo: Arc<CountryDb>) -> Self {
        self.geo = Some(geo);
        self
    }

    pub fn with_auth_chain(mut self, chain: Arc<Chain>) -> Self {
        self.auth_chain = Some(chain);
        self
    }

    pub fn with_managed_auth_chain(mut self, manage: bool) -> Self {
        self.manage_auth_chain = manage;
        self
    }

    pub fn with_kerberos(mut self, validator: Arc<dyn KerberosValidator>) -> Self {
        self.kerberos = Some(validator);
        self
    }

    pub fn with_threat(mut self, threat: Arc<dyn ThreatAdapter>) -> Self {
        self.threat = Some(threat);
        self
    }

    pub fn with_edge_limiter(mut self, limiter: Arc<dyn EdgeLimiter>) -> Self {
        self.edge_limiter = Some(limiter);
        self
    }

    pub fn with_guest_allowlist(mut self, allowlist: Arc<dyn GuestAllowlist>) -> Self {
        self.guest_allowlist = Some(allowlist);
        self
    }
}

/// Composed policy, pre-auth, denylist, device-cache, and capability-transaction
/// runtime backed strictly by `AppPool` and `AdminWorkerPool`.
pub struct PolicyRuntime<K: KeySource + 'static> {
    app_pool: AppPool,
    admin_pool: AdminWorkerPool,
    groups: Arc<GroupResolver>,
    tx_factory: TxFactory,
    denylist: Arc<SessionDenylist>,
    device_cache: Arc<DeviceCache>,
    engine: Arc<Engine>,
    auth_chain: Option<Arc<Chain>>,
    policy_gate: Arc<PolicyGate<K>>,
    listen_hub: Option<ListenHub>,
    tasks: Vec<JoinHandle<()>>,
}

impl<K: KeySource + 'static> PolicyRuntime<K> {
    /// Build and wire `AppPool`, `AdminWorkerPool`, `GroupResolver`, `SessionDenylist`,
    /// `DeviceCache`, `Engine`, `TxFactory`, and `PolicyGate<K>`.
    pub async fn build(
        config: PolicyRuntimeConfig,
        keys: Arc<K>,
        existing_hub: Option<ListenHub>,
        stop: watch::Receiver<bool>,
    ) -> Result<Self, String> {
        let mut app_pool = AppPool::from_dsn(&config.app_dsn, config.app_pool_size.max(1))
            .map_err(|e| format!("open AppPool: {e}"))?;
        let mut admin_pool =
            AdminWorkerPool::from_dsn(&config.worker_dsn, config.worker_pool_size.max(1))
                .map_err(|e| format!("open AdminWorkerPool: {e}"))?;

        if let (Some(enc), Some(hmac)) = (&config.encryption_key, &config.audit_hmac_key) {
            app_pool = app_pool.with_audit_keys(enc.clone(), hmac.clone());
            admin_pool = admin_pool.with_audit_keys(enc.clone(), hmac.clone());
        }
        if let Some(limit) = config.effect_concurrency {
            app_pool = app_pool.with_effect_concurrency(limit);
        }

        Self::build_with_pools(config, app_pool, admin_pool, keys, existing_hub, stop).await
    }

    /// Build [`PolicyRuntime`] reusing caller-supplied `AppPool` and `AdminWorkerPool`
    /// instances instead of opening duplicate connection pools.
    pub async fn build_with_pools(
        config: PolicyRuntimeConfig,
        app_pool: AppPool,
        admin_pool: AdminWorkerPool,
        keys: Arc<K>,
        existing_hub: Option<ListenHub>,
        stop: watch::Receiver<bool>,
    ) -> Result<Self, String> {
        let groups = Arc::new(GroupResolver::new(app_pool.clone()));
        let listen_hub = match existing_hub {
            Some(hub) => Some(hub),
            None => match config.direct_dsn.as_deref() {
                Some(dsn) => Some(
                    ListenHub::spawn_with_watch(dsn, stop.clone())
                        .map_err(|e| format!("spawn ListenHub: {e}"))?,
                ),
                None => None,
            },
        };

        let tx_factory =
            TxFactory::with_admin_pool(app_pool.clone(), admin_pool.clone(), groups.clone());
        let engine = Arc::new(Engine::with_group_resolver(
            app_pool.clone(),
            groups.clone(),
        ));
        engine.initialize().await;

        let denylist = Arc::new(SessionDenylist::new(admin_pool.clone()));
        if let Err(error) = denylist.refresh_once().await {
            eprintln!("policy runtime: initial session denylist refresh failed: {error}");
        }
        let device_cache = Arc::new(DeviceCache::default());

        let auth_chain = match config.auth_chain {
            Some(c) => Some(c),
            None if config.manage_auth_chain => {
                let c = Arc::new(Chain::default());
                if let Err(error) = c.reload(&app_pool).await {
                    eprintln!("policy runtime: initial auth chain reload failed: {error}");
                }
                Some(c)
            }
            None => None,
        };

        let mut tasks = Vec::new();
        if let Some(hub) = &listen_hub {
            let group_task = groups
                .clone()
                .subscribe_listen_hub(hub, stop.clone())
                .await
                .map_err(|e| format!("subscribe GroupResolver to ListenHub: {e}"))?;
            tasks.push(group_task);

            let ca_sub = hub
                .subscribe("conditional_access")
                .await
                .map_err(|e| format!("subscribe conditional_access to ListenHub: {e}"))?;
            tasks.push(spawn_ca_watcher(engine.clone(), ca_sub, stop.clone()));

            let dev_sub = hub
                .subscribe("device_policy")
                .await
                .map_err(|e| format!("subscribe device_policy to ListenHub: {e}"))?;
            tasks.push(spawn_device_watcher(
                device_cache.clone(),
                dev_sub,
                stop.clone(),
            ));

            let dl = denylist.clone();
            let dl_hub = hub.clone();
            let dl_stop = stop.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(error) = dl.run_with_hub(dl_hub, stopped(dl_stop)).await {
                    eprintln!("policy runtime: session denylist hub stopped: {error}");
                }
            }));

            if let Some(chain) = auth_chain.as_ref().filter(|_| config.manage_auth_chain) {
                let c = chain.clone();
                let pool = app_pool.clone();
                let c_hub = hub.clone();
                let c_stop = stop.clone();
                let (oneshot_tx, oneshot_rx) = tokio::sync::oneshot::channel();
                tasks.push(tokio::spawn(async move {
                    let _ = tokio::spawn(async move {
                        stopped(c_stop).await;
                        let _ = oneshot_tx.send(());
                    });
                    c.listen_with_hub(pool, c_hub, oneshot_rx).await;
                }));
            }
        } else if let Some(direct) = config.direct_dsn.clone() {
            let dl = denylist.clone();
            let dl_stop = stop.clone();
            let dl_direct = direct.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(error) = dl.run(dl_direct, stopped(dl_stop)).await {
                    eprintln!("policy runtime: session denylist listener stopped: {error}");
                }
            }));

            let eng = engine.clone();
            let eng_stop = stop.clone();
            tasks.push(tokio::spawn(async move {
                run_ca_direct_listener(eng, direct, eng_stop).await;
            }));
        }

        let mut secrets = Vec::new();
        if !config.attachment_secret.is_empty() {
            secrets.push(config.attachment_secret);
        }
        if let Some(prev) = config.attachment_previous_secret {
            if !prev.is_empty() {
                secrets.push(prev);
            }
        }

        let mut gate = PolicyGate::from_tx_factory(tx_factory.clone(), keys, config.issuer)
            .with_engine(engine.clone())
            .with_denylist(denylist.clone())
            .with_device_revocation(
                device_cache
                    .clone()
                    .into_revocation_view(app_pool.clone(), Some(admin_pool.clone())),
            )
            .with_attachment_secrets(secrets);

        if !config.device_hmac_key.is_empty() {
            let resolver = DeviceResolver::new(
                app_pool.clone(),
                config.device_hmac_key,
                config.crypto_profile,
            )
            .with_worker(admin_pool.clone());
            gate = gate.with_device_resolver(Arc::new(resolver));
        }
        if let Some(geo) = config.geo {
            gate = gate.with_geo(geo);
        }
        if let Some(chain) = auth_chain.clone() {
            gate = gate.with_auth_chain(chain);
        }
        if let Some(kerberos) = config.kerberos {
            gate = gate.with_kerberos(kerberos);
        }
        if let Some(threat) = config.threat {
            gate = gate.with_threat(threat);
        }
        if let Some(limiter) = config.edge_limiter {
            gate = gate.with_edge_limiter(limiter);
        }
        if let Some(allowlist) = config.guest_allowlist {
            gate = gate.with_guest_allowlist(allowlist);
        }

        Ok(Self {
            app_pool,
            admin_pool,
            groups,
            tx_factory,
            denylist,
            device_cache,
            engine,
            auth_chain,
            policy_gate: Arc::new(gate),
            listen_hub,
            tasks,
        })
    }

    pub fn app_pool(&self) -> &AppPool {
        &self.app_pool
    }

    pub fn admin_pool(&self) -> &AdminWorkerPool {
        &self.admin_pool
    }

    pub fn group_resolver(&self) -> &Arc<GroupResolver> {
        &self.groups
    }

    pub fn tx_factory(&self) -> &TxFactory {
        &self.tx_factory
    }

    pub fn denylist(&self) -> &Arc<SessionDenylist> {
        &self.denylist
    }

    pub fn device_cache(&self) -> &Arc<DeviceCache> {
        &self.device_cache
    }

    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    pub fn auth_chain(&self) -> Option<&Arc<Chain>> {
        self.auth_chain.as_ref()
    }

    pub fn policy_gate(&self) -> &Arc<PolicyGate<K>> {
        &self.policy_gate
    }

    /// Subscribe this runtime's [`GroupResolver`] to an externally owned [`ListenHub`]
    /// (for callers like `setjoin-auth` whose HTTP server attaches the shared hub
    /// after [`AuthServer::load_shared`]).
    pub async fn subscribe_group_resolver_to_hub(
        &self,
        hub: &ListenHub,
        stop: watch::Receiver<bool>,
    ) -> Result<JoinHandle<()>, String> {
        self.groups
            .clone()
            .subscribe_listen_hub(hub, stop)
            .await
            .map_err(|e| format!("subscribe GroupResolver to ListenHub: {e}"))
    }

    pub fn listen_hub(&self) -> Option<&ListenHub> {
        self.listen_hub.as_ref()
    }

    /// Tear down all background listener tasks cleanly.
    pub async fn shutdown(mut self) {
        for handle in self.tasks.drain(..) {
            handle.abort();
            let _ = handle.await;
        }
    }
}

/// Run a 1-RTT `BEGIN READ ONLY` pre-authentication / org-policy query via
/// `AdminWorkerPool::run_pre_auth_read_pipelined` (`DB_WORKER_DSN` / `setjoin_worker`).
pub async fn pre_auth_read(
    pool: Option<&AdminWorkerPool>,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    let admin_pool = pool.ok_or_else(|| setjoin_pg::StatementFailure {
        sqlstate: None,
        message: "AdminWorkerPool unavailable".into(),
        hint: None,
    })?;
    admin_pool.run_pre_auth_read_pipelined(sql, params).await
}

async fn stopped(mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        if stop.changed().await.is_err() {
            return;
        }
    }
}

fn spawn_ca_watcher(
    engine: Arc<Engine>,
    mut sub: setjoin_pg::ListenSubscription,
    stop: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stopped(stop.clone()) => return,
                event = sub.recv() => {
                    if event.is_none() {
                        return;
                    }
                    engine.invalidate().await;
                }
            }
        }
    })
}

fn spawn_device_watcher(
    device_cache: Arc<DeviceCache>,
    mut sub: setjoin_pg::ListenSubscription,
    stop: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stopped(stop.clone()) => return,
                event = sub.recv() => {
                    if event.is_none() {
                        return;
                    }
                    device_cache.invalidate().await;
                }
            }
        }
    })
}

async fn run_ca_direct_listener(engine: Arc<Engine>, direct: String, stop: watch::Receiver<bool>) {
    if direct.is_empty() {
        stopped(stop).await;
        return;
    }
    loop {
        let connected = tokio::select! {
            _ = stopped(stop.clone()) => return,
            res = tokio::time::timeout(
                Duration::from_secs(5),
                DirectListener::connect(&direct, "conditional_access"),
            ) => res.ok().and_then(Result::ok),
        };
        if let Some(mut listener) = connected {
            engine.invalidate().await;
            loop {
                tokio::select! {
                    _ = stopped(stop.clone()) => return,
                    message = listener.recv() => {
                        if message.is_none() {
                            break;
                        }
                        engine.invalidate().await;
                    }
                }
            }
        }
        tokio::select! {
            _ = stopped(stop.clone()) => return,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}
