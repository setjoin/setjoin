//! Isolated owner-only Exchange trial host, port-independent exclusive lock,
//! subscribe-first 9-channel revocation watcher, and non-network control handle (P07).
//!
//! No public HTTP route can construct or control `TrialControlHandle`.
//! The trial shares the single isolated HTTPS listener with Core while keeping
//! its own bounded audit-keyed `setjoin_app` pool, `GroupResolver`, and
//! `PolicyGate` physically distinct from Core.
#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use setjoin_authz::auth_authority::AuthFuture;
use setjoin_authz::groups::GroupResolver;
use setjoin_authz::principals::TxFactory;
use setjoin_http_adapters::http_gate::HttpPolicyGate;
use setjoin_pg::listen_hub::{ListenEvent, ListenHub, ListenSubscription};
use setjoin_pg::AppPool;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::exchange_backend::{
    IsolatedTrialRuntime, ProductionExchangeBackend, TrialResourceBinding,
};
use crate::exchange_mapi_session::{
    AllowedIdentity, FixtureSpec, IsolatedMapiExecutor, MapiSessionStore, SystemSessionClock,
    TrialGateCore, TrialLifecycleState,
};
use crate::exchange_protocols::BoundProvider;

/// Default maximum time to wait for in-flight isolated operations during `Draining`.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Fixed global revocation channels subscribed before entering `Probing`.
pub const GLOBAL_REVOCATION_CHANNELS: [&str; 8] = [
    "session_revoke",
    "conditional_access",
    "device_policy",
    "group_membership_changed",
    "mailbox_lifecycle",
    "config_changed",
    "identity_link",
    "exchange_authority_changed",
];

/// Returns all 9 required revocation channels for `tenant_id`.
pub fn revocation_channels(tenant_id: i64) -> Result<[String; 9], String> {
    if tenant_id <= 0 {
        return Err("isolated trial requires positive tenant_id".into());
    }
    Ok([
        GLOBAL_REVOCATION_CHANNELS[0].to_owned(),
        GLOBAL_REVOCATION_CHANNELS[1].to_owned(),
        GLOBAL_REVOCATION_CHANNELS[2].to_owned(),
        GLOBAL_REVOCATION_CHANNELS[3].to_owned(),
        GLOBAL_REVOCATION_CHANNELS[4].to_owned(),
        format!("exchange:{tenant_id}"),
        GLOBAL_REVOCATION_CHANNELS[5].to_owned(),
        GLOBAL_REVOCATION_CHANNELS[6].to_owned(),
        GLOBAL_REVOCATION_CHANNELS[7].to_owned(),
    ])
}

/// Port-independent exclusive `flock` guard held for the lifetime of the trial host.
/// Never released, transferred, or unlinked while running.
pub struct TrialHostLock {
    _file: File,
    path: PathBuf,
    trial_id: String,
}

impl TrialHostLock {
    /// Acquires an exclusive non-blocking lock keyed solely by `trial_id` (not port).
    pub fn acquire(lock_dir: &Path, trial_id: &str) -> Result<Self, String> {
        if trial_id.is_empty()
            || trial_id.len() > 64
            || !trial_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid trial_id for exclusive lock".into());
        }
        std::fs::create_dir_all(lock_dir)
            .map_err(|e| format!("failed to create trial lock directory: {e}"))?;
        let path = lock_dir.join(format!("exchange-trial-{trial_id}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("failed to open trial lock file: {e}"))?;
        file.try_lock()
            .map_err(|e| format!("trial host lock already held for {trial_id}: {e}"))?;
        Ok(Self {
            _file: file,
            path,
            trial_id: trial_id.to_owned(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn trial_id(&self) -> &str {
        &self.trial_id
    }
}

/// Explicit rejection helper enforcing that isolated trial mode cannot run
/// under a custom `BoundProvider::Service` injection.
pub(crate) fn refuse_service_provider_for_trial(provider: &BoundProvider) -> Result<(), String> {
    if matches!(provider, BoundProvider::Service(_)) {
        return Err("isolated trial refuses BoundProvider::Service; use Mailbox backend".into());
    }
    Ok(())
}

/// Validated startup configuration for `IsolatedTrialHost`.
pub struct TrialHostConfig {
    pub trial_id: String,
    pub lock_dir: PathBuf,
    pub tenant_id: i64,
    pub probe_allowed: AllowedIdentity,
    pub active_allowed: AllowedIdentity,
    pub fixture: FixtureSpec,
    pub drain_timeout: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArmingState {
    Unarmed,
    Arming,
    Armed,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HostState {
    arming: ArmingState,
    authority_lost: bool,
    drain_failed: bool,
    drain_deadline: Option<(u64, tokio::time::Instant)>,
    last_reason: Option<String>,
    probed_emsmdb_gen: Option<u64>,
    probed_nspi_gen: Option<u64>,
}

/// Provenance-stamped isolated trial runtime host owning exclusive lock,
/// dedicated pool/resolver/gate, 9-channel revocation watcher, and gate core.
///
/// Lock ordering invariant: whenever both `self.state` and
/// `self.runtime.store.gate()` are acquired, `self.state` MUST be locked first.
pub struct IsolatedTrialHost {
    _lock: TrialHostLock,
    trial_id: String,
    tenant_id: i64,
    drain_timeout: Duration,
    core_pool: AppPool,
    trial_pool: AppPool,
    trial_resolver: Arc<GroupResolver>,
    runtime: Arc<IsolatedTrialRuntime>,
    state: Mutex<HostState>,
    watch_cancel: CancellationToken,
    watcher_barrier: Mutex<Option<mpsc::Sender<oneshot::Sender<()>>>>,
    watcher_task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl IsolatedTrialHost {
    /// Prepares a fresh isolated trial host starting strictly in `Off`.
    /// Verifies exclusive port-independent lock, tenant alignment, distinct
    /// audit-keyed pool, distinct `GroupResolver`, and constructs the trial
    /// `HttpPolicyGate` from the host's own isolated `TxFactory`.
    pub fn prepare<G>(
        config: TrialHostConfig,
        core_pool: &AppPool,
        trial_pool: AppPool,
        build_gate: G,
        executor: Arc<dyn IsolatedMapiExecutor>,
        #[cfg(feature = "route-tests")] pg17_backed: bool,
    ) -> Result<(Arc<Self>, TrialControlHandle), String>
    where
        G: FnOnce(TxFactory) -> Arc<dyn HttpPolicyGate>,
    {
        if config.tenant_id <= 0 {
            return Err("isolated trial requires positive tenant_id".into());
        }
        if config.probe_allowed.tenant_id != config.tenant_id
            || config.active_allowed.tenant_id != config.tenant_id
        {
            return Err("probe and active allowed identities must match trial tenant_id".into());
        }
        if config.drain_timeout.is_zero() {
            return Err("isolated trial requires non-zero drain_timeout".into());
        }
        config.fixture.validate().map_err(str::to_owned)?;
        if !trial_pool.has_audit_keys() {
            return Err("isolated trial requires audit-keyed AppPool".into());
        }
        if trial_pool.shares_pool(core_pool) {
            return Err("isolated trial AppPool must be distinct from Core AppPool".into());
        }
        let lock = TrialHostLock::acquire(&config.lock_dir, &config.trial_id)?;
        let trial_resolver = Arc::new(GroupResolver::new(trial_pool.clone()));
        let trial_factory =
            TxFactory::with_group_resolver(trial_pool.clone(), trial_resolver.clone());
        let trial_gate = build_gate(trial_factory.clone());
        let resources = TrialResourceBinding::new(
            &trial_factory,
            trial_gate,
            config.probe_allowed,
            config.active_allowed,
            config.fixture,
            config.trial_id.clone(),
        )?;
        let gate_core = Arc::new(Mutex::new(TrialGateCore::new(
            TrialLifecycleState::Off { generation: 1 },
            1,
        )));
        let store = MapiSessionStore::new(gate_core, Arc::new(SystemSessionClock))?;
        let runtime = Arc::new(IsolatedTrialRuntime::new(
            resources,
            store,
            executor,
            #[cfg(feature = "route-tests")]
            pg17_backed,
        )?);
        let host = Arc::new(Self {
            _lock: lock,
            trial_id: config.trial_id,
            tenant_id: config.tenant_id,
            drain_timeout: config.drain_timeout,
            core_pool: core_pool.clone(),
            trial_pool,
            trial_resolver,
            runtime,
            state: Mutex::new(HostState {
                arming: ArmingState::Unarmed,
                authority_lost: false,
                drain_failed: false,
                drain_deadline: None,
                last_reason: None,
                probed_emsmdb_gen: None,
                probed_nspi_gen: None,
            }),
            watch_cancel: CancellationToken::new(),
            watcher_barrier: Mutex::new(None),
            watcher_task: tokio::sync::Mutex::new(None),
        });
        let handle = TrialControlHandle {
            host: host.clone(),
            armed_drop: true,
        };
        Ok((host, handle))
    }

    /// Single authoritative boot identity shared with `MapiSessionStore`.
    pub fn boot_id(&self) -> [u8; 16] {
        self.runtime.store.boot_id()
    }

    pub fn trial_id(&self) -> &str {
        &self.trial_id
    }

    pub fn runtime(&self) -> &Arc<IsolatedTrialRuntime> {
        &self.runtime
    }

    pub fn trial_pool(&self) -> &AppPool {
        &self.trial_pool
    }

    pub fn trial_resolver(&self) -> &Arc<GroupResolver> {
        &self.trial_resolver
    }

    pub fn is_pool_isolated(&self) -> bool {
        !self.trial_pool.shares_pool(&self.core_pool) && self.trial_pool.has_audit_keys()
    }

    pub fn attach_to_backend(
        &self,
        backend: ProductionExchangeBackend,
    ) -> Result<ProductionExchangeBackend, String> {
        backend.with_isolated_trial(self.runtime.clone())
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, HostState>, String> {
        self.state
            .lock()
            .map_err(|_| "trial host state lock poisoned".to_owned())
    }

    fn lock_gate(&self) -> Result<std::sync::MutexGuard<'_, TrialGateCore>, String> {
        self.runtime
            .store
            .gate()
            .lock()
            .map_err(|_| "trial gate lock poisoned".to_owned())
    }

    pub fn lifecycle(&self) -> Result<TrialLifecycleState, String> {
        Ok(self.lock_gate()?.lifecycle())
    }

    pub fn authority_generation(&self) -> Result<u64, String> {
        Ok(self.lock_gate()?.authority_generation())
    }

    pub fn authority_lost(&self) -> bool {
        self.state.lock().map(|s| s.authority_lost).unwrap_or(true)
    }

    pub fn drain_failed(&self) -> bool {
        self.state.lock().map(|s| s.drain_failed).unwrap_or(true)
    }

    pub fn last_reason(&self) -> Option<String> {
        self.state.lock().ok().and_then(|s| s.last_reason.clone())
    }

    /// Subscribe-first single-owner arming of all 9 revocation channels on `ListenHub`.
    /// Waits for all 9 workers to become ready before running `snapshot_check`,
    /// runs a biased per-worker barrier draining every pending subscription event
    /// before publishing `Armed`, and uses a `Weak` reference so `Drop` never
    /// leaks the exclusive lock.
    pub async fn arm_revocation_watcher<F>(
        self: &Arc<Self>,
        hub: &ListenHub,
        snapshot_check: F,
    ) -> Result<(), String>
    where
        F: FnOnce() -> AuthFuture<'static, Result<(), String>>,
    {
        {
            let mut st = self.lock_state()?;
            if st.authority_lost || st.drain_failed || self.watch_cancel.is_cancelled() {
                return Err(
                    "isolated trial cannot arm after authority loss, shutdown, or drain failure"
                        .into(),
                );
            }
            if st.arming != ArmingState::Unarmed {
                return Err("revocation watcher already arming, armed, or failed".into());
            }
            st.arming = ArmingState::Arming;
        }
        let fail_arm = |host: &Arc<Self>, reason: &str| {
            host.trigger_draining_with_arming(reason, true, Some(ArmingState::Failed));
        };
        if let Err(e) = hub.wait_connected().await {
            fail_arm(self, "listen_hub_unavailable_before_subscribe");
            return Err(format!("ListenHub unavailable before subscribe: {e}"));
        }
        let epoch_rx = hub.connection_epochs();
        let Some(epoch_before) = *epoch_rx.borrow() else {
            fail_arm(self, "listen_epoch_missing");
            return Err("ListenHub connection epoch missing".into());
        };
        let names = match revocation_channels(self.tenant_id) {
            Ok(names) => names,
            Err(e) => {
                fail_arm(self, "invalid_revocation_channels");
                return Err(e);
            }
        };
        let mut subs = Vec::with_capacity(names.len());
        for name in &names {
            match hub.subscribe_with_capacity(name.clone(), 64).await {
                Ok(sub) => subs.push((name.clone(), sub)),
                Err(e) => {
                    fail_arm(self, "listen_subscribe_failed");
                    return Err(format!("failed to subscribe to {name}: {e}"));
                }
            }
        }
        // Acquire watcher_task BEFORE eligibility check and supervisor spawn so
        // shutdown() and arm_revocation_watcher() are strictly serialized through
        // supervisor creation and termination.
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
        let (ping_tx, ping_rx) = mpsc::channel::<oneshot::Sender<()>>(4);
        {
            let mut slot = self.watcher_task.lock().await;
            let aborted = self.watch_cancel.is_cancelled()
                || self
                    .state
                    .lock()
                    .map(|st| {
                        st.authority_lost || st.drain_failed || st.arming != ArmingState::Arming
                    })
                    .unwrap_or(true);
            if aborted {
                self.watch_cancel.cancel();
                return Err("trial host shut down while installing revocation watcher".into());
            }
            let weak_host = Arc::downgrade(self);
            let cancel = self.watch_cancel.clone();
            let task = tokio::spawn(async move {
                supervise_revocation(
                    weak_host,
                    subs,
                    epoch_rx,
                    epoch_before,
                    ready_tx,
                    ping_rx,
                    cancel,
                )
                .await;
            });
            if let Ok(mut bslot) = self.watcher_barrier.lock() {
                *bslot = Some(ping_tx.clone());
            }
            *slot = Some(task);
        }
        // Wait until all 9 channel workers have started before running snapshot_check().
        match ready_rx.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                fail_arm(self, "listen_workers_failed_to_start");
                self.shutdown().await;
                return Err(e);
            }
            Err(_) => {
                fail_arm(self, "listen_workers_dropped_before_ready");
                self.shutdown().await;
                return Err("revocation workers exited before signaling readiness".into());
            }
        }
        // Authoritative snapshot runs while all 9 workers are actively monitoring.
        if let Err(e) = snapshot_check().await {
            fail_arm(self, "startup_snapshot_failed");
            self.shutdown().await;
            return Err(e);
        }
        // Per-worker barrier drains every pending subscription event before Armed.
        let (ack_tx, ack_rx) = oneshot::channel();
        if ping_tx.send(ack_tx).await.is_err() || ack_rx.await.is_err() {
            fail_arm(self, "listen_event_during_startup_snapshot");
            self.shutdown().await;
            let detail = self
                .last_reason()
                .unwrap_or_else(|| "listen_event_during_startup_snapshot".into());
            return Err(format!(
                "revocation watcher aborted during startup snapshot: {detail}"
            ));
        }
        let cur_epoch = *hub.connection_epochs().borrow();
        if cur_epoch != Some(epoch_before) {
            fail_arm(self, "listen_epoch_changed_during_snapshot");
            self.shutdown().await;
            return Err("ListenHub epoch changed during startup snapshot".into());
        }
        let failed = {
            let mut st = self.lock_state()?;
            if st.authority_lost || st.drain_failed || st.arming != ArmingState::Arming {
                true
            } else {
                st.arming = ArmingState::Armed;
                false
            }
        };
        if failed {
            self.shutdown().await;
            let detail = self
                .last_reason()
                .unwrap_or_else(|| "authority_lost_during_snapshot".into());
            return Err(format!(
                "authority lost or watcher failed during startup snapshot: {detail}"
            ));
        }
        Ok(())
    }

    /// Terminal shutdown: atomically closes admission (marking `Failed`,
    /// latching `authority_lost`, and transitioning any live generation to
    /// `Draining`) before cancelling and awaiting the supervisor and workers.
    /// Holds `watcher_task` across the join so concurrent callers return only
    /// after supervisor termination.
    pub async fn shutdown(&self) {
        self.trigger_draining_with_arming("host_shutdown", true, Some(ArmingState::Failed));
        let mut slot = self.watcher_task.lock().await;
        self.watch_cancel.cancel();
        if let Ok(mut bslot) = self.watcher_barrier.lock() {
            bslot.take();
        }
        if let Some(h) = slot.as_mut() {
            let _ = h.await;
            slot.take();
        }
    }

    /// Immediately transitions the trial to `Draining`, bumps `authority_generation`,
    /// evicts idle contexts, marks in-flight operations evicted, and latches
    /// `authority_lost` atomically under `(state, gate)` lock order.
    pub fn trigger_draining(&self, reason: &str) {
        self.trigger_draining_with_arming(reason, true, None);
    }

    fn trigger_draining_inner(&self, reason: &str, lose_authority: bool) {
        self.trigger_draining_with_arming(reason, lose_authority, None);
    }

    fn trigger_draining_with_arming(
        &self,
        reason: &str,
        lose_authority: bool,
        new_arming: Option<ArmingState>,
    ) {
        let mut st = match self.state.lock() {
            Ok(st) => st,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(a) = new_arming {
            st.arming = a;
        }
        if lose_authority {
            st.authority_lost = true;
            if st.arming == ArmingState::Arming {
                st.arming = ArmingState::Failed;
            }
        }
        let preserve_reason = st.authority_lost
            && st.last_reason.is_some()
            && matches!(
                reason,
                "host_shutdown" | "listen_event_during_startup_snapshot"
            );
        if !preserve_reason {
            st.last_reason = Some(reason.to_owned());
        }
        st.probed_emsmdb_gen = None;
        st.probed_nspi_gen = None;
        let mut g = match self.runtime.store.gate().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let _ = g.bump_authority_generation();
        let cur = g.lifecycle();
        if matches!(
            cur,
            TrialLifecycleState::Probing { .. } | TrialLifecycleState::Active { .. }
        ) {
            let next_gen = cur.generation().saturating_add(1);
            let _ = g.transition(TrialLifecycleState::Draining {
                generation: next_gen,
            });
            st.drain_deadline = Some((next_gen, tokio::time::Instant::now() + self.drain_timeout));
        }
    }

    fn is_valid_revocation_payload(channel: &str, payload: &str) -> bool {
        if payload.is_empty() || payload.len() > 16 * 1024 {
            return false;
        }
        if channel == "exchange_authority_changed" {
            return serde_json::from_str::<serde_json::Value>(payload)
                .ok()
                .and_then(|v| {
                    let obj = v.as_object()?;
                    obj.get("table")?.as_str()?;
                    obj.get("op")?.as_str()?;
                    Some(())
                })
                .is_some();
        }
        serde_json::from_str::<serde_json::Value>(payload).is_ok()
    }
}

impl Drop for IsolatedTrialHost {
    fn drop(&mut self) {
        self.trigger_draining_with_arming("host_dropped", true, Some(ArmingState::Failed));
        self.watch_cancel.cancel();
        if let Ok(mut slot) = self.watcher_barrier.lock() {
            slot.take();
        }
        if let Ok(mut slot) = self.watcher_task.try_lock() {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        }
    }
}

struct UnexpectedExitGuard {
    host: Weak<IsolatedTrialHost>,
    cancel: CancellationToken,
    reason: &'static str,
    disarmed: bool,
}

impl Drop for UnexpectedExitGuard {
    fn drop(&mut self) {
        if !self.disarmed && !self.cancel.is_cancelled() {
            if let Some(host) = self.host.upgrade() {
                host.trial_resolver.invalidate_all();
                host.trigger_draining(self.reason);
            }
        }
    }
}

fn handle_supervisor_event(weak_host: &Weak<IsolatedTrialHost>, ev: Option<(String, ListenEvent)>) {
    let Some(host) = weak_host.upgrade() else {
        return;
    };
    match ev {
        None => {
            host.trial_resolver.invalidate_all();
            host.trigger_draining("listen_hub_channel_closed");
        }
        Some((ch, ListenEvent::ResyncRequired { .. })) => {
            host.trial_resolver.invalidate_all();
            host.trigger_draining(&format!("listen_resync_required:{ch}"));
        }
        Some((ch, ListenEvent::Notification(notif))) => {
            if ch == "group_membership_changed" {
                host.trial_resolver.on_notification(&notif.payload);
            }
            if !IsolatedTrialHost::is_valid_revocation_payload(&ch, &notif.payload) {
                host.trial_resolver.invalidate_all();
                host.trigger_draining(&format!("malformed_revocation_payload:{ch}"));
            } else {
                host.trigger_draining(&format!("revocation_notify:{ch}"));
            }
        }
    }
}

trait RevocationSub: Send + 'static {
    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Option<ListenEvent>> + Send + '_>>;
    fn try_recv(&mut self) -> Result<ListenEvent, mpsc::error::TryRecvError>;
}

impl RevocationSub for ListenSubscription {
    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Option<ListenEvent>> + Send + '_>> {
        Box::pin(ListenSubscription::recv(self))
    }

    fn try_recv(&mut self) -> Result<ListenEvent, mpsc::error::TryRecvError> {
        ListenSubscription::try_recv(self)
    }
}

async fn supervise_revocation<S: RevocationSub>(
    weak_host: Weak<IsolatedTrialHost>,
    subs: Vec<(String, S)>,
    mut epoch_rx: tokio::sync::watch::Receiver<Option<u64>>,
    initial_epoch: u64,
    ready_tx: oneshot::Sender<Result<(), String>>,
    mut ping_rx: mpsc::Receiver<oneshot::Sender<()>>,
    cancel: CancellationToken,
) {
    let mut guard = UnexpectedExitGuard {
        host: weak_host.clone(),
        cancel: cancel.clone(),
        reason: "revocation_supervisor_exited_unexpectedly",
        disarmed: false,
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, ListenEvent)>(32);
    let mut workers = Vec::with_capacity(subs.len());
    let mut worker_pings = Vec::with_capacity(subs.len());
    let mut worker_readies = Vec::with_capacity(subs.len());
    for (name, mut sub) in subs {
        let tx_ch = tx.clone();
        let cancel_ch = cancel.clone();
        let weak_ch = weak_host.clone();
        let (w_ready_tx, w_ready_rx) = oneshot::channel::<()>();
        let (wping_tx, mut wping_rx) = mpsc::channel::<oneshot::Sender<()>>(2);
        worker_readies.push(w_ready_rx);
        worker_pings.push(wping_tx);
        workers.push(tokio::spawn(async move {
            let mut wguard = UnexpectedExitGuard {
                host: weak_ch,
                cancel: cancel_ch.clone(),
                reason: "revocation_worker_exited_unexpectedly",
                disarmed: false,
            };
            let _ = w_ready_tx.send(());
            loop {
                tokio::select! {
                    biased;
                    _ = cancel_ch.cancelled() => {
                        wguard.disarmed = true;
                        break;
                    }
                    ev = sub.recv() => {
                        let Some(ev) = ev else {
                            let _ = tx_ch.try_send((name, ListenEvent::ResyncRequired { epoch: 0 }));
                            wguard.disarmed = true;
                            break;
                        };
                        if tx_ch.try_send((name.clone(), ev)).is_err() {
                            break;
                        }
                    }
                    wping = wping_rx.recv() => {
                        let Some(wack) = wping else {
                            continue;
                        };
                        // Perform a fresh nonblocking subscription drain after
                        // receiving the barrier ping so events queued between a
                        // Pending poll of sub.recv() and ping receipt are never
                        // skipped before acknowledging.
                        match sub.try_recv() {
                            Ok(ev) => {
                                if tx_ch.try_send((name.clone(), ev)).is_ok() {
                                    wguard.disarmed = true;
                                }
                                break;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => {
                                let _ = wack.send(());
                            }
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                let _ = tx_ch.try_send((
                                    name.clone(),
                                    ListenEvent::ResyncRequired { epoch: 0 },
                                ));
                                wguard.disarmed = true;
                                break;
                            }
                        }
                    }
                }
            }
        }));
    }
    drop(tx);
    for wr in worker_readies {
        if wr.await.is_err() {
            let _ = ready_tx.send(Err("revocation worker exited before ready".into()));
            cancel.cancel();
            for w in workers {
                let _ = w.await;
            }
            guard.disarmed = true;
            return;
        }
    }
    let _ = ready_tx.send(Ok(()));
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                guard.disarmed = true;
                break;
            }
            changed = epoch_rx.changed() => {
                if changed.is_err() || *epoch_rx.borrow() != Some(initial_epoch) {
                    if let Some(host) = weak_host.upgrade() {
                        host.trial_resolver.invalidate_all();
                        host.trigger_draining("listen_hub_disconnect_or_epoch_change");
                    }
                    guard.disarmed = true;
                    break;
                }
            }
            ev = rx.recv() => {
                handle_supervisor_event(&weak_host, ev);
                guard.disarmed = true;
                break;
            }
            ping = ping_rx.recv() => {
                let Some(ack) = ping else {
                    continue;
                };
                // Ask every worker to drain pending subscription events before acking.
                let mut barrier_failed = false;
                let mut acks = Vec::with_capacity(worker_pings.len());
                for wp in &worker_pings {
                    let (wtx, wrx) = oneshot::channel();
                    if wp.try_send(wtx).is_err() {
                        barrier_failed = true;
                        break;
                    }
                    acks.push(wrx);
                }
                if !barrier_failed {
                    for wrx in acks {
                        if wrx.await.is_err() {
                            barrier_failed = true;
                            break;
                        }
                    }
                }
                // After all workers drained, reject if any event arrived in aggregate rx.
                match rx.try_recv() {
                    Ok(ev) => {
                        handle_supervisor_event(&weak_host, Some(ev));
                        guard.disarmed = true;
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        handle_supervisor_event(&weak_host, None);
                        guard.disarmed = true;
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {}
                }
                if barrier_failed || *epoch_rx.borrow() != Some(initial_epoch) {
                    if let Some(host) = weak_host.upgrade() {
                        host.trial_resolver.invalidate_all();
                        host.trigger_draining("listen_hub_epoch_changed_before_barrier");
                    }
                    guard.disarmed = true;
                    break;
                }
                let _ = ack.send(());
            }
        }
    }
    cancel.cancel();
    for w in workers {
        let _ = w.await;
    }
}

/// Non-network owner control handle. Dropping it automatically transitions
/// any live `Probing` or `Active` trial into `Draining`.
pub struct TrialControlHandle {
    host: Arc<IsolatedTrialHost>,
    armed_drop: bool,
}

impl TrialControlHandle {
    /// Atomically transitions `Off -> Probing` under `(state, gate)` lock order
    /// only after watcher arming and clean authority state.
    pub fn begin_probing(&self) -> Result<u64, String> {
        let st = self.host.lock_state()?;
        if st.arming != ArmingState::Armed {
            return Err("cannot enter Probing before 9-channel watcher is armed".into());
        }
        if st.authority_lost || st.drain_failed {
            return Err("cannot re-enter Probing after authority loss or drain timeout".into());
        }
        let mut g = self.host.lock_gate()?;
        let cur = g.lifecycle();
        if !matches!(cur, TrialLifecycleState::Off { .. }) {
            return Err("begin_probing requires Off state".into());
        }
        let next_gen = cur.generation().saturating_add(1);
        g.transition(TrialLifecycleState::Probing {
            generation: next_gen,
        })
        .map_err(|e| format!("failed to enter Probing: {e:?}"))?;
        Ok(next_gen)
    }

    /// Atomically records a passed probe on the current `Probing` generation.
    pub fn record_probe_ok(&self, is_nspi: bool, generation: u64) -> Result<(), String> {
        let mut st = self.host.lock_state()?;
        let g = self.host.lock_gate()?;
        if g.lifecycle() != (TrialLifecycleState::Probing { generation }) {
            return Err("probe generation does not match active Probing state".into());
        }
        if st.authority_lost || st.drain_failed {
            return Err("authority lost during probing".into());
        }
        if is_nspi {
            st.probed_nspi_gen = Some(generation);
        } else {
            st.probed_emsmdb_gen = Some(generation);
        }
        Ok(())
    }

    /// Atomically transitions `Probing -> Active` under `(state, gate)` lock order
    /// only after both EMSMDB and NSPI probes succeeded.
    pub fn activate(&self) -> Result<u64, String> {
        let st = self.host.lock_state()?;
        if st.arming != ArmingState::Armed {
            return Err("cannot activate without armed revocation watcher".into());
        }
        if st.authority_lost || st.drain_failed {
            return Err("cannot activate after authority loss or drain timeout".into());
        }
        let mut g = self.host.lock_gate()?;
        let TrialLifecycleState::Probing { generation } = g.lifecycle() else {
            return Err("activate requires Probing state".into());
        };
        if st.probed_emsmdb_gen != Some(generation) || st.probed_nspi_gen != Some(generation) {
            return Err("both EMSMDB and NSPI probes must pass before Active".into());
        }
        let next_gen = generation.saturating_add(1);
        g.transition(TrialLifecycleState::Active {
            generation: next_gen,
        })
        .map_err(|e| format!("failed to enter Active: {e:?}"))?;
        Ok(next_gen)
    }

    /// Initiates graceful `Draining` without latching `authority_lost`.
    pub fn begin_draining(&self, reason: &str) {
        self.host.trigger_draining_inner(reason, false);
    }

    /// Waits until the single persisted deadline for this draining generation.
    /// Enforces deadline BEFORE accepting `global_inflight_count() == 0`; once
    /// `drain_failed` is latched, all subsequent calls fail permanently.
    pub async fn finish_drain(&self) -> Result<u64, String> {
        loop {
            {
                let mut st = self.host.lock_state()?;
                if st.drain_failed {
                    return Err(
                        "drain previously timed out; trial remains permanently in failed Draining"
                            .into(),
                    );
                }
                let mut g = self.host.lock_gate()?;
                let TrialLifecycleState::Draining { generation } = g.lifecycle() else {
                    return Err("finish_drain requires Draining state".into());
                };
                let deadline = match st.drain_deadline {
                    Some((gen_id, dl)) if gen_id == generation => dl,
                    _ => {
                        let dl = tokio::time::Instant::now() + self.host.drain_timeout;
                        st.drain_deadline = Some((generation, dl));
                        dl
                    }
                };
                if tokio::time::Instant::now() >= deadline {
                    st.drain_failed = true;
                    st.last_reason = Some("drain_timeout_exceeded".into());
                    return Err("drain timed out; trial remains in failed Draining".into());
                }
                if g.global_inflight_count() == 0 {
                    let next_gen = generation.saturating_add(1);
                    g.transition(TrialLifecycleState::Off {
                        generation: next_gen,
                    })
                    .map_err(|e| format!("failed to complete drain to Off: {e:?}"))?;
                    st.drain_deadline = None;
                    return Ok(next_gen);
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Disarms drop-triggered draining only after cleanly reaching `Off`.
    pub fn disarm_when_off(mut self) -> Result<(), String> {
        if !matches!(self.host.lifecycle()?, TrialLifecycleState::Off { .. }) {
            return Err("cannot disarm control handle while trial is not Off".into());
        }
        self.armed_drop = false;
        Ok(())
    }
}

impl Drop for TrialControlHandle {
    fn drop(&mut self) {
        if self.armed_drop {
            self.host
                .trigger_draining_inner("control_handle_dropped", false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mapi_session::{
        FreshnessError, FreshnessEvidence, IdentityBinding, SessionView, StagedOpOutcome,
        ValidatedIsolatedOp,
    };
    use setjoin_authz::policy_gate::{GateAdmission, ProtocolSurface};
    use setjoin_http_adapters::{Body, RequestContext};

    struct TestGate;
    impl HttpPolicyGate for TestGate {
        fn admit_http<'a>(
            &'a self,
            _request: &'a mut hyper::Request<Body>,
            _ctx: &'a RequestContext,
            _surface: ProtocolSurface,
            _require_bearer: bool,
        ) -> AuthFuture<'a, Result<Option<GateAdmission>, hyper::Response<Body>>> {
            Box::pin(async { Ok(None) })
        }

        fn check_optional_guest_belt<'a>(
            &'a self,
            _headers: &'a hyper::HeaderMap,
            _method: &'a str,
            _path: &'a str,
            _surface: ProtocolSurface,
            _identity: &'a setjoin_http_adapters::ClientIdentity,
        ) -> AuthFuture<'a, Option<hyper::Response<Body>>> {
            Box::pin(async { None })
        }
    }

    struct NoopExec;
    impl IsolatedMapiExecutor for NoopExec {
        fn execute<'a>(
            &'a self,
            _identity: &'a IdentityBinding,
            _fixture: &'a FixtureSpec,
            _view: &'a SessionView,
            _op: &'a ValidatedIsolatedOp,
        ) -> AuthFuture<'a, Result<StagedOpOutcome, crate::exchange_mapi_session::ExecutorError>>
        {
            Box::pin(async { Err(crate::exchange_mapi_session::ExecutorError::Forbidden) })
        }

        fn verify_freshness<'a>(
            &'a self,
            _identity: &'a IdentityBinding,
            _fixture: &'a FixtureSpec,
            _evidence: &'a FreshnessEvidence,
        ) -> AuthFuture<'a, Result<(), FreshnessError>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn fx() -> FixtureSpec {
        FixtureSpec {
            mailbox_dn: "/o=Setjoin/cn=probe".into(),
            inbox_folder_id: 1,
            approved_message_id: 2,
            approved_contact_query: "Peer".into(),
            approved_contact_email: "peer@example.org".into(),
            out_of_policy_query: "Out".into(),
        }
    }

    fn allow(id: i64) -> AllowedIdentity {
        AllowedIdentity {
            actor_id: id,
            tenant_id: 1,
            mailbox_id: id,
            device_id: Some("dev-1".into()),
        }
    }

    fn gate_builder(_factory: TxFactory) -> Arc<dyn HttpPolicyGate> {
        Arc::new(TestGate)
    }

    #[test]
    fn host_lock_is_port_independent_and_rejects_traversal() {
        let dir = std::env::temp_dir().join(format!("sj-p07-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(TrialHostLock::acquire(&dir, "").is_err());
        assert!(TrialHostLock::acquire(&dir, "../escape").is_err());
        let l1 = TrialHostLock::acquire(&dir, "alpha-1").unwrap();
        assert_eq!(l1.trial_id(), "alpha-1");
        assert!(l1.path().exists());
        assert!(TrialHostLock::acquire(&dir, "alpha-1").is_err());
        drop(l1);
        let l2 = TrialHostLock::acquire(&dir, "alpha-1").unwrap();
        drop(l2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revocation_channels_and_payload_validation() {
        assert!(revocation_channels(0).is_err());
        let chs = revocation_channels(42).unwrap();
        assert_eq!(chs.len(), 9);
        assert!(chs.contains(&"exchange:42".to_owned()));
        assert!(chs.contains(&"exchange_authority_changed".to_owned()));
        assert!(IsolatedTrialHost::is_valid_revocation_payload(
            "exchange_authority_changed",
            r#"{"table":"users","op":"UPDATE"}"#
        ));
        assert!(!IsolatedTrialHost::is_valid_revocation_payload(
            "exchange_authority_changed",
            r#"{"bad":1}"#
        ));
        assert!(!IsolatedTrialHost::is_valid_revocation_payload(
            "session_revoke",
            ""
        ));
        assert!(!IsolatedTrialHost::is_valid_revocation_payload(
            "session_revoke",
            "not-json"
        ));
    }

    #[tokio::test]
    async fn prepare_validates_isolation_lifecycle_drop_and_irreversible_drain_timeout() {
        let dir = std::env::temp_dir().join(format!("sj-p07-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core_pool = AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
            .unwrap()
            .with_audit_keys("core-enc".into(), "core-hmac".into());
        let trial_pool = AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
            .unwrap()
            .with_audit_keys("trial-enc".into(), "trial-hmac".into());
        // Shared pool refused.
        assert!(IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "shared-fail".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow(1),
                active_allowed: allow(2),
                fixture: fx(),
                drain_timeout: Duration::from_millis(50),
            },
            &core_pool,
            core_pool.clone(),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .is_err());
        // Tenant mismatch refused.
        let mut wrong_tenant = allow(2);
        wrong_tenant.tenant_id = 99;
        assert!(IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "tenant-fail".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow(1),
                active_allowed: wrong_tenant,
                fixture: fx(),
                drain_timeout: Duration::from_millis(50),
            },
            &core_pool,
            trial_pool.clone(),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .is_err());
        // Distinct pool succeeds, shares store boot_id, starts Off, refuses Probing before armed.
        let (host, handle) = IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "unit-host".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow(1),
                active_allowed: allow(2),
                fixture: fx(),
                drain_timeout: Duration::from_millis(40),
            },
            &core_pool,
            trial_pool,
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        assert!(host.is_pool_isolated());
        assert_eq!(host.boot_id(), host.runtime().store.boot_id());
        assert!(matches!(
            host.lifecycle().unwrap(),
            TrialLifecycleState::Off { .. }
        ));
        assert!(handle.begin_probing().is_err());
        // Drive Probing -> Active (requires both probes) -> Draining -> timeout.
        host.state.lock().unwrap().arming = ArmingState::Armed;
        let pg = handle.begin_probing().unwrap();
        assert!(handle.activate().is_err());
        handle.record_probe_ok(false, pg).unwrap();
        assert!(handle.activate().is_err());
        handle.record_probe_ok(true, pg).unwrap();
        let ag = handle.activate().unwrap();
        assert_eq!(
            host.lifecycle().unwrap(),
            TrialLifecycleState::Active { generation: ag }
        );
        let inflight = host.runtime().store.reserve_op(0).unwrap();
        handle.begin_draining("test_timeout");
        assert!(handle.finish_drain().await.is_err());
        assert!(host.drain_failed());
        assert!(matches!(
            host.lifecycle().unwrap(),
            TrialLifecycleState::Draining { .. }
        ));
        drop(inflight);
        assert!(handle.finish_drain().await.is_err());
        assert!(host.drain_failed());
        // R2-03: deadline exceeded BEFORE next finish_drain() poll still latches drain_failed.
        let (host_dl, handle_dl) = IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "unit-late-drop".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow(1),
                active_allowed: allow(2),
                fixture: fx(),
                drain_timeout: Duration::from_millis(25),
            },
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("tdl-enc".into(), "tdl-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        host_dl.state.lock().unwrap().arming = ArmingState::Armed;
        let pdl = handle_dl.begin_probing().unwrap();
        handle_dl.record_probe_ok(false, pdl).unwrap();
        handle_dl.record_probe_ok(true, pdl).unwrap();
        let _ = handle_dl.activate().unwrap();
        let late_op = host_dl.runtime().store.reserve_op(0).unwrap();
        handle_dl.begin_draining("late_drop");
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(late_op);
        assert!(handle_dl.finish_drain().await.is_err());
        assert!(host_dl.drain_failed());
        assert!(matches!(
            host_dl.lifecycle().unwrap(),
            TrialLifecycleState::Draining { .. }
        ));
        // Clean drain -> Off -> disarm -> shutdown -> drop -> immediate lock reacquisition.
        let (host2, handle2) = IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "unit-drop".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow(1),
                active_allowed: allow(2),
                fixture: fx(),
                drain_timeout: Duration::from_millis(60),
            },
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("t2-enc".into(), "t2-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        host2.state.lock().unwrap().arming = ArmingState::Armed;
        let p2 = handle2.begin_probing().unwrap();
        handle2.record_probe_ok(false, p2).unwrap();
        handle2.record_probe_ok(true, p2).unwrap();
        let _ = handle2.activate().unwrap();
        handle2.begin_draining("clean_stop");
        let _ = handle2.finish_drain().await.unwrap();
        handle2.disarm_when_off().unwrap();
        host2.shutdown().await;
        drop(host2);
        let re_lock = TrialHostLock::acquire(&dir, "unit-drop").unwrap();
        drop(re_lock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_is_terminal_and_blocks_subsequent_admission() {
        let dir = std::env::temp_dir().join(format!("sj-p07-sd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core_pool = AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
            .unwrap()
            .with_audit_keys("core-sd-enc".into(), "core-sd-hmac".into());
        // R2-02: shutdown() on Active host drains and latches authority_lost.
        let (host_a, handle_a) = IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "sd-active".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow(1),
                active_allowed: allow(2),
                fixture: fx(),
                drain_timeout: Duration::from_millis(50),
            },
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("sda-enc".into(), "sda-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        host_a.state.lock().unwrap().arming = ArmingState::Armed;
        let pa = handle_a.begin_probing().unwrap();
        handle_a.record_probe_ok(false, pa).unwrap();
        handle_a.record_probe_ok(true, pa).unwrap();
        let _ = handle_a.activate().unwrap();
        host_a.shutdown().await;
        assert!(host_a.authority_lost());
        assert!(matches!(
            host_a.lifecycle().unwrap(),
            TrialLifecycleState::Draining { .. }
        ));
        assert!(handle_a.begin_probing().is_err());
        assert!(handle_a.activate().is_err());
        // R2-02: shutdown() on Armed Off host blocks subsequent begin_probing().
        let (host_o, handle_o) = IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "sd-off".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow(1),
                active_allowed: allow(2),
                fixture: fx(),
                drain_timeout: Duration::from_millis(50),
            },
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("sdo-enc".into(), "sdo-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        host_o.state.lock().unwrap().arming = ArmingState::Armed;
        host_o.shutdown().await;
        assert!(host_o.authority_lost());
        assert!(handle_o.begin_probing().is_err());
        handle_o.disarm_when_off().unwrap();
        drop(host_o);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn accessors_unexpected_exit_and_error_branches_fail_closed() {
        let dir = std::env::temp_dir().join(format!("sj-p07-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core_pool = AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
            .unwrap()
            .with_audit_keys("core-err-enc".into(), "core-err-hmac".into());
        let unkeyed_pool =
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2).unwrap();
        let trial_pool = AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
            .unwrap()
            .with_audit_keys("trial-err-enc".into(), "trial-err-hmac".into());
        let mk_cfg = |trial_id: &str, tenant_id: i64, drain_timeout: Duration| TrialHostConfig {
            trial_id: trial_id.into(),
            lock_dir: dir.clone(),
            tenant_id,
            probe_allowed: allow(1),
            active_allowed: allow(2),
            fixture: fx(),
            drain_timeout,
        };
        assert!(IsolatedTrialHost::prepare(
            mk_cfg("bad-tenant", 0, Duration::from_millis(20)),
            &core_pool,
            trial_pool.clone(),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .is_err());
        assert!(IsolatedTrialHost::prepare(
            mk_cfg("bad-timeout", 1, Duration::ZERO),
            &core_pool,
            trial_pool.clone(),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .is_err());
        assert!(IsolatedTrialHost::prepare(
            mk_cfg("unkeyed", 1, Duration::from_millis(20)),
            &core_pool,
            unkeyed_pool,
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .is_err());
        let (host, handle) = IsolatedTrialHost::prepare(
            mk_cfg("err-branches", 1, Duration::from_millis(50)),
            &core_pool,
            trial_pool,
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        assert_eq!(host.trial_id(), "err-branches");
        assert!(!host.trial_pool().shares_pool(&core_pool));
        host.trial_resolver().invalidate_all();
        assert!(handle.activate().is_err());
        assert!(handle.finish_drain().await.is_err());
        host.state.lock().unwrap().arming = ArmingState::Arming;
        let hub_cancel = CancellationToken::new();
        let hub = ListenHub::spawn(
            "postgres://setjoin_app:pw@127.0.0.1:1/db",
            hub_cancel.clone(),
        )
        .unwrap();
        assert!(host
            .arm_revocation_watcher(&hub, || Box::pin(async { Ok(()) }))
            .await
            .is_err());
        host.state.lock().unwrap().arming = ArmingState::Armed;
        let p_gen = handle.begin_probing().unwrap();
        assert!(handle.begin_probing().is_err());
        assert!(handle.record_probe_ok(false, p_gen + 1).is_err());
        drop(UnexpectedExitGuard {
            host: Arc::downgrade(&host),
            cancel: CancellationToken::new(),
            reason: "simulated_worker_panic",
            disarmed: false,
        });
        assert!(host.authority_lost());
        assert!(host
            .last_reason()
            .unwrap_or_default()
            .contains("simulated_worker_panic"));
        assert!(handle.begin_probing().is_err());
        assert!(handle.record_probe_ok(false, p_gen).is_err());
        assert!(host
            .arm_revocation_watcher(&hub, || Box::pin(async { Ok(()) }))
            .await
            .is_err());
        hub_cancel.cancel();
        assert!(handle.disarm_when_off().is_err());
        // Direct supervisor checks: channel closed and epoch change.
        let (host3, handle3) = IsolatedTrialHost::prepare(
            mk_cfg("sup-checks", 1, Duration::from_millis(50)),
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("t3-enc".into(), "t3-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        let (_tx_e, rx_e) = tokio::sync::watch::channel(Some(1u64));
        let (_ptx, prx) = mpsc::channel(1);
        let (rtx, rrx) = oneshot::channel();
        supervise_revocation::<ListenSubscription>(
            Arc::downgrade(&host3),
            Vec::new(),
            rx_e,
            1,
            rtx,
            prx,
            CancellationToken::new(),
        )
        .await;
        assert!(rrx.await.unwrap().is_ok());
        assert!(host3
            .last_reason()
            .unwrap_or_default()
            .contains("listen_hub_channel_closed"));
        let (tx_e2, rx_e2) = tokio::sync::watch::channel(Some(1u64));
        let (_ptx2, prx2) = mpsc::channel(1);
        let (rtx2, _rrx2) = oneshot::channel();
        let _ = tx_e2.send(Some(2u64));
        supervise_revocation::<ListenSubscription>(
            Arc::downgrade(&host3),
            Vec::new(),
            rx_e2,
            1,
            rtx2,
            prx2,
            CancellationToken::new(),
        )
        .await;
        assert!(host3.authority_lost());
        assert!(handle3.activate().is_err());
        assert!(handle3.record_probe_ok(false, 1).is_err());
        assert!(handle3.finish_drain().await.is_err());
        handle3.disarm_when_off().unwrap();
        host3.shutdown().await;
        // Unavailable ListenHub before subscribe.
        let (host4, handle4) = IsolatedTrialHost::prepare(
            mk_cfg("hub-closed", 1, Duration::from_millis(50)),
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("t4-enc".into(), "t4-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        assert!(host4
            .arm_revocation_watcher(&hub, || Box::pin(async { Ok(()) }))
            .await
            .is_err());
        assert!(host4.authority_lost());
        handle4.disarm_when_off().unwrap();
        host4.shutdown().await;
        // Direct event helper checks: ResyncRequired, group_membership_changed, malformed.
        let (host5, handle5) = IsolatedTrialHost::prepare(
            mk_cfg("ev-helpers", 1, Duration::from_millis(50)),
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("t5-enc".into(), "t5-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        host5.state.lock().unwrap().arming = ArmingState::Armed;
        assert!(handle5.activate().is_err());
        handle_supervisor_event(
            &Arc::downgrade(&host5),
            Some((
                "session_revoke".into(),
                ListenEvent::ResyncRequired { epoch: 2 },
            )),
        );
        assert!(host5
            .last_reason()
            .unwrap_or_default()
            .contains("listen_resync_required"));
        handle_supervisor_event(
            &Arc::downgrade(&host5),
            Some((
                "group_membership_changed".into(),
                ListenEvent::Notification(setjoin_pg::listen_hub::ListenNotification {
                    channel: "group_membership_changed".into(),
                    payload: "{}".into(),
                }),
            )),
        );
        handle_supervisor_event(
            &Arc::downgrade(&host5),
            Some((
                "exchange_authority_changed".into(),
                ListenEvent::Notification(setjoin_pg::listen_hub::ListenNotification {
                    channel: "exchange_authority_changed".into(),
                    payload: "{\"bad\":1}".into(),
                }),
            )),
        );
        handle5.disarm_when_off().unwrap();
        host5.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn coverage_edge_branches_lock_drop_shutdown_and_guards() {
        let dir = std::env::temp_dir().join(format!("sj-p07-cov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file_as_dir = dir.join("not-a-dir");
        std::fs::write(&file_as_dir, b"x").unwrap();
        assert!(TrialHostLock::acquire(&file_as_dir, "bad-dir").is_err());
        std::fs::create_dir_all(dir.join("exchange-trial-dirlock.lock")).unwrap();
        assert!(TrialHostLock::acquire(&dir, "dirlock").is_err());

        // UnexpectedExitGuard with dead Weak and with already-cancelled token.
        drop(UnexpectedExitGuard {
            host: Weak::new(),
            cancel: CancellationToken::new(),
            reason: "dead_weak",
            disarmed: false,
        });
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();

        // handle_supervisor_event with dead Weak.
        handle_supervisor_event(&Weak::new(), None);

        let core_pool =
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2).unwrap();
        let gate_builder = |_f: TxFactory| -> Arc<dyn HttpPolicyGate> { Arc::new(TestGate) };
        let allow = AllowedIdentity {
            actor_id: 1,
            tenant_id: 1,
            mailbox_id: 1,
            device_id: None,
        };
        let fx = FixtureSpec {
            mailbox_dn: "/o=Setjoin/cn=cov".into(),
            inbox_folder_id: 1,
            approved_message_id: 1,
            approved_contact_query: "Peer".into(),
            approved_contact_email: "peer@example.org".into(),
            out_of_policy_query: "Out".into(),
        };
        let mk_cfg = |id: &str| TrialHostConfig {
            trial_id: id.into(),
            lock_dir: dir.clone(),
            tenant_id: 1,
            probe_allowed: allow.clone(),
            active_allowed: allow.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(50),
        };

        let (host, handle) = IsolatedTrialHost::prepare(
            mk_cfg("cov-edges"),
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("c1-enc".into(), "c1-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        assert!(handle.begin_probing().is_err());
        drop(UnexpectedExitGuard {
            host: Arc::downgrade(&host),
            cancel: pre_cancel.clone(),
            reason: "cancelled_guard",
            disarmed: false,
        });
        assert!(!host.authority_lost());

        host.state.lock().unwrap().arming = ArmingState::Armed;
        assert!(handle.activate().is_err());
        assert!(handle.finish_drain().await.is_err());
        let p_gen = handle.begin_probing().unwrap();
        host.state.lock().unwrap().authority_lost = true;
        assert!(handle
            .record_probe_ok(false, p_gen)
            .unwrap_err()
            .contains("authority lost"));
        assert!(handle.activate().unwrap_err().contains("authority loss"));

        // Valid revocation notification hits revocation_notify: branch.
        handle_supervisor_event(
            &Arc::downgrade(&host),
            Some((
                "session_revoke".into(),
                ListenEvent::Notification(setjoin_pg::listen_hub::ListenNotification {
                    channel: "session_revoke".into(),
                    payload: "{\"user_id\":1}".into(),
                }),
            )),
        );
        assert!(host
            .last_reason()
            .unwrap_or_default()
            .contains("revocation_notify:session_revoke"));

        // supervise_revocation exits cleanly on pre-cancelled token.
        let (_tx_e, rx_e) = tokio::sync::watch::channel(Some(1u64));
        let (_ptx, prx) = mpsc::channel(1);
        let (rtx, rrx) = oneshot::channel();
        supervise_revocation::<ListenSubscription>(
            Arc::downgrade(&host),
            Vec::new(),
            rx_e,
            1,
            rtx,
            prx,
            pre_cancel,
        )
        .await;
        assert!(rrx.await.unwrap().is_ok());

        // Populate watcher_task + watcher_barrier so shutdown() clears and awaits them.
        let (btx, _brx) = mpsc::channel(1);
        *host.watcher_barrier.lock().unwrap() = Some(btx);
        *host.watcher_task.lock().await = Some(tokio::spawn(async {}));
        host.shutdown().await;
        host.state.lock().unwrap().drain_deadline = None;
        let _ = handle.finish_drain().await;
        handle.disarm_when_off().unwrap();
        drop(host);

        // Dropping an armed TrialControlHandle in Active triggers Draining.
        let (host2, handle2) = IsolatedTrialHost::prepare(
            mk_cfg("cov-drop"),
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("c2-enc".into(), "c2-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        host2.state.lock().unwrap().arming = ArmingState::Armed;
        let pg2 = handle2.begin_probing().unwrap();
        handle2.record_probe_ok(false, pg2).unwrap();
        handle2.record_probe_ok(true, pg2).unwrap();
        let _ag2 = handle2.activate().unwrap();
        drop(handle2);
        assert!(matches!(
            host2.lifecycle().unwrap(),
            TrialLifecycleState::Draining { .. }
        ));
        assert_eq!(
            host2.last_reason().as_deref(),
            Some("control_handle_dropped")
        );
        // Drop with a live watcher_task exercises handle.abort().
        *host2.watcher_task.lock().await = Some(tokio::spawn(std::future::pending::<()>()));
        drop(host2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn barrier_drains_notification_and_disconnect_queued_after_initial_pending_poll() {
        struct FakeSubState {
            events: std::collections::VecDeque<ListenEvent>,
            closed: bool,
        }
        struct FakeSub {
            state: Arc<Mutex<FakeSubState>>,
            polled_tx: Option<oneshot::Sender<()>>,
        }
        impl RevocationSub for FakeSub {
            fn recv(&mut self) -> Pin<Box<dyn Future<Output = Option<ListenEvent>> + Send + '_>> {
                if let Some(tx) = self.polled_tx.take() {
                    let _ = tx.send(());
                }
                Box::pin(std::future::pending())
            }
            fn try_recv(&mut self) -> Result<ListenEvent, mpsc::error::TryRecvError> {
                let mut g = self.state.lock().unwrap();
                if let Some(ev) = g.events.pop_front() {
                    return Ok(ev);
                }
                if g.closed {
                    return Err(mpsc::error::TryRecvError::Disconnected);
                }
                Err(mpsc::error::TryRecvError::Empty)
            }
        }

        let dir = std::env::temp_dir().join(format!("sj-p07-r301-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core_pool =
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2).unwrap();
        let gate_builder = |_f: TxFactory| -> Arc<dyn HttpPolicyGate> { Arc::new(TestGate) };
        let allow = AllowedIdentity {
            actor_id: 1,
            tenant_id: 1,
            mailbox_id: 1,
            device_id: None,
        };
        let fx = FixtureSpec {
            mailbox_dn: "/o=Setjoin/cn=r301".into(),
            inbox_folder_id: 1,
            approved_message_id: 1,
            approved_contact_query: "Peer".into(),
            approved_contact_email: "peer@example.org".into(),
            out_of_policy_query: "Out".into(),
        };
        let mk_cfg = |id: &str| TrialHostConfig {
            trial_id: id.into(),
            lock_dir: dir.clone(),
            tenant_id: 1,
            probe_allowed: allow.clone(),
            active_allowed: allow.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(50),
        };

        // Case 1: Notification queued after sub.recv() already returned Pending.
        let (host1, handle1) = IsolatedTrialHost::prepare(
            mk_cfg("r301-notif"),
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("r1-enc".into(), "r1-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        let st1 = Arc::new(Mutex::new(FakeSubState {
            events: std::collections::VecDeque::new(),
            closed: false,
        }));
        let (polled_tx1, polled_rx1) = oneshot::channel();
        let (_tx_e1, rx_e1) = tokio::sync::watch::channel(Some(1u64));
        let (ping_tx1, ping_rx1) = mpsc::channel(2);
        let (ready_tx1, ready_rx1) = oneshot::channel();
        let cancel1 = CancellationToken::new();
        let sup1 = tokio::spawn(supervise_revocation(
            Arc::downgrade(&host1),
            vec![(
                "exchange_authority_changed".to_owned(),
                FakeSub {
                    state: st1.clone(),
                    polled_tx: Some(polled_tx1),
                },
            )],
            rx_e1,
            1,
            ready_tx1,
            ping_rx1,
            cancel1.clone(),
        ));
        tokio::time::timeout(Duration::from_secs(5), ready_rx1)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), polled_rx1)
            .await
            .unwrap()
            .unwrap();
        st1.lock()
            .unwrap()
            .events
            .push_back(ListenEvent::Notification(
                setjoin_pg::listen_hub::ListenNotification {
                    channel: "exchange_authority_changed".into(),
                    payload: "{\"op\":\"UPDATE\",\"table\":\"users\"}".into(),
                },
            ));
        let (ack_tx1, ack_rx1) = oneshot::channel();
        ping_tx1.send(ack_tx1).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(5), ack_rx1)
            .await
            .unwrap()
            .is_err());
        tokio::time::timeout(Duration::from_secs(5), sup1)
            .await
            .unwrap()
            .unwrap();
        assert!(host1.authority_lost());
        assert_eq!(
            host1.last_reason().as_deref(),
            Some("revocation_notify:exchange_authority_changed")
        );
        handle1.disarm_when_off().unwrap();
        host1.shutdown().await;
        drop(host1);

        // Case 2: Subscription disconnects after sub.recv() already returned Pending.
        let (host2, handle2) = IsolatedTrialHost::prepare(
            mk_cfg("r301-disc"),
            &core_pool,
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
                .unwrap()
                .with_audit_keys("r2-enc".into(), "r2-hmac".into()),
            gate_builder,
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();
        let st2 = Arc::new(Mutex::new(FakeSubState {
            events: std::collections::VecDeque::new(),
            closed: false,
        }));
        let (polled_tx2, polled_rx2) = oneshot::channel();
        let (_tx_e2, rx_e2) = tokio::sync::watch::channel(Some(1u64));
        let (ping_tx2, ping_rx2) = mpsc::channel(2);
        let (ready_tx2, ready_rx2) = oneshot::channel();
        let cancel2 = CancellationToken::new();
        let sup2 = tokio::spawn(supervise_revocation(
            Arc::downgrade(&host2),
            vec![(
                "exchange_authority_changed".to_owned(),
                FakeSub {
                    state: st2.clone(),
                    polled_tx: Some(polled_tx2),
                },
            )],
            rx_e2,
            1,
            ready_tx2,
            ping_rx2,
            cancel2.clone(),
        ));
        tokio::time::timeout(Duration::from_secs(5), ready_rx2)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), polled_rx2)
            .await
            .unwrap()
            .unwrap();
        st2.lock().unwrap().closed = true;
        let (ack_tx2, ack_rx2) = oneshot::channel();
        ping_tx2.send(ack_tx2).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(5), ack_rx2)
            .await
            .unwrap()
            .is_err());
        tokio::time::timeout(Duration::from_secs(5), sup2)
            .await
            .unwrap()
            .unwrap();
        assert!(host2.authority_lost());
        assert_eq!(
            host2.last_reason().as_deref(),
            Some("listen_resync_required:exchange_authority_changed")
        );
        handle2.disarm_when_off().unwrap();
        host2.shutdown().await;
        drop(host2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_shutdown_waits_for_watcher_exit_and_blocks_install() {
        let dir = std::env::temp_dir().join(format!("sj-p07-r302-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core_pool =
            AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2).unwrap();
        let trial_pool = AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 2)
            .unwrap()
            .with_audit_keys("r302-enc".into(), "r302-hmac".into());
        let allow = AllowedIdentity {
            actor_id: 1,
            tenant_id: 1,
            mailbox_id: 1,
            device_id: None,
        };
        let fx = FixtureSpec {
            mailbox_dn: "/o=Setjoin/cn=r302".into(),
            inbox_folder_id: 1,
            approved_message_id: 1,
            approved_contact_query: "Peer".into(),
            approved_contact_email: "peer@example.org".into(),
            out_of_policy_query: "Out".into(),
        };
        let (host, handle) = IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "r302-shut".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow.clone(),
                active_allowed: allow,
                fixture: fx,
                drain_timeout: Duration::from_millis(50),
            },
            &core_pool,
            trial_pool,
            |_f| Arc::new(TestGate),
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();

        let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release = Arc::new(tokio::sync::Notify::new());
        let exited_task = exited.clone();
        let release_task = release.clone();
        let cancel_task = host.watch_cancel.clone();
        *host.watcher_task.lock().await = Some(tokio::spawn(async move {
            cancel_task.cancelled().await;
            release_task.notified().await;
            exited_task.store(true, std::sync::atomic::Ordering::SeqCst);
        }));

        let h1 = host.clone();
        let h2 = host.clone();
        let mut s1 = tokio::spawn(async move { h1.shutdown().await });

        tokio::time::timeout(Duration::from_secs(5), host.watch_cancel.cancelled())
            .await
            .unwrap();
        let mut s2 = tokio::spawn(async move { h2.shutdown().await });
        tokio::task::yield_now().await;
        assert!(!exited.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!s1.is_finished());
        assert!(!s2.is_finished());

        // Abort the first shutdown caller while awaiting h; JoinHandle must stay
        // in slot so the second caller stays blocked until the watcher exits.
        s1.abort();
        let _ = (&mut s1).await;
        tokio::task::yield_now().await;
        assert!(!exited.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!s2.is_finished());

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), &mut s2)
            .await
            .unwrap()
            .unwrap();
        assert!(exited.load(std::sync::atomic::Ordering::SeqCst));
        assert!(host.watcher_task.lock().await.is_none());

        // Subsequent arm attempt is rejected without spawning.
        let hub_cancel = CancellationToken::new();
        let hub = ListenHub::spawn(
            "postgres://setjoin_app:pw@127.0.0.1:1/db",
            hub_cancel.clone(),
        )
        .unwrap();
        assert!(host
            .arm_revocation_watcher(&hub, || Box::pin(async { Ok(()) }))
            .await
            .is_err());
        assert!(host.watcher_task.lock().await.is_none());
        hub_cancel.cancel();

        handle.disarm_when_off().unwrap();
        drop(host);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
