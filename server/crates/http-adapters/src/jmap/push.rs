//! Bind the shared host PolicyGate, or build a standalone gate with
//! the supplied key source and device revocation view for isolated routes.
use super::{context, domain, domain_commands, JmapCommands, KeySource};
use crate::{Body, BoxFuture, Intercept, RequestContext};
pub use domain::push::{
    jitter_duration, jittered_revalidate_interval, PushPolicyGate, REVALIDATE_BASE_INTERVAL,
    REVALIDATE_JITTER_PERCENT,
};
use hyper::{Request, Response};
use setjoin_authz::{
    device_cache::DeviceCache,
    policy_gate::PolicyGate,
    token::{KeySource as AuthzKeySource, VerifyingKey},
};
use std::sync::Arc;

struct SharedCommandsKeys<K: KeySource + 'static>(Arc<JmapCommands<K>>);

impl<K: KeySource + 'static> AuthzKeySource for SharedCommandsKeys<K> {
    fn profile_keys(&self) -> Option<&setjoin_authz::profile_jwt::ProfileKeys> {
        self.0.keys.profile_keys()
    }

    async fn key(&self, kid: &str) -> Option<VerifyingKey> {
        self.0.keys.key(kid).await
    }
}

pub(super) fn build_fallback_policy_gate<K: KeySource + 'static>(
    commands: &Arc<JmapCommands<K>>,
    devices: &Arc<DeviceCache>,
    worker: Option<&setjoin_pg::WorkerPool>,
) -> Arc<dyn PushPolicyGate> {
    let mut gate = PolicyGate::from_tx_factory(
        commands.tx_factory.clone(),
        Arc::new(SharedCommandsKeys(commands.clone())),
        commands.issuer.clone(),
    )
    .with_guest_allowlist(Arc::new(crate::http_gate::GatewayGuestAllowlist))
    .with_device_revocation(
        devices
            .clone()
            .into_revocation_view(commands.exec.clone(), worker.map(|w| w.admin_pool())),
    );
    if let Some(denylist) = &commands.denylist {
        gate = gate.with_denylist(denylist.clone());
    }
    Arc::new(gate)
}

pub struct WebSocketRoute<K: KeySource + 'static> {
    pub commands: Arc<JmapCommands<K>>,
    inner: domain::push::WebSocketRoute,
    devices: Arc<DeviceCache>,
    worker: Option<setjoin_pg::WorkerPool>,
    shared_gate: bool,
}

impl<K: KeySource + 'static> std::ops::Deref for WebSocketRoute<K> {
    type Target = domain::push::WebSocketRoute;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<K: KeySource + 'static> std::ops::DerefMut for WebSocketRoute<K> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<K: KeySource + 'static> WebSocketRoute<K> {
    pub fn new(commands: Arc<JmapCommands<K>>, direct_dsn: String) -> Self {
        let devices = Arc::default();
        let gate = build_fallback_policy_gate(&commands, &devices, None);
        let inner =
            domain::push::WebSocketRoute::new(domain_commands(commands.clone()), direct_dsn, gate);
        Self {
            inner,
            commands,
            devices,
            worker: None,
            shared_gate: false,
        }
    }
    fn bind_fallback(&mut self) {
        if !self.shared_gate {
            self.inner.policy_gate =
                build_fallback_policy_gate(&self.commands, &self.devices, self.worker.as_ref());
        }
    }
    pub fn with_device_cache(mut self, devices: Arc<DeviceCache>) -> Self {
        self.devices = devices;
        self.bind_fallback();
        self
    }
    pub fn with_worker(mut self, worker: setjoin_pg::WorkerPool) -> Self {
        self.worker = Some(worker);
        self.bind_fallback();
        self
    }
    pub fn with_policy_gate<G: AuthzKeySource + 'static>(
        mut self,
        gate: Arc<PolicyGate<G>>,
    ) -> Self {
        self.inner.policy_gate = gate;
        self.shared_gate = true;
        self
    }
    pub fn with_listen_hub(mut self, hub: setjoin_pg::ListenHub) -> Self {
        self.inner = self.inner.with_listen_hub(hub);
        self
    }
    pub fn with_sync_hub(mut self, hub: Arc<super::sync_hub::SyncWakeupHub>) -> Self {
        self.inner = self.inner.with_sync_hub(hub);
        self
    }
    pub fn without_sync_hub(mut self) -> Self {
        self.inner = self.inner.without_sync_hub();
        self
    }
}

impl<K: KeySource + 'static> Intercept for WebSocketRoute<K> {
    fn owns_policy_gate(&self, _: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, req: &Request<Body>) -> bool {
        self.inner.matches(req)
    }
    fn shutdown(&self) {
        self.inner.shutdown()
    }
    fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        self.inner.handle(req, context(ctx))
    }
}
