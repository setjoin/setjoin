//! RFC 8887 transport over the shared JMAP command authority and push hub.
use super::{token::KeySource, JmapCommands};
use crate::{Body, BoxFuture, Intercept, RequestContext};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use setjoin_authz::{
    device_cache::DeviceCache,
    policy_gate::{
        check_push_app_entitlement, ws_origin_allowed, BoxFuture as GateBoxFuture, GateAdmission,
        GateCredential, GateDenial, GateRequest, PolicyGate, ProtocolSurface,
    },
    push::PushIdentity,
    token::{KeySource as AuthzKeySource, VerifyingKey},
};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_pg::{MailboxAuthContext, Type};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio_tungstenite::{
    tungstenite::{
        self,
        protocol::{frame::coding::CloseCode, CloseFrame, Role},
        Message,
    },
    WebSocketStream,
};

/// Base periodic session re-validation interval for JMAP push connections (#390).
pub const REVALIDATE_BASE_INTERVAL: Duration = Duration::from_secs(300);
/// Symmetric random jitter percentage (±20%) applied to periodic push re-validation (#390).
pub const REVALIDATE_JITTER_PERCENT: u64 = 20;

/// Apply symmetric ±`percent`% uniform random jitter to `base`.
pub fn jitter_duration(base: Duration, percent: u64) -> Duration {
    let base_ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let pct = percent.min(100);
    let delta_ms = base_ms.saturating_mul(pct) / 100;
    if delta_ms == 0 {
        return base;
    }
    let min_ms = base_ms.saturating_sub(delta_ms);
    let span_ms = delta_ms.saturating_mul(2);
    let mut bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut bytes);
    let offset_ms = u64::from_le_bytes(bytes) % (span_ms + 1);
    Duration::from_millis(min_ms.saturating_add(offset_ms))
}

/// Next jittered periodic session re-validation delay (`300s ± 20%` -> `[240s, 360s]`).
pub fn jittered_revalidate_interval() -> Duration {
    jitter_duration(REVALIDATE_BASE_INTERVAL, REVALIDATE_JITTER_PERCENT)
}

pub(super) trait PushPolicyGate: Send + Sync + 'static {
    fn check_optional_guest_belt<'a>(
        &'a self,
        headers: &'a hyper::HeaderMap,
        method: &'a str,
        path: &'a str,
        surface: ProtocolSurface,
    ) -> GateBoxFuture<'a, Result<(), GateDenial>>;

    fn admit<'a>(
        &'a self,
        req: &'a GateRequest<'a>,
    ) -> GateBoxFuture<'a, Result<GateAdmission, GateDenial>>;

    fn revalidate_push_session<'a>(
        &'a self,
        admission: &'a GateAdmission,
        subscribed_apps: &'a [&'a str],
        now_secs: i64,
    ) -> GateBoxFuture<'a, Result<(), GateDenial>>;

    fn revalidate_push_frame<'a>(
        &'a self,
        admission: &'a GateAdmission,
    ) -> GateBoxFuture<'a, Result<(), GateDenial>>;
}

impl<G: AuthzKeySource + 'static> PushPolicyGate for PolicyGate<G> {
    fn check_optional_guest_belt<'a>(
        &'a self,
        headers: &'a hyper::HeaderMap,
        method: &'a str,
        path: &'a str,
        surface: ProtocolSurface,
    ) -> GateBoxFuture<'a, Result<(), GateDenial>> {
        Box::pin(PolicyGate::check_optional_guest_belt(
            self, headers, method, path, surface,
        ))
    }

    fn admit<'a>(
        &'a self,
        req: &'a GateRequest<'a>,
    ) -> GateBoxFuture<'a, Result<GateAdmission, GateDenial>> {
        Box::pin(PolicyGate::admit(self, req))
    }

    fn revalidate_push_session<'a>(
        &'a self,
        admission: &'a GateAdmission,
        subscribed_apps: &'a [&'a str],
        now_secs: i64,
    ) -> GateBoxFuture<'a, Result<(), GateDenial>> {
        Box::pin(PolicyGate::revalidate_push_session(
            self,
            admission,
            subscribed_apps,
            now_secs,
        ))
    }

    fn revalidate_push_frame<'a>(
        &'a self,
        admission: &'a GateAdmission,
    ) -> GateBoxFuture<'a, Result<(), GateDenial>> {
        Box::pin(PolicyGate::revalidate_push_frame(self, admission))
    }
}

struct SharedCommandsKeys<K: KeySource + 'static>(Arc<JmapCommands<K>>);

impl<K: KeySource + 'static> AuthzKeySource for SharedCommandsKeys<K> {
    fn profile_keys(&self) -> Option<&setjoin_authz::profile_jwt::ProfileKeys> {
        self.0.keys.profile_keys()
    }

    async fn key(&self, kid: &str) -> Option<VerifyingKey> {
        self.0.keys.key(kid).await
    }
}

pub struct WebSocketRoute<K: KeySource + 'static> {
    pub commands: Arc<JmapCommands<K>>,
    pub hub: Arc<super::hub::PushHub>,
    pub sync_hub: Option<Arc<super::sync_hub::SyncWakeupHub>>,
    pub(super) disable_sync_hub: bool,
    pub(super) direct_dsn: String,
    pub(super) lazy_sync_hub: Arc<std::sync::Mutex<Option<Arc<super::sync_hub::SyncWakeupHub>>>>,
    pub registry: setjoin_jmap::connections::ConnectionRegistry,
    pub production: bool,
    pub allowed_host: String,
    pub worker: Option<setjoin_pg::WorkerPool>,
    pub max_clients: usize,
    pub(super) clients: Arc<AtomicUsize>,
    pub(super) devices: Arc<DeviceCache>,
    pub(super) policy_gate: Option<Arc<dyn PushPolicyGate>>,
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

impl<K: KeySource + 'static> WebSocketRoute<K> {
    pub fn with_device_cache(mut self, devices: Arc<DeviceCache>) -> Self {
        self.devices = devices;
        self
    }

    pub fn with_policy_gate<G: AuthzKeySource + 'static>(
        mut self,
        policy_gate: Arc<PolicyGate<G>>,
    ) -> Self {
        self.policy_gate = Some(policy_gate);
        self
    }

    pub(super) fn resolve_policy_gate(&self) -> Arc<dyn PushPolicyGate> {
        self.policy_gate.clone().unwrap_or_else(|| {
            build_fallback_policy_gate(&self.commands, &self.devices, self.worker.as_ref())
        })
    }

    pub fn with_listen_hub(mut self, hub: setjoin_pg::ListenHub) -> Self {
        self.disable_sync_hub = false;
        self.sync_hub = Some(super::sync_hub::SyncWakeupHub::with_listen_hub(
            hub.clone(),
            self.commands.tx_factory.clone(),
            self.commands.worker.clone(),
        ));
        self.hub = super::hub::PushHub::with_listen_hub(hub);
        self
    }

    pub fn with_sync_hub(mut self, sync_hub: Arc<super::sync_hub::SyncWakeupHub>) -> Self {
        self.disable_sync_hub = false;
        self.sync_hub = Some(sync_hub);
        self
    }

    pub fn without_sync_hub(mut self) -> Self {
        self.disable_sync_hub = true;
        self.sync_hub = None;
        self
    }

    pub(super) fn resolve_sync_hub(&self) -> Option<Arc<super::sync_hub::SyncWakeupHub>> {
        if self.disable_sync_hub {
            return None;
        }
        if let Some(hub) = &self.sync_hub {
            return Some(hub.clone());
        }
        resolve_lazy_sync_hub(&self.lazy_sync_hub, &self.direct_dsn, &self.commands)
    }

    pub fn new(commands: Arc<JmapCommands<K>>, direct_dsn: String) -> Self {
        Self {
            commands,
            hub: super::hub::PushHub::new(direct_dsn.clone()),
            sync_hub: None,
            disable_sync_hub: false,
            direct_dsn,
            lazy_sync_hub: Arc::new(std::sync::Mutex::new(None)),
            registry: Default::default(),
            production: false,
            allowed_host: String::new(),
            worker: None,
            max_clients: 1000,
            clients: Arc::new(AtomicUsize::new(0)),
            devices: Default::default(),
            policy_gate: None,
        }
    }
}

pub(super) fn resolve_lazy_sync_hub<K: KeySource + 'static>(
    slot: &std::sync::Mutex<Option<Arc<super::sync_hub::SyncWakeupHub>>>,
    direct_dsn: &str,
    commands: &JmapCommands<K>,
) -> Option<Arc<super::sync_hub::SyncWakeupHub>> {
    if direct_dsn.trim().is_empty() {
        return None;
    }
    let mut guard = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = guard.as_ref() {
        return Some(existing.clone());
    }
    let created = super::sync_hub::SyncWakeupHub::from_direct_dsn(
        direct_dsn,
        commands.tx_factory.clone(),
        commands.worker.clone(),
    )?;
    *guard = Some(created.clone());
    Some(created)
}
pub(super) struct Permit(pub(super) Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<K: KeySource + 'static> Intercept for WebSocketRoute<K> {
    fn owns_policy_gate(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        matches!(*r.method(), Method::GET | Method::HEAD) && r.uri().path() == "/jmap/ws"
    }
    fn shutdown(&self) {
        self.registry.shutdown();
        if let Some(hub) = &self.sync_hub {
            hub.shutdown();
        }
        if let Some(hub) = self
            .lazy_sync_hub
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            hub.shutdown();
        }
    }
    fn handle(
        &self,
        mut request: Request<Body>,
        context: RequestContext,
    ) -> BoxFuture<Response<Body>> {
        let (commands, hub, sync_hub, registry, clients, gate) = (
            self.commands.clone(),
            self.hub.clone(),
            self.resolve_sync_hub(),
            self.registry.clone(),
            self.clients.clone(),
            self.resolve_policy_gate(),
        );
        let (production, allowed_host, max) = (
            self.production,
            self.allowed_host.clone(),
            if self.max_clients == 0 {
                1000
            } else {
                self.max_clients
            },
        );
        Box::pin(async move {
            let req_method = request.method().as_str().to_owned();
            let req_path = request
                .uri()
                .path_and_query()
                .map_or("/", |pq| pq.as_str())
                .to_owned();
            let user_agent = request
                .headers()
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            // Step 5 outer guest belt via PolicyGate before origin/upgrade checks (#679).
            if let Err(denial) = gate
                .check_optional_guest_belt(
                    request.headers(),
                    &req_method,
                    &req_path,
                    ProtocolSurface::WebSocket,
                )
                .await
            {
                return match denial {
                    GateDenial::GuestNotFound | GateDenial::GuestRefused => plain(
                        &request,
                        &context,
                        StatusCode::NOT_FOUND,
                        "404 page not found\n",
                    ),
                    GateDenial::GuestInactive => {
                        problem_response(&request, &context, 401, "Unauthorized", "")
                    }
                    _ => problem_response(&request, &context, 503, "service unavailable", ""),
                };
            }
            if !ws_origin_allowed(request.headers(), production, &allowed_host) {
                return plain(
                    &request,
                    &context,
                    StatusCode::FORBIDDEN,
                    "origin not allowed\n",
                );
            }
            // Atomically reserve a connection slot under the cap; the permit
            // remains held for the entire upgraded connection.
            if clients
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    (n < max).then_some(n + 1)
                })
                .is_err()
            {
                return plain(
                    &request,
                    &context,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many connections\n",
                );
            }
            let permit = Permit(clients);
            let Some(token) = cookie(request.headers()) else {
                return plain(
                    &request,
                    &context,
                    StatusCode::UNAUTHORIZED,
                    "missing access_token\n",
                );
            };
            let proof_body = crate::http_gate::capture_device_proof_body(&mut request).await;
            let admission = match gate
                .admit(&GateRequest {
                    surface: ProtocolSurface::WebSocket,
                    credential: GateCredential::Jwt {
                        token: &token,
                        from_cookie: true,
                    },
                    client_ip: context.identity.client_ip,
                    user_agent: &user_agent,
                    method: &req_method,
                    path: &req_path,
                    scheme: context.identity.proto,
                    allowed_origin_host: &allowed_host,
                    production,
                    headers: Some(request.headers()),
                    body: proof_body.as_deref(),
                    tls_active: context.identity.proto == "https",
                    require_tls: false,
                    drive_path: false,
                    required_app: None,
                    now_secs: None,
                })
                .await
            {
                Ok(adm) => adm,
                Err(denial) => {
                    return match denial {
                        GateDenial::GuestNotFound | GateDenial::GuestRefused => plain(
                            &request,
                            &context,
                            StatusCode::NOT_FOUND,
                            "404 page not found\n",
                        ),
                        GateDenial::GuestInactive => {
                            problem_response(&request, &context, 401, "Unauthorized", "")
                        }
                        GateDenial::CsrfOrOriginRejected => plain(
                            &request,
                            &context,
                            StatusCode::FORBIDDEN,
                            "origin not allowed\n",
                        ),
                        GateDenial::MailboxBlocked => plain(
                            &request,
                            &context,
                            StatusCode::FORBIDDEN,
                            "mailbox access suspended\n",
                        ),
                        GateDenial::NoPrimaryMailbox => plain(
                            &request,
                            &context,
                            StatusCode::FORBIDDEN,
                            "no primary mailbox\n",
                        ),
                        GateDenial::DeviceRevoked
                        | GateDenial::DeviceLockdown
                        | GateDenial::PolicyBlocked { .. }
                        | GateDenial::EntitlementDenied(_)
                        | GateDenial::StepUpRequired { .. }
                        | GateDenial::AuthMethodDisabled(_)
                        | GateDenial::TlsRequired
                        | GateDenial::DeviceBoundRefused => {
                            plain(&request, &context, StatusCode::FORBIDDEN, "forbidden\n")
                        }
                        GateDenial::Unavailable(_) | GateDenial::EdgeRateLimited => plain(
                            &request,
                            &context,
                            StatusCode::SERVICE_UNAVAILABLE,
                            "service unavailable\n",
                        ),
                        _ => plain(
                            &request,
                            &context,
                            StatusCode::UNAUTHORIZED,
                            "invalid token\n",
                        ),
                    };
                }
            };
            let identity = admission.to_push_identity();
            let has = |name: &str, want: &str| {
                request
                    .headers()
                    .get_all(name)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .flat_map(|v| v.split(','))
                    .any(|v| v.trim().eq_ignore_ascii_case(want))
            };
            let error = if !has("connection", "upgrade") {
                Some((400, "Bad Request\n"))
            } else if !has("upgrade", "websocket") {
                Some((426, "Upgrade Required\n"))
            } else if request.method() != Method::GET {
                Some((405, "Method Not Allowed\n"))
            } else if !has("sec-websocket-version", "13") {
                Some((400, "Bad Request\n"))
            } else {
                use base64::Engine;
                let valid = request
                    .headers()
                    .get("sec-websocket-key")
                    .and_then(|v| {
                        base64::engine::general_purpose::STANDARD
                            .decode(v.as_bytes())
                            .ok()
                    })
                    .is_some_and(|v| v.len() == 16);
                if valid {
                    None
                } else {
                    Some((400, "Bad Request\n"))
                }
            };
            if let Some((status, body)) = error {
                let mut response = plain(
                    &request,
                    &context,
                    StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
                    body,
                );
                response.headers_mut().insert(
                    "sec-websocket-version",
                    hyper::header::HeaderValue::from_static("13"),
                );
                if status == 426 {
                    response.headers_mut().insert(
                        "upgrade",
                        hyper::header::HeaderValue::from_static("websocket"),
                    );
                }
                return response;
            }
            let user = admission.user_id();
            let Some(mailbox_id) = admission.primary_mailbox() else {
                return plain(
                    &request,
                    &context,
                    StatusCode::FORBIDDEN,
                    "no primary mailbox\n",
                );
            };
            let mailbox = mailbox_id.get();
            let Ok(actor) = ActorId::new(user) else {
                return plain(
                    &request,
                    &context,
                    StatusCode::FORBIDDEN,
                    "no primary mailbox\n",
                );
            };
            let mut handshake = Request::builder()
                .method("GET")
                .uri(request.uri())
                .body(())
                .expect("request head");
            *handshake.headers_mut() = request.headers().clone();
            handshake.headers_mut().insert(
                "sec-websocket-version",
                hyper::header::HeaderValue::from_static("13"),
            );
            let Ok(response) = tungstenite::handshake::server::create_response(&handshake) else {
                return plain(&request, &context, StatusCode::BAD_REQUEST, "Bad Request\n");
            };
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(upgraded) = upgrade.await else { return };
                let config = tungstenite::protocol::WebSocketConfig::default()
                    .read_buffer_size(4096)
                    .write_buffer_size(4096)
                    .max_message_size(Some(10 * 1024 * 1024))
                    .max_frame_size(Some(10 * 1024 * 1024));
                let mut socket = WebSocketStream::from_raw_socket(
                    TokioIo::new(upgraded),
                    Role::Server,
                    Some(config),
                )
                .await;
                let scope = MailboxAuthContext::from_authenticated_session(
                    actor,
                    mailbox_id,
                    Generation(1),
                );
                let mut channels = ["tag", "calendar", "contact", "task"]
                    .map(|name| format!("{name}:{mailbox}"))
                    .to_vec();
                channels.push("session_revoke".into());
                let pool = commands.tx_factory.app_pool();
                for (app, prefix) in [("drive", "drive-watch"), ("chat", "chat"), ("meet", "meet")]
                {
                    if check_push_app_entitlement(pool, user, admission.is_guest(), app)
                        .await
                        .unwrap_or(false)
                    {
                        channels.push(format!("{prefix}:{user}"));
                    }
                }
                let drive_alarm =
                    check_push_app_entitlement(pool, user, admission.is_guest(), "drive")
                        .await
                        .unwrap_or(false)
                        && drive_admin(&commands.tx_factory, scope.actor()).await;
                if drive_alarm {
                    channels.push("drive-alarm".into());
                }
                let chat = channels.contains(&format!("chat:{user}"));
                let mut subscribed_apps: Vec<&'static str> = Vec::new();
                if chat {
                    subscribed_apps.push("chat");
                }
                if channels.iter().any(|c| c.starts_with("meet:")) {
                    subscribed_apps.push("meet");
                }
                if channels
                    .iter()
                    .any(|c| c.starts_with("drive-") || c == "drive-alarm")
                {
                    subscribed_apps.push("drive");
                }
                let Ok(mut subscription) = hub.subscribe(channels).await else {
                    return;
                };
                let (close, mut closed) = tokio::sync::watch::channel(false);
                let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                    let _ = close.send(true);
                });
                let _connection = registry.register(user, Some(mailbox), chat, close.clone());
                let _session = commands.denylist.as_ref().and_then(|d| {
                    jiff::Timestamp::from_second(identity.issued_at())
                        .ok()
                        .map(|iat| {
                            d.register_session(
                                user,
                                iat,
                                identity.token_id(),
                                identity.token_family(),
                                close,
                            )
                        })
                });
                // A revoke between authentication and LISTEN/registration cannot
                // escape through a missed notification or a stale cache snapshot.
                if let Err(denial) = gate.revalidate_push_frame(&admission).await {
                    let _ = socket.close(Some(close_frame_for_denial(&denial))).await;
                    return;
                }
                let (restart_tx, mut restart_rx) =
                    tokio::sync::watch::channel::<Option<&'static str>>(None);
                // Keep a clone of `restart_tx` alive for the full socket lifetime
                // so when `sync_hub` is `None` (legacy fallback), `restart_rx`
                // never resolves to `Err(RecvError)` and closes the socket.
                let _restart_tx_keepalive = restart_tx.clone();
                let restart_close: Arc<dyn Fn(&'static str) + Send + Sync> = Arc::new(move |r| {
                    let _ = restart_tx.send(Some(r));
                });
                let (hub_guard, mut hub_control_rx, hub_wakeups, mut hub_ephemeral_rx) =
                    match sync_hub.as_ref().map(|sh| {
                        sh.register_connection(
                            user,
                            Some(mailbox),
                            identity.is_guest(),
                            restart_close,
                        )
                        .split()
                    }) {
                        Some((g, c, w, e)) => (Some(g), Some(c), Some(w), Some(e)),
                        None => (None, None, None, None),
                    };
                let (attach_reply_tx, mut attach_reply_rx) =
                    tokio::sync::mpsc::channel::<String>(16);
                let attach_sem = Arc::new(tokio::sync::Semaphore::new(4));
                let mut batch = Vec::new();
                let mut deadline = None;
                let mut pong = tokio::time::Instant::now();
                let mut ping = tokio::time::interval_at(
                    pong + Duration::from_secs(30),
                    Duration::from_secs(30),
                );
                let mut revalidate_at = pong + jittered_revalidate_interval();
                loop {
                    let message = tokio::select! {
                        biased;
                        _=closed.changed()=>break,
                        res = restart_rx.changed(), if hub_guard.is_some() => {
                            if res.is_ok() {
                                let reason = restart_rx.borrow().unwrap_or("connection restart required");
                                let _ = socket
                                    .close(Some(CloseFrame {
                                        code: CloseCode::Restart,
                                        reason: reason.into(),
                                    }))
                                    .await;
                                break;
                            }
                            continue;
                        }
                        ctrl = async {
                            match hub_control_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let Some(ctrl) = ctrl else { continue };
                            match ctrl {
                                super::sync_hub::ControlMessage::ScopeRevoked(ev) => {
                                    if socket.send(Message::Text(ev.to_ws_frame().into())).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                super::sync_hub::ControlMessage::SessionRevoked => {
                                    let _ = socket.send(Message::Text("{\"@type\":\"SessionRevoked\"}\n".into())).await;
                                    break;
                                }
                                super::sync_hub::ControlMessage::OfflineWipe(payload) => {
                                    if socket.send(Message::Text(payload.into())).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                super::sync_hub::ControlMessage::Restart(reason) => {
                                    let _ = socket
                                        .close(Some(CloseFrame {
                                            code: CloseCode::Restart,
                                            reason: reason.into(),
                                        }))
                                        .await;
                                    break;
                                }
                            }
                        }
                        reply = attach_reply_rx.recv() => {
                            if let Some(reply) = reply {
                                if socket.send(Message::Text(reply.into())).await.is_err() {
                                    break;
                                }
                            }
                            continue;
                        }
                        wakeup = async {
                            match hub_wakeups.as_ref() {
                                Some(w) => w.next_one().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            if socket.send(Message::Text(wakeup.to_ws_frame().into())).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        ephem = async {
                            match hub_ephemeral_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            if let Some(payload) = ephem {
                                if socket
                                    .send(Message::Text(
                                        format!("{{\"@type\":\"ChatEvent\",\"event\":{payload}}}\n")
                                            .into(),
                                    ))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            continue;
                        }
                        _=tokio::time::sleep_until(pong+Duration::from_secs(70))=>break,
                        _=ping.tick()=>{if socket.send(Message::Ping(Vec::new().into())).await.is_err(){break}continue},
                        _=tokio::time::sleep_until(revalidate_at)=>{
                            revalidate_at = tokio::time::Instant::now() + jittered_revalidate_interval();
                            let now_secs = jiff::Timestamp::now().as_second();
                            let mut allowed = gate
                                .revalidate_push_session(&admission, &subscribed_apps, now_secs)
                                .await
                                .is_ok();
                            if drive_alarm {allowed &=drive_admin(&commands.tx_factory,scope.actor()).await;}
                            if !allowed {let _=socket.close(Some(CloseFrame{code:CloseCode::Policy,reason:"authorization changed".into()})).await;break}
                            continue
                        },
                        _=tokio::time::sleep_until(deadline.unwrap_or_else(||tokio::time::Instant::now()+Duration::from_secs(3600))),if deadline.is_some()=>{
                            for frame in state_frames(&commands.tx_factory,&scope,&batch).await {if socket.send(Message::Text(frame.into())).await.is_err(){return}}
                            batch.clear();deadline=None;continue
                        },
                        event=subscription.events.recv()=>{
                            let Some(event)=event else {break};
                            if event.channel=="session_revoke" {
                                if revoked_payload(&event.payload,&identity) {let _=socket.send(Message::Text("{\"@type\":\"SessionRevoked\"}\n".into())).await;break}
                                continue
                            }
                            if ["tag:","calendar:","contact:","task:"].iter().any(|p|event.channel.starts_with(p)) {batch.push(event.payload);deadline.get_or_insert_with(||tokio::time::Instant::now()+Duration::from_millis(20));continue}
                            let Some(payload)=super::reply::go_compact(&event.payload) else {continue};
                            let kind=if event.channel.starts_with("chat:"){"ChatEvent"}else if event.channel.starts_with("meet:"){"MeetEvent"}else if event.channel=="drive-alarm"{"DriveAlarm"}else{"DriveWatch"};
                            if socket.send(Message::Text(format!("{{\"@type\":\"{kind}\",\"event\":{payload}}}\n").into())).await.is_err(){break}continue
                        },
                        message=socket.next()=>match message {
                            Some(Ok(message))=>message,
                            Some(Err(tungstenite::Error::Capacity(_)))=>{let _=socket.close(Some(CloseFrame{code:CloseCode::Size,reason:"".into()})).await;break},
                            _=>break,
                        }
                    };
                    let data = match message {
                        Message::Pong(_) => {
                            pong = tokio::time::Instant::now();
                            continue;
                        }
                        Message::Ping(_) => {
                            let _ = socket.flush().await;
                            continue;
                        }
                        Message::Close(_) => {
                            let _ = socket.flush().await;
                            break;
                        }
                        Message::Text(text) => text.as_bytes().to_vec(),
                        Message::Binary(data) => data.to_vec(),
                        _ => continue,
                    };
                    if let Err(denial) = gate.revalidate_push_frame(&admission).await {
                        let _ = socket.close(Some(close_frame_for_denial(&denial))).await;
                        break;
                    }
                    let Some(env) = super::ws_request::decode(&data) else {
                        continue;
                    };
                    let reply=match env.kind.as_str() {
                        "WebSocketPushEnable"=>continue,"WebSocketPushDisable"=>r#"{"@type":"error"}"#.to_owned(),
                        "ScopeAttach" => {
                            let Some(raw_scopes) = env.scopes else {
                                let err = super::ws_request::request_error(
                                    &env.id,
                                    "invalidArguments",
                                    "scopes array is required",
                                );
                                if socket.send(Message::Text(err.into())).await.is_err() {
                                    break;
                                }
                                continue;
                            };
                            let (Some(sh), Some(conn_id)) = (sync_hub.clone(), hub_guard.as_ref().map(|c| c.id)) else {
                                let err = super::ws_request::request_error_status(
                                    &env.id,
                                    "serverFail",
                                    503,
                                    "sync wakeup hub unavailable",
                                );
                                if socket.send(Message::Text(err.into())).await.is_err() {
                                    break;
                                }
                                continue;
                            };
                            let Ok(permit) = attach_sem.clone().try_acquire_owned() else {
                                let err = super::ws_request::request_error_status(
                                    &env.id,
                                    "limit",
                                    429,
                                    "too many concurrent ScopeAttach requests",
                                );
                                if socket.send(Message::Text(err.into())).await.is_err() {
                                    break;
                                }
                                continue;
                            };
                            let attach_op_seq = sh.begin_attach_op(conn_id);
                            let reply_tx = attach_reply_tx.clone();
                            let req_id = env.id.clone();
                            let gate_check = gate.clone();
                            let adm_check = admission.clone();
                            let restart_cb = _restart_tx_keepalive.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let mut valid = Vec::with_capacity(raw_scopes.len());
                                let mut invalid_denied = Vec::new();
                                for rs in raw_scopes {
                                    if let Some(kind) = super::sync_hub::ScopeKind::parse(&rs.scope_kind) {
                                        valid.push(super::sync_hub::ScopeDescriptor {
                                            kind,
                                            raw_id: rs.scope_id,
                                        });
                                    } else {
                                        invalid_denied.push(serde_json::json!({
                                            "scopeKind": rs.scope_kind,
                                            "scopeId": rs.scope_id,
                                            "reason": "invalid_scope_kind"
                                        }));
                                    }
                                }
                                let outcome = sh
                                    .attach_scopes_with_seq_checked(
                                        conn_id,
                                        &valid,
                                        attach_op_seq,
                                        || async {
                                            gate_check
                                                .revalidate_push_frame(&adm_check)
                                                .await
                                                .is_err()
                                        },
                                    )
                                    .await;
                                // Session revocation is verified BEFORE installing scopes into
                                // `scope_index` so a revoked session never becomes routable.
                                if outcome.session_revoked {
                                    let _ = restart_cb.send(Some("session revoked during attach"));
                                    return;
                                }
                                let mut res = outcome.result;
                                if invalid_denied.is_empty() {
                                    let _ = reply_tx
                                        .send(super::sync_hub::format_scope_attach_response(
                                            &req_id, &res,
                                        ))
                                        .await;
                                } else {
                                    let attached: Vec<serde_json::Value> = res
                                        .attached
                                        .drain(..)
                                        .map(|s| {
                                            serde_json::json!({
                                                "scopeKind": s.kind.as_str(),
                                                "scopeId": s.raw_id
                                            })
                                        })
                                        .collect();
                                    let mut denied: Vec<serde_json::Value> = res
                                        .denied
                                        .drain(..)
                                        .map(|d| {
                                            serde_json::json!({
                                                "scopeKind": d.scope_kind.as_str(),
                                                "scopeId": d.scope_id,
                                                "reason": d.reason
                                            })
                                        })
                                        .collect();
                                    denied.extend(invalid_denied);
                                    let mut obj = serde_json::Map::new();
                                    obj.insert("@type".into(), serde_json::json!("ScopeAttachResponse"));
                                    if !req_id.is_empty() {
                                        obj.insert("requestId".into(), serde_json::json!(req_id));
                                    }
                                    obj.insert("attached".into(), serde_json::Value::Array(attached));
                                    obj.insert("denied".into(), serde_json::Value::Array(denied));
                                    let _ = reply_tx.send(serde_json::Value::Object(obj).to_string()).await;
                                }
                            });
                            continue;
                        }
                        "ScopeDetach" => {
                            let Some(raw_scopes) = env.scopes else {
                                let err = super::ws_request::request_error(
                                    &env.id,
                                    "invalidArguments",
                                    "scopes array is required",
                                );
                                if socket.send(Message::Text(err.into())).await.is_err() {
                                    break;
                                }
                                continue;
                            };
                            let detached = if let Some(hc) = hub_guard.as_ref() {
                                let valid: Vec<super::sync_hub::ScopeDescriptor> = raw_scopes
                                    .into_iter()
                                    .filter_map(|rs| {
                                        super::sync_hub::ScopeKind::parse(&rs.scope_kind).map(
                                            |kind| super::sync_hub::ScopeDescriptor {
                                                kind,
                                                raw_id: rs.scope_id,
                                            },
                                        )
                                    })
                                    .collect();
                                hc.detach_scopes(&valid)
                            } else {
                                Vec::new()
                            };
                            super::sync_hub::format_scope_detach_response(&env.id, &detached)
                        }
                        "Request" => super::ws_request::execute(&commands, &identity, &env).await,
                        _=>r#"{"@type":"error","type":"urn:ietf:params:jmap:error:unknownType","status":400,"detail":"unknown @type"}"#.to_owned(),
                    };
                    if socket.send(Message::Text(reply.into())).await.is_err() {
                        break;
                    }
                }
            });
            response.map(|_| {
                Full::new(bytes::Bytes::new())
                    .map_err(|n| match n {})
                    .boxed()
            })
        })
    }
}
pub(super) async fn drive_admin(
    tx_factory: &setjoin_authz::principals::TxFactory,
    actor: ActorId,
) -> bool {
    let Ok(principal) = tx_factory.mint_capability_user(actor, "", "").await else {
        return false;
    };
    let user = actor.get();
    tx_factory
        .run_user_read_pipelined(
            &principal,
            "SELECT drive_has_admin_perm($1,'drive.view') OR drive_has_admin_perm($1,'drive.manage')",
            &[(&user, Type::INT8)],
        )
        .await
        .is_ok_and(|r| r.first().and_then(|row| row.try_get::<_, bool>(0).ok()) == Some(true))
}

fn close_frame_for_denial(denial: &GateDenial) -> CloseFrame {
    let (code, reason) = match denial {
        GateDenial::DenylistUnavailable | GateDenial::Unavailable(_) => {
            (CloseCode::Restart, "session verification unavailable")
        }
        GateDenial::DeviceRevoked => (CloseCode::Policy, "device access revoked"),
        GateDenial::MailboxBlocked => (CloseCode::Policy, "mailbox access suspended"),
        _ => (CloseCode::Policy, "session revoked"),
    };
    CloseFrame {
        code,
        reason: reason.into(),
    }
}
pub(super) fn revoked_payload(payload: &str, identity: &PushIdentity) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(payload) else {
        return false;
    };
    if value.get("user_id").and_then(|v| v.as_i64()) != Some(identity.user_id()) {
        return false;
    }
    match value.get("scope").and_then(|v| v.as_str()).unwrap_or("") {
        "jti" => value
            .get("jti")
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.is_empty() && v == identity.token_id()),
        "family" => value
            .get("family_id")
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.is_empty() && v == identity.token_family()),
        "all" => value
            .get("not_before")
            .and_then(|v| v.as_str())
            .and_then(|v| v.parse::<jiff::Timestamp>().ok())
            .is_some_and(|v| identity.issued_at() <= v.as_second()),
        _ => false,
    }
}

pub(super) fn cookie(headers: &hyper::HeaderMap) -> Option<String> {
    for value in headers.get_all("cookie") {
        for part in value.to_str().ok()?.split(';') {
            if let Some(("access_token", value)) = part.trim().split_once('=') {
                let value = value.trim().trim_matches('"');
                return (!value.is_empty()).then(|| value.to_owned());
            }
        }
    }
    None
}

pub(super) fn plain(
    request: &Request<Body>,
    context: &RequestContext,
    status: hyper::StatusCode,
    body: &'static str,
) -> Response<Body> {
    let mut nonce = [0; 16];
    let _ = getrandom::getrandom(&mut nonce);
    let id = super::reply::request_id(request.headers().get("x-request-id"), nonce);
    let mut response = super::reply::response(body.into(), context.identity.proto, id);
    *response.status_mut() = status;
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

pub(super) async fn state_frames(
    tx: &setjoin_authz::principals::TxFactory,
    scope: &setjoin_pg::MailboxAuthContext,
    payloads: &[String],
) -> Vec<String> {
    use serde_json::{json, Value};
    let (mut valid, mut calendar, mut contact, mut task) = (false, false, false, false);
    let mut frames = Vec::new();
    for payload in payloads {
        let Ok(Value::Object(value)) = serde_json::from_str::<Value>(payload) else {
            continue;
        };
        if value
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|s| matches!(s, "offline.wipe" | "capsChanged" | "MailWorkEvent"))
        {
            frames.push(payload.clone());
            continue;
        }
        valid |= value.contains_key("state");
        let event = value.get("event").and_then(Value::as_str).unwrap_or("");
        calendar |= event.contains("event")
            || event.starts_with("calendar")
            || matches!(event, "rsvp" | "itip_reply" | "itip_cancel")
            || value.contains_key("calendar_id")
            || value.contains_key("event_id");
        contact |= value.contains_key("contact_id");
        task |= value.contains_key("task_id");
    }
    if valid || calendar || contact || task {
        let tokens = super::push_tokens(tx, scope).await;
        let mut changed = json!({"Email":tokens[0],"Mailbox":tokens[1],"Thread":tokens[2]});
        if calendar {
            changed["Calendar"] = json!(tokens[3]);
            changed["CalendarEvent"] = json!(tokens[3]);
        }
        if contact {
            changed["Contact"] = json!(tokens[4]);
        }
        if task {
            changed["Task"] = json!(tokens[5]);
        }
        frames.push(
            json!({"@type":"StateChange","changed":{scope.mailbox().decimal():changed}})
                .to_string(),
        );
    }
    frames
}

pub(super) fn problem_response(
    request: &Request<Body>,
    context: &RequestContext,
    status: u16,
    detail: &str,
    instance: &str,
) -> Response<Body> {
    let mut nonce = [0; 16];
    let _ = getrandom::getrandom(&mut nonce);
    let id = super::reply::request_id(request.headers().get("x-request-id"), nonce);
    let body = crate::problem::Problem::new(status, detail)
        .instance(instance)
        .body();
    let mut response = super::reply::response(body, context.identity.proto, id);
    *response.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/problem+json"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn revalidate_jitter_stays_within_bounds_and_varies() {
        let min = Duration::from_secs(240);
        let max = Duration::from_secs(360);
        let mut seen = HashSet::new();
        for _ in 0..256 {
            let d = jittered_revalidate_interval();
            assert!(
                (min..=max).contains(&d),
                "jittered revalidate interval {d:?} outside [{min:?}, {max:?}]"
            );
            seen.insert(d);
        }
        assert!(
            seen.len() > 16,
            "expected varied jittered intervals, only saw {} distinct values",
            seen.len()
        );
    }

    #[tokio::test]
    async fn websocket_route_maps_policy_gate_denials() {
        use setjoin_pg::{AppPool, WorkerPool};

        struct DummyKeys;
        impl crate::jmap::token::KeySource for DummyKeys {
            async fn key(&self, _kid: &str) -> Option<setjoin_authz::token::VerifyingKey> {
                None
            }
        }
        struct MockGate {
            belt: Result<(), GateDenial>,
            admit: Result<(), GateDenial>,
        }
        impl PushPolicyGate for MockGate {
            fn check_optional_guest_belt<'a>(
                &'a self, _h: &'a hyper::HeaderMap, _m: &'a str, _p: &'a str, _s: ProtocolSurface,
            ) -> GateBoxFuture<'a, Result<(), GateDenial>> {
                let res = self.belt.clone();
                Box::pin(async move { res })
            }
            fn admit<'a>(&'a self, _r: &'a GateRequest<'a>) -> GateBoxFuture<'a, Result<GateAdmission, GateDenial>> {
                let res = match &self.admit {
                    Ok(()) => Err(GateDenial::InvalidCredential),
                    Err(d) => Err(d.clone()),
                };
                Box::pin(async move { res })
            }
            fn revalidate_push_session<'a>(&'a self, _a: &'a GateAdmission, _apps: &'a [&'a str], _now: i64) -> GateBoxFuture<'a, Result<(), GateDenial>> {
                Box::pin(async { Ok(()) })
            }
            fn revalidate_push_frame<'a>(&'a self, _a: &'a GateAdmission) -> GateBoxFuture<'a, Result<(), GateDenial>> {
                Box::pin(async { Ok(()) })
            }
        }

        let app = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let worker = WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let tx_factory = setjoin_authz::principals::TxFactory::without_listener(app.clone(), None);
        let cmds = Arc::new(JmapCommands {
            services: None,
            exec: app,
            worker: Some(worker),
            keys: DummyKeys,
            issuer: "iss".into(),
            denylist: None,
            tx_factory,
        });
        let ctx = RequestContext {
            identity: crate::ClientIdentity {
                client_ip: "127.0.0.1".parse().unwrap(),
                proto: "https",
            },
            upstream: crate::Upstream::disabled(),
        };
        let empty = || http_body_util::Empty::<bytes::Bytes>::new().map_err(|n| match n {}).boxed();

        for (belt, expected) in [
            (Err(GateDenial::GuestNotFound), 404),
            (Err(GateDenial::GuestInactive), 401),
            (Err(GateDenial::Unavailable("down".into())), 503),
        ] {
            let mut ws = WebSocketRoute::new(cmds.clone(), String::new());
            ws.policy_gate = Some(Arc::new(MockGate { belt, admit: Ok(()) }));
            let req = Request::get("/jmap/ws").body(empty()).unwrap();
            assert_eq!(ws.handle(req, ctx.clone()).await.status().as_u16(), expected);
        }

        for (admit, expected) in [
            (Err(GateDenial::GuestNotFound), 404),
            (Err(GateDenial::GuestInactive), 401),
            (Err(GateDenial::CsrfOrOriginRejected), 403),
            (Err(GateDenial::MailboxBlocked), 403),
            (Err(GateDenial::NoPrimaryMailbox), 403),
            (Err(GateDenial::DeviceRevoked), 403),
            (Err(GateDenial::Unavailable("down".into())), 503),
            (Err(GateDenial::InvalidCredential), 401),
        ] {
            let mut ws = WebSocketRoute::new(cmds.clone(), String::new());
            ws.policy_gate = Some(Arc::new(MockGate { belt: Ok(()), admit }));
            let req = Request::get("/jmap/ws")
                .header(hyper::header::COOKIE, "access_token=tok")
                .body(empty())
                .unwrap();
            assert_eq!(ws.handle(req, ctx.clone()).await.status().as_u16(), expected);
        }
    }

    #[test]
    fn jitter_duration_respects_zero_percent_and_custom_bounds() {
        let base = Duration::from_secs(10);
        assert_eq!(jitter_duration(base, 0), base);
        for _ in 0..64 {
            let d = jitter_duration(base, 20);
            assert!(
                (Duration::from_secs(8)..=Duration::from_secs(12)).contains(&d),
                "jittered duration {d:?} outside [8s, 12s]"
            );
        }
    }
}
