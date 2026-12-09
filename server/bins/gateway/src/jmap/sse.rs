//! JMAP RFC 8620 EventSource transport. Shares identity, state and connections with WS.
use super::{push::WebSocketRoute, token::KeySource, JmapCommands};
use crate::{Body, BoxFuture, Intercept, RequestContext};
use http_body_util::{BodyExt, StreamBody};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_authz::policy_gate::{
    check_push_app_entitlement, GateCredential, GateDenial, GateRequest, PolicyGate,
    ProtocolSurface,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_pg::MailboxAuthContext;
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

/// Default server-side minimum SSE keepalive interval (#390).
/// Keeps idle streams alive across load-balancer/NAT idle timers (AWS ALB 60s,
/// Azure LB 4m, NAT 350s) using SSE comment frames (`: keepalive\n\n`) when the
/// client sends no `ping` query parameter or a larger interval.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Default per-write stall timeout for SSE frames (120 s).
/// Applies per individual write so healthy idle streams survive past 120 s across
/// 30 s keepalives and reach jittered periodic re-validation (`[240s, 360s]`),
/// while genuinely stalled slow-client writes still abort (#390).
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct EventSourceRoute<K: KeySource + 'static> {
    pub commands: Arc<JmapCommands<K>>,
    pub hub: Arc<super::hub::PushHub>,
    pub sync_hub: Option<Arc<super::sync_hub::SyncWakeupHub>>,
    disable_sync_hub: bool,
    direct_dsn: String,
    lazy_sync_hub: Arc<std::sync::Mutex<Option<Arc<super::sync_hub::SyncWakeupHub>>>>,
    pub registry: setjoin_jmap::connections::ConnectionRegistry,
    clients: Arc<AtomicUsize>,
    max_clients: usize,
    production: bool,
    allowed_host: String,
    keepalive_interval: Option<Duration>,
    stream_write_deadline: Option<Duration>,
    devices: Arc<setjoin_authz::device_cache::DeviceCache>,
    worker: Option<setjoin_pg::WorkerPool>,
    policy_gate: Option<Arc<dyn super::push::PushPolicyGate>>,
}
impl<K: KeySource + 'static> EventSourceRoute<K> {
    pub fn new(ws: &WebSocketRoute<K>) -> Self {
        Self {
            commands: ws.commands.clone(),
            hub: ws.hub.clone(),
            sync_hub: ws.sync_hub.clone(),
            disable_sync_hub: ws.disable_sync_hub,
            direct_dsn: ws.direct_dsn.clone(),
            lazy_sync_hub: ws.lazy_sync_hub.clone(),
            registry: ws.registry.clone(),
            clients: ws.clients.clone(),
            max_clients: ws.max_clients,
            production: ws.production,
            allowed_host: ws.allowed_host.clone(),
            keepalive_interval: Some(DEFAULT_KEEPALIVE_INTERVAL),
            stream_write_deadline: None,
            devices: ws.devices.clone(),
            worker: ws.worker.clone(),
            policy_gate: ws.policy_gate.clone(),
        }
    }

    pub fn with_policy_gate<G: setjoin_authz::token::KeySource + 'static>(
        mut self,
        policy_gate: Arc<PolicyGate<G>>,
    ) -> Self {
        self.policy_gate = Some(policy_gate);
        self
    }

    fn resolve_policy_gate(&self) -> Arc<dyn super::push::PushPolicyGate> {
        self.policy_gate.clone().unwrap_or_else(|| {
            super::push::build_fallback_policy_gate(
                &self.commands,
                &self.devices,
                self.worker.as_ref(),
            )
        })
    }

    pub fn with_keepalive_interval(mut self, interval: Option<Duration>) -> Self {
        self.keepalive_interval = interval.filter(|d| !d.is_zero());
        self
    }

    /// Optional whole-stream write deadline (used for frozen-Go `http.Server.WriteTimeout`
    /// conformance replays). Production defaults to `None` (per-write `DEFAULT_WRITE_TIMEOUT`).
    pub fn with_stream_write_deadline(mut self, deadline: Option<Duration>) -> Self {
        self.stream_write_deadline = deadline.filter(|d| !d.is_zero());
        self
    }

    pub fn with_sync_hub(mut self, sync_hub: Arc<super::sync_hub::SyncWakeupHub>) -> Self {
        self.disable_sync_hub = false;
        self.sync_hub = Some(sync_hub);
        self
    }

    fn resolve_sync_hub(&self) -> Option<Arc<super::sync_hub::SyncWakeupHub>> {
        if self.disable_sync_hub {
            return None;
        }
        if let Some(hub) = &self.sync_hub {
            return Some(hub.clone());
        }
        super::push::resolve_lazy_sync_hub(&self.lazy_sync_hub, &self.direct_dsn, &self.commands)
    }
}
impl<K: KeySource + 'static> Intercept for EventSourceRoute<K> {
    fn owns_policy_gate(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        matches!(*r.method(), Method::GET | Method::HEAD) && r.uri().path() == "/jmap/eventsource"
    }
    fn shutdown(&self) {
        self.registry.shutdown();
        if let Some(hub) = &self.sync_hub {
            hub.shutdown();
        }
        if let Ok(guard) = self.lazy_sync_hub.lock() {
            if let Some(hub) = guard.as_ref() {
                hub.shutdown();
            }
        }
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let commands = self.commands.clone();
        let hub = self.hub.clone();
        let sync_hub = self.resolve_sync_hub();
        let registry = self.registry.clone();
        let gate = self.resolve_policy_gate();
        let clients = self.clients.clone();
        let max = if self.max_clients == 0 {
            1000
        } else {
            self.max_clients
        };
        let production = self.production;
        let allowed_host = self.allowed_host.clone();
        let keepalive_interval = self.keepalive_interval;
        let stream_write_deadline = self.stream_write_deadline;
        Box::pin(async move {
            let stream_deadline = stream_write_deadline.map(|d| tokio::time::Instant::now() + d);
            let bearer = r
                .headers()
                .get("authorization")
                .and_then(|h| h.to_str().ok())
                .and_then(|h| h.strip_prefix("Bearer "))
                .map(str::to_owned);
            let from_cookie = bearer.is_none();
            let token = bearer.or_else(|| super::push::cookie(r.headers()));
            let Some(token) = token.filter(|s| !s.is_empty()) else {
                return super::push::plain(
                    &r,
                    &c,
                    StatusCode::UNAUTHORIZED,
                    "missing access_token\n",
                );
            };
            let req_method = r.method().as_str().to_owned();
            let req_path = r
                .uri()
                .path_and_query()
                .map_or("/", |pq| pq.as_str())
                .to_owned();
            let user_agent = r
                .headers()
                .get("user-agent")
                .and_then(|h| h.to_str().ok())
                .unwrap_or("")
                .to_owned();
            // Step 5 outer guest belt via PolicyGate before cookie-origin checks (#679).
            if let Err(denial) = gate
                .check_optional_guest_belt(
                    r.headers(),
                    &req_method,
                    &req_path,
                    ProtocolSurface::Sse,
                )
                .await
            {
                return match denial {
                    GateDenial::GuestNotFound | GateDenial::GuestRefused => {
                        super::push::plain(&r, &c, StatusCode::NOT_FOUND, "404 page not found\n")
                    }
                    GateDenial::GuestInactive => {
                        super::push::problem_response(&r, &c, 401, "Unauthorized", "")
                    }
                    _ => super::push::problem_response(&r, &c, 503, "service unavailable", ""),
                };
            }
            // #356a: only the selected credential is verified (ES256, HS256 or
            // SM2); an unused ambient cookie never influences a Bearer request.
            let proof_body = crate::http_gate::capture_device_proof_body(&mut r).await;
            let admission = match gate
                .admit(&GateRequest {
                    surface: ProtocolSurface::Sse,
                    credential: GateCredential::Jwt {
                        token: &token,
                        from_cookie,
                    },
                    client_ip: c.identity.client_ip,
                    user_agent: &user_agent,
                    method: &req_method,
                    path: &req_path,
                    scheme: c.identity.proto,
                    allowed_origin_host: &allowed_host,
                    production,
                    headers: Some(r.headers()),
                    body: proof_body.as_deref(),
                    tls_active: c.identity.proto == "https",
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
                        GateDenial::GuestNotFound | GateDenial::GuestRefused => super::push::plain(
                            &r,
                            &c,
                            StatusCode::NOT_FOUND,
                            "404 page not found\n",
                        ),
                        GateDenial::GuestInactive => {
                            super::push::problem_response(&r, &c, 401, "Unauthorized", "")
                        }
                        GateDenial::CsrfOrOriginRejected => super::push::plain(
                            &r,
                            &c,
                            StatusCode::FORBIDDEN,
                            "origin not allowed\n",
                        ),
                        GateDenial::MailboxBlocked => super::push::plain(
                            &r,
                            &c,
                            StatusCode::FORBIDDEN,
                            "mailbox access suspended\n",
                        ),
                        GateDenial::NoPrimaryMailbox => super::push::plain(
                            &r,
                            &c,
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
                            super::push::plain(&r, &c, StatusCode::FORBIDDEN, "forbidden\n")
                        }
                        GateDenial::Unavailable(_) | GateDenial::EdgeRateLimited => {
                            super::push::problem_response(&r, &c, 503, "service unavailable", "")
                        }
                        _ => {
                            super::push::plain(&r, &c, StatusCode::UNAUTHORIZED, "invalid token\n")
                        }
                    };
                }
            };
            let auth = admission.to_push_identity();
            let over = clients.fetch_add(1, Ordering::SeqCst) >= max;
            let permit = super::push::Permit(clients);
            if over {
                return super::push::plain(
                    &r,
                    &c,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many connections\n",
                );
            }
            let user = admission.user_id();
            let Ok(actor) = ActorId::new(user) else {
                return super::push::plain(&r, &c, StatusCode::FORBIDDEN, "no primary mailbox\n");
            };
            let mailbox = if admission.is_guest() {
                None
            } else {
                let Some(mb) = admission.primary_mailbox().map(MailboxId::get) else {
                    return super::push::plain(
                        &r,
                        &c,
                        StatusCode::FORBIDDEN,
                        "no primary mailbox\n",
                    );
                };
                Some(mb)
            };
            let scope = mailbox
                .and_then(|m| MailboxId::new(m).ok())
                .map(|m| MailboxAuthContext::from_authenticated_session(actor, m, Generation(1)));
            let mut channels = Vec::new();
            if let Some(mailbox) = mailbox {
                channels.extend(
                    ["tag", "calendar", "contact", "task"].map(|p| format!("{p}:{mailbox}")),
                );
            }
            channels.push("session_revoke".into());
            let pool = commands.tx_factory.app_pool();
            for (app, prefix) in [("drive", "drive-watch"), ("chat", "chat"), ("meet", "meet")] {
                if check_push_app_entitlement(pool, user, admission.is_guest(), app)
                    .await
                    .unwrap_or(false)
                {
                    channels.push(format!("{prefix}:{user}"));
                }
            }
            let drive_alarm = check_push_app_entitlement(pool, user, admission.is_guest(), "drive")
                .await
                .unwrap_or(false)
                && super::push::drive_admin(&commands.tx_factory, actor).await;
            if drive_alarm {
                channels.push("drive-alarm".into());
            }
            let mut subscribed_apps: Vec<&'static str> = Vec::new();
            if channels.iter().any(|c| c.starts_with("chat:")) {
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
            let subscription = hub.subscribe(channels.clone()).await;
            let (close, mut closed) = tokio::sync::watch::channel(false);
            let close: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                let _ = close.send(true);
            });
            let connection = registry.register(
                user,
                mailbox,
                channels.contains(&format!("chat:{user}")),
                close.clone(),
            );
            let session = commands.denylist.as_ref().and_then(|d| {
                jiff::Timestamp::from_second(auth.issued_at())
                    .ok()
                    .map(|iat| {
                        d.register_session(user, iat, auth.token_id(), auth.token_family(), close)
                    })
            });
            if *closed.borrow() || gate.revalidate_push_frame(&admission).await.is_err() {
                return super::push::plain(&r, &c, StatusCode::UNAUTHORIZED, "invalid token\n");
            }
            let filter_raw = query(r.uri().query().unwrap_or(""), "types");
            let filter: Option<HashSet<String>> =
                if filter_raw.trim().is_empty() || filter_raw.trim() == "*" {
                    None
                } else {
                    Some(
                        filter_raw
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect(),
                    )
                };
            let ping_duration = ping_interval(&query(r.uri().query().unwrap_or(""), "ping"));
            let ping_secs = ping_duration.map_or(0, |d| d.as_secs());
            let mut initial = String::new();
            if let Some(scope) = &scope {
                let tokens = super::push_tokens(&commands.tx_factory, scope).await;
                let data = serde_json::json!({"@type":"StateChange","changed":{scope.mailbox().decimal():{"Email":tokens[0],"Mailbox":tokens[1],"Thread":tokens[2],"Calendar":tokens[3],"CalendarEvent":tokens[3],"Contact":tokens[4],"Task":tokens[5]}}});
                initial = state_event(&data.to_string(), filter.as_ref()).unwrap_or_default();
            }
            let close_after = query(r.uri().query().unwrap_or(""), "closeafter") == "state";
            let (send, receive) = tokio::sync::mpsc::channel::<
                Result<hyper::body::Frame<bytes::Bytes>, crate::BoxError>,
            >(1);
            let aborted = Arc::new(AtomicBool::new(false));
            let output = StreamOutput {
                send,
                stream_deadline,
                write_timeout: DEFAULT_WRITE_TIMEOUT,
                aborted: aborted.clone(),
            };
            let task = tokio::spawn(async move {
                let (_permit, _connection, _session) = (permit, connection, session);
                let Ok(mut subscription) = subscription else {
                    return;
                };
                let (restart_tx, mut restart_rx) =
                    tokio::sync::watch::channel::<Option<&'static str>>(None);
                // Keep a clone alive for the full stream lifetime so `sync_hub == None`
                // never drops `restart_tx` and terminates legacy SSE connections.
                let _restart_tx_keepalive = restart_tx.clone();
                let restart_close: Arc<dyn Fn(&'static str) + Send + Sync> = Arc::new(move |r| {
                    let _ = restart_tx.send(Some(r));
                });
                let (hub_guard, mut hub_control_rx, hub_wakeups, mut hub_ephemeral_rx) =
                    match sync_hub.as_ref().map(|sh| {
                        sh.register_connection(user, mailbox, auth.is_guest(), restart_close)
                            .split()
                    }) {
                        Some((g, c, w, e)) => (Some(g), Some(c), Some(w), Some(e)),
                        None => (None, None, None, None),
                    };
                if auth.is_guest() {
                    if let Some(hc) = hub_guard.as_ref() {
                        let _ = hc.attach_guest_default_scopes().await;
                    }
                }
                if !initial.is_empty() && !write(&output, &mut closed, initial).await {
                    return;
                }
                if close_after {
                    return;
                }
                let mut ping = ping_duration.map(|duration| {
                    let mut timer =
                        tokio::time::interval_at(tokio::time::Instant::now() + duration, duration);
                    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    timer
                });
                let mut keepalive =
                    effective_keepalive(keepalive_interval, ping_duration).map(|duration| {
                        let mut timer = tokio::time::interval_at(
                            tokio::time::Instant::now() + duration,
                            duration,
                        );
                        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        timer
                    });
                let mut revalidate_at =
                    tokio::time::Instant::now() + super::push::jittered_revalidate_interval();
                loop {
                    let event = tokio::select! {
                        biased;
                        _=output.send.closed()=>break,
                        _=closed.changed()=>break,
                        res = restart_rx.changed(), if hub_guard.is_some() => {
                            if res.is_ok() {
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
                                    if !write(&output, &mut closed, ev.to_sse_frame()).await {
                                        break;
                                    }
                                    continue;
                                }
                                super::sync_hub::ControlMessage::SessionRevoked
                                | super::sync_hub::ControlMessage::Restart(_) => break,
                                super::sync_hub::ControlMessage::OfflineWipe(payload) => {
                                    if !write(&output, &mut closed, sse_frame("offline.wipe", &payload)).await {
                                        break;
                                    }
                                    continue;
                                }
                            }
                        }
                        wakeup = async {
                            match hub_wakeups.as_ref() {
                                Some(w) => w.next_one().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let ok = tokio::select! {
                                biased;
                                res = restart_rx.changed(), if hub_guard.is_some() => {
                                    if res.is_ok() {
                                        false
                                    } else {
                                        write(&output, &mut closed, wakeup.to_sse_frame()).await
                                    }
                                }
                                ok = write(&output, &mut closed, wakeup.to_sse_frame()) => ok,
                            };
                            if !ok {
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
                                if !write(&output, &mut closed, sse_frame("chat", &payload)).await {
                                    break;
                                }
                            }
                            continue;
                        }
                        _=tokio::time::sleep_until(revalidate_at)=>{
                            revalidate_at = tokio::time::Instant::now() + super::push::jittered_revalidate_interval();
                            let now_secs = jiff::Timestamp::now().as_second();
                            let mut allowed = gate
                                .revalidate_push_session(&admission, &subscribed_apps, now_secs)
                                .await
                                .is_ok();
                            if drive_alarm {allowed &=super::push::drive_admin(&commands.tx_factory,actor).await;}
                            if !allowed{break}
                            if admission.is_guest() {
                                if let Some(hc) = hub_guard.as_ref() {
                                    let _ = hc.attach_guest_default_scopes().await;
                                }
                            }
                            continue
                        },
                        _=async {match &mut keepalive {Some(timer)=>{timer.tick().await;},None=>std::future::pending().await}}=>{if !write(&output,&mut closed,": keepalive\n\n".to_owned()).await{break}continue},
                        _=async {match &mut ping {Some(timer)=>{timer.tick().await;},None=>std::future::pending().await}}=>{if !write(&output,&mut closed,format!("event: ping\ndata: {{\"interval\":{ping_secs}}}\n\n")).await{break}continue},
                        event=subscription.events.recv()=>match event {Some(e)=>e,None=>break},
                    };
                    if event.channel == "session_revoke" {
                        if super::push::revoked_payload(&event.payload, &auth) {
                            if let Some(rx) = hub_control_rx.as_mut() {
                                while let Ok(ctrl) = rx.try_recv() {
                                    if let super::sync_hub::ControlMessage::ScopeRevoked(ev) = ctrl
                                    {
                                        if !write(&output, &mut closed, ev.to_sse_frame()).await {
                                            break;
                                        }
                                    }
                                }
                            }
                            break;
                        }
                        continue;
                    }
                    if ["tag:", "calendar:", "contact:", "task:"]
                        .iter()
                        .any(|p| event.channel.starts_with(p))
                    {
                        let mut batch = vec![event.payload];
                        let end = tokio::time::Instant::now() + Duration::from_millis(20);
                        let mut pending = Vec::new();
                        let mut priority_controls = Vec::new();
                        loop {
                            tokio::select! {
                                biased;
                                _=output.send.closed()=>return,
                                _=closed.changed()=>return,
                                res = restart_rx.changed(), if hub_guard.is_some() => {
                                    if res.is_ok() {
                                        return;
                                    }
                                }
                                ctrl = async {
                                    match hub_control_rx.as_mut() {
                                        Some(rx) => rx.recv().await,
                                        None => std::future::pending().await,
                                    }
                                } => {
                                    if let Some(ctrl) = ctrl {
                                        match ctrl {
                                            super::sync_hub::ControlMessage::ScopeRevoked(ev) => {
                                                priority_controls.push(ev.to_sse_frame());
                                            }
                                            super::sync_hub::ControlMessage::SessionRevoked
                                            | super::sync_hub::ControlMessage::Restart(_) => return,
                                            super::sync_hub::ControlMessage::OfflineWipe(payload) => {
                                                priority_controls.push(sse_frame("offline.wipe", &payload));
                                            }
                                        }
                                    }
                                }
                                _=tokio::time::sleep_until(end)=>break,
                                next=subscription.events.recv()=>match next {
                                    Some(e) if e.channel=="session_revoke"=>{if super::push::revoked_payload(&e.payload,&auth){return}},
                                    Some(e) if ["tag:","calendar:","contact:","task:"].iter().any(|p|e.channel.starts_with(p))=>batch.push(e.payload),
                                    Some(e)=>{let cap=if e.channel=="drive-alarm"{8}else{16};if pending.iter().filter(|p:&&super::hub::Event|p.channel==e.channel).count()<cap{pending.push(e)}},None=>return,
                                }
                            }
                        }
                        for ctrl_frame in priority_controls {
                            if !write(&output, &mut closed, ctrl_frame).await {
                                return;
                            }
                        }
                        if let Some(scope) = &scope {
                            for frame in
                                super::push::state_frames(&commands.tx_factory, scope, &batch).await
                            {
                                let formatted = if frame.starts_with("{\"@type\":\"StateChange\"") {
                                    state_event(&frame, filter.as_ref())
                                } else {
                                    control_event(&frame)
                                };
                                if let Some(event) = formatted {
                                    if !write(&output, &mut closed, event).await {
                                        return;
                                    }
                                }
                            }
                        }
                        for e in pending {
                            if let Some(frame) = raw(&e) {
                                if !write(&output, &mut closed, frame).await {
                                    return;
                                }
                            }
                        }
                    } else if let Some(frame) = raw(&event) {
                        if !write(&output, &mut closed, frame).await {
                            break;
                        }
                    }
                }
            });
            let stream = futures_util::stream::unfold(
                (receive, StreamTask(task), aborted, false),
                |(mut receive, task, aborted, done)| async move {
                    if done {
                        return None;
                    }
                    match receive.recv().await {
                        Some(frame) => Some((frame, (receive, task, aborted, false))),
                        None if aborted.load(Ordering::SeqCst) => Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "SSE write deadline expired",
                            )
                            .into()),
                            (receive, task, aborted, true),
                        )),
                        None => None,
                    }
                },
            );
            let mut nonce = [0; 16];
            let _ = getrandom::getrandom(&mut nonce);
            let id = super::reply::request_id(r.headers().get("x-request-id"), nonce);
            let mut response = super::reply::response(String::new(), c.identity.proto, id);
            *response.body_mut() = StreamBody::new(stream).boxed();
            for (key, value) in [
                ("content-type", "text/event-stream"),
                ("cache-control", "no-cache"),
                ("connection", "keep-alive"),
                ("x-accel-buffering", "no"),
            ] {
                response
                    .headers_mut()
                    .insert(key, hyper::header::HeaderValue::from_static(value));
            }
            response
        })
    }
}

struct StreamTask(tokio::task::JoinHandle<()>);
impl Drop for StreamTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}
type StreamFrame = Result<hyper::body::Frame<bytes::Bytes>, crate::BoxError>;
struct StreamOutput {
    send: tokio::sync::mpsc::Sender<StreamFrame>,
    stream_deadline: Option<tokio::time::Instant>,
    write_timeout: Duration,
    aborted: Arc<AtomicBool>,
}
impl Drop for StreamOutput {
    fn drop(&mut self) {
        if self
            .stream_deadline
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            self.aborted.store(true, Ordering::SeqCst);
        }
    }
}
async fn write(
    output: &StreamOutput,
    closed: &mut tokio::sync::watch::Receiver<bool>,
    data: String,
) -> bool {
    if *closed.borrow() {
        return false;
    }
    let now = tokio::time::Instant::now();
    let per_write = now + output.write_timeout;
    let deadline = output
        .stream_deadline
        .map_or(per_write, |stream| stream.min(per_write));
    if now >= deadline {
        output.aborted.store(true, Ordering::SeqCst);
        return false;
    }
    tokio::select! {
     biased;
     _=tokio::time::sleep_until(deadline)=>{
         output.aborted.store(true, Ordering::SeqCst);
         false
     },
     _=closed.changed()=>false,
     result=output.send.send(Ok(hyper::body::Frame::data(bytes::Bytes::from(data))))=>result.is_ok(),
    }
}
/// Maximum SSE ping interval (24 hours). Bounds `?ping=` so duration arithmetic
/// and `tokio::time::Instant` addition can never overflow or panic (#264).
const MAX_PING_SECS: u64 = 86_400;

fn ping_interval(raw: &str) -> Option<Duration> {
    let secs = raw.parse::<i64>().ok()?;
    let positive = u64::try_from(secs).ok().filter(|&s| s > 0)?;
    Some(Duration::from_secs(positive.min(MAX_PING_SECS)))
}

/// Format one SSE frame per the WHATWG EventSource spec: normalize CRLF/CR to LF
/// and prefix every line of a multiline payload with `data: ` (#264).
fn sse_frame(event: &str, payload: &str) -> String {
    let normalized = payload.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(event.len() + normalized.len() + 24);
    out.push_str("event: ");
    out.push_str(event);
    out.push('\n');
    for line in normalized.split('\n') {
        out.push_str("data: ");
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    out
}

/// Format a non-StateChange control notification (`offline.wipe`, `capsChanged`,
/// `MailWorkEvent`) as an SSE frame instead of discarding it (#264).
fn control_event(frame: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(frame).ok()?;
    let kind = value.get("type")?.as_str()?;
    if matches!(kind, "offline.wipe" | "capsChanged" | "MailWorkEvent") {
        Some(sse_frame(kind, frame))
    } else {
        None
    }
}

fn raw(event: &super::hub::Event) -> Option<String> {
    let name = if event.channel.starts_with("chat:") {
        "chat"
    } else if event.channel.starts_with("meet:") {
        "meet"
    } else if event.channel == "drive-alarm" {
        "drive-alarm"
    } else if event.channel.starts_with("drive-watch:") {
        "drive-watch"
    } else if event.channel == "sync_wakeup" {
        "sync_wakeup"
    } else if event.channel == "scope_revoked" {
        "scope_revoked"
    } else {
        return None;
    };
    let data = serde_json::from_str::<&serde_json::value::RawValue>(&event.payload).ok()?;
    Some(sse_frame(name, data.get()))
}
fn query(raw: &str, key: &str) -> String {
    for field in raw.split('&') {
        if field.contains(';') {
            continue;
        }
        let b = field.as_bytes();
        let mut i = 0;
        let mut valid = true;
        while i < b.len() {
            if b[i] == b'%' {
                if i + 2 >= b.len()
                    || !b[i + 1].is_ascii_hexdigit()
                    || !b[i + 2].is_ascii_hexdigit()
                {
                    valid = false;
                    break;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        if !valid {
            continue;
        }
        if let Some((k, v)) = url::form_urlencoded::parse(field.as_bytes()).next() {
            if k == key {
                return v.into_owned();
            }
        }
    }
    String::new()
}

fn state_event(frame: &str, filter: Option<&HashSet<String>>) -> Option<String> {
    let mut data: serde_json::Value = serde_json::from_str(frame).ok()?;
    let accounts = data.get_mut("changed")?.as_object_mut()?;
    for changed in accounts.values_mut() {
        let changed = changed.as_object_mut()?;
        if let Some(filter) = filter {
            changed.retain(|k, _| filter.contains(k));
        }
        if changed.is_empty() {
            return None;
        }
    }
    Some(sse_frame("state", &data.to_string()))
}

fn effective_keepalive(
    keepalive_interval: Option<Duration>,
    ping_duration: Option<Duration>,
) -> Option<Duration> {
    keepalive_interval.filter(|min_interval| ping_duration.is_none_or(|d| d > *min_interval))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_keepalive_applies_only_when_ping_is_absent_or_larger() {
        let min = Some(DEFAULT_KEEPALIVE_INTERVAL);
        assert_eq!(effective_keepalive(min, None), min);
        assert_eq!(effective_keepalive(min, Some(Duration::from_secs(1))), None);
        assert_eq!(
            effective_keepalive(min, Some(Duration::from_secs(30))),
            None
        );
        assert_eq!(effective_keepalive(min, Some(Duration::from_secs(31))), min);
        assert_eq!(effective_keepalive(min, Some(Duration::from_secs(60))), min);
        assert_eq!(effective_keepalive(None, None), None);
    }

    #[test]
    fn sse_frame_prefixes_every_line_of_multiline_payload() {
        let frame = sse_frame("chat", "{\n  \"marker\": \"<>&雪\"\n}");
        assert_eq!(
            frame,
            "event: chat\ndata: {\ndata:   \"marker\": \"<>&雪\"\ndata: }\n\n"
        );
        let crlf = sse_frame("chat", "line1\r\nline2\rline3");
        assert_eq!(
            crlf,
            "event: chat\ndata: line1\ndata: line2\ndata: line3\n\n"
        );
    }

    #[tokio::test]
    async fn sse_route_maps_policy_gate_denials() {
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
        impl crate::jmap::push::PushPolicyGate for MockGate {
            fn check_optional_guest_belt<'a>(
                &'a self, _h: &'a hyper::HeaderMap, _m: &'a str, _p: &'a str, _s: ProtocolSurface,
            ) -> setjoin_authz::policy_gate::BoxFuture<'a, Result<(), GateDenial>> {
                let res = self.belt.clone();
                Box::pin(async move { res })
            }
            fn admit<'a>(&'a self, _r: &'a GateRequest<'a>) -> setjoin_authz::policy_gate::BoxFuture<'a, Result<setjoin_authz::policy_gate::GateAdmission, GateDenial>> {
                let res = match &self.admit {
                    Ok(()) => Err(GateDenial::InvalidCredential),
                    Err(d) => Err(d.clone()),
                };
                Box::pin(async move { res })
            }
            fn revalidate_push_session<'a>(&'a self, _a: &'a setjoin_authz::policy_gate::GateAdmission, _apps: &'a [&'a str], _now: i64) -> setjoin_authz::policy_gate::BoxFuture<'a, Result<(), GateDenial>> {
                Box::pin(async { Ok(()) })
            }
            fn revalidate_push_frame<'a>(&'a self, _a: &'a setjoin_authz::policy_gate::GateAdmission) -> setjoin_authz::policy_gate::BoxFuture<'a, Result<(), GateDenial>> {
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
        let ws = WebSocketRoute::new(cmds, String::new());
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
            let mut sse = EventSourceRoute::new(&ws);
            sse.policy_gate = Some(Arc::new(MockGate { belt, admit: Ok(()) }));
            let req = Request::get("/jmap/eventsource")
                .header(hyper::header::AUTHORIZATION, "Bearer tok")
                .body(empty())
                .unwrap();
            assert_eq!(sse.handle(req, ctx.clone()).await.status().as_u16(), expected);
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
            let mut sse = EventSourceRoute::new(&ws);
            sse.policy_gate = Some(Arc::new(MockGate { belt: Ok(()), admit }));
            let req = Request::get("/jmap/eventsource")
                .header(hyper::header::AUTHORIZATION, "Bearer tok")
                .body(empty())
                .unwrap();
            assert_eq!(sse.handle(req, ctx.clone()).await.status().as_u16(), expected);
        }
    }

    #[test]
    fn control_event_formats_known_controls_and_ignores_unknown() {
        let wipe = control_event(r#"{"type":"offline.wipe","why":"revoked"}"#).unwrap();
        assert_eq!(
            wipe,
            "event: offline.wipe\ndata: {\"type\":\"offline.wipe\",\"why\":\"revoked\"}\n\n"
        );
        let caps = control_event(r#"{"type":"capsChanged"}"#).unwrap();
        assert_eq!(
            caps,
            "event: capsChanged\ndata: {\"type\":\"capsChanged\"}\n\n"
        );
        let work = control_event(r#"{"type":"MailWorkEvent","id":1}"#).unwrap();
        assert_eq!(
            work,
            "event: MailWorkEvent\ndata: {\"type\":\"MailWorkEvent\",\"id\":1}\n\n"
        );
        assert!(control_event(r#"{"type":"unknown"}"#).is_none());
    }

    #[test]
    fn ping_interval_handles_extreme_values_without_overflow() {
        assert_eq!(ping_interval(""), None);
        assert_eq!(ping_interval("0"), None);
        assert_eq!(ping_interval("-1"), None);
        assert_eq!(ping_interval("-9223372036854775808"), None);
        assert_eq!(ping_interval("not-an-integer"), None);
        assert_eq!(ping_interval("1"), Some(Duration::from_secs(1)));
        assert_eq!(ping_interval("30"), Some(Duration::from_secs(30)));
        assert_eq!(
            ping_interval("9223372036854775807"),
            Some(Duration::from_secs(MAX_PING_SECS))
        );
        // Overflowing i64::MAX in string form is rejected safely instead of panicking.
        assert_eq!(ping_interval("99999999999999999999999"), None);
    }
}
