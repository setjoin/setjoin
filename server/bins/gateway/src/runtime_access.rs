//! Frozen Go's requireAuth runtime gates. Route permissions/target ownership
//! remain with the concrete adapter; unported credential shapes stay with #406/#420.
use crate::{Body, RequestContext};
use http_body_util::BodyExt;
use hyper::{Request, Response};
use setjoin_authz::{
    device::{DeviceRequest, DeviceResolver},
    dpop,
    geoip::CountryDb,
    runtime::Proof,
    token::KeySource,
};
use setjoin_conditional_access::policy::{
    eval::{text, Context, Engine},
    store,
};
use setjoin_pg::{
    workers::{DirectListener, WorkerDatabase},
    ScopedExecutor, Type,
};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::{watch, Mutex};

pub type Check<'a> = Pin<Box<dyn Future<Output = Option<Response<Body>>> + Send + 'a>>;
pub type Task<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
/// Request extension set when Conditional Access grants `limited_web` (#281 item 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitedWeb(pub bool);

/// Whether Conditional Access projected `limited_web` onto this request.
pub fn is_limited_web<B>(r: &Request<B>) -> bool {
    r.extensions().get::<LimitedWeb>().is_some_and(|v| v.0)
}

pub type LimitedWebHook = Arc<dyn Fn(&mut Request<Body>, bool) + Send + Sync>;
pub trait RuntimeGate: Send + Sync + 'static {
    fn check<'a>(&'a self, r: &'a mut Request<Body>, c: &'a RequestContext) -> Check<'a>;
    fn enforce_basic<'a>(
        &'a self,
        _r: &'a mut Request<Body>,
        _c: &'a RequestContext,
        _user_id: i64,
    ) -> Check<'a> {
        Box::pin(async { None })
    }
    fn enforce_kerberos<'a>(
        &'a self,
        _r: &'a mut Request<Body>,
        _c: &'a RequestContext,
        _user_id: i64,
    ) -> Check<'a> {
        Box::pin(async { None })
    }
    fn initialize(&self) -> Task<'_> {
        Box::pin(async {})
    }
    fn run(&self, stop: watch::Receiver<bool>) -> Task<'_> {
        Box::pin(stopped(stop))
    }
}
impl<T: RuntimeGate + ?Sized> RuntimeGate for Arc<T> {
    fn check<'a>(&'a self, r: &'a mut Request<Body>, c: &'a RequestContext) -> Check<'a> {
        (**self).check(r, c)
    }
    fn enforce_basic<'a>(
        &'a self,
        r: &'a mut Request<Body>,
        c: &'a RequestContext,
        user_id: i64,
    ) -> Check<'a> {
        (**self).enforce_basic(r, c, user_id)
    }
    fn enforce_kerberos<'a>(
        &'a self,
        r: &'a mut Request<Body>,
        c: &'a RequestContext,
        user_id: i64,
    ) -> Check<'a> {
        (**self).enforce_kerberos(r, c, user_id)
    }
    fn initialize(&self) -> Task<'_> {
        (**self).initialize()
    }
    fn run(&self, stop: watch::Receiver<bool>) -> Task<'_> {
        (**self).run(stop)
    }
}
pub struct RuntimeAccess<K: KeySource + 'static> {
    exec: ScopedExecutor,
    worker: Option<ScopedExecutor>,
    worker_db: Option<WorkerDatabase>,
    keys: Arc<K>,
    issuer: String,
    attachment_secret: Vec<u8>,
    attachment_previous_secret: Option<Vec<u8>>,
    engine: Arc<Engine>,
    devices: Arc<crate::jmap::device_cache::DeviceCache>,
    sessions: Option<Arc<crate::workers::SessionDenylist>>,
    own_sessions: bool,
    device: Option<DeviceResolver>,
    replay: dpop::ReplayCache,
    geo: Option<CountryDb>,
    direct: String,
    listen_hub: Option<setjoin_pg::ListenHub>,
    listener: Mutex<Option<DirectListener>>,
    hub_sub: Mutex<Option<setjoin_pg::ListenSubscription>>,
    limited_web_hook: LimitedWebHook,
}
impl<K: KeySource + 'static> RuntimeAccess<K> {
    pub fn new(exec: ScopedExecutor, keys: Arc<K>, issuer: String) -> Self {
        let app_pool = exec.try_app_pool().expect("RuntimeAccess requires AppPool");
        Self {
            engine: Arc::new(Engine::new(app_pool)),
            exec,
            keys,
            issuer,
            attachment_secret: Vec::new(),
            attachment_previous_secret: None,
            worker: None,
            worker_db: None,
            devices: Default::default(),
            sessions: None,
            own_sessions: false,
            device: None,
            replay: Default::default(),
            geo: CountryDb::from_env(),
            direct: String::new(),
            listen_hub: None,
            listener: Mutex::new(None),
            hub_sub: Mutex::new(None),
            limited_web_hook: Arc::new(|r, limited| {
                if limited {
                    r.extensions_mut().insert(LimitedWeb(true));
                }
            }),
        }
    }
    /// Override the `limited_web` projection hook (default inserts [`LimitedWeb`]
    /// into the request's extensions, #281 item 8).
    pub fn with_limited_web_hook(mut self, hook: LimitedWebHook) -> Self {
        self.limited_web_hook = hook;
        self
    }
    pub fn with_workers(mut self, exec: ScopedExecutor, db: WorkerDatabase) -> Self {
        self.sessions = Some(Arc::new(crate::workers::SessionDenylist::new(db.clone())));
        self.own_sessions = true;
        if let Some(dev) = self.device.take() {
            if let Some(wp) = exec.try_worker_pool() {
                self.device = Some(dev.with_worker(wp.admin_pool()));
            } else {
                self.device = Some(dev);
            }
        }
        self.worker = Some(exec);
        self.worker_db = Some(db);
        self
    }
    pub fn with_attachment_secrets(mut self, current: Vec<u8>, previous: Option<Vec<u8>>) -> Self {
        self.attachment_secret = current;
        self.attachment_previous_secret = previous;
        self
    }
    pub fn with_sessions(mut self, existing: Option<Arc<crate::workers::SessionDenylist>>) -> Self {
        if let Some(existing) = existing {
            self.sessions = Some(existing);
            self.own_sessions = false;
        }
        self
    }
    pub fn with_direct(mut self, direct: String) -> Self {
        self.direct = direct;
        self
    }
    pub fn with_listen_hub(mut self, hub: setjoin_pg::ListenHub) -> Self {
        self.listen_hub = Some(hub);
        self
    }
    pub fn with_device_secret(
        mut self,
        master: Vec<u8>,
        profile: setjoin_config_secret::CryptoProfile,
    ) -> Self {
        let app_pool = self
            .exec
            .try_app_pool()
            .expect("RuntimeAccess requires AppPool");
        let mut dev = DeviceResolver::new(app_pool, master, profile);
        if let Some(wp) = self.worker.as_ref().and_then(|w| w.try_worker_pool()) {
            dev = dev.with_worker(wp.admin_pool());
        }
        self.device = Some(dev);
        self
    }
    pub fn session_cache(&self) -> Option<Arc<crate::workers::SessionDenylist>> {
        self.sessions.clone()
    }
    pub fn device_cache(&self) -> Arc<crate::jmap::device_cache::DeviceCache> {
        self.devices.clone()
    }

    async fn read_flags(&self) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
        let keys: Vec<String> = [
            "feature.cae_runtime",
            "feature.conditional_access",
            "feature.device_trust_enforcement",
            "feature.device_lockdown",
            "feature.token_binding",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        self.exec
            .read(
                "SELECT key,enabled FROM feature_toggles WHERE key=ANY($1::text[])",
                &[(&keys, Type::TEXT_ARRAY)],
            )
            .await
    }

    async fn enforce_proof(
        &self,
        r: &mut Request<Body>,
        c: &RequestContext,
        flags: &[setjoin_pg::Row],
        proof: Proof,
        bearer_token: Option<&str>,
    ) -> Option<Response<Body>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs_f64();
        // The live guest/credential belt still belongs to #406; this is a member proof.
        let guests = match self
            .exec
            .read(
                "SELECT count(*)::int8 FROM guest_account_status($1)",
                &[(&proof.user_id(), Type::INT8)],
            )
            .await
        {
            Ok(guests) => guests,
            Err(_) => return Some(unavailable(r, c)),
        };
        if guests[0].get::<_, i64>(0) != 0 {
            return None;
        }
        let on = |key: &str| {
            flags
                .iter()
                .any(|v| v.get::<_, String>(0) == key && v.get::<_, bool>(1))
        };
        if on("feature.device_trust_enforcement") {
            if let Some((title, detail)) = proof.compliance_denial() {
                return Some(deny(r, c, 403, title, detail, false));
            }
            if self
                .devices
                .revoked_enabled(self.worker_db.as_ref(), proof.device_id())
                .await
            {
                let body = format!(
                    "{{\"detail\":{},\"status\":403,\"title\":\"Forbidden\"}}\n",
                    crate::problem::go_string(
                        "This device's access has been revoked. Contact your administrator."
                    )
                );
                return Some(reply(r, c, 403, body, false, true));
            }
        }
        let mut device_binding: Option<setjoin_authz::device::Binding> = None;
        if on("feature.conditional_access") && on("feature.device_lockdown") {
            let bg = if let Some(pool) = self.exec.try_app_pool() {
                store::break_glass(&pool).await.unwrap_or_default()
            } else {
                Vec::new()
            };
            if !bg.is_empty() && !bg.contains(&proof.user_id()) {
                let binding = self.resolve_device_binding(r, &proof).await;
                let approved = binding.bound && binding.enroll_state == "approved";
                device_binding = Some(binding);
                if !approved {
                    let body = format!(
                        "{{\"code\":\"BZ095\",\"detail\":{},\"status\":403,\"title\":\"Forbidden\"}}\n",
                        crate::problem::go_string("device not enrolled — contact your administrator")
                    );
                    return Some(reply(r, c, 403, body, false, true));
                }
            }
        }
        let claims = proof.claims();
        if let Some(sessions) = &self.sessions {
            let issued =
                jiff::Timestamp::from_second(claims["iat"].as_i64().unwrap_or(-62_135_596_800))
                    .ok()?;
            if sessions.is_revoked(
                proof.user_id(),
                text(claims, "jti"),
                text(claims, "fam"),
                issued,
            ) {
                return Some(deny(
                    r,
                    c,
                    401,
                    "session_revoked",
                    "Session has been revoked. Sign in again.",
                    false,
                ));
            }
        }
        if !on("feature.cae_runtime") {
            return None;
        }
        if self.sessions.as_ref().is_none_or(|s| !s.loaded()) {
            return Some(deny(
                r,
                c,
                401,
                "session_revoked",
                "Session verification unavailable — re-authenticate.",
                false,
            ));
        }
        if on("feature.token_binding") && !text(&claims["cnf"], "jkt").is_empty() {
            let uri = format!(
                "https://{}{}",
                r.headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(""),
                r.uri().path()
            );
            let signed = r
                .headers()
                .get("dpop")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !dpop::verify(
                signed,
                r.method().as_str(),
                &uri,
                text(&claims["cnf"], "jkt"),
                now,
                &self.replay,
                bearer_token.unwrap_or(""),
            ) {
                return Some(reply(
                    r,
                    c,
                    401,
                    crate::problem::runtime_binding(),
                    false,
                    false,
                ));
            }
        }
        if let Some(sif) = claims["sif"].as_i64() {
            let anchor = claims["auth_time"]
                .as_i64()
                .or_else(|| claims["iat"].as_i64());
            if anchor.is_none_or(|anchor| {
                now - anchor as f64 > sif.wrapping_mul(1_000_000_000) as f64 / 1e9
            }) {
                return Some(deny(
                    r,
                    c,
                    401,
                    "sign_in_frequency",
                    "Session expired — re-authenticate.",
                    true,
                ));
            }
        }
        if !on("feature.conditional_access") {
            return None;
        }
        // Preserve bound-device state resolved during lockdown (or resolve once
        // when all five device proof headers are presented) so CA `device_bound`
        // evaluates accurately without unnecessarily draining non-proof bodies (#281 item 6, B6).
        let binding = match device_binding {
            Some(binding) => binding,
            None if self.device.is_some() && has_all_device_proof_headers(r.headers()) => {
                self.resolve_device_binding(r, &proof).await
            }
            None => Default::default(),
        };
        let ua = r
            .headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ctx = Context {
            user_id: proof.user_id(),
            source_ip: c.identity.client_ip.to_string(),
            protocol: "http".into(),
            auth_method: if text(claims, "auth_method").is_empty() {
                "jwt_bearer".into()
            } else {
                text(claims, "auth_method").into()
            },
            current_acr: text(claims, "acr").into(),
            user_agent: ua.into(),
            device_fp: fingerprint(ua, c.identity.client_ip),
            device_bound: binding.bound,
            enroll_state: binding.enroll_state,
            country: self
                .geo
                .as_ref()
                .map_or_else(String::new, |geo| geo.country(c.identity.client_ip)),
            risk_level: text(&claims["risk"], "level").into(),
            request_time: Some(now as i64),
            ..Default::default()
        };
        let result = self.engine.evaluate(ctx).await;
        match result.decision.as_str() {
            "block" => {
                if result.remediation == "terms" && result.terms_id != 0 {
                    if let Some(worker) = &self.worker {
                        let rows = worker
                            .read(
                                "SELECT EXISTS(SELECT 1 FROM terms_of_use t LEFT JOIN terms_of_use_acceptance a ON a.tou_id=t.id AND a.user_id=$1 AND a.version=t.version WHERE t.id=$2 AND t.enabled AND a.user_id IS NULL)",
                                &[(&proof.user_id(), Type::INT8), (&result.terms_id, Type::INT8)],
                            )
                            .await;
                        if rows.is_ok_and(|r| !r[0].get::<_, bool>(0)) {
                            return None;
                        }
                    }
                }
                Some(reply(
                    r,
                    c,
                    403,
                    crate::problem::runtime_block(
                        &result.reason,
                        &result.remediation,
                        result.terms_id,
                    ),
                    false,
                    false,
                ))
            }
            "step_up" => Some(deny(r, c, 401, "step_up_required", &result.reason, true)),
            _ => {
                // Wire the `limited_web` projection hook (#281 item 8).
                if result.limited_web {
                    (self.limited_web_hook)(r, true);
                }
                None
            }
        }
    }

    /// Resolve a device HMAC proof against the external request URI (without
    /// stripping `/api`, #281 item 7). Requires all five proof headers before
    /// touching the request body (B6).
    async fn resolve_device_binding(
        &self,
        r: &mut Request<Body>,
        proof: &Proof,
    ) -> setjoin_authz::device::Binding {
        let Some(resolver) = &self.device else {
            return Default::default();
        };
        if !has_all_device_proof_headers(r.headers()) {
            return Default::default();
        }
        let Some(body) = proof_body(r).await else {
            return Default::default();
        };
        let target = r.uri().path_and_query().map_or("/", |v| v.as_str());
        resolver
            .resolve(
                proof,
                DeviceRequest {
                    headers: r.headers(),
                    method: r.method().as_str(),
                    uri: target,
                    body: &body,
                },
            )
            .await
    }
}

fn is_dav_or_drive_native(r: &Request<Body>) -> bool {
    let path = crate::guests_input::go_utf8(&crate::inventory::unescape(r.uri().path()));
    path.starts_with("/caldav/")
        || path.starts_with("/carddav/")
        || (r.method() == hyper::Method::POST && r.uri().path() == "/api/drive/native-token")
}

fn has_basic_or_negotiate(headers: &hyper::HeaderMap) -> bool {
    headers.get(hyper::header::AUTHORIZATION).is_some_and(|v| {
        let bytes = v.as_bytes();
        bytes.starts_with(b"Basic ") || bytes.starts_with(b"Negotiate ")
    })
}
async fn stopped(mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        if stop.changed().await.is_err() {
            return;
        }
    }
}
async fn policies(
    engine: Arc<Engine>,
    direct: String,
    mut initial: Option<DirectListener>,
    stop: watch::Receiver<bool>,
) {
    if direct.is_empty() {
        stopped(stop).await;
        return;
    }
    loop {
        let initial_connection = initial.is_some();
        let connected = if let Some(listener) = initial.take() {
            Some(listener)
        } else {
            tokio::select! {_ = stopped(stop.clone())=>return,r=tokio::time::timeout(Duration::from_secs(5),DirectListener::connect(&direct,"conditional_access"))=>r.ok().and_then(Result::ok)}
        };
        if let Some(mut listener) = connected {
            // Subscribe before invalidating: repair events missed during reconnect.
            if !initial_connection {
                engine.invalidate().await;
            }
            loop {
                tokio::select! {
                    _=stopped(stop.clone())=>return,
                    message=listener.recv()=>{if message.is_none(){break;}engine.invalidate().await;}
                }
            }
        }
        tokio::select! {_=stopped(stop.clone())=>return,_=tokio::time::sleep(Duration::from_secs(1))=>{}}
    }
}
fn protected(r: &Request<Body>) -> bool {
    let path = r
        .uri()
        .path()
        .strip_prefix("/api/")
        .map(|s| format!("/{s}"))
        .unwrap_or_else(|| r.uri().path().to_owned());
    include_str!("../data/route_inventory.golden")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .any(|(pattern, chain)| {
            if !chain.split(" > ").any(|m| m == "requireAuth") {
                return false;
            }
            let (method, pattern) = pattern.split_once(' ').unwrap_or(("*", pattern));
            (method == "*"
                || method == r.method().as_str()
                || (method == "GET" && r.method() == hyper::Method::HEAD))
                && crate::inventory::path_score(pattern, &path).is_some()
        })
}
fn reply(
    r: &Request<Body>,
    c: &RequestContext,
    status: u16,
    body: String,
    reauth: bool,
    json: bool,
) -> Response<Body> {
    let id = crate::jmap::reply::request_id(
        r.headers().get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    );
    let mut response = crate::jmap::reply::response(body, c.identity.proto, id);
    *response.status_mut() = hyper::StatusCode::from_u16(status).expect("runtime status");
    response.headers_mut().insert(
        "content-type",
        if json {
            "application/json"
        } else {
            "application/problem+json"
        }
        .parse()
        .unwrap(),
    );
    if reauth {
        response
            .headers_mut()
            .insert("www-authenticate", "reauth".parse().unwrap());
    }
    response
}
fn deny(
    r: &Request<Body>,
    c: &RequestContext,
    status: u16,
    title: &str,
    detail: &str,
    reauth: bool,
) -> Response<Body> {
    reply(
        r,
        c,
        status,
        crate::problem::middleware(status, title, detail),
        reauth,
        false,
    )
}
const DEVICE_PROOF_MAX_BODY: usize = 1 << 20;
const DEVICE_PROOF_HEADERS: [&str; 5] = [
    "x-device-id",
    "x-device-hmac",
    "x-device-nonce",
    "x-device-timestamp",
    "x-device-body-sha256",
];

fn has_all_device_proof_headers(headers: &hyper::HeaderMap) -> bool {
    DEVICE_PROOF_HEADERS
        .iter()
        .all(|h| headers.contains_key(*h))
}

/// Restores already-buffered frames ahead of an unconsumed remainder stream so
/// an over-limit `proof_body` probe never silently truncates a downstream body (B6).
struct ChainedBody {
    prefix: std::collections::VecDeque<hyper::body::Frame<bytes::Bytes>>,
    rest: Body,
}

impl hyper::body::Body for ChainedBody {
    type Data = bytes::Bytes;
    type Error = crate::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.prefix.pop_front() {
            return std::task::Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.rest.is_end_stream()
    }
}

async fn proof_body(r: &mut Request<Body>) -> Option<Vec<u8>> {
    if let Some(len) = r
        .headers()
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if len > DEVICE_PROOF_MAX_BODY {
            return None;
        }
    }
    let mut bytes = Vec::new();
    let mut frames = std::collections::VecDeque::new();
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.ok()?;
        let over_limit = frame
            .data_ref()
            .is_some_and(|data| bytes.len() + data.len() > DEVICE_PROOF_MAX_BODY);
        if over_limit {
            frames.push_back(frame);
            let rest = std::mem::replace(
                r.body_mut(),
                http_body_util::Empty::<bytes::Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            );
            *r.body_mut() = ChainedBody {
                prefix: frames,
                rest,
            }
            .boxed();
            return None;
        }
        if let Some(data) = frame.data_ref() {
            bytes.extend_from_slice(data);
        }
        frames.push_back(frame);
    }
    *r.body_mut() = http_body_util::Full::new(bytes::Bytes::from(bytes.clone()))
        .map_err(|never| match never {})
        .boxed();
    Some(bytes)
}
fn unavailable(r: &Request<Body>, c: &RequestContext) -> Response<Body> {
    reply(
        r,
        c,
        503,
        crate::problem::Problem::new(503, "Runtime access verification unavailable.").body(),
        false,
        false,
    )
}
fn fingerprint(ua: &str, ip: std::net::IpAddr) -> String {
    let ip = match ip {
        std::net::IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map_or_else(|| ip.to_string(), |ip| ip.to_string()),
        ip => ip.to_string(),
    };
    let parts: Vec<_> = ip.split('.').collect();
    let masked = if parts.len() == 4 {
        format!("{}.{}.{}.0", parts[0], parts[1], parts[2])
    } else {
        let parts: Vec<_> = ip.split(':').collect();
        if parts.len() > 3 {
            format!("{}::", parts[..3].join(":"))
        } else {
            ip
        }
    };
    format!("{ua}|{masked}")
}
impl<K: KeySource + 'static> RuntimeGate for RuntimeAccess<K> {
    fn initialize(&self) -> Task<'_> {
        Box::pin(async move {
            if let Some(hub) = &self.listen_hub {
                match hub.subscribe("conditional_access").await {
                    Ok(sub) => *self.hub_sub.lock().await = Some(sub),
                    Err(error) => eprintln!("conditional access listen hub unavailable: {error}"),
                }
            } else if !self.direct.is_empty() {
                match DirectListener::connect(&self.direct, "conditional_access").await {
                    Ok(listener) => *self.listener.lock().await = Some(listener),
                    Err(error) => eprintln!("conditional access listener unavailable: {error}"),
                }
            }
            self.engine.initialize().await;
            if let Some(sessions) = &self.sessions {
                if let Err(error) = sessions.refresh_once().await {
                    eprintln!("runtime session verification unavailable: {error}");
                }
            }
        })
    }
    fn run(&self, stop: watch::Receiver<bool>) -> Task<'_> {
        Box::pin(async move {
            if let Some(hub) = self.listen_hub.clone() {
                let initial_sub = self.hub_sub.lock().await.take();
                let engine = self.engine.clone();
                let policy_hub = hub.clone();
                let policy_stop = stop.clone();
                let policy = async move {
                    let sub = match initial_sub {
                        Some(sub) => Some(sub),
                        None => policy_hub.subscribe("conditional_access").await.ok(),
                    };
                    let Some(mut sub) = sub else {
                        stopped(policy_stop).await;
                        return;
                    };
                    loop {
                        tokio::select! {
                            _ = stopped(policy_stop.clone()) => return,
                            event = sub.recv() => {
                                if event.is_none() {
                                    return;
                                }
                                engine.invalidate().await;
                            }
                        }
                    }
                };
                let groups = self
                    .engine
                    .group_resolver()
                    .clone()
                    .listen_with_hub(hub.clone(), stop.clone());
                let sessions = async {
                    if self.own_sessions {
                        if let Some(sessions) = &self.sessions {
                            if let Err(error) = sessions
                                .clone()
                                .run_with_hub(hub.clone(), stopped(stop.clone()))
                                .await
                            {
                                eprintln!("runtime session cache stopped: {error}");
                            }
                            return;
                        }
                    }
                    stopped(stop).await;
                };
                tokio::join!(policy, groups, sessions);
                return;
            }
            let initial = self.listener.lock().await.take();
            let policy = policies(
                self.engine.clone(),
                self.direct.clone(),
                initial,
                stop.clone(),
            );
            let groups = self
                .engine
                .group_resolver()
                .clone()
                .listen_watch(self.direct.clone(), stop.clone());
            let sessions = async {
                if self.own_sessions && !self.direct.is_empty() {
                    if let Some(sessions) = &self.sessions {
                        if let Err(error) = sessions
                            .clone()
                            .run(self.direct.clone(), stopped(stop.clone()))
                            .await
                        {
                            eprintln!("runtime session cache stopped: {error}");
                        }
                        return;
                    }
                }
                stopped(stop).await;
            };
            tokio::join!(policy, groups, sessions);
        })
    }
    fn check<'a>(&'a self, r: &'a mut Request<Body>, c: &'a RequestContext) -> Check<'a> {
        Box::pin(async move {
            if !protected(r) {
                return None;
            }
            let token = setjoin_authz::token::presented(r.headers());
            if token.is_none() && !r.headers().contains_key(hyper::header::AUTHORIZATION) {
                return None;
            }
            // Read flags before proof selection: an unsupported credential must
            // not turn an enabled gate into silent admission.
            let flags = match self.read_flags().await {
                Ok(flags) => flags,
                Err(_) => return Some(unavailable(r, c)),
            };

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs_f64();
            let proof = if let Some(token) = token.as_deref() {
                Proof::verify(
                    token,
                    &self.issuer,
                    now,
                    &self.keys,
                    matches!(r.uri().path(), "/drive" | "/api/drive")
                        || r.uri().path().starts_with("/drive/")
                        || r.uri().path().starts_with("/api/drive/"),
                )
                .await
                .or_else(|| {
                    let path = r
                        .uri()
                        .path()
                        .strip_prefix("/api")
                        .unwrap_or(r.uri().path());
                    (matches!(*r.method(), hyper::Method::GET | hyper::Method::HEAD)
                        && path.starts_with("/mail-attachment/"))
                    .then(|| {
                        Proof::attachment(
                            token,
                            &self.issuer,
                            now,
                            &[
                                &self.attachment_secret,
                                self.attachment_previous_secret
                                    .as_deref()
                                    .unwrap_or_default(),
                            ],
                        )
                    })
                    .flatten()
                })
            } else {
                None
            };
            let Some(proof) = proof else {
                if is_dav_or_drive_native(r) && has_basic_or_negotiate(r.headers()) {
                    return None;
                }
                return flags.iter().any(|flag| flag.get::<_, bool>(1)).then(|| {
                    reply(
                        r,
                        c,
                        401,
                        crate::problem::Problem::new(401, "Authentication required.").body(),
                        false,
                        false,
                    )
                });
            };
            self.enforce_proof(r, c, &flags, proof, token.as_deref())
                .await
        })
    }

    fn enforce_basic<'a>(
        &'a self,
        r: &'a mut Request<Body>,
        c: &'a RequestContext,
        user_id: i64,
    ) -> Check<'a> {
        Box::pin(async move {
            let flags = match self.read_flags().await {
                Ok(flags) => flags,
                Err(_) => return Some(unavailable(r, c)),
            };
            self.enforce_proof(r, c, &flags, Proof::basic(user_id), None)
                .await
        })
    }

    fn enforce_kerberos<'a>(
        &'a self,
        r: &'a mut Request<Body>,
        c: &'a RequestContext,
        user_id: i64,
    ) -> Check<'a> {
        Box::pin(async move {
            let flags = match self.read_flags().await {
                Ok(flags) => flags,
                Err(_) => return Some(unavailable(r, c)),
            };
            self.enforce_proof(r, c, &flags, Proof::kerberos(user_id), None)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use hyper::body::Frame;

    struct ChunkStream(std::collections::VecDeque<Bytes>);
    impl hyper::body::Body for ChunkStream {
        type Data = Bytes;
        type Error = crate::BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.pop_front().map(|b| Ok(Frame::data(b))))
        }
    }

    #[tokio::test]
    async fn proof_body_restores_over_limit_stream_without_truncation() {
        let chunk_a = vec![b'A'; 600_000];
        let chunk_b = vec![b'B'; 600_000];
        let chunk_c = vec![b'C'; 100_000];
        let mut expected = Vec::with_capacity(1_300_000);
        expected.extend_from_slice(&chunk_a);
        expected.extend_from_slice(&chunk_b);
        expected.extend_from_slice(&chunk_c);

        let stream = ChunkStream(std::collections::VecDeque::from([
            Bytes::from(chunk_a),
            Bytes::from(chunk_b),
            Bytes::from(chunk_c),
        ]));
        let mut req = Request::post("/api/upload").body(stream.boxed()).unwrap();
        assert!(
            proof_body(&mut req).await.is_none(),
            ">1 MiB streamed body must return None"
        );
        let collected = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            collected.as_ref(),
            expected.as_slice(),
            "downstream body must remain 100% intact after >1 MiB proof_body probe (B6)"
        );
    }

    #[tokio::test]
    async fn proof_body_short_circuits_on_large_content_length_and_requires_all_headers() {
        let payload = vec![b'Z'; DEVICE_PROOF_MAX_BODY + 16];
        let mut req = Request::post("/api/upload")
            .header(hyper::header::CONTENT_LENGTH, payload.len().to_string())
            .body(
                http_body_util::Full::new(Bytes::from(payload.clone()))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        assert!(proof_body(&mut req).await.is_none());
        let collected = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(collected.as_ref(), payload.as_slice());

        let mut partial = hyper::HeaderMap::new();
        partial.insert("x-device-id", "1".parse().unwrap());
        assert!(!has_all_device_proof_headers(&partial));
        for h in DEVICE_PROOF_HEADERS {
            partial.insert(h, "v".parse().unwrap());
        }
        assert!(has_all_device_proof_headers(&partial));
    }
}
