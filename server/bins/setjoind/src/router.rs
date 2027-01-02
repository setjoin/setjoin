//! Own HTTP transports and ordered dispatch. Concrete handlers live in the adapter crates.
#![forbid(unsafe_code)]

use crate::{exchange_protocols, http_limits, unmatched, ExchangeHostProvider, RouteTable};
use setjoin_http_adapters::exchange_protocol_router::{
    ExchangeProtocolRouter, ProtocolSurfaceFlags,
};
use setjoin_http_adapters::{
    catchall, configuration, forwarded, http_gate, jmap, metrics, problem, proxy, rtc,
    search_facade, served_stats, surface, Body, ClientIdentity, RequestContext, TrustedProxies,
    Upstream,
};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use setjoin_edge_contract::routes::{allow_header, is_auth_path, match_mux, Scope, Target};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{timeout_at, Instant};

/// Gateway-local liveness path; outside the registered route prefixes.
pub const HEALTH_PATH: &str = "/_gateway/healthz";
/// Public liveness alias contracted by `contracts/edge/modules/health.tsp` (#561).
pub const PUBLIC_HEALTHZ_PATH: &str = "/healthz";

/// Allow active HTTP requests 30 seconds to finish on shutdown.
const HTTP_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// The old host can accept a socket just before the parent takes over.
const FIRST_REQUEST_GRACE: Duration = Duration::from_millis(500);

const MAIL_CONSOLE_BUDGET: &str = "/api/admin/exchange-protocols";

type Drain = watch::Receiver<Option<Instant>>;
type Listeners = watch::Sender<Option<Instant>>;

async fn first_request_deadline(drain: &mut Drain) -> Instant {
    // TLS and HTTP share the same deadline. A handshake can already have
    // observed the notification before the HTTP connection subscribes to it.
    let Ok(start) = drain.wait_for(Option::is_some).await else {
        return Instant::now();
    };
    start.map_or_else(Instant::now, |at| at + FIRST_REQUEST_GRACE)
}

pub struct Config {
    /// How long the auth upstream may take to send response headers before the client
    /// gets `504` ([`proxy::DEFAULT_HEADER_TIMEOUT`] by default). Bodies
    /// (SSE, downloads) are not bounded once headers arrived.
    pub upstream_header_timeout: Duration,
    /// Peers whose forwarded headers are trusted (default: nobody).
    pub trusted_proxies: TrustedProxies,
    /// The per-IP core budget shared by local and delegated requests.
    pub edge_limit: Option<jmap::limit::EdgeLimit>,
}

#[derive(Clone)]
struct Shared {
    exchange_router: ExchangeProtocolRouter,
    exchange_host: Option<exchange_protocols::BoundProvider>,
    rust_auth_upstream: Option<Upstream>,
    auth_authority: Option<Arc<dyn setjoin_authz::auth_authority::AuthAuthority>>,
    upstream_header_timeout: Duration,
    trusted: configuration::ProxyRules,
    routes: RouteTable,
    edge_limit: Option<Arc<jmap::limit::EdgeLimit>>,
    http_limits: http_limits::HttpLimits,
    connections: Arc<tokio::sync::Semaphore>,
    // Both listeners use the same routes. Keep them live until every listener
    // stopped accepting and every admitted transport began its first request.
    listeners: Arc<tokio::sync::Mutex<std::sync::Weak<Listeners>>>,
    search_runtime: Option<Arc<setjoin_search::SearchRuntime>>,
    search_facade: Option<Arc<search_facade::GatewaySearchFacade>>,
}

#[derive(Clone)]
pub struct Gateway {
    shared: Arc<Shared>,
}

impl Gateway {
    /// Exercise the direct auth listener, including its private reload route.
    #[cfg(any(test, feature = "route-tests"))]
    pub fn with_auth_routes(self) -> Self {
        self.with_edge_routes(|route| !route.scope.gateway())
    }

    /// Select a subset from the actual registration table in a host fixture.
    #[cfg(any(test, feature = "route-tests"))]
    pub fn with_edge_routes(
        mut self,
        include: impl Fn(setjoin_edge_contract::routes::EdgeRoute<'static>) -> bool,
    ) -> Self {
        let routes = &mut Arc::make_mut(&mut self.shared).routes;
        *routes = std::mem::take(routes).with_edge_routes(include);
        self
    }

    pub fn new(config: Config, routes: RouteTable) -> Result<Self, String> {
        setjoin_tls::install_default_provider();
        Ok(Self {
            shared: Arc::new(Shared {
                exchange_router: ExchangeProtocolRouter::default(),
                exchange_host: None,
                rust_auth_upstream: None,
                auth_authority: None,
                upstream_header_timeout: config.upstream_header_timeout,
                trusted: configuration::ProxyRules::new(config.trusted_proxies),
                routes,
                edge_limit: config.edge_limit.map(Arc::new),
                http_limits: http_limits::HttpLimits::default(),
                connections: Arc::new(tokio::sync::Semaphore::new(
                    http_limits::HttpLimits::default().max_connections,
                )),
                listeners: Default::default(),
                search_runtime: None,
                search_facade: None,
            }),
        })
    }

    pub fn with_exchange_protocols(mut self, flags: ProtocolSurfaceFlags) -> Self {
        Arc::make_mut(&mut self.shared).exchange_router = ExchangeProtocolRouter::new(flags);
        self
    }

    pub fn with_exchange_host_provider(self, provider: Arc<dyn ExchangeHostProvider>) -> Self {
        self.with_bound_exchange(exchange_protocols::BoundProvider::Explicit(provider))
    }

    pub(crate) fn with_bound_exchange(
        mut self,
        provider: exchange_protocols::BoundProvider,
    ) -> Self {
        Arc::make_mut(&mut self.shared).exchange_host = Some(provider);
        self
    }

    /// Attach the optional two-tier search runtime (#556; default OFF).
    pub fn with_search_runtime(
        mut self,
        search_runtime: Arc<setjoin_search::SearchRuntime>,
    ) -> Self {
        if let Some(shared) = Arc::get_mut(&mut self.shared) {
            shared.search_runtime = Some(search_runtime);
        }
        self
    }

    /// Attach the gateway two-tier search facade (PG ACL re-auth for Mail/Chat/Drive, #558).
    pub fn with_search_facade(mut self, facade: Arc<search_facade::GatewaySearchFacade>) -> Self {
        if let Some(shared) = Arc::get_mut(&mut self.shared) {
            shared.search_facade = Some(facade);
        }
        self
    }

    /// Inspect the attached two-tier search runtime, if configured.
    pub fn search_runtime(&self) -> Option<&Arc<setjoin_search::SearchRuntime>> {
        self.shared.search_runtime.as_ref()
    }

    /// Listener resource policy, shared by TLS and loopback HTTP.
    pub fn with_http_limits(mut self, limits: http_limits::HttpLimits) -> Result<Self, String> {
        limits.validate()?;
        let shared = Arc::make_mut(&mut self.shared);
        shared.http_limits = limits;
        shared.connections = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
        Ok(self)
    }

    /// Share the process-local trusted-proxy snapshot with config reload.
    pub fn with_configuration(mut self, config: &configuration::Runtime) -> Self {
        Arc::make_mut(&mut self.shared).trusted = config.proxy_rules();
        self
    }

    /// Separate Rust identity process for delegated registrations.
    pub fn with_rust_auth_upstream(mut self, uri: Uri) -> Result<Self, String> {
        let shared = Arc::make_mut(&mut self.shared);
        shared.rust_auth_upstream =
            Some(Upstream::new(uri)?.with_header_timeout(shared.upstream_header_timeout));
        Ok(self)
    }

    /// Unified [`AuthAuthority`] seam (co-located or remote HTTP/HTTPS) (#543).
    pub fn with_auth_authority(
        mut self,
        authority: Arc<dyn setjoin_authz::auth_authority::AuthAuthority>,
    ) -> Self {
        Arc::make_mut(&mut self.shared).auth_authority = Some(authority);
        self
    }

    /// Serves until the process ends.
    pub async fn serve(self, listener: TcpListener) {
        self.serve_until(listener, std::future::pending()).await
    }

    /// Shutdown stops all listeners on this gateway and drains active requests for up to 30 seconds.
    pub async fn serve_until(self, listener: TcpListener, shutdown: impl Future<Output = ()>) {
        self.serve_connections(listener, None, shutdown).await
    }

    /// Terminate TLS on an owned listener; ALPN selects the HTTP engine.
    pub async fn serve_tls_until(
        self,
        listener: TcpListener,
        tls: Arc<setjoin_tls::Frontend>,
        shutdown: impl Future<Output = ()>,
    ) {
        self.serve_connections(listener, Some(tls), shutdown).await
    }

    async fn serve_connections(
        self,
        listener: TcpListener,
        tls: Option<Arc<setjoin_tls::Frontend>>,
        shutdown: impl Future<Output = ()>,
    ) {
        tokio::pin!(shutdown);
        // Only overlapping listeners share a stop signal. A retained Gateway
        // can serve a new listener after the previous generation has exited.
        let draining = {
            let mut listeners = self.shared.listeners.lock().await;
            listeners.upgrade().unwrap_or_else(|| {
                let next = Arc::new(watch::channel(None).0);
                *listeners = Arc::downgrade(&next);
                next
            })
        };
        let mut accepting = draining.subscribe();
        if let Some(gate) = &self.shared.routes.policy_gate {
            gate.initialize().await;
        }
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let accepted = tokio::select! {
                biased;
                () = &mut shutdown => break,
                _ = accepting.wait_for(Option::is_some) => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                accepted = listener.accept() => accepted,
            };
            let (stream, peer) = match accepted {
                Ok(conn) => conn,
                Err(err) => {
                    // EMFILE and friends: back off instead of spinning.
                    eprintln!("setjoin-gateway: accept failed: {err}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            // Shed immediately: handshakes also consume capacity, and neither
            // listener may wait for a permit while its accept queue fills.
            let Ok(permit) = self.shared.connections.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let shared = self.shared.clone();
            let mut drain = draining.subscribe();
            let tls = tls.clone();
            connections.spawn(async move {
                let _active = served_stats::Connection::open();
                match tls {
                    Some(frontend) => {
                        let handshake = frontend.accept(stream);
                        tokio::pin!(handshake);
                        let accepted = tokio::select! {
                            biased;
                            until = first_request_deadline(&mut drain) => {
                                let Ok(result) = timeout_at(until, &mut handshake).await else { return };
                                result
                            }
                            accepted = &mut handshake => accepted,
                        };
                        let Ok(stream) = accepted else { return };
                        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                        let leaf = stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|chain| chain.first())
                            .cloned()
                            .map(setjoin_tls::PeerCertificate);
                        serve_http_connection(shared, peer, stream, drain, Some(h2), leaf, permit)
                            .await;
                    }
                    None => {
                        serve_http_connection(shared, peer, stream, drain, None, None, permit).await
                    }
                }
            });
        }
        drop(listener);
        let mut start = Instant::now();
        let first = draining.send_if_modified(|signal| {
            if let Some(at) = signal {
                start = *at;
                return false;
            }
            *signal = Some(start);
            true
        });
        drop(accepting);
        if timeout_at(start + HTTP_DRAIN_TIMEOUT, async {
            if first {
                // One receiver per accept loop and admitted socket. They
                // leave on graceful shutdown, early error or cancellation.
                let _ = timeout_at(start + FIRST_REQUEST_GRACE, draining.closed()).await;
                self.shared.routes.shutdown();
                if let Some(gate) = &self.shared.routes.policy_gate {
                    gate.shutdown().await;
                }
            }
            while connections.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        }
    }
}

async fn serve_http_connection<S>(
    shared: Arc<Shared>,
    peer: SocketAddr,
    stream: S,
    mut drain: Drain,
    tls_http2: Option<bool>,
    peer_certificate: Option<setjoin_tls::PeerCertificate>,
    permit: tokio::sync::OwnedSemaphorePermit,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let limits = shared.http_limits;
    let activity = http_limits::Activity::new(limits);
    let cancel = tokio_util::sync::CancellationToken::new();
    let _cancel = cancel.clone().drop_guard();
    let service_activity = activity.clone();
    // Hyper can queue a stream before polling its service future. Carry the
    // first dispatch through response headers so route teardown cannot pass
    // it. The listener's original deadline still caps this wait.
    let dispatch = Arc::new(drain.clone());
    let first_service = Arc::downgrade(&dispatch);
    let svc = service_fn(move |req: Request<Incoming>| {
        let shared = shared.clone();
        use hyper::body::Body as _;
        let (active, reading) = service_activity.start(req.body().is_end_stream());
        let until_response = if active.is_first() {
            first_service.upgrade()
        } else {
            None
        };
        let mut req = req.map(|body| {
            http_limits::RequestBody::new(body.map_err(Into::into).boxed(), reading).boxed()
        });
        if let Some(leaf) = &peer_certificate {
            req.extensions_mut().insert(leaf.clone());
        }
        let cancel = cancel.clone();
        async move {
            let started = std::time::Instant::now();
            let mut response = tokio::select! {
                response = handle(&shared, peer, req, tls_http2.is_some()) => response,
                _ = cancel.cancelled() => return Err::<Response<Body>, std::io::Error>(std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP connection deadline")),
            };
            drop(until_response);
            if let Some(fence) = response
                .extensions_mut()
                .remove::<crate::exchange_mapi_session::PendingHeaderFence>()
            {
                let _ = fence.finalize(&mut response);
            }
            if tls_http2.is_some() {
                response
                    .headers_mut()
                    .entry(hyper::header::STRICT_TRANSPORT_SECURITY)
                    .or_insert(hyper::header::HeaderValue::from_static(
                        "max-age=63072000; includeSubDomains; preload",
                    ));
            }
            served_stats::record(started.elapsed(), response.status().as_u16());
            let streaming_sse = response.status() == StatusCode::OK
                && response
                    .headers()
                    .get(hyper::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| {
                        ct.split(';')
                            .next()
                            .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/event-stream"))
                    });
            Ok::<_, std::io::Error>(response.map(|body| {
                if streaming_sse {
                    http_limits::ResponseBody::new_streaming(body, active).boxed()
                } else {
                    http_limits::ResponseBody::new(body, active).boxed()
                }
            }))
        }
    });
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(None);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(limits.idle / 2)
        .keep_alive_timeout(limits.read);
    let builder = match tls_http2 {
        Some(true) => builder.http2_only(),
        Some(false) => builder.http1_only(),
        None => builder,
    };
    let connection = builder.serve_connection_with_upgrades(
        TokioIo::new(http_limits::HttpIo::new(
            stream,
            activity.clone(),
            tls_http2,
            permit,
        )),
        svc,
    );
    tokio::pin!(connection);
    let expired = activity.expired();
    tokio::pin!(expired);
    let graceful = tokio::select! {
        biased;
        _ = &mut expired => return,
        graceful = async {
            let deadline = first_request_deadline(&mut drain).await;
            activity.ready_to_drain(deadline).await
        } => graceful,
        _ = &mut connection => return,
    };
    drop(drain);
    drop(dispatch);
    if !graceful {
        // No HTTP/1 header or dispatched request. Hyper's H2 GOAWAY
        // handshake can otherwise wait on a peer that never sends data.
        return;
    }
    connection.as_mut().graceful_shutdown();
    tokio::select! {
        _ = &mut expired => {}
        _ = &mut connection => {}
    }
}

// Check the outer mux before admission. The root wildcard also matches /metrics.
fn registered_method_error(method: &Method, path: &str) -> Option<Response<Body>> {
    if match_mux(method.as_str(), path, None).is_some() {
        return None;
    }
    let allowed = allow_header(path, None)?;
    let Ok(value) = hyper::header::HeaderValue::try_from(allowed) else {
        return Some(proxy::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal server error\n",
        ));
    };
    let mut response = proxy::status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
    response.headers_mut().insert(hyper::header::ALLOW, value);
    Some(response)
}

// RFC 3986 §3.2.2 permits only IPv6 or IPvFuture inside brackets.
fn valid_ip_literal(literal: &str) -> bool {
    if literal.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    let Some((version, address)) = literal
        .strip_prefix(['v', 'V'])
        .and_then(|rest| rest.split_once('.'))
    else {
        return false;
    };
    !version.is_empty()
        && version.bytes().all(|b| b.is_ascii_hexdigit())
        && !address.is_empty()
        && address
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&b))
}

fn http_host_port(uri: &Uri, default_port: Option<u16>) -> Option<(&str, Option<u16>)> {
    let authority = uri.authority()?;
    let host = authority.host();
    if host.is_empty() || authority.as_str().contains('@') {
        return None;
    }
    if host.contains(['[', ']']) && !valid_ip_literal(host.strip_prefix('[')?.strip_suffix(']')?) {
        return None;
    }
    let port = match authority.as_str().strip_prefix(host)? {
        "" | ":" => default_port,
        suffix => {
            let digits = suffix.strip_prefix(':')?;
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(digits.parse().ok()?)
        }
    };
    Some((host, port))
}

// Use the same window for the core budget and any subsequent route budget.
fn admit_core(limit: &jmap::limit::EdgeLimit, identity: &ClientIdentity) -> Option<u64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    limit.limiter.allow(identity.client_ip, now).then_some(now)
}

async fn handle(
    shared: &Shared,
    peer: SocketAddr,
    mut req: Request<Body>,
    secure: bool,
) -> Response<Body> {
    // HTTP/2 carries Host in :authority. Preserve it before a proxy rewrites
    // the target URI, just as net/http exposes it through Request.Host.
    // HTTP/1 keeps its original Host-header absence: its frozen SSE cookie
    // recording rejects that absolute-form request through the Go proxy.
    if req.version() == hyper::Version::HTTP_2 {
        // RFC 9113 §8.3.1. Reject ambiguous targets before any handler sees Host.
        let hosts = req.headers().get_all(hyper::header::HOST);
        if hosts.iter().nth(1).is_some() {
            return proxy::status(StatusCode::BAD_REQUEST, "duplicate host\n");
        }
        let default_port = match req.uri().scheme_str() {
            Some("https") => Some(443),
            Some("http") => Some(80),
            _ => None,
        };
        let target = http_host_port(req.uri(), default_port);
        if req.uri().authority().is_some() && target.is_none() {
            return proxy::status(StatusCode::BAD_REQUEST, "invalid authority\n");
        }
        if let Some(host) = hosts.iter().next() {
            let parsed = host
                .to_str()
                .ok()
                .and_then(|value| Uri::builder().authority(value).build().ok());
            let Some((name, port)) = parsed
                .as_ref()
                .and_then(|uri| http_host_port(uri, default_port))
            else {
                return proxy::status(StatusCode::BAD_REQUEST, "invalid host\n");
            };
            if target.is_some_and(|(target_name, target_port)| {
                !name.eq_ignore_ascii_case(target_name) || port != target_port
            }) {
                return proxy::status(StatusCode::BAD_REQUEST, "conflicting host\n");
            }
        } else if target.is_none() {
            return proxy::status(StatusCode::BAD_REQUEST, "missing host\n");
        }
        if let Some(authority) = req.uri().authority() {
            let Ok(authority) = hyper::header::HeaderValue::from_str(authority.as_str()) else {
                return proxy::status(StatusCode::BAD_REQUEST, "invalid authority\n");
            };
            req.headers_mut().insert(hyper::header::HOST, authority);
        }
    }
    let mut identity = match shared.trusted.read() {
        Ok(trusted) => forwarded::resolve(peer.ip(), req.headers(), &trusted),
        Err(_) => return proxy::status(StatusCode::SERVICE_UNAVAILABLE, "service unavailable\n"),
    };
    // shared/clientip: the actual TLS socket is authoritative even for a
    // trusted proxy claiming that the original scheme was plaintext.
    if secure {
        identity.proto = "https";
    }
    if req.uri().path() == HEALTH_PATH || req.uri().path() == PUBLIC_HEALTHZ_PATH {
        return match *req.method() {
            Method::GET | Method::HEAD => proxy::status(StatusCode::OK, "ok\n"),
            _ => proxy::method_not_allowed("GET, HEAD"),
        };
    }
    // Require both the socket peer and any trusted forwarded client to be local.
    let local =
        peer.ip().to_canonical().is_loopback() && identity.client_ip.to_canonical().is_loopback();
    if req.uri().path() == metrics::PATH {
        if !local {
            return proxy::status(StatusCode::FORBIDDEN, "forbidden\n");
        }
        return match *req.method() {
            Method::GET | Method::HEAD => metrics::response(req.method() == Method::HEAD),
            _ => proxy::method_not_allowed("GET, HEAD"),
        };
    }
    if req.uri().path() == "/metrics" {
        if let Some(response) = registered_method_error(req.method(), req.uri().path()) {
            return response;
        }
    }
    if matches!(
        req.uri().path(),
        setjoin_search::INTERNAL_SEARCH_CANDIDATES_PATH
            | setjoin_search::INTERNAL_SEARCH_HEALTH_PATH
    ) {
        // HA followers use signed RPCs across nodes, outside browser session admission.
        if let Some(limit) = &shared.edge_limit {
            if admit_core(limit, &identity).is_none() {
                return jmap::limit::rate_limited(req.headers().get("x-request-id"));
            }
        } else if !local {
            return proxy::status(StatusCode::NOT_FOUND, "404 page not found\n");
        }
        return search_facade::handle_internal_search_rpc(shared.search_runtime.as_deref(), req)
            .await;
    }
    let route = shared.routes.match_edge(req.method(), req.uri().path());
    let report = req.uri().path() == MAIL_CONSOLE_BUDGET
        && shared.routes.match_edge(&Method::GET, req.uri().path())
            == Some(crate::routes::EXCHANGE_REPORT);
    let auth_path = is_auth_path(req.uri().path());
    // The direct Auth listener checks CSRF per route. The gateway applies
    // its outer CSRF policy before dispatching a request to Auth.
    let auth_listener = shared.routes.auth_only();
    let auth_target = route.map_or(auth_path, |r| r.target == Target::RustAuth);
    // Inspect the original URI before any mount stripping or SPA redirect.
    let blocked_auth =
        !auth_listener && setjoin_boot::AuthPath::blocked_on_gateway(req.uri().path(), auth_target);
    let request_context = |identity| RequestContext { identity };
    let stage_b = crate::stage_b::Endpoint::recognize(req.uri().path());
    let matched = if let Some(endpoint) = stage_b {
        // Never give a disabled operation to the generic admin adapters or SPA.
        let Some(handler) = endpoint.handler(&shared.routes, &req, route) else {
            let mut reply = catchall::not_found(&req, &request_context(identity));
            if matches!(endpoint, crate::stage_b::Endpoint::Erp) && req.method() == Method::HEAD {
                *reply.body_mut() = Body::default();
            }
            return reply;
        };
        if matches!(endpoint, crate::stage_b::Endpoint::Pdf) {
            req.extensions_mut().insert(http_gate::PdfSetRequest);
        }
        if matches!(endpoint, crate::stage_b::Endpoint::Item)
            && req.method() == Method::PUT
            && setjoin_admin_adapters::sidecar_admin::ambiguous_origin(req.headers())
        {
            return http_gate::problem(req.headers(), &identity, 403, "forbidden");
        }
        Some(handler)
    } else {
        shared.routes.adapter(&req, route)
    };
    // Reject malformed paths before CSRF and edge rate limiting.
    if route.is_some_and(|r| r.target == Target::LocalRust) && matched.is_some() {
        if let Some(response) = rtc::bad_escape_check(&req) {
            return response;
        }
    }
    // Always validate paths. Auth and the matched OAuth preview decode
    // their own queries so malformed parameters use the protocol error.
    let agent_preview = matched.is_some()
        && matches!(*req.method(), Method::GET | Method::HEAD)
        && req.uri().path() == "/api/v1/agent/oauth/authorize";
    let valid_text = setjoin_http_wire::query::valid_url_text;
    if !valid_text(req.uri().path())
        || (!auth_target
            && !agent_preview
            && req.uri().query().is_some_and(|query| !valid_text(query)))
    {
        let id = setjoin_http_wire::response::request_id(
            req.headers().get("x-request-id"),
            jmap::random().unwrap_or([0; 16]),
        );
        return setjoin_http_wire::response::status_problem(
            400,
            "invalid URL encoding",
            identity.proto,
            &id,
        );
    }
    // Reserve disabled protocol paths before the SPA and method-specific browser gates.
    // Enabled protocols authenticate exclusively via the Authorization header.
    let exchange = ExchangeProtocolRouter::recognize(req.uri().path()).is_some();
    // Only the local TLS handshake permits the protocol CSRF exception.
    // A trusted proxy's forwarded scheme cannot enable a plaintext mount.
    let exchange_enabled =
        secure && exchange && !auth_listener && shared.exchange_router.matches(req.uri().path());
    let mut csrf_verified = false;
    // Owner-approved security fix 2026-11-05 (#491): the global CSRF gate runs
    // before the over-budget branch. An over-budget request that is not answered
    // here used to skip it entirely (and the later gate only runs without an edge
    // limiter), so a cross-site mutation reached the routes unchecked.
    if shared.edge_limit.is_some() && !auth_listener && !exchange_enabled {
        if let Some(response) = csrf_denial(&req, &identity) {
            return response;
        }
        csrf_verified = true;
    }
    if let Some(limit) = &shared.edge_limit {
        // Go's coreLimit answers every over-budget request with its own 429 (#357).
        let Some(now) = admit_core(limit, &identity) else {
            return jmap::limit::rate_limited(req.headers().get("x-request-id"));
        };
        // Unsupported report methods consume the registered GET's Admin budget.
        let stage_budget = stage_b.map(|endpoint| endpoint.budget(req.method()));
        let budget_method = if report {
            &Method::GET
        } else {
            stage_budget.as_ref().unwrap_or(req.method())
        };
        let budget_path = req.uri().path();
        if !exchange {
            // Go mailserver's global CSRF gate runs before route-specific buckets.
            // Rejections are final before any route bucket or authentication.

            // Go's net/http request-line unescape and ServeMux canonicalization precede buildRootDispatch's belt.
            if route.is_some_and(|r| r.target == Target::LocalRust) && matched.is_some() {
                let ctx = request_context(identity.clone());
                if let Some(response) = rtc::pre_admission_check(&req, &ctx) {
                    return response;
                }
            }
            // ServeMux canonicalization precedes buildRootDispatch's belt.
            if !blocked_auth && shared.routes.catchall && shared.routes.has_root() {
                let ctx = request_context(identity.clone());
                if let Some(response) = catchall::root_redirect(&req, &ctx) {
                    return response;
                }
            }
            let skip_outer_guest = matched
                .as_ref()
                .is_some_and(|h| h.skips_outer_guest_belt(&req));
            let path = req.uri().path();
            let concrete = route.is_some_and(|r| r.scope != Scope::Root);
            let legacy = !matches!(*req.method(), Method::GET | Method::HEAD)
                && (match_mux(req.method().as_str(), path, None).is_some()
                    || match_mux(req.method().as_str(), &format!("{path}/"), None).is_some());
            // Auth proxy entries and slash-redirect subtree targets are gated too; ordinary SPA GETs and genuinely unclaimed `/auth/*` fallback paths are not.
            if !skip_outer_guest
                && (path.starts_with("/api/")
                    || (auth_path
                        && (route.is_some()
                            || unmatched::slash_redirect(&shared.routes, &req, identity.proto)
                                .is_some()))
                    || concrete
                    || legacy)
            {
                if let Some(policy_gate) = &shared.routes.policy_gate {
                    let stripped = req
                        .uri()
                        .path()
                        .strip_prefix("/api")
                        .unwrap_or(req.uri().path());
                    let surface = if stripped == "/jmap"
                        || (stripped.starts_with("/jmap/")
                            && stripped != "/jmap/ws"
                            && stripped != "/jmap/eventsource")
                    {
                        setjoin_authz::policy_gate::ProtocolSurface::Jmap
                    } else {
                        setjoin_authz::policy_gate::ProtocolSurface::Http
                    };
                    if let Some(response) = policy_gate
                        .check_optional_guest_belt(
                            req.headers(),
                            req.method().as_str(),
                            req.uri().path(),
                            surface,
                            &identity,
                        )
                        .await
                    {
                        return response;
                    }
                }
            }
            // SCIM registration is pinned at startup after the YAML/env merge,
            // as Go does. A disabled registration falls through to the root mux
            // (404 without a website, the SPA with one).
            if limit.scim_disabled(req.method(), req.uri().path())
                && route.is_some_and(|r| r.target == Target::LocalRust)
            {
                if let Some(fallback) = shared.routes.mux_fallback() {
                    return fallback.handle(req, request_context(identity)).await;
                }
                return surface::unregistered(&req, identity.proto);
            }
            // Go's guest belt precedes the route limit and may deliberately
            // answer 404. A local adapter may prove membership through its
            // verified precheck; unresolved callers remain with Go.
            if limit.has_route_limit(budget_method, budget_path)
                && !route.is_some_and(|r| r.target == Target::RustAuth)
                && shared.routes.policy_gate.is_none()
                && may_carry_guest_token(req.headers())
            {
                let admitted = if route.is_some_and(|r| r.target == Target::LocalRust) {
                    match &matched {
                        Some(adapter) => {
                            adapter
                                .admits_member(req.headers().clone(), identity.proto)
                                .await
                        }
                        None => false,
                    }
                } else {
                    false
                };
                if !admitted {
                    // D-357a-1: without the deployment verifier (no DB_DSN, or a custom
                    // embedding) Go's guest belt cannot run here; fail closed with
                    // guestgate's lookup-failure answer (middleware.go:75).
                    return http_gate::problem(
                        req.headers(),
                        &identity,
                        503,
                        "service unavailable",
                    );
                }
            }
        }
        if !limit.allow_route(budget_method, budget_path, identity.client_ip, now) {
            return jmap::limit::route_rate_limited(
                req.headers().get("x-request-id"),
                identity.proto,
            );
        }
    }
    if exchange_enabled {
        let default;
        let provider = match &shared.exchange_host {
            Some(provider) => provider,
            None => {
                default = exchange_protocols::BoundProvider::Explicit(Arc::new(
                    exchange_protocols::AuthAuthorityProtocolHost::new(
                        shared.auth_authority.clone(),
                    ),
                ));
                &default
            }
        };
        return exchange_protocols::dispatch(
            &shared.exchange_router,
            provider,
            shared.routes.policy_gate.as_deref(),
            req,
            &request_context(identity),
        )
        .await;
    }
    if !auth_listener && shared.edge_limit.is_none() && (auth_target || matched.is_some()) {
        if let Some(response) = csrf_denial(&req, &identity) {
            return response;
        }
        csrf_verified = true;
    }
    if exchange {
        return catchall::not_found(&req, &request_context(identity));
    }
    if blocked_auth {
        return proxy::status(StatusCode::NOT_FOUND, "404 page not found\n");
    }
    if let Some(reply) = stage_b.and_then(|endpoint| endpoint.method_error(&req, identity.proto)) {
        return reply;
    }
    // Device body proofs require buffering before PolicyGate admission.
    // ERP accepts only sessions that can be admitted from headers alone.
    if matches!(stage_b, Some(crate::stage_b::Endpoint::Erp))
        && req.method() == Method::POST
        && req.headers().contains_key("x-device-body-sha256")
    {
        return http_gate::problem(req.headers(), &identity, 403, "forbidden");
    }
    if report {
        if req.method() != Method::GET {
            return crate::exchange_protocols_admin_http::method_not_allowed(&req, identity.proto);
        }
        crate::exchange_protocols_admin_http::bind_listener(
            &mut req,
            shared.exchange_router.flags,
            shared.exchange_host.as_ref(),
            secure,
        );
    }
    if shared.routes.catchall && shared.routes.has_root() {
        let ctx = request_context(identity.clone());
        if let Some(reply) = catchall::root_redirect(&req, &ctx) {
            return reply;
        }
    }
    // #357/#378: unmatched auth paths get a trailing slash redirect or a
    // root fallback only after CSRF, budgets and guest admission.
    if route.is_none() && auth_path && shared.routes.has_root() {
        if let Some(fallback) = shared.routes.mux_fallback() {
            if let Some(reply) = unmatched::slash_redirect(&shared.routes, &req, identity.proto) {
                return reply;
            }
            return fallback.handle(req, request_context(identity)).await;
        }
    }
    let target = route.map_or(
        if auth_path {
            Target::RustAuth
        } else {
            Target::LocalRust
        },
        |r| r.target,
    );
    // Qualified auth routes reach the configured AuthAuthority or remote auth endpoint.
    match target {
        Target::RustAuth => {
            if route.is_some_and(|r| r.target == Target::RustAuth && r.mount.dual()) {
                strip_api_prefix(&mut req);
            }
            if let Some(authority) = &shared.auth_authority {
                let meta = setjoin_authz::auth_authority::AuthRequestMeta {
                    client_ip: identity.client_ip,
                    proto: identity.proto,
                    peer,
                    tls: secure,
                    csrf_verified,
                };
                let mut response = match authority.handle_http(req, meta).await {
                    Ok(response) => response,
                    Err(setjoin_authz::auth_authority::AuthAuthorityError::PayloadTooLarge) => {
                        proxy::status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large\n")
                    }
                    Err(setjoin_authz::auth_authority::AuthAuthorityError::Unavailable(_)) => {
                        proxy::status(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "Rust auth upstream unavailable\n",
                        )
                    }
                    Err(_) => proxy::status(StatusCode::BAD_GATEWAY, "auth authority error\n"),
                };
                if !auth_listener && route.is_some_and(|r| r.mount.dual()) {
                    setjoin_http_wire::response::security_headers(
                        response.headers_mut(),
                        identity.proto,
                    );
                    response
                        .headers_mut()
                        .entry(hyper::header::CACHE_CONTROL)
                        .or_insert_with(|| hyper::header::HeaderValue::from_static("no-store"));
                }
                return response;
            }
            return match &shared.rust_auth_upstream {
                Some(upstream) => {
                    let mut response = upstream.forward(req, &identity).await;
                    if !auth_listener && route.is_some_and(|r| r.mount.dual()) {
                        setjoin_http_wire::response::security_headers(
                            response.headers_mut(),
                            identity.proto,
                        );
                        response
                            .headers_mut()
                            .entry(hyper::header::CACHE_CONTROL)
                            .or_insert_with(|| hyper::header::HeaderValue::from_static("no-store"));
                    }
                    response
                }
                None => proxy::status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Rust auth upstream unavailable\n",
                ),
            };
        }
        Target::LocalRust => {}
    }
    let check_protected =
        crate::http_gate::protected(&req) && route.is_some_and(|r| r.scope != Scope::Root);
    match matched {
        Some(route) => {
            // RequireAuth + 9-stage PolicyGate admission in a single pass.
            let needs_session = route.requires_session(&req);
            if !route.owns_policy_gate(&req) && (needs_session || check_protected) {
                if let Some(policy_gate) = &shared.routes.policy_gate {
                    let path_only = req.uri().path();
                    let stripped = path_only.strip_prefix("/api").unwrap_or(path_only);
                    let surface = if matches!(*req.method(), Method::GET | Method::HEAD)
                        && stripped.starts_with("/mail-attachment/")
                    {
                        setjoin_authz::policy_gate::ProtocolSurface::AttachmentTransfer
                    } else if stripped == "/jmap" || stripped.starts_with("/jmap/") {
                        setjoin_authz::policy_gate::ProtocolSurface::Jmap
                    } else {
                        setjoin_authz::policy_gate::ProtocolSurface::Http
                    };
                    let ctx = request_context(identity.clone());
                    match policy_gate
                        .admit_http(&mut req, &ctx, surface, needs_session)
                        .await
                    {
                        Ok(Some(admission)) => {
                            req.extensions_mut().insert(admission);
                        }
                        Ok(None) => {}
                        Err(response) => return response,
                    }
                }
            }
            let ctx = request_context(identity);
            if let Some(facade) = &shared.search_facade {
                req.extensions_mut().insert(Arc::clone(facade));
            }
            route.handle(req, ctx).await
        }
        None => {
            let ctx = request_context(identity);
            catchall::root_redirect(&req, &ctx).unwrap_or_else(|| catchall::not_found(&req, &ctx))
        }
    }
}

pub(crate) fn strip_api_prefix(req: &mut Request<Body>) {
    if !req.uri().path().starts_with("/api/") {
        return;
    }
    if let Some(stripped) = req
        .uri()
        .path_and_query()
        .and_then(|pq| pq.as_str().strip_prefix("/api"))
        .and_then(|rest| rest.parse::<Uri>().ok())
    {
        *req.uri_mut() = stripped;
    }
}

fn csrf_denial(req: &Request<Body>, identity: &ClientIdentity) -> Option<Response<Body>> {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        || jmap::csrf::allows(req.headers(), identity.proto)
    {
        return None;
    }
    let id = jmap::reply::request_id(
        req.headers().get("x-request-id"),
        jmap::random().unwrap_or([0; 16]),
    );
    let mut response = jmap::reply::response(
        problem::middleware(403, "csrf_failed", "CSRF validation failed"),
        identity.proto,
        id,
    );
    *response.status_mut() = StatusCode::FORBIDDEN;
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/problem+json"),
    );
    Some(response)
}

fn may_carry_guest_token(headers: &hyper::HeaderMap) -> bool {
    if headers
        .get(hyper::header::AUTHORIZATION)
        .is_some_and(|value| value.as_bytes().starts_with(b"Bearer "))
    {
        return true;
    }
    headers.get_all(hyper::header::COOKIE).iter().any(|value| {
        value.to_str().map_or(true, |cookies| {
            cookies.split(';').any(|cookie| {
                cookie
                    .trim()
                    .split_once('=')
                    .is_some_and(|(name, value)| name == "access_token" && !value.is_empty())
            })
        })
    })
}

#[cfg(test)]
#[path = "../tests/stage_b.rs"]
pub(crate) mod stage_b_tests;

#[cfg(test)]
mod gateway_admission_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn gateway(edge_limit: Option<jmap::limit::EdgeLimit>) -> Gateway {
        Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("192.0.2.10/32").unwrap(),
                upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit,
            },
            RouteTable::default(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn gateway_metrics_requires_a_loopback_peer() {
        let gateway = gateway(None);
        let remote = "192.0.2.10:443".parse().unwrap();
        for method in [Method::GET, Method::HEAD, Method::POST] {
            let req = Request::builder()
                .method(method)
                .uri(metrics::PATH)
                .header("x-forwarded-for", Ipv4Addr::LOCALHOST.to_string())
                .body(Body::default())
                .unwrap();
            let res = handle(&gateway.shared, remote, req, true).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
        }
        for peer in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 80)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 80)),
        ] {
            for method in [Method::GET, Method::HEAD] {
                let req = Request::builder()
                    .method(method.clone())
                    .uri(metrics::PATH)
                    .body(Body::default())
                    .unwrap();
                let res = handle(&gateway.shared, peer, req, false).await;
                assert_eq!(res.status(), StatusCode::OK);
                let bytes = res.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(bytes.is_empty(), method == Method::HEAD);
            }
        }
    }

    #[tokio::test]
    async fn internal_search_uses_the_core_ip_budget_before_dispatch() {
        let limiter = jmap::limit::Limiter::new(1, 60);
        let gateway = gateway(Some(jmap::limit::EdgeLimit::new(limiter)));
        let peer = "192.0.2.11:443".parse().unwrap();
        // With no runtime, only the first request per window can reach the 404.
        let mut admitted = 0;
        for i in 0..6 {
            let request = if i % 2 == 0 {
                Request::get(setjoin_search::INTERNAL_SEARCH_HEALTH_PATH)
            } else {
                Request::post(setjoin_search::INTERNAL_SEARCH_CANDIDATES_PATH)
            };
            let req = request.body(Body::default()).unwrap();
            let res = handle(&gateway.shared, peer, req, true).await;
            if res.status() == StatusCode::NOT_FOUND {
                admitted += 1;
            } else {
                assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
            }
        }
        assert!((1..=2).contains(&admitted)); // Allow one window rollover.
    }
}

#[cfg(test)]
mod exchange_report_tests {
    use super::*;

    const PATH: &str = "/api/admin/exchange-protocols";

    #[test]
    fn mail_console_uses_only_the_gateway_api_mount() {
        use setjoin_edge_contract::routes::{registrations, RouteLimit};
        let table = RouteTable::default();
        let report = table.match_edge(&Method::GET, PATH).unwrap();
        assert!(setjoin_edge_contract::CONTRACTED_OPERATIONS.contains(&("GET", PATH)));
        let queue = table
            .match_edge(&Method::GET, "/api/admin/queue/summary")
            .unwrap();
        assert!(registrations().any(|(group, method, path)| {
            method == report.method
                && path == report.path
                && group
                    .middleware
                    .is_some_and(|m| m.session && m.limiter == Some(RouteLimit::Admin))
        }));
        assert_eq!(
            report,
            setjoin_edge_contract::routes::EdgeRoute {
                path: "/admin/exchange-protocols",
                ..queue
            }
        );
        assert_ne!(table.match_edge(&Method::GET, report.path), Some(report));
        assert_ne!(
            table.match_edge(&Method::GET, &format!("{PATH}/ews/revoke")),
            Some(report)
        );
        let auth = table.with_edge_routes(|r| !r.scope.gateway());
        assert!(auth.match_edge(&Method::GET, PATH).is_none());
    }

    #[tokio::test]
    async fn report_challenges_anonymous_reads_and_rejects_writes() {
        let flags = crate::parse_exchange_protocols(Some("autodiscover,ews")).unwrap();
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("").unwrap(),
                upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: Some(jmap::limit::EdgeLimit::new(jmap::limit::Limiter::new(
                    200, 60,
                ))),
            },
            RouteTable::default().with_catchall(catchall::CatchallRoute::new()),
        )
        .unwrap()
        .with_exchange_protocols(flags)
        .with_bound_exchange(exchange_protocols::tests::mailbox(Some(flags)));
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
        ] {
            let request = Request::builder()
                .method(method.clone())
                .uri(PATH)
                .header("x-admin", "true")
                .header("x-request-id", "exchange-test")
                .body(
                    http_body_util::Empty::<bytes::Bytes>::new()
                        .map_err(|e| match e {})
                        .boxed(),
                )
                .unwrap();
            let response = handle(
                &gateway.shared,
                "192.0.2.10:443".parse().unwrap(),
                request,
                true,
            )
            .await;
            let headers = response.headers();
            if method == Method::GET {
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(
                    headers[hyper::header::WWW_AUTHENTICATE],
                    r#"Negotiate, Bearer realm="mailserver""#
                );
                assert!(!headers.contains_key(hyper::header::ALLOW));
            } else {
                assert_eq!(
                    response.status(),
                    StatusCode::METHOD_NOT_ALLOWED,
                    "{method}"
                );
                assert_eq!(headers[hyper::header::ALLOW], "GET");
                assert!(!headers.contains_key(hyper::header::WWW_AUTHENTICATE));
            }
            assert_eq!(headers["content-type"], "application/problem+json");
            assert_eq!(headers["cache-control"], "no-store");
            assert_eq!(headers["x-request-id"], "exchange-test");
            assert_eq!(headers["x-content-type-options"], "nosniff");
            assert_eq!(headers["x-frame-options"], "DENY");
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            if method == Method::HEAD {
                assert!(bytes.is_empty());
            } else {
                let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(problem["status"], status.as_u16());
                assert_eq!(problem["instance"], "/admin/exchange-protocols");
                assert!(problem.get("surfaces").is_none());
                assert!(problem.get("implementation").is_none());
            }
        }
        // Allow for a minute rollover. Even split across two windows, at least
        // one gets 60 admin requests plus all four methods over budget.
        let peer: SocketAddr = "192.0.2.11:443".parse().unwrap();
        let methods = [Method::POST, Method::PUT, Method::PATCH, Method::DELETE];
        let mut limited = [false; 4];
        for i in 0..2 * (60 + methods.len()) {
            let index = i % methods.len();
            let req = Request::builder()
                .method(methods[index].clone())
                .uri(PATH)
                .body(
                    http_body_util::Empty::<bytes::Bytes>::new()
                        .map_err(|e| match e {})
                        .boxed(),
                )
                .unwrap();
            let status = handle(&gateway.shared, peer, req, true).await.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                limited[index] = true;
            } else {
                assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
            }
        }
        assert_eq!(limited, [true; 4]);
    }
}

#[cfg(test)]
mod authority_tests {
    use super::*;

    #[tokio::test]
    async fn http2_rejects_ambiguous_hosts_before_dispatch() {
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::default(),
                upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default(),
        )
        .unwrap();
        let peer = "192.0.2.10:443".parse().unwrap();
        let target = "https://mail.example:443/healthz";
        let invalid = StatusCode::BAD_REQUEST;
        let cases: &[(&str, &[&str], StatusCode)] = &[
            (target, &[], StatusCode::OK),
            (target, &["MAIL.example"], StatusCode::OK),
            (target, &["mail.example:443"], StatusCode::OK),
            (target, &["other.example"], invalid),
            (target, &["mail.example:80"], invalid),
            (target, &["mail.example", "mail.example"], invalid),
            (
                "https://mail.example:8443/healthz",
                &["mail.example:8443:443"],
                invalid,
            ),
            ("https://user@mail.example/healthz", &[], invalid),
            ("https://mail.example:65536/healthz", &[], invalid),
            ("https://[2001:db8::1::2]/healthz", &[], invalid),
            ("/healthz", &["[mail.example]:443"], invalid),
            ("/healthz", &["[v1.]"], invalid),
            ("/healthz", &["[v1.a:b]:443"], StatusCode::OK),
            (
                "https://[2001:db8::1]/healthz",
                &["[2001:db8::1]:443"],
                StatusCode::OK,
            ),
            ("/healthz", &["mail.example:8443"], StatusCode::OK),
            ("/healthz", &["mail.example:abc"], invalid),
            ("/healthz", &["user@mail.example"], invalid),
            ("/healthz", &[], invalid),
        ];
        for &(uri, hosts, expected) in cases {
            let mut request = Request::get(uri).version(hyper::Version::HTTP_2);
            for host in hosts {
                request = request.header(hyper::header::HOST, *host);
            }
            let req = request.body(Body::default()).unwrap();
            let response = handle(&gateway.shared, peer, req, true).await;
            assert_eq!(response.status(), expected, "{uri} {hosts:?}");
        }
    }
}

#[cfg(test)]
mod method_tests {
    use super::registered_method_error;
    use hyper::header::ALLOW;
    use hyper::{Method, StatusCode};
    use setjoin_edge_contract::routes::{edge_routes, Mount, Scope};

    #[test]
    fn method_errors_follow_the_outer_mux_registration() {
        // A POST-only registration distinguishes catalog lookup from a fixed GET/HEAD rule.
        assert!(
            registered_method_error(&Method::POST, "/telemetry").is_none(),
            "the outer mux must admit POST for telemetry"
        );
        for method in [Method::GET, Method::HEAD] {
            let response = registered_method_error(&method, "/telemetry").unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers().get_all(ALLOW).iter().count(), 1);
            assert_eq!(response.headers()[ALLOW], "POST");
            assert!(registered_method_error(&method, "/metrics").is_none());
        }
        assert!(registered_method_error(&Method::POST, "/not-registered").is_none());

        // The mux also sees API-relative patterns. Only the root owns this spelling.
        let metrics: Vec<_> = edge_routes()
            .filter(|r| r.path == "/metrics")
            .map(|r| (r.method, r.scope, r.mount))
            .collect();
        assert_eq!(metrics, [("GET", Scope::Outer, Mount::Root)]);
        for verb in ["get", "head", "REPORT"] {
            let method = Method::from_bytes(verb.as_bytes()).unwrap();
            let response = registered_method_error(&method, "/metrics").unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers().get_all(ALLOW).iter().count(), 1);
            assert_eq!(response.headers()[ALLOW], "GET, HEAD");
        }
    }
}
