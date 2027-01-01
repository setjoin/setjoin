//! Thin gateway adapter for F13 `/rtc` and `/rtc/` (#410).
//!
//! Signal proxy mechanics, path canonicalization, and upstream resolution live
//! in `setjoin_meet::rtc`.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use setjoin_authz::token::KeySource;
use setjoin_pg::AppPool;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub use setjoin_meet::rtc::{signal_upstream_from_env, signal_upstream_from_url, SFU_SIGNAL};

pub struct RtcRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    configured: bool,
    upstream: String,
    client: Client<HttpConnector, Body>,
    fallback: Option<Arc<crate::catchall::CatchallRoute>>,
    check_guest: bool,
}

impl<K: KeySource + 'static> RtcRoute<K> {
    /// Construct a route for a directly supplied SFU socket address.
    pub fn new(
        exec: AppPool,
        keys: Arc<K>,
        issuer: String,
        configured: bool,
        upstream: SocketAddr,
    ) -> Self {
        Self::from_signal_upstream(exec, keys, issuer, configured, upstream.to_string())
    }

    /// Use the resolved signal origin without applying configuration defaults again.
    pub fn from_signal_upstream(
        exec: AppPool,
        keys: Arc<K>,
        issuer: String,
        configured: bool,
        upstream: String,
    ) -> Self {
        let mut connector = HttpConnector::new();
        // net/http's DefaultTransport dial timeout.
        connector.set_connect_timeout(Some(Duration::from_secs(30)));
        connector.set_nodelay(true);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .build(connector);
        Self {
            exec,
            keys,
            issuer,
            configured,
            upstream,
            client,
            fallback: None,
            check_guest: true,
        }
    }

    /// Go's root mux, answering `/rtc` while LiveKit is unconfigured (#357).
    pub fn with_fallback(mut self, fallback: Arc<crate::catchall::CatchallRoute>) -> Self {
        self.fallback = Some(fallback);
        self
    }

    /// Skip the adapter-local guest belt when front-door `PolicyGateHttpAdapter`
    /// already enforces it on `/rtc` and `/rtc/`.
    pub fn without_guest_belt(mut self) -> Self {
        self.check_guest = false;
        self
    }
}

/// Go's `net/http` request-line `url.ParseRequestURI` bad-escape rejection
/// (400), run before outer CSRF and edge rate limiting.
pub fn bad_escape_check(req: &Request<Body>) -> Option<Response<Body>> {
    setjoin_meet::rtc::bad_escape_check(req)
}

/// Go's `net/http` bad-escape rejection (400) and `ServeMux` clean-path
/// redirect (307) for `/rtc`, invoked before outer guest admission so
/// malformed escapes and unclean paths never turn into 401/404.
pub fn pre_admission_check(req: &Request<Body>, c: &RequestContext) -> Option<Response<Body>> {
    if !setjoin_meet::rtc::is_rtc(req.uri().path()) {
        return None;
    }
    let id = setjoin_http_wire::response::request_id(
        req.headers().get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    );
    setjoin_meet::rtc::canonical_check(req, c.identity.proto, &id)
        .err()
        .map(|response| *response)
}

impl<K: KeySource + 'static> Intercept for RtcRoute<K> {
    fn skips_outer_guest_belt(&self, req: &Request<Body>) -> bool {
        !self.configured
            && !req
                .uri()
                .path()
                .strip_prefix("/api")
                .is_some_and(|rest| rest.starts_with('/'))
    }

    fn matches(&self, req: &Request<Body>) -> bool {
        setjoin_meet::rtc::is_rtc(req.uri().path())
    }

    fn handle(&self, req: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        let (configured, upstream, client, check_guest) = (
            self.configured,
            self.upstream.clone(),
            self.client.clone(),
            self.check_guest,
        );
        let fallback = self.fallback.clone();
        Box::pin(async move {
            let id = setjoin_http_wire::response::request_id(
                req.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or([0; 16]),
            );
            let decoded = match setjoin_meet::rtc::canonical_check(&req, c.identity.proto, &id) {
                Ok(decoded) => decoded,
                Err(response) => return *response,
            };
            let is_api_mount = req
                .uri()
                .path()
                .strip_prefix("/api")
                .is_some_and(|rest| rest.starts_with('/'));
            if !configured && !is_api_mount {
                return match fallback {
                    Some(fallback) => fallback.serve_spa_or_404(req, c).await,
                    None => crate::surface::unregistered(&req, c.identity.proto),
                };
            }
            if check_guest {
                let gate = setjoin_authz::policy_gate::PolicyGate::new(exec, keys, issuer)
                    .with_guest_allowlist(Arc::new(crate::http_gate::GatewayGuestAllowlist));
                if let Some(response) = crate::http_gate::HttpPolicyGate::check_optional_guest_belt(
                    &crate::http_gate::PolicyGateHttpAdapter::new(Arc::new(gate)),
                    req.headers(),
                    req.method().as_str(),
                    req.uri().path(),
                    setjoin_authz::policy_gate::ProtocolSurface::Http,
                    &c.identity,
                )
                .await
                {
                    return response;
                }
            }
            if !configured {
                return crate::surface::unregistered(&req, c.identity.proto);
            }
            let client_ip = c.identity.client_ip.to_string();
            setjoin_meet::rtc::serve(
                req,
                c.identity.proto,
                &client_ip,
                id,
                &decoded,
                &upstream,
                &client,
            )
            .await
        })
    }
}
