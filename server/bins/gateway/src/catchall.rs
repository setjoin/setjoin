//! Frozen Go's root mux and SPA fallback (#416).
mod static_file;
use crate::{inventory::Inventory, Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response, StatusCode};

use setjoin_authz::{token::KeySource, Authorized};
use setjoin_pg::{AppPool, Type};
use std::sync::Arc;

trait CatchallAuth: Send + Sync {
    fn admit(
        &self,
        headers: hyper::HeaderMap,
        method: Method,
        uri: hyper::Uri,
        scope: crate::deny::Scope,
    ) -> BoxFuture<Result<Authorized, crate::deny::Refusal>>;
    fn admits_member(&self, headers: hyper::HeaderMap) -> BoxFuture<bool>;
}

struct Verifier<K> {
    exec: AppPool,
    keys: Arc<K>,
    issuer: String,
}

impl<K: KeySource + 'static> CatchallAuth for Verifier<K> {
    fn admit(
        &self,
        headers: hyper::HeaderMap,
        method: Method,
        uri: hyper::Uri,
        scope: crate::deny::Scope,
    ) -> BoxFuture<Result<Authorized, crate::deny::Refusal>> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            use http_body_util::BodyExt;
            let mut req = Request::new(
                http_body_util::Empty::<bytes::Bytes>::new()
                    .map_err(|n| match n {})
                    .boxed(),
            );
            *req.method_mut() = method;
            *req.uri_mut() = uri;
            *req.headers_mut() = headers;
            crate::deny::admit(&exec, &*keys, &issuer, &req, scope).await
        })
    }

    fn admits_member(&self, headers: hyper::HeaderMap) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::admit(
                &exec,
                &*keys,
                &issuer,
                &headers,
                "GET",
                "/",
                crate::deny::Scope::Member,
            )
            .await
            .is_ok()
        })
    }
}

#[derive(Clone)]
pub struct CatchallRoute {
    inventory: Arc<Inventory>,
    exec: Option<AppPool>,
    tx_factory: Option<setjoin_authz::principals::TxFactory>,
    admission: Option<Arc<dyn CatchallAuth>>,
    pub meet_configured: bool,
    pub website: Option<Arc<setjoin_static::website::Website>>,
}
impl Default for CatchallRoute {
    fn default() -> Self {
        Self::new()
    }
}
impl CatchallRoute {
    pub fn new() -> Self {
        Self {
            inventory: Arc::new(
                Inventory::parse(crate::inventory::BUNDLED).expect("bundled inventory"),
            ),
            exec: None,
            tx_factory: None,
            admission: None,
            meet_configured: false,
            website: None,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = Some(tx_factory);
        self
    }
    pub fn with_auth<K: KeySource + 'static>(
        self,
        exec: AppPool,
        keys: Arc<K>,
        issuer: String,
    ) -> Self {
        self.with_auth_mode(exec, keys, issuer)
    }
    /// Main pairs this with RouteTable::with_policy_gate: the outer guest belt
    /// has already answered its errors before mux/alias dispatch.
    pub fn with_terminal_auth<K: KeySource + 'static>(
        self,
        exec: AppPool,
        keys: Arc<K>,
        issuer: String,
    ) -> Self {
        self.with_auth_mode(exec, keys, issuer)
    }
    fn with_auth_mode<K: KeySource + 'static>(
        mut self,
        exec: AppPool,
        keys: Arc<K>,
        issuer: String,
    ) -> Self {
        if self.tx_factory.is_none() {
            self.tx_factory = Some(setjoin_authz::principals::TxFactory::new(exec.clone()));
        }
        self.exec = Some(exec.clone());
        self.admission = Some(Arc::new(Verifier { exec, keys, issuer }));
        self
    }

    /// Fallback for unconfigured bare `/rtc`, matching Go's root SPA/404 branch without forwarding or 308 redirects.
    pub(crate) fn serve_spa_or_404(
        &self,
        r: Request<Body>,
        c: RequestContext,
    ) -> BoxFuture<Response<Body>> {
        let tx_factory = self.tx_factory.clone();
        let website = self.website.clone();
        Box::pin(async move {
            if let Some(website) = website {
                if r.uri().path() == "/" && matches!(*r.method(), Method::GET | Method::HEAD) {
                    if let Some(factory) = tx_factory.as_ref() {
                        if setjoin_static::website::needs_setup(factory).await {
                            return redirect(&r, &c, 302, "/setup");
                        }
                    }
                }
                return static_file::serve(&website, &r, &c).await;
            }
            plain(&r, &c, 404, "404 page not found\n")
        })
    }
}
impl Intercept for CatchallRoute {
    fn requires_session(&self, r: &Request<Body>) -> bool {
        r.uri()
            .path()
            .strip_prefix("/api")
            .and_then(|path| self.inventory.go_match(r.method(), path, None))
            .is_some_and(|route| {
                matches!(
                    route.path.as_str(),
                    "/chat/" | "/drive/" | "/meet" | "/meet/"
                )
            })
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        self.inventory
            .find(r.method(), r.uri().path())
            .is_some_and(|route| {
                matches!(
                    route.path.as_str(),
                    "/" | "/api/" | "/chat/" | "/drive/" | "/meet" | "/meet/"
                )
            })
    }
    fn admits_member(&self, h: hyper::HeaderMap, _s: &'static str) -> BoxFuture<bool> {
        let admission = self.admission.clone();
        Box::pin(async move {
            match admission {
                Some(f) => f.admits_member(h).await,
                None => false,
            }
        })
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let website = self.website.clone();
        let inventory = self.inventory.clone();
        let (exec, admission, configured, tx_factory) = (
            self.exec.clone(),
            self.admission.clone(),
            self.meet_configured,
            self.tx_factory.clone(),
        );
        Box::pin(async move {
            let path = r.uri().path();
            // StripPrefix checks the escaped spelling as well as decoded Path.
            if path
                .split('/')
                .nth(1)
                .is_some_and(|p| p != "api" && crate::inventory::unescape(p) == b"api")
            {
                return plain(&r, &c, 404, "404 page not found\n");
            }
            if let Some(path) = path.strip_prefix("/api/") {
                let stripped = format!("/{path}");
                if let Some(reply) = mux_redirect(&inventory, &r, &c, &stripped, None) {
                    return reply;
                }
                if let Some(route) = inventory.go_match(r.method(), &stripped, None) {
                    if matches!(
                        route.path.as_str(),
                        "/chat/" | "/drive/" | "/meet" | "/meet/"
                    ) {
                        let scope = if route.path == "/drive/" {
                            crate::deny::Scope::DriveUser
                        } else {
                            crate::deny::Scope::User
                        };
                        let auth = match &admission {
                            Some(f) => match f
                                .admit(
                                    r.headers().clone(),
                                    r.method().clone(),
                                    r.uri().clone(),
                                    scope,
                                )
                                .await
                            {
                                Ok(auth) => auth,
                                Err(refusal) => {
                                    return crate::deny::native(refusal, r.headers(), &c)
                                }
                            },
                            None => {
                                return crate::deny::native(
                                    if credential(&r) {
                                        crate::deny::Refusal::Unavailable
                                    } else {
                                        crate::deny::Refusal::NoCredential
                                    },
                                    r.headers(),
                                    &c,
                                );
                            }
                        };
                        let Some(exec) = exec else {
                            // Unreachable: `with_auth_mode` installs the executor with the
                            // verifier. Fail closed natively.
                            return problem(&r, &c, 503, "service unavailable");
                        };
                        let app = match route.family {
                            12 => "chat",
                            14 => "drive",
                            _ => "meet",
                        };
                        let key = format!("feature.{app}");
                        let on=exec.run_public_read_pipelined("SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key=$1),false)",&[(&key,Type::TEXT)]).await;
                        match on {
                            Ok(rows) if !rows[0].get::<_, bool>(0) => {
                                return problem(&r, &c, 404, "not found")
                            }
                            Ok(_) => {}
                            // Go reads toggles from memory: an unreadable toggle fails closed
                            // with #354's approved precondition-read answer (no Go counterpart).
                            Err(_) => return problem(&r, &c, 503, "service unavailable"),
                        }
                        let user = auth.context().user_id();
                        let entitled = exec
                            .run_public_read_pipelined(
                                "SELECT check_user_app_entitlement($1,$2)",
                                &[(&user, Type::INT8), (&app, Type::TEXT)],
                            )
                            .await;
                        // Go's RequireApp: false and a reducer error are both a 403 (fail closed).
                        if !entitled.is_ok_and(|rows| rows[0].get::<_, bool>(0)) {
                            return not_entitled(
                                &r,
                                &c,
                                tx_factory.as_ref(),
                                &auth,
                                app,
                                &stripped,
                            )
                            .await;
                        }
                        if app == "meet" && !configured {
                            let id = crate::jmap::reply::request_id(
                                r.headers().get("x-request-id"),
                                crate::jmap::random().unwrap_or([0; 16]),
                            );
                            return crate::meet::unconfigured(
                                &String::from_utf8_lossy(&crate::inventory::unescape(&stripped)),
                                &c,
                                id,
                                &crate::chat_channels::problem_language(r.headers()),
                            );
                        }
                        if let Some(reply) =
                            mux_redirect(&inventory, &r, &c, &stripped, Some(route.family))
                        {
                            return reply;
                        }
                        return mux_error(&inventory, &r, &c, &stripped, Some(route.family));
                    }
                    return plain(&r, &c, 404, "404 page not found\n");
                }
                return mux_error(&inventory, &r, &c, &stripped, None);
            } else if !matches!(*r.method(), Method::GET | Method::HEAD)
                && (inventory.go_match(r.method(), path, None).is_some()
                    || trailing(&inventory, r.method(), path, None))
                && !pinned(path)
            {
                return redirect(
                    &r,
                    &c,
                    308,
                    &format!(
                        "/api{}",
                        r.uri().path_and_query().map_or("/", |path| path.as_str())
                    ),
                );
            }
            if let Some(website) = website {
                if r.uri().path() == "/" && matches!(*r.method(), Method::GET | Method::HEAD) {
                    if let Some(factory) = tx_factory.as_ref() {
                        if setjoin_static::website::needs_setup(factory).await {
                            return redirect(&r, &c, 302, "/setup");
                        }
                    }
                }
                return static_file::serve(&website, &r, &c).await;
            }
            plain(&r, &c, 404, "404 page not found\n")
        })
    }
}
fn token_cookie(r: &Request<Body>) -> bool {
    r.headers().get_all("cookie").iter().any(|v| {
        v.to_str().map_or(true, |s| {
            s.split(';').any(|p| {
                p.trim().strip_prefix("access_token=").is_some_and(|value| {
                    let value = value.trim();
                    let value = value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or(value);
                    !value.is_empty()
                })
            })
        })
    })
}
fn credential(r: &Request<Body>) -> bool {
    r.headers().contains_key("authorization") || token_cookie(r)
}

fn problem(r: &Request<Body>, c: &RequestContext, status: u16, detail: &str) -> Response<Body> {
    let mut reply = plain(r, c, status, "");
    reply.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/problem+json"),
    );
    crate::problem::set_body(
        &mut reply,
        crate::problem::Problem::new(status, detail).body(),
    );
    reply
}

/// Go's `RequireApp` denial (`middleware/app_entitlement.go:47-60`): a 403 problem whose
/// instance is the stripped, decoded path, then the best-effort `app_blocked` audit.
async fn not_entitled(
    r: &Request<Body>,
    c: &RequestContext,
    tx_factory: Option<&setjoin_authz::principals::TxFactory>,
    auth: &Authorized,
    app: &str,
    stripped: &str,
) -> Response<Body> {
    if let Some(factory) = tx_factory {
        let ip = c.identity.client_ip.to_string();
        if let Ok(principal) = factory.mint_user_from_authorized(auth, &ip).await {
            let _ = tokio::time::timeout(
                setjoin_authz::precheck_timeout(),
                factory.audit_app_blocked(&principal, app, &ip),
            )
            .await;
        }
    }
    let path = String::from_utf8_lossy(&crate::inventory::unescape(stripped)).into_owned();
    let id = crate::jmap::reply::request_id(
        r.headers().get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    );
    let language = crate::chat_channels::problem_language(r.headers());
    let detail = "Access to this application is not permitted for your account.";
    let mut response = crate::chat_channels::problem(403, detail, &path, c, id, &language);
    crate::problem::set_body(
        &mut response,
        crate::problem::Problem::new(403, detail)
            .kind("https://setjoin.com/errors/forbidden")
            .instance(&path)
            .body(),
    );
    response
}

fn mux_error(
    i: &Inventory,
    r: &Request<Body>,
    c: &RequestContext,
    path: &str,
    inner: Option<usize>,
) -> Response<Body> {
    let allowed = i.go_allowed(path, inner);
    if allowed.is_empty() {
        plain(r, c, 404, "404 page not found\n")
    } else {
        let mut reply = plain(r, c, 405, "Method Not Allowed\n");
        if let Ok(value) = allowed.parse() {
            reply.headers_mut().insert("allow", value);
        }
        reply
    }
}

fn pinned(path: &str) -> bool {
    include_str!("../../../../scripts/api-pinned-prefixes.txt")
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|p| p.starts_with('/'))
        .any(|p| path == p || path.strip_prefix(p).is_some_and(|s| s.starts_with('/')))
}
/// The root mux owns only /api/ and /. CONNECT bypasses path cleaning.
pub(crate) fn root_redirect(r: &Request<Body>, c: &RequestContext) -> Option<Response<Body>> {
    let path = r.uri().path();
    let clean = if *r.method() == Method::CONNECT {
        path.to_owned()
    } else {
        clean(path)
    };
    if crate::inventory::unescape(&clean) == b"/api" {
        return Some(redirect(r, c, 307, &with_query("/api/", r)));
    }
    (path != clean).then(|| redirect(r, c, 307, &with_query(&escape_path(clean.as_bytes()), r)))
}
fn clean(path: &str) -> String {
    let mut parts = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let mut out = format!("/{}", parts.join("/"));
    if path.ends_with('/') && out != "/" {
        out.push('/');
    }
    out
}
fn escape_path(path: &[u8]) -> String {
    let mut out = String::new();
    for &b in path {
        if b.is_ascii_alphanumeric() || b"-._~/:@&=+$,;".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
fn with_query(path: &str, r: &Request<Body>) -> String {
    match r.uri().query() {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.into(),
    }
}
fn trailing(i: &Inventory, m: &Method, path: &str, inner: Option<usize>) -> bool {
    if path.ends_with('/') {
        return false;
    }
    let slash = format!("{path}/");
    let exact = |pattern: &str, path: &str| {
        if pattern.ends_with('/') || pattern.ends_with("...}") {
            path.ends_with('/') && pattern.split('/').count() == path.split('/').count()
        } else {
            true
        }
    };
    i.go_match(m, &slash, inner)
        .is_some_and(|route| exact(&route.path, &slash))
        && !i
            .go_match(m, path, inner)
            .is_some_and(|route| exact(&route.path, path))
}
fn mux_redirect(
    i: &Inventory,
    r: &Request<Body>,
    c: &RequestContext,
    path: &str,
    inner: Option<usize>,
) -> Option<Response<Body>> {
    trailing(i, r.method(), path, inner).then(|| {
        redirect(
            r,
            c,
            307,
            &with_query(
                // #223: `mux_redirect` is called on `/api`-stripped paths; retain the `/api` prefix.
                &format!("/api{}/", escape_path(&crate::inventory::unescape(path))),
                r,
            ),
        )
    })
}
fn html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}
pub(crate) fn redirect(
    r: &Request<Body>,
    c: &RequestContext,
    status: u16,
    location: &str,
) -> Response<Body> {
    let title = crate::problem::title(status);
    let mut reply = plain(r, c, status, "");
    reply.headers_mut().remove("content-type");
    if matches!(*r.method(), Method::GET | Method::HEAD) {
        reply.headers_mut().insert(
            "content-type",
            hyper::header::HeaderValue::from_static("text/html; charset=utf-8"),
        );
        if *r.method() == Method::GET {
            crate::problem::set_body(
                &mut reply,
                format!("<a href=\"{}\">{title}</a>.\n\n", html(location)),
            );
        }
    }
    reply
        .headers_mut()
        .insert("location", location.parse().expect("escaped location"));
    reply
}
/// Go's `http.NotFound` behind the root mux's middleware: every unknown route's bare 404.
pub(crate) fn not_found(r: &Request<Body>, c: &RequestContext) -> Response<Body> {
    plain(r, c, 404, "404 page not found\n")
}

fn plain(r: &Request<Body>, c: &RequestContext, status: u16, body: &str) -> Response<Body> {
    let id = crate::jmap::reply::request_id(
        r.headers().get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    );
    let mut response = crate::jmap::reply::response(body.into(), c.identity.proto, id);
    *response.status_mut() = StatusCode::from_u16(status).expect("HTTP status");
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::pinned;

    #[test]
    fn pinned_strips_inline_comments() {
        assert!(pinned("/rtc"));
        assert!(pinned("/rtc/x"));
        assert!(pinned("/auth/login"));
        assert!(pinned("/link-protect"));
        assert!(!pinned("/chat/rooms"));
    }
}
