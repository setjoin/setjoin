//! Canonical HTTP edge route metadata and deterministic matching / `405 Allow`
//! resolution (#682).
//!
//! Replaces runtime `route-inventory.json` lookup with compile-time metadata
//! aligned with [`crate::CONTRACTED_OPERATIONS`] and explicit Rust route ownership.

use std::collections::BTreeSet;

pub use crate::routes_data::EDGE_ROUTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteTarget {
    LocalRust,
    RustAuth,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountMode {
    /// Served only at the literal `path` pattern (pinned root or literal `/api/...`).
    Pinned,
    /// Canonical external path is `/api/...`; bare non-GET/HEAD requests redirect 308 -> `/api...`.
    ApiMounted,
    /// Served at both root `{path}` and literal `/api{path}`.
    PinnedAndMounted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppSubrouter {
    Chat,
    Drive,
    Meet,
    Scim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteScope {
    /// Registered directly on the outer gateway mux.
    Outer,
    /// Registered inside a family subrouter (`/chat/`, `/drive/`, `/meet/`, `/scim/`).
    Inner(AppSubrouter),
    /// Handled by `setjoin-auth` (only active on gateway for auth dispatch, not outer mux 405/307/308).
    AuthListener,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubtreeKind {
    None,
    Root,
    Api,
    Chat,
    Drive,
    MeetExact,
    Meet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitBucket {
    Admin,
    Auth,
    BookingRead,
    BookingWrite,
    LinkProtect,
    MeetGuestRead,
    MeetGuestWrite,
    Recovery,
    Setup,
    Telemetry,
}

impl RateLimitBucket {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "adminLimit",
            Self::Auth => "authLimit",
            Self::BookingRead => "bookingReadLimit",
            Self::BookingWrite => "bookingWriteLimit",
            Self::LinkProtect => "linkProtectLimit",
            Self::MeetGuestRead => "meetGuestReadLimit",
            Self::MeetGuestWrite => "meetGuestWriteLimit",
            Self::Recovery => "recoveryLimit",
            Self::Setup => "setupLimit",
            Self::Telemetry => "telemetryLimit",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteLimit {
    /// Not part of the Go ServeMux golden middleware table (does not override subtree match).
    Unset,
    /// Explicitly registered in Go ServeMux without a route-specific limiter (`(none)` / `requireAuth`).
    None,
    /// Explicitly rate-limited bucket in Go ServeMux.
    Bucket(RateLimitBucket),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeRoute {
    pub method: &'static str,
    pub path: &'static str,
    pub target: RouteTarget,
    pub mount: MountMode,
    pub scope: RouteScope,
    pub subtree: SubtreeKind,
    pub auth_family: bool,
    pub require_auth: bool,
    pub rate_limit: RouteLimit,
}

impl EdgeRoute {
    /// Path pattern as registered on the inner/API mux (without `/api` mount prefix
    /// for `ApiMounted`, and keeping literal path for `Pinned` and `PinnedAndMounted`).
    pub fn mux_path(&self) -> &'static str {
        match self.mount {
            MountMode::ApiMounted => self.path.strip_prefix("/api").unwrap_or(self.path),
            MountMode::Pinned | MountMode::PinnedAndMounted => self.path,
        }
    }

    pub fn is_subtree(&self) -> bool {
        !matches!(self.subtree, SubtreeKind::None)
    }

    pub fn is_pinned_and_mounted(&self) -> bool {
        matches!(self.mount, MountMode::PinnedAndMounted)
    }
}

/// Percent-decode a single URI path or segment (`%XX` hex pairs only; malformed
/// escapes are preserved verbatim like Go's segment comparison).
pub fn unescape_percent(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(b[i + 1]), hex_nibble(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Reports whether `raw` has `"auth"` as its first percent-decoded path segment
/// followed by a slash, without treating `%2F` as a path separator.
pub fn is_auth_path(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix('/') else {
        return false;
    };
    let Some((seg, _)) = rest.split_once('/') else {
        return false;
    };
    unescape_percent(seg) == b"auth"
}

/// Go ServeMux-compatible segment matcher and specificity scorer.
/// Higher specificity vectors win under `Ord`.
pub fn path_score(pattern: &str, path: &str) -> Option<Vec<u8>> {
    if pattern == "/" && path.is_empty() {
        return Some(vec![0]);
    }
    let want: Vec<_> = pattern.split('/').skip(1).collect();
    let got: Vec<_> = path.split('/').skip(1).collect();
    let mut score = Vec::new();
    for (i, part) in want.iter().enumerate() {
        if (part.is_empty() && i == want.len() - 1) || part.ends_with("...}") {
            if i >= got.len() {
                return None;
            }
            score.push(0);
            return Some(score);
        }
        let value = got.get(i)?;
        if *part == "{$}" {
            if !value.is_empty() {
                return None;
            }
            score.push(3);
        } else if part.starts_with('{') && part.ends_with('}') {
            if value.is_empty() {
                return None;
            }
            score.push(1);
        } else {
            if unescape_percent(part) != unescape_percent(value) {
                return None;
            }
            score.push(2);
        }
    }
    (want.len() == got.len()).then_some(score)
}

fn method_score(route_method: &str, req_method: &str) -> Option<u8> {
    if route_method == req_method {
        Some(2)
    } else if req_method == "HEAD" && route_method == "GET" {
        Some(1)
    } else if route_method == "*" {
        Some(0)
    } else {
        None
    }
}

/// Match an HTTP `(method, path)` against the canonical edge route table.
///
/// When `auth_listener` is true (direct `setjoin-auth` mode), auth-listener-owned
/// overrides such as `POST /admin/reload` and `GET /.well-known/setjoin` prefer
/// [`RouteTarget::RustAuth`].
pub fn match_route(method: &str, path: &str, auth_listener: bool) -> Option<&'static EdgeRoute> {
    match_routes(EDGE_ROUTES, method, path, auth_listener)
}

/// Match against an explicit route slice (used by [`match_route`] and `RouteTable` tests).
pub fn match_routes<'a>(
    routes: &'a [EdgeRoute],
    method: &str,
    path: &str,
    auth_listener: bool,
) -> Option<&'a EdgeRoute> {
    let auth_path = is_auth_path(path);
    routes
        .iter()
        .filter_map(|route| {
            if auth_path && !route.auth_family {
                return None;
            }
            if !auth_listener
                && route.scope == RouteScope::AuthListener
                && matches!(
                    (route.method, route.path),
                    ("POST", "/admin/reload")
                        | ("GET", "/.well-known/setjoin")
                        | ("GET", "/health")
                        | ("GET", "/ready")
                )
            {
                return None;
            }
            let m_score = method_score(route.method, method)?;
            let mut score = match path_score(route.path, path) {
                Some(score) => score,
                None if route.is_pinned_and_mounted() => {
                    let rest = path
                        .strip_prefix("/api")
                        .filter(|r| r.starts_with('/'))
                        .unwrap_or(path);
                    path_score(route.path, rest).or_else(|| {
                        if route.path.ends_with('/') && !rest.ends_with('/') {
                            path_score(route.path, &format!("{rest}/"))
                        } else {
                            None
                        }
                    })?
                }
                None => return None,
            };
            score.push(m_score);
            // Literal /api registrations beat mounted routes.
            let mounted_api = matches!(route.mount, MountMode::ApiMounted);
            score.push(u8::from(!mounted_api));
            let is_auth_scope = matches!(route.scope, RouteScope::AuthListener);
            let preferred = if auth_listener || auth_path {
                is_auth_scope || route.target == RouteTarget::RustAuth
            } else {
                !is_auth_scope
            };
            score.push(u8::from(preferred));
            Some((score, route))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, route)| route)
}

fn in_gateway_mux(route: &EdgeRoute, inner: Option<AppSubrouter>) -> bool {
    if route.scope == RouteScope::AuthListener {
        return false;
    }
    if matches!(route.subtree, SubtreeKind::Root | SubtreeKind::Api) {
        return false;
    }
    match inner {
        Some(app) => route.scope == RouteScope::Inner(app),
        None => route.scope == RouteScope::Outer,
    }
}

/// Match against the gateway outer mux or an inner app subrouter (on `/api`-stripped paths).
pub fn match_mux(
    method: &str,
    stripped_path: &str,
    inner: Option<AppSubrouter>,
) -> Option<&'static EdgeRoute> {
    match_mux_in(EDGE_ROUTES, method, stripped_path, inner)
}

pub fn match_mux_in<'a>(
    routes: &'a [EdgeRoute],
    method: &str,
    stripped_path: &str,
    inner: Option<AppSubrouter>,
) -> Option<&'a EdgeRoute> {
    routes
        .iter()
        .filter(|r| in_gateway_mux(r, inner))
        .filter_map(|r| {
            let m_score = method_score(r.method, method)?;
            let mut score = path_score(r.mux_path(), stripped_path)?;
            score.push(m_score);
            Some((score, r))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, r)| r)
}

/// Compute sorted `Allow` methods for `stripped_path` in the gateway outer mux or an
/// inner app subrouter, auto-adding `HEAD` whenever `GET` is present.
/// Returns an empty `Vec` if no route matches or a wildcard `*` route claims the path.
pub fn allowed_methods(stripped_path: &str, inner: Option<AppSubrouter>) -> Vec<&'static str> {
    allowed_methods_in(EDGE_ROUTES, stripped_path, inner)
}

pub fn allowed_methods_in(
    routes: &[EdgeRoute],
    stripped_path: &str,
    inner: Option<AppSubrouter>,
) -> Vec<&'static str> {
    let mut methods = BTreeSet::new();
    let slash = (!stripped_path.ends_with('/')).then(|| format!("{stripped_path}/"));
    for r in routes.iter().filter(|r| in_gateway_mux(r, inner)) {
        let pattern = r.mux_path();
        let hit = path_score(pattern, stripped_path).is_some()
            || slash
                .as_deref()
                .is_some_and(|s| path_score(pattern, s).is_some());
        if hit {
            if r.method == "*" {
                return Vec::new();
            }
            methods.insert(r.method);
            if r.method == "GET" {
                methods.insert("HEAD");
            }
        }
    }
    methods.into_iter().collect()
}

pub fn allow_header(stripped_path: &str, inner: Option<AppSubrouter>) -> Option<String> {
    let methods = allowed_methods(stripped_path, inner);
    (!methods.is_empty()).then(|| methods.join(", "))
}

/// Reports whether `slash` (ending with `/`) is an exact F21 `/auth/.../` subtree route.
pub fn is_f21_auth_subtree(slash: &str) -> bool {
    slash.starts_with("/auth/")
        && slash.ends_with('/')
        && EDGE_ROUTES
            .iter()
            .any(|r| r.scope != RouteScope::AuthListener && r.auth_family && r.path == slash)
}

/// Reports whether `(method, path)` (already `/api`-stripped for mounted routes)
/// matches any `EDGE_ROUTES` entry requiring session auth (`requireAuth`).
pub fn requires_auth(method: &str, path: &str) -> bool {
    EDGE_ROUTES.iter().any(|route| {
        route.require_auth
            && (route.method == "*"
                || route.method == method
                || (method == "HEAD" && route.method == "GET"))
            && path_score(route.mux_path(), path).is_some()
    })
}

/// Select the Go ServeMux rate-limit rule matching `(method, path)` from `EDGE_ROUTES`
/// (including `RouteLimit::None` entries that override a less-specific limited subtree).
pub fn route_limit(method: &str, path: &str) -> Option<RouteLimit> {
    EDGE_ROUTES
        .iter()
        .filter_map(|route| {
            if route.rate_limit == RouteLimit::Unset {
                return None;
            }
            let m_score = method_score(route.method, method)?;
            let mut score = path_score(route.mux_path(), path)?;
            score.push(m_score);
            Some((score, route.rate_limit))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, limit)| limit)
}

/// Reports whether `(method, path)` matches a SCIM subrouter route (after `/api` strip).
pub fn is_scim_route(method: &str, path: &str) -> bool {
    let stripped = path
        .strip_prefix("/api")
        .filter(|r| r.starts_with('/'))
        .unwrap_or(path);
    EDGE_ROUTES
        .iter()
        .filter(|r| r.scope == RouteScope::Inner(AppSubrouter::Scim))
        .any(|r| {
            (r.method == method || (method == "HEAD" && r.method == "GET"))
                && path_score(r.mux_path(), stripped).is_some()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CONTRACTED_OPERATIONS;

    #[test]
    fn contracted_operations_resolve_through_edge_routes() {
        for &(method, path) in CONTRACTED_OPERATIONS {
            if matches!(
                (method, path),
                ("GET", "/healthz") | ("GET", "/_gateway/healthz")
            ) {
                continue;
            }
            let matched = match_route(method, path, false)
                .unwrap_or_else(|| panic!("missing EdgeRoute for contracted {method} {path}"));
            assert!(
                matched.method == method
                    || (method == "HEAD" && matched.method == "GET")
                    || matched.method == "*",
                "unexpected method match for {method} {path}: {matched:?}"
            );
            if method == "GET" {
                assert!(
                    match_route("HEAD", path, false).is_some(),
                    "HEAD must auto-match GET for {path}"
                );
            }
        }
    }

    #[test]
    fn previously_aliased_routes_are_explicitly_registered() {
        let oidc = match_route("POST", "/auth/oidc/op/complete", false)
            .expect("POST /auth/oidc/op/complete");
        assert_eq!(oidc.target, RouteTarget::RustAuth);
        assert_eq!(oidc.path, "/auth/oidc/op/complete");

        for method in ["GET", "HEAD"] {
            let changes = match_route(method, "/api/chat/channels/42/changes", false)
                .expect("GET/HEAD /api/chat/channels/{id}/changes");
            assert_eq!(changes.target, RouteTarget::LocalRust);
            assert_eq!(changes.path, "/api/chat/channels/{id}/changes");
            assert_eq!(changes.scope, RouteScope::Inner(AppSubrouter::Chat));
        }
        assert_eq!(
            allowed_methods("/chat/channels/42/changes", Some(AppSubrouter::Chat)),
            vec!["GET", "HEAD"]
        );
    }

    #[test]
    fn allowed_methods_are_sorted_include_head_for_get_and_respect_subrouters() {
        assert_eq!(
            allowed_methods("/admin/users", None),
            vec!["GET", "HEAD", "POST"]
        );
        assert_eq!(
            allow_header("/admin/users", None).as_deref(),
            Some("GET, HEAD, POST")
        );
        assert_eq!(
            allowed_methods("/chat/channels/123", Some(AppSubrouter::Chat)),
            vec!["PATCH"]
        );
        assert_eq!(
            allowed_methods("/drive/spaces", Some(AppSubrouter::Drive)),
            vec!["GET", "HEAD", "POST"]
        );
        assert_eq!(
            allowed_methods("/meet", Some(AppSubrouter::Meet)),
            vec!["GET", "HEAD", "POST"]
        );
        assert!(allowed_methods("/unknown", None).is_empty());
        assert!(allowed_methods("/chat/anything", None).is_empty());
    }

    #[test]
    fn pinned_and_mounted_routes_match_root_and_literal_api_only() {
        for (method, path, want_path, want_target) in [
            (
                "GET",
                "/terms/pending",
                "/terms/pending",
                RouteTarget::RustAuth,
            ),
            (
                "HEAD",
                "/terms/pending",
                "/terms/pending",
                RouteTarget::RustAuth,
            ),
            (
                "GET",
                "/api/terms/pending",
                "/terms/pending",
                RouteTarget::RustAuth,
            ),
            (
                "POST",
                "/terms/accept",
                "/terms/accept",
                RouteTarget::RustAuth,
            ),
            (
                "POST",
                "/api/terms/accept",
                "/terms/accept",
                RouteTarget::RustAuth,
            ),
            (
                "POST",
                "/auth/admin/users/1/impersonate",
                "/auth/admin/users/{id}/impersonate",
                RouteTarget::RustAuth,
            ),
            (
                "POST",
                "/api/auth/admin/users/1/impersonate",
                "/auth/admin/users/{id}/impersonate",
                RouteTarget::RustAuth,
            ),
            (
                "GET",
                "/auth/admin/unknown",
                "/auth/admin/",
                RouteTarget::LocalRust,
            ),
            (
                "GET",
                "/api/auth/admin/unknown",
                "/auth/admin/",
                RouteTarget::LocalRust,
            ),
            ("GET", "/auth/admin", "/auth/admin/", RouteTarget::LocalRust),
            (
                "GET",
                "/api/auth/admin",
                "/auth/admin/",
                RouteTarget::LocalRust,
            ),
        ] {
            let r = match_route(method, path, false)
                .unwrap_or_else(|| panic!("missing match for {method} {path}"));
            assert_eq!(
                (r.path, r.target),
                (want_path, want_target),
                "{method} {path}"
            );
        }
        assert_eq!(
            match_route("GET", "/a%70i/terms/pending", false).map(|r| r.path),
            Some("/api/")
        );
    }
}
