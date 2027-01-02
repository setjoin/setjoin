//! Registration metadata and matching shared by the Setjoin HTTP listeners.
//! The gateway applies admission, budgets and feature configuration after matching.

/// Decode valid percent escapes in a gateway path. Malformed escapes and plus signs stay literal.
pub fn unescape_percent(segment: &str) -> Vec<u8> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push((a * 16 + b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub use crate::route_catalog::{
    registrations, rule_registrations, App, Middleware, Mount, RouteGroup, RouteLimit, Scope,
    Target, ROUTE_GROUPS,
};

/// A borrowed registration. Pattern strings remain in the compiled catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdgeRoute<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub scope: Scope,
    pub family: usize,
    pub mount: Mount,
    pub target: Target,
}

pub fn edge_routes() -> impl Iterator<Item = EdgeRoute<'static>> {
    registrations().map(|(group, method, path)| EdgeRoute {
        method,
        path,
        scope: group.scope,
        family: group.family,
        mount: group.mount,
        target: group.target,
    })
}

/// Split first, then decode. An escaped slash cannot create a segment.
pub fn is_auth_path(path: &str) -> bool {
    path.strip_prefix('/')
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(first, _)| unescape_percent(first) == b"auth")
}

/// Resolve public ownership. Gateway declarations win on shared probes and
/// discovery, while concrete auth operations outrank gateway auth stubs.
pub fn match_route(method: &str, path: &str) -> Option<EdgeRoute<'static>> {
    resolve(edge_routes(), method, path, false)
}

fn mux_routes(app: Option<App>) -> impl Iterator<Item = EdgeRoute<'static>> {
    edge_routes().filter(move |route| match app {
        Some(app) => route.scope == Scope::Nested(app),
        None => {
            matches!(route.scope, Scope::Outer | Scope::App(_))
                || (route.scope == Scope::Endpoint && route.mount == Mount::Api)
        }
    })
}

/// Resolve a path relative to the API mount or an authenticated app router.
pub fn match_mux(method: &str, path: &str, app: Option<App>) -> Option<EdgeRoute<'static>> {
    mux_routes(app)
        .filter_map(|route| Some((match_score(route.method, route.path, method, path)?, route)))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, route)| route)
}

/// Compute the Allow header in the current router. A wildcard accepts every
/// method, so a declined wildcard is a 404 and has no Allow header.
pub fn allow_header(path: &str, app: Option<App>) -> Option<String> {
    let mut methods = std::collections::BTreeSet::new();
    let slash = (!path.ends_with('/')).then(|| format!("{path}/"));
    for route in mux_routes(app) {
        if path_score(route.path, path).is_some()
            || slash
                .as_deref()
                .is_some_and(|p| path_score(route.path, p).is_some())
        {
            if route.method == "*" {
                return None;
            }
            methods.insert(route.method);
            if route.method == "GET" {
                methods.insert("HEAD");
            }
        }
    }
    (!methods.is_empty()).then(|| methods.into_iter().collect::<Vec<_>>().join(", "))
}

/// Split the literal mount once per request, before any segment decoding.
/// Admission and dispatch must see the same spelling, including a root
/// registration whose own pattern starts with `/api/`.
#[derive(Clone, Copy)]
pub struct RequestPath<'a> {
    raw: &'a str,
    api: Option<&'a str>,
}

impl<'a> RequestPath<'a> {
    pub fn new(raw: &'a str) -> Self {
        Self {
            raw,
            api: raw
                .strip_prefix("/api")
                .filter(|rest| rest.starts_with('/')),
        }
    }

    /// Return the path to match and whether that match used the API mount.
    pub fn candidate(self, mount: Mount, scope: Scope, pattern: &str) -> Option<(&'a str, bool)> {
        match mount {
            Mount::Root
                if self.api.is_none() && scope != Scope::Root && pattern.starts_with("/api/") =>
            {
                None
            }
            Mount::Root => Some((self.raw, false)),
            Mount::Api => Some((self.api?, true)),
            Mount::DualApi | Mount::DualRoot => {
                Some((self.api.unwrap_or(self.raw), self.api.is_some()))
            }
        }
    }
}

/// Listener fixtures narrow the same compiled registration table as the host.
pub fn resolve<'a>(
    routes: impl Iterator<Item = EdgeRoute<'a>>,
    method: &str,
    path: &str,
    auth_only: bool,
) -> Option<EdgeRoute<'a>> {
    let auth_path = is_auth_path(path);
    let request = RequestPath::new(path);
    routes
        .filter_map(|route| {
            if (auth_path && route.family != 21)
                || (auth_only && route.scope.gateway())
                || (!auth_only && route.scope == Scope::DirectAuth)
            {
                return None;
            }
            let method = method_score(route.method, method)?;
            let (rest, mounted) = request.candidate(route.mount, route.scope, route.path)?;
            let mut score = path_score(route.path, rest).or_else(|| {
                if route.mount.dual() && route.path.ends_with('/') && !rest.ends_with('/') {
                    path_score(route.path, &format!("{rest}/"))
                } else {
                    None
                }
            })?;
            if mounted {
                score.insert(0, 2);
            }
            score.push(method);
            score.push(u8::from(!mounted));
            score.push(u8::from(route.scope.gateway() != auth_path));
            Some((score, route))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, route)| route)
}

/// Segment specificity in registration order: subtree, parameter, literal, then exact end.
pub fn path_score(pattern: &str, path: &str) -> Option<Vec<u8>> {
    // CONNECT authority form has an empty URL path; Go's root fallback still owns it.
    if pattern == "/" && path.is_empty() {
        return Some(vec![0]);
    }
    let want: Vec<_> = pattern.strip_prefix('/')?.split('/').collect();
    let got: Vec<_> = path.strip_prefix('/')?.split('/').collect();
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

/// Exact methods outrank implicit HEAD on GET, followed by wildcard registrations.
pub fn method_score(registered: &str, requested: &str) -> Option<u8> {
    match registered {
        same if same == requested => Some(2),
        "GET" if requested == "HEAD" => Some(1),
        "*" => Some(0),
        _ => None,
    }
}

/// Match both method and path; literals outrank parameters before method tie-breaking.
pub fn match_score(
    method: &str,
    pattern: &str,
    request_method: &str,
    path: &str,
) -> Option<Vec<u8>> {
    let method = method_score(method, request_method)?;
    let mut score = path_score(pattern, path)?;
    score.push(method);
    Some(score)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_and_allow_require_a_literal_leading_slash() {
        assert!(path_score("prefix/health", "/health").is_none());
        assert!(match_route("GET", "prefix/health").is_none());
        for (path, app) in [
            ("prefix/admin/users", None),
            ("prefix/chat/channels/42/changes", Some(App::Chat)),
        ] {
            assert!(match_mux("GET", path, app).is_none(), "{path}");
            assert_eq!(allow_header(path, app), None, "{path}");
        }

        assert!(match_route("GET", "/%68ealth").is_some_and(|route| route.path == "/health"));
        assert!(match_route("CONNECT", "").is_some_and(|route| route.scope == Scope::Root));
    }

    // ARCH-042 §2 retires device MIME intake while retaining application backups.
    #[test]
    fn mail_reingestion_is_absent_from_both_listeners() {
        for route in edge_routes() {
            let path = route.path.strip_prefix("/api").unwrap_or(route.path);
            for root in [
                "/admin/system/recovery",
                "/admin/system/upgrades",
                "/operator/backup",
                "/recovery",
                "/jmap/recovery-raw",
            ] {
                assert!(
                    path != root && !path.starts_with(&format!("{root}/")),
                    "retired route {route:?}"
                );
            }
        }
    }

    #[test]
    fn no_public_upgrade_console_or_operator_backup() {
        for path in [
            "/admin/system/upgrades",
            "/admin/system/upgrades/preview",
            "/admin/system/upgrades/challenges",
            "/admin/system/upgrades/challenges/complete",
            "/admin/system/upgrades/intents",
            "/admin/system/upgrades/intents/42",
            "/admin/system/upgrades/intents/42/cancel",
            "/admin/system/upgrades/intents/42/diagnostics",
            "/admin/system/upgrades/recovery-context",
            "/admin/system/upgrades/recovery-sets",
            "/admin/system/upgrades/restore-proofs",
            "/operator/backup/context",
            "/operator/backup/recovery-sets",
            "/operator/backup/recovery-sets/aaaaaaaa-0000-4000-8000-000000000001",
            "/operator/backup/restore-proofs",
        ] {
            for method in ["GET", "HEAD", "POST"] {
                assert!(
                    match_route(method, &format!("/api{path}"))
                        .is_none_or(|route| route.scope == Scope::Root),
                    "{method} /api{path}"
                );
                assert!(
                    match_route(method, path).is_none_or(|route| route.scope == Scope::Root),
                    "{method} {path}"
                );
                assert!(match_mux(method, path, None).is_none());
            }
            assert!(allow_header(path, None).is_none());
        }
        for path in [
            "/api/admin/system/version",
            "/api/admin/system/upgrade/status",
            "/api/updates/appcast",
            "/api/updates/linux-amd64/bundle.bin",
        ] {
            assert!(
                match_route("GET", path).is_some_and(|route| !route.scope.fallback()),
                "{path}"
            );
        }
    }

    #[test]
    fn rule_previews_are_native_api_endpoints_with_their_own_budgets() {
        for (path, limiter) in [
            ("/settings/rules/replay", None),
            ("/admin/rules/replay", Some(RouteLimit::Admin)),
            ("/admin/dlp/replay", Some(RouteLimit::Admin)),
        ] {
            let public = match_route("POST", &format!("/api{path}")).expect("mounted preview");
            let api = match_mux("POST", path, None).expect("API preview");
            for route in [public, api] {
                assert_eq!(route.path, path);
                assert_eq!(route.scope, Scope::Endpoint, "{path}");
                assert_eq!(route.mount, Mount::Api);
                assert_eq!(route.target, Target::LocalRust);
            }
            let middleware = registrations()
                .find(|(_, method, pattern)| *method == "POST" && *pattern == path)
                .and_then(|(group, _, _)| group.middleware);
            assert_eq!(
                middleware,
                Some(Middleware {
                    session: true,
                    limiter
                })
            );
        }
    }

    #[test]
    fn allow_includes_native_methods_and_stays_within_the_selected_router() {
        for (path, app, expected) in [
            (
                "/admin/rules/42",
                None,
                Some("DELETE, GET, HEAD, PATCH, PUT"),
            ),
            ("/admin/switches", None, Some("GET, HEAD")),
            ("/admin/offline/enabled", None, Some("GET, HEAD, PUT")),
            ("/admin/users", None, Some("GET, HEAD, POST")),
            (
                "/chat/channels/a%2Fb/changes",
                Some(App::Chat),
                Some("GET, HEAD"),
            ),
            ("/chat/channels/a%2Fb/changes", Some(App::Meet), None),
            ("/chat/channels/a%2Fb/changes", None, None),
            ("/auth/totp/", None, None),
            ("/not-registered", None, None),
        ] {
            assert_eq!(
                allow_header(path, app).as_deref(),
                expected,
                "{path} {app:?}"
            );
        }
    }
}
