//! Registration metadata and matching shared by the Setjoin HTTP listeners.
//! The gateway applies admission, budgets and feature configuration after matching.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    LocalRust,
    RustAuth,
}

/// Per-route budgets selected by a native HTTP registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteLimit {
    BookingWrite,
    Admin,
    Auth,
    BookingRead,
    MeetGuestRead,
    MeetGuestWrite,
    Setup,
    Recovery,
    Telemetry,
    LinkProtect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Middleware {
    pub session: bool,
    pub limiter: Option<RouteLimit>,
}

/// External path exposure. Dual registrations accept root and literal /api spellings.
/// Their primary spelling breaks ties with independently registered literal paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mount {
    Root,
    Api,
    DualRoot,
    DualApi,
}

impl Mount {
    pub fn dual(self) -> bool {
        matches!(self, Self::DualRoot | Self::DualApi)
    }
    pub fn api_primary(self) -> bool {
        matches!(self, Self::Api | Self::DualApi)
    }
}

/// Registrations sharing an owner and middleware. Missing middleware inherits the
/// surrounding mux; explicit middleware with no limiter shadows a limited subtree.
pub struct RouteGroup {
    pub listener: &'static str,
    pub family: usize,
    pub target: Target,
    pub outer: bool,
    pub mount: Mount,
    pub middleware: Option<Middleware>,
    pub registrations: &'static [(&'static str, &'static str)],
}

pub use crate::route_catalog::ROUTE_GROUPS;

/// Iterate each HTTP registration once with its inherited group metadata.
pub fn registrations() -> impl Iterator<Item = (&'static RouteGroup, &'static str, &'static str)> {
    ROUTE_GROUPS.iter().flat_map(|group| {
        group
            .registrations
            .iter()
            .map(move |&(method, path)| (group, method, path))
    })
}

/// Decode escaped bytes without losing invalid escapes or non-UTF-8 data.
pub fn unescape(segment: &str) -> Vec<u8> {
    let bytes = segment.as_bytes();
    let mut out = Vec::new();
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

/// Segment specificity in registration order: subtree, parameter, literal, then exact end.
pub fn path_score(pattern: &str, path: &str) -> Option<Vec<u8>> {
    // CONNECT authority form has an empty URL path; Go's root fallback still owns it.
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
            if unescape(part) != unescape(value) {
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
