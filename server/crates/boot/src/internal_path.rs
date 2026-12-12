//! Public auth ingress. Normalization is for admission and upload limits only.

use std::borrow::Cow;

/// Exact registrations on the dedicated, internal-key-gated auth listener.
pub const INTERNAL_ONLY_AUTH_PATHS: [&str; 3] =
    ["/auth/scim/disable", "/auth/agent/token", "/admin/reload"];

/// The gateway also serves non-auth routes whose parameters can be arbitrary
/// bytes. Keep malformed auth paths distinct from reserved registrations.
pub enum AuthPath<'a> {
    Public(Cow<'a, str>),
    Internal,
    Malformed,
}

impl<'a> AuthPath<'a> {
    /// Preserve the local, permission-checked gateway operation and its bare
    /// redirect. Neither spelling may pass through an auth transport.
    pub fn blocked_on_gateway(raw: &'a str, targets_auth: bool) -> bool {
        match Self::classify(raw) {
            Self::Public(_) => false,
            Self::Malformed => targets_auth,
            Self::Internal => targets_auth || !matches!(raw, "/admin/reload" | "/api/admin/reload"),
        }
    }

    /// Classify the URI path without the query. Never rewrite the dispatch URI.
    pub fn classify(raw: &'a str) -> Self {
        let Some(path) = normalize(raw) else {
            return Self::Malformed;
        };
        let unmounted = path
            .get(..4)
            .filter(|prefix| prefix.eq_ignore_ascii_case("/api"))
            .map_or(path.as_ref(), |_| &path[4..]);
        if INTERNAL_ONLY_AUTH_PATHS
            .iter()
            .any(|private| unmounted.eq_ignore_ascii_case(private))
        {
            Self::Internal
        } else {
            Self::Public(path)
        }
    }
}

fn normalize(raw: &str) -> Option<Cow<'_, str>> {
    let path = if raw.contains('%') {
        for (at, _) in raw.match_indices('%') {
            if !raw
                .as_bytes()
                .get(at + 1..at + 3)?
                .iter()
                .all(u8::is_ascii_hexdigit)
            {
                return None;
            }
        }
        Cow::Owned(String::from_utf8(setjoin_http_wire::query::unescape_percent(raw)).ok()?)
    } else {
        Cow::Borrowed(raw)
    };
    if !path.starts_with('/') || path.bytes().any(|b| b.is_ascii_control() || b == b'\\') {
        return None;
    }
    if path == "/" || (!path.ends_with('/') && !path.contains("//") && !path.contains("/.")) {
        return Some(path);
    }
    let mut clean = String::with_capacity(path.len());
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => clean.truncate(clean.rfind('/').unwrap_or(0)),
            _ => {
                clean.push('/');
                clean.push_str(part);
            }
        }
    }
    if clean.is_empty() {
        clean.push('/');
    }
    Some(Cow::Owned(clean))
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn normalize_path() {
        assert_eq!(
            normalize("/auth/scim/%64isable").as_deref(),
            Some("/auth/scim/disable")
        );
        assert_eq!(
            normalize("//auth//scim/disable///").as_deref(),
            Some("/auth/scim/disable")
        );
        assert_eq!(
            normalize("/admin/reload/").as_deref(),
            Some("/admin/reload")
        );
        assert_eq!(normalize("/").as_deref(), Some("/"));
    }
}
