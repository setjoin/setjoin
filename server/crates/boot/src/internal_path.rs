//! Internal-only auth route path normalization and blocking (#681).

/// Paths owned by `AuthServer` that are strictly internal (`INTERNAL_API_KEY`)
/// and must NEVER be exposed on the public unified HTTP listener.
pub const INTERNAL_ONLY_AUTH_PATHS: [&str; 2] = ["/auth/scim/disable", "/admin/reload"];

/// Normalize a request path for security checks: percent-decode, collapse
/// repeated slashes (`//` -> `/`), and trim trailing slashes (preserving `/`).
pub fn normalize_auth_path(raw: &str) -> String {
    let bytes = setjoin_http_wire::unescape_percent(raw);
    let decoded = String::from_utf8_lossy(&bytes);
    let mut collapsed = String::with_capacity(decoded.len());
    let mut prev_slash = false;
    for ch in decoded.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    while collapsed.len() > 1 && collapsed.ends_with('/') {
        collapsed.pop();
    }
    collapsed
}

/// True when `raw` normalizes (case-insensitively) to an internal-only auth path.
pub fn is_internal_only_auth_path(raw: &str) -> bool {
    let normalized = normalize_auth_path(raw);
    INTERNAL_ONLY_AUTH_PATHS
        .iter()
        .any(|blocked| normalized.eq_ignore_ascii_case(blocked))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_only_auth_path_normalizes_percent_slashes_and_case() {
        assert_eq!(
            normalize_auth_path("/auth/scim/%64isable"),
            "/auth/scim/disable"
        );
        assert_eq!(
            normalize_auth_path("//auth//scim/disable///"),
            "/auth/scim/disable"
        );
        assert_eq!(normalize_auth_path("/admin/reload/"), "/admin/reload");
        assert_eq!(normalize_auth_path("/"), "/");

        assert!(is_internal_only_auth_path("/auth/scim/disable"));
        assert!(is_internal_only_auth_path("//auth/SCIM/%64isable///"));
        assert!(is_internal_only_auth_path("/ADMIN/RELOAD/"));
        assert!(is_internal_only_auth_path("/admin/%72eload"));
        assert!(!is_internal_only_auth_path("/auth/login"));
        assert!(!is_internal_only_auth_path("/auth/scim/disable/extra"));
    }
}
