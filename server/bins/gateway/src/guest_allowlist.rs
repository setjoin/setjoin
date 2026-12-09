//! Frozen Go guestgate allowRules, source e3333b005 (#406).
//! Kept as native data so deleting Go source cannot break the Rust build.
pub(super) const RULES: &[(&str, &str, &str)] = &[
    ("", "prefix", "/chat/"),
    ("GET", "exact", "/jmap/ws"),
    ("GET", "exact", "/jmap/eventsource"),
    ("GET", "exact", "/.well-known/jmap"),
    ("GET", "exact", "/auth/me"),
    ("POST", "exact", "/auth/refresh"),
    ("POST", "exact", "/auth/logout"),
    ("HEAD", "prefix", "/drive/chunks/"),
    ("PUT", "prefix", "/drive/chunks/"),
    ("GET", "exact", "/drive/nodes"),
    ("GET", "regex", "^/drive/versions/[0-9]+/content$"),
    ("GET", "regex", "^/drive/versions/[0-9]+/preview$"),
    ("GET", "exact", "/auth/guest-invite/accept"),
    ("POST", "exact", "/auth/guest-invite/accept"),
    ("GET", "root-prefix", "/guest-invite/"),
    ("GET", "exact", "/meet"),
    ("POST", "exact", "/meet"),
    ("GET", "regex", "^/meet/by-slug/[^/]+$"),
    ("GET", "regex", "^/meet/[0-9]+$"),
    (
        "POST",
        "regex",
        "^/meet/[0-9]+/(join|lock|settings|role|kick|end|knock|recording|captions)$",
    ),
    ("DELETE", "regex", "^/meet/[0-9]+/(recording|captions)$"),
    ("POST", "regex", "^/meet/[0-9]+/requests/[0-9]+$"),
    (
        "POST",
        "regex",
        "^/meet/[0-9]+/breakouts(/(assign|close|join))?$",
    ),
    ("GET", "regex", "^/public/meet/[^/]+/join-request/[0-9]+$"),
    ("GET", "exact", "/rtc"),
    ("GET", "prefix", "/rtc/"),
];

/// Native data mirrors every rule of frozen Go's guest allowlist.
pub(crate) fn allowed(method: &hyper::Method, path: &str) -> bool {
    struct Rule {
        method: &'static str,
        kind: &'static str,
        pattern: &'static str,
        regex: Option<regex::Regex>,
    }
    static RULES: std::sync::OnceLock<Vec<Rule>> = std::sync::OnceLock::new();
    let rules = RULES.get_or_init(|| {
        self::RULES
            .iter()
            .map(|&(method, kind, pattern)| {
                assert!(
                    matches!(kind, "exact" | "prefix" | "root-prefix" | "regex"),
                    "unknown guest rule"
                );
                Rule {
                    method,
                    kind,
                    pattern,
                    regex: (kind == "regex")
                        .then(|| regex::Regex::new(pattern).expect("frozen guest regex")),
                }
            })
            .collect()
    });
    let decoded = String::from_utf8_lossy(&crate::inventory::unescape(path)).into_owned();
    let p = if decoded.starts_with("/api/") {
        &decoded[4..]
    } else {
        &decoded
    };
    rules.iter().any(|r| {
        if !r.method.is_empty() && r.method != method.as_str() {
            return false;
        }
        match r.kind {
            "exact" => p == r.pattern,
            "prefix" => p.starts_with(r.pattern),
            "root-prefix" => decoded.starts_with(r.pattern),
            "regex" => r.regex.as_ref().is_some_and(|re| re.is_match(p)),
            _ => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Method;

    #[test]
    fn guest_allowlist_matches_exact_prefix_root_and_regex_rules() {
        assert!(allowed(&Method::GET, "/rtc"));
        assert!(allowed(&Method::GET, "/api/rtc/token"));
        assert!(!allowed(&Method::POST, "/rtc"));
        assert!(allowed(&Method::GET, "/.well-known/jmap"));
        assert!(allowed(&Method::GET, "/api/.well-known/jmap"));
        assert!(allowed(&Method::GET, "/api/drive/versions/42/content"));
        assert!(!allowed(&Method::GET, "/api/drive/versions/abc/content"));
        assert!(allowed(&Method::GET, "/guest-invite/tok"));
        assert!(!allowed(&Method::GET, "/api/guest-invite/tok"));
    }
}
