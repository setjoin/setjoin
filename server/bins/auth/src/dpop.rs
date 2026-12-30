//! Native DPoP admission and token-binding helpers (#352).
use super::*;
use setjoin_identity::session::Session;
use sha2::{Digest, Sha256};
use std::net::Ipv6Addr;

/// Only the credentials checked for this request can pass synchronous factor handlers.
#[derive(Clone, Default)]
struct LiveAccess(Vec<[u8; 32]>);

impl LiveAccess {
    fn permits(&self, token: &str) -> bool {
        self.0.contains(&Sha256::digest(token.as_bytes()).into())
    }
}

pub(super) enum AccessError {
    Unauthorized,
    WrongType,
    TokenBinding,
}

pub(super) fn single_header<'a>(req: &'a Request<Body>, name: &str) -> Option<&'a str> {
    let mut values = req.headers().get_all(name).into_iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

pub(super) fn forwarded_proto_token(v: &str) -> Option<&'static str> {
    let trimmed = v.trim();
    if trimmed.eq_ignore_ascii_case("http") {
        Some("http")
    } else if trimmed.eq_ignore_ascii_case("https") {
        Some("https")
    } else {
        None
    }
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Accepts a single sanitized host[:port] (hostname, IPv4, or bracketed IPv6);
/// mirrors Go `authserver/internal/token.sanitizedForwardedHost`.
pub(super) fn sanitized_forwarded_host(v: &str) -> Option<&str> {
    let v = v.trim();
    if v.is_empty()
        || v.len() > 255
        || !v.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        })
        || v.contains("..")
    {
        return None;
    }
    if v.starts_with('[') {
        let closing = v.find(']')?;
        let rest = &v[closing + 1..];
        if !rest.is_empty() && (!rest.starts_with(':') || !valid_port(&rest[1..])) {
            return None;
        }
        if v[1..closing].parse::<Ipv6Addr>().is_err() {
            return None;
        }
        return Some(v);
    }
    if let Some((host, port)) = v.split_once(':') {
        if host.is_empty()
            || host.contains(['[', ']'])
            || port.contains(['[', ']', ':'])
            || !valid_port(port)
        {
            return None;
        }
        return Some(v);
    }
    if v.contains(['[', ']', ':']) {
        return None;
    }
    Some(v)
}

impl AuthServer {
    /// Reconstructs the client-facing `htu` URI (scheme + host + escaped path,
    /// without query string), mirroring Go `token.dpopClientFacingURI`.
    pub(super) fn dpop_client_facing_uri(&self, req: &Request<Body>) -> String {
        let origin = self.client_origin(req);
        let scheme = origin.scheme;
        let host = origin
            .forwarded_host
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .or_else(|| single_header(req, "host"))
            .or_else(|| req.uri().authority().map(|a| a.as_str()))
            .unwrap_or("");
        let path = req.uri().path();
        let path = if path.is_empty() { "/" } else { path };
        format!("{scheme}://{host}{path}")
    }

    // Factor and OIDC handlers verify access synchronously. Check revocation at
    // dispatch, then require a token-specific result before consuming DPoP.
    pub(super) async fn prepare_access(&self, req: &mut Request<Body>) {
        req.extensions_mut().remove::<LiveAccess>();
        // Public sign-in and recovery do not use an ambient access cookie.
        // Device bootstrap authenticates its explicit bearer separately.
        let path = req.uri().path();
        if req.method() == Method::OPTIONS
            || matches!(
                path,
                "/device/register" | "/auth/login" | "/auth/refresh" | "/auth/oidc/callback"
            )
            || path.starts_with("/auth/forgot-password/")
            || path.starts_with("/auth/webauthn/login/")
            || (path.starts_with("/auth/saml/") && path.ends_with("/acs"))
        {
            return;
        }
        let Some(token) = Self::presented_access_token(req.headers()) else {
            return;
        };
        // Possession may fall back from a failed bearer to a separate cookie.
        let fallback = if req.uri().path().starts_with("/auth/mfa/possession/") {
            let mut cookies = req.headers().clone();
            cookies.remove("authorization");
            Self::presented_access_token(&cookies).filter(|cookie| cookie != &token)
        } else {
            None
        };
        let mut live = LiveAccess::default();
        for candidate in std::iter::once(token).chain(fallback) {
            if let Some(session) = self.signed_access(&candidate) {
                if session.text("typ") == "access"
                    && self
                        .revocations
                        .allows(&self.app_db, session.claims())
                        .await
                {
                    live.0.push(Sha256::digest(candidate.as_bytes()).into());
                }
            }
        }
        req.extensions_mut().insert(live);
    }

    fn signed_access(&self, token: &str) -> Option<Session> {
        Session::verify(
            token,
            self.keys.as_deref(),
            self.legacy.as_ref(),
            &self.config.issuer,
        )
    }

    pub(super) fn dpop_admission_denied(path: &str) -> Response<Body> {
        let mut r = Self::push_problem(401, "Unauthorized", Some("dpop_admission"), path);
        r.headers_mut().insert(
            "www-authenticate",
            hyper::header::HeaderValue::from_static("Bearer realm=\"authserver\""),
        );
        r
    }

    /// Runs the full session-acceptance funnel once per presented token:
    /// signature, access type, request-bound revocation decision, and
    /// DPoP proof-of-possession for `cnf`-bound tokens.
    pub(super) fn verify_presented_access(
        &self,
        req: &Request<Body>,
        token: &str,
        require_ath: bool,
    ) -> Result<Session, AccessError> {
        if token.is_empty() {
            return Err(AccessError::Unauthorized);
        }
        let session = self.signed_access(token).ok_or(AccessError::Unauthorized)?;
        if session.text("typ") != "access" {
            return Err(AccessError::WrongType);
        }
        if !req
            .extensions()
            .get::<LiveAccess>()
            .is_some_and(|live| live.permits(token))
        {
            return Err(AccessError::Unauthorized);
        }
        if let Some(jkt) = session.bound_jkt() {
            let uri = self.dpop_client_facing_uri(req);
            let proof = single_header(req, "dpop").ok_or(AccessError::TokenBinding)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            let valid = if require_ath {
                setjoin_authz::dpop::verify(
                    proof,
                    req.method().as_str(),
                    &uri,
                    jkt,
                    now,
                    &self.dpop_replay,
                    token,
                )
            } else {
                setjoin_authz::dpop::verify_without_ath(
                    proof,
                    req.method().as_str(),
                    &uri,
                    jkt,
                    now,
                    &self.dpop_replay,
                )
            };
            if !valid {
                return Err(AccessError::TokenBinding);
            }
        }
        Ok(session)
    }

    /// Evaluates `dpop_jwk` and `feature.token_binding` once before minting or
    /// irreversible completion effects. Malformed/unsupported JWKs degrade to
    /// unbound (`Ok(None)`); flag-read DB errors fail closed with 500 (#454).
    pub(super) async fn resolve_dpop_cnf(
        &self,
        dpop_jwk: Option<&Value>,
        path: &str,
    ) -> Result<Option<String>, Response<Body>> {
        let Some(jwk) =
            dpop_jwk.filter(|v| !matches!(v, Value::Object(m) if m.is_empty()) && !v.is_null())
        else {
            return Ok(None);
        };
        let enabled = match login::enabled(&self.app_db, "feature.token_binding").await {
            Ok(v) => v,
            Err(_) => return Err(Self::failure(500, "internal error", path)),
        };
        if !enabled {
            return Ok(None);
        }
        Ok(setjoin_authz::dpop::thumbprint(jwk))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req_with(uri: &str, headers: &[(&str, &str)], tls: bool) -> Request<Body> {
        let mut builder = Request::get(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let mut req = builder.body(body("")).unwrap();
        req.extensions_mut().insert(ConnectionMeta {
            peer: "192.0.2.10:40000".parse().unwrap(),
            tls,
        });
        req
    }

    #[test]
    fn live_access_is_bound_to_the_checked_credential() {
        let mut live = LiveAccess::default();
        assert!(!live.permits("first"));
        live.0.push(Sha256::digest(b"first").into());
        assert!(live.permits("first"));
        assert!(!live.permits("second"));
    }

    fn proxy_server() -> AuthServer {
        let mut config = Config::for_secret(String::new());
        config.trusted_proxies.push("192.0.2.0/24".parse().unwrap());
        crate::unit_tests::test_server(config)
    }

    #[test]
    fn dpop_and_csrf_require_a_trusted_forwarding_peer() {
        let mut server = proxy_server();
        let mut req = req_with(
            "/auth/me",
            &[
                ("host", "mail.test"),
                ("origin", "http://proxy.test"),
                ("x-forwarded-proto", "http"),
                ("x-forwarded-host", "proxy.test"),
            ],
            true,
        );
        assert_eq!(
            server.dpop_client_facing_uri(&req),
            "http://proxy.test/auth/me"
        );
        assert!(server.csrf_failure(&req).is_none());
        server.config.trusted_proxies.clear();
        assert_eq!(
            server.dpop_client_facing_uri(&req),
            "https://mail.test/auth/me"
        );
        assert_eq!(server.csrf_failure(&req).unwrap().status(), 403);
        req.headers_mut()
            .insert("origin", "https://mail.test".parse().unwrap());
        assert!(server.csrf_failure(&req).is_none());
        server.config.trust_proxy = true;
        assert_eq!(
            server.dpop_client_facing_uri(&req),
            "http://proxy.test/auth/me"
        );
        req.extensions_mut().remove::<ConnectionMeta>();
        assert_eq!(
            server.dpop_client_facing_uri(&req),
            "http://mail.test/auth/me"
        );
        assert_eq!(server.csrf_failure(&req).unwrap().status(), 403);
    }

    #[test]
    fn csrf_falls_back_to_direct_tls_for_invalid_forwarding() {
        let server = proxy_server();
        let oversized = "a".repeat(256);
        for host in ["bad!host", "host:bad", oversized.as_str()] {
            let req = req_with(
                "/terms/accept",
                &[
                    ("host", "mail.test"),
                    ("origin", "https://mail.test"),
                    ("x-forwarded-host", host),
                    ("x-forwarded-proto", "http,https"),
                ],
                true,
            );
            assert!(server.csrf_failure(&req).is_none());
            assert_eq!(
                server.dpop_client_facing_uri(&req),
                "https://mail.test/terms/accept"
            );
        }
    }

    #[test]
    fn repeated_forwarding_fields_do_not_override_the_dpop_uri() {
        let server = proxy_server();
        let req = req_with(
            "/auth/me",
            &[
                ("host", "mail.test"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-proto", "http"),
                ("x-forwarded-host", "first.test"),
                ("x-forwarded-host", "second.test"),
            ],
            false,
        );
        assert_eq!(
            server.dpop_client_facing_uri(&req),
            "http://mail.test/auth/me"
        );
    }

    #[test]
    fn client_facing_uri_matches_go_sanitization() {
        let server = proxy_server();
        assert_eq!(
            server.dpop_client_facing_uri(&req_with(
                "/auth/me?ignored=1",
                &[("host", "mail.example.com")],
                false
            )),
            "http://mail.example.com/auth/me"
        );
        assert_eq!(
            server.dpop_client_facing_uri(&req_with(
                "/auth/me",
                &[("host", "mail.example.com")],
                true
            )),
            "https://mail.example.com/auth/me"
        );
        assert_eq!(
            server.dpop_client_facing_uri(&req_with(
                "/auth/webauthn/credential/a%2Fb/name?x=1",
                &[
                    ("host", "internal:8443"),
                    ("x-forwarded-proto", "  HTTPS "),
                    ("x-forwarded-host", " [::1]:8443 "),
                ],
                false
            )),
            "https://[::1]:8443/auth/webauthn/credential/a%2Fb/name"
        );
        assert_eq!(
            server.dpop_client_facing_uri(&req_with(
                "/auth/me",
                &[
                    ("host", "fallback.test:8080"),
                    ("x-forwarded-proto", "https, http"),
                    ("x-forwarded-host", "evil.test, good.test"),
                ],
                false
            )),
            "http://fallback.test:8080/auth/me"
        );
        for bad_host in [
            "",
            "evil.test/path",
            "user@evil.test",
            "a..b.test",
            ":8443",
            "example.com:",
            "example.com:99999",
            "example.com:abc",
            "a:b:c",
            "[::1",
            "[::1]foo",
            "[::1]:bad",
            "[127.0.0.1]",
            "example.com]",
        ] {
            assert_eq!(
                server.dpop_client_facing_uri(&req_with(
                    "http://safe.test",
                    &[("host", "safe.test"), ("x-forwarded-host", bad_host)],
                    true
                )),
                "https://safe.test/",
                "bad forwarded host {bad_host:?}"
            );
        }
    }
}
