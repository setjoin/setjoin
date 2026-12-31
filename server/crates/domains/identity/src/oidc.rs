//! OIDC Provider profile. Its signing key is independent of first-party JWTs.
use serde_json::json;
mod keys;
pub use keys::SigningKey;
mod requests;
pub use requests::{bind_code, request, Authorization};
mod crypto;
pub use crypto::CodeCipher;
mod consumers;
mod grants;
pub use consumers::{access, authenticate, end_session, introspect, revoke, userinfo};
pub use grants::{code_exchange, refresh_exchange, OAuthError, TokenReply};
use setjoin_pg::{AuthDb, Type};

/// Go url.Values.Encode ordering and application/x-www-form-urlencoded bytes.
pub fn query_response(uri: &str, fields: &[(&str, &str)], fragment: bool) -> String {
    let (base, hash) = uri
        .split_once('#')
        .map_or((uri, None), |(a, b)| (a, Some(b)));
    let (path, query) = base.split_once('?').unwrap_or((base, ""));
    let mut pairs: Vec<(String, String)> = if fragment {
        Vec::new()
    } else {
        setjoin_http_wire::query::parse_query(Some(query)).0
    };
    pairs.retain(|(k, _)| !fields.iter().any(|(name, _)| *name == k));
    pairs.extend(
        fields
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.to_string(), v.to_string())),
    );
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let encoded = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    if fragment {
        format!("{base}#{encoded}")
    } else {
        format!(
            "{path}?{encoded}{}",
            hash.map(|h| format!("#{h}")).unwrap_or_default()
        )
    }
}

/// Public, admin-registered OP client metadata. No user authority comes from
/// this lookup; authorization requests remain unbound until session completion.
pub struct Client {
    pub id: String,
    pub redirects: Vec<String>,
    pub scopes: Vec<String>,
    pub grants: Vec<String>,
    pub public: bool,
}

enum ClientLookupError {
    Rejected(String),
    Failed(&'static str),
}

impl ClientLookupError {
    fn token_error(self) -> OAuthError {
        match self {
            Self::Rejected(_) => OAuthError::new("invalid_client", ""),
            Self::Failed(message) => OAuthError::new("server_error", message),
        }
    }
}

pub async fn client(exec: &AuthDb, id: &str) -> Result<Client, String> {
    lookup_client(exec, id).await.map_err(|error| match error {
        ClientLookupError::Rejected(detail) => detail,
        ClientLookupError::Failed(message) => message.into(),
    })
}

async fn lookup_client(exec: &AuthDb, id: &str) -> Result<Client, ClientLookupError> {
    let rows = exec
        .read_contract(&crate::sql::OIDC_L68, &[(&id, Type::TEXT)])
        .await;
    decode_client(id, rows.as_deref())
}

fn decode_client(
    id: &str,
    rows: Result<&[setjoin_pg::Row], &setjoin_pg::StatementFailure>,
) -> Result<Client, ClientLookupError> {
    use ClientLookupError::{Failed, Rejected};
    let r = rows
        .map_err(|_| Failed("client lookup failed"))?
        .first()
        .ok_or_else(|| Rejected(format!("client not found: {id}")))?;
    let invalid = |_| Failed("invalid client row");
    if !r.try_get::<_, bool>(5).map_err(invalid)? {
        return Err(Rejected(format!("client disabled: {id}")));
    }
    let mut grants: Vec<String> = r.try_get(3).map_err(invalid)?;
    grants.retain(|g| matches!(g.as_str(), "authorization_code" | "refresh_token"));
    if grants.is_empty() {
        grants.push("authorization_code".into());
    }
    Ok(Client {
        id: r.try_get(0).map_err(invalid)?,
        redirects: r.try_get(1).map_err(invalid)?,
        scopes: r.try_get(2).map_err(invalid)?,
        grants,
        public: r.try_get::<_, String>(4).map_err(invalid)? == "public",
    })
}
#[allow(clippy::too_many_arguments)]
pub async fn create_request(
    exec: &AuthDb,
    client: &Client,
    redirect: &str,
    state: &str,
    nonce: &str,
    challenge: &str,
    method: &str,
    scopes: &[String],
    prompt: &str,
    max_age: Option<i64>,
    operation: setjoin_contracts::ids::OperationId,
) -> setjoin_pg::CommandOutcome<String, setjoin_pg::StatementFailure> {
    let id = match grants::random_hex(16) {
        Ok(id) => id,
        Err(e) => {
            return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(
                setjoin_pg::StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: e.description,
                },
            ))
        }
    };
    let expiry = std::time::SystemTime::now() + std::time::Duration::from_secs(600);
    // This is Go's entire one-statement transaction. The user is deliberately
    // NULL, including when an id_token_hint or a user_id parameter is supplied.
    exec.run_protocol_command_contract(
        &format!("oidc-client:{}", client.id),
        operation,
        &crate::sql::OIDC_L104,
        &[
            (&id, Type::TEXT),
            (&client.id, Type::TEXT),
            (&redirect, Type::TEXT),
            (&state, Type::TEXT),
            (&nonce, Type::TEXT),
            (&challenge, Type::TEXT),
            (&method, Type::TEXT),
            (&scopes, Type::TEXT_ARRAY),
            (&expiry, Type::TIMESTAMPTZ),
            (&prompt, Type::TEXT),
            (&max_age, Type::INT8),
        ],
        |_| Ok(id.clone()),
    )
    .await
}

fn completion_auth_time(
    claim: Option<&serde_json::Value>,
    now: std::time::SystemTime,
) -> Option<std::time::SystemTime> {
    let Some(claim) = claim else {
        return Some(now);
    };
    let seconds = claim.as_u64()?;
    let time = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))?;
    (seconds > 0 && time <= now).then_some(time)
}

/// The session is the only source of user and authentication context. An
/// unbound request capability can be claimed once; nobody may replace a bind.
pub async fn complete_request(
    exec: &AuthDb,
    session: &crate::session::Session,
    id: &str,
    operation: setjoin_contracts::ids::OperationId,
) -> setjoin_pg::CommandOutcome<bool, setjoin_pg::StatementFailure> {
    let Ok(actor) = setjoin_contracts::ids::ActorId::new(session.user()) else {
        return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable);
    };
    let now = std::time::SystemTime::now();
    let Some(time) = completion_auth_time(session.claims().get("auth_time"), now) else {
        return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable);
    };
    let acr = if session.text("acr").is_empty() {
        "aal1"
    } else {
        session.text("acr")
    };
    let amr: Vec<String> = session
        .claims()
        .get("amr")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    exec.run_user_command_contract(
        actor,
        operation,
        &crate::sql::OIDC_L139,
        &[
            (&id, Type::TEXT),
            (&session.user(), Type::INT8),
            (&time, Type::TIMESTAMPTZ),
            (&acr, Type::TEXT),
            (&amr, Type::TEXT_ARRAY),
        ],
        |rows| Ok(rows.len() == 1),
    )
    .await
}

pub fn valid_origins(configured: &str) -> bool {
    configured.split(',').all(|raw| {
        // Go trims trailing slashes before surrounding whitespace and does not
        // canonicalize shortened/integer IPv4 spellings into loopback hosts.
        let s = raw.trim_end_matches('/').trim();
        if s.is_empty() {
            return true;
        }
        let Ok(u) = url::Url::parse(s) else {
            return false;
        };
        let Some((_, rest)) = s.split_once("://") else {
            return false;
        };
        let boundary = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..boundary];
        let tail = &rest[boundary..];
        let path = tail.split(['?', '#']).next().unwrap_or("");
        if authority.is_empty()
            || authority.contains('@')
            || !path.is_empty()
            || s.contains('*')
            || u.query().is_some_and(|q| !q.is_empty())
            || u.fragment().is_some_and(|f| !f.is_empty())
        {
            return false;
        }
        let host = if authority.starts_with('[') {
            authority
                .split_once(']')
                .map(|p| p.0.trim_start_matches('['))
                .unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        u.scheme() == "https"
            || (u.scheme() == "http"
                && (host == "localhost"
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())))
    })
}

pub fn metadata(hostname: &str) -> String {
    let base = format!("https://{}", hostname.trim_end_matches('/'));
    crate::issuance::object(&[
        ("issuer", json!(base)),
        ("authorization_endpoint", json!(format!("{base}/authorize"))),
        ("token_endpoint", json!(format!("{base}/oauth/token"))),
        (
            "introspection_endpoint",
            json!(format!("{base}/oauth/introspect")),
        ),
        ("revocation_endpoint", json!(format!("{base}/revoke"))),
        ("jwks_uri", json!(format!("{base}/keys"))),
        ("userinfo_endpoint", json!(format!("{base}/userinfo"))),
        (
            "scopes_supported",
            json!(["openid", "profile", "email", "offline_access"]),
        ),
        ("response_types_supported", json!(["code"])),
        (
            "grant_types_supported",
            json!(["authorization_code", "refresh_token"]),
        ),
        (
            "token_endpoint_auth_methods_supported",
            json!(["client_secret_basic", "client_secret_post", "none"]),
        ),
        (
            "introspection_endpoint_auth_methods_supported",
            json!(["client_secret_basic"]),
        ),
        (
            "revocation_endpoint_auth_methods_supported",
            json!(["client_secret_basic", "client_secret_post"]),
        ),
        ("code_challenge_methods_supported", json!(["S256"])),
        ("acr_values_supported", json!(["aal1", "aal2"])),
        (
            "claims_supported",
            json!([
                "sub",
                "email",
                "email_verified",
                "name",
                "acr",
                "amr",
                "iss",
                "aud",
                "exp",
                "iat"
            ]),
        ),
    ]) + "\n"
}

impl SigningKey {
    pub fn discovery(&self, hostname: &str) -> String {
        discovery_values(hostname, self.algorithm()).to_string()
    }
}

fn discovery_values(hostname: &str, signing_algorithm: &str) -> serde_json::Value {
    let base = format!("https://{hostname}");
    // Go's discovery wrapper serializes a sorted map, without a newline.
    json!({
        "acr_values_supported":["aal1","aal2"],
        "authorization_endpoint":format!("{base}/authorize"),
        "claims_supported":["sub","aud","exp","iat","iss","auth_time","nonce","acr","amr","c_hash","at_hash","act","scopes","client_id","azp","preferred_username","name","family_name","given_name","locale","email","email_verified","phone_number","phone_number_verified"],
        "code_challenge_methods_supported":["S256"],
        "end_session_endpoint":format!("{base}/end_session"),
        "grant_types_supported":["authorization_code","refresh_token"],
        "id_token_signing_alg_values_supported":[signing_algorithm],
        "introspection_endpoint":format!("{base}/oauth/introspect"),
        "introspection_endpoint_auth_methods_supported":["client_secret_basic"],
        "introspection_endpoint_auth_signing_alg_values_supported":["RS256"],
        "issuer":base,
        "jwks_uri":format!("{base}/keys"),
        "request_uri_parameter_supported":false,
        "response_types_supported":["code"],
        "revocation_endpoint":format!("{base}/revoke"),
        "revocation_endpoint_auth_methods_supported":["none","client_secret_basic","client_secret_post"],
        "revocation_endpoint_auth_signing_alg_values_supported":["RS256"],
        "scopes_supported":["openid","profile","email","phone","address","offline_access"],
        "subject_types_supported":["public"],
        "token_endpoint":format!("{base}/oauth/token"),
        "token_endpoint_auth_methods_supported":["none","client_secret_basic","client_secret_post"],
        "userinfo_endpoint":format!("{base}/userinfo")
    })
}

/// Native clients may vary loopback scheme/host/port as frozen Go does; path
/// and the raw query still match a registered loopback redirect exactly.
pub fn redirect_error(client: &Client, uri: &str, response_type: &str) -> Option<&'static str> {
    const MISSING:&str="The requested redirect_uri is missing in the client configuration. If you have any questions, you may contact the administrator of the application.";
    const HTTP:&str="This client's redirect_uri is http and is not allowed. If you have any questions, you may contact the administrator of the application.";
    const CUSTOM:&str="This client's redirect_uri is using a custom schema and is not allowed. If you have any questions, you may contact the administrator of the application.";
    fn loopback_target(uri: &str) -> Option<&str> {
        let u = url::Url::parse(uri).ok()?;
        if u.fragment().is_some() || !matches!(u.scheme(), "http" | "https") {
            return None;
        }
        let (scheme, rest) = uri.split_once("://")?;
        let (authority, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if !scheme.eq_ignore_ascii_case(u.scheme())
            || authority.is_empty()
            || authority.contains(['@', '\\'])
            || uri.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return None;
        }
        let host = u.host_str()?.trim_matches(['[', ']']);
        (host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()))
        .then_some(target)
    }
    if uri.contains('#') {
        return Some("The requested redirect_uri must not contain a fragment.");
    }
    if uri.contains('\\') || uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Some(MISSING);
    }
    let registered = client.redirects.iter().any(|s| s == uri);
    if client.public && !registered {
        let Some(target) = loopback_target(uri) else {
            return Some(MISSING);
        };
        return if client
            .redirects
            .iter()
            .any(|s| loopback_target(s) == Some(target))
        {
            None
        } else {
            Some(MISSING)
        };
    }
    if !registered {
        return Some(MISSING);
    }
    let Ok(parsed) = url::Url::parse(uri) else {
        return Some(MISSING);
    };
    if matches!(parsed.scheme(), "http" | "https")
        && !uri.split_once("://").is_some_and(|(scheme, rest)| {
            scheme.eq_ignore_ascii_case(parsed.scheme()) && !rest.starts_with('/')
        })
    {
        return Some(MISSING);
    }
    if client.public {
        return (parsed.scheme() == "http" && loopback_target(uri).is_none()).then_some(HTTP);
    }
    if uri.starts_with("https://") || (uri.starts_with("http://") && response_type == "code") {
        None
    } else if uri.starts_with("http://") {
        Some(HTTP)
    } else {
        Some(CUSTOM)
    }
}

#[cfg(test)]
mod tests {
    use super::{completion_auth_time, decode_client};
    use serde_json::json;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn exact_redirects_require_absolute_uris_and_apply_http_policy_regardless_of_case() {
        use super::{redirect_error, Client};

        let check = |public, uri: &str| {
            let client = Client {
                id: "client".into(),
                redirects: vec![uri.into()],
                scopes: vec![],
                grants: vec![],
                public,
            };
            redirect_error(&client, uri, "code")
        };
        for public in [false, true] {
            assert_eq!(check(public, "https://rp.example/cb"), None);
            for uri in [
                "/cb",
                "//rp.example/cb",
                "https:///rp.example/cb",
                "https://rp.example/cb ",
                "https://rp.example/\\cb",
            ] {
                assert!(check(public, uri).is_some(), "{uri}");
            }
        }
        assert!(check(true, "HtTp://rp.example/cb").is_some());
        assert_eq!(check(true, "HtTp://localhost:3456/cb"), None);
        assert_eq!(check(true, "com.example.app:/cb"), None);
    }

    #[test]
    fn redirect_uris_reject_fragments_even_on_exact_and_loopback_matches() {
        use super::{redirect_error, Client};

        let registered = |public, uri: &str| Client {
            id: "client".into(),
            redirects: vec![uri.into()],
            scopes: vec![],
            grants: vec![],
            public,
        };
        for public in [false, true] {
            for suffix in ["#", "#section"] {
                let uri = format!("https://rp.example/cb{suffix}");
                assert!(redirect_error(&registered(public, &uri), &uri, "code").is_some());
            }
        }

        let callback = "http://localhost:3456/cb?tag=%23";
        let client = registered(true, "http://localhost/cb?tag=%23");
        assert_eq!(redirect_error(&client, callback, "code"), None);
        assert!(redirect_error(&client, &format!("{callback}#section"), "code").is_some());
        let client = registered(true, "http://localhost/cb?tag=%23#section");
        assert!(redirect_error(&client, callback, "code").is_some());
    }

    #[test]
    fn pathless_loopback_redirects_reject_trailing_spaces() {
        use super::{redirect_error, Client};

        let registered = |uri: &str| Client {
            id: "native".into(),
            redirects: vec![uri.into()],
            scopes: vec![],
            grants: vec![],
            public: true,
        };
        let client = registered("http://localhost");
        let callback = "http://localhost:3456";
        assert_eq!(redirect_error(&client, callback, "code"), None);
        assert!(redirect_error(&client, "http://localhost:3456 ", "code").is_some());
        assert!(redirect_error(&registered("http://localhost "), callback, "code").is_some());
    }

    #[test]
    fn loopback_redirects_compare_the_original_path_and_query() {
        use super::{redirect_error, Client};

        let client = Client {
            id: "native".into(),
            redirects: vec!["http://localhost/cb?tag=%27".into()],
            scopes: vec![],
            grants: vec![],
            public: true,
        };
        let callback = "http://localhost:3456/cb?tag=%27";
        assert_eq!(redirect_error(&client, callback, "code"), None);
        for uri in [
            "http://localhost:3456/other/../cb?tag=%27",
            "http://localhost:3456/cb?tag='",
            "http://localhost:3456/cb?tag=%27 ",
            "http://user@localhost:3456/cb?tag=%27",
            "http://localhost:3456\\other/cb?tag=%27",
            "http://local\thost:3456/cb?tag=%27",
        ] {
            assert!(redirect_error(&client, uri, "code").is_some(), "{uri}");
        }
        let client = Client {
            redirects: vec!["http://localhost/a\\b".into()],
            ..client
        };
        assert!(redirect_error(&client, "http://localhost:3456/a\\b", "code").is_some());
    }

    #[test]
    fn code_exchange_and_revocation_preserve_client_lookup_errors() {
        use super::ClientLookupError::{Failed, Rejected};

        let disabled = Rejected("client disabled: example".into()).token_error();
        assert_eq!(disabled.status(), 401);
        assert_eq!(disabled.wire(), "{\"error\":\"invalid_client\"}\n");
        let malformed = Failed("invalid client row").token_error();
        assert_eq!(malformed.status(), 500);
        assert_eq!(
            malformed.wire(),
            "{\"error\":\"server_error\",\"error_description\":\"invalid client row\"}\n"
        );

        for (source, entry) in [
            (
                include_str!("oidc/grants.rs"),
                "pub async fn code_exchange(",
            ),
            (include_str!("oidc/consumers.rs"), "pub async fn revoke("),
        ] {
            let (_, body) = source.split_once(entry).unwrap();
            let (body, _) = body.split_once("\n}").unwrap();
            assert!(
                body.split(';').any(|statement| {
                    statement.contains("lookup_client(")
                        && statement.contains(".map_err(ClientLookupError::token_error)")
                }),
                "{entry}"
            );
        }
    }

    #[test]
    fn token_client_rejection_is_distinct_from_lookup_failure() -> Result<(), &'static str> {
        let missing = decode_client("example", Ok(&[]))
            .err()
            .ok_or("missing client accepted")?
            .token_error();
        assert_eq!(missing.status(), 401);
        assert_eq!(missing.wire(), "{\"error\":\"invalid_client\"}\n");

        let failure = setjoin_pg::StatementFailure {
            sqlstate: None,
            hint: None,
            message: "database diagnostic".into(),
        };
        let error = decode_client("example", Err(&failure))
            .err()
            .ok_or("failed lookup accepted")?
            .token_error();
        assert_eq!(error.status(), 500);
        assert_eq!(
            error.wire(),
            "{\"error\":\"server_error\",\"error_description\":\"client lookup failed\"}\n"
        );
        Ok(())
    }

    #[test]
    fn completion_only_defaults_absent_auth_time() {
        let now = UNIX_EPOCH + Duration::from_secs(100);
        assert_eq!(completion_auth_time(None, now), Some(now));
        assert_eq!(completion_auth_time(Some(&json!(100)), now), Some(now));
        assert_eq!(
            completion_auth_time(Some(&json!(42)), now),
            Some(UNIX_EPOCH + Duration::from_secs(42))
        );
        for invalid in [
            json!(null),
            json!("42"),
            json!(-1),
            json!(0),
            json!(101),
            json!(i64::MAX),
            json!(u64::MAX),
        ] {
            assert_eq!(completion_auth_time(Some(&invalid), now), None);
        }
    }
}
