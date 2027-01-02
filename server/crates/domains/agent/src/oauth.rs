//! OAuth 2.1 + PKCE (`S256`) + RFC 8707 + CIMD domain service (`#720`, ARCH-039).
//!
//! Enforces:
//! - Mandatory PKCE `S256` (`plain` or missing rejected);
//! - Mandatory RFC 8707 `resource` binding to canonical `<origin>/mcp` (`aud`);
//! - Admin-allowlisted `client_id` or SSRF-verified HTTPS CIMD resolution;
//! - Rejection of token passthrough parameters and open Dynamic Client Registration;
//! - Grant-bound rotating refresh tokens where reuse revokes the entire family and grant;
//! - 15-minute ES256 or ES384 access JWT minting via `AuthAuthority`.

use std::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use setjoin_authz::auth_authority::{AgentTokenMintRequest, AuthAuthority};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

use crate::cimd::{domain_matches_allowlist, validate_redirect_uri, CimdClient, CimdError};
use crate::{
    deadline, parse_reducer_json, sha256_hex, sql, unwrap_user_outcome, user_envelope, AgentError,
};

pub const DEFAULT_READ_SCOPES: &[&str] = &["mail:read", "calendar:read", "drive:read", "chat:read"];
pub const ALL_SUPPORTED_SCOPES: &[&str] = &[
    "mail:read",
    "mail:write_local",
    "mail:act",
    "calendar:read",
    "calendar:write_local",
    "calendar:act",
    "drive:read",
    "drive:write_local",
    "drive:act",
    "chat:read",
    "chat:act",
];

const PASSTHROUGH_KEYS: &[&str] = &[
    "subject_token",
    "actor_token",
    "upstream_token",
    "access_token",
    "id_token",
    "requested_token_type",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthError {
    pub status: u16,
    pub error: &'static str,
    pub description: String,
}

impl OAuthError {
    pub fn unknown_outcome() -> Self {
        Self {
            status: 503,
            error: "server_error",
            description: "operation outcome unknown".into(),
        }
    }

    pub fn invalid_request(desc: impl Into<String>) -> Self {
        Self {
            status: 400,
            error: "invalid_request",
            description: desc.into(),
        }
    }

    pub fn invalid_client(desc: impl Into<String>) -> Self {
        Self {
            status: 401,
            error: "invalid_client",
            description: desc.into(),
        }
    }

    pub fn unauthorized_client(desc: impl Into<String>) -> Self {
        Self {
            status: 403,
            error: "unauthorized_client",
            description: desc.into(),
        }
    }

    pub fn invalid_grant(desc: impl Into<String>) -> Self {
        Self {
            status: 400,
            error: "invalid_grant",
            description: desc.into(),
        }
    }

    pub fn invalid_scope(desc: impl Into<String>) -> Self {
        Self {
            status: 400,
            error: "invalid_scope",
            description: desc.into(),
        }
    }

    pub fn unsupported_grant_type(desc: impl Into<String>) -> Self {
        Self {
            status: 400,
            error: "unsupported_grant_type",
            description: desc.into(),
        }
    }

    pub fn access_denied(status: u16, desc: impl Into<String>) -> Self {
        Self {
            status,
            error: "access_denied",
            description: desc.into(),
        }
    }

    pub fn server_error(desc: impl Into<String>) -> Self {
        Self {
            status: 500,
            error: "server_error",
            description: desc.into(),
        }
    }

    pub fn into_json(self) -> (u16, String) {
        let body = json!({
            "error": self.error,
            "error_description": self.description,
        })
        .to_string();
        (self.status, body)
    }

    fn from_agent_error(err: AgentError) -> Self {
        match err {
            AgentError::FeatureDisabled | AgentError::Forbidden(_) => {
                Self::access_denied(403, "agent access is disabled or forbidden")
            }
            AgentError::InvalidArgument(msg) | AgentError::Conflict(msg) => {
                Self::invalid_request(msg)
            }
            AgentError::NotFound(msg) => Self::invalid_grant(msg),
            AgentError::StepUpRequired { .. } => Self::access_denied(403, "step-up required"),
            AgentError::UnknownOutcome(_) | AgentError::UnknownExecution(_) => {
                Self::unknown_outcome()
            }
            AgentError::Unavailable(_) => Self::server_error(crate::SERVICE_UNAVAILABLE_DETAIL),
        }
    }

    fn from_cimd_error(err: CimdError) -> Self {
        match err {
            CimdError::InvalidClientId(m) => Self::invalid_client(m),
            CimdError::SsrfBlocked(m) => Self::unauthorized_client(m),
            CimdError::FetchFailed(m) => Self::invalid_client(m),
            CimdError::InvalidDocument(m) => Self::invalid_client(m),
            CimdError::InvalidRedirectUri(m) => Self::invalid_request(m),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizeError {
    OAuth(OAuthError),
    StepUpRequired {
        reason: String,
        required_factors: Value,
    },
}

impl From<OAuthError> for AuthorizeError {
    fn from(err: OAuthError) -> Self {
        Self::OAuth(err)
    }
}

pub fn redirect_uri_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Ok(reg), Ok(req)) = (url::Url::parse(registered), url::Url::parse(requested)) else {
        return false;
    };
    if reg.scheme() != "http" || req.scheme() != "http" {
        return false;
    }
    if !reg.username().is_empty()
        || !req.username().is_empty()
        || reg.password().is_some()
        || req.password().is_some()
        || reg.fragment().is_some()
        || req.fragment().is_some()
    {
        return false;
    }
    let is_loopback_ip = matches!(
        (reg.host(), req.host()),
        (
            Some(url::Host::Ipv4(a)),
            Some(url::Host::Ipv4(b))
        ) if a == std::net::Ipv4Addr::LOCALHOST && b == std::net::Ipv4Addr::LOCALHOST
    ) || matches!(
        (reg.host(), req.host()),
        (
            Some(url::Host::Ipv6(a)),
            Some(url::Host::Ipv6(b))
        ) if a == std::net::Ipv6Addr::LOCALHOST && b == std::net::Ipv6Addr::LOCALHOST
    );
    if !is_loopback_ip {
        return false;
    }
    reg.path() == req.path() && reg.query() == req.query() && req.port().is_none_or(|p| p >= 1)
}

#[derive(Clone, Debug)]
pub struct OAuthPolicy {
    pub max_scopes: Vec<String>,
    pub allowed_client_ids: Vec<String>,
    pub cimd_enabled: bool,
    pub cimd_allowed_domains: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ResolvedOAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub source_kind: String,
}

// Consent accepts both OAuth parameter names and the browser's Edge JSON
// spellings. Aliases share one slot, so supplying both is a duplicate.
#[derive(Clone, Debug, serde::Deserialize)]
pub struct AuthorizeParams {
    #[serde(alias = "clientId")]
    pub client_id: String,
    #[serde(alias = "redirectUri")]
    pub redirect_uri: String,
    #[serde(alias = "responseType")]
    pub response_type: String,
    pub resource: String,
    #[serde(alias = "codeChallenge")]
    pub code_challenge: String,
    #[serde(alias = "codeChallengeMethod")]
    pub code_challenge_method: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    #[serde(
        default,
        alias = "allowDelegatedMailboxes",
        deserialize_with = "optional_delegation"
    )]
    pub allow_delegated_mailboxes: bool,
    #[serde(alias = "reauthToken")]
    pub reauth_token: Option<String>,
}

fn optional_delegation<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    let value: Option<bool> = serde::Deserialize::deserialize(d)?;
    Ok(value.unwrap_or(false))
}

#[derive(Clone, Debug)]
pub struct AuthorizeIssued {
    pub code: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub scopes: Vec<String>,
    pub client_id: String,
    pub client_name: String,
    pub resource: String,
}

#[derive(Clone, Debug)]
pub struct TokenExchangeResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub refresh_token: String,
    pub scope: String,
}

impl TokenExchangeResponse {
    pub fn to_json_string(&self) -> String {
        json!({
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "refresh_token": self.refresh_token,
            "scope": self.scope,
        })
        .to_string()
    }
}

pub fn canonical_mcp_resource(origin: &str) -> String {
    format!("{}/mcp", origin.trim_end_matches('/'))
}

pub fn validate_resource_indicator(
    resource: &str,
    expected_mcp_resource: &str,
) -> Result<(), OAuthError> {
    if resource.trim().is_empty() {
        return Err(OAuthError::invalid_request(
            "RFC 8707 resource parameter is required",
        ));
    }
    let parsed = url::Url::parse(resource)
        .map_err(|_| OAuthError::invalid_request("invalid RFC 8707 resource URI"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.fragment().is_some() {
        return Err(OAuthError::invalid_request(
            "resource indicator must be an http(s) URI without fragment",
        ));
    }
    if resource != expected_mcp_resource {
        return Err(OAuthError::invalid_grant(
            "resource does not match this MCP protected resource",
        ));
    }
    Ok(())
}

fn refresh_resource<'a>(
    resource: Option<&'a str>,
    expected_mcp_resource: &str,
) -> Result<&'a str, OAuthError> {
    let value = resource.unwrap_or("");
    if !value.is_empty() {
        validate_resource_indicator(value, expected_mcp_resource)?;
    }
    Ok(value)
}

pub fn is_valid_pkce_challenge_s256(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn is_valid_code_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

pub fn pkce_s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn verify_pkce_s256_ct(verifier: &str, expected_challenge: &str) -> bool {
    if !is_valid_code_verifier(verifier) || !is_valid_pkce_challenge_s256(expected_challenge) {
        return false;
    }
    let computed = pkce_s256_challenge(verifier);
    bool::from(computed.as_bytes().ct_eq(expected_challenge.as_bytes()))
}

pub fn check_no_token_passthrough(pairs: &[(String, String)]) -> Result<(), OAuthError> {
    for (k, _) in pairs {
        if PASSTHROUGH_KEYS.iter().any(|p| p == k) {
            return Err(OAuthError::invalid_request(
                "token passthrough parameters are strictly forbidden",
            ));
        }
        if k == "grant_type" {
            // Check explicit token-exchange grant type separately below for clear RFC error.
        }
    }
    if pairs
        .iter()
        .any(|(k, v)| k == "grant_type" && v == "urn:ietf:params:oauth:grant-type:token-exchange")
    {
        return Err(OAuthError::unsupported_grant_type(
            "RFC 8693 token exchange / token passthrough is not permitted",
        ));
    }
    Ok(())
}

fn generate_prefixed_token(prefix: &str) -> Result<String, OAuthError> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 24];
    rng.fill(&mut bytes)
        .map_err(|_| OAuthError::server_error("csprng unavailable"))?;
    use std::fmt::Write;
    let mut out = String::with_capacity(prefix.len() + 48);
    out.push_str(prefix);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

async fn load_oauth_policy(tx: &TxFactory) -> Result<OAuthPolicy, OAuthError> {
    let rows = tx
        .run_public_read_contract(&sql::AGENT_OAUTH_POLICY, &[])
        .await
        .map_err(|e| OAuthError::from_agent_error(AgentError::from_failure(e)))?;
    let row = rows
        .first()
        .ok_or_else(|| OAuthError::server_error("missing agent_org_policies row"))?;
    let col_err = || OAuthError::server_error("malformed agent_org_policies row");
    Ok(OAuthPolicy {
        max_scopes: row.try_get(0).map_err(|_| col_err())?,
        allowed_client_ids: row.try_get(1).map_err(|_| col_err())?,
        cimd_enabled: row.try_get(2).map_err(|_| col_err())?,
        cimd_allowed_domains: row.try_get(3).map_err(|_| col_err())?,
    })
}

pub async fn resolve_oauth_client(
    tx: &TxFactory,
    cimd: &CimdClient,
    user: Option<&UserPrincipal>,
    client_id: &str,
) -> Result<ResolvedOAuthClient, OAuthError> {
    if !crate::is_feature_enabled(tx)
        .await
        .map_err(OAuthError::from_agent_error)?
    {
        return Err(OAuthError::access_denied(403, "agent access is disabled"));
    }
    let cid = client_id.trim();
    if cid.is_empty() || cid.len() > 512 {
        return Err(OAuthError::invalid_client("invalid client_id"));
    }

    let policy = load_oauth_policy(tx).await?;
    let rows = tx
        .run_public_read_contract(&sql::LOOKUP_OAUTH_CLIENT, &[&cid])
        .await
        .map_err(|e| OAuthError::from_agent_error(AgentError::from_failure(e)))?;

    let mut cached_usable: Option<ResolvedOAuthClient> = None;
    if let Some(row) = rows.first() {
        let col_err = || OAuthError::server_error("malformed agent_oauth_clients row");
        let revoked: bool = row.try_get(5).map_err(|_| col_err())?;
        if revoked {
            return Err(OAuthError::unauthorized_client("oauth client is revoked"));
        }
        let source_kind: String = row.try_get(2).map_err(|_| col_err())?;
        let stale: bool = row.try_get(6).map_err(|_| col_err())?;
        let client = ResolvedOAuthClient {
            client_id: row.try_get(0).map_err(|_| col_err())?,
            client_name: row.try_get(1).map_err(|_| col_err())?,
            redirect_uris: row.try_get(3).map_err(|_| col_err())?,
            allowed_scopes: row.try_get(4).map_err(|_| col_err())?,
            source_kind: source_kind.clone(),
        };
        if source_kind == "allowlist" {
            return Ok(client);
        }
        if !stale {
            cached_usable = Some(client);
        }
    }

    let explicitly_allowlisted = policy.allowed_client_ids.iter().any(|id| id == cid);
    if !cid.starts_with("https://") {
        return Err(OAuthError::unauthorized_client(
            "client_id is not in admin allowlist",
        ));
    }
    if !policy.cimd_enabled && !explicitly_allowlisted {
        return Err(OAuthError::unauthorized_client(
            "CIMD authentication is disabled by organization policy",
        ));
    }

    let parsed_url =
        crate::cimd::validate_cimd_client_id(cid).map_err(OAuthError::from_cimd_error)?;
    let host = parsed_url
        .host_str()
        .ok_or_else(|| OAuthError::invalid_client("missing client_id host"))?;
    if !explicitly_allowlisted && !domain_matches_allowlist(host, &policy.cimd_allowed_domains) {
        return Err(OAuthError::unauthorized_client(
            "client_id domain is not permitted by cimd_allowed_domains",
        ));
    }

    if let Some(cached) = cached_usable {
        return Ok(cached);
    }

    let fetched = cimd.fetch(cid).await.map_err(OAuthError::from_cimd_error)?;
    let requested_scopes: Vec<String> = fetched.allowed_scopes.clone().unwrap_or_default();

    if let Some(u) = user {
        let doc_json = fetched.raw_document.to_string();
        let env = user_envelope(u.user(), &format!("cimd:{cid}"), &doc_json);
        let outcome = tx
            .run_user_write_contract_pipelined(
                u,
                &env,
                deadline(),
                &sql::UPSERT_CIMD_CLIENT,
                &[
                    &fetched.client_id,
                    &fetched.client_name,
                    &fetched.redirect_uris,
                    &requested_scopes,
                    &doc_json,
                    &fetched.cache_ttl_seconds,
                ],
                |rows| parse_reducer_json(&rows),
            )
            .await;
        let _ = unwrap_user_outcome(outcome).map_err(OAuthError::from_agent_error)?;
    }

    let policy_set: BTreeSet<&str> = policy.max_scopes.iter().map(String::as_str).collect();
    let effective_scopes: Vec<String> = if requested_scopes.is_empty() {
        DEFAULT_READ_SCOPES
            .iter()
            .copied()
            .filter(|s| policy_set.contains(*s))
            .map(str::to_owned)
            .collect()
    } else {
        requested_scopes
            .into_iter()
            .filter(|s| policy_set.contains(s.as_str()))
            .collect()
    };
    if effective_scopes.is_empty() {
        return Err(OAuthError::invalid_scope(
            "client metadata declares no scopes permitted by organization policy",
        ));
    }

    Ok(ResolvedOAuthClient {
        client_id: fetched.client_id,
        client_name: fetched.client_name,
        redirect_uris: fetched.redirect_uris,
        allowed_scopes: effective_scopes,
        source_kind: "cimd".to_owned(),
    })
}

pub async fn authorize_issue(
    tx: &TxFactory,
    cimd: &CimdClient,
    user: &UserPrincipal,
    session_claims_json: &str,
    client_ip: &str,
    expected_mcp_resource: &str,
    req: AuthorizeParams,
) -> Result<AuthorizeIssued, AuthorizeError> {
    if req.response_type != "code" {
        return Err(OAuthError::invalid_request("response_type must be 'code'").into());
    }
    if req.code_challenge_method != "S256" {
        return Err(
            OAuthError::invalid_request("PKCE code_challenge_method must be 'S256'").into(),
        );
    }
    if !is_valid_pkce_challenge_s256(&req.code_challenge) {
        return Err(OAuthError::invalid_request(
            "PKCE code_challenge must be a valid 43-char base64url S256 digest",
        )
        .into());
    }
    validate_resource_indicator(&req.resource, expected_mcp_resource)?;

    let client = resolve_oauth_client(tx, cimd, Some(user), &req.client_id).await?;
    let redirect_uri =
        validate_redirect_uri(&req.redirect_uri).map_err(OAuthError::from_cimd_error)?;
    if !client
        .redirect_uris
        .iter()
        .any(|u| redirect_uri_matches(u, &redirect_uri))
    {
        return Err(OAuthError::invalid_request(
            "redirect_uri does not match registered or CIMD client redirect_uris",
        )
        .into());
    }

    let policy = load_oauth_policy(tx).await?;
    let policy_set: BTreeSet<&str> = policy.max_scopes.iter().map(String::as_str).collect();
    let client_set: BTreeSet<&str> = client.allowed_scopes.iter().map(String::as_str).collect();

    let scopes: Vec<String> = match req
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_scope) => {
            let mut parsed = BTreeSet::new();
            for s in raw_scope.split_whitespace() {
                if !ALL_SUPPORTED_SCOPES.contains(&s)
                    || !policy_set.contains(s)
                    || !client_set.contains(s)
                {
                    return Err(OAuthError::invalid_scope(format!(
                        "scope '{s}' is unsupported or exceeds client/organization ceiling"
                    ))
                    .into());
                }
                parsed.insert(s.to_owned());
            }
            if parsed.is_empty() {
                return Err(OAuthError::invalid_scope("scope must not be empty").into());
            }
            parsed.into_iter().collect()
        }
        None => {
            let defaults: Vec<String> = DEFAULT_READ_SCOPES
                .iter()
                .copied()
                .filter(|s| policy_set.contains(*s) && client_set.contains(*s))
                .map(str::to_owned)
                .collect();
            if defaults.is_empty() {
                return Err(OAuthError::invalid_scope(
                    "no default read scopes remain after client/organization policy intersection",
                )
                .into());
            }
            defaults
        }
    };

    let raw_code = generate_prefixed_token("sjc_")?;
    let code_hash = sha256_hex(raw_code.as_bytes());
    let step_up_hash = req
        .reauth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sha256_hex(s.as_bytes()))
        .unwrap_or_default();
    let uid = user.user().get();
    let ttl_secs: i32 = 300;
    let env = user_envelope(
        user.user(),
        &format!("oauth-authz:{code_hash}"),
        &format!("{}:{}", client.client_id, req.resource),
    );
    let outcome = tx
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::OAUTH_AUTHORIZE_ISSUE,
            &[
                &uid,
                &client.client_id,
                &client.client_name,
                &redirect_uri,
                &req.resource,
                &req.code_challenge,
                &"S256",
                &code_hash,
                &scopes,
                &req.allow_delegated_mailboxes,
                &req.state,
                &ttl_secs,
                &client_ip,
                &session_claims_json,
                &step_up_hash,
            ],
            |rows| parse_reducer_json(&rows),
        )
        .await;
    let json = unwrap_user_outcome(outcome).map_err(OAuthError::from_agent_error)?;
    if json.get("status").and_then(Value::as_str) == Some("reauth") {
        let reason = json
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("step_up_required")
            .to_owned();
        let required_factors = json.get("factors").cloned().unwrap_or_else(|| json!([]));
        return Err(AuthorizeError::StepUpRequired {
            reason,
            required_factors,
        });
    }
    if json.get("status").and_then(Value::as_str) != Some("issued") {
        let reason = json
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("authorize_issue_failed");
        return Err(OAuthError::server_error(format!(
            "unexpected authorize_issue status: {reason}"
        ))
        .into());
    }
    let issued_scopes: Vec<String> = json
        .get("scopes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or(scopes);

    Ok(AuthorizeIssued {
        code: raw_code,
        redirect_uri,
        state: req.state,
        scopes: issued_scopes,
        client_id: client.client_id,
        client_name: client.client_name,
        resource: req.resource,
    })
}

pub struct CodeExchangeParams<'a> {
    pub code: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub resource: &'a str,
    pub code_verifier: &'a str,
}

pub async fn exchange_code(
    tx: &TxFactory,
    authority: &dyn AuthAuthority,
    user: &UserPrincipal,
    email: &str,
    client_ip: &str,
    expected_mcp_resource: &str,
    params: CodeExchangeParams<'_>,
) -> Result<TokenExchangeResponse, OAuthError> {
    let CodeExchangeParams {
        code,
        client_id,
        redirect_uri,
        resource,
        code_verifier,
    } = params;
    if !is_valid_code_verifier(code_verifier) {
        return Err(OAuthError::invalid_grant(
            "missing or malformed PKCE code_verifier",
        ));
    }
    validate_resource_indicator(resource, expected_mcp_resource)?;
    let code_hash = sha256_hex(code.as_bytes());
    let computed_challenge = pkce_s256_challenge(code_verifier);
    let new_refresh = generate_prefixed_token("sjr_")?;
    let new_refresh_hash = sha256_hex(new_refresh.as_bytes());
    let uid = user.user().get();
    let grant_name: Option<String> = None;

    let env = user_envelope(
        user.user(),
        &format!("oauth-exchange:{code_hash}"),
        &format!("{client_id}:{resource}"),
    );
    let outcome = tx
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::OAUTH_CODE_EXCHANGE,
            &[
                &uid,
                &code_hash,
                &client_id.trim(),
                &redirect_uri.trim(),
                &resource,
                &computed_challenge,
                &new_refresh_hash,
                &grant_name,
                &client_ip,
            ],
            |rows| parse_reducer_json(&rows),
        )
        .await;
    let res = unwrap_user_outcome(outcome).map_err(OAuthError::from_agent_error)?;
    finish_token_minting(authority, email, res, new_refresh).await
}

pub struct RefreshTokenParams<'a> {
    pub refresh_token: &'a str,
    pub client_id: &'a str,
    pub resource: Option<&'a str>,
    pub scope: Option<&'a str>,
}

pub async fn rotate_refresh_token(
    tx: &TxFactory,
    authority: &dyn AuthAuthority,
    user: &UserPrincipal,
    email: &str,
    client_ip: &str,
    expected_mcp_resource: &str,
    params: RefreshTokenParams<'_>,
) -> Result<TokenExchangeResponse, OAuthError> {
    let RefreshTokenParams {
        refresh_token,
        client_id,
        resource,
        scope,
    } = params;
    let res_param = refresh_resource(resource, expected_mcp_resource)?;
    let scopes_opt: Option<Vec<String>> = match scope.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let mut list = Vec::new();
            for s in raw.split_whitespace() {
                if !ALL_SUPPORTED_SCOPES.contains(&s) {
                    return Err(OAuthError::invalid_scope(format!(
                        "unsupported scope '{s}'"
                    )));
                }
                list.push(s.to_owned());
            }
            Some(list)
        }
        None => None,
    };

    let old_hash = sha256_hex(refresh_token.as_bytes());
    let new_refresh = generate_prefixed_token("sjr_")?;
    let new_refresh_hash = sha256_hex(new_refresh.as_bytes());
    let uid = user.user().get();

    let env = user_envelope(
        user.user(),
        &format!("oauth-refresh:{old_hash}"),
        &format!("{client_id}:{res_param}"),
    );
    let outcome = tx
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::OAUTH_REFRESH_ROTATE,
            &[
                &uid,
                &old_hash,
                &new_refresh_hash,
                &client_id.trim(),
                &res_param,
                &scopes_opt,
                &client_ip,
            ],
            |rows| parse_reducer_json(&rows),
        )
        .await;
    let res = unwrap_user_outcome(outcome).map_err(OAuthError::from_agent_error)?;
    finish_token_minting(authority, email, res, new_refresh).await
}

async fn finish_token_minting(
    authority: &dyn AuthAuthority,
    email: &str,
    res: Value,
    new_refresh: String,
) -> Result<TokenExchangeResponse, OAuthError> {
    match res.get("status").and_then(Value::as_str) {
        Some("ok") => {}
        Some("reused") => {
            return Err(OAuthError::invalid_grant(
                "refresh token reuse detected; grant and refresh family revoked",
            ));
        }
        Some("invalid_scope") => {
            return Err(OAuthError::invalid_scope(
                res.get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("invalid scope"),
            ));
        }
        Some("invalid_grant") => {
            return Err(OAuthError::invalid_grant(
                res.get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("invalid grant"),
            ));
        }
        other => {
            return Err(OAuthError::server_error(format!(
                "unexpected oauth reducer status: {other:?}"
            )));
        }
    }

    let user_id = res
        .get("userId")
        .and_then(Value::as_i64)
        .ok_or_else(|| OAuthError::server_error("missing userId in oauth reducer output"))?;
    let grant_id = res
        .get("grantId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthError::server_error("missing grantId in oauth reducer output"))?
        .to_owned();
    let client_id = res
        .get("clientId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthError::server_error("missing clientId in oauth reducer output"))?
        .to_owned();
    let resource = res
        .get("resource")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthError::server_error("missing resource in oauth reducer output"))?
        .to_owned();
    let scopes: Vec<String> = res
        .get("scopes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if scopes.is_empty() {
        return Err(OAuthError::invalid_scope("no effective scopes granted"));
    }
    let jti = generate_prefixed_token("sjj_")?;
    let scope_str = scopes.join(" ");

    let minted = authority
        .mint_agent_token(AgentTokenMintRequest {
            user_id,
            email: email.to_owned(),
            grant_id,
            client_id,
            resource,
            scopes,
            jti,
        })
        .await
        .map_err(|e| OAuthError::server_error(format!("failed to mint agent access token: {e}")))?;

    Ok(TokenExchangeResponse {
        access_token: minted.access_token,
        token_type: "Bearer",
        expires_in: minted.expires_in,
        refresh_token: new_refresh,
        scope: scope_str,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_consent_outcome_is_distinct_from_a_failed_request() {
        let operation = setjoin_contracts::ids::OperationId([0xab; 16]);
        let error = unwrap_user_outcome::<()>(setjoin_pg::CommandOutcome::Unknown { operation })
            .expect_err("unknown commit is never success");
        let oauth = OAuthError::from_agent_error(error);
        assert_eq!(oauth.status, 503);
        assert_eq!(oauth, OAuthError::unknown_outcome());
        assert_eq!(oauth.error, "server_error");
        assert_eq!(oauth.description, "operation outcome unknown");
    }

    #[test]
    fn pkce_s256_challenge_and_constant_time_verify() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_s256_challenge(verifier);
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert!(verify_pkce_s256_ct(verifier, &challenge));
        assert!(!verify_pkce_s256_ct(
            "wrong-verifier-that-is-at-least-43-bytes-long-abc",
            &challenge
        ));
        assert!(!verify_pkce_s256_ct("short", &challenge));
    }

    #[test]
    fn resource_indicator_requires_exact_mcp_match() {
        let expected = canonical_mcp_resource("https://mail.example/");
        assert_eq!(expected, "https://mail.example/mcp");
        assert!(validate_resource_indicator("https://mail.example/mcp", &expected).is_ok());
        assert!(validate_resource_indicator("", &expected).is_err());
        assert!(validate_resource_indicator("https://other.example/mcp", &expected).is_err());
        assert!(validate_resource_indicator("https://mail.example/mcp#frag", &expected).is_err());
    }

    #[test]
    fn resource_binding_rejects_padding_including_on_refresh() {
        let expected = "https://mail.example/mcp";
        assert_eq!(refresh_resource(None, expected), Ok(""));
        assert_eq!(refresh_resource(Some(""), expected), Ok(""));
        assert_eq!(refresh_resource(Some(expected), expected), Ok(expected));
        for raw in [
            " https://mail.example/mcp",
            "https://mail.example/mcp\n",
            "\u{a0}https://mail.example/mcp",
            " ",
        ] {
            assert!(validate_resource_indicator(raw, expected).is_err());
            assert!(refresh_resource(Some(raw), expected).is_err());
        }
    }

    #[test]
    fn passthrough_parameters_are_rejected() {
        for key in PASSTHROUGH_KEYS {
            let pairs = vec![
                ("grant_type".to_owned(), "authorization_code".to_owned()),
                ((*key).to_owned(), "eyJ...".to_owned()),
            ];
            assert!(check_no_token_passthrough(&pairs).is_err());
        }
        assert!(check_no_token_passthrough(&[(
            "grant_type".to_owned(),
            "urn:ietf:params:oauth:grant-type:token-exchange".to_owned()
        )])
        .is_err());
        assert!(check_no_token_passthrough(&[(
            "grant_type".to_owned(),
            "authorization_code".to_owned()
        )])
        .is_ok());
    }

    #[test]
    fn redirect_uri_matches_allows_loopback_ephemeral_ports_and_rejects_mismatches() {
        assert!(redirect_uri_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:54321/callback"
        ));
        assert!(redirect_uri_matches(
            "http://127.0.0.1:4100/callback",
            "http://127.0.0.1:49152/callback"
        ));
        assert!(redirect_uri_matches(
            "http://[::1]:4100/callback",
            "http://[::1]:55555/callback"
        ));
        assert!(!redirect_uri_matches(
            "http://127.0.0.1:4100/callback",
            "http://127.0.0.1:49152/other"
        ));
        assert!(!redirect_uri_matches(
            "http://127.0.0.1:4100/callback",
            "http://localhost:4100/callback"
        ));
        assert!(!redirect_uri_matches(
            "https://app.example/callback",
            "https://app.example:8443/callback"
        ));
        assert!(!redirect_uri_matches(
            "http://127.0.0.1:4100/callback",
            "https://127.0.0.1:4100/callback"
        ));
    }
}
