//! Shared, fail-closed authorization preconditions for Rust routes.
//!
//! [`authorize`] returns a context only for a verified ES256 access token
//! whose guest, session, primary-mailbox and lifecycle checks all pass.
//! `None` means the untouched request must be handed to Go for its decision.
//! The context can only be created by this chain; request data never supplies
//! its identity. Domain scope and permissions are the signed token claims,
//! not live RBAC grants or a tenant identifier. Active governed role-group
//! IDs are loaded per request for signed admin tokens. Per-target reach
//! checks remain with each route family.

pub mod address;
pub mod api_key_prefix_scope_guard;
pub mod api_token_scope_guard;
pub mod auth_authority;
pub mod authz_breakglass_audit_pin_guard;
pub mod authz_delegation_chain_cap_guard;
pub mod authz_delegation_depth_cap_guard;
pub mod authz_elevated_jit_ttl_guard;
pub mod authz_elevated_mfa_age_guard;
pub mod authz_mixed_role_parity_guard;
pub mod authz_perm_wildcard_ban_guard;
pub mod authz_policy_version_pin_guard;
pub mod authz_resource_tenant_pin_guard;
pub mod authz_role_sod_matrix_guard;
pub mod authz_scope_wildcard_ban_guard;
pub mod authz_service_principal_pin_guard;
pub mod authz_stepup_acr_floor_guard;
pub mod authz_tenant_cross_link_guard;
pub mod authz_tenant_cross_role_ban_guard;
pub mod basic;
pub mod bearer_token_aud_pin_guard;
pub mod breakglass_quorum_guard;
pub mod clientip;
pub mod csrf;
pub mod delegated_consent_scope_guard;
pub mod delegation_chain_cap_guard;
pub mod device_cache;
pub mod elevated_pim_window_guard;
pub mod es256;
pub mod exchange_delegate_matrix;
pub mod gates;
pub mod groups;
pub mod impersonation_grant_guard;
pub mod jwks;
pub mod jwt_alg_confusion_guard;
pub mod kerberos;
pub mod mailbox;
pub mod mfa_stepup_freshness_guard;
pub mod numeric_date;
pub mod oauth_scope_narrow_guard;
pub mod password;
pub mod pdf_envelope_key;
pub mod policy_gate;
pub mod policy_runtime;
pub mod principals;
pub mod profile_jwt;
pub mod push;
pub mod rbac_role_depth_cap_guard;
pub mod runtime_guard_chain;
pub mod scope_token_binding_guard;
pub mod session_denylist;
pub mod session_idle_cap_guard;
pub mod session_refresh_reuse_guard;
pub mod session_step_up_guard;
pub mod signing_keys;
pub mod step_up_amr_floor_guard;
pub mod token;

pub use principals::CollaborateCapability;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hyper::header::HeaderMap;
use setjoin_pg::AppPool;
use token::KeySource;

/// Bound each precondition database read; timeout defers to Go.
pub const PRECHECK_TIMEOUT: Duration = Duration::from_secs(1);

/// Environment override for [`precheck_timeout`], in milliseconds (1..=60000).
pub const PRECHECK_TIMEOUT_ENV: &str = "SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS";

/// The per-read precondition bound: [`PRECHECK_TIMEOUT`] unless the operator or a
/// test harness on a CPU-starved host widens it through [`PRECHECK_TIMEOUT_ENV`].
/// A longer bound only waits longer before deferring to Go; it never admits anything.
pub fn precheck_timeout() -> Duration {
    static BOUND: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *BOUND.get_or_init(|| bound_from(std::env::var(PRECHECK_TIMEOUT_ENV).ok().as_deref()))
}

fn bound_from(value: Option<&str>) -> Duration {
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| (1..=60_000).contains(ms))
        .map_or(PRECHECK_TIMEOUT, Duration::from_millis)
}

#[cfg(test)]
mod precheck_bound_tests {
    use super::*;

    #[test]
    fn default_unless_a_sane_override_is_given() {
        assert_eq!(bound_from(None), PRECHECK_TIMEOUT);
        assert_eq!(bound_from(Some("")), PRECHECK_TIMEOUT);
        assert_eq!(bound_from(Some("abc")), PRECHECK_TIMEOUT);
        assert_eq!(bound_from(Some("0")), PRECHECK_TIMEOUT);
        assert_eq!(bound_from(Some("60001")), PRECHECK_TIMEOUT);
        assert_eq!(bound_from(Some(" 15000 ")), Duration::from_secs(15));
        assert_eq!(bound_from(Some("60000")), Duration::from_secs(60));
    }
}

/// Identity established by a verified token and admitted user/mailbox scope.
/// Signed admin and permission claims are not a substitute for live RBAC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthContext {
    guest: bool,
    user_id: i64,
    email: String,
    mailbox_id: i64,
    domain_scope: Option<i64>,
    admin: bool,
    permissions: Vec<String>,
    roles: Vec<i64>,
    auth_time: Option<i64>,
    /// Signed impersonation actor (`act` claim), if present (`> 0`), for provenance.
    pub actor_id: Option<i64>,
    mailbox_blocked: bool,
}

impl AuthContext {
    /// Live satellite-derived account classification; never a request field.
    pub fn is_guest(&self) -> bool {
        self.guest
    }
    /// Scope for user domains. A mailbox-less proof receives user authority only.
    /// Mailstore callers must continue requiring a real primary MailboxId.
    pub fn database_scope(&self) -> setjoin_pg::MailboxAuthContext {
        use setjoin_pg::MailboxAuthContext;
        let actor = setjoin_contracts::ids::ActorId::new(self.user_id).expect("verified actor");
        let generation = setjoin_contracts::ids::Generation(1);
        match setjoin_contracts::ids::MailboxId::new(self.mailbox_id) {
            Ok(mailbox) => {
                MailboxAuthContext::from_authenticated_session(actor, mailbox, generation)
            }
            Err(_) => MailboxAuthContext::from_authenticated_user(actor, generation),
        }
    }

    /// Verified token display metadata for frozen-Go audit envelopes.
    pub fn email(&self) -> &str {
        &self.email
    }
    pub fn user_id(&self) -> i64 {
        self.user_id
    }
    pub fn mailbox_id(&self) -> i64 {
        self.mailbox_id
    }
    /// The signed domain-scope claim, before Go's live RBAC resolution.
    pub fn signed_domain_scope(&self) -> Option<i64> {
        self.domain_scope
    }
    /// The signed admin marker, not proof of any current permission.
    pub fn signed_admin(&self) -> bool {
        self.admin
    }
    /// Signed permission claims, not the current governed RBAC grants.
    pub fn signed_permissions(&self) -> &[String] {
        &self.permissions
    }
    /// Current active governed role-group IDs for this verified user.
    /// Like Go's permission resolver, non-admin tokens carry no admin authority.
    /// Per-target domain/OU/set reach still needs the family's SQL guards.
    pub fn roles(&self) -> &[i64] {
        &self.roles
    }
    /// The signed `auth_time` claim (Go's `claims.SessionAuthTime`), Unix seconds.
    pub fn auth_time(&self) -> Option<i64> {
        self.auth_time
    }
    /// Signed impersonation actor (`act` claim), if present (`> 0`), for provenance.
    pub fn actor_id(&self) -> Option<i64> {
        self.actor_id
    }
    /// True when the primary mailbox exists but `mailbox_lifecycle_access_allowed` is not true.
    pub fn mailbox_blocked(&self) -> bool {
        self.mailbox_blocked
    }
}

/// Admitted identity and the JMAP state already read by the pilot's gate.
pub struct Authorized {
    context: AuthContext,
    state: gates::SessionState,
    issued_at: i64,
    token_id: String,
    token_family: String,
    acr: String,
    amr: Vec<String>,
    device_id: String,
}

impl Authorized {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_gate(
        context: AuthContext,
        state: gates::SessionState,
        issued_at: i64,
        token_id: String,
        token_family: String,
        acr: String,
        amr: Vec<String>,
        device_id: String,
    ) -> Self {
        Self {
            context,
            state,
            issued_at,
            token_id,
            token_family,
            acr,
            amr,
            device_id,
        }
    }

    pub fn context(&self) -> &AuthContext {
        &self.context
    }
    pub fn session_state(&self) -> gates::SessionState {
        self.state
    }
    /// Revocation identity taken from the verified access token.
    pub fn issued_at(&self) -> i64 {
        self.issued_at
    }
    pub fn token_id(&self) -> &str {
        &self.token_id
    }
    pub fn token_family(&self) -> &str {
        &self.token_family
    }
    /// Signed `acr` claim of the verified access token (empty when absent).
    pub fn acr(&self) -> &str {
        &self.acr
    }
    /// Signed `device.id` fingerprint of the access token (empty without a device claim).
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    /// Signed `amr` claim values in token order (empty when absent).
    pub fn amr(&self) -> &[String] {
        &self.amr
    }
}

/// Run the whole precondition chain. No request-owned identity is accepted.
/// `flag` selects the caller's transfer toggle; security gates are always
/// checked alongside it. Failures and unsupported cases defer to Go.
pub async fn authorize(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    scheme: &str,
    flag: &str,
) -> Option<Authorized> {
    authorize_with_feature(
        pool,
        keys,
        issuer,
        headers,
        scheme,
        Some(flag),
        false,
        true,
        false,
    )
    .await
}

/// Authenticate an inventory-gated route with no Go feature flag. Security
/// toggles, current guest/session state and mailbox scope still apply.
/// The gateway enforces method-aware CSRF before dispatch, including injected routes.
pub async fn authorize_request(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    scheme: &str,
) -> Option<Authorized> {
    authorize_with_feature(
        pool, keys, issuer, headers, scheme, None, false, true, false,
    )
    .await
}

/// Mailserver user-domain admission. A verified non-guest with no owned
/// mailbox can reach its explicit no-mailbox response; it gains user authority
/// only. Existing mailbox lifecycle failures remain denied.
pub async fn authorize_mailserver_identity_request(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    scheme: &str,
) -> Option<Authorized> {
    authorize_with_feature(pool, keys, issuer, headers, scheme, None, false, true, true).await
}

/// Scoped mirrors authenticate only a Drive path; shared HTTP auth remains unscoped.
pub async fn authorize_drive_request(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    scheme: &str,
    path: &str,
) -> Option<Authorized> {
    let drive = path == "/drive"
        || path.starts_with("/drive/")
        || path == "/api/drive"
        || path.starts_with("/api/drive/");
    authorize_with_feature(
        pool, keys, issuer, headers, scheme, None, drive, true, false,
    )
    .await
}

/// Console permission resolution owns its live authority read. Role IDs are
/// unused here; omitting their redundant read preserves Go's error semantics.
pub async fn authorize_console_request(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    scheme: &str,
) -> Option<Authorized> {
    authorize_with_feature(
        pool, keys, issuer, headers, scheme, None, false, false, false,
    )
    .await
}

/// Why [`admit`] produced no [`Authorized`] (#354). Each variant is one frozen-Go
/// outcome class; the gateway maps it to Go's bytes or to a named owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoCredential,
    AlternativeCredential,
    InvalidToken,
    Impersonation,
    MissingIssuedAt,
    UnservedSubject,
    GuestInactive,
    Guest,
    Revoked,
    NoPrimaryMailbox,
    MailboxBlocked,
    Unavailable,
}
impl Refusal {
    pub const ALL: [Refusal; 12] = [
        Refusal::NoCredential,
        Refusal::AlternativeCredential,
        Refusal::InvalidToken,
        Refusal::Impersonation,
        Refusal::MissingIssuedAt,
        Refusal::UnservedSubject,
        Refusal::GuestInactive,
        Refusal::Guest,
        Refusal::Revoked,
        Refusal::NoPrimaryMailbox,
        Refusal::MailboxBlocked,
        Refusal::Unavailable,
    ];
}

/// The pre-#354 admission rule a call site used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Member,
    User,
    Drive,
    DriveUser,
}

/// The Drive adapters' surface: Go's Drive handlers see `/drive` or `/drive/...`
/// ([`go_url::mailserver_handler_path`]). A request Go answers before any handler
/// (400 for a malformed escape, a clean-path redirect, the SPA) is not on it.
fn drive_surface(scope: Scope, handler_path: Option<&[u8]>) -> bool {
    matches!(scope, Scope::Drive | Scope::DriveUser)
        && handler_path.is_some_and(|p| p == b"/drive" || p.starts_with(b"/drive/"))
}

/// Go reads only the first Authorization value, case-sensitively (basic.go:27, kerberos.go:99).
fn alternative(headers: &HeaderMap) -> bool {
    headers.get(hyper::header::AUTHORIZATION).is_some_and(|v| {
        v.as_bytes().starts_with(b"Basic ") || v.as_bytes().starts_with(b"Negotiate ")
    })
}

/// Only a failed JWT lets Go fall through to its Kerberos/Basic methods.
fn remap(headers: &HeaderMap, r: Refusal) -> Refusal {
    if r == Refusal::InvalidToken && alternative(headers) {
        Refusal::AlternativeCredential
    } else {
        r
    }
}

/// The bearer Go's jwtAuthMethod reads (chain.go:518-533), or why there is none.
/// A non-empty `Bearer ` first value is final (no cookie fallback), judged by bytes.
pub fn credential(headers: &HeaderMap) -> Result<String, Refusal> {
    if let Some(rest) = headers
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
    {
        if !rest.is_empty() {
            return std::str::from_utf8(rest)
                .map(str::to_owned)
                .map_err(|_| remap(headers, Refusal::InvalidToken));
        }
    }
    match token::presented_cookie(headers) {
        Some(token) => Ok(token),
        None if alternative(headers) => Err(Refusal::AlternativeCredential),
        None => Err(Refusal::NoCredential),
    }
}

/// `authorize_request` and friends with the refusal class kept (#354).
/// Order follows Go: credential, token validation, then live state reads.
/// `method` and `path` (raw) are the request's; a scoped token is judged on the path
/// Go's handler sees ([`go_url::mailserver_handler_path`], chain.go:434). Where Go
/// reaches no handler that path is `None`: a scoped token is refused and the request is
/// off the Drive surface. Answering Go's 400/redirect/SPA itself is the router's job.
pub async fn admit(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    scope: Scope,
) -> Result<Authorized, Refusal> {
    admit_inner(pool, keys, issuer, headers, method, path, scope, true).await
}

/// Console-surface variant of [`admit`] that omits redundant role loading,
/// matching [`authorize_console_request`] so console permission handlers own their audit/error path.
pub async fn admit_console(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    scope: Scope,
) -> Result<Authorized, Refusal> {
    admit_inner(pool, keys, issuer, headers, method, path, scope, false).await
}

#[allow(clippy::too_many_arguments)]
async fn admit_inner(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    scope: Scope,
    resolve_roles: bool,
) -> Result<Authorized, Refusal> {
    let handler_path = go_url::mailserver_handler_path(method, path);
    let handler_path = handler_path.as_deref();
    let drive = drive_surface(scope, handler_path);
    let token = credential(headers)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal::Unavailable)?
        .as_secs_f64();
    // Signature + claim rules, bounded: a JWKS fetch stuck in flight is 503; an
    // unknown kid inside the refresh cooldown returns at once and is 401.
    let claims = match tokio::time::timeout(
        precheck_timeout(),
        token::decoded_claims(&token, keys, drive),
    )
    .await
    {
        Err(_) => return Err(Refusal::Unavailable),
        Ok(None) => return Err(remap(headers, Refusal::InvalidToken)),
        Ok(Some(claims)) => claims,
    };
    if matches!(scope, Scope::User | Scope::DriveUser) {
        // The user scopes accept exactly the tokens Go's chain accepts (scoped on its
        // path, any NumericDate Go decodes), then read the guest status like the push seam.
        // Validate optional `act` BEFORE `is_guest()` return so non-positive/non-integer
        // `act` claims cannot bypass `session_from`.
        if !token::go_accepts(&claims, issuer, now, drive, handler_path)
            || token::actor_id_from(&claims).is_err()
        {
            return Err(remap(headers, Refusal::InvalidToken));
        }
        // Off the Drive surface the push seam requires `iat` (approved divergence
        // missing-iat-401); classify with the member verifier, as before.
        if !drive && claims.get("iat").is_none_or(serde_json::Value::is_null) {
            let class = token::session_detailed(&claims, issuer, now, drive, handler_path).err();
            return Err(remap(headers, class.unwrap_or(Refusal::InvalidToken)));
        }
        let identity = match tokio::time::timeout(
            precheck_timeout(),
            push::identity_from_accepted(pool, claims.clone()),
        )
        .await
        {
            Err(_) | Ok(Err(push::PushAuthError::GuestUnavailable)) => {
                return Err(Refusal::Unavailable)
            }
            Ok(Err(push::PushAuthError::GuestInactive)) => return Err(Refusal::GuestInactive),
            Ok(Err(push::PushAuthError::Invalid)) => {
                return Err(remap(headers, Refusal::InvalidToken))
            }
            Ok(Ok(identity)) => identity,
        };
        if identity.is_guest() {
            if !identity.has_issued_at() {
                return Err(Refusal::MissingIssuedAt);
            }
            if !tokio::time::timeout(precheck_timeout(), gates::admission_allowed(pool, None))
                .await
                .unwrap_or(false)
            {
                return Err(Refusal::Unavailable);
            }
            match tokio::time::timeout(precheck_timeout(), push::revocation(pool, &identity)).await
            {
                Ok(Ok(false)) => {}
                Ok(Ok(true)) => return Err(Refusal::Revoked),
                _ => return Err(Refusal::Unavailable),
            }
            return identity
                .user_authorization()
                .ok_or(Refusal::UnservedSubject);
        }
    }
    let session = token::session_detailed(&claims, issuer, now, drive, handler_path)
        .map_err(|r| remap(headers, r))?;
    if !tokio::time::timeout(precheck_timeout(), gates::admission_allowed(pool, None))
        .await
        .unwrap_or(false)
    {
        return Err(Refusal::Unavailable);
    }
    let caller = tokio::time::timeout(precheck_timeout(), gates::caller(pool, &session))
        .await
        .unwrap_or(gates::Caller::Unavailable);
    let (mailbox, mailbox_blocked, state) = match caller {
        gates::Caller::Member {
            mailbox,
            mailbox_blocked,
            state,
        } => (mailbox, mailbox_blocked, state),
        gates::Caller::Guest => return Err(Refusal::Guest),
        gates::Caller::Revoked => return Err(Refusal::Revoked),
        gates::Caller::Unavailable => return Err(Refusal::Unavailable),
    };
    let roles = if resolve_roles && session.admin {
        tokio::time::timeout(precheck_timeout(), gates::roles(pool, session.user_id))
            .await
            .ok()
            .flatten()
            .ok_or(Refusal::Unavailable)?
    } else {
        Vec::new()
    };
    Ok(authorized(session, mailbox, mailbox_blocked, state, roles))
}

fn basic_member_session(user_id: i64, email: String) -> token::Session {
    token::Session {
        user_id,
        email,
        issued_at: -62_135_596_800,
        jti: String::new(),
        family: String::new(),
        domain_scope: None,
        admin: false,
        permissions: Vec::new(),
        auth_time: None,
        acr: String::new(),
        amr: Vec::new(),
        device_id: String::new(),
        actor_id: None,
    }
}

fn finish_basic_member(
    session: token::Session,
    caller: gates::Caller,
) -> Result<Authorized, Refusal> {
    let (mailbox, mailbox_blocked, state) = match caller {
        gates::Caller::Member {
            mailbox,
            mailbox_blocked,
            state,
        } => (mailbox, mailbox_blocked, state),
        gates::Caller::Guest => return Err(Refusal::Guest),
        gates::Caller::Revoked => return Err(Refusal::Revoked),
        gates::Caller::Unavailable => return Err(Refusal::Unavailable),
    };
    Ok(authorized(
        session,
        mailbox,
        mailbox_blocked,
        state,
        Vec::new(),
    ))
}

/// Authorize a Basic-authenticated member after credential verification (#355a).
/// Checks guest exclusion, `session_revocations` (`scope='all'`), primary
/// mailbox lookup, `mailbox_lifecycle_access_allowed`, and loads pre-dispatch
/// `SessionState`.
pub async fn authorize_basic_member(
    pool: &AppPool,
    user_id: i64,
    email: String,
) -> Result<Authorized, Refusal> {
    let session = basic_member_session(user_id, email);
    let caller = tokio::time::timeout(precheck_timeout(), gates::caller(pool, &session))
        .await
        .unwrap_or(gates::Caller::Unavailable);
    finish_basic_member(session, caller)
}

/// Alias of [`authorize_basic_member`].
pub async fn authorize_basic_member_on_pool(
    pool: &AppPool,
    user_id: i64,
    email: String,
) -> Result<Authorized, Refusal> {
    authorize_basic_member(pool, user_id, email).await
}

fn authorized(
    session: token::Session,
    mailbox: i64,
    mailbox_blocked: bool,
    state: gates::SessionState,
    roles: Vec<i64>,
) -> Authorized {
    Authorized {
        context: AuthContext {
            guest: false,
            user_id: session.user_id,
            email: session.email,
            mailbox_id: mailbox,
            domain_scope: session.domain_scope,
            admin: session.admin,
            permissions: session.permissions,
            auth_time: session.auth_time,
            roles,
            actor_id: session.actor_id,
            mailbox_blocked,
        },
        state,
        issued_at: session.issued_at,
        token_id: session.jti,
        token_family: session.family,
        acr: session.acr,
        amr: session.amr,
        device_id: session.device_id,
    }
}

#[allow(clippy::too_many_arguments)]
async fn authorize_with_feature(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    _scheme: &str,
    flag: Option<&str>,
    drive: bool,
    resolve_roles: bool,
    allow_without_mailbox: bool,
) -> Option<Authorized> {
    if !tokio::time::timeout(precheck_timeout(), gates::admission_allowed(pool, flag))
        .await
        .unwrap_or(false)
    {
        return None;
    }
    let token = if drive {
        token::presented(headers)
    } else {
        token::extract(headers)
    }?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let session = if drive {
        token::verify_drive(&token, issuer, now.as_secs_f64(), keys).await
    } else {
        token::verify(&token, issuer, now.as_secs_f64(), keys).await
    }?;
    let caller = tokio::time::timeout(precheck_timeout(), gates::caller(pool, &session))
        .await
        .unwrap_or(gates::Caller::Unavailable);
    let (mailbox, mailbox_blocked, state) = match caller {
        gates::Caller::Member {
            mailbox,
            mailbox_blocked,
            state,
        } if mailbox > 0 && !mailbox_blocked => (mailbox, mailbox_blocked, state),
        gates::Caller::Member {
            mailbox: 0,
            mailbox_blocked: false,
            ..
        } if allow_without_mailbox => {
            let iat = session.issued_at as f64;
            let actor = setjoin_contracts::ids::ActorId::new(session.user_id).ok()?;
            let verified = setjoin_pg::mint::user(
                setjoin_pg_mint::AUTHORITY,
                actor,
                setjoin_contracts::ids::Generation(1),
            );
            let rows = tokio::time::timeout(precheck_timeout(), pool.run_user_read_pipelined(
                &verified,
                "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1) \
                 AND NOT EXISTS(SELECT 1 FROM mailboxes WHERE user_id=$1) \
                 AND NOT EXISTS(SELECT 1 FROM guest_account_status($1)) \
                 AND NOT EXISTS(SELECT 1 FROM session_revocations r WHERE r.user_id=$1 AND r.expires_at>now() \
                   AND ((r.scope='all' AND r.not_before>=to_timestamp($2::float8)) \
                     OR (r.scope='jti' AND $3<>'' AND r.jti=$3) \
                     OR (r.scope='family' AND $4<>'' AND r.family_id=$4)))",
                &[(&session.user_id, setjoin_pg::Type::INT8), (&iat, setjoin_pg::Type::FLOAT8), (&session.jti, setjoin_pg::Type::TEXT), (&session.family, setjoin_pg::Type::TEXT)]
            )).await.ok()?.ok()?;
            if !rows.first()?.try_get::<_, bool>(0).ok()? {
                return None;
            }
            (
                0,
                false,
                gates::SessionState {
                    email: 0,
                    mailbox: 0,
                    thread: 0,
                    tag: 0,
                    calendar: 0,
                    contact: 0,
                    task: 0,
                    identity: 0,
                },
            )
        }
        _ => return None,
    };
    let roles = if session.admin && resolve_roles {
        tokio::time::timeout(precheck_timeout(), gates::roles(pool, session.user_id))
            .await
            .ok()??
    } else {
        Vec::new()
    };
    Some(authorized(session, mailbox, mailbox_blocked, state, roles))
}

/// Verified exact-surface attachment bearer and its signed binding. Identity
/// remains sealed; signed account/device fields still require live checks.
pub struct AuthorizedAttachment {
    pub identity: AuthContext,
    pub claims: serde_json::Value,
}

pub async fn authorize_attachment(
    pool: &AppPool,
    headers: &HeaderMap,
    _scheme: &str,
    issuer: &str,
    secrets: &[&[u8]],
) -> Option<AuthorizedAttachment> {
    if !gates::admission_allowed(pool, None).await {
        return None;
    }
    let token = token::extract(headers)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs_f64();
    let (session, claims) = token::attachment(&token, issuer, now, secrets)?;
    let gates::Caller::Member {
        mailbox,
        mailbox_blocked: false,
        ..
    } = tokio::time::timeout(precheck_timeout(), gates::caller(pool, &session))
        .await
        .ok()?
    else {
        return None;
    };
    if mailbox <= 0 {
        return None;
    }
    Some(AuthorizedAttachment {
        identity: AuthContext {
            guest: false,
            user_id: session.user_id,
            email: session.email,
            mailbox_id: mailbox,
            domain_scope: None,
            admin: false,
            permissions: Vec::new(),
            roles: Vec::new(),
            auth_time: None,
            actor_id: None,
            mailbox_blocked: false,
        },
        claims,
    })
}

/// Exact-surface attachment bearer admission keeping [`Refusal`] classes (#201).
/// Evaluation order mirrors [`admit`]: credential extraction, clock read,
/// dedicated HS256+HKDF token verification (`token::attachment`), then live
/// admission and caller checks. Ordinary routes remain isolated from attachment tokens.
pub async fn admit_attachment(
    pool: &AppPool,
    headers: &HeaderMap,
    issuer: &str,
    secrets: &[&[u8]],
) -> Result<AuthorizedAttachment, Refusal> {
    let token = credential(headers)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal::Unavailable)?
        .as_secs_f64();
    let (session, claims) = token::attachment(&token, issuer, now, secrets)
        .ok_or_else(|| remap(headers, Refusal::InvalidToken))?;
    if !tokio::time::timeout(precheck_timeout(), gates::admission_allowed(pool, None))
        .await
        .unwrap_or(false)
    {
        return Err(Refusal::Unavailable);
    }
    let caller = tokio::time::timeout(precheck_timeout(), gates::caller(pool, &session))
        .await
        .unwrap_or(gates::Caller::Unavailable);
    let mailbox = match caller {
        gates::Caller::Member { mailbox, .. } if mailbox <= 0 => {
            return Err(Refusal::NoPrimaryMailbox);
        }
        gates::Caller::Member {
            mailbox_blocked: true,
            ..
        } => {
            return Err(Refusal::MailboxBlocked);
        }
        gates::Caller::Member { mailbox, .. } => mailbox,
        gates::Caller::Guest => return Err(Refusal::Guest),
        gates::Caller::Revoked => return Err(Refusal::Revoked),
        gates::Caller::Unavailable => return Err(Refusal::Unavailable),
    };
    Ok(AuthorizedAttachment {
        identity: AuthContext {
            guest: false,
            user_id: session.user_id,
            email: session.email,
            mailbox_id: mailbox,
            domain_scope: None,
            admin: false,
            permissions: Vec::new(),
            roles: Vec::new(),
            auth_time: None,
            actor_id: None,
            mailbox_blocked: false,
        },
        claims,
    })
}

pub mod go_url;
pub mod ssrf;

pub mod auth_chain;

pub mod runtime;

pub mod device;

pub mod dpop;

pub mod geoip;

/// HTTP user domains also admit mailbox-less active guests. The front door's
/// unconditional satellite/program/route belt still owns surface containment.
/// This proof grants no target membership or mailbox authority.
pub async fn authorize_user_request(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    scheme: &str,
) -> Option<Authorized> {
    let token = token::presented(headers)?;
    let identity = tokio::time::timeout(
        precheck_timeout(),
        push::authenticate_detailed(pool, keys, issuer, &token),
    )
    .await
    .ok()?
    .ok()?;
    if !identity.is_guest() {
        return authorize_request(pool, keys, issuer, headers, scheme).await;
    }
    if !tokio::time::timeout(precheck_timeout(), gates::admission_allowed(pool, None))
        .await
        .ok()?
        || tokio::time::timeout(precheck_timeout(), push::revoked(pool, &identity))
            .await
            .ok()?
    {
        return None;
    }
    identity.user_authorization()
}

/// Drive user domains retain scope containment and also accept mailbox-less guests.
pub async fn authorize_drive_user_request(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    headers: &HeaderMap,
    scheme: &str,
    path: &str,
) -> Option<Authorized> {
    let drive = path == "/drive"
        || path.starts_with("/drive/")
        || path == "/api/drive"
        || path.starts_with("/api/drive/");
    if !drive {
        return authorize_user_request(pool, keys, issuer, headers, scheme).await;
    }
    let token = token::presented(headers)?;
    let identity = tokio::time::timeout(
        precheck_timeout(),
        push::authenticate_drive(pool, keys, issuer, &token),
    )
    .await
    .ok()?
    .ok()?;
    if !identity.is_guest() {
        return authorize_drive_request(pool, keys, issuer, headers, scheme, path).await;
    }
    if !tokio::time::timeout(precheck_timeout(), gates::admission_allowed(pool, None))
        .await
        .ok()?
        || tokio::time::timeout(precheck_timeout(), push::revoked(pool, &identity))
            .await
            .ok()?
    {
        return None;
    }
    identity.user_authorization()
}

impl AuthContext {
    /// Frozen Go resolves governed grants for signed admins on every request;
    /// non-admin signed permissions retain Go's claim semantics.
    pub async fn has_permission(
        &self,
        pool: &AppPool,
        permission: &str,
    ) -> Result<bool, setjoin_pg::StatementFailure> {
        if !self.admin {
            return Ok(self.permissions.iter().any(|p| p == permission));
        }
        let rows=pool.run_public_read_pipelined("SELECT EXISTS(SELECT 1 FROM admin_role_assignments ra JOIN admin_role_groups rg ON rg.id=ra.role_group_id WHERE ra.user_id=$1 AND $2=ANY(rg.permissions) AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND admin_assignment_active(ra.eligible,ra.activated_until))",
            &[(&self.user_id,setjoin_pg::Type::INT8),(&permission,setjoin_pg::Type::TEXT)]).await?;
        Ok(rows[0].get(0))
    }
}

pub mod policy;

#[cfg(test)]
mod admit_credential {
    use super::*;
    use hyper::header::{HeaderName, HeaderValue};

    fn h(items: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in items {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        map
    }

    /// The Drive surface (which admits `scp=drive`) follows the handler path Go reaches:
    /// a malformed escape is Go's 400, a dot segment or `//` its clean-path redirect, a
    /// bare unpinned `/drive/...` the SPA or the legacy 308 — none is on it.
    #[test]
    fn drive_surface_follows_the_go_handler_path() {
        let on = |method: &str, raw: &str, scope: Scope| {
            drive_surface(
                scope,
                go_url::mailserver_handler_path(method, raw).as_deref(),
            )
        };
        for scope in [Scope::Drive, Scope::DriveUser] {
            for raw in [
                "/api/drive",
                "/api/drive/x",
                "/api/dr%69ve/x",
                "/api/drive%2Fx",
            ] {
                assert!(on("GET", raw, scope), "{scope:?} {raw}");
            }
            for raw in [
                "/api/drive/a%zz",
                "/api/drive/a%2",
                "/api/drive/../drive/x",
                "/api//drive/x",
                "/api%2Fdrive/x",
                "/drive/x",
                "/drive",
                "/api/drivex",
                "/%61pi/drive/x",
            ] {
                for method in ["GET", "POST"] {
                    assert!(!on(method, raw, scope), "{scope:?} {method} {raw}");
                }
            }
        }
        for scope in [Scope::Member, Scope::User] {
            assert!(!on("GET", "/api/drive/x", scope), "{scope:?}");
        }
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn credential_follows_go_first_value_and_cookie_rules() {
        let cases: Vec<(Vec<(&str, &str)>, Result<&str, Refusal>)> = vec![
            (vec![], Err(Refusal::NoCredential)),
            (
                vec![("authorization", "Basic Zm9vOmJhcg==")],
                Err(Refusal::AlternativeCredential),
            ),
            (
                vec![("authorization", "Negotiate YII=")],
                Err(Refusal::AlternativeCredential),
            ),
            (
                vec![("authorization", "basic x")],
                Err(Refusal::NoCredential),
            ),
            (
                vec![("authorization", "Bearer "), ("cookie", "access_token=T")],
                Ok("T"),
            ),
            (
                vec![("authorization", "Bearer A"), ("cookie", "access_token=B")],
                Ok("A"),
            ),
            (
                vec![("authorization", "Bearer A"), ("authorization", "Bearer B")],
                Ok("A"),
            ),
            (
                vec![
                    ("authorization", "Basic x"),
                    ("authorization", "Bearer valid"),
                ],
                Err(Refusal::AlternativeCredential),
            ),
            (
                vec![
                    ("authorization", "Bearer é"),
                    ("cookie", "access_token=valid"),
                ],
                Ok("é"),
            ),
            (
                vec![("cookie", "access_token=; access_token=B")],
                Err(Refusal::NoCredential),
            ),
            (
                vec![("cookie", "access_token; access_token=B")],
                Err(Refusal::NoCredential),
            ),
            (vec![("cookie", "access_token=\"A\"")], Ok("A")),
            (
                vec![("cookie", "access_token=a\\b; access_token=B")],
                Ok("B"),
            ),
            (
                vec![("authorization", "Basic x"), ("cookie", "access_token=T")],
                Ok("T"),
            ),
            (
                vec![
                    ("authorization", "Negotiate x"),
                    ("cookie", "access_token=T"),
                ],
                Ok("T"),
            ),
        ];
        for (items, expected) in cases {
            assert_eq!(
                credential(&h(&items)).as_deref().map_err(|e| *e),
                expected,
                "{items:?}"
            );
        }
    }

    /// Non-UTF-8 Bearer bytes are final: a valid cookie does not rescue them.
    #[test]
    fn a_non_utf8_bearer_is_final_even_with_a_valid_cookie() {
        let mut map = h(&[("cookie", "access_token=valid")]);
        map.append(
            hyper::header::AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff\xfe").unwrap(),
        );
        assert_eq!(credential(&map), Err(Refusal::InvalidToken));
    }

    #[test]
    fn only_a_failed_jwt_is_remapped_to_the_alternative_method() {
        let basic = h(&[("authorization", "Basic x")]);
        assert_eq!(
            remap(&basic, Refusal::InvalidToken),
            Refusal::AlternativeCredential
        );
        for r in [
            Refusal::UnservedSubject,
            Refusal::MissingIssuedAt,
            Refusal::Impersonation,
            Refusal::Guest,
        ] {
            assert_eq!(remap(&basic, r), r);
        }
    }
}
