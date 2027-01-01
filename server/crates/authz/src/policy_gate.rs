//! Unified 12-surface `PolicyGate` admission seam (#542).
//!
//! Enforces fixed zero-DB-first gate ordering across every user-facing
//! protocol surface in `bins/setjoind` and protocol listeners:
//!
//! 0. **Zero-DB cheap rejection:** TLS/STARTTLS & protocol syntax/framing,
//!    atomic `Chain::basic_allowed()` / `Chain::kerberos_allowed()`, CSRF/Origin
//!    on HTTP/JMAP unsafe methods + `DriveNativeToken` + `WebSocket` +
//!    cookie-`Sse` (preserving `#491` CSRF-before-over-budget), and in-memory
//!    `EdgeLimiter`.
//! 1. **Pure crypto / claim verification:** JWT (`Bearer` / cookie) or narrow
//!    HS256+HKDF `AttachmentTransfer` signature, `typ`, `iss`, `aud`, `exp`,
//!    `nbf`, `scp` (zero DB for warm JWKS).
//! 2. **Threat / IP / Lockout + Credential Proof:**
//!    - Two-phase `ThreatAdapter` for Kerberos `Negotiate` (`intercept(&ip_meta)`
//!      -> SPNEGO verify -> principal lookup -> `check_account_lockout(&user_meta)`).
//!    - Single-phase `ThreatAdapter` + constant-time `basic::verify` for
//!      `Imap` / `SmtpSubmission` / `Ldap` / DAV `Basic`.
//! 3. **Live Guest Belt:** live `guest_account_status($1)` overrides JWT `acct`.
//! 4. **Revocation & CAE:** in-memory `DenylistView` + durable
//!    `session_revocations`; an absent or unloaded denylist refuses admission.
//! 5. **DPoP & `sif`** (JWT surfaces).
//! 6. **Device Trust & Lockdown** (all surfaces unless break-glass;
//!    `device_bound = false` on IMAP/SMTP/LDAP/Basic/Negotiate).
//! 7. **Conditional Access:** `policy::eval::Engine` for members and live guests using shared
//!    [`GroupResolver`] + live JIT-filtered `admin_role_assignments`; `step_up`
//!    rejected on non-HTTP/WS surfaces.
//! 8. **Entitlements & Mailbox Lifecycle:** `check_user_app_entitlement` +
//!    `mailbox_lifecycle_access_allowed`.
//! 9. **Sealed Principal Minting:** [`GateAdmission`] mints [`UserPrincipal`],
//!    [`MailboxPrincipal`], or [`AdminPrincipal`] via [`TxFactory`].

mod agent_approval;

use crate::{
    auth_chain::Chain,
    basic::{self, Accept, GuestAppPasswords, PasswordCache, Policy, TotpAccountPassword, Verdict},
    csrf,
    device::{DeviceRequest, DeviceResolver},
    dpop,
    geoip::CountryDb,
    groups::GroupResolver,
    kerberos::{self, KerberosValidator, PrincipalLookup},
    policy::{
        eval::{text, Context as PolicyContext, Engine},
        store,
    },
    principals::{
        AdminPrincipal, AgentPrincipal, AuditMeta, MailboxPrincipal, PrincipalError, TxFactory,
        UserPrincipal,
    },
    runtime::Proof,
    token::{self, KeySource},
};
use agent_approval::AgentApproval;
use hyper::HeaderMap;
use serde_json::Value;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_pg::{AppPool, PreAuthReadTx, Row, SqlContract, StatementFailure, ToSql, Type};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Sentinel `iat` used for password / Basic / Kerberos / protocol sessions
/// without a JWT `iat` (matches Go's zero `time.Time` and `authorize_basic_member`).
pub const SENTINEL_NON_JWT_IAT: i64 = -62_135_596_800;

// ---------------------------------------------------------------------------
// Exhaustive 12-variant ProtocolSurface (no wildcards)
// ---------------------------------------------------------------------------

/// Every user-facing protocol surface governed by [`PolicyGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolSurface {
    Http,
    Jmap,
    CalDav,
    CardDav,
    DriveNativeToken,
    AttachmentTransfer,
    WebSocket,
    Sse,
    Imap,
    SmtpSubmission,
    Ldap,
    Agent,
}

impl ProtocolSurface {
    /// Complete list of all 12 protocol surfaces for exhaustive matrix tests.
    pub const ALL: [ProtocolSurface; 12] = [
        Self::Http,
        Self::Jmap,
        Self::CalDav,
        Self::CardDav,
        Self::DriveNativeToken,
        Self::AttachmentTransfer,
        Self::WebSocket,
        Self::Sse,
        Self::Imap,
        Self::SmtpSubmission,
        Self::Ldap,
        Self::Agent,
    ];

    /// Protocol label passed into Conditional Access and ThreatGate.
    pub const fn protocol_name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Jmap => "http",
            Self::CalDav => "caldav",
            Self::CardDav => "carddav",
            Self::DriveNativeToken => "http",
            Self::AttachmentTransfer => "http",
            Self::WebSocket => "websocket",
            Self::Sse => "sse",
            Self::Imap => "imap",
            Self::SmtpSubmission => "smtp",
            Self::Ldap => "ldap",
            Self::Agent => "agent",
        }
    }

    /// Default app entitlement required on this surface (`None` means route/channel-owned).
    pub const fn default_app_entitlement(self) -> Option<&'static str> {
        match self {
            Self::Http => None,
            Self::Jmap => Some("mail"),
            Self::CalDav => Some("calendar"),
            Self::CardDav => Some("contacts"),
            Self::DriveNativeToken => Some("drive"),
            Self::AttachmentTransfer => Some("mail"),
            Self::WebSocket => None,
            Self::Sse => None,
            Self::Imap => Some("mail"),
            Self::SmtpSubmission => Some("mail"),
            Self::Ldap => None,
            Self::Agent => None,
        }
    }

    /// Org-level protocol switch gating this surface (`None` means no separate protocol toggle).
    pub const fn org_switch_key(self) -> Option<&'static str> {
        match self {
            Self::Imap => Some("feature.imap"),
            Self::SmtpSubmission => Some("feature.smtp_submission"),
            Self::Ldap => Some("feature.ldap_gal"),
            Self::CalDav => Some("feature.caldav"),
            Self::CardDav => Some("feature.carddav"),
            Self::Agent => Some("feature.agent_access"),
            Self::Http
            | Self::Jmap
            | Self::DriveNativeToken
            | Self::AttachmentTransfer
            | Self::WebSocket
            | Self::Sse => None,
        }
    }

    /// Whether active guests may ever be admitted on this surface.
    pub const fn allows_guest(self) -> bool {
        match self {
            Self::Http | Self::WebSocket | Self::Sse => true,
            Self::Jmap
            | Self::CalDav
            | Self::CardDav
            | Self::DriveNativeToken
            | Self::AttachmentTransfer
            | Self::Imap
            | Self::SmtpSubmission
            | Self::Ldap
            | Self::Agent => false,
        }
    }

    /// Whether unsafe HTTP methods / browser handshakes enforce CSRF/Origin on this surface.
    pub const fn enforces_http_csrf_or_origin(self) -> bool {
        match self {
            Self::Http
            | Self::Jmap
            | Self::DriveNativeToken
            | Self::WebSocket
            | Self::Sse
            | Self::Agent => true,
            Self::CalDav
            | Self::CardDav
            | Self::AttachmentTransfer
            | Self::Imap
            | Self::SmtpSubmission
            | Self::Ldap => false,
        }
    }

    /// Whether this surface enforces the in-memory edge rate limiter.
    pub const fn enforces_edge_limit(self) -> bool {
        match self {
            Self::Http | Self::Jmap | Self::WebSocket | Self::Sse | Self::Agent => true,
            Self::CalDav
            | Self::CardDav
            | Self::DriveNativeToken
            | Self::AttachmentTransfer
            | Self::Imap
            | Self::SmtpSubmission
            | Self::Ldap => false,
        }
    }

    /// Whether a primary mailbox (with `mailbox_lifecycle_access_allowed`) is required for members.
    /// Guests bypass this check on `Http` and `Sse`, whereas `WebSocket` requires a primary
    /// mailbox for both members and guests.
    pub const fn requires_primary_mailbox(self) -> bool {
        match self {
            Self::Jmap
            | Self::CalDav
            | Self::CardDav
            | Self::AttachmentTransfer
            | Self::WebSocket
            | Self::Sse
            | Self::Imap
            | Self::SmtpSubmission => true,
            Self::Http | Self::DriveNativeToken | Self::Ldap | Self::Agent => false,
        }
    }

    /// Whether HTTP `Authorization: Negotiate` (Kerberos/SPNEGO) is accepted on this surface.
    pub const fn allows_negotiate(self) -> bool {
        matches!(self, Self::CalDav | Self::CardDav | Self::DriveNativeToken)
    }

    /// Whether Conditional Access `step_up` yields a reauth challenge instead of a hard block.
    pub const fn allows_step_up(self) -> bool {
        match self {
            Self::Http | Self::Jmap | Self::WebSocket => true,
            Self::CalDav
            | Self::CardDav
            | Self::DriveNativeToken
            | Self::AttachmentTransfer
            | Self::Sse
            | Self::Imap
            | Self::SmtpSubmission
            | Self::Ldap
            | Self::Agent => false,
        }
    }

    /// Whether a device-bound JWT (`device` claim present) is permitted on this surface.
    pub const fn allows_device_bound_session(self) -> bool {
        match self {
            Self::DriveNativeToken | Self::Agent => false,
            Self::Http
            | Self::Jmap
            | Self::CalDav
            | Self::CardDav
            | Self::AttachmentTransfer
            | Self::WebSocket
            | Self::Sse
            | Self::Imap
            | Self::SmtpSubmission
            | Self::Ldap => true,
        }
    }

    /// Explicit password policy for surfaces accepting Basic / protocol passwords.
    pub const fn basic_policy(self) -> Option<Policy> {
        match self {
            Self::CalDav | Self::CardDav | Self::DriveNativeToken => Some(basic::DAV_POLICY),
            Self::Imap | Self::SmtpSubmission | Self::Ldap => Some(Policy {
                accept: Accept::AppPasswordThenAccountPassword,
                guest_app_passwords: GuestAppPasswords::Refuse,
                totp_account_password: TotpAccountPassword::Refuse,
            }),
            Self::Http
            | Self::Jmap
            | Self::AttachmentTransfer
            | Self::WebSocket
            | Self::Sse
            | Self::Agent => None,
        }
    }

    /// Whether `scp=drive` JWTs are accepted on this surface.
    pub const fn allows_drive_scope(self) -> bool {
        match self {
            Self::DriveNativeToken => true,
            Self::Http
            | Self::Jmap
            | Self::CalDav
            | Self::CardDav
            | Self::AttachmentTransfer
            | Self::WebSocket
            | Self::Sse
            | Self::Imap
            | Self::SmtpSubmission
            | Self::Ldap
            | Self::Agent => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Zero-cycle adapter traits for gateway / threat / denylist
// ---------------------------------------------------------------------------

/// In-memory edge rate limiter (Stage 0).
pub trait EdgeLimiter: Send + Sync {
    fn allow(&self, client_ip: &str, surface: ProtocolSurface) -> bool;
}

/// In-memory `SessionDenylist` view (Stage 4).
pub trait DenylistView: Send + Sync {
    fn loaded(&self) -> bool;
    fn is_revoked(&self, user_id: i64, jti: &str, family: &str, issued_at: i64) -> bool;
}

/// Device revocation cache view (Stage 6).
pub trait DeviceRevocationView: Send + Sync {
    fn is_device_revoked<'a>(&'a self, device_id: &'a str) -> BoxFuture<'a, bool>;

    /// Fast path when `feature.device_trust_enforcement` was already verified ON.
    fn is_device_revoked_when_enabled<'a>(&'a self, device_id: &'a str) -> BoxFuture<'a, bool> {
        self.is_device_revoked(device_id)
    }
}

/// HTTP guest allowlist matcher (Stage 3).
pub trait GuestAllowlist: Send + Sync {
    fn allows(&self, method: &str, path: &str) -> bool;
}

/// Normalized ThreatGate verdict (avoids cyclic dep on `setjoin-threat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateThreatAction {
    Allow,
    Reject,
    Tarpitted,
    RateLimited,
}

/// Metadata passed to [`ThreatAdapter`].
#[derive(Clone, Debug, Default)]
pub struct GateThreatMeta {
    pub source_ip: String,
    pub username: String,
    pub protocol: String,
    pub user_agent: String,
    pub user_id: i64,
    pub app_password: bool,
    pub device_bound: bool,
}

/// Adapter trait implemented by gateway/protocol callers wrapping `setjoin_threat::ThreatGate`.
pub trait ThreatAdapter: Send + Sync {
    fn intercept<'a>(
        &'a self,
        meta: &'a GateThreatMeta,
    ) -> BoxFuture<'a, (GateThreatAction, Duration)>;

    /// Phase-2 targeted account lockout check for Kerberos Negotiate (no double rate-limit burn).
    fn check_account_lockout<'a>(
        &'a self,
        meta: &'a GateThreatMeta,
    ) -> BoxFuture<'a, (GateThreatAction, Duration)>;

    fn record_result<'a>(
        &'a self,
        meta: &'a GateThreatMeta,
        success: bool,
        user_id: i64,
    ) -> BoxFuture<'a, ()>;

    fn record_ip_failure<'a>(&'a self, meta: &'a GateThreatMeta) -> BoxFuture<'a, ()>;

    fn evaluate_post_auth<'a>(
        &'a self,
        meta: &'a mut GateThreatMeta,
    ) -> BoxFuture<'a, (GateThreatAction, String)>;
}

// ---------------------------------------------------------------------------
// Request / Credential Inputs and Typed Denials
// ---------------------------------------------------------------------------

/// Presented credential shape for [`PolicyGate::admit`].
pub enum GateCredential<'a> {
    /// HTTP/JMAP/SSE/WS JWT token with explicit source marker (`from_cookie`).
    Jwt { token: &'a str, from_cookie: bool },
    /// Narrow HS256+HKDF attachment download/transfer token.
    AttachmentToken(&'a str),
    /// Username/email + password (DAV Basic, IMAP, SMTP submission, LDAP).
    Password { email: &'a str, secret: &'a str },
    /// HTTP `Authorization: Negotiate <spnego>` (CalDAV/CardDAV/DriveNativeToken).
    Negotiate { headers: &'a HeaderMap },
    /// Opaque `sja_...` Agent Access personal token (exclusively `ProtocolSurface::Agent`).
    AgentToken(&'a str),
    /// Short-lived EC Agent OAuth 2.1 access JWT bound to an RFC 8707 `resource`
    /// and RFC 8693 `act` grant (exclusively `ProtocolSurface::Agent`, #720).
    AgentOAuthJwt {
        token: &'a str,
        expected_resource: &'a str,
    },
}

/// Normalized request envelope presented to [`PolicyGate::admit`].
pub struct GateRequest<'a> {
    pub surface: ProtocolSurface,
    pub credential: GateCredential<'a>,
    pub client_ip: IpAddr,
    pub user_agent: &'a str,
    pub scheme: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub headers: Option<&'a HeaderMap>,
    /// Captured device-proof bytes. An unavailable body cannot establish a binding.
    pub body: Option<&'a [u8]>,
    /// Whether transport encryption (TLS / STARTTLS) is active.
    pub tls_active: bool,
    /// Whether surface requires TLS before authentication.
    pub require_tls: bool,
    /// Production mode flag for strict WebSocket/cookie-SSE Origin enforcement.
    pub production: bool,
    /// Optional extra allowed origin host (WS/SSE).
    pub allowed_origin_host: &'a str,
    /// Optional explicit app entitlement override (e.g. `"drive"`, `"chat"`, `"meet"` on `Http`).
    pub required_app: Option<&'a str>,
    /// Whether `scp=drive` is permitted on this `Http` request path.
    pub drive_path: bool,
    /// Optional explicit `now` timestamp (defaults to `SystemTime::now()`).
    pub now_secs: Option<f64>,
}

/// Typed admission denial returned by [`PolicyGate`] so each protocol adapter
/// renders its exact wire reply and expected `auth_event_log` rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateDenial {
    /// Stage 0: TLS/STARTTLS required before authentication.
    TlsRequired,
    /// Stage 0: Protocol/header syntax invalid.
    MalformedSyntax(&'static str),
    /// Stage 0: Basic or Kerberos disabled by `auth_chain`.
    AuthMethodDisabled(&'static str),
    /// Stage 0: CSRF or Origin check failed (`#491` CSRF-before-over-budget).
    CsrfOrOriginRejected,
    /// Stage 0: In-memory edge rate limit exceeded.
    EdgeRateLimited,
    /// Stage 1: Missing, malformed, expired, or wrong-scope token/credential.
    InvalidCredential,
    /// Stage 1: Device-bound session refused (e.g. `DriveNativeToken`).
    DeviceBoundRefused,
    /// Stage 2: ThreatGate rejected or tarpitted the attempt.
    ThreatRejected { delay: Duration },
    /// Stage 2: ThreatGate rate-limited the attempt.
    ThreatRateLimited,
    /// Stage 2: Kerberos SPNEGO parsing/validation failed (already audited + IP failure recorded).
    SpnegoFailed,
    /// Stage 2: TOTP account-password or Kerberos-with-TOTP refused.
    TotpRefused,
    /// Stage 3: Live guest row is inactive/expired or JWT claimed guest without active row.
    GuestInactive,
    /// Stage 3: Active guest refused on this surface (e.g. JMAP/DAV/WS/IMAP/SMTP/LDAP).
    GuestRefused,
    /// Stage 3: `feature.guest_accounts` OFF or route not in `guest_allowlist` (404).
    GuestNotFound,
    /// Stage 4: Session revoked (in-memory denylist or durable `session_revocations`).
    SessionRevoked,
    /// Stage 4: the required session denylist is absent or unloaded.
    DenylistUnavailable,
    /// Stage 5: DPoP proof missing, replayed, or thumbprint mismatch.
    TokenBindingFailed,
    /// Stage 5: `sif` (sign-in frequency) window exceeded.
    SignInFrequencyExpired,
    /// Stage 6: Device compliance failure (`device_compliance_unverifiable`, wiped, quarantined).
    DeviceComplianceFailed {
        title: &'static str,
        detail: &'static str,
    },
    /// Stage 6: Device revoked.
    DeviceRevoked,
    /// Stage 6: `feature.device_lockdown` active and caller is not break-glass with an approved bound device (`BZ095`).
    DeviceLockdown,
    /// Stage 7: Conditional Access policy blocked access.
    PolicyBlocked {
        reason: String,
        remediation: String,
        terms_id: i64,
        correlation_id: Option<String>,
    },
    /// Stage 7: Conditional Access requires step-up authentication (HTTP/JMAP/WS only).
    StepUpRequired {
        reason: String,
        correlation_id: Option<String>,
    },
    /// Stage 8: App entitlement denied (`check_user_app_entitlement` returned false).
    EntitlementDenied(String),
    /// Stage 8: No primary mailbox exists for a surface that requires one.
    NoPrimaryMailbox,
    /// Stage 8: Primary mailbox blocked by `mailbox_lifecycle_access_allowed`.
    MailboxBlocked,
    /// Agent surface is disabled (`feature.agent_access` is OFF or registry unready).
    AgentAccessDisabled,
    /// Protocol surface is disabled by its org-level switch (`feature.imap`, etc.).
    ProtocolDisabled(&'static str),
    /// Fail-closed database or dependency unavailability (`503`).
    Unavailable(String),
}

impl fmt::Display for GateDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for GateDenial {}

/// Verified authentication method produced by Stage 1/2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthKind {
    JwtBearer,
    AttachmentToken,
    AppPassword,
    AccountPassword,
    Kerberos,
    AgentToken,
    AgentOAuthJwt,
}

impl AuthKind {
    pub const fn as_ca_method(self) -> &'static str {
        match self {
            Self::JwtBearer | Self::AttachmentToken => "jwt_bearer",
            Self::AppPassword | Self::AccountPassword => "basic_auth",
            Self::Kerberos => "kerberos",
            Self::AgentToken => "agent_token",
            Self::AgentOAuthJwt => "agent_oauth_jwt",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AgentAdmissionMeta {
    pub grant_id: String,
    pub client_id: String,
    pub token_kind: String,
    pub scopes: BTreeSet<String>,
    pub allow_delegated_mailboxes: bool,
}

// ---------------------------------------------------------------------------
// Sealed GateAdmission (pub(crate) constructor — only minted by PolicyGate)
// ---------------------------------------------------------------------------

/// Sealed admission token produced exclusively by [`PolicyGate::admit`].
///
/// External crates cannot construct `GateAdmission`; they pass it to
/// [`Self::mint_user`], [`Self::mint_mailbox`], [`Self::mint_primary_mailbox`],
/// or [`Self::mint_admin`] together with [`TxFactory`] to obtain capability-gated
/// principals.
#[derive(Clone)]
pub struct GateAdmission {
    surface: ProtocolSurface,
    auth_kind: AuthKind,
    actor: ActorId,
    email: String,
    is_guest: bool,
    primary_mailbox: Option<MailboxId>,
    mailbox_blocked: bool,
    issued_at: i64,
    expires_at: Option<i64>,
    token_id: String,
    token_family: String,
    device_id: String,
    impersonator: Option<ActorId>,
    limited_web: bool,
    entitlements: BTreeSet<String>,
    agent: Option<AgentAdmissionMeta>,
    audit_meta: AuditMeta,
    generation: Generation,
    domain_scope: Option<i64>,
    signed_admin: bool,
    permissions: Vec<String>,
    acr: String,
    amr: Vec<String>,
    agent_approval: Option<Arc<AgentApproval>>,
}

impl fmt::Debug for GateAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateAdmission")
            .field("surface", &self.surface)
            .field("auth_kind", &self.auth_kind)
            .field("actor", &self.actor)
            .finish_non_exhaustive()
    }
}

impl GateAdmission {
    pub const fn surface(&self) -> ProtocolSurface {
        self.surface
    }

    pub const fn auth_kind(&self) -> AuthKind {
        self.auth_kind
    }

    pub const fn actor(&self) -> ActorId {
        self.actor
    }

    pub const fn user_id(&self) -> i64 {
        self.actor.get()
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    pub const fn is_guest(&self) -> bool {
        self.is_guest
    }

    pub const fn primary_mailbox(&self) -> Option<MailboxId> {
        self.primary_mailbox
    }

    pub const fn mailbox_blocked(&self) -> bool {
        self.mailbox_blocked
    }

    pub const fn issued_at(&self) -> i64 {
        self.issued_at
    }

    pub const fn expires_at(&self) -> Option<i64> {
        self.expires_at
    }

    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    pub fn token_family(&self) -> &str {
        &self.token_family
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Bind one independently enrolled ActiveSync device to its owner's
    /// mailbox transaction. The signed device claim is a fingerprint. Only
    /// the matching owner row may supply the database device identifier.
    pub async fn bind_eas_device(
        &self,
        tx: &mut setjoin_pg::MailboxTx<setjoin_pg::ReadWrite>,
        tenant: i64,
        device: i64,
    ) -> Result<bool, StatementFailure> {
        use setjoin_contracts::authority::{AuthorityKey, ResourceScope};

        if self.surface != ProtocolSurface::Http
            || self.auth_kind != AuthKind::JwtBearer
            || self.is_guest
            || self.limited_web
            || self.mailbox_blocked
            || self.impersonator.is_some()
            || self.agent.is_some()
            || self.primary_mailbox != Some(tx.mailbox())
            || self.actor != tx.actor()
            || self.device_id.trim().is_empty()
        {
            return Ok(false);
        }
        let key = AuthorityKey {
            actor: self.actor,
            scope: ResourceScope::Mailbox(tx.mailbox()),
            generation: self.generation,
        };
        tx.bind_eas_device(
            setjoin_pg_mint::AUTHORITY,
            key,
            tenant,
            device,
            &self.device_id,
        )
        .await
    }

    pub const fn impersonator(&self) -> Option<ActorId> {
        self.impersonator
    }

    pub const fn limited_web(&self) -> bool {
        self.limited_web
    }

    pub fn audit_meta(&self) -> &AuditMeta {
        &self.audit_meta
    }

    pub fn agent_grant_id(&self) -> Option<&str> {
        self.agent.as_ref().map(|a| a.grant_id.as_str())
    }

    pub fn agent_client_id(&self) -> Option<&str> {
        self.agent.as_ref().map(|a| a.client_id.as_str())
    }

    pub fn agent_token_kind(&self) -> Option<&str> {
        self.agent.as_ref().map(|a| a.token_kind.as_str())
    }

    pub fn agent_scopes(&self) -> Option<&BTreeSet<String>> {
        self.agent.as_ref().map(|a| &a.scopes)
    }

    pub fn agent_allow_delegated_mailboxes(&self) -> bool {
        self.agent
            .as_ref()
            .is_some_and(|a| a.allow_delegated_mailboxes)
    }

    /// Mint a sealed mailbox-less [`UserPrincipal`].
    pub async fn mint_user(&self, factory: &TxFactory) -> Result<UserPrincipal, PrincipalError> {
        let user = factory
            .mint_user_principal(
                self.actor,
                self.is_guest,
                self.generation,
                self.impersonator,
                self.entitlements.clone(),
                self.audit_meta.clone(),
            )
            .await?;
        Ok(user.with_agent_grant_id(self.agent_grant_id().map(str::to_owned)))
    }

    /// Mint a sealed [`UserPrincipal`] with agent-grant attribution for HTTP
    /// human-only confirmation execution (`POST /api/v1/agent/confirm/{actionId}`).
    pub async fn mint_user_for_agent_action(
        &self,
        factory: &TxFactory,
        agent_grant_id: &str,
    ) -> Result<UserPrincipal, PrincipalError> {
        if self.surface != ProtocolSurface::Http {
            return Err(PrincipalError::Forbidden(
                "human HTTP confirmation surface required",
            ));
        }
        if self.is_guest {
            return Err(PrincipalError::GuestRefused);
        }
        let user = self.mint_user(factory).await?;
        Ok(user.with_agent_grant_id(Some(agent_grant_id.to_owned())))
    }

    /// Mint a sealed [`MailboxPrincipal`] with agent-grant attribution for HTTP
    /// human-only confirmation side effects (e.g., outbound mail/calendar delivery).
    pub async fn mint_mailbox_for_agent_action(
        &self,
        factory: &TxFactory,
        target_mailbox: MailboxId,
        agent_grant_id: &str,
    ) -> Result<MailboxPrincipal, PrincipalError> {
        if self.surface != ProtocolSurface::Http {
            return Err(PrincipalError::Forbidden(
                "human HTTP confirmation surface required",
            ));
        }
        if self.is_guest {
            return Err(PrincipalError::GuestRefused);
        }
        factory
            .mint_mailbox_principal(
                self.actor,
                target_mailbox,
                self.is_guest,
                self.generation,
                self.impersonator,
                self.audit_meta.clone(),
                Some(agent_grant_id.to_owned()),
            )
            .await
    }

    /// Mint a sealed [`AgentPrincipal`] exclusively for `ProtocolSurface::Agent`.
    pub async fn mint_agent(&self, factory: &TxFactory) -> Result<AgentPrincipal, PrincipalError> {
        if self.surface != ProtocolSurface::Agent {
            return Err(PrincipalError::Forbidden(
                "AgentPrincipal requires ProtocolSurface::Agent",
            ));
        }
        let Some(agent) = &self.agent else {
            return Err(PrincipalError::Forbidden(
                "missing verified AgentGrant metadata",
            ));
        };
        factory
            .mint_agent_principal(
                self.actor,
                self.is_guest,
                agent.grant_id.clone(),
                agent.client_id.clone(),
                agent.token_kind.clone(),
                agent.scopes.clone(),
                agent.allow_delegated_mailboxes,
                self.generation,
                self.entitlements.clone(),
                self.audit_meta.clone(),
            )
            .await
    }

    /// Mint a sealed [`MailboxPrincipal`] for an explicit target mailbox (owner or delegate).
    pub async fn mint_mailbox(
        &self,
        factory: &TxFactory,
        target_mailbox: MailboxId,
    ) -> Result<MailboxPrincipal, PrincipalError> {
        let agent_grant_id = if self.surface == ProtocolSurface::Agent {
            let Some(agent) = &self.agent else {
                return Err(PrincipalError::Forbidden(
                    "missing verified AgentGrant metadata",
                ));
            };
            Some(agent.grant_id.clone())
        } else {
            None
        };
        let principal = factory
            .mint_mailbox_principal(
                self.actor,
                target_mailbox,
                self.is_guest,
                self.generation,
                self.impersonator,
                self.audit_meta.clone(),
                agent_grant_id,
            )
            .await?;
        if self.surface == ProtocolSurface::Agent
            && !self.agent_allow_delegated_mailboxes()
            && !principal.authority().is_owner()
        {
            return Err(PrincipalError::Forbidden(
                "agent grant excludes delegated mailboxes",
            ));
        }
        Ok(principal)
    }

    /// Mint a sealed [`MailboxPrincipal`] for the caller's own primary mailbox.
    pub async fn mint_primary_mailbox(
        &self,
        factory: &TxFactory,
    ) -> Result<MailboxPrincipal, PrincipalError> {
        let mailbox = self
            .primary_mailbox
            .ok_or(PrincipalError::Forbidden("no primary mailbox"))?;
        self.mint_mailbox(factory, mailbox).await
    }

    /// Mint a sealed [`AdminPrincipal`] via a live JIT/SoD-enforced DB query.
    ///
    /// Unreachable on `ProtocolSurface::Agent`.
    pub async fn mint_admin(&self, factory: &TxFactory) -> Result<AdminPrincipal, PrincipalError> {
        if self.surface == ProtocolSurface::Agent {
            return Err(PrincipalError::Forbidden(
                "AdminPrincipal is unreachable on ProtocolSurface::Agent",
            ));
        }
        factory
            .mint_admin_principal(
                self.actor,
                self.is_guest,
                self.generation,
                self.impersonator,
                self.audit_meta.clone(),
            )
            .await
    }

    /// Project an already-admitted [`GateAdmission`] into a downstream [`crate::Authorized`]
    /// without re-running revocation, CAE, denylist, or feature-toggle checks.
    pub async fn to_authorized(
        &self,
        pool: &AppPool,
        resolve_roles: bool,
    ) -> Result<crate::Authorized, GateDenial> {
        if self.surface == ProtocolSurface::Agent {
            return Err(GateDenial::InvalidCredential);
        }
        let state = if self.is_guest {
            crate::gates::SessionState::default()
        } else {
            crate::gates::load_session_state(pool, self.actor, self.primary_mailbox)
                .await
                .ok_or_else(|| GateDenial::Unavailable("failed to load session state".into()))?
        };
        let roles = if !self.is_guest && resolve_roles && self.signed_admin {
            crate::gates::roles(pool, self.user_id())
                .await
                .ok_or_else(|| GateDenial::Unavailable("failed to load admin roles".into()))?
        } else {
            Vec::new()
        };
        let mailbox_id = if self.is_guest {
            0
        } else {
            self.primary_mailbox.map_or(0, MailboxId::get)
        };
        Ok(crate::Authorized::from_gate(
            crate::AuthContext {
                guest: self.is_guest,
                user_id: self.user_id(),
                email: self.email.clone(),
                mailbox_id,
                domain_scope: self.domain_scope,
                admin: self.signed_admin,
                permissions: self.permissions.clone(),
                auth_time: self.audit_meta.auth_time,
                roles,
                actor_id: self.impersonator.map(ActorId::get),
                mailbox_blocked: self.mailbox_blocked,
            },
            state,
            self.issued_at,
            self.token_id.clone(),
            self.token_family.clone(),
            self.acr.clone(),
            self.amr.clone(),
            self.device_id.clone(),
        ))
    }

    /// Project an already-admitted [`GateAdmission`] into a [`crate::push::PushIdentity`].
    pub fn to_push_identity(&self) -> crate::push::PushIdentity {
        crate::push::PushIdentity::from_gate(
            self.user_id(),
            &self.email,
            self.is_guest,
            self.issued_at,
            self.expires_at,
            &self.token_id,
            &self.token_family,
            self.impersonator.map(ActorId::get),
            self.surface == ProtocolSurface::Agent,
        )
    }
}

// ---------------------------------------------------------------------------
// PolicyGate
// ---------------------------------------------------------------------------

#[cfg_attr(test, derive(Default))]
struct RuntimeFlags {
    conditional_access: bool,
    device_trust_enforcement: bool,
    device_lockdown: bool,
    token_binding: bool,
    guest_accounts: bool,
    agent_access: bool,
    imap: bool,
    smtp_submission: bool,
    ldap_gal: bool,
    caldav: bool,
    carddav: bool,
    registry_ready: bool,
}

impl RuntimeFlags {
    fn protocol_denial(&self, surface: ProtocolSurface) -> Option<&'static str> {
        match surface {
            ProtocolSurface::Imap => (!self.imap).then_some("feature.imap"),
            ProtocolSurface::SmtpSubmission => {
                (!self.smtp_submission).then_some("feature.smtp_submission")
            }
            ProtocolSurface::Ldap => (!self.ldap_gal).then_some("feature.ldap_gal"),
            ProtocolSurface::CalDav => (!self.caldav).then_some("feature.caldav"),
            ProtocolSurface::CardDav => (!self.carddav).then_some("feature.carddav"),
            _ => None,
        }
    }
}

/// Unified multi-protocol admission gate.
pub struct PolicyGate<K: KeySource + 'static> {
    pool: AppPool,
    keys: Arc<K>,
    issuer: String,
    groups: Arc<GroupResolver>,
    engine: Arc<Engine>,
    passwords: Arc<PasswordCache>,
    chain: Option<Arc<Chain>>,
    kerberos: Option<Arc<dyn KerberosValidator>>,
    threat: Option<Arc<dyn ThreatAdapter>>,
    denylist: Option<Arc<dyn DenylistView>>,
    edge_limiter: Option<Arc<dyn EdgeLimiter>>,
    device_revocation: Option<Arc<dyn DeviceRevocationView>>,
    device_resolver: Option<Arc<DeviceResolver>>,
    guest_allowlist: Option<Arc<dyn GuestAllowlist>>,
    attachment_secrets: Vec<Vec<u8>>,
    replay: Arc<dpop::ReplayCache>,
    geo: Option<Arc<CountryDb>>,
    tx_factory: Option<TxFactory>,
}

impl<K: KeySource + 'static> PolicyGate<K> {
    pub fn new(pool: AppPool, keys: Arc<K>, issuer: impl Into<String>) -> Self {
        let groups = Arc::new(GroupResolver::new(pool.clone()));
        Self::with_shared_groups(pool, groups, None, keys, issuer)
    }

    fn with_shared_groups(
        pool: AppPool,
        groups: Arc<GroupResolver>,
        tx_factory: Option<TxFactory>,
        keys: Arc<K>,
        issuer: impl Into<String>,
    ) -> Self {
        let engine = Arc::new(Engine::with_group_resolver(pool.clone(), groups.clone()));
        Self {
            pool,
            keys,
            issuer: issuer.into(),
            groups,
            engine,
            passwords: Arc::new(PasswordCache::new()),
            chain: None,
            kerberos: None,
            threat: None,
            denylist: None,
            edge_limiter: None,
            device_revocation: None,
            device_resolver: None,
            guest_allowlist: None,
            attachment_secrets: Vec::new(),
            replay: Arc::new(dpop::ReplayCache::default()),
            geo: None,
            tx_factory,
        }
    }

    /// Construct a [`PolicyGate`] directly from a long-lived [`TxFactory`],
    /// reusing its [`AppPool`], subscribed [`GroupResolver`], and pre-auth
    /// [`AdminWorkerPool`] seam.
    pub fn from_tx_factory(factory: TxFactory, keys: Arc<K>, issuer: impl Into<String>) -> Self {
        Self::with_shared_groups(
            factory.app_pool().clone(),
            factory.group_resolver().clone(),
            Some(factory),
            keys,
            issuer,
        )
    }

    /// Attach a capability-gated [`TxFactory`] (sharing its [`GroupResolver`]
    /// and private pre-auth [`AdminWorkerPool`] seam) (#546a).
    pub fn with_tx_factory(mut self, factory: TxFactory) -> Self {
        let groups = factory.group_resolver().clone();
        self.engine = Arc::new(Engine::with_group_resolver(
            self.pool.clone(),
            groups.clone(),
        ));
        self.groups = groups;
        self.tx_factory = Some(factory);
        self
    }

    pub fn tx_factory(&self) -> Option<&TxFactory> {
        self.tx_factory.as_ref()
    }

    /// Borrow the underlying long-lived `AppPool` (`setjoin_app`).
    pub fn app_pool(&self) -> &AppPool {
        &self.pool
    }

    /// Open a private `BEGIN READ ONLY` pre-authentication credential-proof
    /// transaction backed by `TxFactory`'s encapsulated `AdminWorkerPool` (#546a).
    pub async fn begin_pre_auth_read(&self) -> Result<PreAuthReadTx, StatementFailure> {
        let factory = self.tx_factory.as_ref().ok_or_else(|| StatementFailure {
            sqlstate: None,
            hint: None,
            message: "policy gate tx_factory not configured".into(),
        })?;
        factory.begin_pre_auth_read().await
    }

    /// Execute a static [`SqlScope::AuthPreScope`] pre-authentication contract
    /// through `TxFactory`'s private `AdminWorkerPool` seam (#546a).
    pub async fn run_pre_auth_read_contract(
        &self,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        let factory = self.tx_factory.as_ref().ok_or_else(|| StatementFailure {
            sqlstate: None,
            hint: None,
            message: "policy gate tx_factory not configured".into(),
        })?;
        factory.run_pre_auth_read_contract(contract, values).await
    }

    pub fn with_group_resolver(mut self, groups: Arc<GroupResolver>) -> Self {
        self.engine = Arc::new(Engine::with_group_resolver(
            self.pool.clone(),
            groups.clone(),
        ));
        self.groups = groups;
        self
    }

    pub fn with_engine(mut self, engine: Arc<Engine>) -> Self {
        self.groups = engine.group_resolver().clone();
        self.engine = engine;
        self
    }

    pub fn with_password_cache(mut self, passwords: Arc<PasswordCache>) -> Self {
        self.passwords = passwords;
        self
    }

    pub fn with_auth_chain(mut self, chain: Arc<Chain>) -> Self {
        self.chain = Some(chain);
        self
    }

    pub fn with_kerberos(mut self, validator: Arc<dyn KerberosValidator>) -> Self {
        self.kerberos = Some(validator);
        self
    }

    pub fn with_threat(mut self, threat: Arc<dyn ThreatAdapter>) -> Self {
        self.threat = Some(threat);
        self
    }

    pub fn with_denylist(mut self, denylist: Arc<dyn DenylistView>) -> Self {
        self.denylist = Some(denylist);
        self
    }

    pub fn with_edge_limiter(mut self, limiter: Arc<dyn EdgeLimiter>) -> Self {
        self.edge_limiter = Some(limiter);
        self
    }

    pub fn with_device_revocation(mut self, view: Arc<dyn DeviceRevocationView>) -> Self {
        self.device_revocation = Some(view);
        self
    }

    pub fn with_device_resolver(mut self, resolver: Arc<DeviceResolver>) -> Self {
        self.device_resolver = Some(resolver);
        self
    }

    pub fn with_guest_allowlist(mut self, allowlist: Arc<dyn GuestAllowlist>) -> Self {
        self.guest_allowlist = Some(allowlist);
        self
    }

    pub fn with_attachment_secrets(mut self, secrets: Vec<Vec<u8>>) -> Self {
        self.attachment_secrets = secrets;
        self
    }

    pub fn with_geo(mut self, geo: Arc<CountryDb>) -> Self {
        self.geo = Some(geo);
        self
    }

    pub fn group_resolver(&self) -> &Arc<GroupResolver> {
        &self.groups
    }

    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    pub fn has_threat(&self) -> bool {
        self.threat.is_some()
    }

    pub fn has_kerberos(&self) -> bool {
        self.kerberos.is_some()
    }

    pub fn password_cache(&self) -> &Arc<PasswordCache> {
        &self.passwords
    }

    /// Return whether at least one of the runtime security gate feature toggles
    /// is enabled while the feature-toggle registry is ready.
    pub async fn any_runtime_gate_flag_on(&self) -> Result<bool, GateDenial> {
        let flags = self.read_runtime_flags().await?;
        Ok(flags.registry_ready
            && (flags.conditional_access
                || flags.device_trust_enforcement
                || flags.device_lockdown
                || flags.token_binding))
    }

    /// Lightweight outer guest belt before route rate budgets (`Step 5`):
    /// validates any presented JWT access token (`Authorization: Bearer` or
    /// `access_token` cookie), ignoring absent/invalid/expired tokens, and enforces
    /// `feature.guest_accounts`, live guest status, and [`GuestAllowlist`].
    pub async fn check_optional_guest_belt(
        &self,
        headers: &HeaderMap,
        method: &str,
        path: &str,
        surface: ProtocolSurface,
    ) -> Result<(), GateDenial> {
        let Some(raw) = token::presented(headers) else {
            return Ok(());
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?
            .as_secs_f64();
        let req = GateRequest {
            surface,
            credential: GateCredential::Jwt {
                token: &raw,
                from_cookie: false,
            },
            client_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            user_agent: "",
            method,
            path,
            scheme: "https",
            allowed_origin_host: "",
            production: false,
            headers: Some(headers),
            body: Some(&[]),
            tls_active: true,
            require_tls: false,
            drive_path: false,
            required_app: None,
            now_secs: Some(now),
        };
        let verified = match self.verify_jwt_claims(&req, &raw, now).await {
            Ok(v) => v,
            Err(GateDenial::InvalidCredential | GateDenial::DeviceBoundRefused) => return Ok(()),
            Err(err) => return Err(err),
        };
        let rows = tokio::time::timeout(
            crate::precheck_timeout(),
            self.pool.run_user_read_pipelined(
                &verified_user(verified.user_id)?,
                "SELECT status, expires_at IS NOT NULL AND expires_at < now() \
                   FROM guest_account_status($1)",
                &[(&verified.user_id, Type::INT8)],
            ),
        )
        .await
        .map_err(|_| GateDenial::Unavailable("guest status timed out".into()))?
        .map_err(|e| GateDenial::Unavailable(e.message))?;

        let is_live_guest = match rows.first() {
            Some(row) => {
                let status: String = row.get(0);
                let expired: bool = row.get(1);
                if status != "active" || expired {
                    return Err(GateDenial::GuestInactive);
                }
                true
            }
            None if verified.claimed_guest => {
                if surface != ProtocolSurface::Jmap && !surface.allows_guest() {
                    return Err(GateDenial::GuestRefused);
                }
                return Err(GateDenial::GuestInactive);
            }
            None => false,
        };
        if !is_live_guest {
            return Ok(());
        }
        if !surface.allows_guest() {
            return Err(GateDenial::GuestRefused);
        }
        let flags = self.read_runtime_flags().await?;
        if !flags.registry_ready || !flags.guest_accounts {
            return Err(GateDenial::GuestNotFound);
        }
        let path_only = path.split('?').next().unwrap_or(path);
        let allowed = self
            .guest_allowlist
            .as_ref()
            .is_some_and(|a| a.allows(method, path_only));
        if !allowed {
            return Err(GateDenial::GuestNotFound);
        }
        Ok(())
    }

    /// Execute the full 9-stage zero-DB-first admission pipeline.
    pub async fn admit(&self, req: &GateRequest<'_>) -> Result<GateAdmission, GateDenial> {
        self.admit_inner(req, None).await.map_err(|(e, _)| e)
    }

    /// Execute the full 9-stage admission pipeline, also returning a [`UserPrincipal`]
    /// when `GateDenial::EntitlementDenied` occurs on DAV surfaces needing `blocked_audit`.
    pub async fn admit_with_denied_user(
        &self,
        req: &GateRequest<'_>,
        fallback_tx: Option<&TxFactory>,
    ) -> Result<GateAdmission, (GateDenial, Option<Box<UserPrincipal>>)> {
        self.admit_inner(req, fallback_tx).await
    }

    async fn admit_inner(
        &self,
        req: &GateRequest<'_>,
        denied_tx: Option<&TxFactory>,
    ) -> Result<GateAdmission, (GateDenial, Option<Box<UserPrincipal>>)> {
        // ── Stage 0: Zero-DB cheap rejection ─────────────────────────────────
        if req.require_tls && !req.tls_active {
            return Err((GateDenial::TlsRequired, None));
        }

        // Atomic auth_chain checks before any DB or ThreatGate I/O.
        match &req.credential {
            GateCredential::Password { .. } => {
                if matches!(
                    req.surface,
                    ProtocolSurface::CalDav
                        | ProtocolSurface::CardDav
                        | ProtocolSurface::DriveNativeToken
                ) && !self.chain.as_ref().is_none_or(|c| c.basic_allowed())
                {
                    return Err((GateDenial::AuthMethodDisabled("basic"), None));
                }
            }
            GateCredential::Negotiate { headers } => {
                if !req.surface.allows_negotiate() {
                    return Err((GateDenial::InvalidCredential, None));
                }
                let has_negotiate = headers
                    .get(hyper::header::AUTHORIZATION)
                    .is_some_and(|v| v.as_bytes().starts_with(b"Negotiate "));
                if !has_negotiate {
                    return Err((
                        GateDenial::MalformedSyntax("missing Negotiate header"),
                        None,
                    ));
                }
                if !self.chain.as_ref().is_some_and(|c| c.kerberos_allowed()) {
                    return Err((GateDenial::AuthMethodDisabled("kerberos"), None));
                }
                if self.kerberos.is_none() {
                    return Err((GateDenial::AuthMethodDisabled("kerberos"), None));
                }
            }
            GateCredential::Jwt { .. }
            | GateCredential::AttachmentToken(_)
            | GateCredential::AgentToken(_)
            | GateCredential::AgentOAuthJwt { .. } => {}
        }

        // CSRF / Origin check BEFORE EdgeLimiter and DB (#491 CSRF-before-over-budget).
        self.check_stage0_csrf_and_origin(req)
            .map_err(|e| (e, None))?;

        // In-memory EdgeLimiter (Stage 0).
        if req.surface.enforces_edge_limit() {
            if let Some(limiter) = &self.edge_limiter {
                let ip = req.client_ip.to_string();
                if !limiter.allow(&ip, req.surface) {
                    return Err((GateDenial::EdgeRateLimited, None));
                }
            }
        }

        // Reject Agent credentials on all 11 non-Agent surfaces and non-Agent credentials on Agent.
        match (req.surface, &req.credential) {
            (
                ProtocolSurface::Agent,
                GateCredential::AgentToken(_) | GateCredential::AgentOAuthJwt { .. },
            ) => {}
            (ProtocolSurface::Agent, _)
            | (_, GateCredential::AgentToken(_) | GateCredential::AgentOAuthJwt { .. }) => {
                return Err((GateDenial::InvalidCredential, None));
            }
            _ => {}
        }

        let now = match req.now_secs {
            Some(ts) => ts,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| (GateDenial::Unavailable(e.to_string()), None))?
                .as_secs_f64(),
        };

        // Fail closed before token lookup when ProtocolSurface::Agent is disabled.
        let (flags, verified) = if req.surface == ProtocolSurface::Agent {
            let flags = self.read_runtime_flags().await.map_err(|e| (e, None))?;
            if !flags.registry_ready || !flags.agent_access {
                return Err((GateDenial::AgentAccessDisabled, None));
            }
            let verified = self
                .verify_credential(req, now)
                .await
                .map_err(|e| (e, None))?;
            (flags, verified)
        } else {
            let verified = self
                .verify_credential(req, now)
                .await
                .map_err(|e| (e, None))?;
            let flags = self.read_runtime_flags().await.map_err(|e| (e, None))?;
            if let Some(key) = flags.protocol_denial(req.surface) {
                return Err((GateDenial::ProtocolDisabled(key), None));
            }
            (flags, verified)
        };

        // ── Stage 3: Live Guest Belt ─────────────────────────────────────────
        let is_guest = self
            .check_guest_belt(req, verified.user_id, verified.claimed_guest, &flags)
            .await
            .map_err(|e| (e, None))?;

        // ── Stage 4: Revocation & CAE ────────────────────────────────────────
        self.check_revocation_and_cae(
            verified.user_id,
            &verified.jti,
            &verified.family,
            verified.issued_at,
        )
        .await
        .map_err(|e| (e, None))?;

        // ── Stage 5: DPoP & `sif` (JWT + attachment proof surfaces) ──────────
        if matches!(
            verified.auth_kind,
            AuthKind::JwtBearer | AuthKind::AttachmentToken
        ) {
            self.check_dpop_and_sif(req, &verified.claims, verified.access_token, now, &flags)
                .map_err(|e| (e, None))?;
        }

        // ── Stage 6: Device Trust & Lockdown ─────────────────────────────────
        let device_binding = self
            .check_device_trust_and_lockdown(req, &verified, &flags)
            .await
            .map_err(|e| (e, None))?;

        // ── Stage 7: Conditional Access (shared GroupResolver + live JIT) ────
        let (limited_web, agent_approval) = self
            .check_conditional_access(req, &verified, &flags, is_guest, device_binding, now)
            .await
            .map_err(|e| (e, None))?;

        // ── Stage 8: App Entitlements & Mailbox Lifecycle ────────────────────
        let mut entitlements = BTreeSet::new();
        let mut verified = verified;
        if let Some(agent_meta) = verified.agent.as_mut() {
            let mut checked_apps = std::collections::BTreeMap::<String, bool>::new();
            let mut effective_scopes = BTreeSet::new();
            for scope in &agent_meta.scopes {
                let Some((app, _action)) = scope.split_once(':') else {
                    continue;
                };
                let allowed = if let Some(&cached) = checked_apps.get(app) {
                    cached
                } else {
                    let ok = check_app_entitlement(&self.pool, verified.user_id, app)
                        .await
                        .map_err(|e| (e, None))?;
                    checked_apps.insert(app.to_owned(), ok);
                    ok
                };
                if allowed {
                    entitlements.insert(app.to_owned());
                    effective_scopes.insert(scope.clone());
                }
            }
            if effective_scopes.is_empty() {
                return Err((GateDenial::EntitlementDenied("agent_scopes".into()), None));
            }
            agent_meta.scopes = effective_scopes;
        }
        let app_to_check = req.required_app.or_else(|| {
            // Only batch POSTs check applications per method. Other JMAP routes
            // retain the surface default. Explicit requirements always take priority.
            if req.surface == ProtocolSurface::Jmap
                && req.method == "POST"
                && matches!(req.path.split('?').next(), Some("/jmap" | "/api/jmap"))
            {
                None
            } else {
                req.surface.default_app_entitlement()
            }
        });
        if let Some(app) = app_to_check {
            let allowed = check_app_entitlement(&self.pool, verified.user_id, app)
                .await
                .map_err(|e| (e, None))?;
            if !allowed {
                let actor = ActorId::new(verified.user_id).ok();
                let audit_factory = self.tx_factory.as_ref().or(denied_tx);
                let denied_user = match (actor, audit_factory) {
                    (Some(actor), Some(factory)) => {
                        let mut meta =
                            AuditMeta::new(verified.email.clone(), req.client_ip.to_string());
                        meta.user_agent = req.user_agent.to_owned();
                        meta.auth_method = verified.auth_kind.as_ca_method().to_owned();
                        meta.auth_time = verified.auth_time;
                        factory
                            .mint_user_principal(
                                actor,
                                is_guest,
                                Generation(1),
                                verified.impersonator,
                                BTreeSet::new(),
                                meta,
                            )
                            .await
                            .ok()
                            .map(|user| {
                                user.with_agent_grant_id(
                                    verified.agent.as_ref().map(|a| a.grant_id.clone()),
                                )
                            })
                    }
                    _ => None,
                };
                return Err((
                    GateDenial::EntitlementDenied(app.to_owned()),
                    denied_user.map(Box::new),
                ));
            }
            entitlements.insert(app.to_owned());
        }

        let (primary_mailbox, mailbox_blocked) =
            if is_guest && req.surface != ProtocolSurface::WebSocket {
                (None, false)
            } else {
                let mb = lookup_primary_mailbox_lifecycle(&self.pool, verified.user_id)
                    .await
                    .map_err(|e| (e, None))?;
                match mb {
                    Some((id, true)) => (MailboxId::new(id).ok(), false),
                    Some((id, false)) => {
                        if req.surface.requires_primary_mailbox() {
                            return Err((GateDenial::MailboxBlocked, None));
                        }
                        (MailboxId::new(id).ok(), true)
                    }
                    None => {
                        if req.surface.requires_primary_mailbox() {
                            return Err((GateDenial::NoPrimaryMailbox, None));
                        }
                        (None, false)
                    }
                }
            };

        // ── Stage 9: Construct sealed GateAdmission ──────────────────────────
        let actor =
            ActorId::new(verified.user_id).map_err(|_| (GateDenial::InvalidCredential, None))?;
        let mut audit_meta = AuditMeta::new(verified.email.clone(), req.client_ip.to_string());
        audit_meta.user_agent = req.user_agent.to_owned();
        audit_meta.auth_method = verified.auth_kind.as_ca_method().to_owned();
        audit_meta.auth_time = verified.auth_time;
        let domain_scope = verified.claims.get("domain").and_then(Value::as_i64);
        let signed_admin = verified
            .claims
            .get("admin")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let permissions = verified
            .claims
            .get("perms")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let acr = verified
            .claims
            .get("acr")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let amr = verified
            .claims
            .get("amr")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        Ok(GateAdmission {
            surface: req.surface,
            auth_kind: verified.auth_kind,
            actor,
            email: verified.email,
            is_guest,
            primary_mailbox,
            mailbox_blocked,
            issued_at: verified.issued_at,
            expires_at: verified.expires_at,
            token_id: verified.jti,
            token_family: verified.family,
            device_id: verified.device_id,
            impersonator: verified.impersonator,
            limited_web,
            entitlements,
            agent: verified.agent,
            audit_meta,
            generation: Generation(1),
            domain_scope,
            signed_admin,
            permissions,
            acr,
            amr,
            agent_approval,
        })
    }

    /// Revalidate a live long-lived WebSocket / SSE session (per-frame or periodic).
    ///
    /// Periodic push connection revalidation (`300s ± 20%`).
    ///
    /// Checks token expiration, in-memory + durable revocations, device revocation,
    /// live guest status + `feature.guest_accounts` (for guests), mailbox lifecycle
    /// (for non-guests and `WebSocket` guests), and subscribed push channel entitlements.
    pub async fn revalidate_push_session(
        &self,
        admission: &GateAdmission,
        subscribed_apps: &[&str],
        now_secs: i64,
    ) -> Result<(), GateDenial> {
        self.revalidate_push_inner(admission, subscribed_apps, now_secs, true)
            .await
    }

    /// Per-frame / `ScopeAttach` push revalidation (omits token expiry checks so
    /// `[240s, 360s]` jittered periodic expiry teardown matches `lifetime-expiry`).
    pub async fn revalidate_push_frame(&self, admission: &GateAdmission) -> Result<(), GateDenial> {
        self.revalidate_push_inner(admission, &[], 0, false).await
    }

    async fn revalidate_push_inner(
        &self,
        admission: &GateAdmission,
        subscribed_apps: &[&str],
        now_secs: i64,
        check_expiry: bool,
    ) -> Result<(), GateDenial> {
        if check_expiry
            && matches!(
                admission.auth_kind,
                AuthKind::JwtBearer | AuthKind::AttachmentToken
            )
            && admission.expires_at.is_none_or(|exp| now_secs >= exp)
        {
            return Err(GateDenial::SessionRevoked);
        }
        let flags = self.read_runtime_flags().await?;
        if let Some(key) = flags.protocol_denial(admission.surface()) {
            return Err(GateDenial::ProtocolDisabled(key));
        }
        self.check_revocation_and_cae(
            admission.user_id(),
            admission.token_id(),
            admission.token_family(),
            admission.issued_at(),
        )
        .await?;
        if !admission.device_id.is_empty() {
            if let Some(view) = &self.device_revocation {
                if view.is_device_revoked(&admission.device_id).await {
                    return Err(GateDenial::DeviceRevoked);
                }
            }
        }
        if admission.is_guest {
            if !flags.registry_ready || !flags.guest_accounts {
                return Err(GateDenial::GuestNotFound);
            }
            let rows = tokio::time::timeout(
                crate::precheck_timeout(),
                self.pool.run_user_read_pipelined(
                    &verified_user(admission.user_id())?,
                    "SELECT status, expires_at IS NOT NULL AND expires_at < now() \
                       FROM guest_account_status($1)",
                    &[(&admission.user_id(), Type::INT8)],
                ),
            )
            .await
            .map_err(|_| GateDenial::Unavailable("guest status timed out".into()))?
            .map_err(|e| GateDenial::Unavailable(e.message))?;
            match rows.first() {
                Some(row) => {
                    let status: String = row.get(0);
                    let expired: bool = row.get(1);
                    if status != "active" || expired {
                        return Err(GateDenial::GuestInactive);
                    }
                }
                None => return Err(GateDenial::GuestInactive),
            }
            if admission.surface == ProtocolSurface::WebSocket {
                if let Some(mb) = admission.primary_mailbox {
                    let allowed =
                        check_mailbox_lifecycle(&self.pool, admission.user_id(), mb.get()).await?;
                    if !allowed {
                        return Err(GateDenial::MailboxBlocked);
                    }
                } else {
                    return Err(GateDenial::NoPrimaryMailbox);
                }
            }
        } else if let Some(mb) = admission.primary_mailbox {
            let allowed =
                check_mailbox_lifecycle(&self.pool, admission.user_id(), mb.get()).await?;
            if !allowed {
                return Err(GateDenial::MailboxBlocked);
            }
        } else if admission.surface.requires_primary_mailbox() {
            return Err(GateDenial::NoPrimaryMailbox);
        }
        for app in subscribed_apps {
            if !check_push_app_entitlement(&self.pool, admission.user_id(), admission.is_guest, app)
                .await?
            {
                return Err(GateDenial::EntitlementDenied((*app).to_owned()));
            }
        }
        Ok(())
    }

    fn check_stage0_csrf_and_origin(&self, req: &GateRequest<'_>) -> Result<(), GateDenial> {
        match req.surface {
            ProtocolSurface::Http | ProtocolSurface::Jmap => {
                if is_unsafe_http_method(req.method) {
                    let Some(headers) = req.headers else {
                        return Err(GateDenial::CsrfOrOriginRejected);
                    };
                    if !csrf::allows(headers, req.scheme) {
                        return Err(GateDenial::CsrfOrOriginRejected);
                    }
                }
            }
            ProtocolSurface::DriveNativeToken => {
                if is_unsafe_http_method(req.method) {
                    let Some(headers) = req.headers else {
                        return Err(GateDenial::CsrfOrOriginRejected);
                    };
                    if !csrf::allows(headers, req.scheme) {
                        return Err(GateDenial::CsrfOrOriginRejected);
                    }
                }
            }
            ProtocolSurface::WebSocket => {
                let Some(headers) = req.headers else {
                    return Err(GateDenial::CsrfOrOriginRejected);
                };
                if !ws_origin_allowed(headers, req.production, req.allowed_origin_host) {
                    return Err(GateDenial::CsrfOrOriginRejected);
                }
            }
            ProtocolSurface::Sse => {
                let from_cookie = matches!(
                    req.credential,
                    GateCredential::Jwt {
                        from_cookie: true,
                        ..
                    }
                );
                if from_cookie {
                    let Some(headers) = req.headers else {
                        return Err(GateDenial::CsrfOrOriginRejected);
                    };
                    if !ws_origin_allowed(headers, req.production, req.allowed_origin_host) {
                        return Err(GateDenial::CsrfOrOriginRejected);
                    }
                }
            }
            ProtocolSurface::Agent => {
                let Some(headers) = req.headers else {
                    return Err(GateDenial::CsrfOrOriginRejected);
                };
                if !agent_origin_allowed(headers, req.scheme) {
                    return Err(GateDenial::CsrfOrOriginRejected);
                }
            }
            ProtocolSurface::CalDav
            | ProtocolSurface::CardDav
            | ProtocolSurface::AttachmentTransfer
            | ProtocolSurface::Imap
            | ProtocolSurface::SmtpSubmission
            | ProtocolSurface::Ldap => {}
        }
        Ok(())
    }

    fn verify_attachment_token<'a>(
        &self,
        raw: &'a str,
        now: f64,
    ) -> Result<VerifiedStep<'a>, GateDenial> {
        let secret_slices: Vec<&[u8]> = self.attachment_secrets.iter().map(Vec::as_slice).collect();
        let (session, claims) = token::attachment(raw, &self.issuer, now, &secret_slices)
            .ok_or(GateDenial::InvalidCredential)?;
        let exp = claims.get("exp").and_then(Value::as_i64);
        let device_id = claims
            .get("device")
            .and_then(|d| d.get("id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(session.device_id);
        let auth_time = claims
            .get("auth_time")
            .and_then(Value::as_i64)
            .or(session.auth_time);
        Ok(VerifiedStep {
            user_id: session.user_id,
            email: session.email,
            auth_kind: AuthKind::AttachmentToken,
            claimed_guest: false,
            issued_at: session.issued_at,
            expires_at: exp,
            jti: session.jti,
            family: session.family,
            device_id,
            impersonator: None,
            auth_time,
            claims,
            access_token: Some(raw),
            device_bound_possible: true,
            agent: None,
        })
    }

    async fn verify_jwt_claims<'a>(
        &self,
        req: &GateRequest<'a>,
        token: &'a str,
        now: f64,
    ) -> Result<VerifiedStep<'a>, GateDenial> {
        let drive_allowed = req.drive_path || req.surface.allows_drive_scope();
        let claims = tokio::time::timeout(
            crate::precheck_timeout(),
            token::decoded_claims(token, &*self.keys, drive_allowed),
        )
        .await
        .map_err(|_| GateDenial::Unavailable("jwks verification timed out".into()))?
        .ok_or(GateDenial::InvalidCredential)?;

        token::claims_shape_ok(&claims).ok_or(GateDenial::InvalidCredential)?;
        let str_claim = |k: &str| claims.get(k).and_then(Value::as_str).unwrap_or("");
        if self.issuer.is_empty() || str_claim("iss") != self.issuer || str_claim("typ") != "access"
        {
            return Err(GateDenial::InvalidCredential);
        }
        let aud_ok = claims.get("aud").is_some_and(|aud| {
            aud.as_str() == Some(token::AUDIENCE)
                || aud
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(token::AUDIENCE)))
        });
        if !aud_ok {
            return Err(GateDenial::InvalidCredential);
        }
        let exp = claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or(GateDenial::InvalidCredential)?;
        if crate::numeric_date::expired(now, exp) {
            return Err(GateDenial::InvalidCredential);
        }
        if let Some(nbf_val) = claims.get("nbf").filter(|v| !v.is_null()) {
            let nbf = nbf_val.as_i64().ok_or(GateDenial::InvalidCredential)?;
            if crate::numeric_date::not_yet_valid(now, nbf) {
                return Err(GateDenial::InvalidCredential);
            }
        }
        let scope = str_claim("scp");
        let path_only = req.path.split('?').next().unwrap_or(req.path);
        let scope_ok = scope.is_empty()
            || (scope != "mail-attachment"
                && ((drive_allowed && scope == "drive")
                    || crate::go_url::mailserver_handler_path(req.method, path_only)
                        .is_some_and(|p| token::path_within_scope(&p, scope))));
        if !scope_ok {
            return Err(GateDenial::InvalidCredential);
        }
        if !req.surface.allows_device_bound_session()
            && claims.get("device").is_some_and(|v| !v.is_null())
        {
            return Err(GateDenial::DeviceBoundRefused);
        }
        let user_id = claims
            .get("uid")
            .and_then(Value::as_i64)
            .filter(|&id| id > 0)
            .ok_or(GateDenial::InvalidCredential)?;
        let impersonator = match token::actor_id_from(&claims) {
            Ok(Some(id)) => Some(ActorId::new(id).map_err(|_| GateDenial::InvalidCredential)?),
            Ok(None) => None,
            Err(_) => return Err(GateDenial::InvalidCredential),
        };
        let issued_at = match claims.get("iat").and_then(Value::as_i64) {
            Some(iat) => iat,
            None if req.surface == ProtocolSurface::DriveNativeToken => SENTINEL_NON_JWT_IAT,
            None => return Err(GateDenial::InvalidCredential),
        };
        let email = str_claim("email").to_owned();
        let jti = str_claim("jti").to_owned();
        let family = str_claim("fam").to_owned();
        let device_id = claims
            .get("device")
            .and_then(|d| d.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let claimed_guest = str_claim("acct") == "guest";
        let auth_time = claims.get("auth_time").and_then(Value::as_i64);
        Ok(VerifiedStep {
            user_id,
            email,
            auth_kind: AuthKind::JwtBearer,
            claimed_guest,
            issued_at,
            expires_at: Some(exp),
            jti,
            family,
            device_id,
            impersonator,
            auth_time,
            claims: Value::Object(claims),
            access_token: Some(token),
            device_bound_possible: true,
            agent: None,
        })
    }

    async fn verify_credential<'a>(
        &self,
        req: &GateRequest<'a>,
        now: f64,
    ) -> Result<VerifiedStep<'a>, GateDenial> {
        match &req.credential {
            GateCredential::Jwt { token, from_cookie } => {
                if token.starts_with("sja_") {
                    return Err(GateDenial::InvalidCredential);
                }
                // WebSocket accepts cookie access_token ONLY (never Bearer header).
                if req.surface == ProtocolSurface::WebSocket && !*from_cookie {
                    return Err(GateDenial::InvalidCredential);
                }
                match self.verify_jwt_claims(req, token, now).await {
                    Ok(step) => Ok(step),
                    Err(GateDenial::InvalidCredential)
                        if req.surface == ProtocolSurface::AttachmentTransfer
                            && is_attachment_transfer_path(req.method, req.path) =>
                    {
                        self.verify_attachment_token(token, now)
                    }
                    Err(err) => Err(err),
                }
            }

            GateCredential::AttachmentToken(raw) => {
                if req.surface != ProtocolSurface::AttachmentTransfer
                    || !is_attachment_transfer_path(req.method, req.path)
                {
                    return Err(GateDenial::InvalidCredential);
                }
                self.verify_attachment_token(raw, now)
            }

            GateCredential::Password { email, secret } => {
                let policy = req
                    .surface
                    .basic_policy()
                    .ok_or(GateDenial::InvalidCredential)?;
                let mut meta = GateThreatMeta {
                    source_ip: req.client_ip.to_string(),
                    username: (*email).to_owned(),
                    protocol: req.surface.protocol_name().to_owned(),
                    user_agent: req.user_agent.to_owned(),
                    ..Default::default()
                };
                if let Some(threat) = &self.threat {
                    let (action, delay) = threat.intercept(&meta).await;
                    match action {
                        GateThreatAction::Reject | GateThreatAction::Tarpitted => {
                            return Err(GateDenial::ThreatRejected { delay });
                        }
                        GateThreatAction::RateLimited => {
                            return Err(GateDenial::ThreatRateLimited);
                        }
                        GateThreatAction::Allow => {}
                    }
                }
                let pre_auth = self
                    .tx_factory
                    .as_ref()
                    .and_then(TxFactory::admin_worker_pool);
                let verdict = basic::verify_with_pools(
                    pre_auth,
                    &self.pool,
                    &self.passwords,
                    email,
                    secret,
                    policy,
                )
                .await;
                let (auth_kind, verified) = match verdict {
                    Verdict::AppPassword(u) => {
                        meta.app_password = true;
                        (AuthKind::AppPassword, u)
                    }
                    Verdict::AccountPassword(u) => (AuthKind::AccountPassword, u),
                    Verdict::Refused => {
                        if let Some(threat) = &self.threat {
                            threat.record_result(&meta, false, 0).await;
                        }
                        return Err(GateDenial::InvalidCredential);
                    }
                };
                if let Some(threat) = &self.threat {
                    threat.record_result(&meta, true, verified.user_id).await;
                    if req.headers.is_none() {
                        meta.user_id = verified.user_id;
                        meta.device_bound = false;
                        let (post_action, reason) = threat.evaluate_post_auth(&mut meta).await;
                        if post_action == GateThreatAction::Reject {
                            return Err(GateDenial::PolicyBlocked {
                                reason,
                                remediation: String::new(),
                                terms_id: 0,
                                correlation_id: None,
                            });
                        }
                    }
                }
                Ok(VerifiedStep {
                    user_id: verified.user_id,
                    email: verified.email,
                    auth_kind,
                    claimed_guest: false,
                    issued_at: SENTINEL_NON_JWT_IAT,
                    expires_at: None,
                    jti: String::new(),
                    family: String::new(),
                    device_id: String::new(),
                    impersonator: None,
                    auth_time: None,
                    claims: Proof::basic(verified.user_id).claims().clone(),
                    access_token: None,
                    device_bound_possible: req.headers.is_some(),
                    agent: None,
                })
            }

            GateCredential::Negotiate { headers } => {
                // Two-phase ThreatGate for Kerberos Negotiate (no double rate-limit burn):
                // Phase 1: IP-only intercept -> SPNEGO verify -> principal lookup
                // Phase 2: targeted account lockout check (`check_account_lockout`)
                if !req.surface.allows_negotiate() {
                    return Err(GateDenial::InvalidCredential);
                }
                let validator = self
                    .kerberos
                    .as_ref()
                    .ok_or(GateDenial::AuthMethodDisabled("kerberos"))?;
                let client_ip = req.client_ip.to_string();
                let proto = req.surface.protocol_name().to_owned();
                let ip_meta = GateThreatMeta {
                    source_ip: client_ip.clone(),
                    username: String::new(),
                    protocol: proto.clone(),
                    user_agent: req.user_agent.to_owned(),
                    ..Default::default()
                };
                if let Some(threat) = &self.threat {
                    let (action, delay) = threat.intercept(&ip_meta).await;
                    match action {
                        GateThreatAction::Reject | GateThreatAction::Tarpitted => {
                            return Err(GateDenial::ThreatRejected { delay });
                        }
                        GateThreatAction::RateLimited => {
                            return Err(GateDenial::ThreatRateLimited);
                        }
                        GateThreatAction::Allow => {}
                    }
                }
                let token = match kerberos::parse_negotiate_token(headers) {
                    Ok(t) => t,
                    Err(_) => {
                        kerberos::record_kerberos_event(
                            &self.pool,
                            None,
                            "login_failed",
                            None,
                            Some(&client_ip),
                            Some(r#"{"reason":"spnego_validation_failed"}"#),
                        )
                        .await;
                        if let Some(threat) = &self.threat {
                            threat.record_ip_failure(&ip_meta).await;
                        }
                        return Err(GateDenial::SpnegoFailed);
                    }
                };
                let principal = match validator.validate_spnego(&token).await {
                    Ok(p) => p,
                    Err(_) => {
                        kerberos::record_kerberos_event(
                            &self.pool,
                            None,
                            "login_failed",
                            None,
                            Some(&client_ip),
                            Some(r#"{"reason":"spnego_validation_failed"}"#),
                        )
                        .await;
                        if let Some(threat) = &self.threat {
                            threat.record_ip_failure(&ip_meta).await;
                        }
                        return Err(GateDenial::SpnegoFailed);
                    }
                };
                let pre_auth = self
                    .tx_factory
                    .as_ref()
                    .and_then(TxFactory::admin_worker_pool);
                let (user, totp_required) =
                    match kerberos::lookup_principal_with_pools(pre_auth, &self.pool, &principal)
                        .await
                    {
                        PrincipalLookup::Found(u) => (u, false),
                        PrincipalLookup::TotpRequired(u) => (u, true),
                        PrincipalLookup::Guest(u) => {
                            kerberos::record_kerberos_event(
                                &self.pool,
                                Some(u.user_id),
                                "login_failed",
                                Some(&u.email),
                                Some(&client_ip),
                                Some(r#"{"reason":"guest_refused"}"#),
                            )
                            .await;
                            if let Some(threat) = &self.threat {
                                let guest_meta = GateThreatMeta {
                                    source_ip: client_ip,
                                    username: u.email,
                                    protocol: proto.clone(),
                                    user_agent: req.user_agent.to_owned(),
                                    ..Default::default()
                                };
                                threat.record_result(&guest_meta, false, 0).await;
                            }
                            return Err(GateDenial::GuestRefused);
                        }
                        PrincipalLookup::NotFound => {
                            kerberos::record_kerberos_event(
                                &self.pool,
                                None,
                                "login_failed",
                                None,
                                Some(&client_ip),
                                Some(r#"{"reason":"user_not_found"}"#),
                            )
                            .await;
                            if let Some(threat) = &self.threat {
                                let principal_meta = GateThreatMeta {
                                    source_ip: client_ip,
                                    username: principal,
                                    protocol: proto.clone(),
                                    user_agent: req.user_agent.to_owned(),
                                    ..Default::default()
                                };
                                threat.record_result(&principal_meta, false, 0).await;
                            }
                            return Err(GateDenial::InvalidCredential);
                        }
                        PrincipalLookup::Unavailable => {
                            return Err(GateDenial::Unavailable(
                                "kerberos principal lookup unavailable".into(),
                            ));
                        }
                    };
                // Phase 2: targeted account lockout check without double rate-limit burn.
                let user_meta = GateThreatMeta {
                    source_ip: client_ip.clone(),
                    username: user.email.clone(),
                    protocol: proto,
                    user_agent: req.user_agent.to_owned(),
                    ..Default::default()
                };
                if let Some(threat) = &self.threat {
                    let (lock_action, lock_delay) = threat.check_account_lockout(&user_meta).await;
                    if lock_action != GateThreatAction::Allow {
                        return Err(GateDenial::ThreatRejected { delay: lock_delay });
                    }
                }
                kerberos::record_kerberos_event(
                    &self.pool,
                    Some(user.user_id),
                    "login",
                    Some(&user.email),
                    Some(&client_ip),
                    None,
                )
                .await;
                if totp_required {
                    return Err(GateDenial::TotpRefused);
                }
                if let Some(threat) = &self.threat {
                    threat.record_result(&user_meta, true, user.user_id).await;
                }
                Ok(VerifiedStep {
                    user_id: user.user_id,
                    email: user.email,
                    auth_kind: AuthKind::Kerberos,
                    claimed_guest: false,
                    issued_at: SENTINEL_NON_JWT_IAT,
                    expires_at: None,
                    jti: String::new(),
                    family: String::new(),
                    device_id: String::new(),
                    impersonator: None,
                    auth_time: None,
                    claims: Proof::kerberos(user.user_id).claims().clone(),
                    access_token: None,
                    device_bound_possible: req.headers.is_some(),
                    agent: None,
                })
            }

            GateCredential::AgentToken(raw) => self.verify_agent_token(raw, now).await,

            GateCredential::AgentOAuthJwt {
                token,
                expected_resource,
            } => {
                self.verify_agent_oauth_jwt(token, expected_resource, now)
                    .await
            }
        }
    }

    async fn verify_agent_token<'a>(
        &self,
        raw: &'a str,
        now: f64,
    ) -> Result<VerifiedStep<'a>, GateDenial> {
        if !raw.starts_with("sja_")
            || raw.len() < 12
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(GateDenial::InvalidCredential);
        }
        let token_hash = sha256_hex(raw.as_bytes());
        const SQL: &str = "\
            SELECT ag.id::text, ag.user_id, u.email, u.enabled, \
                   ag.client_id, ag.token_kind, ag.scopes, ag.allow_delegated_mailboxes, \
                   EXTRACT(EPOCH FROM ag.created_at)::bigint, \
                   EXTRACT(EPOCH FROM ag.expires_at)::float8, \
                   EXTRACT(EPOCH FROM ag.last_used_at)::float8, \
                   ag.revoked_at IS NOT NULL, \
                   p.max_scopes, \
                   p.grant_idle_ttl_seconds \
              FROM public.agent_grants ag \
              JOIN public.users u ON u.id = ag.user_id \
              CROSS JOIN public.agent_org_policies p \
             WHERE p.id = 1 \
               AND ag.token_hash = $1";
        let rows = self
            .run_agent_grant_query(SQL, &[(&token_hash, Type::TEXT)])
            .await?;
        let Some(row) = rows.first() else {
            return Err(GateDenial::InvalidCredential);
        };
        let grant_id: String = row
            .try_get(0)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let created_at: i64 = row
            .try_get(8)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let expires_at: f64 = row
            .try_get(9)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        self.evaluate_agent_grant_row(
            row,
            now,
            None,
            None,
            AuthKind::AgentToken,
            format!("agent:{grant_id}"),
            created_at,
            Some(expires_at as i64),
        )
    }

    async fn verify_agent_oauth_jwt<'a>(
        &self,
        token: &'a str,
        expected_resource: &'a str,
        now: f64,
    ) -> Result<VerifiedStep<'a>, GateDenial> {
        if token.starts_with("sja_") || expected_resource.is_empty() {
            return Err(GateDenial::InvalidCredential);
        }
        let claims = tokio::time::timeout(
            crate::precheck_timeout(),
            token::decoded_ec_claims(token, &*self.keys),
        )
        .await
        .map_err(|_| GateDenial::Unavailable("jwks verification timed out".into()))?
        .ok_or(GateDenial::InvalidCredential)?;

        let str_claim = |k: &str| claims.get(k).and_then(Value::as_str).unwrap_or("");
        if self.issuer.is_empty()
            || str_claim("iss") != self.issuer
            || str_claim("typ") != "agent_access"
        {
            return Err(GateDenial::InvalidCredential);
        }

        let aud_ok = claims.get("aud").is_some_and(|aud| {
            aud.as_str() == Some(expected_resource)
                || aud.as_array().is_some_and(|a| {
                    a.iter().all(Value::is_string)
                        && a.iter().any(|v| v.as_str() == Some(expected_resource))
                })
        });
        if !aud_ok {
            return Err(GateDenial::InvalidCredential);
        }

        let exp = claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or(GateDenial::InvalidCredential)?;
        let iat = claims
            .get("iat")
            .and_then(Value::as_i64)
            .ok_or(GateDenial::InvalidCredential)?;
        if !matches!(exp.checked_sub(iat), Some(1..=900)) || crate::numeric_date::expired(now, exp)
        {
            return Err(GateDenial::InvalidCredential);
        }
        if let Some(nbf_val) = claims.get("nbf").filter(|v| !v.is_null()) {
            let nbf = nbf_val.as_i64().ok_or(GateDenial::InvalidCredential)?;
            if crate::numeric_date::not_yet_valid(now, nbf) {
                return Err(GateDenial::InvalidCredential);
            }
        }

        let jti = str_claim("jti");
        if jti.is_empty() {
            return Err(GateDenial::InvalidCredential);
        }
        let sub_id = str_claim("sub")
            .parse::<i64>()
            .ok()
            .filter(|&id| id > 0)
            .ok_or(GateDenial::InvalidCredential)?;
        if let Some(uid_val) = claims.get("uid").filter(|v| !v.is_null()) {
            let uid = uid_val.as_i64().ok_or(GateDenial::InvalidCredential)?;
            if uid != sub_id {
                return Err(GateDenial::InvalidCredential);
            }
        }

        let act = claims
            .get("act")
            .and_then(Value::as_object)
            .ok_or(GateDenial::InvalidCredential)?;
        let act_grant_id = act.get("grant_id").and_then(Value::as_str).unwrap_or("");
        let act_client_id = act.get("client_id").and_then(Value::as_str).unwrap_or("");
        if !is_uuid_syntax(act_grant_id) || act_client_id.is_empty() {
            return Err(GateDenial::InvalidCredential);
        }

        // RFC 6749 §3.3 separates nonempty scope tokens with a single ASCII space.
        let token_scopes: Vec<&str> = str_claim("scope").split(' ').collect();
        if token_scopes.iter().any(|scope| {
            scope.is_empty()
                || !scope
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
        }) {
            return Err(GateDenial::InvalidCredential);
        }

        const SQL: &str = "\
            SELECT ag.id::text, ag.user_id, u.email, u.enabled, \
                   ag.client_id, ag.token_kind, ag.scopes, ag.allow_delegated_mailboxes, \
                   EXTRACT(EPOCH FROM ag.created_at)::bigint, \
                   EXTRACT(EPOCH FROM ag.expires_at)::float8, \
                   EXTRACT(EPOCH FROM ag.last_used_at)::float8, \
                   ag.revoked_at IS NOT NULL, \
                   p.max_scopes, \
                   p.grant_idle_ttl_seconds \
              FROM public.agent_grants ag \
              JOIN public.users u ON u.id = ag.user_id \
              CROSS JOIN public.agent_org_policies p \
             WHERE p.id = 1 \
               AND ag.id = $1::text::uuid \
               AND ag.user_id = $2 \
               AND ag.token_kind = 'oauth_client'";
        let rows = self
            .run_agent_grant_query(SQL, &[(&act_grant_id, Type::TEXT), (&sub_id, Type::INT8)])
            .await?;
        let Some(row) = rows.first() else {
            return Err(GateDenial::InvalidCredential);
        };
        self.evaluate_agent_grant_row(
            row,
            now,
            Some(act_client_id),
            Some(&token_scopes),
            AuthKind::AgentOAuthJwt,
            jti.to_owned(),
            iat,
            Some(exp),
        )
    }

    async fn run_agent_grant_query(
        &self,
        sql: &'static str,
        params: &[(&(dyn ToSql + Sync), Type)],
    ) -> Result<Vec<Row>, GateDenial> {
        let pre_auth = self
            .tx_factory
            .as_ref()
            .and_then(TxFactory::admin_worker_pool);
        tokio::time::timeout(crate::precheck_timeout(), async {
            match pre_auth {
                Some(pool) => pool.run_pre_auth_read_pipelined(sql, params).await,
                None => Err(StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "pre-authentication pool unavailable".into(),
                }),
            }
        })
        .await
        .map_err(|_| GateDenial::Unavailable("agent grant lookup timed out".into()))?
        .map_err(|e| GateDenial::Unavailable(e.message))
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_agent_grant_row<'a>(
        &self,
        row: &Row,
        now: f64,
        expected_client_id: Option<&str>,
        token_scopes: Option<&[&str]>,
        auth_kind: AuthKind,
        jti: String,
        issued_at: i64,
        expires_at_claim: Option<i64>,
    ) -> Result<VerifiedStep<'a>, GateDenial> {
        let grant_id: String = row
            .try_get(0)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let user_id: i64 = row
            .try_get(1)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let email: String = row
            .try_get(2)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let user_enabled: bool = row
            .try_get(3)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let client_id: String = row
            .try_get(4)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let token_kind: String = row
            .try_get(5)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let grant_scopes: Vec<String> = row
            .try_get(6)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let allow_delegated_mailboxes: bool = row
            .try_get(7)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let created_at: i64 = row
            .try_get(8)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let expires_at: f64 = row
            .try_get(9)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let last_used_at: f64 = row
            .try_get(10)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let revoked: bool = row
            .try_get(11)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let org_max_scopes: Vec<String> = row
            .try_get(12)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let idle_ttl_secs: i32 = row
            .try_get(13)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;

        if !user_enabled {
            return Err(GateDenial::InvalidCredential);
        }
        if expected_client_id.is_some_and(|cid| cid != client_id) {
            return Err(GateDenial::InvalidCredential);
        }
        if revoked {
            return Err(GateDenial::SessionRevoked);
        }
        if now >= expires_at || (now - last_used_at) >= f64::from(idle_ttl_secs) {
            return Err(GateDenial::InvalidCredential);
        }

        let org_set: BTreeSet<&str> = org_max_scopes.iter().map(String::as_str).collect();
        let token_set: Option<BTreeSet<&str>> = token_scopes.map(|ts| ts.iter().copied().collect());
        let candidate_scopes: BTreeSet<String> = grant_scopes
            .into_iter()
            .filter(|s| {
                org_set.contains(s.as_str())
                    && token_set.as_ref().is_none_or(|ts| ts.contains(s.as_str()))
            })
            .collect();
        if candidate_scopes.is_empty() {
            return Err(GateDenial::EntitlementDenied("agent_scopes".into()));
        }

        Ok(VerifiedStep {
            user_id,
            email,
            auth_kind,
            claimed_guest: false,
            issued_at,
            expires_at: expires_at_claim.or(Some(expires_at as i64)),
            jti,
            family: String::new(),
            device_id: String::new(),
            impersonator: None,
            auth_time: Some(created_at),
            claims: Proof::basic(user_id).claims().clone(),
            access_token: None,
            device_bound_possible: false,
            agent: Some(AgentAdmissionMeta {
                grant_id,
                client_id,
                token_kind,
                scopes: candidate_scopes,
                allow_delegated_mailboxes,
            }),
        })
    }

    /// Check live `feature.agent_access` runtime flag state.
    pub async fn agent_access_enabled(&self) -> Result<bool, GateDenial> {
        Ok(self.read_runtime_flags().await?.agent_access)
    }

    /// Re-evaluate live `PolicyGate` + `AgentGrant` + `AgentOrgPolicy` posture
    /// (plus live user app entitlement when `required_app` or scope prefix is known)
    /// at human confirmation approval time (`POST /api/v1/agent/confirm/{actionId}`).
    pub async fn revalidate_agent_grant(
        &self,
        actor_user_id: i64,
        grant_id: &str,
        required_scope: &str,
        required_app: Option<&str>,
    ) -> Result<AgentAdmissionMeta, GateDenial> {
        let flags = self.read_runtime_flags().await?;
        if !flags.registry_ready || !flags.agent_access {
            return Err(GateDenial::AgentAccessDisabled);
        }
        if !is_uuid_syntax(grant_id) {
            return Err(GateDenial::InvalidCredential);
        }
        const SQL: &str = "\
            SELECT ag.id::text, ag.user_id, u.email, \
                   (u.enabled AND NOT public.is_guest_account(u.id)) AS user_eligible, \
                   ag.client_id, ag.token_kind, ag.scopes, ag.allow_delegated_mailboxes, \
                   EXTRACT(EPOCH FROM ag.created_at)::bigint, \
                   EXTRACT(EPOCH FROM ag.expires_at)::float8, \
                   EXTRACT(EPOCH FROM ag.last_used_at)::float8, \
                   ag.revoked_at IS NOT NULL, \
                   p.max_scopes, \
                   p.grant_idle_ttl_seconds \
              FROM public.agent_grants ag \
              JOIN public.users u ON u.id = ag.user_id \
              CROSS JOIN public.agent_org_policies p \
             WHERE p.id = 1 \
               AND ag.id = $1::text::uuid \
               AND ag.user_id = $2";
        let rows = self
            .run_agent_grant_query(
                SQL,
                &[(&grant_id, Type::TEXT), (&actor_user_id, Type::INT8)],
            )
            .await?;
        let Some(row) = rows.first() else {
            return Err(GateDenial::SessionRevoked);
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let created_at: i64 = row
            .try_get(8)
            .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
        let step = self.evaluate_agent_grant_row(
            row,
            now,
            None,
            None,
            AuthKind::JwtBearer,
            format!("confirm:{grant_id}"),
            created_at,
            None,
        )?;
        let Some(agent) = step.agent else {
            return Err(GateDenial::SessionRevoked);
        };
        if !agent.scopes.contains(required_scope) {
            return Err(GateDenial::EntitlementDenied(required_scope.to_owned()));
        }
        if let Some(app) = required_app.or_else(|| required_scope.split_once(':').map(|(a, _)| a)) {
            if !check_app_entitlement(&self.pool, actor_user_id, app).await? {
                return Err(GateDenial::EntitlementDenied(app.to_owned()));
            }
        }
        Ok(agent)
    }

    async fn read_runtime_flags(&self) -> Result<RuntimeFlags, GateDenial> {
        let keys: Vec<String> = [
            "feature.conditional_access",
            "feature.device_trust_enforcement",
            "feature.device_lockdown",
            "feature.token_binding",
            "feature.guest_accounts",
            "feature.agent_access",
            "feature.imap",
            "feature.smtp_submission",
            "feature.ldap_gal",
            "feature.caldav",
            "feature.carddav",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let rows = tokio::time::timeout(
            crate::precheck_timeout(),
            self.pool.run_public_read_pipelined(
                "SELECT s.mode::text, ft.key, ft.enabled \
                   FROM feature_toggle_registry_state s \
                   LEFT JOIN feature_toggles ft ON ft.key = ANY($1::text[]) \
                  WHERE s.singleton",
                &[(&keys, Type::TEXT_ARRAY)],
            ),
        )
        .await
        .map_err(|_| GateDenial::Unavailable("runtime flags timed out".into()))?
        .map_err(|e| GateDenial::Unavailable(e.message))?;

        let registry_ready = rows.first().is_some_and(|r| {
            matches!(
                r.get::<_, Option<String>>(0).as_deref(),
                Some("observe" | "enforce")
            )
        });
        let on = |k: &str| {
            rows.iter().any(|r| {
                r.get::<_, Option<String>>(1).as_deref() == Some(k)
                    && r.get::<_, Option<bool>>(2) == Some(true)
            })
        };
        Ok(RuntimeFlags {
            conditional_access: on("feature.conditional_access"),
            device_trust_enforcement: on("feature.device_trust_enforcement"),
            device_lockdown: on("feature.device_lockdown"),
            token_binding: on("feature.token_binding"),
            guest_accounts: on("feature.guest_accounts"),
            agent_access: on("feature.agent_access"),
            imap: on("feature.imap"),
            smtp_submission: on("feature.smtp_submission"),
            ldap_gal: on("feature.ldap_gal"),
            caldav: on("feature.caldav"),
            carddav: on("feature.carddav"),
            registry_ready,
        })
    }

    async fn check_guest_belt(
        &self,
        req: &GateRequest<'_>,
        user_id: i64,
        claimed_guest: bool,
        flags: &RuntimeFlags,
    ) -> Result<bool, GateDenial> {
        let rows = tokio::time::timeout(
            crate::precheck_timeout(),
            self.pool.run_user_read_pipelined(
                &verified_user(user_id)?,
                "SELECT status, expires_at IS NOT NULL AND expires_at < now() \
                   FROM guest_account_status($1)",
                &[(&user_id, Type::INT8)],
            ),
        )
        .await
        .map_err(|_| GateDenial::Unavailable("guest status timed out".into()))?
        .map_err(|e| GateDenial::Unavailable(e.message))?;

        let is_live_guest = match rows.first() {
            Some(row) => {
                let status: String = row.get(0);
                let expired: bool = row.get(1);
                if status != "active" || expired {
                    return Err(GateDenial::GuestInactive);
                }
                true
            }
            None if claimed_guest => {
                if req.surface != ProtocolSurface::Jmap && !req.surface.allows_guest() {
                    return Err(GateDenial::GuestRefused);
                }
                return Err(GateDenial::GuestInactive);
            }
            None => false,
        };

        if !is_live_guest {
            return Ok(false);
        }
        if !req.surface.allows_guest() {
            return Err(GateDenial::GuestRefused);
        }
        if !flags.registry_ready || !flags.guest_accounts {
            return Err(GateDenial::GuestNotFound);
        }
        if req.surface == ProtocolSurface::Http {
            let path_only = req.path.split('?').next().unwrap_or(req.path);
            let allowed = self
                .guest_allowlist
                .as_ref()
                .is_some_and(|a| a.allows(req.method, path_only));
            if !allowed {
                return Err(GateDenial::GuestNotFound);
            }
        }
        Ok(true)
    }

    async fn check_revocation_and_cae(
        &self,
        user_id: i64,
        jti: &str,
        family: &str,
        issued_at: i64,
    ) -> Result<(), GateDenial> {
        if let Some(denylist) = &self.denylist {
            if denylist.is_revoked(user_id, jti, family, issued_at) {
                return Err(GateDenial::SessionRevoked);
            }
        }
        let actor = setjoin_contracts::ids::ActorId::new(user_id)
            .map_err(|_| GateDenial::Unavailable("invalid user id".into()))?;
        let user = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
        let iat_f64 = issued_at as f64;
        let durable = tokio::time::timeout(
            crate::precheck_timeout(),
            self.pool.run_user_read_pipelined(
                &user,
                "SELECT EXISTS(SELECT 1 FROM session_revocations \
                  WHERE user_id = $1 AND expires_at > now() \
                    AND ((scope = 'all' AND not_before >= to_timestamp($2::float8)) \
                      OR (scope = 'jti' AND $3 <> '' AND jti = $3) \
                      OR (scope = 'family' AND $4 <> '' AND family_id = $4)))",
                &[
                    (&user_id, Type::INT8),
                    (&iat_f64, Type::FLOAT8),
                    (&jti, Type::TEXT),
                    (&family, Type::TEXT),
                ],
            ),
        )
        .await;
        let revoked = match durable {
            Ok(Ok(rows)) => rows.first().and_then(|r| r.try_get::<_, bool>(0).ok()),
            _ => None,
        };
        if revoked == Some(true) {
            return Err(GateDenial::SessionRevoked);
        }
        if self.denylist.as_ref().is_none_or(|d| !d.loaded()) {
            return Err(GateDenial::DenylistUnavailable);
        }
        if revoked.is_none() {
            return Err(GateDenial::Unavailable(
                "durable session_revocations lookup failed".into(),
            ));
        }
        Ok(())
    }

    fn check_dpop_and_sif(
        &self,
        req: &GateRequest<'_>,
        claims: &Value,
        access_token: Option<&str>,
        now: f64,
        flags: &RuntimeFlags,
    ) -> Result<(), GateDenial> {
        if flags.token_binding {
            let jkt = text(&claims["cnf"], "jkt");
            if !jkt.is_empty() {
                let host = req
                    .headers
                    .and_then(|h| h.get("host"))
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let path_only = req.path.split('?').next().unwrap_or(req.path);
                let uri = format!("https://{host}{path_only}");
                let signed = req
                    .headers
                    .and_then(|h| h.get("dpop"))
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !dpop::verify(
                    signed,
                    req.method,
                    &uri,
                    jkt,
                    now,
                    &self.replay,
                    access_token.unwrap_or(""),
                ) {
                    return Err(GateDenial::TokenBindingFailed);
                }
            }
        }
        if let Some(sif) = claims["sif"].as_i64() {
            let anchor = claims["auth_time"]
                .as_i64()
                .or_else(|| claims["iat"].as_i64());
            if anchor.is_none_or(|anchor| {
                now - anchor as f64 > sif.wrapping_mul(1_000_000_000) as f64 / 1e9
            }) {
                return Err(GateDenial::SignInFrequencyExpired);
            }
        }
        Ok(())
    }

    async fn resolve_device_binding_for_request(
        &self,
        req: &GateRequest<'_>,
        verified: &VerifiedStep<'_>,
    ) -> crate::device::Binding {
        if !verified.device_bound_possible {
            return Default::default();
        }
        let (Some(resolver), Some(headers), Some(body)) =
            (&self.device_resolver, req.headers, req.body)
        else {
            return Default::default();
        };
        if !has_all_device_proof_headers(headers) {
            return Default::default();
        }
        // Sign the full external path_and_query WITHOUT stripping `/api` (#281 item 7).
        resolver
            .resolve_for_user(
                verified.user_id,
                DeviceRequest {
                    headers,
                    method: req.method,
                    uri: req.path,
                    body,
                },
            )
            .await
    }

    async fn check_device_trust_and_lockdown(
        &self,
        req: &GateRequest<'_>,
        verified: &VerifiedStep<'_>,
        flags: &RuntimeFlags,
    ) -> Result<Option<crate::device::Binding>, GateDenial> {
        if flags.device_trust_enforcement
            && !matches!(
                verified.auth_kind,
                AuthKind::AgentToken | AuthKind::AgentOAuthJwt
            )
        {
            check_device_claim(&verified.claims)?;
            if req.surface != ProtocolSurface::WebSocket && !verified.device_id.is_empty() {
                if let Some(view) = &self.device_revocation {
                    if view
                        .is_device_revoked_when_enabled(&verified.device_id)
                        .await
                    {
                        return Err(GateDenial::DeviceRevoked);
                    }
                }
            }
        }
        let mut device_binding: Option<crate::device::Binding> = None;
        if flags.conditional_access && flags.device_lockdown {
            let bg = store::break_glass(&self.pool)
                .await
                .map_err(|e| GateDenial::Unavailable(e.message))?;
            if !bg.is_empty() && !bg.contains(&verified.user_id) {
                let binding = self.resolve_device_binding_for_request(req, verified).await;
                let approved = binding.bound && binding.enroll_state == "approved";
                device_binding = Some(binding);
                if !approved {
                    return Err(GateDenial::DeviceLockdown);
                }
            }
        }
        Ok(device_binding)
    }

    async fn check_conditional_access(
        &self,
        req: &GateRequest<'_>,
        verified: &VerifiedStep<'_>,
        flags: &RuntimeFlags,
        is_guest: bool,
        device_binding: Option<crate::device::Binding>,
        now: f64,
    ) -> Result<(bool, Option<Arc<AgentApproval>>), GateDenial> {
        let action = agent_approval::confirmation_id(req, verified.auth_kind, is_guest);
        let Some(mut subject) =
            conditional_access_subject(flags, verified.user_id, is_guest, action.is_some())
        else {
            return Ok((false, None));
        };
        let auth_method = {
            let m = text(&verified.claims, "auth_method");
            if m.is_empty() {
                verified.auth_kind.as_ca_method().to_owned()
            } else {
                m.to_owned()
            }
        };
        let binding = match device_binding {
            Some(b) => b,
            None => self.resolve_device_binding_for_request(req, verified).await,
        };
        let mut country = self
            .geo
            .as_ref()
            .map_or_else(String::new, |geo| geo.country(req.client_ip));
        if action.is_some() {
            country.make_ascii_uppercase();
            subject.client_type = crate::policy::http_client_type(req.user_agent).into();
            subject.completed_factors = Some(
                agent_approval::completed_factors(verified.claims.get("amr"))
                    .ok_or(GateDenial::InvalidCredential)?,
            );
        }
        let ctx = PolicyContext {
            source_ip: req.client_ip.to_string(),
            protocol: req.surface.protocol_name().to_owned(),
            auth_method,
            current_acr: text(&verified.claims, "acr").to_owned(),
            user_agent: req.user_agent.to_owned(),
            device_fp: fingerprint(req.user_agent, req.client_ip),
            country,
            risk_level: text(&verified.claims["risk"], "level").to_owned(),
            request_time: Some(now as i64),
            device_bound: binding.bound,
            enroll_state: binding.enroll_state,
            ..subject
        };
        let approval = action.map(|action_id| {
            Arc::new(AgentApproval {
                action_id: action_id.to_owned(),
                request: ctx.clone(),
                proven_device: binding.bound.then_some(binding.device_id),
                device_trust_checked: flags.device_trust_enforcement
                    && self.device_revocation.is_some()
                    && !verified.device_id.is_empty(),
            })
        });
        if !flags.conditional_access {
            return Ok((false, approval));
        }
        let result = self.engine.evaluate(ctx).await;
        match result.decision.as_str() {
            "block" => {
                if result.remediation == "terms" && result.terms_id != 0 {
                    let user_scope = verified_user(verified.user_id)?;
                    let rows = tokio::time::timeout(
                        crate::precheck_timeout(),
                        self.pool.run_user_read_pipelined(
                            &user_scope,
                            "SELECT EXISTS(SELECT 1 FROM terms_of_use t \
                               LEFT JOIN terms_of_use_acceptance a \
                                 ON a.tou_id = t.id AND a.user_id = $1 AND a.version = t.version \
                               WHERE t.id = $2 AND t.enabled AND a.user_id IS NULL)",
                            &[
                                (&verified.user_id, Type::INT8),
                                (&result.terms_id, Type::INT8),
                            ],
                        ),
                    )
                    .await
                    .map_err(|_| GateDenial::Unavailable("terms_of_use lookup timed out".into()))?
                    .map_err(|e| GateDenial::Unavailable(e.message))?;
                    if rows.first().is_some_and(|r| !r.get::<_, bool>(0)) {
                        return Ok((result.limited_web, approval));
                    }
                }
                Err(GateDenial::PolicyBlocked {
                    reason: result.reason,
                    remediation: result.remediation,
                    terms_id: result.terms_id,
                    correlation_id: result.correlation_id,
                })
            }
            "step_up" => {
                if req.surface.allows_step_up() {
                    Err(GateDenial::StepUpRequired {
                        reason: result.reason,
                        correlation_id: result.correlation_id,
                    })
                } else {
                    Err(GateDenial::PolicyBlocked {
                        reason: result.reason,
                        remediation: String::new(),
                        terms_id: 0,
                        correlation_id: result.correlation_id,
                    })
                }
            }
            _ => Ok((result.limited_web, approval)),
        }
    }
}

fn check_device_claim(claims: &Value) -> Result<(), GateDenial> {
    let device = &claims["device"];
    if device.is_null() {
        return Err(GateDenial::DeviceComplianceFailed {
            title: "device_compliance_unverifiable",
            detail: "Device compliance could not be verified from this token. Sign in again from your device.",
        });
    }
    if device["wipe_requested"] == true {
        return Err(GateDenial::DeviceComplianceFailed {
            title: "Forbidden",
            detail: "Device has been wiped. Contact your administrator.",
        });
    }
    if device["trust_tier"] == "quarantined" {
        return Err(GateDenial::DeviceComplianceFailed {
            title: "Forbidden",
            detail: "Device is quarantined. Check compliance status in device settings.",
        });
    }
    Ok(())
}

// Stage 7 uses the live guest belt result even when the token omits the guest claim.
fn conditional_access_subject(
    flags: &RuntimeFlags,
    user_id: i64,
    is_guest: bool,
    capture_approval: bool,
) -> Option<PolicyContext> {
    if flags.conditional_access || capture_approval {
        Some(PolicyContext {
            user_id,
            is_guest,
            ..Default::default()
        })
    } else {
        None
    }
}

struct VerifiedStep<'a> {
    user_id: i64,
    email: String,
    auth_kind: AuthKind,
    claimed_guest: bool,
    issued_at: i64,
    expires_at: Option<i64>,
    jti: String,
    family: String,
    device_id: String,
    impersonator: Option<ActorId>,
    auth_time: Option<i64>,
    claims: Value,
    access_token: Option<&'a str>,
    device_bound_possible: bool,
    agent: Option<AgentAdmissionMeta>,
}

// ---------------------------------------------------------------------------
// Shared standalone helpers usable by protocol adapters (IMAP/SMTP/LDAP/WS/SSE)
// ---------------------------------------------------------------------------

/// Shared post-authentication checks for password-based protocols (`Imap`,
/// `SmtpSubmission`, `Ldap`):
/// - durable `session_revocations` (`scope = 'all'`, `expires_at > now()`)
/// - `feature.device_lockdown` (when `feature.conditional_access` is also ON,
///   unless caller is break-glass)
/// - `check_user_app_entitlement` (when `app` is `Some`)
/// - `mailbox_lifecycle_access_allowed` (when `require_mailbox` is `true`, or
///   when a primary mailbox exists on `Ldap`)
pub async fn check_protocol_post_auth(
    pool: &AppPool,
    surface: ProtocolSurface,
    user_id: i64,
) -> Result<(), GateDenial> {
    let actor = setjoin_contracts::ids::ActorId::new(user_id)
        .map_err(|_| GateDenial::Unavailable("invalid user id".into()))?;
    let user = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let iat = SENTINEL_NON_JWT_IAT as f64;
    let revoked_rows = tokio::time::timeout(
        crate::precheck_timeout(),
        pool.run_user_read_pipelined(
            &user,
            "SELECT EXISTS(SELECT 1 FROM session_revocations \
              WHERE user_id = $1 AND expires_at > now() \
                AND scope = 'all' AND not_before >= to_timestamp($2::float8))",
            &[(&user_id, Type::INT8), (&iat, Type::FLOAT8)],
        ),
    )
    .await
    .map_err(|_| GateDenial::Unavailable("session_revocations timed out".into()))?
    .map_err(|e| GateDenial::Unavailable(e.message))?;
    if revoked_rows
        .first()
        .is_some_and(|r| r.try_get::<_, bool>(0).unwrap_or(true))
    {
        return Err(GateDenial::SessionRevoked);
    }

    // Protocol switch + device lockdown check across all non-device-bound protocols.
    let mut keys: Vec<String> = ["feature.conditional_access", "feature.device_lockdown"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    if let Some(sw) = surface.org_switch_key() {
        keys.push(sw.to_owned());
    }
    let flag_rows = tokio::time::timeout(
        crate::precheck_timeout(),
        pool.run_public_read_pipelined(
            "SELECT key, enabled FROM feature_toggles WHERE key = ANY($1::text[])",
            &[(&keys, Type::TEXT_ARRAY)],
        ),
    )
    .await
    .map_err(|_| GateDenial::Unavailable("lockdown flags timed out".into()))?
    .map_err(|e| GateDenial::Unavailable(e.message))?;
    let on = |k: &str| {
        flag_rows
            .iter()
            .any(|r| r.get::<_, String>(0) == k && r.get::<_, bool>(1))
    };
    if let Some(sw) = surface.org_switch_key() {
        if !on(sw) {
            return Err(GateDenial::ProtocolDisabled(sw));
        }
    }
    if on("feature.conditional_access") && on("feature.device_lockdown") {
        let bg = store::break_glass(pool)
            .await
            .map_err(|e| GateDenial::Unavailable(e.message))?;
        if !bg.is_empty() && !bg.contains(&user_id) {
            return Err(GateDenial::DeviceLockdown);
        }
    }

    if let Some(app) = surface.default_app_entitlement() {
        if !check_app_entitlement(pool, user_id, app).await? {
            return Err(GateDenial::EntitlementDenied(app.to_owned()));
        }
    }

    if surface.requires_primary_mailbox() {
        match lookup_primary_mailbox_lifecycle(pool, user_id).await? {
            Some((_, true)) => {}
            Some((_, false)) => return Err(GateDenial::MailboxBlocked),
            None => return Err(GateDenial::NoPrimaryMailbox),
        }
    } else if surface == ProtocolSurface::Ldap {
        if let Some((_, false)) = lookup_primary_mailbox_lifecycle(pool, user_id).await? {
            return Err(GateDenial::MailboxBlocked);
        }
    }

    Ok(())
}

fn verified_user(user_id: i64) -> Result<setjoin_pg::VerifiedUser, GateDenial> {
    let actor =
        ActorId::new(user_id).map_err(|_| GateDenial::Unavailable("invalid user id".into()))?;
    Ok(setjoin_pg::mint::user(
        setjoin_pg_mint::AUTHORITY,
        actor,
        Generation(1),
    ))
}

/// Check `check_user_app_entitlement($1, $2)` fail-closed.
pub async fn check_app_entitlement(
    pool: &AppPool,
    user_id: i64,
    app: &str,
) -> Result<bool, GateDenial> {
    let rows = tokio::time::timeout(
        crate::precheck_timeout(),
        pool.run_user_read_pipelined(
            &verified_user(user_id)?,
            "SELECT check_user_app_entitlement($1, $2)",
            &[(&user_id, Type::INT8), (&app, Type::TEXT)],
        ),
    )
    .await
    .map_err(|_| GateDenial::Unavailable("app entitlement timed out".into()))?
    .map_err(|e| GateDenial::Unavailable(e.message))?;
    Ok(rows
        .first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .unwrap_or(false))
}

/// Check push subscription/presence app entitlement for `WebSocket` and `Sse`.
///
/// Mail and guest subscriptions require `check_user_app_entitlement(user, app)`.
/// Other member channels default to allowed (matching Chat and Meet off-by-default
/// fixtures and presence semantics) unless explicitly denied via `user_app_entitlements`.
pub async fn check_push_app_entitlement(
    pool: &AppPool,
    user_id: i64,
    is_guest: bool,
    app: &str,
) -> Result<bool, GateDenial> {
    if is_guest || app == "mail" {
        return check_app_entitlement(pool, user_id, app).await;
    }
    let actor =
        ActorId::new(user_id).map_err(|_| GateDenial::Unavailable("invalid user id".into()))?;
    let principal = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let rows = tokio::time::timeout(
        crate::precheck_timeout(),
        pool.run_user_read_pipelined(
            &principal,
            "SELECT COALESCE((SELECT enabled FROM user_app_entitlements \
                               WHERE user_id = $1 AND app = $2), TRUE)",
            &[(&user_id, Type::INT8), (&app, Type::TEXT)],
        ),
    )
    .await
    .map_err(|_| GateDenial::Unavailable("push app entitlement timed out".into()))?
    .map_err(|e| GateDenial::Unavailable(e.message))?;
    Ok(rows
        .first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .unwrap_or(false))
}

/// Check `mailbox_lifecycle_access_allowed($1)` fail-closed.
pub async fn check_mailbox_lifecycle(
    pool: &AppPool,
    user_id: i64,
    mailbox_id: i64,
) -> Result<bool, GateDenial> {
    let actor =
        ActorId::new(user_id).map_err(|_| GateDenial::Unavailable("invalid user id".into()))?;
    let mailbox = MailboxId::new(mailbox_id)
        .map_err(|_| GateDenial::Unavailable("invalid mailbox id".into()))?;
    let principal =
        setjoin_pg::mint::mailbox(setjoin_pg_mint::AUTHORITY, actor, mailbox, Generation(1));
    let rows = tokio::time::timeout(
        crate::precheck_timeout(),
        pool.run_mailbox_read_pipelined(
            &principal,
            "SELECT mailbox_lifecycle_access_allowed($1)",
            &[(&mailbox_id, Type::INT8)],
        ),
    )
    .await
    .map_err(|_| GateDenial::Unavailable("mailbox lifecycle timed out".into()))?
    .map_err(|e| GateDenial::Unavailable(e.message))?;
    Ok(rows
        .first()
        .and_then(|r| r.try_get::<_, Option<bool>>(0).ok().flatten())
        == Some(true))
}

/// Look up a user's primary mailbox ID and `mailbox_lifecycle_access_allowed(id)`.
pub async fn lookup_primary_mailbox_lifecycle(
    pool: &AppPool,
    user_id: i64,
) -> Result<Option<(i64, bool)>, GateDenial> {
    let actor = setjoin_contracts::ids::ActorId::new(user_id)
        .map_err(|_| GateDenial::Unavailable("invalid user id".into()))?;
    let user = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let rows = tokio::time::timeout(
        crate::precheck_timeout(),
        pool.run_user_read_pipelined(
            &user,
            "SELECT id, mailbox_lifecycle_access_allowed(id) \
               FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE LIMIT 1",
            &[(&user_id, Type::INT8)],
        ),
    )
    .await
    .map_err(|_| GateDenial::Unavailable("primary mailbox lookup timed out".into()))?
    .map_err(|e| GateDenial::Unavailable(e.message))?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let id: i64 = row
        .try_get(0)
        .map_err(|e| GateDenial::Unavailable(e.to_string()))?;
    let allowed = row
        .try_get::<_, Option<bool>>(1)
        .map_err(|e| GateDenial::Unavailable(e.to_string()))?
        == Some(true);
    Ok(Some((id, allowed)))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn agent_origin_allowed(headers: &HeaderMap, scheme: &str) -> bool {
    let mut fetch_sites = headers.get_all("sec-fetch-site").iter();
    if fetch_sites.any(|v| {
        v.to_str()
            .ok()
            .is_none_or(|s| s.trim().eq_ignore_ascii_case("cross-site"))
    }) {
        return false;
    }

    let origins: Vec<_> = headers.get_all("origin").iter().collect();
    if origins.len() > 1 {
        return false;
    }
    if let Some(raw_origin) = origins.first() {
        let Ok(origin) = raw_origin.to_str() else {
            return false;
        };
        let trimmed = origin.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
            return false;
        }
    }
    csrf::allows(headers, scheme)
}

const DEVICE_PROOF_HEADERS: [&str; 5] = [
    "x-device-id",
    "x-device-hmac",
    "x-device-nonce",
    "x-device-timestamp",
    "x-device-body-sha256",
];

fn has_all_device_proof_headers(headers: &HeaderMap) -> bool {
    DEVICE_PROOF_HEADERS
        .iter()
        .all(|h| headers.contains_key(*h))
}

fn is_unsafe_http_method(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
}

fn is_attachment_transfer_path(method: &str, raw_path: &str) -> bool {
    if !matches!(method, "GET" | "HEAD") {
        return false;
    }
    let path_only = raw_path.split('?').next().unwrap_or(raw_path);
    let stripped = path_only.strip_prefix("/api").unwrap_or(path_only);
    stripped.starts_with("/mail-attachment/")
}

pub fn ws_origin_allowed(headers: &HeaderMap, production: bool, allowed_host: &str) -> bool {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());
    match origin {
        None => !production,
        Some(raw) => origin_host(raw).is_some_and(|h| {
            h == host || (!allowed_host.is_empty() && h.eq_ignore_ascii_case(allowed_host))
        }),
    }
}

fn origin_host(raw: &str) -> Option<&str> {
    if raw.trim() != raw || raw.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let parsed = crate::go_url::go_url_parse(raw).ok()?;
    if parsed.host.is_empty() {
        return None;
    }
    let rest = raw
        .split_once("://")
        .map(|(_, rest)| rest)
        .or_else(|| raw.strip_prefix("//"))?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    (!host.is_empty()).then_some(host)
}

fn fingerprint(ua: &str, ip: IpAddr) -> String {
    let ip_s = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| v6.to_string(), |v4| v4.to_string()),
        ip => ip.to_string(),
    };
    let parts: Vec<_> = ip_s.split('.').collect();
    let masked = if parts.len() == 4 {
        format!("{}.{}.{}.0", parts[0], parts[1], parts[2])
    } else {
        let parts: Vec<_> = ip_s.split(':').collect();
        if parts.len() > 3 {
            format!("{}::", parts[..3].join(":"))
        } else {
            ip_s
        }
    };
    format!("{ua}|{masked}")
}

fn is_uuid_syntax(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => *b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage7_includes_live_guests_and_members_when_enabled() {
        let enabled = RuntimeFlags {
            conditional_access: true,
            ..Default::default()
        };
        for is_guest in [true, false] {
            let ctx = conditional_access_subject(&enabled, 42, is_guest, false).unwrap();
            assert_eq!(ctx.user_id, 42);
            assert_eq!(ctx.is_guest, is_guest);
            assert!(
                conditional_access_subject(&RuntimeFlags::default(), 42, is_guest, false).is_none()
            );
        }
    }

    #[test]
    fn protocol_surface_matrix_invariants() {
        assert_eq!(ProtocolSurface::ALL.len(), 12);
        for surface in ProtocolSurface::ALL {
            assert!(!surface.protocol_name().is_empty());
        }
        assert!(ProtocolSurface::Http.allows_guest());
        assert!(ProtocolSurface::WebSocket.allows_guest());
        assert!(ProtocolSurface::Sse.allows_guest());
        for s in [
            ProtocolSurface::Jmap,
            ProtocolSurface::CalDav,
            ProtocolSurface::CardDav,
            ProtocolSurface::DriveNativeToken,
            ProtocolSurface::AttachmentTransfer,
            ProtocolSurface::Imap,
            ProtocolSurface::SmtpSubmission,
            ProtocolSurface::Ldap,
            ProtocolSurface::Agent,
        ] {
            assert!(!s.allows_guest(), "{s:?} must refuse guests");
        }
        assert!(!ProtocolSurface::DriveNativeToken.allows_device_bound_session());
        assert!(!ProtocolSurface::Agent.allows_device_bound_session());
        assert!(ProtocolSurface::Agent.enforces_http_csrf_or_origin());
        assert!(ProtocolSurface::Http.allows_step_up());
        assert!(ProtocolSurface::Jmap.allows_step_up());
        assert!(ProtocolSurface::WebSocket.allows_step_up());
        for s in [
            ProtocolSurface::CalDav,
            ProtocolSurface::CardDav,
            ProtocolSurface::DriveNativeToken,
            ProtocolSurface::AttachmentTransfer,
            ProtocolSurface::Sse,
            ProtocolSurface::Imap,
            ProtocolSurface::SmtpSubmission,
            ProtocolSurface::Ldap,
            ProtocolSurface::Agent,
        ] {
            assert!(!s.allows_step_up(), "{s:?} must reject step_up");
        }
        // IMAP, SMTP submission & LDAP must accept app passwords (required for
        // TOTP users, #393) and refuse guest app passwords and TOTP account passwords.
        for s in [
            ProtocolSurface::Imap,
            ProtocolSurface::SmtpSubmission,
            ProtocolSurface::Ldap,
        ] {
            let p = s.basic_policy().unwrap();
            assert_eq!(p.accept, Accept::AppPasswordThenAccountPassword);
            assert_eq!(p.guest_app_passwords, GuestAppPasswords::Refuse);
            assert_eq!(p.totp_account_password, TotpAccountPassword::Refuse);
        }
    }

    #[test]
    fn agent_surface_strict_origin_and_sec_fetch_site() {
        use hyper::header::{HeaderValue, HOST};

        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_static("mail.example"));
        assert!(agent_origin_allowed(&h, "https"));

        h.insert("origin", HeaderValue::from_static("https://mail.example"));
        assert!(agent_origin_allowed(&h, "https"));

        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(agent_origin_allowed(&h, "https"));

        // Even with matching Origin, cross-site Sec-Fetch-Site MUST be denied.
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!agent_origin_allowed(&h, "https"));
        h.remove("sec-fetch-site");

        for bad_origin in [
            "null",
            "NULL",
            "",
            "   ",
            "https://evil.example",
            "http://mail.example",
        ] {
            h.insert("origin", HeaderValue::from_static(bad_origin));
            assert!(
                !agent_origin_allowed(&h, "https"),
                "origin '{bad_origin}' must be denied on Agent surface"
            );
        }
    }

    struct DummyKeys;
    impl KeySource for DummyKeys {
        async fn key(&self, _kid: &str) -> Option<crate::token::VerifyingKey> {
            None
        }
    }

    #[tokio::test]
    async fn agent_token_isolated_to_agent_surface() {
        use hyper::header::{HeaderValue, HOST};

        let exec = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db", 1).unwrap();
        let gate = PolicyGate::new(exec, Arc::new(DummyKeys), "https://auth.test");
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("mail.test"));
        headers.insert("origin", HeaderValue::from_static("https://mail.test"));
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // sja_... MUST be rejected on every non-Agent surface before any DB lookup.
        for surface in ProtocolSurface::ALL {
            if surface == ProtocolSurface::Agent {
                continue;
            }
            let req = GateRequest {
                surface,
                credential: GateCredential::AgentToken("sja_test_secret_token_123456"),
                client_ip: ip,
                user_agent: "agent-test",
                scheme: "https",
                method: "POST",
                path: "/api/test",
                headers: Some(&headers),
                body: Some(b""),
                tls_active: true,
                require_tls: true,
                production: true,
                allowed_origin_host: "",
                required_app: None,
                drive_path: false,
                now_secs: Some(1_700_000_000.0),
            };
            assert!(
                matches!(gate.admit(&req).await, Err(GateDenial::InvalidCredential)),
                "AgentToken must be rejected on non-Agent surface {surface:?}"
            );
        }

        // First-party JWT and sja_-prefixed Jwt MUST be rejected on ProtocolSurface::Agent.
        for tok in ["eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "sja_fake_jwt"] {
            let req = GateRequest {
                surface: ProtocolSurface::Agent,
                credential: GateCredential::Jwt {
                    token: tok,
                    from_cookie: false,
                },
                client_ip: ip,
                user_agent: "agent-test",
                scheme: "https",
                method: "POST",
                path: "/mcp",
                headers: Some(&headers),
                body: Some(b""),
                tls_active: true,
                require_tls: true,
                production: true,
                allowed_origin_host: "",
                required_app: None,
                drive_path: false,
                now_secs: Some(1_700_000_000.0),
            };
            assert!(
                matches!(gate.admit(&req).await, Err(GateDenial::InvalidCredential)),
                "Jwt must be rejected on ProtocolSurface::Agent"
            );
        }

        // Cross-site Origin on Agent surface fails at Stage 0 BEFORE DB.
        headers.insert("origin", HeaderValue::from_static("null"));
        let req = GateRequest {
            surface: ProtocolSurface::Agent,
            credential: GateCredential::AgentToken("sja_test_secret_token_123456"),
            client_ip: ip,
            user_agent: "agent-test",
            scheme: "https",
            method: "GET",
            path: "/mcp",
            headers: Some(&headers),
            body: Some(b""),
            tls_active: true,
            require_tls: true,
            production: true,
            allowed_origin_host: "",
            required_app: None,
            drive_path: false,
            now_secs: Some(1_700_000_000.0),
        };
        assert!(matches!(
            gate.admit(&req).await,
            Err(GateDenial::CsrfOrOriginRejected)
        ));
    }

    #[tokio::test]
    async fn agent_oauth_jwt_rejected_on_all_non_agent_surfaces_before_db() {
        use hyper::header::{HeaderValue, HOST};

        let exec = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db", 1).unwrap();
        let gate = PolicyGate::new(exec, Arc::new(DummyKeys), "https://mail.test");
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("mail.test"));
        headers.insert("origin", HeaderValue::from_static("https://mail.test"));

        for surface in ProtocolSurface::ALL {
            if surface == ProtocolSurface::Agent {
                continue;
            }
            let req = GateRequest {
                surface,
                credential: GateCredential::AgentOAuthJwt {
                    token: "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0.e30.sig",
                    expected_resource: "https://mail.test/mcp",
                },
                client_ip: ip,
                user_agent: "agent-oauth-test",
                scheme: "https",
                method: "POST",
                path: "/api/test",
                headers: Some(&headers),
                body: Some(b""),
                tls_active: true,
                require_tls: true,
                production: true,
                allowed_origin_host: "",
                required_app: None,
                drive_path: false,
                now_secs: Some(1_700_000_000.0),
            };
            assert!(
                matches!(gate.admit(&req).await, Err(GateDenial::InvalidCredential)),
                "AgentOAuthJwt must be rejected on non-Agent surface {surface:?}"
            );
        }
    }

    struct RejectLimiter;
    impl EdgeLimiter for RejectLimiter {
        fn allow(&self, _client_ip: &str, _surface: ProtocolSurface) -> bool {
            false
        }
    }

    struct StubKrb;
    impl crate::kerberos::KerberosValidator for StubKrb {
        fn validate_spnego<'a>(&'a self, _token: &'a [u8]) -> crate::kerberos::ValidateFuture<'a> {
            Box::pin(async { Err(crate::kerberos::KerberosError::MalformedToken("bad")) })
        }
    }

    #[tokio::test]
    async fn stage0_denials_and_guest_belt_cover_unreachable_branches() {
        let exec = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let gate = PolicyGate::new(exec.clone(), Arc::new(DummyKeys), "https://mail.test")
            .with_group_resolver(Arc::new(GroupResolver::new(exec.clone())));
        assert!(std::ptr::eq(gate.app_pool(), gate.app_pool()));
        assert!(gate.begin_pre_auth_read().await.is_err());
        static PRE_AUTH_TEST: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
            id: "test_pre_auth",
            domain: "test",
            sql: "SELECT 1",
            params: &[],
            columns: &[],
            scope: setjoin_pg::SqlScope::AuthPreScope,
            rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
            audit: setjoin_pg::SqlAuditPosture::Standard,
        };
        assert!(gate
            .run_pre_auth_read_contract(&PRE_AUTH_TEST, &[])
            .await
            .is_err());

        // check_optional_guest_belt with no header returns Ok(()), and with invalid JWT returns Ok(())
        let mut h = HeaderMap::new();
        assert!(gate
            .check_optional_guest_belt(&h, "GET", "/api/x", ProtocolSurface::Http)
            .await
            .is_ok());
        h.insert(
            hyper::header::AUTHORIZATION,
            hyper::header::HeaderValue::from_static("Bearer not-a-jwt"),
        );
        assert!(gate
            .check_optional_guest_belt(&h, "GET", "/api/x", ProtocolSurface::Http)
            .await
            .is_ok());

        // Negotiate missing header + missing kerberos validator + disabled chain
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let empty_h = HeaderMap::new();
        let req_missing_neg = GateRequest {
            surface: ProtocolSurface::CalDav,
            credential: GateCredential::Negotiate { headers: &empty_h },
            client_ip: ip,
            user_agent: "dav",
            scheme: "https",
            method: "PROPFIND",
            path: "/dav",
            headers: Some(&empty_h),
            body: Some(b""),
            tls_active: true,
            require_tls: true,
            production: true,
            allowed_origin_host: "",
            required_app: None,
            drive_path: false,
            now_secs: Some(1_700_000_000.0),
        };
        assert!(matches!(
            gate.admit(&req_missing_neg).await,
            Err(GateDenial::MalformedSyntax("missing Negotiate header"))
        ));
        assert!(matches!(
            gate.admit_with_denied_user(&req_missing_neg, None).await,
            Err((
                GateDenial::MalformedSyntax("missing Negotiate header"),
                None
            ))
        ));

        let mut neg_h = HeaderMap::new();
        neg_h.insert(
            hyper::header::AUTHORIZATION,
            hyper::header::HeaderValue::from_static("Negotiate YII="),
        );
        let req_neg = GateRequest {
            credential: GateCredential::Negotiate { headers: &neg_h },
            headers: Some(&neg_h),
            ..req_missing_neg
        };
        assert!(matches!(
            gate.admit(&req_neg).await,
            Err(GateDenial::AuthMethodDisabled("kerberos"))
        ));

        let chain_off = Arc::new(Chain::default());
        let gate_krb = PolicyGate::new(exec.clone(), Arc::new(DummyKeys), "https://mail.test")
            .with_auth_chain(chain_off)
            .with_kerberos(Arc::new(StubKrb))
            .with_edge_limiter(Arc::new(RejectLimiter));
        assert!(matches!(
            gate_krb.admit(&req_neg).await,
            Err(GateDenial::AuthMethodDisabled("kerberos"))
        ));

        // EdgeLimiter denial on Http
        let mut csrf_h = HeaderMap::new();
        csrf_h.insert(
            hyper::header::HOST,
            hyper::header::HeaderValue::from_static("mail.test"),
        );
        let req_http = GateRequest {
            surface: ProtocolSurface::Http,
            credential: GateCredential::Jwt {
                token: "bad",
                from_cookie: false,
            },
            client_ip: ip,
            user_agent: "ua",
            scheme: "https",
            method: "GET",
            path: "/api/v1/mail",
            headers: Some(&csrf_h),
            body: Some(b""),
            tls_active: true,
            require_tls: true,
            production: true,
            allowed_origin_host: "mail.test",
            required_app: None,
            drive_path: false,
            now_secs: Some(1_700_000_000.0),
        };
        assert!(matches!(
            gate_krb.admit(&req_http).await,
            Err(GateDenial::EdgeRateLimited)
        ));
    }
}
