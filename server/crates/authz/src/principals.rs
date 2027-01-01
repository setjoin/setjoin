//! Sealed principal minting and capability-gated transaction factory (#542).
//!
//! Every principal and capability token in this module enforces:
//! - private fields with `pub(crate)` constructors only (cannot be constructed
//!   outside `setjoin-authz`);
//! - zero `Deserialize` and zero `Default` implementations;
//! - strict separation of [`MailboxPrincipal`], [`UserPrincipal`], and
//!   [`AdminPrincipal`];
//! - `Gate`-aligned [`MailboxAuthority`] lattice where `send_as`/`send_on_behalf`
//!   yield a narrow [`SubmitCapability`] that **cannot** open a general
//!   mutating `MailboxTx<ReadWrite>` via [`TxFactory::run_mailbox_write`];
//! - narrowest non-NULL `enforced_domain_scope` on [`AdminPrincipal`] (never
//!   widened by `admin_effective_authority`'s broadest reach) plus live JIT and
//!   `dengbao.sod_mode` enforcement.
//!
//! # Compile-fail proofs
//!
//! ## Domain crates cannot forge `MailboxPrincipal`
//! ```compile_fail
//! use setjoin_authz::principals::MailboxPrincipal;
//! fn forge() -> MailboxPrincipal {
//!     MailboxPrincipal { }
//! }
//! ```
//!
//! ## Domain crates cannot forge `UserPrincipal`
//! ```compile_fail
//! use setjoin_authz::principals::UserPrincipal;
//! fn forge() -> UserPrincipal {
//!     UserPrincipal { }
//! }
//! ```
//!
//! ## Domain crates cannot forge `AdminPrincipal`
//! ```compile_fail
//! use setjoin_authz::principals::AdminPrincipal;
//! fn forge() -> AdminPrincipal {
//!     AdminPrincipal { }
//! }
//! ```
//!
//! ## `ReadCapability` cannot open a mutating `MailboxTx<ReadWrite>`
//! ```compile_fail
//! use setjoin_authz::principals::{ReadCapability, TxFactory};
//! use setjoin_contracts::command::CommandEnvelope;
//! use std::time::Instant;
//! async fn escalate(factory: &TxFactory, cap: &ReadCapability, env: &CommandEnvelope<()>) {
//!     let _ = factory.run_mailbox_write(cap, env, Instant::now(), async |_tx| Ok::<_, ()>(())).await;
//! }
//! ```
//!
//! ## `SubmitCapability` (`send_as` / `send_on_behalf`) cannot satisfy `Gate::Mutate` (`run_mailbox_write`)
//! ```compile_fail
//! use setjoin_authz::principals::{SubmitCapability, TxFactory};
//! use setjoin_contracts::command::CommandEnvelope;
//! use std::time::Instant;
//! async fn escalate_submit(factory: &TxFactory, cap: &SubmitCapability, env: &CommandEnvelope<()>) {
//!     let _ = factory.run_mailbox_write(cap, env, Instant::now(), async |_tx| Ok::<_, ()>(())).await;
//! }
//! ```
//!
//! ## `CalendarCapability` (`manage_calendar`) cannot satisfy mail `Read` or `Mutate`
//! ```compile_fail
//! use setjoin_authz::principals::{CalendarCapability, TxFactory};
//! async fn escalate_calendar(factory: &TxFactory, cap: &CalendarCapability) {
//!     let _ = factory.begin_mailbox_read(cap).await;
//! }
//! ```
//!
//! ## Principals cannot be constructed via `Default`
//! ```compile_fail
//! use setjoin_authz::principals::AdminPrincipal;
//! fn forge_default() -> AdminPrincipal {
//!     AdminPrincipal::default()
//! }
//! ```
//!
//! ## `SubmitCapability` cannot call `run_mailbox_effect_write` or `run_mailbox_locked_tx`
//! ```compile_fail
//! use setjoin_authz::principals::{SubmitCapability, TxFactory};
//! use setjoin_contracts::command::CommandEnvelope;
//! use std::time::Instant;
//! async fn escalate_effect(factory: &TxFactory, cap: &SubmitCapability, env: &CommandEnvelope<()>) {
//!     let _ = factory.run_mailbox_effect_write(cap, env, Instant::now(), async |_tx| Ok(())).await;
//! }
//! ```
//!
//! ## `CalendarCapability` cannot call `run_mailbox_locked_tx`
//! ```compile_fail
//! use setjoin_authz::principals::{CalendarCapability, TxFactory};
//! use setjoin_contracts::command::CommandEnvelope;
//! use std::time::Instant;
//! async fn escalate_cal_lock(factory: &TxFactory, cap: &CalendarCapability, env: &CommandEnvelope<()>) {
//!     let _ = factory.run_mailbox_locked_tx(cap, env, Instant::now(), async |_tx| Ok::<_, ()>(())).await;
//! }
//! ```
//!
//! ## `AdminPermissionProof` cannot be forged directly
//! ```compile_fail
//! use setjoin_authz::principals::AdminPermissionProof;
//! fn forge_proof() -> AdminPermissionProof {
//!     AdminPermissionProof { }
//! }
//! ```
//!
//! ## Domain crates cannot forge `AgentPrincipal` or construct via `Default`
//! ```compile_fail
//! use setjoin_authz::principals::AgentPrincipal;
//! fn forge_agent() -> AgentPrincipal {
//!     AgentPrincipal { }
//! }
//! ```
//! ```compile_fail
//! use setjoin_authz::principals::AgentPrincipal;
//! fn forge_agent_default() -> AgentPrincipal {
//!     AgentPrincipal::default()
//! }
//! ```

pub mod agent_audit;

use crate::groups::{GroupMembership, GroupResolveError, GroupResolver};
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Generation, MailboxId, MessageId, OperationId},
};
use setjoin_pg::{
    AdminReadTx, AdminSensitiveRead, AdminWorkerPool, AdminWriteTx, AppPool, AuditEvent,
    CommandOutcome, MailboxTx, OperationLookup, Param, PreAuthReadTx, ReadOnly, ReadWrite,
    Rejection, Row, SqlContract, Standard, StatementFailure, ToSql, Type, Unaudited, UserTx,
    VerifiedAdmin, VerifiedMailbox, VerifiedUser,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::Instant,
};

/// Global-only admin permissions refused to any domain-scoped admin principal.
pub(crate) const GLOBAL_ONLY_PERMISSIONS: [&str; 2] = ["audit.read", "audit.export"];

/// Audit metadata carried from verified session/request state (never grants authority).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditMeta {
    pub email: String,
    pub client_ip: String,
    pub request_id: Option<String>,
    pub user_agent: String,
    pub auth_method: String,
    pub auth_time: Option<i64>,
}

impl AuditMeta {
    pub fn new(email: impl Into<String>, client_ip: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            client_ip: client_ip.into(),
            request_id: None,
            user_agent: String::new(),
            auth_method: String::new(),
            auth_time: None,
        }
    }
}

/// Errors produced when minting or checking a sealed principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrincipalError {
    /// Target user or mailbox ID is invalid.
    InvalidTarget,
    /// Guest accounts are refused on mailbox and admin principals.
    GuestRefused,
    /// Impersonated tokens (`act` claim present) are refused on admin principals.
    ImpersonationRefused,
    /// Target mailbox is blocked by `mailbox_lifecycle_access_allowed`.
    MailboxBlocked,
    /// Caller lacks the required delegation, ownership, or admin role/permission.
    Forbidden(&'static str),
    /// Active admin assignments violate `dengbao.sod_mode` separation of duties.
    SodViolation(&'static str),
    /// Database or group-resolver lookup failed (fail-closed; never falls back to JWT).
    Unavailable(String),
}

impl fmt::Display for PrincipalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget => f.write_str("invalid principal target"),
            Self::GuestRefused => f.write_str("guest account refused"),
            Self::ImpersonationRefused => f.write_str("impersonation refused for admin principal"),
            Self::MailboxBlocked => f.write_str("mailbox lifecycle access blocked"),
            Self::Forbidden(reason) => write!(f, "forbidden: {reason}"),
            Self::SodViolation(kind) => write!(f, "separation-of-duties violation: {kind}"),
            Self::Unavailable(msg) => write!(f, "principal lookup unavailable: {msg}"),
        }
    }
}

impl std::error::Error for PrincipalError {}

impl From<StatementFailure> for PrincipalError {
    fn from(value: StatementFailure) -> Self {
        Self::Unavailable(value.message)
    }
}

impl From<GroupResolveError> for PrincipalError {
    fn from(value: GroupResolveError) -> Self {
        Self::Unavailable(value.to_string())
    }
}

// ---------------------------------------------------------------------------
// Mailbox authority lattice for sealed principals
// ---------------------------------------------------------------------------

/// Stored `mailbox_delegates.permission` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DelegatePermission {
    Read,
    SendAs,
    SendOnBehalf,
    FullAccess,
    ManageCalendar,
}

impl DelegatePermission {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read" => Some(Self::Read),
            "send_as" => Some(Self::SendAs),
            "send_on_behalf" => Some(Self::SendOnBehalf),
            "full_access" => Some(Self::FullAccess),
            "manage_calendar" => Some(Self::ManageCalendar),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::SendAs => "send_as",
            Self::SendOnBehalf => "send_on_behalf",
            Self::FullAccess => "full_access",
            Self::ManageCalendar => "manage_calendar",
        }
    }
}

/// Live mailbox authority for a verified actor against a target mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxAuthority {
    Owner,
    Delegated(BTreeSet<DelegatePermission>),
}

impl MailboxAuthority {
    pub fn is_owner(&self) -> bool {
        matches!(self, Self::Owner)
    }

    pub fn has(&self, perm: DelegatePermission) -> bool {
        match self {
            Self::Owner => true,
            Self::Delegated(set) => set.contains(&perm),
        }
    }

    /// `Gate::Read`: mailbox contents require ownership, full access or read.
    pub fn can_read(&self) -> bool {
        self.has(DelegatePermission::FullAccess) || self.has(DelegatePermission::Read)
    }

    /// `Gate::Mutate`: `Owner | full_access` ONLY.
    /// `read`, `send_as`, `send_on_behalf`, and `manage_calendar` CANNOT mutate arbitrary mail.
    pub fn can_mutate(&self) -> bool {
        match self {
            Self::Owner => true,
            Self::Delegated(set) => set.contains(&DelegatePermission::FullAccess),
        }
    }

    /// `Gate::Submit` requires `Owner | send_as | send_on_behalf` (V025).
    pub fn can_submit(&self) -> bool {
        match self {
            Self::Owner => true,
            Self::Delegated(set) => {
                set.contains(&DelegatePermission::SendAs)
                    || set.contains(&DelegatePermission::SendOnBehalf)
            }
        }
    }

    /// `Gate::Collaborate` allows `Owner | full_access | send_as | send_on_behalf`.
    pub fn can_collaborate(&self) -> bool {
        match self {
            Self::Owner => true,
            Self::Delegated(set) => {
                set.contains(&DelegatePermission::FullAccess)
                    || set.contains(&DelegatePermission::SendAs)
                    || set.contains(&DelegatePermission::SendOnBehalf)
            }
        }
    }

    /// Send-As identity authority requires `Owner | send_as` (V025).
    pub fn can_send_as(&self) -> bool {
        match self {
            Self::Owner => true,
            Self::Delegated(set) => set.contains(&DelegatePermission::SendAs),
        }
    }

    /// Calendar delegation authority: `Owner | full_access | manage_calendar`.
    pub fn can_manage_calendar(&self) -> bool {
        match self {
            Self::Owner => true,
            Self::Delegated(set) => {
                set.contains(&DelegatePermission::FullAccess)
                    || set.contains(&DelegatePermission::ManageCalendar)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Distinct narrow capability tokens minted from MailboxPrincipal
// ---------------------------------------------------------------------------

/// Capability proof for `Gate::Personal` (`Owner` only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerCapability {
    verified: VerifiedMailbox,
}

impl OwnerCapability {
    pub const fn actor(&self) -> ActorId {
        self.verified.actor()
    }
    pub const fn mailbox(&self) -> MailboxId {
        self.verified.mailbox()
    }
    pub(crate) fn verified(&self) -> &VerifiedMailbox {
        &self.verified
    }
}

/// Only `Gate::Read` can open a general mailbox read transaction. Submission
/// metadata is restricted to specific read-only contracts at the factory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadCapability {
    verified: VerifiedMailbox,
    submission_metadata_only: bool,
}

impl ReadCapability {
    pub const fn actor(&self) -> ActorId {
        self.verified.actor()
    }
    pub const fn mailbox(&self) -> MailboxId {
        self.verified.mailbox()
    }
    fn verified_for(
        &self,
        contract: Option<&SqlContract>,
    ) -> Result<&VerifiedMailbox, StatementFailure> {
        // Interactive transactions, raw SQL and audited reads always require content access.
        let metadata = contract.is_some_and(SubmitCapability::permits_metadata);
        if !self.submission_metadata_only || metadata {
            return Ok(&self.verified);
        }
        Err(StatementFailure {
            sqlstate: Some("42501".into()),
            hint: None,
            message: "mailbox mail-read grant required".into(),
        })
    }
}

/// Proof of JMAP `maySetSeen`. This token cannot open a general write transaction.
///
/// ```compile_fail
/// use setjoin_authz::principals::{SetSeenCapability, TxFactory};
/// use setjoin_contracts::command::CommandEnvelope;
/// use std::time::Instant;
/// async fn escalate(factory: &TxFactory, cap: &SetSeenCapability, env: &CommandEnvelope<()>) {
///     factory.run_mailbox_write(cap, env, Instant::now(), async |_| Ok::<_, ()>(())).await;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetSeenCapability {
    verified: VerifiedMailbox,
}

/// One mailbox and at most the advertised maxObjectsInSet message flags.
/// The envelope and sealed capability supply the mailbox and actor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetSeenUpdates {
    pub flags: BTreeMap<MessageId, bool>,
    pub if_in_state: Option<String>,
}

impl SetSeenUpdates {
    pub const MAX_MESSAGES: usize = 128;
}

/// Registered in the JMAP catalog. Only the factory selects this statement.
pub const SET_SEEN: SqlContract = SqlContract {
    id: "jmap.set_seen",
    domain: "jmap",
    sql: "SELECT public.jmap_email_set_seen($1, $2, $3, $4, $5, $6)::text",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::INT8_ARRAY,
        Type::BOOL_ARRAY,
        Type::TEXT,
    ],
    columns: &[setjoin_pg::ColumnSpec::unnamed(Type::TEXT)],
    scope: setjoin_pg::SqlScope::MailboxReadWrite,
    rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
    audit: setjoin_pg::SqlAuditPosture::Standard,
};

/// Capability proof for `Gate::Mutate` (`Owner | full_access` ONLY).
/// The ONLY token accepted by [`TxFactory::run_mailbox_write`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutateCapability {
    verified: VerifiedMailbox,
}

impl MutateCapability {
    /// Narrow an existing general mutation proof for the single-message command.
    pub fn set_seen(&self) -> SetSeenCapability {
        SetSeenCapability {
            verified: self.verified.clone(),
        }
    }

    pub const fn actor(&self) -> ActorId {
        self.verified.actor()
    }
    pub const fn mailbox(&self) -> MailboxId {
        self.verified.mailbox()
    }
    pub(crate) fn verified(&self) -> &VerifiedMailbox {
        &self.verified
    }
}

/// Distinct capability proof for `Gate::Collaborate`
/// (`Owner | full_access | send_as | send_on_behalf`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollaborateCapability {
    verified: VerifiedMailbox,
}

impl CollaborateCapability {
    pub const fn actor(&self) -> ActorId {
        self.verified.actor()
    }
    pub const fn mailbox(&self) -> MailboxId {
        self.verified.mailbox()
    }
    pub(crate) fn verified(&self) -> &VerifiedMailbox {
        &self.verified
    }
}

/// Distinct capability proof for `Gate::Submit` (`Owner | send_as | send_on_behalf`).
///
/// Intentionally a distinct type from [`MutateCapability`] so a `send_as` or
/// `send_on_behalf` delegate cannot accidentally satisfy `Gate::Mutate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitCapability {
    verified: VerifiedMailbox,
    can_send_as: bool,
}

impl SubmitCapability {
    pub const fn actor(&self) -> ActorId {
        self.verified.actor()
    }
    pub const fn mailbox(&self) -> MailboxId {
        self.verified.mailbox()
    }
    pub const fn can_send_as(&self) -> bool {
        self.can_send_as
    }

    /// Contract IDs are public. Pin the statement as well as the name.
    pub fn permits_metadata(contract: &SqlContract) -> bool {
        if contract.scope != setjoin_pg::SqlScope::MailboxReadOnly {
            return false;
        }
        matches!(
            (contract.id, contract.sql),
            (
                "jmap.mailbox_get",
                "SELECT jmap_mailbox_get($1,$2,$3)::text"
            ) | (
                "jmap.submission_get",
                "SELECT jmap_email_submission_get($1,$2::bigint[])::text"
            ) | (
                "jmap.submission_query",
                "SELECT jmap_email_submission_query($1,$2::text::jsonb,$3,$4)::text"
            )
        )
    }

    /// Access to Mailbox/get rights and EmailSubmission metadata only.
    pub fn metadata_read(&self) -> ReadCapability {
        ReadCapability {
            verified: self.verified.clone(),
            submission_metadata_only: true,
        }
    }
    pub(crate) fn verified(&self) -> &VerifiedMailbox {
        &self.verified
    }
}

/// Capability proof for Send-As (`Owner | send_as`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendAsCapability {
    verified: VerifiedMailbox,
}

impl SendAsCapability {
    pub const fn actor(&self) -> ActorId {
        self.verified.actor()
    }
    pub const fn mailbox(&self) -> MailboxId {
        self.verified.mailbox()
    }
}

/// Capability proof for calendar delegation (`Owner | full_access | manage_calendar`).
/// Cannot satisfy any mail gate (`Read`, `Mutate`, `Collaborate`, `Submit`, `Personal`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarCapability {
    verified: VerifiedMailbox,
}

impl CalendarCapability {
    pub const fn actor(&self) -> ActorId {
        self.verified.actor()
    }
    pub const fn mailbox(&self) -> MailboxId {
        self.verified.mailbox()
    }
    pub(crate) fn verified(&self) -> &VerifiedMailbox {
        &self.verified
    }
}

// ---------------------------------------------------------------------------
// Sealed Principals (private fields, pub(crate) constructors, no Deserialize/Default)
// ---------------------------------------------------------------------------

/// Verified principal scoped to one live target mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxPrincipal {
    actor: ActorId,
    mailbox: MailboxId,
    authority: MailboxAuthority,
    generation: Generation,
    groups: Arc<GroupMembership>,
    impersonator: Option<ActorId>,
    audit_meta: AuditMeta,
    agent_grant_id: Option<String>,
}

impl MailboxPrincipal {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        actor: ActorId,
        mailbox: MailboxId,
        authority: MailboxAuthority,
        generation: Generation,
        groups: Arc<GroupMembership>,
        impersonator: Option<ActorId>,
        audit_meta: AuditMeta,
        agent_grant_id: Option<String>,
    ) -> Self {
        Self {
            actor,
            mailbox,
            authority,
            generation,
            groups,
            impersonator,
            audit_meta,
            agent_grant_id,
        }
    }

    pub const fn actor(&self) -> ActorId {
        self.actor
    }

    pub const fn mailbox(&self) -> MailboxId {
        self.mailbox
    }

    pub fn authority(&self) -> &MailboxAuthority {
        &self.authority
    }

    pub const fn generation(&self) -> Generation {
        self.generation
    }

    pub fn groups(&self) -> &GroupMembership {
        &self.groups
    }

    pub const fn impersonator(&self) -> Option<ActorId> {
        self.impersonator
    }

    pub fn audit_meta(&self) -> &AuditMeta {
        &self.audit_meta
    }

    pub fn agent_grant_id(&self) -> Option<&str> {
        self.agent_grant_id.as_deref()
    }

    fn verified_mailbox(&self) -> VerifiedMailbox {
        match &self.agent_grant_id {
            Some(grant_id) => setjoin_pg::mint::agent_mailbox(
                setjoin_pg_mint::AUTHORITY,
                self.actor,
                self.mailbox,
                self.generation,
                grant_id.clone(),
            ),
            None => setjoin_pg::mint::mailbox(
                setjoin_pg_mint::AUTHORITY,
                self.actor,
                self.mailbox,
                self.generation,
            ),
        }
    }

    /// `Gate::Personal`: requires `Owner` only.
    pub fn require_owner(&self) -> Result<OwnerCapability, PrincipalError> {
        if self.authority.is_owner() {
            Ok(OwnerCapability {
                verified: self.verified_mailbox(),
            })
        } else {
            Err(PrincipalError::Forbidden("mailbox owner required"))
        }
    }

    /// `Gate::Read`: requires `Owner | full_access | read`.
    pub fn require_read(&self) -> Result<ReadCapability, PrincipalError> {
        if self.authority.can_read() {
            Ok(ReadCapability {
                verified: self.verified_mailbox(),
                submission_metadata_only: false,
            })
        } else {
            Err(PrincipalError::Forbidden(
                "mailbox mail-read grant required",
            ))
        }
    }

    /// Mailbox/get grants maySetSeen to exactly the mailbox's content readers.
    pub fn require_set_seen(&self) -> Result<SetSeenCapability, PrincipalError> {
        if self.authority.can_read() {
            Ok(SetSeenCapability {
                verified: self.verified_mailbox(),
            })
        } else {
            Err(PrincipalError::Forbidden("mailbox Seen grant required"))
        }
    }

    /// `Gate::Mutate`: requires `Owner | full_access` ONLY.
    pub fn require_mutate(&self) -> Result<MutateCapability, PrincipalError> {
        if self.authority.can_mutate() {
            Ok(MutateCapability {
                verified: self.verified_mailbox(),
            })
        } else {
            Err(PrincipalError::Forbidden(
                "mailbox owner or full_access grant required",
            ))
        }
    }

    /// `Gate::Collaborate` covers shared drafts and mail work without authorizing submission.
    pub fn require_collaborate(&self) -> Result<CollaborateCapability, PrincipalError> {
        if self.authority.can_collaborate() {
            Ok(CollaborateCapability {
                verified: self.verified_mailbox(),
            })
        } else {
            Err(PrincipalError::Forbidden(
                "mailbox collaborate delegation required",
            ))
        }
    }

    /// `Gate::Submit` requires `Owner | send_as | send_on_behalf`.
    /// Returns a distinct [`SubmitCapability`] that cannot satisfy `Gate::Mutate`.
    pub fn require_submit(&self) -> Result<SubmitCapability, PrincipalError> {
        if self.authority.can_submit() {
            Ok(SubmitCapability {
                verified: self.verified_mailbox(),
                can_send_as: self.authority.can_send_as(),
            })
        } else {
            Err(PrincipalError::Forbidden(
                "mailbox submit/send delegation required",
            ))
        }
    }

    /// Send-As identity requires `Owner | send_as`.
    pub fn require_send_as(&self) -> Result<SendAsCapability, PrincipalError> {
        if self.authority.can_send_as() {
            Ok(SendAsCapability {
                verified: self.verified_mailbox(),
            })
        } else {
            Err(PrincipalError::Forbidden(
                "mailbox owner or send_as grant required",
            ))
        }
    }

    /// Calendar delegation grant: requires `Owner | full_access | manage_calendar`.
    pub fn require_manage_calendar(&self) -> Result<CalendarCapability, PrincipalError> {
        if self.authority.can_manage_calendar() {
            Ok(CalendarCapability {
                verified: self.verified_mailbox(),
            })
        } else {
            Err(PrincipalError::Forbidden(
                "mailbox owner, full_access, or manage_calendar grant required",
            ))
        }
    }
}

/// Verified mailbox-less user principal (Chat, Meet, Drive, Guests, User Settings).
/// Intentionally carries no `MailboxId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPrincipal {
    user: ActorId,
    is_guest: bool,
    domain_id: Option<i64>,
    groups: Arc<GroupMembership>,
    entitlements: BTreeSet<String>,
    generation: Generation,
    impersonator: Option<ActorId>,
    audit_meta: AuditMeta,
    agent_grant_id: Option<String>,
}

impl UserPrincipal {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        user: ActorId,
        is_guest: bool,
        domain_id: Option<i64>,
        groups: Arc<GroupMembership>,
        entitlements: BTreeSet<String>,
        generation: Generation,
        impersonator: Option<ActorId>,
        audit_meta: AuditMeta,
    ) -> Self {
        Self {
            user,
            is_guest,
            domain_id,
            groups,
            entitlements,
            generation,
            impersonator,
            audit_meta,
            agent_grant_id: None,
        }
    }

    pub(crate) fn with_agent_grant_id(mut self, agent_grant_id: Option<String>) -> Self {
        self.agent_grant_id = agent_grant_id;
        self
    }

    pub fn agent_grant_id(&self) -> Option<&str> {
        self.agent_grant_id.as_deref()
    }

    pub const fn user(&self) -> ActorId {
        self.user
    }

    pub const fn is_guest(&self) -> bool {
        self.is_guest
    }

    pub const fn domain_id(&self) -> Option<i64> {
        self.domain_id
    }

    pub fn groups(&self) -> &GroupMembership {
        &self.groups
    }

    pub fn entitlements(&self) -> &BTreeSet<String> {
        &self.entitlements
    }

    pub fn has_entitlement(&self, app: &str) -> bool {
        self.entitlements.contains(app)
    }

    pub const fn generation(&self) -> Generation {
        self.generation
    }

    pub const fn impersonator(&self) -> Option<ActorId> {
        self.impersonator
    }

    pub fn audit_meta(&self) -> &AuditMeta {
        &self.audit_meta
    }

    pub(crate) fn verified_user(&self) -> VerifiedUser {
        match self.agent_grant_id.as_deref() {
            Some(gid) => setjoin_pg::mint::agent_user(
                setjoin_pg_mint::AUTHORITY,
                self.user,
                self.generation,
                gid.to_owned(),
            ),
            None => setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, self.user, self.generation),
        }
    }
}

/// Verified personal or OAuth agent principal minted exclusively from [`GateAdmission`]
/// on `ProtocolSurface::Agent`.
///
/// Security invariants:
/// - Guests are always refused before minting.
/// - `scopes` holds ONLY the live intersection `user_permissions ∩ grant_scopes ∩ org_policy`.
/// - Cannot mint [`AdminPrincipal`], [`AdminPermissionProof`], `AdminReadTx`, or `AdminWriteTx`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPrincipal {
    user: ActorId,
    grant_id: String,
    client_id: String,
    token_kind: String,
    scopes: BTreeSet<String>,
    allow_delegated_mailboxes: bool,
    domain_id: Option<i64>,
    groups: Arc<GroupMembership>,
    entitlements: BTreeSet<String>,
    generation: Generation,
    audit_meta: AuditMeta,
}

impl AgentPrincipal {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        user: ActorId,
        grant_id: String,
        client_id: String,
        token_kind: String,
        scopes: BTreeSet<String>,
        allow_delegated_mailboxes: bool,
        domain_id: Option<i64>,
        groups: Arc<GroupMembership>,
        entitlements: BTreeSet<String>,
        generation: Generation,
        audit_meta: AuditMeta,
    ) -> Self {
        Self {
            user,
            grant_id,
            client_id,
            token_kind,
            scopes,
            allow_delegated_mailboxes,
            domain_id,
            groups,
            entitlements,
            generation,
            audit_meta,
        }
    }

    pub const fn user(&self) -> ActorId {
        self.user
    }

    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn token_kind(&self) -> &str {
        &self.token_kind
    }

    pub fn scopes(&self) -> &BTreeSet<String> {
        &self.scopes
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }

    pub const fn allow_delegated_mailboxes(&self) -> bool {
        self.allow_delegated_mailboxes
    }

    pub const fn domain_id(&self) -> Option<i64> {
        self.domain_id
    }

    pub fn groups(&self) -> &GroupMembership {
        &self.groups
    }

    pub fn entitlements(&self) -> &BTreeSet<String> {
        &self.entitlements
    }

    pub fn has_entitlement(&self, app: &str) -> bool {
        self.entitlements.contains(app)
    }

    pub const fn generation(&self) -> Generation {
        self.generation
    }

    pub fn audit_meta(&self) -> &AuditMeta {
        &self.audit_meta
    }

    pub(crate) fn verified_user(&self) -> VerifiedUser {
        setjoin_pg::mint::agent_user(
            setjoin_pg_mint::AUTHORITY,
            self.user,
            self.generation,
            self.grant_id.clone(),
        )
    }
}

/// Verified live-RBAC admin principal.
///
/// Security invariants:
/// - Guests and impersonated sessions (`act.is_some()`) are always refused.
/// - `enforced_domain_scope` is the **narrowest non-NULL**
///   `MIN(COALESCE(ra.domain_override, rg.domain_scope))` across active
///   assignments — NEVER widened by `broadest_scope` (`admin_effective_authority`).
/// - Dormant JIT-eligible assignments (`NOT admin_assignment_active(ra.eligible, ra.activated_until)`)
///   are excluded.
/// - When `dengbao.sod_mode` is ON, any unclassified role (`sod_class IS NULL`),
///   unclassifiable permission (`users.impersonate` / unknown perm), Super Admin
///   role spanning >=2 exclusive classes, or principal spanning >1 distinct class
///   is refused fail-closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPrincipal {
    actor: ActorId,
    generation: Generation,
    role_group_ids: Vec<i64>,
    permissions: BTreeSet<String>,
    global_permissions: BTreeSet<String>,
    agent_audit: agent_audit::AgentAuditAssignments,
    /// Narrowest non-NULL domain restriction to ENFORCE on requests
    /// (`MIN(COALESCE(ra.domain_override, rg.domain_scope))`).
    enforced_domain_scope: Option<i64>,
    /// Broadest reach domain (`None` if ANY active assignment is global, else
    /// `MIN(eff_scope)`), used ONLY for target-protection checks.
    broadest_scope: Option<i64>,
    /// Broadest OU reach (`None` if ANY active assignment has `scope_type IS NULL`).
    ou_reach: Option<Vec<String>>,
    /// True iff the actor holds ANY active object-unrestricted (`scope_type IS NULL`) grant.
    is_unconfined: bool,
    sod_enforced: bool,
    active_sod_classes: BTreeSet<String>,
    groups: Arc<GroupMembership>,
    audit_meta: AuditMeta,
}

impl AdminPrincipal {
    pub const fn actor(&self) -> ActorId {
        self.actor
    }

    pub const fn generation(&self) -> Generation {
        self.generation
    }

    pub fn role_group_ids(&self) -> &[i64] {
        &self.role_group_ids
    }

    pub fn permissions(&self) -> &BTreeSet<String> {
        &self.permissions
    }

    pub fn global_permissions(&self) -> &BTreeSet<String> {
        &self.global_permissions
    }

    /// Narrowest non-NULL domain scope to ENFORCE (exact parity with
    /// `admin-identity::authority` & `platform::authority`). `None` means global.
    pub const fn enforced_domain_scope(&self) -> Option<i64> {
        self.enforced_domain_scope
    }

    /// Broadest domain reach for target-protection checks only.
    pub const fn broadest_scope(&self) -> Option<i64> {
        self.broadest_scope
    }

    /// Broadest OU subtree paths for target-protection checks only.
    pub fn ou_reach(&self) -> Option<&[String]> {
        self.ou_reach.as_deref()
    }

    /// True iff any active assignment has `scope_type IS NULL`.
    pub const fn is_unconfined(&self) -> bool {
        self.is_unconfined
    }

    pub const fn sod_enforced(&self) -> bool {
        self.sod_enforced
    }

    pub fn active_sod_classes(&self) -> &BTreeSet<String> {
        &self.active_sod_classes
    }

    pub fn groups(&self) -> &GroupMembership {
        &self.groups
    }

    pub fn audit_meta(&self) -> &AuditMeta {
        &self.audit_meta
    }

    pub fn has_permission(&self, perm: &str) -> bool {
        self.permissions.contains(perm)
    }

    pub fn allows_any(&self, wanted: &[&str]) -> bool {
        wanted.iter().any(|p| self.permissions.contains(*p))
    }

    pub fn global_any(&self, wanted: &[&str]) -> bool {
        wanted.iter().any(|p| self.global_permissions.contains(*p))
    }

    /// True when the route requires a global-only permission (`audit.read` /
    /// `audit.export`) and this principal has a domain restriction.
    pub fn refused_for_scope(&self, required: &[&str]) -> bool {
        self.enforced_domain_scope.is_some()
            && required.iter().any(|p| GLOBAL_ONLY_PERMISSIONS.contains(p))
    }

    /// Mint a sealed RBAC [`AdminPermissionProof`] after verifying this admin
    /// holds `perm` and satisfies global-only scope restrictions (#546a).
    pub fn require_permission(&self, perm: &str) -> Result<AdminPermissionProof, PrincipalError> {
        self.require_any_permission(&[perm])
    }

    /// Mint a sealed RBAC [`AdminPermissionProof`] after verifying this admin
    /// holds at least one of `required` and satisfies global-only scope rules.
    pub fn require_any_permission(
        &self,
        required: &[&str],
    ) -> Result<AdminPermissionProof, PrincipalError> {
        if required.is_empty() {
            return Err(PrincipalError::Forbidden("admin permission required"));
        }
        if self.refused_for_scope(required) {
            return Err(PrincipalError::Forbidden(
                "global admin scope required for permission",
            ));
        }
        if !required.iter().any(|&perm| {
            if GLOBAL_ONLY_PERMISSIONS.contains(&perm) {
                self.global_permissions.contains(perm)
            } else {
                self.has_permission(perm)
            }
        }) {
            return Err(PrincipalError::Forbidden(
                "missing required admin permission",
            ));
        }
        Ok(AdminPermissionProof {
            verified: self.verified_admin(),
            enforced_domain_scope: self.enforced_domain_scope,
            sod_enforced: self.sod_enforced,
        })
    }

    /// Mint a sealed RBAC [`AdminPermissionProof`] requiring an unrestricted
    /// global assignment holding at least one of `required`.
    pub fn require_global_permission(
        &self,
        required: &[&str],
    ) -> Result<AdminPermissionProof, PrincipalError> {
        if required.is_empty() {
            return Err(PrincipalError::Forbidden(
                "global admin permission required",
            ));
        }
        if self.enforced_domain_scope.is_some() || !self.global_any(required) {
            return Err(PrincipalError::Forbidden(
                "unrestricted global admin permission required",
            ));
        }
        Ok(AdminPermissionProof {
            verified: self.verified_admin(),
            enforced_domain_scope: None,
            sod_enforced: self.sod_enforced,
        })
    }

    pub(crate) fn verified_admin(&self) -> VerifiedAdmin {
        setjoin_pg::mint::admin(setjoin_pg_mint::AUTHORITY, self.actor, self.generation)
    }
}

/// Sealed RBAC permission proof minted exclusively from [`AdminPrincipal`]
/// (`require_permission` / `require_any_permission` / `require_global_permission`).
///
/// Required by [`TxFactory`] before vending any cross-tenant `AdminReadTx`,
/// `AdminSensitiveRead`, or `AdminWriteTx` over [`AdminWorkerPool`] (#546a).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPermissionProof {
    verified: VerifiedAdmin,
    enforced_domain_scope: Option<i64>,
    sod_enforced: bool,
}

impl AdminPermissionProof {
    pub const fn actor(&self) -> ActorId {
        self.verified.actor()
    }

    pub const fn generation(&self) -> Generation {
        self.verified.generation()
    }

    pub const fn enforced_domain_scope(&self) -> Option<i64> {
        self.enforced_domain_scope
    }

    pub const fn sod_enforced(&self) -> bool {
        self.sod_enforced
    }

    pub(crate) fn verified(&self) -> &VerifiedAdmin {
        &self.verified
    }
}

// ---------------------------------------------------------------------------
// SoD classification matching mailserver/sql/reducers/admin_sod_precheck.sql
// ---------------------------------------------------------------------------

/// Exact mirror of `perm_class_map` in `mailserver/sql/reducers/admin_sod_precheck.sql`.
/// Empty slice means a no-class (unclassifiable) permission such as `users.impersonate`.
pub(crate) fn perm_sod_classes(perm: &str) -> &'static [&'static str] {
    match perm {
        "users.read" | "exchange.assessment.read" => &["system", "security", "audit"],
        "compliance.read" => &["security", "audit"],
        "users.create"
        | "users.delete"
        | "domains.read"
        | "domains.write"
        | "queue.read"
        | "queue.write"
        | "backup.read"
        | "backup.write"
        | "system.config"
        | "system.upgrade"
        | "mail.pipeline"
        | "reports.read"
        | "mail.offline_policy"
        | "exchange.assessment.run"
        | "exchange.assessment.delete" => &["system"],
        "users.suspend"
        | "users.password_reset"
        | "roles.manage"
        | "security.write"
        | "mail.security"
        | "identity.write"
        | "mam.write"
        | "compliance.write"
        | "scope_sets.manage"
        | "approvals.view"
        | "approvals.manage"
        | "exchange.assessment.decide"
        | "exchange.assessment.publish"
        | "sharing.read"
        | "sharing.manage"
        | "access.policy_read"
        | "access.policy_write" => &["security"],
        "audit.read"
        | "audit.export"
        | "mam.read"
        | "exchange.assessment.attest"
        | "exchange.assessment.audit" => &["audit"],
        _ => &[],
    }
}

fn check_sod_violations(
    roles: &[(i64, Option<String>, Vec<String>)],
) -> Result<BTreeSet<String>, PrincipalError> {
    let mut classes = BTreeSet::new();
    let mut role_level_violation: Option<&'static str> = None;

    for (_role_id, sod_class, perms) in roles {
        let mut has_noclass = false;
        let mut exclusive_classes = BTreeSet::new();
        for p in perms {
            let mapped = perm_sod_classes(p);
            if mapped.is_empty() {
                has_noclass = true;
            } else if mapped.len() == 1 {
                exclusive_classes.insert(mapped[0]);
            }
        }
        // Priority order per admin_sod_precheck.sql:
        // 1. cross_class (checked across all roles below)
        // 2. super_admin_role (exclusive_class_count >= 2)
        // 3. unclassifiable_perm
        // 4. unclassified_role (sod_class IS NULL)
        if exclusive_classes.len() >= 2 {
            role_level_violation = Some("super_admin_role");
        } else if has_noclass && role_level_violation != Some("super_admin_role") {
            role_level_violation = Some("unclassifiable_perm");
        } else if sod_class.as_deref().is_none_or(str::is_empty) && role_level_violation.is_none() {
            role_level_violation = Some("unclassified_role");
        }
        if let Some(c) = sod_class.as_deref().filter(|s| !s.is_empty()) {
            classes.insert(c.to_owned());
        }
    }

    if classes.len() > 1 {
        return Err(PrincipalError::SodViolation("cross_class"));
    }
    if let Some(violation) = role_level_violation {
        return Err(PrincipalError::SodViolation(violation));
    }
    Ok(classes)
}

// ---------------------------------------------------------------------------
// TxFactory (privately owns AppPool, mints #540 handles from sealed principals)
// ---------------------------------------------------------------------------

/// Capability-gated database transaction factory.
///
/// Wraps `#540`'s [`AppPool`] (`setjoin_app`, `NOBYPASSRLS`) for all tenant
/// mailbox/user transactions alongside an encapsulated [`AdminWorkerPool`]
/// (`setjoin_worker`, `BYPASSRLS`) for RBAC-proved cross-tenant admin
/// transactions and private pre-auth credential proofs (#546a).
#[derive(Clone)]
pub struct TxFactory {
    pool: AppPool,
    admin_pool: Option<AdminWorkerPool>,
    groups: Arc<GroupResolver>,
}

impl TxFactory {
    /// Construct an app-only factory without a membership listener.
    pub fn new(pool: AppPool) -> Self {
        Self::without_listener(pool, None)
    }

    /// Construct a runtime factory without a membership listener. Each admission
    /// reads the current group memberships from the request pool.
    pub fn without_listener(pool: AppPool, admin_pool: Option<AdminWorkerPool>) -> Self {
        let groups =
            Arc::new(GroupResolver::new(pool.clone()).with_limits(0, std::time::Duration::ZERO));
        Self {
            pool,
            admin_pool,
            groups,
        }
    }

    /// Construct a `TxFactory` sharing an externally-managed [`GroupResolver`]
    /// (for example, one subscribed to `group_membership_changed` over `DB_DIRECT_DSN`).
    pub fn with_group_resolver(pool: AppPool, groups: Arc<GroupResolver>) -> Self {
        Self {
            pool,
            admin_pool: None,
            groups,
        }
    }

    /// Canonical composition-root constructor wiring both `AppPool` (`setjoin_app`,
    /// `NOBYPASSRLS`) and encapsulated `AdminWorkerPool` (`setjoin_worker`,
    /// `BYPASSRLS`) plus the shared [`GroupResolver`] (#546a).
    pub fn with_admin_pool(
        pool: AppPool,
        admin_pool: AdminWorkerPool,
        groups: Arc<GroupResolver>,
    ) -> Self {
        Self {
            pool,
            admin_pool: Some(admin_pool),
            groups,
        }
    }

    pub fn has_admin_worker_pool(&self) -> bool {
        self.admin_pool.is_some()
    }

    pub(crate) fn admin_worker_pool(&self) -> Option<&AdminWorkerPool> {
        self.admin_pool.as_ref()
    }

    pub fn group_resolver(&self) -> &Arc<GroupResolver> {
        &self.groups
    }

    /// Borrow the underlying long-lived `AppPool` (`setjoin_app`).
    pub fn app_pool(&self) -> &AppPool {
        &self.pool
    }

    /// Record a JMAP dispatch `app_blocked` audit row (no IP) on the long-lived `AppPool`.
    pub async fn audit_app_blocked_without_ip(
        &self,
        principal: &UserPrincipal,
        app: &str,
    ) -> Result<(), StatementFailure> {
        self.pool
            .audit_app_blocked_without_ip(&principal.verified_user(), app)
            .await
    }

    /// Record an independent best-effort `app_blocked` audit row with client IP.
    pub async fn audit_app_blocked(
        &self,
        principal: &UserPrincipal,
        app: &str,
        ip: &str,
    ) -> Result<(), StatementFailure> {
        self.pool
            .audit_app_blocked(&principal.verified_user(), app, ip)
            .await
    }

    /// Record a best-effort authentication event in `auth_event_log` on the long-lived `AppPool`.
    pub async fn record_auth_event(
        &self,
        user: Option<i64>,
        event: &str,
        provider: &str,
        email: Option<&str>,
        ip: Option<&str>,
        details: Option<&str>,
    ) -> Result<(), StatementFailure> {
        self.pool
            .record_auth_event(user, event, provider, email, ip, details)
            .await
    }

    /// Run a 1-RTT `BEGIN READ ONLY` public/system contract query (`SqlScope::AuthPreScope`)
    /// on `AppPool` (`setjoin_app`, `NOBYPASSRLS`) with empty tenant GUCs.
    pub async fn run_public_read_contract(
        &self,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.pool.run_public_read_contract(contract, values).await
    }

    /// Mint a sealed [`UserPrincipal`] from an already-admitted [`crate::Authorized`] session.
    pub async fn mint_user_from_authorized(
        &self,
        auth: &crate::Authorized,
        client_ip: &str,
    ) -> Result<UserPrincipal, PrincipalError> {
        let ctx = auth.context();
        let actor = ActorId::new(ctx.user_id()).map_err(|_| PrincipalError::InvalidTarget)?;
        let impersonator = ctx.actor_id().and_then(|id| ActorId::new(id).ok());
        self.mint_user_principal(
            actor,
            ctx.is_guest(),
            Generation(1),
            impersonator,
            BTreeSet::new(),
            AuditMeta::new(ctx.email(), client_ip),
        )
        .await
    }

    /// Mint a sealed [`MailboxPrincipal`] for the admitted session's own primary mailbox.
    pub async fn mint_primary_mailbox_from_authorized(
        &self,
        auth: &crate::Authorized,
        client_ip: &str,
    ) -> Result<MailboxPrincipal, PrincipalError> {
        let mailbox = MailboxId::new(auth.context().mailbox_id())
            .map_err(|_| PrincipalError::Forbidden("no primary mailbox"))?;
        self.mint_mailbox_from_authorized(auth, mailbox, client_ip)
            .await
    }

    /// Mint a sealed [`MailboxPrincipal`] for an explicit target mailbox (owner or delegate)
    /// from an already-admitted [`crate::Authorized`] session.
    pub async fn mint_mailbox_from_authorized(
        &self,
        auth: &crate::Authorized,
        mailbox: MailboxId,
        client_ip: &str,
    ) -> Result<MailboxPrincipal, PrincipalError> {
        let ctx = auth.context();
        let actor = ActorId::new(ctx.user_id()).map_err(|_| PrincipalError::InvalidTarget)?;
        let impersonator = ctx.actor_id().and_then(|id| ActorId::new(id).ok());
        self.mint_mailbox_principal(
            actor,
            mailbox,
            ctx.is_guest(),
            Generation(1),
            impersonator,
            AuditMeta::new(ctx.email(), client_ip),
            None,
        )
        .await
    }

    /// Mint a sealed [`AdminPrincipal`] from an already-admitted [`crate::Authorized`] session
    /// using live JIT/SoD-enforced DB role assignments.
    pub async fn mint_admin_from_authorized(
        &self,
        auth: &crate::Authorized,
        client_ip: &str,
    ) -> Result<AdminPrincipal, PrincipalError> {
        let ctx = auth.context();
        let actor = ActorId::new(ctx.user_id()).map_err(|_| PrincipalError::InvalidTarget)?;
        let impersonator = ctx.actor_id().and_then(|id| ActorId::new(id).ok());
        self.mint_admin_principal(
            actor,
            ctx.is_guest(),
            Generation(1),
            impersonator,
            AuditMeta::new(ctx.email(), client_ip),
        )
        .await
    }

    /// Mint a sealed [`UserPrincipal`] for a verified non-JWT capability actor
    /// (such as a DB-verified WOPI launch token or HMAC approval-email token).
    pub async fn mint_capability_user(
        &self,
        actor: ActorId,
        email: &str,
        client_ip: &str,
    ) -> Result<UserPrincipal, PrincipalError> {
        self.mint_user_principal(
            actor,
            false,
            Generation(1),
            None,
            BTreeSet::new(),
            AuditMeta::new(email, client_ip),
        )
        .await
    }

    /// Mint a sealed [`MailboxPrincipal`] for a verified non-JWT capability actor's
    /// primary mailbox (e.g., HMAC approval-email link).
    pub async fn mint_capability_primary_mailbox(
        &self,
        actor: ActorId,
        email: &str,
        client_ip: &str,
    ) -> Result<MailboxPrincipal, PrincipalError> {
        let verified_user =
            setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
        let actor_id = actor.get();
        let rows = self
            .pool
            .run_user_read_pipelined(
                &verified_user,
                "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary LIMIT 1",
                &[(&actor_id, Type::INT8)],
            )
            .await?;
        let mb_id: i64 = rows
            .first()
            .and_then(|r| r.try_get(0).ok())
            .ok_or(PrincipalError::Forbidden("no primary mailbox"))?;
        let mailbox = MailboxId::new(mb_id).map_err(|_| PrincipalError::InvalidTarget)?;
        self.mint_mailbox_principal(
            actor,
            mailbox,
            false,
            Generation(1),
            None,
            AuditMeta::new(email, client_ip),
            None,
        )
        .await
    }

    /// Mint a sealed [`MailboxPrincipal`] for a verified non-JWT capability actor
    /// targeting a specific mailbox (e.g., IMAP `SELECT`/`EXAMINE` on a secondary
    /// owned mailbox). Live-verifies ownership/delegation and mailbox lifecycle.
    pub async fn mint_capability_mailbox(
        &self,
        actor: ActorId,
        mailbox: MailboxId,
        email: &str,
        client_ip: &str,
    ) -> Result<MailboxPrincipal, PrincipalError> {
        self.mint_mailbox_principal(
            actor,
            mailbox,
            false,
            Generation(1),
            None,
            AuditMeta::new(email, client_ip),
            None,
        )
        .await
    }

    fn require_admin_pool(&self) -> Result<&AdminWorkerPool, StatementFailure> {
        self.admin_pool.as_ref().ok_or_else(|| StatementFailure {
            sqlstate: None,
            hint: None,
            message: "admin worker pool not configured".into(),
        })
    }

    // ---- Internal principal minting helpers (called only by PolicyGate) ----

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn mint_mailbox_principal(
        &self,
        actor: ActorId,
        target_mailbox: MailboxId,
        is_guest: bool,
        generation: Generation,
        impersonator: Option<ActorId>,
        audit_meta: AuditMeta,
        agent_grant_id: Option<String>,
    ) -> Result<MailboxPrincipal, PrincipalError> {
        if is_guest {
            return Err(PrincipalError::GuestRefused);
        }
        let verified_user = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, generation);
        let mut tx = self.pool.begin_user_read(&verified_user).await?;
        let target_id = target_mailbox.get();
        let actor_id = actor.get();

        // Uncached live check on mailbox existence, owner, and lifecycle status.
        let mb_rows = tx
            .query(
                "SELECT user_id, enabled AND mailbox_lifecycle_access_allowed(id) \
                   FROM mailboxes WHERE id = $1",
                &[(&target_id, Type::INT8)],
            )
            .await?;
        let Some(mb_row) = mb_rows.first() else {
            let _ = tx.finish().await;
            return Err(PrincipalError::Forbidden("mailbox not found"));
        };
        let owner_user_id: Option<i64> = mb_row
            .try_get(0)
            .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
        let lifecycle_allowed: Option<bool> = mb_row
            .try_get(1)
            .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;

        let authority = if owner_user_id == Some(actor_id) {
            MailboxAuthority::Owner
        } else {
            // Uncached live read on mailbox_delegates (FORCE RLS uses app.current_user_id = actor).
            let del_rows = tx
                .query(
                    "SELECT permission FROM mailbox_delegates \
                      WHERE mailbox_id = $1 AND user_id = $2",
                    &[(&target_id, Type::INT8), (&actor_id, Type::INT8)],
                )
                .await?;
            let mut perms = BTreeSet::new();
            for row in &del_rows {
                let raw: String = row
                    .try_get(0)
                    .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
                if let Some(p) = DelegatePermission::parse(&raw) {
                    perms.insert(p);
                }
            }
            if perms.is_empty() {
                let _ = tx.finish().await;
                return Err(PrincipalError::Forbidden("no grant on target mailbox"));
            }
            MailboxAuthority::Delegated(perms)
        };
        tx.finish().await?;

        if lifecycle_allowed != Some(true) {
            return Err(PrincipalError::MailboxBlocked);
        }

        let groups = self.groups.resolve(actor_id).await?;
        Ok(MailboxPrincipal::new(
            actor,
            target_mailbox,
            authority,
            generation,
            groups,
            impersonator,
            audit_meta,
            agent_grant_id,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn mint_user_principal(
        &self,
        actor: ActorId,
        is_guest: bool,
        generation: Generation,
        impersonator: Option<ActorId>,
        entitlements: BTreeSet<String>,
        audit_meta: AuditMeta,
    ) -> Result<UserPrincipal, PrincipalError> {
        let verified_user = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, generation);
        let actor_id = actor.get();
        let rows = self
            .pool
            .run_user_read_pipelined(
                &verified_user,
                "SELECT domain_id FROM users WHERE id = $1",
                &[(&actor_id, Type::INT8)],
            )
            .await?;
        let domain_id: Option<i64> = rows
            .first()
            .and_then(|r| r.try_get::<_, Option<i64>>(0).ok().flatten());
        let groups = self.groups.resolve(actor_id).await?;
        Ok(UserPrincipal::new(
            actor,
            is_guest,
            domain_id,
            groups,
            entitlements,
            generation,
            impersonator,
            audit_meta,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn mint_agent_principal(
        &self,
        actor: ActorId,
        is_guest: bool,
        grant_id: String,
        client_id: String,
        token_kind: String,
        scopes: BTreeSet<String>,
        allow_delegated_mailboxes: bool,
        generation: Generation,
        entitlements: BTreeSet<String>,
        audit_meta: AuditMeta,
    ) -> Result<AgentPrincipal, PrincipalError> {
        if is_guest {
            return Err(PrincipalError::GuestRefused);
        }
        let verified_user = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, generation);
        let actor_id = actor.get();
        let rows = self
            .pool
            .run_user_read_pipelined(
                &verified_user,
                "SELECT domain_id FROM users WHERE id = $1 AND enabled = TRUE",
                &[(&actor_id, Type::INT8)],
            )
            .await?;
        let Some(row) = rows.first() else {
            return Err(PrincipalError::Forbidden(
                "user account disabled or missing",
            ));
        };
        let domain_id: Option<i64> = row.try_get::<_, Option<i64>>(0).ok().flatten();
        let groups = self.groups.resolve(actor_id).await?;
        Ok(AgentPrincipal::new(
            actor,
            grant_id,
            client_id,
            token_kind,
            scopes,
            allow_delegated_mailboxes,
            domain_id,
            groups,
            entitlements,
            generation,
            audit_meta,
        ))
    }

    pub(crate) async fn mint_admin_principal(
        &self,
        actor: ActorId,
        is_guest: bool,
        generation: Generation,
        impersonator: Option<ActorId>,
        audit_meta: AuditMeta,
    ) -> Result<AdminPrincipal, PrincipalError> {
        if is_guest {
            return Err(PrincipalError::GuestRefused);
        }
        if impersonator.is_some() {
            return Err(PrincipalError::ImpersonationRefused);
        }

        let verified_user = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, generation);
        let actor_id = actor.get();
        // Single live query over active, unexpired, JIT-activated role assignments
        // plus dengbao.sod_mode toggle. Never falls back to JWT claims on error.
        const ADMIN_LIVE_SQL: &str = "\
SELECT ra.role_group_id, \
       rg.permissions, \
       COALESCE(ra.domain_override, rg.domain_scope) AS eff_scope, \
       ra.scope_type, \
       sd.path AS ou_path, \
       rg.sod_class, \
       COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'dengbao.sod_mode'), FALSE) AS sod_mode, \
       sd.id AS ou_id \
  FROM admin_role_assignments ra \
  JOIN admin_role_groups rg ON rg.id = ra.role_group_id \
  LEFT JOIN departments sd ON ra.scope_type = 'ou' AND sd.id = ra.scope_id \
 WHERE ra.user_id = $1 \
   AND (ra.expires_at IS NULL OR ra.expires_at > now()) \
   AND admin_assignment_active(ra.eligible, ra.activated_until) \
 ORDER BY ra.role_group_id";

        let rows = self
            .pool
            .run_user_read_pipelined(&verified_user, ADMIN_LIVE_SQL, &[(&actor_id, Type::INT8)])
            .await?;

        if rows.is_empty() {
            return Err(PrincipalError::Forbidden(
                "no active governed admin role assignments",
            ));
        }

        let mut role_group_ids = Vec::new();
        let mut seen_roles: BTreeMap<i64, (Option<String>, Vec<String>)> = BTreeMap::new();
        let mut permissions = BTreeSet::new();
        let mut global_permissions = BTreeSet::new();
        let mut agent_audit = agent_audit::AgentAuditAssignments::default();
        let mut min_non_null_domain: Option<i64> = None;
        let mut has_global_domain = false;
        let mut has_unconfined = false;
        let mut ou_paths = BTreeSet::new();
        let mut sod_enforced = false;

        for row in &rows {
            let role_id: i64 = row
                .try_get(0)
                .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
            let perms: Vec<String> = row
                .try_get(1)
                .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
            let eff_scope: Option<i64> = row
                .try_get(2)
                .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
            let scope_type: Option<String> = row
                .try_get(3)
                .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
            let ou_path: Option<String> = row
                .try_get(4)
                .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
            let sod_class: Option<String> = row
                .try_get(5)
                .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
            sod_enforced = row
                .try_get(6)
                .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;

            if let std::collections::btree_map::Entry::Vacant(entry) = seen_roles.entry(role_id) {
                role_group_ids.push(role_id);
                entry.insert((sod_class, perms.clone()));
            }

            let ou_id: Option<i64> = row
                .try_get(7)
                .map_err(|e| PrincipalError::Unavailable(e.to_string()))?;
            agent_audit.record(&perms, scope_type.as_deref(), ou_id, ou_path.as_deref());
            let is_global_assignment = eff_scope.is_none() && scope_type.is_none();
            for p in &perms {
                permissions.insert(p.clone());
                if is_global_assignment {
                    global_permissions.insert(p.clone());
                }
            }

            match eff_scope {
                Some(domain) => {
                    min_non_null_domain = Some(match min_non_null_domain {
                        Some(cur) => cur.min(domain),
                        None => domain,
                    });
                }
                None => {
                    has_global_domain = true;
                }
            }

            if scope_type.is_none() {
                has_unconfined = true;
            } else if let Some(path) = ou_path {
                ou_paths.insert(path);
            }
        }

        // Narrowest non-NULL wins for ENFORCEMENT (never widened by global roles!).
        let enforced_domain_scope = min_non_null_domain;
        // Broadest reach for target-protection checks only.
        let broadest_scope = if has_global_domain {
            None
        } else {
            min_non_null_domain
        };
        let ou_reach = if has_unconfined || ou_paths.is_empty() {
            None
        } else {
            Some(ou_paths.into_iter().collect())
        };

        let role_facts: Vec<(i64, Option<String>, Vec<String>)> = seen_roles
            .into_iter()
            .map(|(id, (cls, perms))| (id, cls, perms))
            .collect();
        let active_sod_classes = if sod_enforced {
            check_sod_violations(&role_facts)?
        } else {
            role_facts
                .iter()
                .filter_map(|(_, cls, _)| {
                    cls.as_deref().filter(|s| !s.is_empty()).map(str::to_owned)
                })
                .collect()
        };

        let groups = self.groups.resolve(actor_id).await?;
        Ok(AdminPrincipal {
            actor,
            generation,
            role_group_ids,
            permissions,
            global_permissions,
            agent_audit,
            enforced_domain_scope,
            broadest_scope,
            ou_reach,
            is_unconfined: has_unconfined,
            sod_enforced,
            active_sod_classes,
            groups,
            audit_meta,
        })
    }

    // ---- Mailbox transactions (strictly capability-gated) ----

    /// Begin a `MailboxTx<ReadOnly>` from a verified [`ReadCapability`].
    pub async fn begin_mailbox_read(
        &self,
        cap: &ReadCapability,
    ) -> Result<MailboxTx<ReadOnly>, StatementFailure> {
        self.pool.begin_mailbox_read(cap.verified_for(None)?).await
    }

    /// Begin a `REPEATABLE READ` `MailboxTx<ReadOnly>` from a verified [`ReadCapability`].
    pub async fn begin_mailbox_read_repeatable(
        &self,
        cap: &ReadCapability,
    ) -> Result<MailboxTx<ReadOnly>, StatementFailure> {
        self.pool
            .begin_mailbox_read_repeatable(cap.verified_for(None)?)
            .await
    }

    /// Run a 1-RTT pipelined `BEGIN READ ONLY` mailbox query from a [`ReadCapability`].
    pub async fn run_mailbox_read_pipelined(
        &self,
        cap: &ReadCapability,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.pool
            .run_mailbox_read_pipelined(cap.verified_for(None)?, sql, params)
            .await
    }

    /// Run a 1-RTT pipelined `BEGIN READ ONLY` mailbox [`SqlContract`] query.
    pub async fn run_mailbox_read_contract(
        &self,
        cap: &ReadCapability,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        let verified = cap.verified_for(Some(contract))?;
        self.pool
            .run_mailbox_read_contract(verified, contract, values)
            .await
    }

    /// No caller SQL, raw patch, transaction handle or callback crosses this boundary.
    pub async fn run_mailbox_set_seen(
        &self,
        cap: &SetSeenCapability,
        envelope: &CommandEnvelope<SetSeenUpdates>,
        deadline: Instant,
    ) -> CommandOutcome<String, StatementFailure> {
        let updates = &envelope.command;
        let invalid = || StatementFailure {
            sqlstate: None,
            hint: None,
            message: "invalid Seen batch or result".into(),
        };
        if !(1..=SetSeenUpdates::MAX_MESSAGES).contains(&updates.flags.len()) {
            return CommandOutcome::RolledBack(Rejection::Body(invalid()));
        }
        let (ids, flags): (Vec<i64>, Vec<bool>) = updates
            .flags
            .iter()
            .map(|(id, flag)| (id.get(), *flag))
            .unzip();
        self.pool
            .run_mailbox_write_contract_pipelined(
                envelope,
                &cap.verified,
                deadline,
                &SET_SEEN,
                &[
                    &cap.verified.mailbox().get(),
                    &cap.verified.actor().get(),
                    &setjoin_pg::operation_hex(envelope.operation),
                    &ids,
                    &flags,
                    &updates.if_in_state,
                ],
                |rows| match rows.as_slice() {
                    [row] if row.len() == 1 => row.try_get(0).map_err(|_| invalid()),
                    _ => Err(invalid()),
                },
            )
            .await
    }

    /// Run a 1-RTT pipelined `BEGIN READ WRITE` mailbox [`SqlContract`] write.
    pub async fn run_mailbox_write_contract_pipelined<C, T, P>(
        &self,
        cap: &MutateCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_contract_pipelined(
                envelope,
                cap.verified(),
                deadline,
                contract,
                values,
                project,
            )
            .await
    }

    /// Run a 1-RTT pipelined `BEGIN READ ONLY` calendar [`SqlContract`] query.
    pub async fn run_calendar_read_contract(
        &self,
        cap: &CalendarCapability,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.pool
            .run_mailbox_read_contract(cap.verified(), contract, values)
            .await
    }

    /// Run a 1-RTT pipelined `BEGIN READ WRITE` calendar write from a [`CalendarCapability`].
    pub async fn run_calendar_write_pipelined<C, T, P>(
        &self,
        cap: &CalendarCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        sql: &'static str,
        params: &[Param<'_>],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_pipelined(envelope, cap.verified(), deadline, sql, params, project)
            .await
    }

    /// Run a 1-RTT pipelined `BEGIN READ WRITE` calendar [`SqlContract`] write.
    pub async fn run_calendar_write_contract_pipelined<C, T, P>(
        &self,
        cap: &CalendarCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_contract_pipelined(
                envelope,
                cap.verified(),
                deadline,
                contract,
                values,
                project,
            )
            .await
    }

    /// Run an interactive `MailboxTx<ReadWrite>` strictly from a [`MutateCapability`]
    /// (`Owner | full_access` ONLY).
    pub async fn run_mailbox_write<C, T, E, F>(
        &self,
        cap: &MutateCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, E>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, E>,
    {
        self.pool
            .run_mailbox_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Run a 1-RTT pipelined mailbox write strictly from a [`MutateCapability`].
    pub async fn run_mailbox_write_pipelined<C, T, P>(
        &self,
        cap: &MutateCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        sql: &'static str,
        params: &[Param<'_>],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_pipelined(envelope, cap.verified(), deadline, sql, params, project)
            .await
    }

    /// Run a 1-RTT pipelined audited-read contract (`email_get` + `mailbox_audit_log`,
    /// `continuity_recovery_receipt_context`) strictly from a [`ReadCapability`]
    /// on `AppPool` (`setjoin_app`, `NOBYPASSRLS`). Preserves the compile-fail
    /// separation preventing [`ReadCapability`] from calling `run_mailbox_write`.
    pub async fn run_mailbox_audited_read_contract<C, T, P>(
        &self,
        cap: &ReadCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        let verified = match cap.verified_for(None) {
            Ok(verified) => verified,
            Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
        };
        self.pool
            .run_mailbox_audited_read_contract_pipelined(
                envelope, verified, deadline, contract, values, project,
            )
            .await
    }

    /// Record an `email_decrypt_read` audit row for a read-authorized mailbox access.
    pub async fn record_email_decrypt_audit(
        &self,
        cap: &ReadCapability,
        envelope: &CommandEnvelope<()>,
        deadline: Instant,
        message_id: i64,
    ) -> CommandOutcome<(), StatementFailure> {
        let verified = match cap.verified_for(None) {
            Ok(verified) => verified,
            Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
        };
        let mailbox_id = cap.mailbox().get();
        let actor_user_id = cap.actor().get();
        self.pool
            .run_mailbox_write(envelope, verified, deadline, async move |tx| {
                tx.execute(
                    "INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, message_id) \
                     VALUES ($1, $2, 'email_decrypt_read', $3)",
                    &[
                        (&mailbox_id, Type::INT8),
                        (&actor_user_id, Type::INT8),
                        (&message_id, Type::INT8),
                    ],
                )
                .await
                .map(|_| ())
            })
            .await
    }

    /// Run an interactive submission with a [`SubmitCapability`]
    /// (`Owner | send_as | send_on_behalf`).
    pub async fn run_mailbox_submit<C, T, E, F>(
        &self,
        cap: &SubmitCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, E>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, E>,
    {
        self.pool
            .run_mailbox_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Run a 1-RTT submission contract with an owner or explicit send grant
    /// proven by a [`SubmitCapability`].
    pub async fn run_mailbox_submit_contract_pipelined<C, T, P>(
        &self,
        cap: &SubmitCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_contract_pipelined(
                envelope,
                cap.verified(),
                deadline,
                contract,
                values,
                project,
            )
            .await
    }

    /// Run a 1-RTT pipelined owner-only contract from an [`OwnerCapability`].
    pub async fn run_owner_write_contract_pipelined<C, T, P>(
        &self,
        cap: &OwnerCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_contract_pipelined(
                envelope,
                cap.verified(),
                deadline,
                contract,
                values,
                project,
            )
            .await
    }

    /// Run a 1-RTT collaboration contract with a [`CollaborateCapability`].
    pub async fn run_mailbox_collaborate_contract_pipelined<C, T, P>(
        &self,
        cap: &CollaborateCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_contract_pipelined(
                envelope,
                cap.verified(),
                deadline,
                contract,
                values,
                project,
            )
            .await
    }

    /// Run a 1-RTT collaboration write with a [`CollaborateCapability`].
    pub async fn run_mailbox_collaborate_pipelined<C, T, P>(
        &self,
        cap: &CollaborateCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        sql: &'static str,
        params: &[Param<'_>],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_pipelined(envelope, cap.verified(), deadline, sql, params, project)
            .await
    }

    /// Run a 1-RTT submission write with a [`SubmitCapability`]
    /// (`Owner | send_as | send_on_behalf`).
    pub async fn run_mailbox_submit_pipelined<C, T, P>(
        &self,
        cap: &SubmitCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        sql: &'static str,
        params: &[Param<'_>],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_write_pipelined(envelope, cap.verified(), deadline, sql, params, project)
            .await
    }

    /// Begin a `MailboxTx<ReadOnly>` for calendar delegation (`Owner | full_access | manage_calendar`).
    pub async fn begin_calendar_read(
        &self,
        cap: &CalendarCapability,
    ) -> Result<MailboxTx<ReadOnly>, StatementFailure> {
        self.pool.begin_mailbox_read(cap.verified()).await
    }

    /// Run a calendar write transaction from a [`CalendarCapability`].
    pub async fn run_calendar_write<C, T, E, F>(
        &self,
        cap: &CalendarCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, E>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, E>,
    {
        self.pool
            .run_mailbox_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Run an owner-only personal mailbox write from an [`OwnerCapability`].
    pub async fn run_owner_write<C, T, E, F>(
        &self,
        cap: &OwnerCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, E>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, E>,
    {
        self.pool
            .run_mailbox_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Run a bounded mailbox effect write strictly from a [`MutateCapability`]
    /// (`Owner | full_access` ONLY) with `SET LOCAL idle_in_transaction_session_timeout = 8000`,
    /// bounded peripheral timeout (`<= 5s`), bounded concurrency semaphore, and
    /// preamble advisory lock preceding row locks (`#481`, `#546a`).
    pub async fn run_mailbox_effect_write<C, T, F>(
        &self,
        cap: &MutateCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, StatementFailure>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_effect_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Run a bounded collaboration effect write with a [`CollaborateCapability`].
    pub async fn run_mailbox_collaborate_effect_write<C, T, F>(
        &self,
        cap: &CollaborateCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, StatementFailure>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_effect_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Run a bounded submission effect write with a [`SubmitCapability`]
    /// (`Owner | send_as | send_on_behalf`).
    pub async fn run_mailbox_submit_effect_write<C, T, F>(
        &self,
        cap: &SubmitCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, StatementFailure>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_mailbox_effect_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Run a multi-statement locked mailbox transaction strictly from a
    /// [`MutateCapability`] (`Owner | full_access` ONLY), acquiring the
    /// preamble advisory lock (`setjoin-command:...`) before any row locks (`#481`)
    /// without inserting into `rust_operation_receipts` (for domains owning their
    /// own durable receipt such as `mailbox_audit_log`).
    pub async fn run_mailbox_locked_tx<C, T, E, F>(
        &self,
        cap: &MutateCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, E>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, E>,
    {
        self.pool
            .run_mailbox_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Run a multi-statement locked calendar transaction strictly from a
    /// [`CalendarCapability`] (`Owner | full_access | manage_calendar`),
    /// acquiring the preamble advisory lock before any row locks (`#481`).
    pub async fn run_calendar_locked_tx<C, T, E, F>(
        &self,
        cap: &CalendarCapability,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, E>
    where
        F: AsyncFnOnce(&mut MailboxTx<ReadWrite>) -> Result<T, E>,
    {
        self.pool
            .run_mailbox_write(envelope, cap.verified(), deadline, body)
            .await
    }

    /// Resolve a JMAP submission after re-establishing submit authority.
    /// Read, mutation and collaboration capabilities cannot authorize this lookup.
    ///
    /// ```compile_fail
    /// use setjoin_authz::principals::{CollaborateCapability, TxFactory};
    /// use setjoin_contracts::ids::OperationId;
    /// async fn collaborate_only(factory: &TxFactory, cap: &CollaborateCapability, op: OperationId) {
    ///     let _ = factory.lookup_submission(cap, op).await;
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// use setjoin_authz::principals::{ReadCapability, TxFactory};
    /// use setjoin_contracts::ids::OperationId;
    /// async fn read_only(factory: &TxFactory, cap: &ReadCapability, op: OperationId) {
    ///     let _ = factory.lookup_submission(cap, op).await;
    /// }
    /// ```
    pub async fn lookup_submission(
        &self,
        cap: &SubmitCapability,
        operation: OperationId,
    ) -> Result<OperationLookup, StatementFailure> {
        self.pool.lookup_submission(cap.verified(), operation).await
    }

    // ---- Mailbox-less User transactions ----

    pub async fn begin_user_read(
        &self,
        principal: &UserPrincipal,
    ) -> Result<UserTx<ReadOnly>, StatementFailure> {
        self.pool.begin_user_read(&principal.verified_user()).await
    }

    pub async fn run_user_read_pipelined(
        &self,
        principal: &UserPrincipal,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.pool
            .run_user_read_pipelined(&principal.verified_user(), sql, params)
            .await
    }

    pub async fn run_user_read_contract(
        &self,
        principal: &UserPrincipal,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.pool
            .run_user_read_contract(&principal.verified_user(), contract, values)
            .await
    }

    // ---- Scoped Agent transactions (user_scoped only, never admin) ----

    pub async fn begin_agent_read(
        &self,
        principal: &AgentPrincipal,
    ) -> Result<UserTx<ReadOnly>, StatementFailure> {
        self.pool.begin_user_read(&principal.verified_user()).await
    }

    pub async fn run_agent_read_contract(
        &self,
        principal: &AgentPrincipal,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.pool
            .run_user_read_contract(&principal.verified_user(), contract, values)
            .await
    }

    pub async fn run_agent_write_contract_pipelined<C, T, P>(
        &self,
        principal: &AgentPrincipal,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_user_write_contract_pipelined(
                envelope,
                &principal.verified_user(),
                deadline,
                contract,
                values,
                project,
            )
            .await
    }

    pub async fn run_user_write_contract_pipelined<C, T, P>(
        &self,
        principal: &UserPrincipal,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_user_write_contract_pipelined(
                envelope,
                &principal.verified_user(),
                deadline,
                contract,
                values,
                project,
            )
            .await
    }

    pub async fn run_user_write<C, T, E, F>(
        &self,
        principal: &UserPrincipal,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, E>
    where
        F: AsyncFnOnce(&mut UserTx<ReadWrite>) -> Result<T, E>,
    {
        self.pool
            .run_user_write(envelope, &principal.verified_user(), deadline, body)
            .await
    }

    pub async fn run_user_write_pipelined<C, T, P>(
        &self,
        principal: &UserPrincipal,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        sql: &'static str,
        params: &[Param<'_>],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_user_write_pipelined(
                envelope,
                &principal.verified_user(),
                deadline,
                sql,
                params,
                project,
            )
            .await
    }

    /// Run a bounded mailbox-less user effect write transaction with
    /// `SET LOCAL idle_in_transaction_session_timeout = 8000`, `<= 5s`
    /// peripheral timeout, bounded concurrency semaphore, and preamble
    /// advisory lock (`#481`, `#546a`).
    pub async fn run_user_effect_write<C, T, F>(
        &self,
        principal: &UserPrincipal,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, StatementFailure>
    where
        F: AsyncFnOnce(&mut UserTx<ReadWrite>) -> Result<T, StatementFailure>,
    {
        self.pool
            .run_user_effect_write(envelope, &principal.verified_user(), deadline, body)
            .await
    }

    // ---- Cross-tenant Admin transactions (strictly on AdminWorkerPool + RBAC proof) ----

    pub async fn begin_admin_read(
        &self,
        proof: &AdminPermissionProof,
    ) -> Result<AdminReadTx<Standard>, StatementFailure> {
        self.require_admin_pool()?
            .begin_admin_read(proof.verified())
            .await
    }

    pub async fn run_admin_read_pipelined(
        &self,
        proof: &AdminPermissionProof,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.require_admin_pool()?
            .run_admin_read_pipelined(proof.verified(), sql, params)
            .await
    }

    pub async fn run_admin_read_contract(
        &self,
        proof: &AdminPermissionProof,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.require_admin_pool()?
            .run_admin_read_contract(proof.verified(), contract, values)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_admin_write_contract_pipelined<C, T, P>(
        &self,
        proof: &AdminPermissionProof,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        audit: &AuditEvent,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        let Some(admin) = self.admin_pool.as_ref() else {
            return CommandOutcome::RolledBack(Rejection::Unavailable);
        };
        admin
            .run_admin_write_contract_pipelined(
                envelope,
                proof.verified(),
                deadline,
                audit,
                contract,
                values,
                project,
            )
            .await
    }

    /// Run a [`SqlAuditPosture::ReducerWritesCoreAudit`] admin reducer contract
    /// inside an [`AdminWriteTx<Unaudited>`], binding `$1` (`p_actor`) from `proof`,
    /// committing only on `Audited` and waiting for rollback on `NoOp`.
    pub async fn run_admin_audited_reducer_contract<C, T, P>(
        &self,
        proof: &AdminPermissionProof,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        contract: &'static SqlContract,
        rest_values: &[&(dyn ToSql + Sync)],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>, bool) -> Result<T, StatementFailure>,
    {
        let tx = match self.begin_admin_write(proof, envelope, deadline).await {
            Ok(tx) => tx,
            Err(r) => return CommandOutcome::RolledBack(r),
        };
        match tx
            .execute_audited_reducer_contract(contract, rest_values)
            .await
        {
            Ok(setjoin_pg::AdminReducerOutcome::Audited { tx, rows }) => {
                let value = match project(rows, true) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = tx.rollback().await;
                        return CommandOutcome::RolledBack(Rejection::Body(e));
                    }
                };
                match tx.commit().await {
                    CommandOutcome::Committed(()) => CommandOutcome::Committed(value),
                    CommandOutcome::RolledBack(r) => CommandOutcome::RolledBack(r),
                    CommandOutcome::Unknown { operation } => CommandOutcome::Unknown { operation },
                }
            }
            Ok(setjoin_pg::AdminReducerOutcome::NoOp { tx, rows }) => {
                if let Err(e) = tx.rollback().await {
                    return CommandOutcome::RolledBack(Rejection::Statement(e));
                }
                match project(rows, false) {
                    Ok(v) => CommandOutcome::Committed(v),
                    Err(e) => CommandOutcome::RolledBack(Rejection::Body(e)),
                }
            }
            Err(e) => CommandOutcome::RolledBack(Rejection::Statement(e)),
        }
    }

    pub async fn run_admin_sensitive_read(
        &self,
        proof: &AdminPermissionProof,
        audit: &AuditEvent,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.require_admin_pool()?
            .run_admin_sensitive_read(proof.verified(), audit, sql, params)
            .await
    }

    pub async fn run_admin_sensitive_read_with<T, F>(
        &self,
        proof: &AdminPermissionProof,
        audit: &AuditEvent,
        body: F,
    ) -> Result<T, StatementFailure>
    where
        F: AsyncFnOnce(&mut AdminSensitiveRead) -> Result<T, StatementFailure>,
    {
        self.require_admin_pool()?
            .run_admin_sensitive_read_with(proof.verified(), audit, body)
            .await
    }

    pub async fn begin_admin_write<C>(
        &self,
        proof: &AdminPermissionProof,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
    ) -> Result<AdminWriteTx<Unaudited>, Rejection<StatementFailure>> {
        let admin = self.admin_pool.as_ref().ok_or(Rejection::Unavailable)?;
        admin
            .begin_admin_write(envelope, proof.verified(), deadline)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_admin_write_pipelined<C, T, P>(
        &self,
        proof: &AdminPermissionProof,
        envelope: &CommandEnvelope<C>,
        deadline: Instant,
        audit: &AuditEvent,
        sql: &'static str,
        params: &[Param<'_>],
        project: P,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(Vec<Row>) -> Result<T, StatementFailure>,
    {
        let Some(admin) = self.admin_pool.as_ref() else {
            return CommandOutcome::RolledBack(Rejection::Unavailable);
        };
        admin
            .run_admin_write_pipelined(
                envelope,
                proof.verified(),
                deadline,
                audit,
                sql,
                params,
                project,
            )
            .await
    }

    // ---- Private pre-auth credential-proof seam (strictly AdminWorkerPool READ ONLY) ----

    /// Open a read-only pre-authentication credential-proof transaction on the
    /// private [`AdminWorkerPool`] so `setjoin_app` never needs a `users`
    /// password-hash lookup helper (#546a).
    ///
    /// Restricted to `pub(crate)` so domain crates holding `&TxFactory` cannot
    /// obtain a cross-tenant `PreAuthReadTx` without going through `PolicyGate`.
    pub(crate) async fn begin_pre_auth_read(&self) -> Result<PreAuthReadTx, StatementFailure> {
        self.require_admin_pool()?.begin_pre_auth_read().await
    }

    /// Execute a static [`SqlScope::AuthPreScope`] pre-authentication contract
    /// on the private [`AdminWorkerPool`] in `BEGIN READ ONLY` (#546a).
    pub(crate) async fn run_pre_auth_read_contract(
        &self,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.require_admin_pool()?
            .run_pre_auth_read_contract(contract, values)
            .await
    }

    /// Resolve the owning `(user_id, email)` for an OAuth 2.1 authorization code
    /// hash before entering `UserTx` `FORCE RLS` (#720).
    ///
    /// Does not filter `consumed_at IS NULL` so replay attempts also resolve the
    /// owner and audit/burn cleanly inside the `FORCE RLS` reducer.
    pub async fn resolve_agent_oauth_code_user(
        &self,
        code_hash: &str,
    ) -> Result<Option<(i64, String)>, StatementFailure> {
        const SQL: &str = "\
            SELECT r.user_id, u.email \
              FROM public.agent_oauth_auth_requests r \
              JOIN public.users u ON u.id = r.user_id \
             WHERE r.code_hash = $1 \
             LIMIT 1";
        let pool = self.require_admin_pool()?;
        let rows = pool
            .run_pre_auth_read_pipelined(SQL, &[(&code_hash, setjoin_pg::Type::TEXT)])
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        Ok(Some((row.get(0), row.get(1))))
    }

    /// Resolve the owning `(user_id, email)` for an OAuth 2.1 refresh token
    /// hash before entering `UserTx` `FORCE RLS` (#720).
    ///
    /// Includes spent or revoked rows so reuse detection runs under the owning
    /// `UserTx` and immediately revokes the full refresh family and grant.
    pub async fn resolve_agent_oauth_refresh_user(
        &self,
        token_hash: &str,
    ) -> Result<Option<(i64, String)>, StatementFailure> {
        const SQL: &str = "\
            SELECT rt.user_id, u.email \
              FROM public.agent_oauth_refresh_tokens rt \
              JOIN public.users u ON u.id = rt.user_id \
             WHERE rt.token_hash = $1 \
             LIMIT 1";
        let pool = self.require_admin_pool()?;
        let rows = pool
            .run_pre_auth_read_pipelined(SQL, &[(&token_hash, setjoin_pg::Type::TEXT)])
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        Ok(Some((row.get(0), row.get(1))))
    }
}

#[cfg(test)]
mod mixed_role_parity {
    use super::*;
    use crate::authz_mixed_role_parity_guard::{
        Action, Assignment, AuthzMixedRoleParityGuard, Binding, Denial, Scope,
    };

    const LOCAL: Action = Action::Domain(5);
    const DENIED: Result<(), Denial> = Err(Denial::Forbidden);

    fn global_admin() -> (AdminPrincipal, Assignment) {
        let binding = Binding {
            tenant_id: 11,
            owner_id: ActorId::new(12).unwrap(),
            assignment_generation: Generation(13),
        };
        let global = Assignment {
            binding,
            assignment_id: 1,
            role_group_id: 7,
            scope: Scope::Global,
        };
        let global_permissions = BTreeSet::from([
            "users.read".to_owned(),
            "audit.read".to_owned(),
            "audit.export".to_owned(),
        ]);
        let admin = AdminPrincipal {
            actor: binding.owner_id,
            generation: Generation(2),
            role_group_ids: vec![7],
            permissions: global_permissions.clone(),
            global_permissions,
            agent_audit: Default::default(),
            enforced_domain_scope: None,
            broadest_scope: None,
            ou_reach: None,
            is_unconfined: true,
            sod_enforced: true,
            active_sod_classes: BTreeSet::from(["audit".to_owned()]),
            groups: Arc::new(GroupMembership::default()),
            audit_meta: AuditMeta::new("", ""),
        };
        (admin, global)
    }

    #[test]
    fn mixed_assignments_constrain_even_an_unrestricted_grant() {
        let (mut admin, global) = global_admin();
        let binding = global.binding;
        let restricted = Assignment {
            assignment_id: 2,
            role_group_id: 8,
            scope: Scope::Domain(5),
            ..global
        };
        let mut mixed =
            AuthzMixedRoleParityGuard::new(binding, admin.generation(), &[global, restricted])
                .unwrap();
        admin.role_group_ids.push(8);
        admin.enforced_domain_scope = Some(5);
        assert_eq!(admin.broadest_scope(), None);
        assert_eq!(mixed.check(binding, &admin, LOCAL, "users.read"), Ok(()));
        for permission in ["users.read", "audit.read", "audit.export"] {
            assert!(admin.global_any(&[permission]));
            assert_eq!(
                mixed.check(binding, &admin, Action::GlobalOnly, permission),
                DENIED
            );
        }
        for permission in ["audit.read", "audit.export", "mam.read"] {
            assert_eq!(mixed.check(binding, &admin, LOCAL, permission), DENIED);
        }

        // Dropping a role or its restriction on either side breaks parity.
        let mut partial =
            AuthzMixedRoleParityGuard::new(binding, admin.generation(), &[global]).unwrap();
        assert_eq!(partial.check(binding, &admin, LOCAL, "users.read"), DENIED);
        admin.enforced_domain_scope = None;
        assert_eq!(mixed.check(binding, &admin, LOCAL, "users.read"), DENIED);
        assert_eq!(partial.check(binding, &admin, LOCAL, "users.read"), DENIED);
    }

    #[test]
    fn object_scoped_audit_grants_cannot_mint_global_only_proofs() {
        let (mut admin, _) = global_admin();
        admin.global_permissions.clear();
        admin.is_unconfined = false;
        admin.ou_reach = Some(vec!["sales".into()]);
        for permission in GLOBAL_ONLY_PERMISSIONS {
            assert!(admin.has_permission(permission));
            assert!(admin.require_permission(permission).is_err());
        }
        assert!(admin.require_permission("users.read").is_ok());

        admin.role_group_ids.push(8);
        admin.is_unconfined = true;
        admin.ou_reach = None;
        admin.global_permissions.insert("users.read".into());
        assert!(admin
            .require_any_permission(&GLOBAL_ONLY_PERMISSIONS)
            .is_err());
        admin.global_permissions.insert("audit.read".into());
        assert!(admin
            .require_any_permission(&GLOBAL_ONLY_PERMISSIONS)
            .is_ok());
        assert!(admin.require_permission("audit.export").is_err());
    }

    #[test]
    fn agent_audit_never_promotes_a_scoped_key_to_general_authority() {
        use super::agent_audit::AgentAuditAction::{Export, Query};

        let (mut admin, _) = global_admin();
        assert!(!admin.has_ou_agent_audit_assignment());
        assert!(admin.require_agent_audit(Query).is_ok());
        assert!(admin.require_agent_audit(Export).is_ok());

        admin.global_permissions = BTreeSet::from(["users.read".into()]);
        let read = ["audit.read".to_owned()];
        let export = ["audit.export".to_owned()];
        admin
            .agent_audit
            .record(&export, Some("set"), Some(8), None);
        assert!(!admin.has_ou_agent_audit_assignment());
        assert!(admin.require_agent_audit(Query).is_err());
        assert!(admin.require_agent_audit(Export).is_err());

        admin
            .agent_audit
            .record(&read, Some("ou"), Some(1), Some("/eng"));
        admin
            .agent_audit
            .record(&export, Some("ou"), Some(2), Some("/sales"));
        assert!(admin.has_ou_agent_audit_assignment());
        assert!(admin.require_agent_audit(Query).is_ok());
        assert!(admin.require_agent_audit(Export).is_err());
        assert!(admin
            .require_any_permission(&GLOBAL_ONLY_PERMISSIONS)
            .is_err());

        admin.enforced_domain_scope = Some(1);
        assert!(!admin.has_ou_agent_audit_assignment());
        assert!(admin.require_agent_audit(Query).is_err());
        admin.global_permissions.insert("audit.export".into());
        assert!(admin.require_agent_audit(Export).is_err());

        admin.enforced_domain_scope = None;
        assert!(admin.has_ou_agent_audit_assignment());
        admin.global_permissions.remove("audit.export");
        admin.agent_audit.record(&read, Some("ou"), Some(1), None);
        assert!(!admin.has_ou_agent_audit_assignment());
        assert!(admin.require_agent_audit(Query).is_err());
    }

    #[test]
    fn all_global_still_requires_the_exact_route_permission() {
        let (mut admin, global) = global_admin();
        let binding = global.binding;
        let mut guard =
            AuthzMixedRoleParityGuard::new(binding, admin.generation(), &[global]).unwrap();
        assert_eq!(guard.check(binding, &admin, LOCAL, "users.read"), Ok(()));
        for permission in GLOBAL_ONLY_PERMISSIONS {
            assert_eq!(
                guard.check(binding, &admin, Action::GlobalOnly, permission),
                Ok(())
            );
            assert_eq!(guard.check(binding, &admin, LOCAL, permission), DENIED);
        }
        admin.global_permissions.remove("audit.export");
        assert_eq!(
            guard.check(binding, &admin, Action::GlobalOnly, "audit.export"),
            DENIED
        );
        for invalid in [
            "",
            "*",
            "users.*",
            "users.read ",
            "unknown",
            "users.impersonate",
        ] {
            admin.permissions.insert(invalid.to_owned());
            assert_eq!(guard.check(binding, &admin, LOCAL, invalid), DENIED);
        }
    }

    #[test]
    fn generation_advance_retires_the_guard_even_on_an_unauthorized_request() {
        let (mut admin, global) = global_admin();
        let binding = global.binding;
        let session = admin.generation();
        let mut guard = AuthzMixedRoleParityGuard::new(binding, session, &[global]).unwrap();
        admin.generation = binding.assignment_generation;
        assert_eq!(guard.check(binding, &admin, LOCAL, "users.read"), DENIED);
        admin.generation = session;
        admin.actor = ActorId::new(14).unwrap();
        assert_eq!(guard.check(binding, &admin, LOCAL, "users.read"), DENIED);
        let successor = Binding {
            assignment_generation: Generation(14),
            ..binding
        };
        let stale = Err(Denial::StaleGeneration);
        assert_eq!(guard.check(successor, &admin, LOCAL, "users.read"), stale);
        admin.actor = binding.owner_id;
        assert_eq!(guard.check(binding, &admin, LOCAL, "users.read"), stale);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal_with(auth: MailboxAuthority) -> MailboxPrincipal {
        MailboxPrincipal::new(
            ActorId::new(10).unwrap(),
            MailboxId::new(20).unwrap(),
            auth,
            Generation(1),
            Arc::new(GroupMembership::default()),
            None,
            AuditMeta::new("alice@example.test", "127.0.0.1"),
            None,
        )
    }

    #[test]
    fn mailbox_and_agent_principals_propagate_agent_grant_id_guc_only_when_agent_backed() {
        let non_agent = principal_with(MailboxAuthority::Owner);
        assert_eq!(non_agent.agent_grant_id(), None);
        assert_eq!(non_agent.verified_mailbox().agent_grant_id(), None);

        let agent_mb = MailboxPrincipal::new(
            ActorId::new(10).unwrap(),
            MailboxId::new(20).unwrap(),
            MailboxAuthority::Owner,
            Generation(1),
            Arc::new(GroupMembership::default()),
            None,
            AuditMeta::new("alice@example.test", "127.0.0.1"),
            Some("grant-123".into()),
        );
        assert_eq!(agent_mb.agent_grant_id(), Some("grant-123"));
        assert_eq!(
            agent_mb.verified_mailbox().agent_grant_id(),
            Some("grant-123")
        );

        let agent = AgentPrincipal::new(
            ActorId::new(10).unwrap(),
            "grant-123".into(),
            "personal_token".into(),
            "personal_token".into(),
            BTreeSet::new(),
            false,
            None,
            Arc::new(GroupMembership::default()),
            BTreeSet::new(),
            Generation(1),
            AuditMeta::new("alice@example.test", "127.0.0.1"),
        );
        assert_eq!(agent.verified_user().agent_grant_id(), Some("grant-123"));
    }

    #[test]
    fn submission_metadata_cannot_open_a_general_read() -> Result<(), PrincipalError> {
        use DelegatePermission::{Read, SendAs, SendOnBehalf};

        for grant in [SendAs, SendOnBehalf] {
            let sender = principal_with(MailboxAuthority::Delegated([grant].into()));
            let metadata = sender.require_submit()?.metadata_read();
            assert!(metadata.verified_for(None).is_err());
            assert_eq!(metadata.actor(), sender.actor());
            assert_eq!(metadata.mailbox(), sender.mailbox());

            let reader = principal_with(MailboxAuthority::Delegated([grant, Read].into()));
            assert!(reader.require_read()?.verified_for(None).is_ok());
            assert!(reader.require_submit().is_ok());
        }
        Ok(())
    }

    #[test]
    fn mailbox_authority_separates_content_submission_and_collaboration() {
        let owner = principal_with(MailboxAuthority::Owner);
        assert!(owner.require_owner().is_ok());
        assert!(owner.require_read().is_ok());
        assert!(owner.require_set_seen().is_ok());
        assert!(owner.require_mutate().is_ok());
        assert!(owner.require_collaborate().is_ok());
        assert!(owner.require_submit().is_ok());
        assert!(owner.require_send_as().is_ok());
        assert!(owner.require_manage_calendar().is_ok());

        let full = principal_with(MailboxAuthority::Delegated(BTreeSet::from([
            DelegatePermission::FullAccess,
        ])));
        assert!(full.require_owner().is_err());
        assert!(full.require_read().is_ok());
        assert!(full.require_set_seen().is_ok());
        assert!(full.require_mutate().is_ok());
        assert!(full.require_collaborate().is_ok());
        assert!(full.require_submit().is_err());
        assert!(full.require_send_as().is_err());
        assert!(full.require_manage_calendar().is_ok());

        let send_as = principal_with(MailboxAuthority::Delegated(BTreeSet::from([
            DelegatePermission::SendAs,
        ])));
        assert!(send_as.require_owner().is_err());
        assert!(send_as.require_read().is_err());
        assert!(send_as.require_set_seen().is_err());
        assert!(send_as.require_mutate().is_err());
        assert!(send_as.require_collaborate().is_ok());
        assert!(send_as.require_submit().unwrap().can_send_as());
        assert!(send_as.require_send_as().is_ok());
        assert!(send_as.require_manage_calendar().is_err());

        let send_on_behalf = principal_with(MailboxAuthority::Delegated(BTreeSet::from([
            DelegatePermission::SendOnBehalf,
        ])));
        assert!(send_on_behalf.require_owner().is_err());
        assert!(send_on_behalf.require_read().is_err());
        assert!(send_on_behalf.require_set_seen().is_err());
        assert!(send_on_behalf.require_mutate().is_err());
        assert!(send_on_behalf.require_collaborate().is_ok());
        assert!(!send_on_behalf.require_submit().unwrap().can_send_as());
        assert!(send_on_behalf.require_send_as().is_err());
        assert!(send_on_behalf.require_manage_calendar().is_err());

        let full_on_behalf = principal_with(MailboxAuthority::Delegated(BTreeSet::from([
            DelegatePermission::FullAccess,
            DelegatePermission::SendOnBehalf,
        ])));
        assert!(full_on_behalf.require_read().is_ok());
        assert!(full_on_behalf
            .require_submit()
            .is_ok_and(|cap| !cap.can_send_as()));
        assert!(full_on_behalf.require_send_as().is_err());

        let read = principal_with(MailboxAuthority::Delegated(BTreeSet::from([
            DelegatePermission::Read,
        ])));
        assert!(read.require_owner().is_err());
        assert!(read.require_read().is_ok());
        assert!(read.require_set_seen().is_ok());
        assert!(read.require_mutate().is_err());
        assert!(read.require_collaborate().is_err());
        assert!(read.require_submit().is_err());
        assert!(read.require_send_as().is_err());
        assert!(read.require_manage_calendar().is_err());

        let cal = principal_with(MailboxAuthority::Delegated(BTreeSet::from([
            DelegatePermission::ManageCalendar,
        ])));
        assert!(cal.require_owner().is_err());
        assert!(cal.require_read().is_err());
        assert!(cal.require_set_seen().is_err());
        assert!(cal.require_mutate().is_err());
        assert!(cal.require_collaborate().is_err());
        assert!(cal.require_submit().is_err());
        assert!(cal.require_send_as().is_err());
        assert!(cal.require_manage_calendar().is_ok());
    }

    #[test]
    fn sod_checker_enforces_all_four_violation_classes() {
        // Clean single-class security role
        assert_eq!(
            check_sod_violations(&[(
                1,
                Some("security".into()),
                vec!["users.read".into(), "security.write".into()]
            )]),
            Ok(BTreeSet::from(["security".to_owned()]))
        );
        // Unclassified role (sod_class IS NULL)
        assert_eq!(
            check_sod_violations(&[(2, None, vec!["users.read".into()])]),
            Err(PrincipalError::SodViolation("unclassified_role"))
        );
        // Unclassifiable perm (users.impersonate)
        assert_eq!(
            check_sod_violations(&[(3, Some("security".into()), vec!["users.impersonate".into()])]),
            Err(PrincipalError::SodViolation("unclassifiable_perm"))
        );
        // Super admin role spanning >= 2 exclusive classes
        assert_eq!(
            check_sod_violations(&[(
                4,
                Some("system".into()),
                vec!["users.create".into(), "audit.read".into()]
            )]),
            Err(PrincipalError::SodViolation("super_admin_role"))
        );
        // Cross-class across two roles
        assert_eq!(
            check_sod_violations(&[
                (5, Some("system".into()), vec!["users.create".into()]),
                (6, Some("audit".into()), vec!["audit.read".into()]),
            ]),
            Err(PrincipalError::SodViolation("cross_class"))
        );
    }

    #[tokio::test]
    async fn agent_user_mint_and_record_auth_event_error_path() {
        let pool = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let factory = TxFactory::without_listener(pool, None);
        assert!(factory
            .record_auth_event(None, "login", "password", None, None, None)
            .await
            .is_err());
        let vu = setjoin_pg::mint::agent_user(
            setjoin_pg_mint::AUTHORITY,
            ActorId::new(9).unwrap(),
            Generation(1),
            "grant-9".into(),
        );
        assert_eq!(vu.agent_grant_id(), Some("grant-9"));
        let up = UserPrincipal {
            user: ActorId::new(9).unwrap(),
            is_guest: false,
            generation: Generation(1),
            impersonator: None,
            domain_id: None,
            groups: std::sync::Arc::new(crate::groups::GroupMembership::default()),
            entitlements: std::collections::BTreeSet::new(),
            audit_meta: AuditMeta::new("u@test", "127.0.0.1"),
            agent_grant_id: Some("grant-9".into()),
        };
        assert_eq!(up.verified_user().agent_grant_id(), Some("grant-9"));
        let up_none = UserPrincipal {
            agent_grant_id: None,
            ..up
        };
        assert_eq!(up_none.verified_user().agent_grant_id(), None);
    }
}
