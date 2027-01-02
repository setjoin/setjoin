//! Serialize grants, sign-ins and authoritative events for one user generation.
//! Restore durable fences before use after a restart. Start without exemptions
//! if the original audited grants and their deadlines cannot be recovered.
//! Only a successful evaluation passes this floor. Normal authentication and
//! the remaining conditional access checks still apply.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub const MAX_EXEMPTION_TTL_SECS: i64 = 7 * 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // End of year 9999.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_exemption_ttl_secs: i64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
    Revoked,
    UserDisabled,
}

/// Resolve on the server. Deliver terminal evidence even on a policy outage.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub enum Method {
    /// Includes password-based LOGIN and PLAIN.
    Basic,
    Modern,
    Unknown,
}

/// Use the negotiated mechanism and numeric version. Map missing, malformed
/// or unsupported negotiations to Unknown. Never infer from a user agent.
#[derive(Clone, Copy)]
pub enum Protocol {
    Imap(Method),
    Pop3(Method),
    Smtp(Method),
    ActiveSync { major: u16, minor: u16 },
    RpcMapi,
    WsTrust,
    Unknown,
}

/// The complete set of grantable scopes. Each has its own fixed slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyProtocol {
    BasicImap,
    BasicPop3,
    BasicSmtp,
    ActiveSyncBefore14,
    RpcMapi,
    WsTrust,
}

impl Protocol {
    fn required_exemption(self) -> Result<Option<LegacyProtocol>, Denial> {
        use LegacyProtocol as Legacy;
        match self {
            Self::Imap(Method::Basic) => Ok(Some(Legacy::BasicImap)),
            Self::Pop3(Method::Basic) => Ok(Some(Legacy::BasicPop3)),
            Self::Smtp(Method::Basic) => Ok(Some(Legacy::BasicSmtp)),
            Self::Imap(Method::Modern)
            | Self::Pop3(Method::Modern)
            | Self::Smtp(Method::Modern) => Ok(None),
            Self::ActiveSync { major: 0, .. }
            | Self::Imap(Method::Unknown)
            | Self::Pop3(Method::Unknown)
            | Self::Smtp(Method::Unknown)
            | Self::Unknown => Err(Denial::Blocked),
            Self::ActiveSync { major: 1..=13, .. } => Ok(Some(Legacy::ActiveSyncBefore14)),
            Self::ActiveSync { .. } => Ok(None),
            Self::RpcMapi => Ok(Some(Legacy::RpcMapi)),
            Self::WsTrust => Ok(Some(Legacy::WsTrust)),
        }
    }
}

/// Internal reasons only. Return a uniform failure to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Blocked,
    InvalidPolicy,
    InvalidClock,
    InvalidTtl,
    AuditRequired,
    AlreadyActive,
    Revoked,
    UserDisabled,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub protocol: LegacyProtocol,
    pub ttl_secs: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Granted,
    Used,
}

/// The host supplies the audit context from the same sealed principals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    pub action: Action,
    pub protocol: LegacyProtocol,
    pub at: i64,
    pub issued_at: i64,
    pub expires_at: i64,
}

pub enum AuditOutcome {
    Committed,
    /// Includes errors, timeouts and unknown commit outcomes.
    Unconfirmed,
}

impl AuditEvent {
    fn record(self, audit: impl FnOnce(Self) -> AuditOutcome) -> Result<(), Denial> {
        match audit(self) {
            AuditOutcome::Committed => Ok(()),
            AuditOutcome::Unconfirmed => Err(Denial::AuditRequired),
        }
    }
}

#[derive(Clone, Copy)]
struct User {
    domain: Option<i64>,
    actor: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for User {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl User {
    fn require_direct_user(
        self,
        tenant: i64,
        actor: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.actor != actor
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Security column, including shared reads, of admin-identity's private
// roles::PERM_CLASSES. The parity test checks the entire column.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

/// Both sealed principals must come from the same administrative request.
pub struct Approver<'a> {
    pub writer: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

struct Authority<'a> {
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn authorize(
        self,
        writer: User,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        writer.require_direct_user(tenant, self.admin.0, self.admin.1)?;
        let expected = "security";
        let [write] = crate::POLICY_WRITE;
        if writer.actor == binding.user_id
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !(1..=256).contains(&self.roles)
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(write)
            // A different unrestricted role cannot widen an OU-only write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::POLICY_WRITE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Window {
    issued_at: i64,
    expires_at: i64,
}

pub struct LegacyProtoBlockGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    windows: [Option<Window>; 6],
}

impl LegacyProtoBlockGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
            windows: [None; 6],
        })
    }

    /// Clockless delivery of trusted lifecycle events. Success grants no access.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(stop) = self.terminal {
            return Err(stop);
        }
        let stop = match state {
            State::Revoked => Denial::Revoked,
            State::UserDisabled => Denial::UserDisabled,
            State::Active => return Ok(()),
            State::Unknown | State::Quarantined => return Err(Denial::Blocked),
        };
        self.terminal = Some(stop);
        self.windows.fill(None);
        Err(stop)
    }

    fn validate(&mut self, user: impl Into<User>, live: Live, now: i64) -> Result<i64, Denial> {
        // Defer quarantine until the verified limits apply to existing grants.
        match self.observe(live.binding, live.state) {
            Err(Denial::Blocked) if matches!(live.state, State::Quarantined) => {}
            result => result?,
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let binding = self.binding;
        user.into()
            .require_direct_user(binding.tenant_id, binding.user_id, binding.generation)?;
        live.policy
            .filter(|p| {
                p.tenant_id == binding.tenant_id
                    && (1..=MAX_EXEMPTION_TTL_SECS).contains(&p.max_exemption_ttl_secs)
            })
            .map(|p| p.max_exemption_ttl_secs)
            .ok_or(Denial::InvalidPolicy)
    }

    // Tightening runs from original issuance, even on another protocol's
    // sign-in. A later relaxation cannot restore time to an existing grant.
    fn tighten_windows(&mut self, limit: i64) -> Result<(), Denial> {
        for window in self.windows.iter_mut().flatten() {
            let cap = window
                .issued_at
                .checked_add(limit)
                .ok_or(Denial::InvalidClock)?;
            window.expires_at = window.expires_at.min(cap);
        }
        Ok(())
    }

    fn advance(&mut self, now: i64, state: State) -> Result<(), Denial> {
        for slot in &mut self.windows {
            if slot.is_some_and(|window| now >= window.expires_at) {
                *slot = None;
            }
        }
        self.last_now = now;
        match state {
            State::Active => Ok(()),
            _ => Err(Denial::Blocked),
        }
    }

    /// Commit the exact grant and its audit together in the host callback.
    /// An unconfirmed write never installs a window. Times are Unix seconds.
    pub fn grant(
        &mut self,
        approver: Approver<'_>,
        target: &UserPrincipal,
        live: Live,
        request: Request,
        now: i64,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        self.issue(
            target,
            live,
            request,
            now,
            |binding| {
                let admin = approver.admin;
                Authority {
                    admin: (admin.actor(), admin.generation()),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
                .authorize(approver.writer.into(), binding, |keys| {
                    admin.global_any(keys)
                })
            },
            audit,
        )
    }

    fn issue(
        &mut self,
        target: impl Into<User>,
        live: Live,
        request: Request,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        let limit = self.validate(target, live, now)?;
        authorize(self.binding)?;
        self.tighten_windows(limit)?;
        // A rejected grant must not let the clock roll back into an existing window.
        if self.windows.iter().any(Option::is_some) {
            self.last_now = now;
        }
        if !(1..=limit).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expires_at = now
            .checked_add(request.ttl_secs)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        self.advance(now, live.state)?;
        let slot = self
            .windows
            .get_mut(request.protocol as usize)
            .ok_or(Denial::Blocked)?;
        if slot.is_some() {
            return Err(Denial::AlreadyActive);
        }
        AuditEvent {
            action: Action::Granted,
            protocol: request.protocol,
            at: now,
            issued_at: now,
            expires_at,
        }
        .record(audit)?;
        *slot = Some(Window {
            issued_at: now,
            expires_at,
        });
        Ok(())
    }

    /// Only legacy sign-ins invoke the callback. Require a committed audit
    /// of each use before returning success. Use never refreshes a deadline.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        protocol: Protocol,
        now: i64,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        self.check(user, live, protocol, now, audit)
    }

    fn check(
        &mut self,
        user: impl Into<User>,
        live: Live,
        protocol: Protocol,
        now: i64,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        let limit = self.validate(user, live, now)?;
        self.tighten_windows(limit)?;
        self.advance(now, live.state)?;
        let Some(protocol) = protocol.required_exemption()? else {
            return Ok(());
        };
        let window = self
            .windows
            .get(protocol as usize)
            .and_then(Option::as_ref)
            .ok_or(Denial::Blocked)?;
        AuditEvent {
            action: Action::Used,
            protocol,
            at: now,
            issued_at: window.issued_at,
            expires_at: window.expires_at,
        }
        .record(audit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LegacyProtocol as Legacy;

    const IMAP: Protocol = Protocol::Imap(Method::Basic);
    const MODERN: Protocol = Protocol::ActiveSync {
        major: 14,
        minor: 0,
    };
    const REQUEST: Request = Request {
        protocol: Legacy::BasicImap,
        ttl_secs: 60,
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_exemption_ttl_secs: MAX_EXEMPTION_TTL_SECS,
    };
    const CASES: [(Protocol, Legacy); 6] = [
        (IMAP, Legacy::BasicImap),
        (Protocol::Pop3(Method::Basic), Legacy::BasicPop3),
        (Protocol::Smtp(Method::Basic), Legacy::BasicSmtp),
        (
            Protocol::ActiveSync {
                major: 13,
                minor: 99,
            },
            Legacy::ActiveSyncBefore14,
        ),
        (Protocol::RpcMapi, Legacy::RpcMapi),
        (Protocol::WsTrust, Legacy::WsTrust),
    ];

    fn user(id: i64) -> User {
        User {
            domain: Some(7),
            actor: ActorId::new(id).unwrap(),
            generation: Generation(3),
            direct: true,
        }
    }

    fn live() -> Live {
        Live {
            binding: Binding {
                tenant_id: 7,
                user_id: user(1).actor,
                generation: Generation(3),
            },
            state: State::Active,
            policy: Some(POLICY),
        }
    }

    fn closed() -> LegacyProtoBlockGuard {
        LegacyProtoBlockGuard::new(live().binding).unwrap()
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        Authority {
            admin: (user(2).actor, user(2).generation),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    fn authorize(binding: Binding) -> Result<(), Denial> {
        authority(
            &BTreeSet::from(["security".into()]),
            &BTreeSet::from(["access.policy_write".into()]),
        )
        .authorize(user(2), binding, |_| false)
    }

    fn committed(_: AuditEvent) -> AuditOutcome {
        AuditOutcome::Committed
    }

    fn no_audit(_: AuditEvent) -> AuditOutcome {
        panic!("unexpected audit")
    }

    fn granted() -> LegacyProtoBlockGuard {
        let mut guard = closed();
        guard
            .issue(user(1), live(), REQUEST, 100, authorize, committed)
            .unwrap();
        guard
    }

    #[test]
    fn protocol_matrix_requires_the_exact_exemption_and_exclusive_deadline() {
        for (attempt, required) in CASES {
            assert_eq!(
                closed().check(user(1), live(), attempt, 0, no_audit),
                Err(Denial::Blocked)
            );
            for (_, protocol) in CASES {
                let mut guard = closed();
                guard
                    .issue(
                        user(1),
                        live(),
                        Request {
                            protocol,
                            ..REQUEST
                        },
                        0,
                        authorize,
                        committed,
                    )
                    .unwrap();
                if protocol == required {
                    assert_eq!(guard.check(user(1), live(), attempt, 0, committed), Ok(()));
                    assert_eq!(guard.check(user(1), live(), attempt, 59, committed), Ok(()));
                } else {
                    assert_eq!(
                        guard.check(user(1), live(), attempt, 0, no_audit),
                        Err(Denial::Blocked)
                    );
                }
                assert_eq!(
                    guard.check(user(1), live(), attempt, 60, no_audit),
                    Err(Denial::Blocked)
                );
            }
        }
    }

    #[test]
    fn modern_is_independent_and_unknown_never_gets_an_exemption() {
        let mut guard = closed();
        for p in [
            Protocol::Imap(Method::Modern),
            Protocol::Pop3(Method::Modern),
            Protocol::Smtp(Method::Modern),
            MODERN,
            Protocol::ActiveSync {
                major: 16,
                minor: 1,
            },
        ] {
            assert_eq!(guard.check(user(1), live(), p, 0, no_audit), Ok(()));
        }
        for (_, protocol) in CASES {
            guard
                .issue(
                    user(1),
                    live(),
                    Request {
                        protocol,
                        ..REQUEST
                    },
                    0,
                    authorize,
                    committed,
                )
                .unwrap();
        }
        for p in [
            Protocol::Imap(Method::Unknown),
            Protocol::Pop3(Method::Unknown),
            Protocol::Smtp(Method::Unknown),
            Protocol::Unknown,
            Protocol::ActiveSync { major: 0, minor: 1 },
        ] {
            assert_eq!(
                guard.check(user(1), live(), p, 0, no_audit),
                Err(Denial::Blocked)
            );
        }
        for (p, _) in CASES {
            assert_eq!(guard.check(user(1), live(), p, 0, committed), Ok(()));
        }
        assert_eq!(
            guard.check(
                user(1),
                live(),
                Protocol::ActiveSync {
                    major: 12,
                    minor: 1
                },
                1,
                committed
            ),
            Ok(())
        );
    }

    #[test]
    fn unconfirmed_audit_blocks_grant_and_use_and_existing_grants_cannot_be_extended() {
        let mut guard = closed();
        let event = AuditEvent {
            action: Action::Granted,
            protocol: Legacy::BasicImap,
            at: 100,
            issued_at: 100,
            expires_at: 160,
        };
        assert_eq!(
            guard.issue(user(1), live(), REQUEST, 100, authorize, |attempt| {
                assert_eq!(attempt, event);
                AuditOutcome::Unconfirmed
            }),
            Err(Denial::AuditRequired)
        );
        assert_eq!(
            guard.check(user(1), live(), IMAP, 100, no_audit),
            Err(Denial::Blocked)
        );
        guard
            .issue(user(1), live(), REQUEST, 100, authorize, committed)
            .unwrap();
        assert_eq!(
            guard.check(user(1), live(), IMAP, 110, |attempt| {
                assert_eq!(
                    attempt,
                    AuditEvent {
                        action: Action::Used,
                        at: 110,
                        ..event
                    }
                );
                AuditOutcome::Unconfirmed
            }),
            Err(Denial::AuditRequired)
        );
        assert_eq!(
            guard.issue(user(1), live(), REQUEST, 150, authorize, no_audit),
            Err(Denial::AlreadyActive)
        );
        assert_eq!(guard.check(user(1), live(), IMAP, 159, committed), Ok(()));
        assert_eq!(
            guard.check(user(1), live(), IMAP, 160, no_audit),
            Err(Denial::Blocked)
        );
        assert_eq!(
            guard.check(user(1), live(), IMAP, 159, no_audit),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.issue(user(1), live(), REQUEST, 160, authorize, committed),
            Ok(())
        );
    }

    #[test]
    fn invalid_clocks_and_policy_never_advance_time_or_change_windows() {
        let mut guard = granted();
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                max_exemption_ttl_secs: 1,
            }),
            Some(Policy {
                max_exemption_ttl_secs: -1,
                ..POLICY
            }),
            Some(Policy {
                max_exemption_ttl_secs: 0,
                ..POLICY
            }),
            Some(Policy {
                max_exemption_ttl_secs: MAX_EXEMPTION_TTL_SECS + 1,
                ..POLICY
            }),
            Some(Policy {
                max_exemption_ttl_secs: i64::MAX,
                ..POLICY
            }),
        ] {
            let bad = Live { policy, ..live() };
            assert_eq!(
                guard.issue(user(1), bad, REQUEST, 500, authorize, no_audit),
                Err(Denial::InvalidPolicy)
            );
            for protocol in [IMAP, MODERN] {
                assert_eq!(
                    guard.check(user(1), bad, protocol, 500, no_audit),
                    Err(Denial::InvalidPolicy)
                );
            }
        }
        let short = Live {
            policy: Some(Policy {
                max_exemption_ttl_secs: 1,
                ..POLICY
            }),
            ..live()
        };
        for now in [i64::MIN, -1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.check(user(1), short, IMAP, now, no_audit),
                Err(Denial::InvalidClock)
            );
            assert_eq!(
                guard.issue(user(1), live(), REQUEST, now, authorize, no_audit),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(guard.last_now, 100);
        assert_eq!(guard.check(user(1), live(), IMAP, 159, committed), Ok(()));
    }

    #[test]
    fn tightening_on_a_modern_signin_permanently_shortens_each_existing_grant() {
        let mut guard = granted();
        let rpc = Request {
            protocol: Legacy::RpcMapi,
            ..REQUEST
        };
        guard
            .issue(user(1), live(), rpc, 105, authorize, committed)
            .unwrap();
        let short = Live {
            policy: Some(Policy {
                max_exemption_ttl_secs: 10,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(guard.check(user(1), short, MODERN, 107, no_audit), Ok(()));
        assert_eq!(
            guard.check(user(1), live(), IMAP, 110, no_audit),
            Err(Denial::Blocked)
        );
        assert_eq!(
            guard.check(user(1), live(), Protocol::RpcMapi, 114, |event| {
                assert_eq!(event.expires_at, 115);
                AuditOutcome::Committed
            }),
            Ok(())
        );
        assert_eq!(
            guard.check(user(1), live(), Protocol::RpcMapi, 115, no_audit),
            Err(Denial::Blocked)
        );
    }

    #[test]
    fn rejected_grant_still_shortens_existing_exemptions() {
        let mut guard = granted();
        let short = Live {
            policy: Some(Policy {
                max_exemption_ttl_secs: 10,
                ..POLICY
            }),
            ..live()
        };
        let rpc = Request {
            protocol: Legacy::RpcMapi,
            ..REQUEST
        };
        assert_eq!(
            guard.issue(user(1), short, rpc, 108, authorize, no_audit),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            guard.check(user(1), live(), Protocol::RpcMapi, 109, no_audit),
            Err(Denial::Blocked)
        );
        assert_eq!(guard.check(user(1), live(), IMAP, 109, committed), Ok(()));
        assert_eq!(
            guard.check(user(1), live(), IMAP, 110, no_audit),
            Err(Denial::Blocked)
        );
    }

    #[test]
    fn rejected_grant_cannot_reopen_an_expired_exemption_on_clock_rollback() {
        let mut guard = granted();
        let short = Live {
            policy: Some(Policy {
                max_exemption_ttl_secs: 10,
                ..POLICY
            }),
            ..live()
        };
        let rpc = Request {
            protocol: Legacy::RpcMapi,
            ..REQUEST
        };
        assert_eq!(
            guard.issue(user(1), short, rpc, 110, authorize, no_audit),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            guard.check(user(1), live(), IMAP, 109, no_audit),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.check(user(1), live(), IMAP, 110, no_audit),
            Err(Denial::Blocked)
        );
        assert_eq!(
            guard.issue(user(1), live(), REQUEST, 110, authorize, committed),
            Ok(())
        );
    }

    #[test]
    fn ttl_is_explicit_checked_and_bounded_by_policy_and_seven_days() {
        let mut guard = closed();
        for ttl_secs in [i64::MIN, -1, 0, 604_801, i64::MAX] {
            let req = Request {
                ttl_secs,
                ..REQUEST
            };
            assert_eq!(
                guard.issue(user(1), live(), req, 1, authorize, no_audit),
                Err(Denial::InvalidTtl)
            );
        }
        let short = Live {
            policy: Some(Policy {
                max_exemption_ttl_secs: 59,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            guard.issue(user(1), short, REQUEST, 1, authorize, no_audit),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            guard.issue(
                user(1),
                live(),
                REQUEST,
                MAX_UNIX_SECONDS,
                authorize,
                no_audit
            ),
            Err(Denial::InvalidClock)
        );
        let week = Request {
            ttl_secs: 604_800,
            ..REQUEST
        };
        guard
            .issue(user(1), live(), week, 0, authorize, committed)
            .unwrap();
        assert_eq!(
            guard.check(user(1), live(), IMAP, 604_799, committed),
            Ok(())
        );
        assert_eq!(
            guard.check(user(1), live(), IMAP, 604_800, no_audit),
            Err(Denial::Blocked)
        );
    }

    #[test]
    fn binding_precedes_latches_and_foreign_events_never_fence_or_reveal_state() {
        let binding = live().binding;
        for invalid in [
            Binding {
                tenant_id: -1,
                ..binding
            },
            Binding {
                tenant_id: 0,
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
        ] {
            assert!(matches!(
                LegacyProtoBlockGuard::new(invalid),
                Err(Denial::BindingMismatch)
            ));
        }
        for other in [
            Binding {
                tenant_id: 8,
                ..binding
            },
            Binding {
                user_id: user(2).actor,
                ..binding
            },
            Binding {
                generation: Generation(4),
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
        ] {
            let mut guard = granted();
            assert_eq!(
                guard.observe(other, State::Revoked),
                Err(Denial::BindingMismatch)
            );
            let foreign = Live {
                binding: other,
                state: State::UserDisabled,
                policy: None,
            };
            assert_eq!(
                guard.check(user(1), foreign, IMAP, -1, no_audit),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(guard.check(user(1), live(), IMAP, 100, committed), Ok(()));
            assert_eq!(guard.observe(binding, State::Revoked), Err(Denial::Revoked));
            assert_eq!(
                guard.observe(other, State::Active),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                guard.issue(user(1), foreign, REQUEST, 100, authorize, no_audit),
                Err(Denial::BindingMismatch)
            );
        }
    }

    #[test]
    fn stops_are_clockless_and_precede_bad_authority_policy_and_time() {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::UserDisabled, Denial::UserDisabled),
        ] {
            let stopped = Live {
                state,
                policy: None,
                ..live()
            };
            for mut guard in [closed(), granted()] {
                assert_eq!(
                    guard.issue(
                        user(9),
                        stopped,
                        REQUEST,
                        -1,
                        |_| panic!("unexpected authz"),
                        no_audit
                    ),
                    Err(reason)
                );
                assert_eq!(
                    guard.check(user(1), live(), MODERN, 100, no_audit),
                    Err(reason)
                );
                assert_eq!(
                    guard.observe(live().binding, State::Quarantined),
                    Err(reason)
                );
            }
            let mut guard = granted();
            assert_eq!(
                guard.check(user(9), stopped, IMAP, i64::MAX, no_audit),
                Err(reason)
            );
            assert_eq!(
                guard.check(user(1), live(), IMAP, 100, no_audit),
                Err(reason)
            );
            assert_eq!(
                guard.issue(user(1), live(), REQUEST, 500, authorize, no_audit),
                Err(reason)
            );
            let mut guard = granted();
            assert_eq!(guard.observe(live().binding, state), Err(reason));
            assert_eq!(guard.observe(live().binding, State::Active), Err(reason));
        }
    }

    #[test]
    fn quarantine_cannot_restore_time_after_an_exemption_limit_is_tightened() {
        let restricted = Live {
            state: State::Quarantined,
            policy: Some(Policy {
                max_exemption_ttl_secs: 10,
                ..POLICY
            }),
            ..live()
        };
        let rpc = Request {
            protocol: Legacy::RpcMapi,
            ttl_secs: 10,
        };
        let mut signin = granted();
        let mut grant = granted();
        assert_eq!(
            signin.check(user(1), restricted, MODERN, 108, no_audit),
            Err(Denial::Blocked)
        );
        assert_eq!(
            grant.issue(user(1), restricted, rpc, 108, authorize, no_audit),
            Err(Denial::Blocked)
        );
        for mut guard in [signin, grant] {
            assert_eq!(
                guard.check(user(1), live(), Protocol::RpcMapi, 109, no_audit),
                Err(Denial::Blocked)
            );
            assert_eq!(guard.check(user(1), live(), IMAP, 109, committed), Ok(()));
            assert_eq!(
                guard.check(user(1), live(), IMAP, 110, no_audit),
                Err(Denial::Blocked)
            );
        }
    }

    #[test]
    fn incomplete_or_quarantined_state_blocks_without_latching() {
        let mut guard = granted();
        for state in [State::Unknown, State::Quarantined] {
            let unavailable = Live { state, ..live() };
            assert_eq!(
                guard.check(user(1), unavailable, MODERN, 110, no_audit),
                Err(Denial::Blocked)
            );
            assert_eq!(
                guard.check(user(1), unavailable, IMAP, 110, no_audit),
                Err(Denial::Blocked)
            );
            assert_eq!(
                closed().issue(user(1), unavailable, REQUEST, 110, authorize, no_audit),
                Err(Denial::Blocked)
            );
        }
        assert_eq!(guard.check(user(1), live(), IMAP, 111, committed), Ok(()));
    }

    #[test]
    fn target_and_writer_require_direct_sealed_identity_same_tenant_and_generation() {
        let denied = Err(Denial::Forbidden);
        let classes = BTreeSet::from(["security".into()]);
        let perms = BTreeSet::from(["access.policy_write".into()]);
        let mut guard = granted();
        for id in [1, 2] {
            let base = user(id);
            for bad in [
                User {
                    domain: None,
                    ..base
                },
                User {
                    domain: Some(8),
                    ..base
                },
                User {
                    actor: user(3).actor,
                    ..base
                },
                User {
                    generation: Generation(0),
                    ..base
                },
                User {
                    generation: Generation(4),
                    ..base
                },
                User {
                    direct: false,
                    ..base
                },
            ] {
                if id == 1 {
                    assert_eq!(guard.check(bad, live(), MODERN, 500, no_audit), denied);
                    assert_eq!(
                        guard.issue(bad, live(), REQUEST, 500, authorize, no_audit),
                        denied
                    );
                } else {
                    assert_eq!(
                        guard.issue(
                            user(1),
                            live(),
                            REQUEST,
                            500,
                            |binding| {
                                authority(&classes, &perms).authorize(bad, binding, |_| true)
                            },
                            no_audit
                        ),
                        denied
                    );
                }
            }
        }
        let mut own = authority(&classes, &perms);
        own.admin.0 = user(1).actor;
        assert_eq!(own.authorize(user(1), live().binding, |_| true), denied);
        assert_eq!(guard.check(user(1), live(), IMAP, 100, committed), Ok(()));
    }

    #[test]
    fn security_permissions_match_canonical_catalog_including_shared_reads() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn sod_must_be_enforced_and_exact_across_all_permissions() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["access.policy_write".into(), "users.read".into()]);
        let binding = live().binding;
        let denied = Err(Denial::Forbidden);
        for wrong in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["Security".into()])),
            Some(BTreeSet::from(["system".into()])),
            Some(BTreeSet::from(["security".into(), "audit".into()])),
        ] {
            let mut auth = authority(&classes, &permissions);
            auth.classes = wrong.as_ref();
            assert_eq!(auth.authorize(user(2), binding, |_| true), denied);
        }
        for extra in [
            "users.impersonate",
            "access.policy_write.extra",
            "users.create",
            "audit.read",
            "*",
            "",
        ] {
            let mut mixed = permissions.clone();
            mixed.insert(extra.into());
            assert_eq!(
                authority(&classes, &mixed).authorize(user(2), binding, |_| true),
                denied
            );
        }
        let read = BTreeSet::from(["access.policy_read".into()]);
        assert_eq!(
            authority(&classes, &read).authorize(user(2), binding, |_| true),
            denied
        );
        assert_eq!(
            authority(&classes, &permissions).authorize(user(2), binding, |_| false),
            Ok(())
        );
    }

    #[test]
    fn unrelated_global_role_never_widens_an_ou_write() {
        let classes = BTreeSet::from(["security".into()]);
        let perms = BTreeSet::from(["access.policy_write".into(), "access.policy_read".into()]);
        let binding = live().binding;
        let denied = Err(Denial::Forbidden);
        for (scope, roles, unconfined) in [
            (Some(8), 1, true),
            (Some(7), 0, true),
            (Some(7), 1, false),
            (None, 257, true),
        ] {
            let auth = Authority {
                admin_scope: scope,
                roles,
                unconfined,
                ..authority(&classes, &perms)
            };
            assert_eq!(auth.authorize(user(2), binding, |_| true), denied);
        }
        for (scope, roles) in [(Some(7), 2), (None, 1), (None, 2)] {
            let auth = || Authority {
                admin_scope: scope,
                roles,
                ..authority(&classes, &perms)
            };
            assert_eq!(
                auth().authorize(user(2), binding, |keys| keys
                    .contains(&"access.policy_read")),
                denied
            );
            assert_eq!(
                auth().authorize(user(2), binding, |keys| keys == ["access.policy_write"]),
                Ok(())
            );
        }
    }
}
