//! Serialize guest consent, dispatch and lifecycle events per guest/app binding.
//! Enroll once from a verified tenant policy. Require a new generation after
//! state loss or policy expansion. The host verifies the OAuth exchange and live
//! entitlements. Reducers own durable consent, revocation and audit.
//! Times are trusted Unix seconds. A deadline is exclusive and never slides.
#![forbid(unsafe_code)]

pub use super::guest_consent_scope_guard::{Binding, Operation, MAX_TTL_SECS};
pub use super::guest_directory_enum_ban_guard::State;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_authz::scope_token_binding_guard::MAX_SCOPE_BYTES;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_CONSENTS: usize = 64;
const MAX_UTC_SECS: i64 = 253_402_300_799;

// Guest policy can narrow these capabilities. It cannot confer administrative,
// directory-write or mail-send authority, even through a mixed request.
const SCOPES: &[&str] = &[
    "chat.read",
    "meet.join",
    "drive.preview",
    "drive.read",
    "mail.read",
    "calendar.read",
];

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub allowed_scopes: &'a [&'a str],
    pub max_ttl_secs: i64,
}

/// Supply independently verified lifecycle facts even if policy is unavailable.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub policy: Option<Policy<'a>>,
}

/// The host binds a unique SHA-256 digest to the verified consent ceremony,
/// full grant, binding and immutable issuance time. Never re-date a retry.
/// Re-consent requires a fresh ceremony and key.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub consent_digest: [u8; 32],
    pub issued_at: i64,
    pub requested_scopes: &'a [&'a str],
    pub operation: Operation<'a>,
}

/// Internal outcomes only. Return a uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidScopes,
    ReconsentRequired,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Scopes(u8);

impl Scopes {
    fn parse(names: &[&str]) -> Result<Self, Denial> {
        if names.is_empty() || names.len() > SCOPES.len() {
            return Err(Denial::InvalidScopes);
        }
        let mut bits = 0;
        for name in names {
            if name.len() > MAX_SCOPE_BYTES {
                return Err(Denial::InvalidScopes);
            }
            let bit = SCOPES
                .iter()
                .position(|known| known == name)
                .and_then(|index| u32::try_from(index).ok())
                .and_then(|index| 1u8.checked_shl(index))
                .ok_or(Denial::InvalidScopes)?;
            if bits & bit != 0 {
                return Err(Denial::InvalidScopes);
            }
            bits |= bit;
        }
        Ok(Self(bits))
    }

    fn subset_of(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Floor {
    allowed: Scopes,
    max_ttl_secs: i64,
}

impl Policy<'_> {
    fn validate(self, binding: Binding) -> Result<Floor, Denial> {
        if self.binding != binding || !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Floor {
            allowed: Scopes::parse(self.allowed_scopes).map_err(|_| Denial::InvalidPolicy)?,
            max_ttl_secs: self.max_ttl_secs,
        })
    }
}

impl Floor {
    fn tighten(self, live: Self, approved: Self) -> Result<Self, Denial> {
        let allowed = Scopes(self.allowed.0 & live.allowed.0);
        if allowed.0 == 0
            || !live.allowed.subset_of(approved.allowed)
            || live.max_ttl_secs > approved.max_ttl_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed,
            max_ttl_secs: self.max_ttl_secs.min(live.max_ttl_secs),
        })
    }
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

#[derive(Clone, Copy)]
struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant) || self.delegated || !valid_generation(self.generation) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding.tenant_id)?;
        if !self.guest || self.id != binding.guest_id || self.generation != binding.generation {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test detects changes to the authoritative catalog.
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

struct PolicyAdmin<'a> {
    principal: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    global: bool,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl PolicyAdmin<'_> {
    fn authorize(&self, actor: Actor, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        actor.require_direct_user(tenant)?;
        // A second role cannot supply reach for an OU-limited permission.
        if actor.guest
            || actor.id == binding.guest_id
            || self.principal != (actor.id, actor.generation)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || self.global
            || !self.unconfined
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("security.write")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Consent {
    digest: CtOutput<Sha256>,
    granted: Scopes,
    issued_at: i64,
    expires_at: i64,
    replayed: bool,
}

pub struct GuestConsentScopeCapGuard {
    binding: Binding,
    approved: Floor,
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    consents: Vec<Consent>,
}

impl GuestConsentScopeCapGuard {
    /// Both sealed principals must come from the same direct admin session.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        approved: Policy<'_>,
    ) -> Result<Self, Denial> {
        Self::enroll(binding, approved, || {
            PolicyAdmin {
                principal: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                global: !admin.global_permissions().is_empty(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(user.into(), binding)
        })
    }

    fn enroll(
        binding: Binding,
        approved: Policy<'_>,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.app_id <= 0 || !valid_generation(binding.generation) {
            return Err(Denial::Forbidden);
        }
        authorize()?;
        let approved = approved.validate(binding)?;
        Ok(Self {
            binding,
            approved,
            held_floor: approved,
            terminal: None,
            last_now: 0,
            consents: Vec::new(),
        })
    }

    /// Clockless terminal evidence only. Success grants no access. Quarantine
    /// is transient and evaluated after authentication at dispatch.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        use Denial::{Compromised, Disabled, Immutable, LegalHold, Locked, Revoked};
        let held = self.terminal;
        self.terminal = if live.state == State::LegalHold || held == Some(LegalHold) {
            Some(LegalHold)
        } else if live.state == State::Immutable || held == Some(Immutable) {
            Some(Immutable)
        } else if live.state == State::Locked || held == Some(Locked) {
            Some(Locked)
        } else if live.compromised || held == Some(Compromised) {
            Some(Compromised)
        } else if live.revoked || held == Some(Revoked) {
            Some(Revoked)
        } else if live.state == State::Disabled {
            Some(Disabled)
        } else {
            held
        };
        self.terminal.map_or(Ok(()), Err)
    }

    /// Issue once or authorize one dispatch. Return the exclusive deadline.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.check(live, request, now, |binding| {
            Actor::from(user).authorize(binding)
        })
    }

    fn check(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<i64, Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Denial::Forbidden),
        }

        let policy = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .validate(self.binding)?;
        let floor = self.held_floor.tighten(policy, self.approved)?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Commit verified restrictions even on a denied dispatch. Shorten
        // existing deadlines from issuance, including replay tombstones.
        self.held_floor = floor;
        self.last_now = now;
        self.consents.retain_mut(|entry| {
            let Some(limit) = entry.issued_at.checked_add(floor.max_ttl_secs) else {
                return false;
            };
            entry.expires_at = entry.expires_at.min(limit);
            now < entry.expires_at
        });

        let digest = CtOutput::<Sha256>::new(request.consent_digest.into());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::Forbidden);
        }
        let existing = self
            .consents
            .iter_mut()
            .find(|entry| entry.digest == digest);
        match request.operation {
            Operation::Issue {
                granted_scopes,
                ttl_secs,
            } => {
                if let Some(entry) = existing {
                    entry.replayed = true;
                    return Err(Denial::Replay);
                }
                if request.issued_at != now {
                    return Err(Denial::Replay);
                }
                if !(1..=floor.max_ttl_secs).contains(&ttl_secs) {
                    return Err(Denial::InvalidTtl);
                }
                let expires_at = now
                    .checked_add(ttl_secs)
                    .filter(|end| *end <= MAX_UTC_SECS)
                    .ok_or(Denial::InvalidTime)?;
                if granted_scopes.len() > request.requested_scopes.len() {
                    return Err(Denial::InvalidScopes);
                }
                let requested = Scopes::parse(request.requested_scopes)?;
                let granted = Scopes::parse(granted_scopes)?;
                if !requested.subset_of(floor.allowed) || !granted.subset_of(requested) {
                    return Err(Denial::InvalidScopes);
                }
                if self.consents.len() >= MAX_CONSENTS {
                    return Err(Denial::Capacity);
                }
                self.consents.try_reserve(1).map_err(|_| Denial::Capacity)?;
                self.consents.push(Consent {
                    digest,
                    granted,
                    issued_at: now,
                    expires_at,
                    replayed: false,
                });
                Ok(expires_at)
            }
            Operation::Use => {
                let entry = existing
                    .filter(|entry| entry.issued_at == request.issued_at)
                    .ok_or(Denial::ReconsentRequired)?;
                if entry.replayed {
                    return Err(Denial::Replay);
                }
                let requested = Scopes::parse(request.requested_scopes)?;
                if !entry.granted.subset_of(floor.allowed) || !requested.subset_of(entry.granted) {
                    return Err(Denial::InvalidScopes);
                }
                Ok(entry.expires_at)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    type Guard = GuestConsentScopeCapGuard;
    const READ: &[&str] = &["mail.read"];
    const OTHER: &[&str] = &["calendar.read"];
    const BOTH: &[&str] = &["mail.read", "calendar.read"];

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: id(11),
            app_id: 23,
            generation: Generation(3),
        }
    }

    fn foreign() -> [Binding; 4] {
        let b = binding();
        [
            Binding { tenant_id: 8, ..b },
            Binding {
                guest_id: id(12),
                ..b
            },
            Binding { app_id: 24, ..b },
            Binding {
                generation: Generation(4),
                ..b
            },
        ]
    }

    fn guest() -> Actor {
        let b = binding();
        Actor {
            id: b.guest_id,
            generation: b.generation,
            domain: Some(b.tenant_id),
            guest: true,
            delegated: false,
        }
    }

    fn direct(b: Binding) -> Result<(), Denial> {
        guest().authorize(b)
    }

    fn live<'a>(scopes: &'a [&'a str], ttl: i64) -> Live<'a> {
        Live {
            binding: binding(),
            state: State::Active,
            compromised: false,
            revoked: false,
            policy: Some(Policy {
                binding: binding(),
                allowed_scopes: scopes,
                max_ttl_secs: ttl,
            }),
        }
    }

    fn active() -> Live<'static> {
        live(BOTH, 60)
    }

    fn guard() -> Guard {
        Guard::enroll(binding(), active().policy.unwrap(), || Ok(())).unwrap()
    }

    fn issue(
        key: u8,
        issued_at: i64,
        scopes: &'static [&'static str],
        ttl_secs: i64,
    ) -> Request<'static> {
        Request {
            binding: binding(),
            consent_digest: [key; 32],
            issued_at,
            requested_scopes: scopes,
            operation: Operation::Issue {
                granted_scopes: scopes,
                ttl_secs,
            },
        }
    }

    fn access(key: u8, issued_at: i64, scopes: &'static [&'static str]) -> Request<'static> {
        Request {
            operation: Operation::Use,
            ..issue(key, issued_at, scopes, 1)
        }
    }

    #[test]
    fn catalog_matches_security_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn enrollment_requires_a_single_local_security_assignment() {
        let actor = Actor {
            id: id(31),
            guest: false,
            ..guest()
        };
        let classes = BTreeSet::from(["security".to_string()]);
        let permissions = BTreeSet::from(["security.write".to_string(), "users.read".to_string()]);
        let admin = PolicyAdmin {
            principal: (actor.id, actor.generation),
            admin_scope: actor.domain,
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(admin.authorize(actor, binding()), Ok(()));
        for bad in [
            Actor {
                guest: true,
                ..actor
            },
            Actor {
                delegated: true,
                ..actor
            },
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(8),
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
            Actor {
                id: binding().guest_id,
                ..actor
            },
        ] {
            assert_eq!(admin.authorize(bad, binding()), Err(Forbidden));
        }
        let mixed = BTreeSet::from(["security".to_string(), "audit".to_string()]);
        for bad in [
            PolicyAdmin {
                principal: (id(32), actor.generation),
                ..admin
            },
            PolicyAdmin {
                principal: (actor.id, Generation(4)),
                ..admin
            },
            PolicyAdmin {
                admin_scope: None,
                ..admin
            },
            PolicyAdmin {
                admin_scope: Some(8),
                ..admin
            },
            PolicyAdmin { roles: 0, ..admin },
            PolicyAdmin { roles: 2, ..admin },
            PolicyAdmin {
                global: true,
                ..admin
            },
            PolicyAdmin {
                unconfined: false,
                ..admin
            },
            PolicyAdmin {
                classes: None,
                ..admin
            },
            PolicyAdmin {
                classes: Some(&mixed),
                ..admin
            },
        ] {
            assert_eq!(bad.authorize(actor, binding()), Err(Forbidden));
        }
        for keys in [
            ["users.read", "approvals.manage"],
            ["security.write", "users.impersonate"],
            ["security.write", "audit.export"],
        ] {
            let keys = BTreeSet::from(keys.map(str::to_string));
            let bad = PolicyAdmin {
                permissions: &keys,
                ..admin
            };
            assert_eq!(bad.authorize(actor, binding()), Err(Forbidden));
        }
        let invalid = live(&[], 0).policy.unwrap();
        assert!(matches!(
            Guard::enroll(binding(), invalid, || Err(Forbidden)),
            Err(Forbidden)
        ));
    }

    #[test]
    fn binding_precedes_observation_and_disclosure() {
        let policy = active().policy.unwrap();
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { app_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(u64::MAX),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::enroll(
                    bad,
                    Policy {
                        binding: bad,
                        ..policy
                    },
                    || Ok(())
                ),
                Err(Forbidden)
            ));
        }
        let mut g = guard();
        let event = Live {
            revoked: true,
            ..active()
        };
        let r = issue(1, 0, READ, 2);
        for other in foreign() {
            let wrong = Request {
                binding: other,
                ..r
            };
            assert_eq!(g.check(event, wrong, 0, direct), Err(Forbidden));
            assert_eq!(
                g.check(
                    Live {
                        binding: other,
                        ..event
                    },
                    r,
                    0,
                    direct
                ),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(
                    Live {
                        state: State::Quarantined,
                        ..active()
                    },
                    wrong,
                    0,
                    direct
                ),
                Err(Forbidden)
            );
            assert_eq!(g.observe(active()), Ok(()));
        }
        assert_eq!(g.observe(event), Err(Revoked));
        for other in foreign() {
            assert_eq!(
                g.check(
                    active(),
                    Request {
                        binding: other,
                        ..r
                    },
                    0,
                    direct
                ),
                Err(Forbidden)
            );
            assert_eq!(
                g.observe(Live {
                    binding: other,
                    compromised: true,
                    ..event
                }),
                Err(Forbidden)
            );
        }
        assert_eq!(g.observe(active()), Err(Revoked));
    }

    #[test]
    fn terminal_priority_is_clockless_sticky_and_precedes_authorization() {
        let mut g = guard();
        for (state, revoked, compromised, denial) in [
            (State::Disabled, false, false, Disabled),
            (State::Disabled, true, false, Revoked),
            (State::Quarantined, true, true, Compromised),
            (State::Locked, true, true, Locked),
            (State::Immutable, true, true, Immutable),
            (State::LegalHold, true, true, LegalHold),
        ] {
            let event = Live {
                state,
                revoked,
                compromised,
                policy: None,
                ..active()
            };
            assert_eq!(
                g.check(event, issue(0, 0, READ, 1), i64::MAX, |_| Err(Forbidden)),
                Err(denial)
            );
            assert_eq!(g.observe(active()), Err(denial));
            assert_eq!(
                g.observe(Live {
                    state: State::Disabled,
                    ..active()
                }),
                Err(denial)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn only_direct_guest_can_see_quarantine_or_advance_state() {
        let mut g = guard();
        let r = issue(1, 0, READ, 2);
        let quarantine = Live {
            state: State::Quarantined,
            policy: None,
            ..active()
        };
        for bad in [
            Actor {
                domain: None,
                ..guest()
            },
            Actor {
                domain: Some(8),
                ..guest()
            },
            Actor {
                delegated: true,
                ..guest()
            },
            Actor {
                guest: false,
                ..guest()
            },
            Actor {
                id: id(12),
                ..guest()
            },
            Actor {
                generation: Generation(4),
                ..guest()
            },
        ] {
            for evidence in [quarantine, live(&[], 0), live(READ, 1)] {
                for now in [10, i64::MAX] {
                    assert_eq!(
                        g.check(evidence, r, now, |b| bad.authorize(b)),
                        Err(Forbidden)
                    );
                }
            }
        }
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(g.check(quarantine, r, -1, direct), Err(Quarantined));
        assert!(g.held_floor == g.approved && g.consents.is_empty());
        assert_eq!(g.check(active(), r, 0, direct), Ok(2));
    }

    #[test]
    fn valid_tightening_survives_denied_use_and_stale_policy() {
        let mut g = guard();
        assert_eq!(g.check(active(), issue(1, 5, BOTH, 40), 5, direct), Ok(45));
        assert_eq!(g.check(active(), issue(2, 6, READ, 50), 6, direct), Ok(56));
        let narrowed = access(1, 5, READ);
        // A narrow dispatch cannot hide the rest of an oversized grant.
        assert_eq!(
            g.check(live(READ, 10), narrowed, 8, direct),
            Err(InvalidScopes)
        );
        assert_eq!(g.check(active(), narrowed, 9, direct), Err(InvalidScopes));
        assert_eq!(
            g.check(active(), issue(3, 9, OTHER, 1), 9, direct),
            Err(InvalidScopes)
        );
        assert_eq!(
            g.check(active(), issue(3, 9, READ, 11), 9, direct),
            Err(InvalidTtl)
        );
        let read = access(2, 6, READ);
        assert_eq!(g.check(active(), read, 15, direct), Ok(16));
        assert_eq!(g.check(active(), read, 16, direct), Err(ReconsentRequired));
        assert_eq!(g.check(active(), read, 15, direct), Err(InvalidTime));
        assert_eq!(
            g.check(active(), issue(3, 16, READ, 10), 16, direct),
            Ok(26)
        );
    }

    #[test]
    fn overlapping_policies_cannot_restore_independently_removed_rights() {
        let all = live(SCOPES, 60);
        let mut g = Guard::enroll(binding(), all.policy.unwrap(), || Ok(())).unwrap();
        let r = issue(1, 0, READ, 30);
        assert_eq!(g.check(live(BOTH, 40), r, 0, direct), Ok(30));
        let read = access(1, 0, READ);
        let overlap = live(&["chat.read", "mail.read"], 50);
        assert_eq!(g.check(overlap, read, 1, direct), Ok(30));
        assert_eq!(
            g.check(all, issue(2, 1, READ, 41), 1, direct),
            Err(InvalidTtl)
        );
        for removed in [OTHER, &["chat.read"]] {
            assert_eq!(
                g.check(all, issue(2, 1, removed, 1), 1, direct),
                Err(InvalidScopes)
            );
        }
        assert_eq!(g.check(all, read, 30, direct), Err(ReconsentRequired));
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_past_expiry() {
        let mut g = guard();
        let r = issue(1, 10, READ, 10);
        assert_eq!(g.check(live(READ, 20), r, 10, direct), Ok(20));
        assert_eq!(g.check(active(), r, 10, direct), Err(Replay));
        let before = g.held_floor;
        assert_eq!(g.check(live(OTHER, 1), r, 100, direct), Err(InvalidPolicy));
        assert!(g.held_floor == before);
        assert_eq!(g.last_now, 10);
        assert_eq!(
            g.check(active(), access(1, 10, READ), 11, direct),
            Err(Replay)
        );
        assert_eq!(
            g.check(active(), issue(2, 11, READ, 20), 11, direct),
            Ok(31)
        );
    }

    #[test]
    fn invalid_policy_and_clock_cannot_tighten_or_reclaim() {
        let mut g = guard();
        let r = issue(1, 10, BOTH, 30);
        assert_eq!(g.check(active(), r, 10, direct), Ok(40));
        for invalid in [
            Live {
                policy: None,
                ..active()
            },
            live(&[], 10),
            live(&["mail.read", "mail.read"], 10),
            live(&["chat.read"], 10),
            live(READ, 0),
            live(READ, 61),
            live(READ, i64::MAX),
        ] {
            assert_eq!(g.check(invalid, r, 50, direct), Err(InvalidPolicy));
        }
        for other in foreign() {
            let policy = Policy {
                binding: other,
                ..active().policy.unwrap()
            };
            assert_eq!(
                g.check(
                    Live {
                        policy: Some(policy),
                        ..active()
                    },
                    r,
                    50,
                    direct
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(g.check(live(READ, 1), r, now, direct), Err(InvalidTime));
        }
        assert!(g.held_floor == g.approved);
        assert_eq!(g.last_now, 10);
        assert_eq!(g.check(active(), access(1, 10, BOTH), 11, direct), Ok(40));
    }

    #[test]
    fn scope_names_are_exact_and_privilege_cannot_hide_in_a_subset() {
        let mut g = guard();
        let r = issue(1, 0, READ, 1);
        let long = "a".repeat(MAX_SCOPE_BYTES + 1);
        for banned in [
            "admin",
            "directory.write",
            "mail.send",
            "chat.write",
            "offline_access",
            "",
            "*",
            "Mail.Read",
            "mail.read ",
            "mail.read\u{c}",
            "mail.read\u{a0}",
            "mail.read\u{034f}",
            "mail.read\u{115f}",
            "mail.read\u{1160}",
            "mail.read\u{3164}",
            "mail.read\u{ffa0}",
            "mail.read\u{fe00}",
            "mail.read\u{fe0f}",
            "mail.read\u{e0100}",
            "mail.read\u{e01ef}",
            &long,
        ] {
            let mixed = &["mail.read", banned];
            let request = Request {
                requested_scopes: mixed,
                ..r
            };
            assert_eq!(g.check(active(), request, 0, direct), Err(InvalidScopes));
            assert_eq!(g.check(live(mixed, 1), r, 0, direct), Err(InvalidPolicy));
        }
        for scopes in [&[][..], &["mail.read", "mail.read"], &["mail.read"; 7]] {
            assert_eq!(
                g.check(
                    active(),
                    Request {
                        requested_scopes: scopes,
                        ..r
                    },
                    0,
                    direct
                ),
                Err(InvalidScopes)
            );
        }
        for granted_scopes in [OTHER, BOTH, &["mail.send"], &[]] {
            let operation = Operation::Issue {
                granted_scopes,
                ttl_secs: 1,
            };
            assert_eq!(
                g.check(active(), Request { operation, ..r }, 0, direct),
                Err(InvalidScopes)
            );
        }
        assert_eq!(
            g.check(
                active(),
                Request {
                    requested_scopes: BOTH,
                    ..r
                },
                0,
                direct
            ),
            Ok(1)
        );
        assert_eq!(
            g.check(active(), access(1, 0, BOTH), 0, direct),
            Err(InvalidScopes)
        );
        assert_eq!(g.check(active(), access(1, 0, READ), 0, direct), Ok(1));
    }

    #[test]
    fn issuance_requires_nonzero_key_fresh_time_and_bounded_ttl() {
        let mut g = guard();
        for ttl in [-1, 0, 61, i64::MAX] {
            assert_eq!(
                g.check(active(), issue(1, 1, READ, ttl), 1, direct),
                Err(InvalidTtl)
            );
        }
        for issued_at in [-1, 0, 2, i64::MAX] {
            assert_eq!(
                g.check(active(), issue(1, issued_at, READ, 1), 1, direct),
                Err(Replay)
            );
        }
        for r in [issue(0, 1, READ, 1), access(0, 1, READ)] {
            assert_eq!(g.check(active(), r, 1, direct), Err(Forbidden));
        }
        assert!(g.consents.is_empty());
        let now = MAX_UTC_SECS - 1;
        assert_eq!(
            g.check(active(), issue(1, now, READ, 2), now, direct),
            Err(InvalidTime)
        );
        assert_eq!(
            g.check(active(), issue(1, now, READ, 1), now, direct),
            Ok(MAX_UTC_SECS)
        );
        assert_eq!(
            g.check(active(), access(1, 1, READ), now, direct),
            Err(ReconsentRequired)
        );
    }

    #[test]
    fn full_table_isolates_replay_and_reclaims_expired_entries() {
        let mut g = guard();
        for n in 1..=MAX_CONSENTS {
            let ttl = if n == 1 { 5 } else { 10 };
            let r = issue(u8::try_from(n).unwrap(), 0, READ, ttl);
            assert_eq!(g.check(active(), r, 0, direct), Ok(ttl));
        }
        assert_eq!(
            g.check(active(), issue(255, 0, READ, 5), 0, direct),
            Err(Capacity)
        );
        let replay = issue(1, 0, READ, 5);
        assert_eq!(
            g.check(active(), replay, 1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.check(active(), access(1, 0, READ), 1, direct), Ok(5));
        assert_eq!(g.check(active(), replay, 1, direct), Err(Replay));
        assert_eq!(
            g.check(active(), access(1, 0, READ), 2, direct),
            Err(Replay)
        );
        assert_eq!(g.check(active(), access(2, 0, READ), 2, direct), Ok(10));
        assert_eq!(
            g.check(active(), issue(255, 4, READ, 5), 4, direct),
            Err(Capacity)
        );
        assert_eq!(g.check(active(), issue(255, 5, READ, 5), 5, direct), Ok(10));
        assert_eq!(g.check(active(), replay, 5, direct), Err(Replay));
        assert_eq!(g.check(active(), replay, 0, direct), Err(InvalidTime));
        assert_eq!(
            g.check(active(), access(1, 0, READ), 5, direct),
            Err(ReconsentRequired)
        );
        assert_eq!(
            g.check(active(), access(2, 0, READ), 10, direct),
            Err(ReconsentRequired)
        );
        assert!(g.consents.is_empty());
    }
}
