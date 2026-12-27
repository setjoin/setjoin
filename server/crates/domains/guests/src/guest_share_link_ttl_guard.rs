//! Administrative preflight for one committed share generation. Serialize
//! issuance, releases and lifecycle events through the same guard. The host
//! verifies external recipients, supplies fresh sealed admin authority on each
//! operation and consumes each release atomically with durable use accounting.
//! After state loss require a new generation. Never reissue a bearer token.
#![forbid(unsafe_code)]

pub use super::guest_directory_enum_ban_guard::State;
pub use super::guest_file_share_cap_guard::MAX_TTL_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

/// Includes replayed and spent tokens until expiry. Indefinite entries occupy
/// a slot for the generation unless a mandatory expiry invalidates them.
pub const MAX_LINKS: usize = 64;
pub const MAX_USES: usize = 1_000;
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub share_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Audience {
    Anonymous,
    External,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    /// None admits both audiences subject to the anonymous ban.
    pub only_audience: Option<Audience>,
    pub max_ttl_secs: i64,
    pub max_uses: usize,
    pub require_expiry: bool,
    pub ban_anonymous: bool,
    pub require_passcode: bool,
}

/// Independent committed evidence. Supply terminal facts even when a fresh
/// policy cannot be resolved. Revocation covers every link of this generation.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Issue {
        ttl_secs: Option<i64>,
        max_uses: usize,
    },
    Use,
}

/// Server-derived evidence only. Bind the original issuance second and actual
/// audience to the operation. Compute the token digest from the bearer and the
/// passcode proof with the link's salted password verifier. Never accept
/// client-supplied digests or a stored verifier as proof of presentation.
pub struct Request {
    pub binding: Binding,
    pub issued_at: i64,
    pub audience: Audience,
    pub token_sha256: [u8; 32],
    pub passcode_hash: Option<[u8; 32]>,
    pub operation: Operation,
}

/// Internal only. Map every denial to the same external refusal.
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
    UseLimit,
    Replay,
    Capacity,
}

use Denial::{Forbidden, InvalidPolicy, InvalidTime, InvalidTtl, UseLimit};

impl Policy {
    fn deadline(self, now: i64, ttl_secs: Option<i64>) -> Result<Option<i64>, Denial> {
        match ttl_secs {
            Some(ttl) if (1..=self.max_ttl_secs).contains(&ttl) => now
                .checked_add(ttl)
                .filter(|end| *end <= MAX_UTC_SECS)
                .map(Some)
                .ok_or(InvalidTime),
            None if !self.require_expiry => Ok(None),
            _ => Err(InvalidTtl),
        }
    }

    fn validate(mut self, binding: Binding) -> Result<Self, Denial> {
        if self.binding != binding
            || !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || !(1..=MAX_USES).contains(&self.max_uses)
        {
            return Err(InvalidPolicy);
        }
        if self.ban_anonymous {
            if self.only_audience == Some(Audience::Anonymous) {
                return Err(InvalidPolicy);
            }
            self.only_audience = Some(Audience::External);
        }
        Ok(self)
    }

    fn tighten(self, live: Self, approved: Self) -> Result<Self, Denial> {
        let live = live.validate(approved.binding)?;
        if live.max_ttl_secs > approved.max_ttl_secs
            || live.max_uses > approved.max_uses
            || (approved.require_expiry && !live.require_expiry)
            || (approved.require_passcode && !live.require_passcode)
            || (approved.ban_anonymous && !live.ban_anonymous)
            || (approved.only_audience.is_some() && approved.only_audience != live.only_audience)
            || matches!((self.only_audience, live.only_audience), (Some(a), Some(b)) if a != b)
        {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            binding: self.binding,
            only_audience: self.only_audience.or(live.only_audience),
            max_ttl_secs: self.max_ttl_secs.min(live.max_ttl_secs),
            max_uses: self.max_uses.min(live.max_uses),
            require_expiry: self.require_expiry || live.require_expiry,
            ban_anonymous: self.ban_anonymous || live.ban_anonymous,
            require_passcode: self.require_passcode || live.require_passcode,
        })
    }
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

// Security column of the private PERM_CLASSES catalog, including shared reads.
// A parity test checks this projection without a cross-domain dependency.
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

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
    admin_scope: Option<i64>,
    roles: usize,
    global: bool,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    fn sealed(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            global: !admin.global_permissions().is_empty(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.guest
            || self.delegated
            || !valid_generation(self.user.1)
            || self.user != self.admin
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // Never combine the permission of an OU role with another role's reach.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || self.global
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("sharing.manage")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Pin, Denial> {
    let pin = Pin::new(bytes.into());
    (pin != Pin::new([0; 32].into()))
        .then_some(pin)
        .ok_or(Forbidden)
}

struct Link {
    token: Pin,
    passcode: Option<Pin>,
    audience: Audience,
    issued_at: i64,
    expires_at: Option<i64>,
    max_uses: usize,
    uses: usize,
    replayed: bool,
}

impl Link {
    fn retain_until_expiry(&mut self, floor: Policy, now: i64) -> bool {
        let Some(end) = self.expires_at else {
            return !floor.require_expiry;
        };
        let Some(limit) = self.issued_at.checked_add(floor.max_ttl_secs) else {
            return false;
        };
        let expires_at = end.min(limit);
        self.expires_at = Some(expires_at);
        now < expires_at
    }
}

pub struct GuestShareLinkTtlGuard {
    binding: Binding,
    approved: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    links: Vec<Link>,
}

impl GuestShareLinkTtlGuard {
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        approved: Policy,
    ) -> Result<Self, Denial> {
        Self::enroll(binding, approved, || {
            Access::sealed(user, admin).authorize(binding.tenant_id)
        })
    }

    fn enroll(
        binding: Binding,
        approved: Policy,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.share_id <= 0 || !valid_generation(binding.generation)
        {
            return Err(Forbidden);
        }
        authorize()?;
        let approved = approved.validate(binding)?;
        Ok(Self {
            binding,
            approved,
            held_floor: approved,
            terminal: None,
            last_now: 0,
            links: Vec::new(),
        })
    }

    /// Clockless terminal delivery. Success grants no access. Quarantine is
    /// checked only for an authorized operation and never becomes permanent.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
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
        if let Some(reason) = self.terminal {
            self.links.clear();
            return Err(reason);
        }
        Ok(())
    }

    /// Authorize one issuance or consume one use. Return the exclusive Unix
    /// deadline, or None for a permitted indefinite link.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<Option<i64>, Denial> {
        self.check(live, request, now, |tenant| {
            Access::sealed(user, admin).authorize(tenant)
        })
    }

    fn check(
        &mut self,
        live: Live,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Option<i64>, Denial> {
        if request.binding != self.binding {
            return Err(Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Forbidden),
        }
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(InvalidPolicy)?, self.approved)?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(InvalidTime);
        }

        // Valid restrictions survive denied operations. A shorter ceiling
        // always runs from issuance. Preserve spent keys until their deadline.
        self.held_floor = floor;
        self.last_now = now;
        self.links
            .retain_mut(|link| link.retain_until_expiry(floor, now));

        let token = nonzero(request.token_sha256)?;
        // Compare every retained digest regardless of the matching position.
        let mut existing = None;
        for link in &mut self.links {
            if link.token == token {
                existing = Some(link);
            }
        }
        if let (Operation::Issue { .. }, Some(link)) = (request.operation, existing.as_mut()) {
            link.replayed = true;
            return Err(Denial::Replay);
        }
        let passcode = request.passcode_hash.map(nonzero).transpose()?;
        if (floor.require_passcode && passcode.is_none())
            || floor.only_audience.is_some_and(|a| a != request.audience)
        {
            return Err(Forbidden);
        }
        match request.operation {
            Operation::Issue { ttl_secs, max_uses } => {
                if request.issued_at != now {
                    return Err(Denial::Replay);
                }
                if !(1..=floor.max_uses).contains(&max_uses) {
                    return Err(UseLimit);
                }
                let expires_at = floor.deadline(now, ttl_secs)?;
                if self.links.len() >= MAX_LINKS {
                    return Err(Denial::Capacity);
                }
                self.links.try_reserve(1).map_err(|_| Denial::Capacity)?;
                self.links.push(Link {
                    token,
                    passcode,
                    audience: request.audience,
                    issued_at: now,
                    expires_at,
                    max_uses,
                    uses: 0,
                    replayed: false,
                });
                Ok(expires_at)
            }
            Operation::Use => {
                let link = existing.ok_or(Forbidden)?;
                if link.issued_at != request.issued_at
                    || link.audience != request.audience
                    || link.passcode != passcode
                {
                    return Err(Forbidden);
                }
                if link.replayed {
                    return Err(Denial::Replay);
                }
                if link.uses >= link.max_uses.min(floor.max_uses) {
                    return Err(UseLimit);
                }
                link.uses = link.uses.checked_add(1).ok_or(UseLimit)?;
                Ok(link.expires_at)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    type Guard = GuestShareLinkTtlGuard;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        share_id: 11,
        generation: Generation(23),
    };
    const APPROVED: Policy = Policy {
        binding: BINDING,
        only_audience: None,
        max_ttl_secs: 60,
        max_uses: 4,
        require_expiry: false,
        ban_anonymous: false,
        require_passcode: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        compromised: false,
        revoked: false,
        policy: Some(APPROVED),
    };

    fn guard() -> Guard {
        Guard::enroll(BINDING, APPROVED, || Ok(())).unwrap()
    }

    fn issue(key: u8, now: i64) -> Request {
        Request {
            binding: BINDING,
            issued_at: now,
            audience: Audience::External,
            token_sha256: [key; 32],
            passcode_hash: Some([91; 32]),
            operation: Operation::Issue {
                ttl_secs: Some(20),
                max_uses: 3,
            },
        }
    }

    fn redeem(key: u8) -> Request {
        Request {
            operation: Operation::Use,
            ..issue(key, 0)
        }
    }

    fn check(
        guard: &mut Guard,
        policy: Policy,
        request: Request,
        now: i64,
    ) -> Result<Option<i64>, Denial> {
        guard.check(
            Live {
                policy: Some(policy),
                ..LIVE
            },
            request,
            now,
            |_| Ok(()),
        )
    }

    fn unexpected(_: i64) -> Result<(), Denial> {
        panic!("unexpected principal lookup")
    }

    #[test]
    fn permission_catalog_matches_security_including_shared_reads() {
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
    fn one_direct_local_security_assignment_with_independent_session_generation() {
        let id = ActorId::new(15).unwrap();
        let session = (id, Generation(3));
        let classes = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let permissions = BTreeSet::from(["sharing.manage".to_owned(), "users.read".to_owned()]);
        let access = Access {
            user: session,
            admin: session,
            domain: Some(7),
            guest: false,
            delegated: false,
            admin_scope: Some(7),
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let mut guard = Guard::enroll(BINDING, APPROVED, || access.authorize(7)).unwrap();
        assert_eq!(
            guard.check(LIVE, issue(1, 0), 0, |t| access.authorize(t)),
            Ok(Some(20))
        );
        for bad in [
            Access {
                guest: true,
                ..access
            },
            Access {
                delegated: true,
                ..access
            },
            Access {
                user: (id, Generation(0)),
                admin: (id, Generation(0)),
                ..access
            },
            Access {
                admin: (id, BINDING.generation),
                ..access
            },
            Access {
                admin: (ActorId::new(16).unwrap(), session.1),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                global: true,
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&mixed),
                ..access
            },
        ] {
            assert_eq!(
                guard.check(LIVE, redeem(1), 50, |t| bad.authorize(t)),
                Err(Forbidden)
            );
        }
        for keys in [
            ["sharing.read", "security.write"],
            ["sharing.manage", "users.impersonate"],
            ["sharing.manage", "audit.read"],
            ["sharing.manage", "unknown"],
        ] {
            let perms = BTreeSet::from(keys.map(String::from));
            assert_eq!(
                Access {
                    permissions: &perms,
                    ..access
                }
                .authorize(7),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.last_now, 0);
        assert_eq!(check(&mut guard, APPROVED, redeem(1), 1), Ok(Some(20)));
    }

    #[test]
    fn invalid_or_foreign_bindings_cannot_set_or_read_latches() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                share_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(u64::MAX),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::enroll(binding, APPROVED, || panic!()),
                Err(Forbidden)
            ));
        }
        let revoked = Live {
            revoked: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                share_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(24),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = || Request {
                binding,
                ..issue(1, 0)
            };
            assert_eq!(g.observe(Live { binding, ..revoked }), Err(Forbidden));
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                g.check(quarantine, foreign(), 0, unexpected),
                Err(Forbidden)
            );
            assert_eq!(g.check(revoked, foreign(), 0, unexpected), Err(Forbidden));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(g.observe(revoked), Err(Revoked));
            assert_eq!(g.check(LIVE, foreign(), 0, unexpected), Err(Forbidden));
            assert_eq!(
                g.check(Live { binding, ..LIVE }, redeem(1), 0, unexpected),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn terminal_evidence_upgrades_without_clock_policy_or_principal() {
        let mut g = guard();
        assert_eq!(check(&mut g, APPROVED, issue(1, 0), 0), Ok(Some(20)));
        let event = Live {
            policy: None,
            ..LIVE
        };
        for (live, reason) in [
            (
                Live {
                    state: State::Disabled,
                    ..event
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..event
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..event
                },
                Compromised,
            ),
            (
                Live {
                    state: State::Locked,
                    ..event
                },
                Locked,
            ),
            (
                Live {
                    state: State::Immutable,
                    ..event
                },
                Immutable,
            ),
            (
                Live {
                    state: State::LegalHold,
                    ..event
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.check(live, redeem(1), i64::MAX, unexpected), Err(reason));
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(
                g.observe(Live {
                    state: State::Disabled,
                    ..event
                }),
                Err(reason)
            );
            assert!(g.links.is_empty());
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let q = Live {
            state: State::Quarantined,
            policy: None,
            ..LIVE
        };
        assert_eq!(g.observe(q), Ok(()));
        for live in [
            q,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            assert_eq!(
                g.check(live, redeem(0), -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.check(q, issue(1, 0), -1, |_| Ok(())), Err(Quarantined));
        assert_eq!(
            g.check(
                Live {
                    policy: None,
                    ..LIVE
                },
                issue(1, 0),
                0,
                |_| Ok(())
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(check(&mut g, APPROVED, issue(1, 0), 0), Ok(Some(20)));
    }

    #[test]
    fn rejected_policy_and_clock_leave_floor_time_and_links_untouched() {
        let mut g = guard();
        let strict = Policy {
            require_passcode: true,
            max_uses: 1,
            max_ttl_secs: 1,
            ..APPROVED
        };
        let external = Policy {
            only_audience: Some(Audience::External),
            ..APPROVED
        };
        assert_eq!(check(&mut g, external, issue(1, 0), 0), Ok(Some(20)));
        for policy in [
            Policy {
                binding: Binding {
                    share_id: 12,
                    ..BINDING
                },
                ..strict
            },
            Policy {
                max_ttl_secs: 0,
                ..strict
            },
            Policy {
                max_ttl_secs: i64::MAX,
                ..strict
            },
            Policy {
                max_ttl_secs: 61,
                ..strict
            },
            Policy {
                max_uses: 0,
                ..strict
            },
            Policy {
                max_uses: usize::MAX,
                ..strict
            },
            Policy {
                max_uses: 5,
                ..strict
            },
            Policy {
                only_audience: Some(Audience::Anonymous),
                ban_anonymous: true,
                ..strict
            },
            // Individually valid, disjoint with the held external-only floor.
            Policy {
                only_audience: Some(Audience::Anonymous),
                ..strict
            },
        ] {
            assert_eq!(check(&mut g, policy, issue(1, 0), 50), Err(InvalidPolicy));
        }
        for now in [-1, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(check(&mut g, strict, issue(1, 0), now), Err(InvalidTime));
        }
        assert!(g.held_floor == external);
        assert_eq!(g.last_now, 0);
        assert_eq!(check(&mut g, APPROVED, redeem(1), 2), Ok(Some(20)));
        assert_eq!(check(&mut g, strict, issue(1, 0), 1), Err(InvalidTime));
        assert_eq!(check(&mut g, APPROVED, redeem(1), 3), Ok(Some(20)));
    }

    #[test]
    fn approved_restrictions_cannot_be_removed_by_live_policy() {
        for approved in [
            Policy {
                require_expiry: true,
                ..APPROVED
            },
            Policy {
                require_passcode: true,
                ..APPROVED
            },
            Policy {
                ban_anonymous: true,
                ..APPROVED
            },
            Policy {
                only_audience: Some(Audience::External),
                ..APPROVED
            },
        ] {
            let mut g = Guard::enroll(BINDING, approved, || Ok(())).unwrap();
            assert_eq!(
                check(&mut g, APPROVED, issue(1, 50), 50),
                Err(InvalidPolicy)
            );
            assert_eq!(check(&mut g, approved, issue(1, 0), 0), Ok(Some(20)));
        }
    }

    #[test]
    fn stale_policy_cannot_restore_lifetime_or_uses() {
        let mut g = guard();
        for key in [1, 2] {
            assert_eq!(check(&mut g, APPROVED, issue(key, 0), 0), Ok(Some(20)));
        }
        let short = Policy {
            max_ttl_secs: 10,
            ..APPROVED
        };
        let one = Policy {
            max_uses: 1,
            ..APPROVED
        };
        assert_eq!(check(&mut g, short, redeem(1), 4), Ok(Some(10)));
        assert_eq!(check(&mut g, one, redeem(1), 5), Err(UseLimit));
        assert_eq!(check(&mut g, APPROVED, redeem(1), 6), Err(UseLimit));
        assert_eq!(check(&mut g, APPROVED, redeem(2), 9), Ok(Some(10)));
        assert_eq!(check(&mut g, APPROVED, redeem(2), 10), Err(Forbidden));
        assert!(g.links.is_empty());
        assert_eq!(check(&mut g, APPROVED, issue(3, 10), 10), Err(UseLimit));
        let long = Request {
            operation: Operation::Issue {
                ttl_secs: Some(11),
                max_uses: 1,
            },
            ..issue(3, 10)
        };
        assert_eq!(check(&mut g, APPROVED, long, 10), Err(InvalidTtl));
    }

    #[test]
    fn expiry_anonymous_and_passcode_floors_also_cover_existing_links() {
        let mut g = guard();
        let indefinite = Operation::Issue {
            ttl_secs: None,
            max_uses: 1,
        };
        let open = |key| Request {
            operation: indefinite,
            ..issue(key, 0)
        };
        let anonymous = |request| Request {
            audience: Audience::Anonymous,
            ..request
        };
        let unprotected = |request| Request {
            passcode_hash: None,
            ..request
        };
        assert_eq!(check(&mut g, APPROVED, open(1), 0), Ok(None));
        assert_eq!(check(&mut g, APPROVED, redeem(1), 0), Ok(None));
        assert_eq!(
            check(&mut g, APPROVED, anonymous(issue(2, 0)), 0),
            Ok(Some(20))
        );
        assert_eq!(
            check(&mut g, APPROVED, unprotected(issue(3, 0)), 0),
            Ok(Some(20))
        );
        let expiry = Policy {
            require_expiry: true,
            ..APPROVED
        };
        let ban = Policy {
            ban_anonymous: true,
            ..APPROVED
        };
        let protected = Policy {
            require_passcode: true,
            ..APPROVED
        };
        assert_eq!(check(&mut g, expiry, redeem(1), 0), Err(Forbidden));
        assert_eq!(check(&mut g, ban, anonymous(redeem(2)), 0), Err(Forbidden));
        assert_eq!(
            check(&mut g, protected, unprotected(redeem(3)), 0),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, APPROVED, open(4), 0), Err(InvalidTtl));
        assert_eq!(
            check(&mut g, APPROVED, anonymous(issue(4, 0)), 0),
            Err(Forbidden)
        );
        assert_eq!(
            check(&mut g, APPROVED, unprotected(issue(4, 0)), 0),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, APPROVED, redeem(3), 0), Err(Forbidden));
        assert_eq!(check(&mut g, APPROVED, issue(4, 0), 0), Ok(Some(20)));
        assert!(
            g.held_floor.require_passcode
                && g.held_floor.require_expiry
                && g.held_floor.ban_anonymous
        );
    }

    #[test]
    fn token_passcode_audience_and_issuance_must_match_before_consumption() {
        let mut g = guard();
        for bad in [
            issue(0, 0),
            Request {
                passcode_hash: Some([0; 32]),
                ..issue(1, 0)
            },
        ] {
            assert_eq!(check(&mut g, APPROVED, bad, 0), Err(Forbidden));
        }
        assert_eq!(check(&mut g, APPROVED, issue(1, 0), 0), Ok(Some(20)));
        for bad in [
            redeem(0),
            redeem(2),
            Request {
                passcode_hash: None,
                ..redeem(1)
            },
            Request {
                passcode_hash: Some([0; 32]),
                ..redeem(1)
            },
            Request {
                passcode_hash: Some([92; 32]),
                ..redeem(1)
            },
            Request {
                audience: Audience::Anonymous,
                ..redeem(1)
            },
            Request {
                issued_at: 1,
                ..redeem(1)
            },
        ] {
            assert_eq!(check(&mut g, APPROVED, bad, 1), Err(Forbidden));
        }
        for _ in 0..3 {
            assert_eq!(check(&mut g, APPROVED, redeem(1), 1), Ok(Some(20)));
        }
        assert_eq!(check(&mut g, APPROVED, redeem(1), 1), Err(UseLimit));
    }

    #[test]
    fn issue_limits_and_exclusive_deadline_are_checked() {
        let mut g = guard();
        for ttl in [i64::MIN, -1, 0, 61, i64::MAX] {
            let operation = Operation::Issue {
                ttl_secs: Some(ttl),
                max_uses: 1,
            };
            assert_eq!(
                check(
                    &mut g,
                    APPROVED,
                    Request {
                        operation,
                        ..issue(1, 0)
                    },
                    0
                ),
                Err(InvalidTtl)
            );
        }
        for max_uses in [0, 5, usize::MAX] {
            let operation = Operation::Issue {
                ttl_secs: Some(1),
                max_uses,
            };
            assert_eq!(
                check(
                    &mut g,
                    APPROVED,
                    Request {
                        operation,
                        ..issue(1, 0)
                    },
                    0
                ),
                Err(UseLimit)
            );
        }
        let last = MAX_UTC_SECS - 20;
        assert_eq!(
            check(&mut g, APPROVED, issue(1, last), last),
            Ok(Some(MAX_UTC_SECS))
        );
        assert_eq!(
            check(&mut g, APPROVED, issue(2, last + 1), last + 1),
            Err(InvalidTime)
        );
        let expired = Request {
            issued_at: last,
            ..redeem(1)
        };
        assert_eq!(
            check(&mut g, APPROVED, expired, MAX_UTC_SECS),
            Err(Forbidden)
        );
    }

    #[test]
    fn replay_is_per_token_and_capacity_returns_at_expiry() {
        let mut g = guard();
        for key in 1..=u8::try_from(MAX_LINKS).unwrap() {
            assert_eq!(check(&mut g, APPROVED, issue(key, 0), 0), Ok(Some(20)));
        }
        assert_eq!(check(&mut g, APPROVED, issue(1, 0), 1), Err(Replay));
        assert_eq!(check(&mut g, APPROVED, redeem(1), 1), Err(Replay));
        assert_eq!(check(&mut g, APPROVED, redeem(2), 1), Ok(Some(20)));
        assert_eq!(check(&mut g, APPROVED, issue(99, 19), 19), Err(Capacity));
        assert_eq!(check(&mut g, APPROVED, issue(1, 0), 20), Err(Replay));
        assert_eq!(check(&mut g, APPROVED, issue(99, 20), 20), Ok(Some(40)));
        assert_eq!(g.links.len(), 1);
    }
}
