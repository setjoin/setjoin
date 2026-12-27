//! Serialize guest activity, sponsor decisions and lifecycle events through one
//! guard per account generation, across all sessions. Use committed directory
//! evidence and trusted Unix seconds. Reducers own durable changes and audit.
//! After state loss restore all fences, clocks and limits before serving, or
//! require a new generation. Session and resource checks remain separate.
#![forbid(unsafe_code)]

pub use super::guest_reverify_cadence_guard::{
    Binding, MAX_REVIEW_INTERVAL_SECS as MAX_REATTEST_SECS,
};
pub use super::guest_session_idle_cap_guard::Activity;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::{collections::BTreeSet, fmt};

const DAY: i64 = 86_400;
pub const MAX_IDLE_DAYS: i64 = 365;
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// Internal decisions only. Return a uniform denial at the public boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    DomainBlocked,
    SponsorRevoked,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Expired,
    ReattestationRequired,
}

/// Both limits must be positive and within the original approval. Each
/// retains its shortest verified value for the lifetime of this generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    /// Expire only after this many complete 24-hour periods of inactivity.
    pub max_idle_days: i64,
    /// Guest access stops at the due instant until the sponsor signs off.
    pub max_reattest_secs: i64,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_IDLE_DAYS).contains(&self.max_idle_days)
            || !(1..=MAX_REATTEST_SECS).contains(&self.max_reattest_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self, ceiling: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        if live.max_idle_days > ceiling.max_idle_days
            || live.max_reattest_secs > ceiling.max_reattest_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: self.tenant_id,
            max_idle_days: self.max_idle_days.min(live.max_idle_days),
            max_reattest_secs: self.max_reattest_secs.min(live.max_reattest_secs),
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    LegalHold,
    Immutable,
    Locked,
    Expired,
}

/// Supply independently of the request, including on partial reads. Only
/// report Active for a verified external guest with an allowed domain.
#[derive(Clone, Copy)]
pub struct LiveGuest {
    pub binding: Binding,
    pub state: State,
    pub domain_blocked: bool,
    pub sponsor_revoked: bool,
    /// Includes disablement, wipe, clone and replay evidence.
    pub revoked: bool,
    /// Verified active member sponsoring this account in the host tenant.
    pub sponsor_id: Option<ActorId>,
    pub policy: Option<Policy>,
}

#[derive(Default)]
struct Fences {
    domain_blocked: bool,
    sponsor_revoked: bool,
    legal_hold: bool,
    immutable: bool,
    locked: bool,
    revoked: bool,
    expired: bool,
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

// Private projection of a freshly authenticated principal. No audit metadata.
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
    fn require_direct_user(self, tenant_id: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant_id) || self.delegated || !valid_generation(self.generation) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn access(self, binding: Binding, activity: Activity) -> Result<Action, Denial> {
        self.require_direct_user(binding.tenant_id)?;
        if !self.guest || self.id != binding.guest_id || self.generation != binding.generation {
            return Err(Denial::Forbidden);
        }
        Ok(Action::Access(activity))
    }
}

struct Sponsor<'a> {
    actor: Actor,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Sponsor<'_> {
    fn approve(
        self,
        binding: Binding,
        sponsor_id: ActorId,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<Action, Denial> {
        // Exact approval grant and class from admin-identity's PERM_CLASSES.
        let (permission, expected) = ("approvals.manage", "security");
        let tenant = binding.tenant_id;
        self.actor.require_direct_user(tenant)?;
        if self.actor.guest
            || self.actor.id == binding.guest_id
            || self.actor.id != sponsor_id
            || self.admin != (self.actor.id, self.actor.generation)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.contains("users.impersonate")
            || !self.permissions.contains(permission)
            // Reach from another role cannot widen an OU-only approval grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(Action::Reattest)
    }
}

enum Action {
    Access(Activity),
    Reattest,
}

pub struct GuestIdleReauthTtlGuard {
    binding: Binding,
    sponsor_id: ActorId,
    fences: Fences,
    ceiling: Policy,
    held_floor: Policy,
    last_active: i64,
    last_attested: i64,
    last_now: i64,
}

impl fmt::Debug for GuestIdleReauthTtlGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestIdleReauthTtlGuard")
            .finish_non_exhaustive()
    }
}

impl GuestIdleReauthTtlGuard {
    /// Initialize once from the approved limits and committed activity and
    /// sponsor review times. A sponsor replacement needs a new generation.
    pub fn new(
        binding: Binding,
        sponsor_id: ActorId,
        last_active: i64,
        last_attested: i64,
        approved: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || !valid_generation(binding.generation)
            || sponsor_id == binding.guest_id
        {
            return Err(Denial::InvalidBinding);
        }
        approved.validate(binding.tenant_id)?;
        if !(0..=MAX_UTC_SECS).contains(&last_active)
            || !(0..=MAX_UTC_SECS).contains(&last_attested)
        {
            return Err(Denial::InvalidClock);
        }
        Ok(Self {
            binding,
            sponsor_id,
            fences: Fences::default(),
            ceiling: approved,
            held_floor: approved,
            last_active,
            last_attested,
            last_now: last_active.max(last_attested),
        })
    }

    /// Retain matching terminal events even without a clock, policy or actor.
    /// Observation alone never authorizes access.
    pub fn observe(&mut self, live: LiveGuest) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let f = &mut self.fences;
        f.domain_blocked |= live.domain_blocked;
        f.sponsor_revoked |= live.sponsor_revoked;
        f.legal_hold |= live.state == State::LegalHold;
        f.immutable |= live.state == State::Immutable;
        f.locked |= live.state == State::Locked;
        f.revoked |= live.revoked;
        f.expired |= live.state == State::Expired;

        if f.domain_blocked {
            Err(Denial::DomainBlocked)
        } else if f.sponsor_revoked {
            Err(Denial::SponsorRevoked)
        } else if f.legal_hold {
            Err(Denial::LegalHold)
        } else if f.immutable {
            Err(Denial::Immutable)
        } else if f.locked {
            Err(Denial::Locked)
        } else if f.revoked {
            Err(Denial::Revoked)
        } else if f.expired {
            Err(Denial::Expired)
        } else if live.state != State::Active || live.sponsor_id != Some(self.sponsor_id) {
            Err(Denial::Forbidden)
        } else {
            Ok(())
        }
    }

    /// Only successful, verified guest interaction resets inactivity. Use
    /// Passive for background traffic, refreshes and eligibility checks.
    pub fn check_access(
        &mut self,
        user: &UserPrincipal,
        live: LiveGuest,
        activity: Activity,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, now, |binding, _| {
            Actor::from(user).access(binding, activity)
        })
    }

    /// Call only for an explicit sign-off from the assigned sponsor, with
    /// both principals freshly resolved from the same direct session.
    pub fn reattest(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: LiveGuest,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, now, |binding, sponsor_id| {
            Sponsor {
                actor: user.into(),
                admin: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .approve(binding, sponsor_id, |keys| admin.global_any(keys))
        })
    }

    fn evaluate(
        &mut self,
        live: LiveGuest,
        now: i64,
        authorize: impl FnOnce(Binding, ActorId) -> Result<Action, Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.tighten(policy, self.ceiling)?;
        let idle_limit = floor
            .max_idle_days
            .checked_mul(DAY)
            .ok_or(Denial::InvalidPolicy)?;
        let idle = now
            .checked_sub(self.last_active)
            .ok_or(Denial::InvalidClock)?;
        let since_review = now
            .checked_sub(self.last_attested)
            .ok_or(Denial::InvalidClock)?;
        let action = authorize(self.binding, self.sponsor_id)?;

        // A valid tightening survives a denied access and subsequent policy rollback.
        self.held_floor = floor;
        self.last_now = now;
        if idle > idle_limit {
            self.fences.expired = true;
            return Err(Denial::Expired);
        }
        match action {
            Action::Access(_) if since_review >= floor.max_reattest_secs => {
                return Err(Denial::ReattestationRequired);
            }
            Action::Access(Activity::Interactive) => self.last_active = now,
            Action::Access(Activity::Passive) => {}
            Action::Reattest => self.last_attested = now,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Activity::{Interactive, Passive};
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_idle_days: 4,
        max_reattest_secs: 2 * DAY,
    };

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: id(11),
            generation: Generation(3),
        }
    }

    fn live() -> LiveGuest {
        LiveGuest {
            binding: binding(),
            state: State::Active,
            domain_blocked: false,
            sponsor_revoked: false,
            revoked: false,
            sponsor_id: Some(id(42)),
            policy: Some(POLICY),
        }
    }

    fn guard() -> GuestIdleReauthTtlGuard {
        GuestIdleReauthTtlGuard::new(binding(), id(42), 0, 0, POLICY).unwrap()
    }

    fn guest() -> Actor {
        Actor {
            id: binding().guest_id,
            generation: binding().generation,
            domain: Some(7),
            guest: true,
            delegated: false,
        }
    }

    fn access(activity: Activity) -> impl FnOnce(Binding, ActorId) -> Result<Action, Denial> {
        move |key, _| guest().access(key, activity)
    }

    fn sponsor<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Sponsor<'a> {
        let actor = Actor {
            id: id(42),
            generation: Generation(9),
            guest: false,
            ..guest()
        };
        Sponsor {
            actor,
            admin: (actor.id, actor.generation),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    fn approve(key: Binding, sponsor_id: ActorId) -> Result<Action, Denial> {
        sponsor(
            &BTreeSet::from(["security".into()]),
            &BTreeSet::from(["approvals.manage".into()]),
        )
        .approve(key, sponsor_id, |_| false)
    }

    fn no_auth(_: Binding, _: ActorId) -> Result<Action, Denial> {
        panic!("unexpected principal lookup")
    }

    #[test]
    fn invalid_binding_or_history_cannot_start_a_guard() {
        for key in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(u64::MAX),
                ..binding()
            },
            Binding {
                guest_id: id(42),
                ..binding()
            },
        ] {
            assert_eq!(
                GuestIdleReauthTtlGuard::new(key, id(42), 0, 0, POLICY).unwrap_err(),
                InvalidBinding
            );
        }
        for (active, reviewed) in [(-1, 0), (0, -1), (i64::MAX, 0), (0, i64::MAX)] {
            assert_eq!(
                GuestIdleReauthTtlGuard::new(binding(), id(42), active, reviewed, POLICY)
                    .unwrap_err(),
                InvalidClock
            );
        }
        for (active, reviewed) in [(80, 90), (90, 80)] {
            let mut g =
                GuestIdleReauthTtlGuard::new(binding(), id(42), active, reviewed, POLICY).unwrap();
            assert_eq!(g.evaluate(live(), 89, no_auth), Err(InvalidClock));
            assert_eq!(g.evaluate(live(), 90, access(Passive)), Ok(()));
        }
    }

    #[test]
    fn only_the_bound_direct_guest_records_activity() {
        let mut g = guard();
        for actor in [
            Actor {
                id: id(12),
                ..guest()
            },
            Actor {
                domain: None,
                ..guest()
            },
            Actor {
                domain: Some(8),
                ..guest()
            },
            Actor {
                generation: Generation(0),
                ..guest()
            },
            Actor {
                generation: Generation(4),
                ..guest()
            },
            Actor {
                guest: false,
                ..guest()
            },
            Actor {
                delegated: true,
                ..guest()
            },
        ] {
            assert_eq!(
                g.evaluate(live(), 100, |key, _| actor.access(key, Interactive)),
                Err(Forbidden)
            );
        }
        assert_eq!((g.last_active, g.last_now), (0, 0));
        assert_eq!(g.evaluate(live(), 10, access(Interactive)), Ok(()));
        assert_eq!(g.evaluate(live(), 11, access(Passive)), Ok(()));
        assert_eq!((g.last_active, g.last_now, g.last_attested), (10, 11, 0));
    }

    #[test]
    fn guest_self_signoff_other_members_and_stale_admin_proofs_cannot_renew() {
        let mut g = guard();
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["approvals.manage".into()]);
        let signer = || sponsor(&classes, &permissions);
        let member = signer().actor;
        let mut reject = |proof: Sponsor<'_>| {
            let attempt = |key, sponsor_id| proof.approve(key, sponsor_id, |_| true);
            assert_eq!(g.evaluate(live(), 100, attempt), Err(Forbidden));
        };
        for actor in [
            guest(),
            Actor {
                guest: false,
                ..guest()
            },
            Actor {
                guest: true,
                ..member
            },
            Actor {
                id: id(12),
                ..member
            },
            Actor {
                delegated: true,
                ..member
            },
            Actor {
                domain: None,
                ..member
            },
            Actor {
                domain: Some(8),
                ..member
            },
            Actor {
                generation: Generation(0),
                ..member
            },
            Actor {
                generation: Generation(u64::MAX),
                ..member
            },
        ] {
            reject(Sponsor {
                actor,
                admin: (actor.id, actor.generation),
                ..signer()
            });
        }
        for admin in [(id(12), member.generation), (member.id, Generation(8))] {
            reject(Sponsor { admin, ..signer() });
        }
        assert_eq!((g.last_attested, g.last_now), (0, 0));
        assert_eq!(
            g.evaluate(live(), 2 * DAY, access(Interactive)),
            Err(ReattestationRequired)
        );
        assert_eq!(g.evaluate(live(), 2 * DAY, approve), Ok(()));
        assert_eq!(g.evaluate(live(), 2 * DAY, access(Interactive)), Ok(()));
    }

    #[test]
    fn sponsor_requires_exact_class_permission_and_same_assignment_reach() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["approvals.manage".into()]);
        let signer = || sponsor(&classes, &permissions);
        let audit = BTreeSet::from(["audit".into()]);
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        let global = |keys: &[&str]| keys == ["approvals.manage"];
        for proof in [
            Sponsor {
                classes: None,
                ..signer()
            },
            Sponsor {
                classes: Some(&audit),
                ..signer()
            },
            Sponsor {
                classes: Some(&mixed),
                ..signer()
            },
            Sponsor {
                roles: 0,
                ..signer()
            },
            Sponsor {
                unconfined: false,
                ..signer()
            },
            Sponsor {
                admin_scope: Some(8),
                ..signer()
            },
        ] {
            assert!(matches!(
                proof.approve(binding(), id(42), global),
                Err(Forbidden)
            ));
        }
        for keys in [
            BTreeSet::from(["approvals.manage.extra".into()]),
            BTreeSet::from(["guests.manage".into()]),
            BTreeSet::from(["approvals.manage".into(), "users.impersonate".into()]),
        ] {
            assert!(matches!(
                sponsor(&classes, &keys).approve(binding(), id(42), global),
                Err(Forbidden)
            ));
        }
        for (admin_scope, roles) in [(Some(7), 2), (None, 1)] {
            let proof = || Sponsor {
                admin_scope,
                roles,
                ..signer()
            };
            assert!(matches!(
                proof().approve(binding(), id(42), |_| false),
                Err(Forbidden)
            ));
            assert!(matches!(
                proof().approve(binding(), id(42), global),
                Ok(Action::Reattest)
            ));
        }
    }

    #[test]
    fn idle_boundary_is_inclusive_but_neither_review_nor_late_activity_can_revive() {
        let mut g = guard();
        let end = 4 * DAY;
        assert_eq!(g.evaluate(live(), end, approve), Ok(()));
        assert_eq!(g.evaluate(live(), end, access(Passive)), Ok(()));
        assert_eq!(
            g.evaluate(live(), end + 1, access(Interactive)),
            Err(Expired)
        );
        assert_eq!(g.evaluate(live(), end, no_auth), Err(Expired));
        assert_eq!(g.evaluate(live(), end + 1, approve), Err(Expired));
        assert_eq!(g.last_active, 0);

        let mut g = guard();
        assert_eq!(g.evaluate(live(), end + 1, approve), Err(Expired));
        assert_eq!(g.last_attested, 0);
        let mut g = guard();
        assert_eq!(g.evaluate(live(), 10, access(Interactive)), Ok(()));
        assert_eq!(g.evaluate(live(), end, approve), Ok(()));
        assert_eq!(g.evaluate(live(), end + 10, access(Interactive)), Ok(()));
        assert_eq!(g.evaluate(live(), end + 11, access(Passive)), Ok(()));
    }

    #[test]
    fn valid_tightening_survives_denial_rollback_and_signoff() {
        let mut g = guard();
        let tight = |days, secs| LiveGuest {
            policy: Some(Policy {
                max_idle_days: days,
                max_reattest_secs: secs,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(g.evaluate(tight(1, 100), 20, access(Passive)), Ok(()));
        assert_eq!(
            g.evaluate(tight(3, 30), 30, access(Interactive)),
            Err(ReattestationRequired)
        );
        assert_eq!(g.evaluate(live(), 29, no_auth), Err(InvalidClock));
        assert_eq!(
            g.evaluate(live(), 31, access(Interactive)),
            Err(ReattestationRequired)
        );
        assert_eq!(g.evaluate(live(), 31, approve), Ok(()));
        assert_eq!(g.evaluate(live(), 60, access(Passive)), Ok(()));
        assert_eq!(
            g.evaluate(live(), 61, access(Passive)),
            Err(ReattestationRequired)
        );
        assert_eq!((g.last_active, g.last_attested), (0, 31));
        assert_eq!(g.evaluate(live(), DAY + 1, approve), Err(Expired));
    }

    #[test]
    fn invalid_policy_and_clock_do_not_commit_either_limit_or_time() {
        let mut g = guard();
        let with = |policy| LiveGuest { policy, ..live() };
        for (days, secs) in [
            (0, 1),
            (-1, 1),
            (1, 0),
            (1, -1),
            (5, 1),
            (1, 2 * DAY + 1),
            (i64::MAX, 1),
            (1, i64::MAX),
        ] {
            let policy = Policy {
                max_idle_days: days,
                max_reattest_secs: secs,
                ..POLICY
            };
            assert_eq!(
                g.evaluate(with(Some(policy)), 50, no_auth),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
        ] {
            assert_eq!(g.evaluate(with(policy), 50, no_auth), Err(InvalidPolicy));
        }
        let tight = Policy {
            max_idle_days: 1,
            max_reattest_secs: 1,
            ..POLICY
        };
        for now in [i64::MIN, -1, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                g.evaluate(with(Some(tight)), now, no_auth),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 0);
        assert_eq!(g.evaluate(live(), 0, access(Passive)), Ok(()));
        let max = Policy {
            max_idle_days: MAX_IDLE_DAYS,
            max_reattest_secs: MAX_REATTEST_SECS,
            ..POLICY
        };
        assert!(GuestIdleReauthTtlGuard::new(binding(), id(42), 0, 0, max).is_ok());
        for policy in [
            Policy {
                max_idle_days: MAX_IDLE_DAYS + 1,
                ..max
            },
            Policy {
                max_reattest_secs: MAX_REATTEST_SECS + 1,
                ..max
            },
        ] {
            assert_eq!(
                GuestIdleReauthTtlGuard::new(binding(), id(42), 0, 0, policy).unwrap_err(),
                InvalidPolicy
            );
        }
    }

    #[test]
    fn wrong_binding_can_neither_set_nor_read_terminal_state() {
        let mut g = guard();
        for key in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                guest_id: id(12),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let foreign = LiveGuest {
                binding: key,
                domain_blocked: true,
                ..live()
            };
            assert_eq!(g.evaluate(foreign, -1, no_auth), Err(WrongBinding));
            assert_eq!(g.observe(live()), Ok(()));
            let mut revoked = guard();
            assert_eq!(
                revoked.observe(LiveGuest {
                    revoked: true,
                    ..live()
                }),
                Err(Revoked)
            );
            assert_eq!(revoked.observe(foreign), Err(WrongBinding));
            assert_eq!(revoked.observe(live()), Err(Revoked));
        }
    }

    #[test]
    fn matching_events_latch_before_policy_clock_actor_and_quarantine() {
        let mut g = guard();
        let revoked = LiveGuest {
            state: State::Quarantined,
            revoked: true,
            sponsor_id: None,
            policy: None,
            ..live()
        };
        for (event, reason) in [
            (
                LiveGuest {
                    state: State::Expired,
                    revoked: false,
                    ..revoked
                },
                Expired,
            ),
            (revoked, Revoked),
            (
                LiveGuest {
                    state: State::Locked,
                    ..revoked
                },
                Locked,
            ),
            (
                LiveGuest {
                    state: State::Immutable,
                    ..revoked
                },
                Immutable,
            ),
            (
                LiveGuest {
                    state: State::LegalHold,
                    ..revoked
                },
                LegalHold,
            ),
            (
                LiveGuest {
                    sponsor_revoked: true,
                    ..revoked
                },
                SponsorRevoked,
            ),
            (
                LiveGuest {
                    domain_blocked: true,
                    sponsor_revoked: true,
                    ..revoked
                },
                DomainBlocked,
            ),
        ] {
            assert_eq!(g.evaluate(event, i64::MAX, no_auth), Err(reason));
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(
                g.evaluate(
                    LiveGuest {
                        state: State::Quarantined,
                        ..live()
                    },
                    -1,
                    no_auth
                ),
                Err(reason)
            );
        }
        assert_eq!(g.observe(revoked), Err(DomainBlocked));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn quarantine_and_missing_or_mismatched_sponsor_are_transient() {
        let mut g = guard();
        for event in [
            LiveGuest {
                state: State::Quarantined,
                ..live()
            },
            LiveGuest {
                sponsor_id: None,
                ..live()
            },
            LiveGuest {
                sponsor_id: Some(id(12)),
                ..live()
            },
        ] {
            assert_eq!(g.evaluate(event, 100, no_auth), Err(Forbidden));
            assert_eq!(g.evaluate(live(), 0, access(Passive)), Ok(()));
        }
        assert_eq!(format!("{g:?}"), "GuestIdleReauthTtlGuard { .. }");
    }
}
