//! Serialize access and re-attestation through one guard per guest generation.
//! Supply fresh, committed lifecycle evidence independently of the request.
//! Reducers own durable reviews, suspension and revocation. Restore their
//! fences before serving traffic after a restart. All times are Unix seconds.
#![forbid(unsafe_code)]

use super::guest_session_scope_guard::GuestStatus;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};

pub const MAX_REVIEW_INTERVAL_SECS: i64 = 365 * 86_400;
pub const MAX_GRACE_SECS: i64 = 30 * 86_400;
// Last second of year 9999, as in the guest session guard.
const MAX_UTC_SECS: i64 = 253_402_300_799;
const MANAGE: &str = "guests.manage";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum SponsorStatus {
    /// Verified enabled, non-guest sponsor for this guest.
    Active,
    Inactive,
    Deleted,
}

#[derive(Clone, Copy)]
pub struct LiveGuest {
    pub binding: Binding,
    pub status: GuestStatus,
    pub expires_at_secs: Option<i64>,
    /// Missing or unverifiable sponsorship also suspends access.
    pub sponsor: Option<SponsorStatus>,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub review_interval_secs: i64,
    pub grace_secs: i64,
}

/// Access is in grace from the due instant until the exclusive suspension
/// deadline. A zero grace period requires review before the due instant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct ReviewWindow {
    pub due_at_secs: i64,
    pub suspend_at_secs: i64,
}

/// Internal outcomes only. Use a uniform refusal at the public boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    Suspended,
    Revoked,
    Expired,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_REVIEW_INTERVAL_SECS).contains(&self.review_interval_secs)
            || !(0..=MAX_GRACE_SECS).contains(&self.grace_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    // Compare the two durations independently, after validating both policies.
    // Lengthening the interval must not defeat a newly shortened grace period.
    fn tighten(self, live: Self) -> Self {
        Self {
            tenant_id: self.tenant_id,
            review_interval_secs: self.review_interval_secs.min(live.review_interval_secs),
            grace_secs: self.grace_secs.min(live.grace_secs),
        }
    }

    fn window(self, start: i64) -> Result<ReviewWindow, Denial> {
        let due = start
            .checked_add(self.review_interval_secs)
            .ok_or(Denial::InvalidTime)?;
        let end = due
            .checked_add(self.grace_secs)
            .ok_or(Denial::InvalidTime)?;
        if start < 0 || end > MAX_UTC_SECS {
            return Err(Denial::InvalidTime);
        }
        Ok(ReviewWindow {
            due_at_secs: due,
            suspend_at_secs: end,
        })
    }
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

// Private projection so neither caller nor request can supply an actor domain.
#[derive(Clone, Copy)]
struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding, action: Action) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || !valid_generation(self.generation)
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        let eligible = match action {
            Action::Access => {
                self.guest && self.id == binding.guest_id && self.generation == binding.generation
            }
            Action::Attest => !self.guest && self.id != binding.guest_id,
        };
        eligible.then_some(()).ok_or(Denial::Forbidden)
    }
}

#[derive(Clone, Copy)]
enum Action {
    Access,
    Attest,
}

struct ReviewGrant {
    actor: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    manage: bool,
    global_manage: bool,
    sod_allowed: bool,
}

impl From<&AdminPrincipal> for ReviewGrant {
    fn from(admin: &AdminPrincipal) -> Self {
        Self {
            actor: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            manage: admin.has_permission(MANAGE),
            global_manage: admin.global_any(&[MANAGE]),
            sod_allowed: !admin.sod_enforced() || admin.active_sod_classes().contains("security"),
        }
    }
}

impl ReviewGrant {
    fn require_manage(&self, actor: Actor, tenant: i64) -> Result<(), Denial> {
        if self.actor != actor.id
            || self.generation != actor.generation
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || !self.sod_allowed
            || !self.manage
            // Never combine another role's unrestricted reach with an OU grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !self.global_manage)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum State {
    Active,
    Suspended,
    Revoked,
    Expired,
}

/// Fixed space. There is no reset or eviction path for this binding.
pub struct GuestReverifyCadenceGuard {
    binding: Binding,
    state: State,
    last_review_secs: i64,
    last_seen_secs: i64,
    policy: Policy,
    expires_at_secs: Option<i64>,
}

impl GuestReverifyCadenceGuard {
    /// Start from the committed approval or last successful review and the
    /// policy in force then. A later policy cannot extend a running window.
    pub fn new(binding: Binding, last_review_secs: i64, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || !valid_generation(binding.generation) {
            return Err(Denial::Forbidden);
        }
        policy.validate(binding.tenant_id)?;
        let _ = policy.window(last_review_secs)?;
        Ok(Self {
            binding,
            state: State::Active,
            last_review_secs,
            last_seen_secs: last_review_secs,
            policy,
            expires_at_secs: None,
        })
    }

    /// This check never renews a review or grants application permissions.
    pub fn check_access(
        &mut self,
        user: &UserPrincipal,
        live: LiveGuest,
        policy: Policy,
        now: i64,
    ) -> Result<ReviewWindow, Denial> {
        self.evaluate(live, policy, now, Action::Access, || {
            Actor::from(user).require_direct_user(live.binding, Action::Access)
        })
    }

    /// Require fresh sealed principals from the same direct admin session.
    /// Suspension requires separate lifecycle remediation, even after a
    /// sponsor is replaced. A review alone cannot re-enable the account.
    pub fn attest(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: LiveGuest,
        policy: Policy,
        now: i64,
    ) -> Result<ReviewWindow, Denial> {
        self.evaluate(live, policy, now, Action::Attest, || {
            let actor = Actor::from(user);
            actor.require_direct_user(live.binding, Action::Attest)?;
            ReviewGrant::from(admin).require_manage(actor, live.binding.tenant_id)
        })
    }

    /// Record or rehydrate trusted lifecycle evidence without live principals.
    /// Verifies binding first so foreign snapshots cannot probe or set latches.
    pub fn observe(&mut self, live: LiveGuest, now: i64) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        // First terminal evidence wins, including during suspension and on
        // failed requests. Only the independently resolved binding matters.
        match self.state {
            State::Revoked => return Err(Denial::Revoked),
            State::Expired => return Err(Denial::Expired),
            State::Active | State::Suspended => {}
        }
        match live.status {
            GuestStatus::Revoked => {
                self.state = State::Revoked;
                return Err(Denial::Revoked);
            }
            GuestStatus::Expired => {
                self.state = State::Expired;
                return Err(Denial::Expired);
            }
            _ => {}
        }
        // A shortened deadline may already have passed at the last verified
        // observation. Clock rollback cannot invalidate that evidence.
        let elapsed = |end: i64| {
            (0..=self.last_seen_secs).contains(&end)
                || (0..=MAX_UTC_SECS).contains(&now) && (0..=now).contains(&end)
        };
        if self.expires_at_secs.is_some_and(elapsed) || live.expires_at_secs.is_some_and(elapsed) {
            self.state = State::Expired;
            return Err(Denial::Expired);
        }
        if matches!(self.state, State::Suspended) {
            return Err(Denial::Suspended);
        }
        if live.status != GuestStatus::Active
            || !matches!(live.sponsor, Some(SponsorStatus::Active))
        {
            self.state = State::Suspended;
            return Err(Denial::Suspended);
        }
        if !(self.last_seen_secs..=MAX_UTC_SECS).contains(&now)
            || live
                .expires_at_secs
                .is_some_and(|end| !(0..=MAX_UTC_SECS).contains(&end))
        {
            return Err(Denial::InvalidTime);
        }
        if let Some(end) = live.expires_at_secs {
            self.expires_at_secs = Some(self.expires_at_secs.map_or(end, |old| old.min(end)));
        }
        Ok(())
    }

    fn evaluate(
        &mut self,
        live: LiveGuest,
        policy: Policy,
        now: i64,
        action: Action,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<ReviewWindow, Denial> {
        self.observe(live, now)?;
        policy.validate(self.binding.tenant_id)?;
        let current = self.policy.tighten(policy);
        let window = current.window(self.last_review_secs)?;
        let next = match action {
            Action::Access => None,
            Action::Attest => Some(policy.window(now)?),
        };
        authorize()?;
        if now >= window.suspend_at_secs {
            self.state = State::Suspended;
            return Err(Denial::Suspended);
        }
        self.last_seen_secs = now;
        if let Some(next) = next {
            self.policy = policy;
            self.last_review_secs = now;
            Ok(next)
        } else {
            self.policy = current;
            Ok(window)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        review_interval_secs: 60,
        grace_secs: 10,
    };
    const FIRST: ReviewWindow = ReviewWindow {
        due_at_secs: 70,
        suspend_at_secs: 80,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: ActorId::new(41).unwrap(),
            generation: Generation(3),
        }
    }

    fn live() -> LiveGuest {
        LiveGuest {
            binding: binding(),
            status: GuestStatus::Active,
            expires_at_secs: None,
            sponsor: Some(SponsorStatus::Active),
        }
    }

    fn guard() -> GuestReverifyCadenceGuard {
        GuestReverifyCadenceGuard::new(binding(), 10, POLICY).unwrap()
    }

    fn guest() -> Actor {
        Actor {
            id: binding().guest_id,
            generation: binding().generation,
            domain: Some(7),
            guest: true,
            impersonated: false,
            agent: false,
        }
    }

    fn reviewer() -> Actor {
        Actor {
            id: ActorId::new(23).unwrap(),
            generation: Generation(5),
            guest: false,
            ..guest()
        }
    }

    fn grant() -> ReviewGrant {
        ReviewGrant {
            actor: reviewer().id,
            generation: reviewer().generation,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            manage: true,
            global_manage: false,
            sod_allowed: true,
        }
    }

    fn evaluate(
        guard: &mut GuestReverifyCadenceGuard,
        live: LiveGuest,
        now: i64,
        action: Action,
    ) -> Result<ReviewWindow, Denial> {
        guard.evaluate(live, POLICY, now, action, || match action {
            Action::Access => guest().require_direct_user(live.binding, action),
            Action::Attest => {
                reviewer().require_direct_user(live.binding, action)?;
                grant().require_manage(reviewer(), live.binding.tenant_id)
            }
        })
    }

    fn no_lookup() -> Result<(), Denial> {
        panic!("authority lookup before preflight")
    }

    #[test]
    fn access_never_renews_and_review_in_grace_restarts_cadence() {
        let mut g = guard();
        for now in [10, 69, 70, 79] {
            assert_eq!(evaluate(&mut g, live(), now, Action::Access), Ok(FIRST));
        }
        let second = ReviewWindow {
            due_at_secs: 139,
            suspend_at_secs: 149,
        };
        assert_eq!(evaluate(&mut g, live(), 79, Action::Attest), Ok(second));
        assert_eq!(evaluate(&mut g, live(), 148, Action::Access), Ok(second));
        assert_eq!(
            evaluate(&mut g, live(), 149, Action::Access),
            Err(Suspended)
        );
    }

    #[test]
    fn exclusive_deadline_suspends_even_on_review_and_survives_rollback() {
        for grace_secs in [0, 10] {
            let policy = Policy {
                grace_secs,
                ..POLICY
            };
            for action in [Action::Access, Action::Attest] {
                let mut g = guard();
                let end = 70 + grace_secs;
                assert!(g
                    .evaluate(live(), policy, end - 1, Action::Access, || Ok(()))
                    .is_ok());
                assert_eq!(
                    g.evaluate(live(), policy, end, action, || Ok(())),
                    Err(Suspended)
                );
                assert_eq!(
                    evaluate(&mut g, live(), end - 1, Action::Attest),
                    Err(Suspended)
                );
                assert_eq!(
                    evaluate(&mut g, live(), end + 1, Action::Access),
                    Err(Suspended)
                );
            }
        }
    }

    #[test]
    fn sponsorship_or_inactive_account_suspends_without_disclosing_cause() {
        for facts in [
            LiveGuest {
                sponsor: Some(SponsorStatus::Inactive),
                ..live()
            },
            LiveGuest {
                sponsor: Some(SponsorStatus::Deleted),
                ..live()
            },
            LiveGuest {
                sponsor: None,
                ..live()
            },
            LiveGuest {
                status: GuestStatus::Disabled,
                ..live()
            },
            LiveGuest {
                status: GuestStatus::Invited,
                ..live()
            },
        ] {
            for action in [Action::Access, Action::Attest] {
                let mut g = guard();
                let result = evaluate(&mut g, facts, 11, action);
                assert_eq!(format!("{result:?}"), "Err(Suspended)");
                assert_eq!(evaluate(&mut g, live(), 12, Action::Attest), Err(Suspended));
                assert_eq!(evaluate(&mut g, live(), 12, Action::Access), Err(Suspended));
            }
        }
        assert_eq!(
            format!("{FIRST:?}"),
            "ReviewWindow { due_at_secs: 70, suspend_at_secs: 80 }"
        );
    }

    #[test]
    fn terminal_facts_beat_invalid_clock_policy_reviewer_and_stale_active_replay() {
        let bad = Policy {
            tenant_id: 8,
            grace_secs: i64::MAX,
            ..POLICY
        };
        for (status, other, denial) in [
            (GuestStatus::Revoked, GuestStatus::Expired, Revoked),
            (GuestStatus::Expired, GuestStatus::Revoked, Expired),
        ] {
            for action in [Action::Access, Action::Attest] {
                for now in [i64::MIN, -1, 9, 10, i64::MAX] {
                    let mut g = guard();
                    let terminal = LiveGuest {
                        status,
                        sponsor: None,
                        expires_at_secs: Some(-1),
                        ..live()
                    };
                    assert_eq!(
                        g.evaluate(terminal, bad, now, action, no_lookup),
                        Err(denial)
                    );
                    let competing = LiveGuest {
                        status: other,
                        ..live()
                    };
                    assert_eq!(
                        g.evaluate(competing, POLICY, 11, action, no_lookup),
                        Err(denial)
                    );
                    assert_eq!(g.evaluate(live(), bad, -1, action, no_lookup), Err(denial));
                    assert_eq!(evaluate(&mut g, live(), 70, Action::Attest), Err(denial));
                    assert_eq!(evaluate(&mut g, live(), 71, Action::Access), Err(denial));
                }
            }
            let mut g = guard();
            assert_eq!(evaluate(&mut g, live(), 80, Action::Access), Err(Suspended));
            let facts = LiveGuest { status, ..live() };
            assert_eq!(
                g.evaluate(facts, bad, -1, Action::Attest, no_lookup),
                Err(denial)
            );
        }
    }

    #[test]
    fn foreign_facts_neither_set_nor_read_a_fence() {
        for binding in [
            Binding {
                tenant_id: 9,
                ..binding()
            },
            Binding {
                guest_id: reviewer().id,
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
            let mut g = guard();
            let foreign = LiveGuest {
                binding,
                status: GuestStatus::Revoked,
                ..live()
            };
            assert_eq!(
                g.evaluate(foreign, POLICY, 70, Action::Access, no_lookup),
                Err(Forbidden)
            );
            assert_eq!(evaluate(&mut g, live(), 10, Action::Access), Ok(FIRST));
            let expired = LiveGuest {
                status: GuestStatus::Expired,
                ..live()
            };
            assert_eq!(evaluate(&mut g, expired, 11, Action::Access), Err(Expired));
            assert_eq!(
                g.evaluate(foreign, POLICY, -1, Action::Attest, no_lookup),
                Err(Forbidden)
            );
            assert_eq!(evaluate(&mut g, live(), 12, Action::Attest), Err(Expired));
        }
    }

    #[test]
    fn shortened_account_expiry_survives_review_and_beats_policy() {
        let mut g = guard();
        let short = LiveGuest {
            expires_at_secs: Some(60),
            ..live()
        };
        assert_eq!(evaluate(&mut g, short, 40, Action::Access), Ok(FIRST));
        assert!(evaluate(&mut g, live(), 59, Action::Attest).is_ok());
        let bad = Policy {
            review_interval_secs: 0,
            ..POLICY
        };
        assert_eq!(
            g.evaluate(live(), bad, 60, Action::Attest, no_lookup),
            Err(Expired)
        );
        assert_eq!(evaluate(&mut g, live(), 59, Action::Access), Err(Expired));
        assert_eq!(
            evaluate(&mut guard(), short, 60, Action::Attest),
            Err(Expired)
        );
    }

    #[test]
    fn shortened_expiry_uses_verified_time_even_if_the_clock_fails() {
        let mut g = guard();
        let short = LiveGuest {
            expires_at_secs: Some(40),
            ..live()
        };
        assert_eq!(
            g.evaluate(short, POLICY, i64::MAX, Action::Access, no_lookup),
            Err(InvalidTime)
        );
        assert_eq!(evaluate(&mut g, live(), 40, Action::Access), Ok(FIRST));
        assert_eq!(
            g.evaluate(short, POLICY, -1, Action::Attest, no_lookup),
            Err(Expired)
        );
        assert_eq!(evaluate(&mut g, live(), 41, Action::Attest), Err(Expired));
    }

    #[test]
    fn invalid_inputs_never_advance_time_or_change_a_policy() {
        let mut g = guard();
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                review_interval_secs: 0,
                ..POLICY
            },
            Policy {
                review_interval_secs: -1,
                ..POLICY
            },
            Policy {
                review_interval_secs: MAX_REVIEW_INTERVAL_SECS + 1,
                ..POLICY
            },
            Policy {
                grace_secs: -1,
                ..POLICY
            },
            Policy {
                grace_secs: MAX_GRACE_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(GuestReverifyCadenceGuard::new(binding(), 0, policy).is_err());
            assert_eq!(
                g.evaluate(live(), policy, 75, Action::Attest, no_lookup),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 9, MAX_UTC_SECS - 60, i64::MAX] {
            assert_eq!(
                g.evaluate(live(), POLICY, now, Action::Attest, no_lookup),
                Err(InvalidTime)
            );
        }
        for end in [-1, i64::MAX] {
            let bad = LiveGuest {
                expires_at_secs: Some(end),
                ..live()
            };
            assert_eq!(
                g.evaluate(bad, POLICY, 75, Action::Access, no_lookup),
                Err(InvalidTime)
            );
        }
        assert_eq!(evaluate(&mut g, live(), 10, Action::Access), Ok(FIRST));
        assert_eq!(evaluate(&mut g, live(), 70, Action::Access), Ok(FIRST));
        assert_eq!(
            evaluate(&mut g, live(), 69, Action::Attest),
            Err(InvalidTime)
        );
    }

    #[test]
    fn validates_generation_epoch_and_both_additions() {
        let new = GuestReverifyCadenceGuard::new;
        for generation in [Generation(0), Generation(u64::MAX)] {
            assert!(new(
                Binding {
                    generation,
                    ..binding()
                },
                0,
                POLICY
            )
            .is_err());
        }
        assert!(new(
            Binding {
                tenant_id: 0,
                ..binding()
            },
            0,
            POLICY
        )
        .is_err());
        for start in [-1, MAX_UTC_SECS - 69, i64::MAX - 60, i64::MAX] {
            assert!(matches!(new(binding(), start, POLICY), Err(InvalidTime)));
        }
        let maximum = Policy {
            review_interval_secs: MAX_REVIEW_INTERVAL_SECS,
            grace_secs: MAX_GRACE_SECS,
            ..POLICY
        };
        assert!(new(binding(), 0, maximum).is_ok());
        assert!(new(binding(), MAX_UTC_SECS - 70, POLICY).is_ok());
    }

    #[test]
    fn tightening_either_duration_survives_stale_policy() {
        let mut g = guard();
        let fast = Policy {
            review_interval_secs: 30,
            ..POLICY
        };
        let brief = Policy {
            grace_secs: 1,
            ..POLICY
        };
        assert!(g
            .evaluate(live(), fast, 20, Action::Access, || Ok(()))
            .is_ok());
        assert!(g
            .evaluate(live(), brief, 30, Action::Access, || Ok(()))
            .is_ok());
        assert_eq!(
            evaluate(&mut g, live(), 40, Action::Access),
            Ok(ReviewWindow {
                due_at_secs: 40,
                suspend_at_secs: 41
            })
        );
        assert_eq!(evaluate(&mut g, live(), 41, Action::Attest), Err(Suspended));
    }

    #[test]
    fn require_direct_same_domain_identities_and_reject_self_attestation() {
        for (actor, action) in [(guest(), Action::Access), (reviewer(), Action::Attest)] {
            for invalid in [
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
                    generation: Generation(u64::MAX),
                    ..actor
                },
                Actor {
                    guest: !actor.guest,
                    ..actor
                },
                Actor {
                    impersonated: true,
                    ..actor
                },
                Actor {
                    agent: true,
                    ..actor
                },
            ] {
                assert_eq!(
                    invalid.require_direct_user(binding(), action),
                    Err(Forbidden)
                );
            }
        }
        let stale = Actor {
            generation: Generation(4),
            ..guest()
        };
        let other = Actor {
            id: reviewer().id,
            ..guest()
        };
        for actor in [stale, other] {
            assert_eq!(
                actor.require_direct_user(binding(), Action::Access),
                Err(Forbidden)
            );
        }
        let same = Actor {
            id: binding().guest_id,
            ..reviewer()
        };
        assert_eq!(
            same.require_direct_user(binding(), Action::Attest),
            Err(Forbidden)
        );
    }

    #[test]
    fn reviewer_needs_matching_admin_session_and_unconfined_management_grant() {
        for invalid in [
            ReviewGrant {
                actor: guest().id,
                ..grant()
            },
            ReviewGrant {
                generation: Generation(4),
                ..grant()
            },
            ReviewGrant {
                admin_scope: Some(8),
                global_manage: true,
                ..grant()
            },
            ReviewGrant {
                admin_scope: None,
                ..grant()
            },
            ReviewGrant {
                roles: 0,
                ..grant()
            },
            ReviewGrant {
                roles: 2,
                ..grant()
            },
            ReviewGrant {
                unconfined: false,
                ..grant()
            },
            ReviewGrant {
                manage: false,
                ..grant()
            },
            ReviewGrant {
                sod_allowed: false,
                ..grant()
            },
        ] {
            let mut g = guard();
            assert_eq!(
                g.evaluate(live(), POLICY, 79, Action::Attest, || invalid
                    .require_manage(reviewer(), 7)),
                Err(Forbidden)
            );
            assert_eq!(evaluate(&mut g, live(), 10, Action::Access), Ok(FIRST));
        }
        for admin_scope in [None, Some(7)] {
            let global = ReviewGrant {
                admin_scope,
                roles: 2,
                global_manage: true,
                ..grant()
            };
            assert_eq!(global.require_manage(reviewer(), 7), Ok(()));
        }
    }
}
