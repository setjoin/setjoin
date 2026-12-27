//! Serialize dispatch and trusted lifecycle events through one guard per
//! authenticated admin session generation. Keep it across token refreshes.
//! Persist fences, clock and limits even on denial or require a new sign-in
//! after state loss. The route still owns target authorization and audit.
//! Times are trusted Unix seconds. Deadlines are exclusive.
#![forbid(unsafe_code)]

use crate::just_in_time_approval_guard::Role;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
pub use setjoin_authz::session_idle_cap_guard::Activity;
pub use setjoin_authz::session_step_up_guard::MAX_AGE_SECS as MAX_STEP_UP_SECS;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_IDLE_SECS: i64 = 3_600;
pub const MAX_ABSOLUTE_SECS: i64 = 12 * 3_600;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Internal reasons only. Return one uniform refusal to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    StepUpRequired,
    Quarantined,
    Expired,
    Revoked,
    Compromised,
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    admin_id: ActorId,
    device_pin: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    /// Supply the enrolled device digest from the session authority.
    pub fn new(
        tenant_id: i64,
        admin_id: ActorId,
        device_pin: CtOutput<Sha256>,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || generation == Generation(0)
            || device_pin == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            admin_id,
            device_pin,
            generation,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub idle_secs: i64,
    pub absolute_secs: i64,
    pub step_up_secs: i64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.idle_secs).contains(&self.idle_secs)
            || !(1..=ceiling.absolute_secs).contains(&self.absolute_secs)
            || !(1..=ceiling.step_up_secs).contains(&self.step_up_secs)
            || self.idle_secs > self.absolute_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Self {
        Self {
            idle_secs: self.idle_secs.min(live.idle_secs),
            absolute_secs: self.absolute_secs.min(live.absolute_secs),
            step_up_secs: self.step_up_secs.min(live.step_up_secs),
        }
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Committed session facts, independent of any presented device or principal.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub binding: &'a Binding,
    pub state: State,
    pub compromised: bool,
}

/// A verified MFA ceremony. Use the original binding and factor verification
/// time, never the refresh time or a timestamp supplied by a client.
#[derive(Clone, Copy)]
pub struct StepUp<'a> {
    pub binding: &'a Binding,
    pub verified_at: i64,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence<'a>,
    pub policy: Policy,
    pub step_up: Option<StepUp<'a>>,
}

/// The server selects the route's class, permission and risk. Derive the
/// presented pin independently from verified device proof on this request.
#[derive(Clone, Copy)]
pub struct Action<'a> {
    pub device_pin: &'a CtOutput<Sha256>,
    pub class: &'a str,
    pub permission: &'a str,
    pub high_risk: bool,
    pub activity: Activity,
}

impl Action<'_> {
    fn requires_step_up(self) -> bool {
        // Only known reads can opt out. New permissions fail closed.
        self.high_risk
            || !matches!(
                self.permission,
                "users.read"
                    | "domains.read"
                    | "queue.read"
                    | "backup.read"
                    | "reports.read"
                    | "compliance.read"
                    | "approvals.view"
                    | "sharing.read"
                    | "audit.read"
                    | "mam.read"
                    | "access.policy_read"
                    | "exchange.assessment.read"
            )
    }
}

type Identity = (ActorId, Generation);

struct Authority<'a> {
    user: Identity,
    admin: Identity,
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(&self, binding: &Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.user != (binding.admin_id, binding.generation)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        binding: &Binding,
        action: Action<'_>,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let tenant = binding.tenant_id;
        let expected = action.class;
        let key = action.permission;
        // Role::new checks exact membership in the parity-tested PERM_CLASSES
        // mirror. Validate the complete active grant, including shared reads.
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles)
            || self.classes.is_none()
            || Role::new(expected, &[key]).is_err()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > crate::roles::ALL_PERMISSIONS.len()
            || !self.permissions.contains(key)
            || self.permissions.iter().any(|p| {
                p == "users.impersonate" || Role::new(expected, &[p.as_str()]).is_err()
            })
            // Another unconfined role cannot lift an OU-only permission.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[key]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct AdminSessionIdlePinGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    issued_at: i64,
    last_activity: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

fn deadline(start: i64, ttl: i64) -> Result<i64, Denial> {
    start.checked_add(ttl).ok_or(Denial::InvalidTime)
}

impl AdminSessionIdlePinGuard {
    /// Initialize once at verified sign-in. Only a successful check permits
    /// dispatch. Never recreate the guard to relax a policy or reset a clock.
    pub fn new(binding: Binding, ceiling: Policy, issued_at: i64) -> Result<Self, Denial> {
        ceiling.validate(Policy {
            idle_secs: MAX_IDLE_SECS,
            absolute_secs: MAX_ABSOLUTE_SECS,
            step_up_secs: MAX_STEP_UP_SECS,
        })?;
        if issued_at < 0 || deadline(issued_at, ceiling.absolute_secs)? > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidTime);
        }
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            issued_at,
            last_activity: issued_at,
            last_now: issued_at,
            terminal: None,
        })
    }

    /// Deliver trusted events even without a usable clock, policy or actor.
    /// A later compromise supersedes revocation, which supersedes expiry.
    pub fn observe(&mut self, evidence: Evidence<'_>) -> Result<(), Denial> {
        if evidence.binding != &self.binding {
            return Err(Denial::WrongBinding);
        }
        if evidence.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if matches!(evidence.state, State::Revoked)
            && self.terminal != Some(Denial::Compromised)
        {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if matches!(evidence.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    /// Check every request with fresh principals from the authenticated
    /// session. Polling and refreshes must use Activity::Passive.
    pub fn check(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        action: Action<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, action, now, |binding| {
            let authority = Authority {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            };
            authority.authorize(binding, action, |keys| admin.global_any(keys))?;
            if admin.refused_for_scope(&[action.permission]) {
                return Err(Denial::Forbidden);
            }
            Ok(())
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        action: Action<'_>,
        now: i64,
        authorize: impl FnOnce(&Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.evidence)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate(self.ceiling)?;
        if action.device_pin != &self.binding.device_pin {
            return Err(Denial::WrongBinding);
        }
        authorize(&self.binding)?;
        let floor = self.held_floor.tighten(live.policy);
        let idle = deadline(self.last_activity, floor.idle_secs)?;
        let absolute = deadline(self.issued_at, floor.absolute_secs)?;

        // A refused step-up cannot erase a stricter policy or revive stale
        // evidence on rollback. Only success counts as user activity.
        self.held_floor = floor;
        self.last_now = now;
        if now >= idle || now >= absolute {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        if action.requires_step_up() {
            let proof = live.step_up.ok_or(Denial::StepUpRequired)?;
            if proof.binding != &self.binding
                || proof.verified_at <= 0
                || !(self.issued_at..=now).contains(&proof.verified_at)
                || now >= deadline(proof.verified_at, floor.step_up_secs)?
            {
                return Err(Denial::StepUpRequired);
            }
        }
        if matches!(action.activity, Activity::Interactive) {
            self.last_activity = now;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Activity::{Interactive, Passive};
    use AdminSessionIdlePinGuard as Guard;
    use Denial::*;

    const POLICY: Policy = Policy {
        idle_secs: 10,
        absolute_secs: 25,
        step_up_secs: 5,
    };

    fn pin(byte: u8) -> CtOutput<Sha256> {
        CtOutput::new([byte; 32].into())
    }

    fn binding() -> Binding {
        Binding::new(7, ActorId::new(42).unwrap(), pin(3), Generation(9)).unwrap()
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY, 100).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            evidence: Evidence {
                binding,
                state: State::Active,
                compromised: false,
            },
            policy: POLICY,
            step_up: None,
        }
    }

    fn read(binding: &Binding) -> Action<'_> {
        Action {
            device_pin: &binding.device_pin,
            class: "security",
            permission: "users.read",
            high_risk: false,
            activity: Interactive,
        }
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let identity = (ActorId::new(42).unwrap(), Generation(9));
        Authority {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    fn check(g: &mut Guard, live: Live<'_>, action: Action<'_>, now: i64) -> Result<(), Denial> {
        g.evaluate(live, action, now, |b| {
            authority(&set(&["security"]), &set(&["users.read", "roles.manage"])).authorize(
                b,
                action,
                |_| unreachable!(),
            )
        })
    }

    #[test]
    fn refuses_invalid_bindings_policies_and_clock_horizons() {
        let b = binding();
        for (tenant, device, generation) in [
            (0, pin(3), Generation(9)),
            (-1, pin(3), Generation(9)),
            (7, pin(0), Generation(9)),
            (7, pin(3), Generation(0)),
        ] {
            assert_eq!(
                Binding::new(tenant, b.admin_id, device, generation).err(),
                Some(InvalidBinding)
            );
        }
        for (idle_secs, absolute_secs, step_up_secs) in [
            (0, 1, 1),
            (1, 0, 1),
            (1, 1, 0),
            (2, 1, 1),
            (MAX_IDLE_SECS + 1, MAX_ABSOLUTE_SECS, 1),
            (1, MAX_ABSOLUTE_SECS + 1, 1),
            (1, 1, MAX_STEP_UP_SECS + 1),
        ] {
            let policy = Policy {
                idle_secs,
                absolute_secs,
                step_up_secs,
            };
            assert_eq!(Guard::new(binding(), policy, 0).err(), Some(InvalidPolicy));
        }
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS - 24] {
            assert_eq!(Guard::new(binding(), POLICY, now).err(), Some(InvalidTime));
        }
        assert!(Guard::new(binding(), POLICY, MAX_UNIX_SECONDS - 25).is_ok());
        assert!(Guard::new(
            binding(),
            Policy {
                idle_secs: 25,
                ..POLICY
            },
            0
        )
        .is_ok());
    }

    #[test]
    fn wrong_binding_cannot_set_or_discover_a_fence() {
        let b = binding();
        for other in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                admin_id: ActorId::new(43).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(10),
                ..binding()
            },
            Binding {
                device_pin: pin(4),
                ..binding()
            },
        ] {
            let mut g = guard();
            let compromised = Evidence {
                binding: &other,
                state: State::Revoked,
                compromised: true,
            };
            assert_eq!(g.observe(compromised), Err(WrongBinding));
            assert_eq!(check(&mut g, live(&b), read(&b), 100), Ok(()));
            assert_eq!(
                g.observe(Evidence {
                    binding: &b,
                    ..compromised
                }),
                Err(Compromised)
            );
            assert_eq!(g.observe(live(&other).evidence), Err(WrongBinding));
            assert_eq!(g.observe(live(&b).evidence), Err(Compromised));
        }
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_device_and_authority() {
        let b = binding();
        let mut g = guard();
        let mut l = live(&b);
        l.policy.idle_secs = 0;
        l.evidence.state = State::Revoked;
        let bad_pin = pin(0);
        let action = Action {
            device_pin: &bad_pin,
            ..read(&b)
        };
        assert_eq!(g.evaluate(l, action, -1, |_| unreachable!()), Err(Revoked));
        assert_eq!(check(&mut g, live(&b), read(&b), 101), Err(Revoked));
        l.evidence.compromised = true;
        assert_eq!(
            g.evaluate(l, action, i64::MAX, |_| unreachable!()),
            Err(Compromised)
        );
        l.evidence.compromised = false;
        assert_eq!(g.observe(l.evidence), Err(Compromised));
        l.evidence.state = State::Quarantined;
        assert_eq!(g.observe(l.evidence), Err(Compromised));
        assert_eq!(g.last_now, 100);
        assert!(g.held_floor == POLICY);
    }

    #[test]
    fn quarantine_and_bad_device_proofs_are_transient_and_never_touch_activity() {
        let b = binding();
        let mut g = guard();
        let mut l = live(&b);
        l.evidence.state = State::Quarantined;
        assert_eq!(check(&mut g, l, read(&b), 109), Err(Quarantined));
        for device in [pin(0), pin(4)] {
            let action = Action {
                device_pin: &device,
                ..read(&b)
            };
            assert_eq!(
                g.evaluate(live(&b), action, 109, |_| unreachable!()),
                Err(WrongBinding)
            );
        }
        assert_eq!(g.last_now, 100);
        let poll = Action {
            activity: Passive,
            ..read(&b)
        };
        assert_eq!(check(&mut g, live(&b), poll, 109), Ok(()));
        assert_eq!(check(&mut g, live(&b), read(&b), 110), Err(Expired));
        assert_eq!(check(&mut g, live(&b), read(&b), 100), Err(Expired));
    }

    #[test]
    fn interaction_renews_idle_only_and_never_extends_absolute_expiry() {
        let b = binding();
        let mut g = guard();
        for now in [109, 118, 124] {
            assert_eq!(check(&mut g, live(&b), read(&b), now), Ok(()));
        }
        assert_eq!(check(&mut g, live(&b), read(&b), 125), Err(Expired));
        assert_eq!(g.last_activity, 124);
        let mut evidence = live(&b).evidence;
        evidence.state = State::Revoked;
        assert_eq!(g.observe(evidence), Err(Revoked));
        evidence.compromised = true;
        assert_eq!(g.observe(evidence), Err(Compromised));
    }

    #[test]
    fn invalid_clock_policy_and_authority_cannot_poison_limits() {
        let b = binding();
        let mut g = guard();
        let mut l = live(&b);
        for (idle_secs, absolute_secs, step_up_secs) in [
            (0, 9, 1),
            (9, 8, 1),
            (11, 20, 1),
            (1, 26, 1),
            (1, 12, 6),
            (1, 12, -1),
        ] {
            l.policy = Policy {
                idle_secs,
                absolute_secs,
                step_up_secs,
            };
            assert_eq!(
                g.evaluate(l, read(&b), 109, |_| unreachable!()),
                Err(InvalidPolicy)
            );
        }
        l.policy = Policy {
            idle_secs: 1,
            absolute_secs: 2,
            step_up_secs: 1,
        };
        for now in [-1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.evaluate(l, read(&b), now, |_| unreachable!()),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            g.evaluate(l, read(&b), 109, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.last_now, g.last_activity), (100, 100));
        assert!(g.held_floor == POLICY);
        assert_eq!(check(&mut g, live(&b), read(&b), 108), Ok(()));
    }

    #[test]
    fn tighter_deadlines_use_original_anchors_and_survive_policy_relaxation() {
        let b = binding();
        let mut l = live(&b);
        l.policy.idle_secs = 4;
        l.policy.absolute_secs = 9;
        assert_eq!(check(&mut guard(), l, read(&b), 104), Err(Expired));
        let mut idle = guard();
        assert_eq!(check(&mut idle, l, read(&b), 102), Ok(()));
        assert_eq!(check(&mut idle, live(&b), read(&b), 106), Err(Expired));
        let mut absolute = guard();
        assert_eq!(check(&mut absolute, l, read(&b), 102), Ok(()));
        for now in [105, 108] {
            assert_eq!(check(&mut absolute, live(&b), read(&b), now), Ok(()));
        }
        assert_eq!(check(&mut absolute, live(&b), read(&b), 109), Err(Expired));
    }

    #[test]
    fn step_up_is_bound_fresh_and_mandatory_even_for_misclassified_writes() {
        let b = binding();
        let mut g = guard();
        let mut l = live(&b);
        let write = Action {
            permission: "roles.manage",
            ..read(&b)
        };
        let risky_read = Action {
            high_risk: true,
            ..read(&b)
        };
        assert_eq!(check(&mut g, l, write, 103), Err(StepUpRequired));
        assert_eq!(check(&mut g, l, risky_read, 103), Err(StepUpRequired));
        let other = Binding {
            device_pin: pin(4),
            ..binding()
        };
        for (binding, verified_at) in [(&other, 103), (&b, 0), (&b, 99), (&b, 104), (&b, i64::MAX)]
        {
            l.step_up = Some(StepUp {
                binding,
                verified_at,
            });
            assert_eq!(check(&mut g, l, write, 103), Err(StepUpRequired));
        }
        assert_eq!(g.last_activity, 100);
        l.step_up = Some(StepUp {
            binding: &b,
            verified_at: 100,
        });
        assert_eq!(check(&mut g, l, write, 104), Ok(()));
        assert_eq!(check(&mut g, l, write, 105), Err(StepUpRequired));
        assert_eq!(check(&mut g, l, write, 104), Err(InvalidTime));
        l.step_up = Some(StepUp {
            binding: &b,
            verified_at: 105,
        });
        assert_eq!(check(&mut g, l, risky_read, 105), Ok(()));
    }

    #[test]
    fn failed_step_up_holds_tighter_limits_without_renewing_idle() {
        let b = binding();
        let mut g = guard();
        let mut l = live(&b);
        l.policy.step_up_secs = 2;
        let action = Action {
            high_risk: true,
            ..read(&b)
        };
        assert_eq!(check(&mut g, l, action, 108), Err(StepUpRequired));
        l.policy = POLICY;
        l.step_up = Some(StepUp {
            binding: &b,
            verified_at: 107,
        });
        assert_eq!(check(&mut g, l, action, 109), Err(StepUpRequired));
        assert_eq!(check(&mut g, l, read(&b), 110), Err(Expired));
    }

    #[test]
    fn only_direct_same_tenant_same_generation_admins_can_reach_a_grant() {
        let b = binding();
        let classes = set(&["security"]);
        let permissions = set(&["users.read"]);
        let actor = authority(&classes, &permissions);
        let other = (ActorId::new(43).unwrap(), b.generation);
        let stale = (b.admin_id, Generation(8));
        let zero = (b.admin_id, Generation(0));
        for bad in [
            Authority {
                direct: false,
                ..actor
            },
            Authority {
                domain: None,
                ..actor
            },
            Authority {
                domain: Some(8),
                ..actor
            },
            Authority {
                user: other,
                ..actor
            },
            Authority {
                admin: stale,
                ..actor
            },
            Authority {
                user: other,
                admin: other,
                ..actor
            },
            Authority {
                user: stale,
                admin: stale,
                ..actor
            },
            Authority {
                user: zero,
                admin: zero,
                ..actor
            },
            Authority {
                admin_scope: Some(8),
                ..actor
            },
            Authority { roles: 0, ..actor },
            Authority {
                roles: 257,
                ..actor
            },
            Authority {
                unconfined: false,
                ..actor
            },
            Authority {
                classes: None,
                ..actor
            },
        ] {
            assert_eq!(
                bad.authorize(&b, read(&b), |_| unreachable!()),
                Err(Forbidden)
            );
        }
        assert_eq!(actor.authorize(&b, read(&b), |_| unreachable!()), Ok(()));
    }

    #[test]
    fn every_grant_must_fit_the_single_enforced_class_exactly() {
        let b = binding();
        let action = read(&b);
        for classes in [set(&[]), set(&["audit"]), set(&["security", "audit"])] {
            let permissions = set(&["users.read"]);
            assert_eq!(
                authority(&classes, &permissions).authorize(&b, action, |_| true),
                Err(Forbidden)
            );
        }
        let classes = set(&["security"]);
        for key in [
            "users.impersonate",
            "users.read.extra",
            "users.create",
            "audit.read",
            "",
        ] {
            let permissions = set(&["users.read", key]);
            let actor = authority(&classes, &permissions);
            for permission in [key, "users.read"] {
                assert_eq!(
                    actor.authorize(
                        &b,
                        Action {
                            permission,
                            ..action
                        },
                        |_| true
                    ),
                    Err(Forbidden)
                );
            }
        }
        let permissions = set(&["users.read"]);
        let missing = Action {
            permission: "roles.manage",
            ..action
        };
        assert_eq!(
            authority(&classes, &permissions).authorize(&b, missing, |_| true),
            Err(Forbidden)
        );
        for class in ["system", "security", "audit"] {
            assert_eq!(
                authority(&set(&[class]), &permissions).authorize(
                    &b,
                    Action { class, ..action },
                    |_| unreachable!()
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn mixed_roles_and_global_scope_require_the_specific_global_permission() {
        let b = binding();
        let classes = set(&["security"]);
        let permissions = set(&["users.read", "roles.manage"]);
        let actor = authority(&classes, &permissions);
        for scoped in [
            Authority { roles: 2, ..actor },
            Authority {
                admin_scope: None,
                ..actor
            },
        ] {
            assert_eq!(
                scoped.authorize(&b, read(&b), |keys| keys == ["roles.manage"]),
                Err(Forbidden)
            );
            assert_eq!(
                scoped.authorize(&b, read(&b), |keys| keys == ["users.read"]),
                Ok(())
            );
        }
    }
}
