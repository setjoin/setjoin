//! Offline DLP preflight for a complete, trusted transport inventory. Reuse one
//! guard per binding across retries and restore durable fences before use.
//! Supply a side-effect-free matcher for the same inventory and message.
//! Errors stop processing. No result authorizes an override or delivery.
#![forbid(unsafe_code)]

pub use crate::rule_action_throttle::MAX_ACTIONS as MAX_ACTIONS_PER_RULE;
pub use crate::rule_eval_budget::MAX_RULES;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub const MAX_ACTIONS: usize = MAX_RULES * MAX_ACTIONS_PER_RULE;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "security.write";

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. Verify the entire grant set even for a security-labelled role.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub policy_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub scope: Scope,
    pub actor: ActorId,
    pub generation: Generation,
}

/// Positive inclusive limits across the entire inventory, including disabled
/// rules and misses. Each rule also has a separate action ceiling. Live values
/// above the initial ceiling are invalid. Valid reductions persist on retries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_rules: usize,
    pub max_actions: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_rules: MAX_RULES,
        max_actions: MAX_ACTIONS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_rules).contains(&self.max_rules)
            || !(1..=ceiling.max_actions).contains(&self.max_actions)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independent server evidence. Supply terminal flags even when the policy
/// cannot be read. Obtain the expected count from the same trusted snapshot.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub disabled: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
    pub rule_count: usize,
}

/// Increasing enforcement strength. A match cannot reduce this result.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    Allow,
    Warn,
    Encrypt,
    Quarantine,
    Block,
}

#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub scope: Scope,
    pub id: i64,
    /// Unique in 0..=100, lowest runs first. Disabled slots still count.
    pub priority: i32,
    pub enabled: bool,
    pub actions: &'a [Action],
    pub stop_processing: bool,
}

/// Closed diagnostics. Rule content and message data stay with the matcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Disabled,
    Revoked,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    InvalidInventory,
    RuleLimit,
    ActionLimit,
    UnsafeStop,
    IndeterminateMatch,
    NoMatch,
    Capacity,
}

// Private projection of sealed principals from the same admission.
#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    sod: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.scope.tenant_id;
        let expected = "security";
        if self.user != (binding.actor, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.sod.is_none()
            || self
                .sod
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        // Another role may supply unconfined reach without the write grant.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    disabled: bool,
    revoked: bool,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.scope.tenant_id <= 0
            || binding.scope.policy_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            disabled: false,
            revoked: false,
        })
    }

    /// Latch both terminal facts without consulting clocks, policy or grants.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.disabled |= live.disabled;
        self.revoked |= live.revoked;
        if self.revoked {
            Err(Denial::Revoked)
        } else if self.disabled {
            Err(Denial::Disabled)
        } else {
            Ok(())
        }
    }

    /// Use trusted Unix seconds and live principals. The matcher receives a
    /// rule ID in ascending priority order and must return None on uncertainty.
    /// Only an explicit match can yield Allow. An enabled Allow stop ahead of
    /// any enabled protection invalidates the inventory even if it would miss.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        rules: &[Rule<'_>],
        now: i64,
        matches: impl FnMut(i64) -> Option<bool>,
    ) -> Result<Action, Denial> {
        self.evaluate_with(live, rules, now, matches, |binding| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |wanted| admin.global_any(wanted))
        })
    }

    fn evaluate_with(
        &mut self,
        live: &Snapshot,
        rules: &[Rule<'_>],
        now: i64,
        matches: impl FnMut(i64) -> Option<bool>,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Action, Denial> {
        self.observe(live)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        let actions = live.count_actions(rules)?;
        authorize(self.binding)?;

        // Retain valid tightenings even if this inventory exceeds the new cap.
        self.held_floor.max_rules = self.held_floor.max_rules.min(policy.max_rules);
        self.held_floor.max_actions = self.held_floor.max_actions.min(policy.max_actions);
        self.last_now = now;
        if rules.len() > self.held_floor.max_rules {
            return Err(Denial::RuleLimit);
        }
        if actions > self.held_floor.max_actions {
            return Err(Denial::ActionLimit);
        }
        resolve(rules, matches)
    }
}

impl Snapshot {
    // Check completeness and bound every slice before grant lookup or allocation.
    fn count_actions(&self, rules: &[Rule<'_>]) -> Result<usize, Denial> {
        if rules.len() > MAX_RULES || self.rule_count > MAX_RULES {
            return Err(Denial::RuleLimit);
        }
        if rules.is_empty() || rules.len() != self.rule_count {
            return Err(Denial::InvalidInventory);
        }
        let mut total = 0usize;
        for (index, rule) in rules.iter().enumerate() {
            if rule.scope != self.binding.scope {
                return Err(Denial::InvalidBinding);
            }
            if rule.id <= 0
                || !(0..=100).contains(&rule.priority)
                || rule.actions.is_empty()
                || rules
                    .iter()
                    .take(index)
                    .any(|r| r.id == rule.id || r.priority == rule.priority)
            {
                return Err(Denial::InvalidInventory);
            }
            if rule.actions.len() > MAX_ACTIONS_PER_RULE {
                return Err(Denial::ActionLimit);
            }
            total = total
                .checked_add(rule.actions.len())
                .ok_or(Denial::ActionLimit)?;
        }
        Ok(total)
    }
}

fn resolve(
    rules: &[Rule<'_>],
    mut matches: impl FnMut(i64) -> Option<bool>,
) -> Result<Action, Denial> {
    let mut ordered = Vec::new();
    ordered
        .try_reserve(rules.len())
        .map_err(|_| Denial::Capacity)?;
    let mut last_protection = None;
    for rule in rules.iter().filter(|r| r.enabled) {
        let strongest = rule
            .actions
            .iter()
            .copied()
            .max()
            .ok_or(Denial::InvalidInventory)?;
        if strongest > Action::Allow {
            last_protection = last_protection.max(Some(rule.priority));
        }
        ordered.push((rule, strongest));
    }

    // Reject unsafe configurations before evaluating even the first predicate.
    // A miss, or another action in the same rule, cannot hide a bypass.
    let pending = |priority| last_protection.is_some_and(|last| last > priority);
    if ordered.iter().any(|(r, _)| {
        r.stop_processing && r.actions.contains(&Action::Allow) && pending(r.priority)
    }) {
        return Err(Denial::UnsafeStop);
    }

    ordered.sort_unstable_by_key(|(r, _)| r.priority);
    let mut decision = None;
    for (rule, strongest) in ordered {
        if matches(rule.id).ok_or(Denial::IndeterminateMatch)? {
            decision = decision.max(Some(strongest));
            // No transport stop can suppress an unevaluated protection.
            if rule.stop_processing && !pending(rule.priority) {
                break;
            }
        }
    }
    decision.ok_or(Denial::NoMatch)
}

#[cfg(test)]
mod tests {
    use super::{Action::*, Denial::*, *};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        policy_id: 42,
    };
    const LIMITS: Policy = Policy {
        max_rules: 3,
        max_actions: 5,
    };

    fn binding() -> Binding {
        Binding {
            scope: SCOPE,
            actor: ActorId::new(11).unwrap(),
            generation: Generation(3),
        }
    }

    fn snapshot(rule_count: usize) -> Snapshot {
        Snapshot {
            binding: binding(),
            disabled: false,
            revoked: false,
            policy: Some(LIMITS),
            rule_count,
        }
    }

    fn rule(priority: i32, actions: &[Action]) -> Rule<'_> {
        Rule {
            scope: SCOPE,
            id: i64::from(priority) + 1,
            priority,
            enabled: true,
            actions,
            stop_processing: false,
        }
    }

    fn run(rules: &[Rule<'_>], matches: impl FnMut(i64) -> Option<bool>) -> Result<Action, Denial> {
        Guard::new(binding(), Policy::MAX)?.evaluate_with(
            &snapshot(rules.len()),
            rules,
            0,
            matches,
            |_| Ok(()),
        )
    }

    #[test]
    fn every_pair_in_both_priority_and_input_orders() {
        // The independent oracle is position in this list, not Action::Ord.
        let actions = [Allow, Warn, Encrypt, Quarantine, Block];
        for (index, strong) in actions.iter().enumerate() {
            for weak in actions.iter().take(index + 1) {
                for (first, last) in [(weak, strong), (strong, weak)] {
                    let a = rule(0, std::slice::from_ref(first));
                    let b = rule(100, std::slice::from_ref(last));
                    for rules in [[a, b], [b, a]] {
                        assert_eq!(run(&rules, |_| Some(true)), Ok(*strong));
                    }
                }
            }
        }
        assert_eq!(
            run(&[rule(0, &[Warn, Block, Allow])], |_| Some(true)),
            Ok(Block)
        );
    }

    #[test]
    fn allow_stop_cannot_skip_even_a_possible_protection() {
        for actions in [&[Allow][..], &[Encrypt, Allow]] {
            let stop = Rule {
                stop_processing: true,
                ..rule(1, actions)
            };
            for action in [Warn, Encrypt, Quarantine, Block] {
                let later = [action];
                let protection = rule(2, &later);
                for rules in [[stop, protection], [protection, stop]] {
                    assert_eq!(run(&rules, |_| unreachable!()), Err(UnsafeStop));
                }
            }
        }
    }

    #[test]
    fn safe_stop_after_protection_preserves_hits_and_skips_only_allows() {
        let stop = Rule {
            stop_processing: true,
            ..rule(1, &[Allow])
        };
        let rules = [rule(2, &[Allow]), stop, rule(0, &[Block])];
        for (hit, expected) in [(true, Block), (false, Allow)] {
            let mut visits = Vec::new();
            let result = run(&rules, |id| {
                visits.push(id);
                Some(id == stop.id || hit)
            });
            assert_eq!(visits, [1, 2]);
            assert_eq!(result, Ok(expected));
        }
        let disabled = Rule {
            enabled: false,
            ..rule(2, &[Block])
        };
        assert_eq!(
            run(&[stop, disabled], |id| (id == stop.id).then_some(true)),
            Ok(Allow)
        );
    }

    #[test]
    fn weaker_stops_misses_and_uncertainty_cannot_downgrade() {
        let warn = Rule {
            stop_processing: true,
            ..rule(1, &[Warn])
        };
        let rules = [rule(2, &[Quarantine]), warn, rule(0, &[Allow])];
        assert_eq!(run(&rules, |_| Some(true)), Ok(Quarantine));
        assert_eq!(run(&rules, |id| Some(id != 3)), Ok(Warn));
        assert_eq!(run(&rules, |_| Some(false)), Err(NoMatch));
        assert_eq!(
            run(&rules, |id| (id != 3).then_some(true)),
            Err(IndeterminateMatch)
        );
    }

    #[test]
    fn incomplete_or_invalid_inventory_never_reaches_matcher() -> Result<(), Denial> {
        let first = rule(0, &[Allow]);
        let later = rule(100, &[Block]);
        for bad in [
            Rule { id: 0, ..later },
            Rule {
                id: first.id,
                ..later
            },
            Rule {
                priority: first.priority,
                ..later
            },
            Rule {
                priority: -1,
                ..later
            },
            Rule {
                priority: 101,
                ..later
            },
            Rule {
                actions: &[],
                ..later
            },
        ] {
            assert_eq!(
                run(&[first, bad], |_| unreachable!()),
                Err(InvalidInventory)
            );
        }
        assert_eq!(run(&[], |_| unreachable!()), Err(InvalidInventory));
        let mut guard = Guard::new(binding(), LIMITS)?;
        assert_eq!(
            guard.evaluate_with(
                &snapshot(2),
                &[first],
                99,
                |_| unreachable!(),
                |_| unreachable!()
            ),
            Err(InvalidInventory)
        );
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                policy_id: 43,
                ..SCOPE
            },
        ] {
            let foreign = Rule { scope, ..later };
            assert_eq!(
                guard.evaluate_with(
                    &snapshot(2),
                    &[first, foreign],
                    1,
                    |_| unreachable!(),
                    |_| unreachable!()
                ),
                Err(InvalidBinding)
            );
        }
        assert_eq!(guard.last_now, 0);
        Ok(())
    }

    #[test]
    fn inclusive_caps_cover_each_rule_and_the_full_inventory() -> Result<(), Denial> {
        let full = [Warn; MAX_ACTIONS_PER_RULE];
        let mut rules: Vec<_> = (0..100).map(|priority| rule(priority, &full)).collect();
        assert_eq!(rules.len(), MAX_RULES);
        let mut guard = Guard::new(binding(), Policy::MAX)?;
        let mut live = Snapshot {
            policy: Some(Policy::MAX),
            ..snapshot(MAX_RULES)
        };
        assert_eq!(
            guard.evaluate_with(&live, &rules, 0, |_| Some(true), |_| Ok(())),
            Ok(Warn)
        );
        rules.push(Rule {
            enabled: false,
            ..rule(100, &[Allow])
        });
        live.rule_count = rules.len();
        assert_eq!(
            guard.evaluate_with(&live, &rules, 0, |_| unreachable!(), |_| unreachable!()),
            Err(RuleLimit)
        );
        let oversized = rule(1, &[Allow; MAX_ACTIONS_PER_RULE + 1]);
        assert_eq!(
            guard.evaluate_with(
                &Snapshot {
                    rule_count: 1,
                    ..live
                },
                &[oversized],
                99,
                |_| unreachable!(),
                |_| unreachable!()
            ),
            Err(ActionLimit)
        );
        assert_eq!(guard.last_now, 0);

        let off = Rule {
            enabled: false,
            ..rule(1, &[Block, Warn])
        };
        let exact = [rule(0, &[Allow]), off, rule(2, &[Encrypt, Warn])];
        assert_eq!(run(&exact, |id| Some(id == 1)), Ok(Allow));
        assert_eq!(
            run(&[rule(0, &[Allow; 4]), off], |_| unreachable!()),
            Err(ActionLimit)
        );
        assert_eq!(
            run(
                &[rule(0, &[Allow]), off, rule(2, &[Warn]), rule(3, &[Warn])],
                |_| unreachable!()
            ),
            Err(RuleLimit)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_or_clock_cannot_poison_either_limit_or_time() -> Result<(), Denial> {
        let mut guard = Guard::new(binding(), LIMITS)?;
        let rules = [rule(0, &[Allow]), rule(1, &[Block])];
        let live = snapshot(2);
        let invalid = |_| -> Option<bool> { unreachable!() };
        for (max_rules, max_actions) in [(0, 1), (1, 0), (4, 1), (1, 6), (usize::MAX, usize::MAX)] {
            let policy = Some(Policy {
                max_rules,
                max_actions,
            });
            assert_eq!(
                guard.evaluate_with(
                    &Snapshot { policy, ..live },
                    &rules,
                    900,
                    invalid,
                    |_| unreachable!()
                ),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.evaluate_with(
                &Snapshot {
                    policy: None,
                    ..live
                },
                &rules,
                900,
                invalid,
                |_| unreachable!()
            ),
            Err(InvalidPolicy)
        );
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let tight = Snapshot {
                policy: Some(Policy {
                    max_rules: 1,
                    max_actions: 1,
                }),
                ..live
            };
            assert_eq!(
                guard.evaluate_with(&tight, &rules, now, invalid, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!((guard.held_floor, guard.last_now), (LIMITS, 0));
        assert_eq!(
            guard.evaluate_with(&live, &rules, 1, |_| Some(true), |_| Ok(())),
            Ok(Block)
        );
        assert_eq!(
            guard.evaluate_with(&live, &rules, 0, invalid, |_| unreachable!()),
            Err(InvalidClock)
        );
        Ok(())
    }

    #[test]
    fn valid_limits_only_tighten_and_unauthorized_limits_have_no_effect() -> Result<(), Denial> {
        let mut guard = Guard::new(binding(), LIMITS)?;
        let live = snapshot(2);
        let tight = Snapshot {
            policy: Some(Policy {
                max_rules: 1,
                max_actions: 2,
            }),
            ..live
        };
        let rules = [rule(0, &[Allow]), rule(1, &[Block])];
        assert_eq!(
            guard.evaluate_with(&tight, &rules, 80, |_| unreachable!(), |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((guard.held_floor, guard.last_now), (LIMITS, 0));
        for snapshot in [tight, live] {
            assert_eq!(
                guard.evaluate_with(&snapshot, &rules, 2, |_| unreachable!(), |_| Ok(())),
                Err(RuleLimit)
            );
        }
        assert_eq!(
            guard.evaluate_with(
                &snapshot(1),
                &[rule(0, &[Block; 3])],
                2,
                |_| unreachable!(),
                |_| Ok(())
            ),
            Err(ActionLimit)
        );
        Ok(())
    }

    #[test]
    fn terminal_evidence_is_clockless_and_isolated_by_binding() -> Result<(), Denial> {
        let live = snapshot(1);
        let original = binding();
        let foreign = [
            Binding {
                scope: Scope {
                    tenant_id: 8,
                    ..SCOPE
                },
                ..original
            },
            Binding {
                scope: Scope {
                    policy_id: 9,
                    ..SCOPE
                },
                ..original
            },
            Binding {
                actor: ActorId::new(12).unwrap(),
                ..original
            },
            Binding {
                generation: Generation(4),
                ..original
            },
        ];
        for (disabled, revoked, reason) in [
            (true, false, Disabled),
            (false, true, Revoked),
            (true, true, Revoked),
        ] {
            let mut guard = Guard::new(original, LIMITS)?;
            let terminal = Snapshot {
                disabled,
                revoked,
                policy: None,
                ..live
            };
            for binding in foreign {
                assert_eq!(
                    guard.observe(&Snapshot {
                        binding,
                        ..terminal
                    }),
                    Err(InvalidBinding)
                );
            }
            guard.observe(&live)?;
            assert_eq!(
                guard.evaluate_with(&terminal, &[], -1, |_| unreachable!(), |_| unreachable!()),
                Err(reason)
            );
            for binding in foreign {
                assert_eq!(
                    guard.observe(&Snapshot { binding, ..live }),
                    Err(InvalidBinding)
                );
            }
            assert_eq!(
                guard.evaluate_with(&live, &[], i64::MAX, |_| unreachable!(), |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&live), Err(reason));
            assert_eq!(guard.last_now, 0);
        }
        let mut guard = Guard::new(original, LIMITS)?;
        assert_eq!(
            guard.observe(&Snapshot {
                disabled: true,
                ..live
            }),
            Err(Disabled)
        );
        assert_eq!(
            guard.observe(&Snapshot {
                revoked: true,
                ..live
            }),
            Err(Revoked)
        );
        assert_eq!(guard.observe(&live), Err(Revoked));
        Ok(())
    }

    #[test]
    fn invalid_bindings_and_ceilings_cannot_start_a_guard() {
        let valid = binding();
        for bad in [
            Binding {
                scope: Scope {
                    tenant_id: 0,
                    ..SCOPE
                },
                ..valid
            },
            Binding {
                scope: Scope {
                    policy_id: -1,
                    ..SCOPE
                },
                ..valid
            },
            Binding {
                generation: Generation(0),
                ..valid
            },
        ] {
            assert_eq!(Guard::new(bad, LIMITS).err(), Some(InvalidBinding));
        }
        for (max_rules, max_actions) in [(0, 1), (1, 0), (MAX_RULES + 1, 1), (1, MAX_ACTIONS + 1)] {
            let limits = Policy {
                max_rules,
                max_actions,
            };
            assert_eq!(Guard::new(valid, limits).err(), Some(InvalidPolicy));
        }
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    fn access<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Access<'a> {
        let user = (binding().actor, binding().generation);
        Access {
            user,
            admin: user,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            sod: Some(classes),
            permissions,
        }
    }

    #[test]
    fn direct_actor_tenant_and_permission_specific_reach_are_required() {
        let classes = set(&["security"]);
        let permissions = set(&[WRITE]);
        let a = access(&classes, &permissions);
        let other = (ActorId::new(12).unwrap(), a.user.1);
        let stale = (a.user.0, Generation(0));
        for bad in [
            Access {
                user: other,
                admin: other,
                ..a
            },
            Access { admin: other, ..a },
            Access {
                user: stale,
                admin: stale,
                ..a
            },
            Access { admin: stale, ..a },
            Access { guest: true, ..a },
            Access { agent: true, ..a },
            Access {
                impersonated: true,
                ..a
            },
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { sod: None, ..a },
        ] {
            assert_eq!(
                bad.require_direct_user(binding(), |_| unreachable!()),
                Err(Forbidden)
            );
        }
        assert_eq!(a.require_direct_user(binding(), |_| unreachable!()), Ok(()));
        for (roles, admin_scope) in [(1, None), (2, Some(7)), (2, None)] {
            let multi = Access {
                roles,
                admin_scope,
                ..a
            };
            assert_eq!(
                multi.require_direct_user(binding(), |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                multi.require_direct_user(binding(), |p| p == ["security.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn sod_rejects_mixed_classes_and_unclassifiable_grants() {
        let permissions = set(SECURITY_PERMISSIONS);
        let classes = set(&["security"]);
        let check = |a: Access<'_>| a.require_direct_user(binding(), |_| unreachable!());
        assert_eq!(check(access(&classes, &permissions)), Ok(()));
        for invalid in [
            set(&[]),
            set(&["Security"]),
            set(&["system"]),
            set(&["security", "audit"]),
        ] {
            assert_eq!(check(access(&invalid, &permissions)), Err(Forbidden));
        }
        for invalid in [
            "users.impersonate",
            "*",
            "security.*",
            "security.write.extra",
            "mail.pipeline",
            "audit.read",
            "Security.write",
        ] {
            assert_eq!(
                check(access(&classes, &set(&[WRITE, invalid]))),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(access(&classes, &set(&["mail.security", "users.read"]))),
            Err(Forbidden)
        );
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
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
    fn diagnostics_are_closed_even_when_matching_private_content() {
        let rules = [rule(0, &[Allow]), rule(1, &[Block])];
        let private = "private-rule secret-pattern person@example.invalid";
        let hit = run(&rules, |_| Some(private.contains("secret-pattern")));
        let failed = run(&rules, |_| None);
        assert_eq!(
            format!("{hit:?} {failed:?}"),
            "Ok(Block) Err(IndeterminateMatch)"
        );
    }
}
