//! Offline Exchange transport preflight. Serialize observations and evaluations
//! through one guard per tenant ruleset generation. Restore durable fences before
//! reuse. Load the complete tenant inventory, its count and block classifications
//! from the same trusted snapshot. Any rule change requires a new generation.
//! Only an explicit Allow passes this check. Errors must stop delivery.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_eval_budget::MAX_RULES;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test checks this list against the canonical table.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub ruleset_id: i64,
    /// Inventory revision, independent of the operator's session generation.
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive tenant limit. Disabled rules also occupy slots.
    pub max_rules: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_rules: MAX_RULES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_rules).contains(&self.max_rules) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independent live evidence. Report known fences even if policy is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    pub rule_count: usize,
}

/// Classify a rule containing any mandatory block as a block, even if it
/// also contains an allow. Never project an unknown action as Allow.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Action {
    Allow,
    SecurityBlock,
    DlpBlock,
}

#[derive(Clone, Copy)]
pub struct Rule {
    pub binding: Binding,
    pub id: i64,
    /// Lower numbers run first. Slots in 0..=100 may have gaps.
    pub priority: i32,
    pub enabled: bool,
    pub action: Action,
    pub stop_processing: bool,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Disabled,
    Quarantined,
    InvalidClock,
    InvalidPolicy,
    Forbidden,
    RuleLimit,
    InvalidInventory,
    DuplicatePriority,
    Capacity,
    IndeterminateMatch,
    NoMatch,
}

// Only the sealed principals from one live admission populate this view.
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
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "system";
        let [permission] = PIPELINE;
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.sod.is_none()
            || self.sod.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unrestricted assignment cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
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
    terminal: Option<Denial>,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.ruleset_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
        })
    }

    /// Clockless. A stronger terminal fact can supersede a previous denial.
    /// Quarantine is transient and checked only during evaluation.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply trusted Unix seconds and a side-effect-free matcher for the same
    /// message and generation. Match by rule ID and return None on uncertainty.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        rules: &[Rule],
        now: i64,
        matches: impl FnMut(i64) -> Option<bool>,
    ) -> Result<Decision, Denial> {
        self.evaluate_with(live, rules, now, matches, |tenant| {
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
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn evaluate_with(
        &mut self,
        live: &Snapshot,
        rules: &[Rule],
        now: i64,
        matches: impl FnMut(i64) -> Option<bool>,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        if rules.len() > MAX_RULES || live.rule_count > MAX_RULES {
            return Err(Denial::RuleLimit);
        }
        if rules.is_empty() || rules.len() != live.rule_count {
            return Err(Denial::InvalidInventory);
        }
        // Check the entire inventory before grant lookup or advancing the clock.
        // At most 100 slots, including disabled rows and those after a stop.
        for (index, rule) in rules.iter().enumerate() {
            if rule.binding != self.binding {
                return Err(Denial::InvalidBinding);
            }
            if rule.id <= 0 || !(0..=100).contains(&rule.priority) {
                return Err(Denial::InvalidInventory);
            }
            for prior in rules.iter().take(index) {
                if prior.priority == rule.priority {
                    return Err(Denial::DuplicatePriority);
                }
                if prior.id == rule.id {
                    return Err(Denial::InvalidInventory);
                }
            }
        }

        // Retain valid tightenings even if they exclude the current inventory.
        self.held_floor.max_rules = self.held_floor.max_rules.min(policy.max_rules);
        if rules.len() > self.held_floor.max_rules {
            return Err(Denial::RuleLimit);
        }
        let decision = resolve(rules, matches)?;
        self.last_now = now;
        Ok(decision)
    }
}

fn resolve(
    rules: &[Rule],
    mut matches: impl FnMut(i64) -> Option<bool>,
) -> Result<Decision, Denial> {
    let mut ordered: Vec<&Rule> = Vec::new();
    ordered
        .try_reserve(rules.len())
        .map_err(|_| Denial::Capacity)?;
    ordered.extend(rules.iter().filter(|r| r.enabled));
    ordered.sort_unstable_by_key(|r| r.priority);

    let mut allowed = false;
    let mut stopped = false;
    for rule in ordered {
        // A matched stop suppresses only ordinary allows. Mandatory blocks
        // remain eligible at every priority, and a block is definitive.
        if stopped && rule.action == Action::Allow {
            continue;
        }
        if !matches(rule.id).ok_or(Denial::IndeterminateMatch)? {
            continue;
        }
        match rule.action {
            Action::SecurityBlock | Action::DlpBlock => return Ok(Decision::Block),
            Action::Allow => {
                allowed = true;
                stopped = rule.stop_processing;
            }
        }
    }
    allowed.then_some(Decision::Allow).ok_or(Denial::NoMatch)
}

#[cfg(test)]
mod tests {
    use super::{Action::*, Denial::*, *};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        ruleset_id: 19,
        generation: Generation(3),
    };
    const FOREIGN: [Binding; 4] = [
        Binding {
            tenant_id: 8,
            ..BINDING
        },
        Binding {
            ruleset_id: 20,
            ..BINDING
        },
        Binding {
            generation: Generation(2),
            ..BINDING
        },
        Binding {
            generation: Generation(0),
            ..BINDING
        },
    ];

    fn snapshot(rule_count: usize) -> Snapshot {
        Snapshot {
            binding: BINDING,
            legal_hold: false,
            immutable: false,
            locked: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(Policy::MAX),
            rule_count,
        }
    }

    fn rule(priority: i32, action: Action) -> Rule {
        Rule {
            binding: BINDING,
            id: 101 - i64::from(priority),
            priority,
            enabled: true,
            action,
            stop_processing: false,
        }
    }

    fn run(rules: &[Rule], matches: impl FnMut(i64) -> Option<bool>) -> Result<Decision, Denial> {
        Guard::new(BINDING, Policy::MAX)?.evaluate_with(
            &snapshot(rules.len()),
            rules,
            0,
            matches,
            |_| Ok(()),
        )
    }

    #[test]
    fn a_matched_block_wins_in_both_priority_and_input_orders() {
        for action in [SecurityBlock, DlpBlock] {
            for (allow_slot, block_slot) in [(100, 0), (0, 100)] {
                for stop_processing in [true, false] {
                    let allow = Rule {
                        stop_processing,
                        ..rule(allow_slot, Allow)
                    };
                    let block = rule(block_slot, action);
                    for rules in [[allow, block], [block, allow]] {
                        assert_eq!(run(&rules, |_| Some(true)), Ok(Decision::Block));
                        assert_eq!(run(&rules, |id| Some(id == allow.id)), Ok(Decision::Allow));
                        assert_eq!(
                            run(&rules, |id| (id == allow.id).then_some(true)),
                            Err(IndeterminateMatch)
                        );
                        assert_eq!(run(&rules, |_| Some(false)), Err(NoMatch));
                    }
                }
            }
        }
    }

    #[test]
    fn only_a_matching_stop_skips_later_allows_and_never_pending_blocks() {
        let stop = Rule {
            stop_processing: true,
            ..rule(20, Allow)
        };
        let rules = [
            rule(100, DlpBlock),
            rule(80, Allow),
            Rule {
                enabled: false,
                ..rule(1, SecurityBlock)
            },
            rule(40, SecurityBlock),
            stop,
            rule(0, Allow),
        ];
        for hit in [true, false] {
            let mut visits = Vec::new();
            let result = run(&rules, |id| {
                visits.push(id);
                Some(id == 1 || (id == stop.id && hit))
            });
            assert_eq!(result, Ok(Decision::Block));
            if hit {
                assert_eq!(visits, [101, 81, 61, 1]);
            } else {
                assert_eq!(visits, [101, 81, 61, 21, 1]);
            }
        }
        let disabled = Rule {
            enabled: false,
            ..stop
        };
        assert_eq!(run(&[disabled], |_| unreachable!()), Err(NoMatch));
    }

    #[test]
    fn invalid_rows_cannot_hide_behind_a_stop_or_disabled_slot() -> Result<(), Denial> {
        let first = Rule {
            stop_processing: true,
            ..rule(0, Allow)
        };
        let last = Rule {
            enabled: false,
            ..rule(100, DlpBlock)
        };
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut reject = |rows: &[Rule], count, error| {
            assert_eq!(
                guard.evaluate_with(
                    &snapshot(count),
                    rows,
                    99,
                    |_| unreachable!(),
                    |_| Ok(())
                ),
                Err(error)
            );
        };
        reject(&[], 0, InvalidInventory);
        reject(&[first], 2, InvalidInventory);
        reject(&[first, last], 1, InvalidInventory);
        reject(&[first], usize::MAX, RuleLimit);
        for binding in FOREIGN {
            reject(&[first, Rule { binding, ..last }], 2, InvalidBinding);
        }
        for enabled in [true, false] {
            let row = Rule { enabled, ..last };
            reject(&[first, Rule { priority: 0, ..row }], 2, DuplicatePriority);
            for id in [-1, 0, first.id] {
                reject(&[first, Rule { id, ..row }], 2, InvalidInventory);
            }
            for priority in [-1, 101, i32::MAX] {
                reject(&[first, Rule { priority, ..row }], 2, InvalidInventory);
            }
        }
        assert_eq!(guard.last_now, 0);
        assert_eq!(run(&[first, last], |_| Some(true)), Ok(Decision::Allow));
        Ok(())
    }

    #[test]
    fn tenant_limit_is_inclusive_counts_disabled_slots_and_cannot_be_relaxed() -> Result<(), Denial>
    {
        let mut rules: Vec<_> = (0..100).map(|p| rule(p, Allow)).collect();
        assert_eq!(rules.len(), MAX_RULES);
        assert_eq!(run(&rules, |_| Some(true)), Ok(Decision::Allow));
        let disabled = Rule {
            enabled: false,
            ..rule(100, SecurityBlock)
        };
        rules.push(disabled);
        assert_eq!(run(&rules, |_| unreachable!()), Err(RuleLimit));

        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let pair = [rule(0, Allow), disabled];
        let tight = Snapshot {
            policy: Some(Policy { max_rules: 1 }),
            ..snapshot(2)
        };
        assert_eq!(
            guard.evaluate_with(&tight, &pair, 90, |_| unreachable!(), |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((guard.held_floor, guard.last_now), (Policy::MAX, 0));
        for live in [tight, snapshot(2)] {
            assert_eq!(
                guard.evaluate_with(&live, &pair, 1, |_| unreachable!(), |_| Ok(())),
                Err(RuleLimit)
            );
        }
        assert_eq!(
            guard.evaluate_with(
                &snapshot(1),
                &[rule(0, Allow)],
                1,
                |_| Some(true),
                |_| Ok(())
            ),
            Ok(Decision::Allow)
        );
        Ok(())
    }

    #[test]
    fn bad_binding_policy_or_clock_cannot_poison_retries() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                ruleset_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, Policy::MAX),
                Err(InvalidBinding)
            ));
        }
        for max_rules in [0, MAX_RULES + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(BINDING, Policy { max_rules }),
                Err(InvalidPolicy)
            ));
        }
        let ceiling = Policy { max_rules: 2 };
        let mut guard = Guard::new(BINDING, ceiling)?;
        let rules = [rule(0, Allow), rule(1, SecurityBlock)];
        let live = Snapshot {
            policy: Some(ceiling),
            ..snapshot(2)
        };
        for policy in [None, Some(0), Some(3), Some(usize::MAX)] {
            let bad = Snapshot {
                policy: policy.map(|max_rules| Policy { max_rules }),
                ..live
            };
            assert_eq!(
                guard.evaluate_with(&bad, &rules, 999, |_| unreachable!(), |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let tight = Snapshot {
                policy: Some(Policy { max_rules: 1 }),
                ..live
            };
            assert_eq!(
                guard.evaluate_with(&tight, &rules, now, |_| unreachable!(), |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!((guard.held_floor, guard.last_now), (ceiling, 0));
        assert_eq!(
            guard.evaluate_with(&live, &rules, 2, |_| Some(true), |_| Ok(())),
            Ok(Decision::Block)
        );
        assert_eq!(
            guard.evaluate_with(&live, &rules, 1, |_| unreachable!(), |_| unreachable!()),
            Err(InvalidClock)
        );
        assert_eq!(guard.last_now, 2);
        Ok(())
    }

    #[test]
    fn unauthorized_caller_is_denied_before_quarantine_policy_and_inventory() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let dup = [rule(1, Allow), rule(1, DlpBlock)];
        let quarantined = Snapshot {
            quarantined: true,
            policy: None,
            ..snapshot(0)
        };
        assert_eq!(
            guard.evaluate_with(
                &quarantined,
                &dup,
                0,
                |_| unreachable!(),
                |_| Err(Forbidden),
            ),
            Err(Forbidden)
        );
        assert_eq!(
            guard.evaluate_with(
                &snapshot(2),
                &dup,
                0,
                |_| unreachable!(),
                |_| Err(Forbidden),
            ),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn rule_limit_and_resolve_failures_do_not_advance_last_now() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let pair = [rule(0, Allow), rule(1, DlpBlock)];
        let tight = Snapshot {
            policy: Some(Policy { max_rules: 1 }),
            ..snapshot(2)
        };
        assert_eq!(
            guard.evaluate_with(&tight, &pair, 50, |_| unreachable!(), |_| Ok(())),
            Err(RuleLimit)
        );
        assert_eq!(guard.last_now, 0);
        let one = [rule(0, Allow)];
        assert_eq!(
            guard.evaluate_with(&snapshot(1), &one, 60, |_| None, |_| Ok(())),
            Err(IndeterminateMatch)
        );
        assert_eq!(guard.last_now, 0);
        assert_eq!(
            guard.evaluate_with(&snapshot(1), &one, 70, |_| Some(false), |_| Ok(())),
            Err(NoMatch)
        );
        assert_eq!(guard.last_now, 0);
        Ok(())
    }

    #[test]
    fn terminal_observation_precedes_clock_policy_inventory_and_grants() -> Result<(), Denial> {
        let live = snapshot(1);
        for (disabled, revoked, reason) in [
            (true, false, Disabled),
            (false, true, Revoked),
            (true, true, Revoked),
        ] {
            let mut guard = Guard::new(BINDING, Policy::MAX)?;
            let terminal = Snapshot {
                disabled,
                revoked,
                policy: None,
                ..live
            };
            for binding in FOREIGN {
                assert_eq!(
                    guard.observe(&Snapshot {
                        binding,
                        ..terminal
                    }),
                    Err(InvalidBinding)
                );
            }
            assert_eq!(guard.observe(&live), Ok(()));
            assert_eq!(
                guard.evaluate_with(&terminal, &[], -1, |_| unreachable!(), |_| unreachable!()),
                Err(reason)
            );
            for binding in FOREIGN {
                assert_eq!(
                    guard.observe(&Snapshot { binding, ..live }),
                    Err(InvalidBinding)
                );
            }
            assert_eq!(guard.observe(&live), Err(reason));
            assert_eq!(
                guard.evaluate_with(&live, &[], i64::MAX, |_| unreachable!(), |_| unreachable!()),
                Err(reason)
            );
        }
        Ok(())
    }

    #[test]
    fn quarantine_clears_but_stronger_terminal_evidence_persists() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let live = snapshot(1);
        let rules = [rule(0, Allow)];
        let temporary = Snapshot {
            quarantined: true,
            ..live
        };
        assert_eq!(
            guard.evaluate_with(
                &temporary,
                &rules,
                9,
                |_| unreachable!(),
                |_| Ok(())
            ),
            Err(Quarantined)
        );
        assert_eq!(
            guard.evaluate_with(&live, &rules, 0, |_| Some(true), |_| Ok(())),
            Ok(Decision::Allow)
        );
        let revoked = Snapshot {
            revoked: true,
            ..temporary
        };
        for (evidence, reason) in [
            (
                Snapshot {
                    disabled: true,
                    ..live
                },
                Disabled,
            ),
            (revoked, Revoked),
            (
                Snapshot {
                    locked: true,
                    ..revoked
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..revoked
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..revoked
                },
                LegalHold,
            ),
        ] {
            assert_eq!(guard.observe(&evidence), Err(reason));
            assert_eq!(guard.observe(&live), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn only_direct_same_tenant_pipeline_operators_with_enforced_system_sod_pass() {
        let actor = ActorId::new(11).unwrap();
        let identity = (actor, Generation(5));
        let system = BTreeSet::from(["system".to_owned()]);
        let grants = BTreeSet::from(["mail.pipeline".to_owned()]);
        let access = Access {
            user: identity,
            admin: identity,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            sod: Some(&system),
            permissions: &grants,
        };
        assert_eq!(access.require_direct_user(7, |_| unreachable!()), Ok(()));
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor, Generation(4)),
                ..access
            },
            Access {
                admin: (ActorId::new(12).unwrap(), identity.1),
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
                admin_scope: Some(8),
                ..access
            },
            Access {
                guest: true,
                ..access
            },
            Access {
                impersonated: true,
                ..access
            },
            Access {
                agent: true,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                sod: None,
                ..access
            },
        ] {
            assert_eq!(
                bad.require_direct_user(7, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for classes in [vec![], vec!["security"], vec!["system", "audit"]] {
            let set = classes.into_iter().map(str::to_owned).collect();
            let bad = Access {
                sod: Some(&set),
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for permissions in [
            vec!["mail.pipeline.extra"],
            vec!["mail.pipeline", "users.impersonate"],
            vec!["mail.pipeline", "mail.security"],
            vec!["mail.pipeline", "users.read.extra"],
            vec!["mail.pipeline", "*"],
        ] {
            let set = permissions.into_iter().map(str::to_owned).collect();
            let bad = Access {
                permissions: &set,
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for (roles, admin_scope) in [(2, Some(7)), (2, None), (1, None)] {
            let multi = Access {
                roles,
                admin_scope,
                ..access
            };
            assert_eq!(multi.require_direct_user(7, |_| false), Err(Forbidden));
            assert_eq!(
                multi.require_direct_user(7, |p| p == ["mail.pipeline"]),
                Ok(())
            );
        }
    }

    #[test]
    fn exact_system_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn diagnostics_expose_only_fixed_codes() {
        let row = Rule {
            id: 987654321,
            ..rule(0, Allow)
        };
        let duplicate = run(&[row, rule(0, SecurityBlock)], |_| unreachable!());
        assert_eq!(format!("{duplicate:?}"), "Err(DuplicatePriority)");
        assert_eq!(
            format!("{:?}", run(&[row], |_| None)),
            "Err(IndeterminateMatch)"
        );
        assert_eq!(format!("{:?}", run(&[row], |_| Some(true))), "Ok(Allow)");
    }
}
