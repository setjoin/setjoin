//! Admission for a complete proposed tenant DLP policy. Supply every rule and
//! every resolved condition from one snapshot. Keep names, patterns and message
//! text at the classifier boundary. Revalidate changes before publication.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};

// Transport priorities run from 0 (first) through 100, including disabled rules.
const PRIORITY_SLOTS: usize = 101;
pub const MAX_RULES: usize = 100;
pub const MAX_ACTIVE_RULES: usize = 64;
pub const MAX_CONDITIONS_PER_RULE: usize = 20;
pub const MAX_ACTIVE_CONDITIONS: usize = 1_024;
pub const MAX_STOP_PROCESSING: usize = 16;
pub const MAX_SIT_ID_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Audit,
    Allow,
    HardBlock,
    LegalHold,
}

/// One classifier predicate. Resolve ownership independently of the request.
#[derive(Clone, Copy)]
pub struct Condition<'a> {
    pub tenant_id: i64,
    /// Canonical sensitive information type code, using ASCII letters,
    /// digits, dots, underscores and hyphens.
    pub sit_id: &'a str,
}

#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub priority: i32,
    pub enabled: bool,
    pub conditions: &'a [Condition<'a>],
    pub action: Action,
    /// Stop only on a match, after applying the action.
    pub stop_processing: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidRuleCount,
    InvalidRuleId,
    DuplicateRuleId,
    InvalidPriority,
    DuplicatePriority,
    InvalidCondition,
    NoActiveRules,
    ActiveRuleLimit,
    ConditionLimit,
    StopLimit,
    StopBeforeProtection,
    AllowAfterProtection,
}

/// Borrow the validated snapshot so order cannot be applied to different rules.
#[must_use]
pub struct Plan<'a> {
    tenant_id: i64,
    ordered: [Option<&'a Rule<'a>>; PRIORITY_SLOTS],
}

impl<'a> Plan<'a> {
    pub fn tenant_id(&self) -> i64 {
        self.tenant_id
    }

    /// A non-stopping allow is provisional. Apply every matching protection.
    pub fn active_rules(&self) -> impl Iterator<Item = &'a Rule<'a>> + '_ {
        self.ordered.iter().flatten().copied().filter(|r| r.enabled)
    }
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if user != admin || guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Use principals from the same authenticated request. Even a global writer
/// may only submit the verified user's own tenant here.
pub fn validate<'a>(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    rules: &'a [Rule<'a>],
) -> Result<Plan<'a>, Error> {
    require_direct_user(
        (user.user(), user.generation()),
        (admin.actor(), admin.generation()),
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )?;
    validate_for(
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        rules,
    )
}

fn validate_for<'a>(
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    rules: &'a [Rule<'a>],
) -> Result<Plan<'a>, Error> {
    let tenant_id = tenant.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
    if !has_global(&["compliance.write"]) {
        return Err(Error::Forbidden);
    }
    if !(1..=MAX_RULES).contains(&rules.len()) {
        return Err(Error::InvalidRuleCount);
    }
    let mut plan = Plan {
        tenant_id,
        ordered: [None; PRIORITY_SLOTS],
    };
    for rule in rules {
        if rule.tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if rule.rule_id <= 0 {
            return Err(Error::InvalidRuleId);
        }
        if plan
            .ordered
            .iter()
            .flatten()
            .any(|r| r.rule_id == rule.rule_id)
        {
            return Err(Error::DuplicateRuleId);
        }
        let slot = usize::try_from(rule.priority)
            .ok()
            .and_then(|index| plan.ordered.get_mut(index))
            .ok_or(Error::InvalidPriority)?;
        if slot.is_some() {
            return Err(Error::DuplicatePriority);
        }
        if !(1..=MAX_CONDITIONS_PER_RULE).contains(&rule.conditions.len()) {
            return Err(Error::ConditionLimit);
        }
        for condition in rule.conditions {
            if condition.tenant_id != tenant_id {
                return Err(Error::Forbidden);
            }
            let id = condition.sit_id;
            if !(1..=MAX_SIT_ID_BYTES).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(Error::InvalidCondition);
            }
        }
        *slot = Some(rule);
    }
    check_order(&plan)?;
    Ok(plan)
}

// Different classifiers can match the same message. A stop on any earlier
// rule could hide a mandatory action. Only a protection's own stop proves
// that a later allow cannot run on a message that matched that protection.
fn check_order(plan: &Plan<'_>) -> Result<(), Error> {
    let mut rules_left = MAX_ACTIVE_RULES;
    let mut conditions_left = MAX_ACTIVE_CONDITIONS;
    let mut stops_left = MAX_STOP_PROCESSING;
    let mut protection_can_continue = false;
    for rule in plan.active_rules() {
        rules_left = rules_left.checked_sub(1).ok_or(Error::ActiveRuleLimit)?;
        conditions_left = conditions_left
            .checked_sub(rule.conditions.len())
            .ok_or(Error::ConditionLimit)?;
        match rule.action {
            Action::HardBlock | Action::LegalHold => {
                if stops_left < MAX_STOP_PROCESSING {
                    return Err(Error::StopBeforeProtection);
                }
                protection_can_continue |= !rule.stop_processing;
            }
            Action::Allow if protection_can_continue => return Err(Error::AllowAfterProtection),
            Action::Allow | Action::Audit => {}
        }
        if rule.stop_processing {
            stops_left = stops_left.checked_sub(1).ok_or(Error::StopLimit)?;
        }
    }
    if rules_left == MAX_ACTIVE_RULES {
        return Err(Error::NoActiveRules);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Action::*;
    use super::*;

    const CONDITION: Condition<'static> = Condition {
        tenant_id: 7,
        sit_id: "payment-card",
    };
    const RULE: Rule<'static> = Rule {
        tenant_id: 7,
        rule_id: 1,
        priority: 0,
        enabled: true,
        conditions: &[CONDITION],
        action: Audit,
        stop_processing: false,
    };

    fn rule(priority: i32, action: Action, stop_processing: bool) -> Rule<'static> {
        Rule {
            rule_id: i64::from(priority) + 1,
            priority,
            action,
            stop_processing,
            ..RULE
        }
    }

    fn writer(required: &[&str]) -> bool {
        required == ["compliance.write"]
    }

    fn check(rules: &[Rule<'_>]) -> Result<(), Error> {
        validate_for(Some(7), writer, rules).map(|_| ())
    }

    #[test]
    fn direct_global_writer_required_before_inventory_checks() {
        let actor = ActorId::new(7).unwrap();
        let user = (actor, Generation(2));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for admin in [
            (ActorId::new(8).unwrap(), Generation(2)),
            (actor, Generation(1)),
        ] {
            assert_eq!(
                require_direct_user(user, admin, false, None, None),
                Err(Error::Forbidden)
            );
        }
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("grant")),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(user, user, guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
        for tenant in [None, Some(-1), Some(0)] {
            assert_eq!(
                validate_for(tenant, writer, &[]).err(),
                Some(Error::Forbidden)
            );
        }
        for grant in ["compliance.read", "mail.security", ""] {
            assert_eq!(
                validate_for(Some(7), |required| required.contains(&grant), &[]).err(),
                Some(Error::Forbidden)
            );
        }
    }

    #[test]
    fn checks_tenant_even_on_disabled_rules_and_after_stops() {
        let first = rule(0, Audit, true);
        for enabled in [false, true] {
            let last = Rule {
                enabled,
                ..rule(100, Allow, false)
            };
            for tenant_id in [-1, 0, 8] {
                let foreign = Rule { tenant_id, ..last };
                assert_eq!(check(&[first, foreign]), Err(Error::Forbidden));
                let conditions = [Condition {
                    tenant_id,
                    ..CONDITION
                }];
                assert_eq!(
                    check(&[
                        first,
                        Rule {
                            conditions: &conditions,
                            ..last
                        }
                    ]),
                    Err(Error::Forbidden)
                );
            }
        }
    }

    #[test]
    fn order_is_numeric_and_independent_of_input_order() {
        let disabled = Rule {
            enabled: false,
            ..rule(10, Allow, true)
        };
        let block = rule(20, HardBlock, false);
        let hold = rule(100, LegalHold, true);
        for rules in [[hold, disabled, RULE, block], [RULE, block, disabled, hold]] {
            let plan = validate_for(Some(7), writer, &rules).unwrap();
            assert_eq!(plan.tenant_id(), 7);
            assert!(plan.active_rules().map(|r| r.priority).eq([0, 20, 100]));
        }
    }

    #[test]
    fn disabled_priorities_and_rule_ids_are_reserved() {
        for enabled in [false, true] {
            let second = Rule {
                enabled,
                ..rule(1, Audit, false)
            };
            assert_eq!(
                check(&[
                    RULE,
                    Rule {
                        priority: 0,
                        ..second
                    }
                ]),
                Err(Error::DuplicatePriority)
            );
            assert_eq!(
                check(&[
                    RULE,
                    Rule {
                        rule_id: 1,
                        ..second
                    }
                ]),
                Err(Error::DuplicateRuleId)
            );
        }
        for priority in [i32::MIN, -1, 101, i32::MAX] {
            assert_eq!(
                check(&[Rule { priority, ..RULE }]),
                Err(Error::InvalidPriority)
            );
        }
        for rule_id in [-1, 0] {
            assert_eq!(
                check(&[Rule { rule_id, ..RULE }]),
                Err(Error::InvalidRuleId)
            );
        }
    }

    #[test]
    fn later_allow_requires_the_protected_rule_itself_to_stop() {
        let allow = Rule {
            conditions: &[Condition {
                sit_id: "passport",
                ..CONDITION
            }],
            ..rule(90, Allow, true)
        };
        let middle = rule(50, Audit, true);
        for action in [HardBlock, LegalHold] {
            let protection = rule(10, action, false);
            for rules in [[allow, middle, protection], [protection, middle, allow]] {
                assert_eq!(check(&rules), Err(Error::AllowAfterProtection));
            }
            assert_eq!(
                check(&[protection, rule(90, Allow, false)]),
                Err(Error::AllowAfterProtection)
            );
            assert_eq!(check(&[allow, rule(10, action, true)]), Ok(()));
            assert_eq!(check(&[protection, rule(0, Allow, false)]), Ok(()));
        }
        // The hold might miss a message that the earlier block matched.
        assert_eq!(
            check(&[rule(0, HardBlock, false), rule(1, LegalHold, true), allow]),
            Err(Error::AllowAfterProtection)
        );
    }

    #[test]
    fn no_action_can_stop_before_a_mandatory_action() {
        for action in [Audit, Allow, HardBlock, LegalHold] {
            for mandatory in [HardBlock, LegalHold] {
                assert_eq!(
                    check(&[rule(100, mandatory, true), rule(0, action, true)]),
                    Err(Error::StopBeforeProtection)
                );
            }
        }
    }

    fn inventory(count: usize) -> Vec<Rule<'static>> {
        (0..count)
            .map(|n| rule(i32::try_from(n).unwrap(), Audit, false))
            .collect()
    }

    #[test]
    fn inventory_and_active_limits_are_independent() {
        assert_eq!(check(&[]), Err(Error::InvalidRuleCount));
        assert_eq!(
            check(&[Rule {
                enabled: false,
                ..RULE
            }]),
            Err(Error::NoActiveRules)
        );
        let mut rules = inventory(MAX_RULES + 1);
        for r in rules.iter_mut().skip(MAX_ACTIVE_RULES) {
            r.enabled = false;
        }
        assert_eq!(check(&rules), Err(Error::InvalidRuleCount));
        rules.pop();
        assert_eq!(check(&rules), Ok(()));
        rules[MAX_ACTIVE_RULES].enabled = true;
        assert_eq!(check(&rules), Err(Error::ActiveRuleLimit));
    }

    #[test]
    fn condition_budgets_count_every_occurrence_even_after_stops() {
        for conditions in [&[][..], &[CONDITION; MAX_CONDITIONS_PER_RULE + 1]] {
            assert_eq!(
                check(&[Rule { conditions, ..RULE }]),
                Err(Error::ConditionLimit)
            );
        }
        let mut rules = inventory(MAX_ACTIVE_CONDITIONS / MAX_CONDITIONS_PER_RULE);
        for r in &mut rules {
            r.conditions = &[CONDITION; MAX_CONDITIONS_PER_RULE];
        }
        rules[0].stop_processing = true;
        const REST: usize = MAX_ACTIVE_CONDITIONS % MAX_CONDITIONS_PER_RULE;
        rules.push(Rule {
            conditions: &[CONDITION; REST],
            ..rule(98, Audit, false)
        });
        assert_eq!(check(&rules), Ok(()));
        rules.push(rule(99, Audit, false));
        assert_eq!(check(&rules), Err(Error::ConditionLimit));
    }

    #[test]
    fn every_enabled_stop_counts_against_the_ceiling() {
        let mut rules = inventory(MAX_STOP_PROCESSING + 1);
        for r in &mut rules {
            r.stop_processing = true;
        }
        assert_eq!(check(&rules), Err(Error::StopLimit));
        rules[0].enabled = false;
        assert_eq!(check(&rules), Ok(()));
    }

    #[test]
    fn diagnostics_never_include_classifier_text() {
        let valid = "a".repeat(MAX_SIT_ID_BYTES);
        let oversized = "a".repeat(MAX_SIT_ID_BYTES + 1);
        let with_id = |sit_id: &str| {
            check(&[Rule {
                conditions: &[Condition {
                    sit_id,
                    ..CONDITION
                }],
                ..RULE
            }])
        };
        assert_eq!(with_id(&valid), Ok(()));
        for id in [
            "",
            &oversized,
            "private-pattern.*",
            "a\tb",
            "a\rb",
            "a\nb",
            "a\u{00ad}",
            "a\u{034f}",
            "a\u{180e}",
            "a\u{200b}",
            "a\u{2028}",
            "a\u{2029}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{feff}",
            "a\u{e0061}",
        ] {
            assert_eq!(
                format!("{:?}", with_id(id).unwrap_err()),
                "InvalidCondition"
            );
        }
    }
}
