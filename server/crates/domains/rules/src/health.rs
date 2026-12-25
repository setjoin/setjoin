//! Side-effect-free diagnostics for one already authorized personal delivery snapshot.
use std::collections::BTreeSet;
use std::time::Duration;

use setjoin_contracts::ids::MailboxId;
use setjoin_edge_contract::generated::{
    RuleConditionGroup, RuleConditionLeaf, RuleConditionNode, RuleConditionOperator,
    RuleConditionProgram, RuleConditionValue, RunOn,
};

use crate::{input, PERSONAL_RULE_CAP};

/// A persisted personal rule. The caller supplies a proven continuous enablement
/// interval only when known. Creation and last edit times cannot establish it.
#[derive(Clone)]
pub struct PersonalRule<'a> {
    pub mailbox: MailboxId,
    pub id: i64,
    pub priority: i32,
    pub run_on: RunOn,
    pub enabled: bool,
    pub enabled_for: Option<Duration>,
    pub match_count: i64,
    pub rescue_count: i64,
    pub conditions: &'a RuleConditionProgram,
    pub stop_processing: bool,
    pub dismissed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Finding {
    HighRegret { rule_id: i64 },
    Dead { rule_id: i64 },
    Shadowed { rule_id: i64, by: i64 },
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidSnapshot;

/// Return findings in delivery order. A dismissal hides the finding, never
/// the effect of an earlier stopping rule. No state is read or changed here.
pub fn diagnose(
    mailbox: MailboxId,
    rules: &[PersonalRule<'_>],
) -> Result<Vec<Finding>, InvalidSnapshot> {
    let mut ordered = Vec::new();
    let mut ids = BTreeSet::new();
    for rule in rules.iter().filter(|r| r.mailbox == mailbox) {
        if rule.id <= 0
            || !ids.insert(rule.id)
            || ids.len() > PERSONAL_RULE_CAP as usize
            || !(0..=100).contains(&rule.priority)
            || !(0..=rule.match_count).contains(&rule.rescue_count)
        {
            return Err(InvalidSnapshot);
        }
        if rule.enabled && input::server_executes(&rule.run_on) {
            ordered.push(rule);
        }
    }
    ordered.sort_unstable_by_key(|r| (r.priority, r.id));

    let mut findings = Vec::new();
    let mut stops: Vec<(i64, Vec<&RuleConditionLeaf>)> = Vec::new();
    for rule in ordered {
        let rule_id = rule.id;
        if !rule.dismissed {
            if rule.rescue_count >= 3
                && i128::from(rule.rescue_count) * 10 >= i128::from(rule.match_count)
            {
                findings.push(Finding::HighRegret { rule_id });
            }
            if rule.match_count == 0
                && rule
                    .enabled_for
                    .is_some_and(|age| age >= Duration::from_secs(60 * 86_400))
            {
                findings.push(Finding::Dead { rule_id });
            }
        }
        let Some(terms) = conjunction(rule.conditions) else {
            continue;
        };
        if !rule.dismissed {
            if let Some((by, _)) = stops
                .iter()
                .find(|(_, required)| required.iter().all(|leaf| terms.equalities.contains(leaf)))
            {
                findings.push(Finding::Shadowed { rule_id, by: *by });
            }
        }
        if rule.stop_processing && !terms.excludes_protected {
            stops.push((rule_id, terms.equalities));
        }
    }
    Ok(findings)
}

// The replay exception narrows a later rule without relaxing its required
// equalities. It cannot prove an earlier stop because protection can change.
#[derive(Default)]
struct Conjunction<'a> {
    equalities: Vec<&'a RuleConditionLeaf>,
    excludes_protected: bool,
}

fn conjunction(program: &RuleConditionProgram) -> Option<Conjunction<'_>> {
    input::validate_programs(Some(program), None, true).ok()?;
    let mut terms = Conjunction::default();
    match program {
        RuleConditionProgram::RuleConditionNodeArray(nodes) => collect(nodes, &mut terms)?,
        RuleConditionProgram::RuleConditionGroup(group) => {
            collect(and_children(group)?, &mut terms)?
        }
        RuleConditionProgram::RuleConditionLeaf(leaf) => terms.equalities.push(leaf),
    }
    let stable = terms.equalities.iter().all(|leaf| {
        leaf.op == "equals"
            && matches!(
                leaf.field.as_str(),
                "from_addr" | "sender_domain" | "list_id" | "to_or_cc" | "subject" | "body"
            )
            && matches!(&leaf.value, Some(RuleConditionValue::String(s)) if !s.trim().is_empty())
    });
    stable.then_some(terms)
}

fn and_children(group: &RuleConditionGroup) -> Option<&[RuleConditionNode]> {
    matches!(group.operator, None | Some(RuleConditionOperator::AND)).then_some(&group.conditions)
}

fn replay_exception(group: &RuleConditionGroup) -> bool {
    group.operator == Some(RuleConditionOperator::NOT)
        && matches!(
            group.conditions.as_slice(),
            [RuleConditionNode::RuleConditionLeaf(leaf)]
                if leaf.field == "protected" && leaf.op == "is_true" && leaf.value.is_none()
        )
}

fn collect<'a>(nodes: &'a [RuleConditionNode], terms: &mut Conjunction<'a>) -> Option<()> {
    for node in nodes {
        match node {
            RuleConditionNode::RuleConditionLeaf(leaf) => terms.equalities.push(leaf),
            RuleConditionNode::RuleConditionGroup(group) if replay_exception(group) => {
                terms.excludes_protected = true;
            }
            RuleConditionNode::RuleConditionGroup(group) => collect(and_children(group)?, terms)?,
        }
    }
    Some(())
}

#[cfg(test)]
mod tests;
