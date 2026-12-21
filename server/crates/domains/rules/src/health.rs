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
        if rule.enabled && rule.run_on != RunOn::Client {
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
        let Some(terms) = stable_conjunction(rule.conditions) else {
            continue;
        };
        if !rule.dismissed {
            if let Some((by, _)) = stops
                .iter()
                .find(|(_, required)| required.iter().all(|leaf| terms.contains(leaf)))
            {
                findings.push(Finding::Shadowed { rule_id, by: *by });
            }
        }
        if rule.stop_processing {
            stops.push((rule_id, terms));
        }
    }
    Ok(findings)
}

// Prove only implication between positive conjunctions of stable literal
// comparisons. Earlier actions can change "protected". PostgreSQL alone
// validates regexes and numeric casts. Unknown expressions supply no proof.
fn stable_conjunction(program: &RuleConditionProgram) -> Option<Vec<&RuleConditionLeaf>> {
    input::validate_programs(Some(program), None, true).ok()?;
    let mut leaves = Vec::new();
    match program {
        RuleConditionProgram::RuleConditionNodeArray(nodes) => collect(nodes, &mut leaves)?,
        RuleConditionProgram::RuleConditionGroup(group) => {
            collect(and_children(group)?, &mut leaves)?
        }
        RuleConditionProgram::RuleConditionLeaf(leaf) => leaves.push(leaf),
    }
    let stable = leaves.iter().all(|leaf| {
        leaf.op == "equals"
            && matches!(
                leaf.field.as_str(),
                "from_addr" | "sender_domain" | "list_id" | "to_or_cc" | "subject" | "body"
            )
            && matches!(&leaf.value, Some(RuleConditionValue::String(s)) if !s.trim().is_empty())
    });
    stable.then_some(leaves)
}

fn and_children(group: &RuleConditionGroup) -> Option<&[RuleConditionNode]> {
    matches!(group.operator, None | Some(RuleConditionOperator::AND)).then_some(&group.conditions)
}

fn collect<'a>(
    nodes: &'a [RuleConditionNode],
    leaves: &mut Vec<&'a RuleConditionLeaf>,
) -> Option<()> {
    for node in nodes {
        match node {
            RuleConditionNode::RuleConditionLeaf(leaf) => leaves.push(leaf),
            RuleConditionNode::RuleConditionGroup(group) => collect(and_children(group)?, leaves)?,
        }
    }
    Some(())
}

#[cfg(test)]
mod tests;
