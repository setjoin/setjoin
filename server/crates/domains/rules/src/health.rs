//! Side-effect-free diagnostics for one already authorized personal delivery snapshot.
#![forbid(unsafe_code)]

pub mod cleanup;

use std::collections::BTreeSet;
use std::time::Duration;

use setjoin_contracts::ids::MailboxId;
use setjoin_edge_contract::generated::{
    RuleConditionGroup, RuleConditionLeaf, RuleConditionNode, RuleConditionOperator,
    RuleConditionProgram, RuleConditionValue, RunOn,
};

use crate::{input, PERSONAL_RULE_CAP};

const DEAD_AFTER: Duration = Duration::from_secs(5_184_000); // 60 continuous days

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    HighRegret { rule_id: i64 },
    Dead { rule_id: i64 },
    Shadowed { rule_id: i64, by: i64 },
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidSnapshot;

fn check_count(count: usize) -> Result<(), InvalidSnapshot> {
    if i64::try_from(count).map_err(|_| InvalidSnapshot)? > PERSONAL_RULE_CAP {
        return Err(InvalidSnapshot);
    }
    Ok(())
}

/// Return findings in delivery order. A dismissal hides the finding, never
/// the effect of an earlier stopping rule. This read-only projection filters
/// foreign rows. Use [cleanup] for strict owner checks before planning changes.
pub fn diagnose(
    mailbox: MailboxId,
    rules: &[PersonalRule<'_>],
) -> Result<Vec<Finding>, InvalidSnapshot> {
    check_count(rules.len())?;
    let mut ordered = Vec::new();
    let mut ids = BTreeSet::new();
    for rule in rules.iter().filter(|r| r.mailbox == mailbox) {
        if rule.id <= 0
            || !ids.insert(rule.id)
            || !(0..=100).contains(&rule.priority)
            || !(0..=rule.match_count).contains(&rule.rescue_count)
        {
            return Err(InvalidSnapshot);
        }
        validate_conditions(rule.conditions)?;
        if rule.enabled && input::server_executes(&rule.run_on) {
            ordered.push(rule);
        }
    }
    ordered.sort_unstable_by_key(|r| (r.priority, r.id));

    let mut findings = Vec::new();
    let mut stops: Vec<(i64, Vec<Equality<'_>>)> = Vec::new();
    for rule in ordered {
        let rule_id = rule.id;
        if !rule.dismissed {
            let scaled = i128::from(rule.rescue_count)
                .checked_mul(10)
                .ok_or(InvalidSnapshot)?;
            if rule.rescue_count >= 3 && scaled >= i128::from(rule.match_count) {
                findings.push(Finding::HighRegret { rule_id });
            }
            if rule.match_count == 0 && rule.enabled_for.is_some_and(|age| age >= DEAD_AFTER) {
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

// In-memory DTOs have no streaming body limit. Bound the tree and each string
// before validation or serialization, including branches we cannot use as proof.
fn validate_conditions(program: &RuleConditionProgram) -> Result<(), InvalidSnapshot> {
    let mut remaining = input::MAX_ENTRIES;
    match program {
        RuleConditionProgram::RuleConditionNodeArray(nodes) => {
            check_nodes(nodes, input::MAX_DEPTH, &mut remaining)?;
        }
        RuleConditionProgram::RuleConditionGroup(group) => {
            remaining = remaining.checked_sub(1).ok_or(InvalidSnapshot)?;
            let depth = input::MAX_DEPTH.checked_sub(1).ok_or(InvalidSnapshot)?;
            check_nodes(&group.conditions, depth, &mut remaining)?;
        }
        RuleConditionProgram::RuleConditionLeaf(leaf) => check_leaf(leaf)?,
    }
    // Include JSON escaping and structural bytes in the same personal program cap.
    let mut buffer = [0; input::PERSONAL_PROGRAM_BYTES];
    serde_json::to_writer(buffer.as_mut_slice(), program).map_err(|_| InvalidSnapshot)
}

fn check_nodes(
    nodes: &[RuleConditionNode],
    depth: usize,
    remaining: &mut usize,
) -> Result<(), InvalidSnapshot> {
    *remaining = remaining.checked_sub(nodes.len()).ok_or(InvalidSnapshot)?;
    for node in nodes {
        match node {
            RuleConditionNode::RuleConditionLeaf(leaf) => check_leaf(leaf)?,
            RuleConditionNode::RuleConditionGroup(group) => {
                let next = depth.checked_sub(1).ok_or(InvalidSnapshot)?;
                check_nodes(&group.conditions, next, remaining)?;
            }
        }
    }
    Ok(())
}

fn check_leaf(leaf: &RuleConditionLeaf) -> Result<(), InvalidSnapshot> {
    if leaf.field.len() > input::PERSONAL_PROGRAM_BYTES
        || leaf.op.len() > input::PERSONAL_PROGRAM_BYTES
    {
        return Err(InvalidSnapshot);
    }
    match &leaf.value {
        Some(RuleConditionValue::String(value))
            if value.len() > input::PERSONAL_PROGRAM_BYTES || value.contains('\0') =>
        {
            return Err(InvalidSnapshot);
        }
        Some(RuleConditionValue::Float64(value)) if !value.is_finite() => {
            return Err(InvalidSnapshot)
        }
        _ => {}
    }
    input::validate_leaf(leaf, true).map_err(|_| InvalidSnapshot)
}

type Equality<'a> = (&'a str, &'a str);

fn stable_equality(leaf: &RuleConditionLeaf) -> Option<Equality<'_>> {
    let Some(RuleConditionValue::String(value)) = &leaf.value else {
        return None;
    };
    if leaf.op != "equals" || value.trim().is_empty() {
        return None;
    }
    let field = leaf.field.as_str();
    let operand = match field {
        // eval_condition uses btrim with these six characters for header operands.
        "list_id" | "to_or_cc" => value.trim_matches([' ', '\t', '\r', '\n', '\x0c', '\x0b']),
        "from_addr" | "sender_domain" | "subject" | "body" => value.as_str(),
        _ => return None,
    };
    Some((field, operand))
}

// The replay exception narrows a later rule without relaxing its required
// equalities. It cannot prove an earlier stop because protection can change.
#[derive(Default)]
struct Conjunction<'a> {
    equalities: Vec<Equality<'a>>,
    excludes_protected: bool,
}

fn conjunction(program: &RuleConditionProgram) -> Option<Conjunction<'_>> {
    let mut terms = Conjunction::default();
    match program {
        RuleConditionProgram::RuleConditionNodeArray(nodes) => collect(nodes, &mut terms)?,
        RuleConditionProgram::RuleConditionGroup(group) => {
            collect(and_children(group)?, &mut terms)?
        }
        RuleConditionProgram::RuleConditionLeaf(leaf) => {
            terms.equalities.push(stable_equality(leaf)?)
        }
    }
    Some(terms)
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
            RuleConditionNode::RuleConditionLeaf(leaf) => {
                terms.equalities.push(stable_equality(leaf)?)
            }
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
