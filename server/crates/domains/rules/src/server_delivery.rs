//! A07 synthetic personal delivery plans for one authorized, fixed mailbox snapshot.
//! Mirrors the successful actions in sql/tests/rules_a07.pg. Never project a
//! larger program by dropping unsupported conditions, exceptions or actions.
//! Migration remains with exchange_rule_migrator. Nothing here grants a send.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use setjoin_edge_contract::generated::RunOn;

use crate::{input, PERSONAL_RULE_CAP};

pub const MAX_ATTEMPTS: usize = 64;
const MAX_SUBJECT_BYTES: usize = 996;
const MAX_TERM_BYTES: usize = 128;
const REPLY_WINDOW_SECONDS: u64 = 86_400;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
}

/// Fixed subset with at most one of each action. A forward represents an
/// already stored action, never a personal write or an import candidate.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Actions<'a> {
    pub category: Option<&'a str>,
    pub flag: bool,
    pub mark_read: bool,
    pub stored_forward: bool,
}

#[derive(Clone)]
pub struct Rule<'a> {
    pub scope: Scope,
    pub id: i64,
    pub priority: i32,
    pub enabled: bool,
    /// Missing Outlook classification requires review, even on a disabled rule.
    pub run_on: Option<RunOn>,
    /// None matches all subjects. Only literal ASCII substrings are supported.
    pub subject_contains: Option<&'a str>,
    pub except_subject_contains: Option<&'a str>,
    /// A client-only rule can have no representable server actions.
    pub actions: Actions<'a>,
    pub stop_processing: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sample<'a> {
    pub scope: Scope,
    /// Unique synthetic delivery ID. Reuse only for an exact retry.
    pub message_id: i64,
    pub received_seconds: u64,
    pub subject: &'a str,
    /// Stable opaque ID for the same normalized sender throughout this batch.
    pub sender_key: i64,
    /// Caller has checked vacation settings, audience and suppression policy.
    pub vacation_eligible: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidScope,
    InvalidRule,
    Unclassified(i64),
    InvalidSample,
    ConflictingRetry,
    OutOfOrder,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Disabled,
    ClientOnly,
    Miss,
    Excepted,
    Applied,
    Stopped,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Ineligible,
    Planned,
    Cooldown,
    Replay,
}

/// Exact details payload for rule.match. Never serialize the diagnostic trace.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct MatchAudit {
    pub rule_id: i64,
}

pub struct Delivery<'a> {
    pub message_id: i64,
    /// Ordered decisions through the first matching stop, also on replay.
    pub trace: Vec<(i64, Decision)>,
    pub categories: Vec<&'a str>,
    pub flagged: bool,
    pub read: bool,
    /// Only newly planned forwards and audit events for this attempt.
    pub forward_rules: Vec<i64>,
    pub audit: Vec<MatchAudit>,
    pub reply: Reply,
}

pub struct Plan<'a> {
    /// Review these whole rules during migration, including disabled rules
    /// and rules beyond an earlier stop. No migration drafts are produced.
    pub client_only: Vec<i64>,
    pub deliveries: Vec<Delivery<'a>>,
}

fn printable(text: &str, limit: usize) -> bool {
    text.len() <= limit && text.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

fn invalid_term(term: &str) -> bool {
    // SQL subject contains uses LIKE. Wildcards and escapes are outside this subset.
    !printable(term, MAX_TERM_BYTES) || term.trim().is_empty() || term.contains(['%', '_', '\\'])
}

fn validate_rule(scope: Scope, rule: &Rule<'_>) -> Result<(), Error> {
    if rule.scope != scope {
        return Err(Error::InvalidScope);
    }
    if rule.id <= 0 || !(0..=100).contains(&rule.priority) {
        return Err(Error::InvalidRule);
    }
    let run_on = rule.run_on.as_ref().ok_or(Error::Unclassified(rule.id))?;
    if rule.subject_contains.is_some_and(invalid_term)
        || rule.except_subject_contains.is_some_and(invalid_term)
        || rule
            .actions
            .category
            .is_some_and(|name| !printable(name, MAX_TERM_BYTES) || name.trim().is_empty())
        || (input::server_executes(run_on)
            && !rule.stop_processing
            && rule.actions == Actions::default())
    {
        return Err(Error::InvalidRule);
    }
    Ok(())
}

fn decide(rule: &Rule<'_>, subject: &str) -> Decision {
    if !rule.enabled {
        Decision::Disabled
    } else if !rule.run_on.as_ref().is_some_and(input::server_executes) {
        Decision::ClientOnly
    } else if rule
        .subject_contains
        .is_some_and(|term| !subject.contains(&term.to_ascii_lowercase()))
    {
        Decision::Miss
    } else if rule
        .except_subject_contains
        .is_some_and(|term| subject.contains(&term.to_ascii_lowercase()))
    {
        Decision::Excepted
    } else if rule.stop_processing {
        Decision::Stopped
    } else {
        Decision::Applied
    }
}

fn classify<'a>(rules: &[&Rule<'a>], sample: &Sample<'_>, replay: bool) -> Delivery<'a> {
    let subject = sample.subject.to_ascii_lowercase();
    let mut result = Delivery {
        message_id: sample.message_id,
        trace: Vec::new(),
        categories: Vec::new(),
        flagged: false,
        read: false,
        forward_rules: Vec::new(),
        audit: Vec::new(),
        reply: if replay {
            Reply::Replay
        } else {
            Reply::Ineligible
        },
    };
    for rule in rules {
        let decision = decide(rule, &subject);
        let matched = matches!(decision, Decision::Applied | Decision::Stopped);
        result.trace.push((rule.id, decision));
        if !matched {
            continue;
        }
        let actions = rule.actions;
        if let Some(category) = actions.category {
            if !result.categories.contains(&category) {
                result.categories.push(category);
            }
        }
        result.flagged |= actions.flag;
        result.read |= actions.mark_read;
        // A duplicate claim still honors stop. A stop alone has no match audit.
        if !replay && actions != Actions::default() {
            if actions.stored_forward {
                result.forward_rules.push(rule.id);
            }
            result.audit.push(MatchAudit { rule_id: rule.id });
        }
        if rule.stop_processing {
            break;
        }
    }
    result
}

/// Start with empty delivery and vacation history. Supply new messages in
/// receipt order, interleaving exact retries as needed. Claims last only
/// within this batch. Invalid evidence withholds the complete plan.
pub fn plan<'a>(
    scope: Scope,
    rules: &[Rule<'a>],
    attempts: &[Sample<'_>],
) -> Result<Plan<'a>, Error> {
    if scope.tenant_id <= 0 || scope.mailbox_id <= 0 {
        return Err(Error::InvalidScope);
    }
    if rules.len() > PERSONAL_RULE_CAP as usize || !(1..=MAX_ATTEMPTS).contains(&attempts.len()) {
        return Err(Error::Limit);
    }
    let mut ids = BTreeSet::new();
    let mut ordered = Vec::with_capacity(rules.len());
    for rule in rules {
        validate_rule(scope, rule)?;
        if !ids.insert(rule.id) {
            return Err(Error::InvalidRule);
        }
        ordered.push(rule);
    }
    ordered.sort_unstable_by_key(|r| (r.priority, r.id));
    let client_only = ordered
        .iter()
        .filter(|r| r.run_on == Some(RunOn::Client))
        .map(|r| r.id)
        .collect();

    let mut deliveries = Vec::with_capacity(attempts.len());
    let mut seen = BTreeMap::new();
    let mut last_reply = BTreeMap::new();
    let mut latest = 0;
    for sample in attempts {
        if sample.scope != scope {
            return Err(Error::InvalidScope);
        }
        if sample.message_id <= 0
            || sample.sender_key <= 0
            || !printable(sample.subject, MAX_SUBJECT_BYTES)
        {
            return Err(Error::InvalidSample);
        }
        if let Some(previous) = seen.insert(sample.message_id, sample) {
            if previous != sample {
                return Err(Error::ConflictingRetry);
            }
            deliveries.push(classify(&ordered, sample, true));
            continue;
        }
        let now = sample.received_seconds;
        if now < latest {
            return Err(Error::OutOfOrder);
        }
        latest = now;
        let mut delivery = classify(&ordered, sample, false);
        // Vacation runs after personal rules, independently of stop processing.
        if sample.vacation_eligible {
            delivery.reply = if last_reply.get(&sample.sender_key).is_some_and(|&last| {
                now.checked_sub(last)
                    .is_none_or(|age| age < REPLY_WINDOW_SECONDS)
            }) {
                Reply::Cooldown
            } else {
                last_reply.insert(sample.sender_key, now);
                Reply::Planned
            };
        }
        deliveries.push(delivery);
    }
    Ok(Plan {
        client_only,
        deliveries,
    })
}

#[cfg(test)]
mod tests;
