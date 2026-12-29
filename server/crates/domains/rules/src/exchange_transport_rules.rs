//! Offline Exchange SE CU1 evaluation for one authorized delivery. Supply the
//! migrator's normalized inventory, including every exception. Transport runs
//! before Inbox. StopRuleProcessing ends only its own tier. A transport discard
//! or redirect ends delivery to this mailbox.
//!
//! Subject comes from the single decoded Subject field. HeaderContainsMessageHeader
//! pairs with HeaderContainsWords (prefix both with ExceptIf for an exception).
//! Size operands are unsigned bytes, and SensitivityLabelIs uses a trusted label
//! ID. Word operands are literal substrings with ASCII case folding. Regex clauses
//! are unsupported. No database writes, mail submission or authorization here.
//! Priorities must be unique within each tier, including disabled rules.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::exchange_rule_migrator::{resolved_folder, single_line, Clause, ExchangeRule, RuleKind};
use crate::transport_actions::{ActionError, HeaderAction, HeaderPolicy};
use serde_json::Value;
use RuleKind::{InboxRule, TransportRule};

pub const MAX_HOPS: usize = 10;
const MAX_RULES_PER_TIER: usize = 100;
const MAX_HEADERS: usize = 128;
const MAX_ENTRIES: usize = 20;
const MAX_OPERAND: usize = 996;
const MAX_SCAN_BYTES: usize = 8 << 20;

/// Trusted routing history for this branch, oldest first. Carry the returned
/// delivery into the next evaluation. Never reconstruct history from mail text.
#[derive(Clone, PartialEq, Eq)]
pub struct Delivery<'a> {
    pub recipient: &'a str,
    pub previous: Vec<&'a str>,
}

pub struct Message<'a> {
    pub delivery: Delivery<'a>,
    /// Unfolded single-line fields in wire order, including duplicates.
    pub headers: &'a [(String, String)],
    /// Resolved visible recipients, independent of the envelope (e.g. Bcc).
    pub to_cc: &'a [&'a str],
    pub sender: Option<&'a str>,
    pub size_bytes: u64,
    pub sensitivity_label: Option<&'a str>,
}

/// Only the audit and error types are suitable for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidMessage,
    InvalidRule,
    DuplicatePriority,
    UnsupportedPredicate,
    UnsupportedAction,
    Header(ActionError),
    HopLimit,
    DeliveryLoop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Disabled,
    ClientOnly,
    Unmatched,
    Excepted,
    Applied,
    Stopped,
    Terminated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trace {
    pub kind: RuleKind,
    pub priority: i32,
    pub outcome: Outcome,
}

/// In-memory intentions only. A redirect replaces the local delivery, a
/// forward retains it. Personal sends still require separate authorization.
#[derive(PartialEq, Eq)]
pub enum Effect<'a> {
    MarkAsRead,
    MoveToFolder(&'a str),
    ApplyCategory(&'a str),
    DeleteMessage,
    Forward(Delivery<'a>),
    Redirect(Delivery<'a>),
    BlindCopy(Delivery<'a>),
}

pub struct Evaluation<'a> {
    pub headers: Vec<(String, String)>,
    pub effects: Vec<Effect<'a>>,
    pub audit: Vec<Trace>,
}

fn valid_text(s: &str, limit: usize) -> bool {
    s.len() <= limit && !s.trim().is_empty() && single_line(s)
}

fn domain(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Match the migrator's resolved, unquoted SMTP subset.
fn address(s: &str) -> bool {
    s.len() <= 254
        && s.split_once('@').is_some_and(|(local, host)| {
            local.len() <= 64
                && local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
                })
                && domain(host)
        })
}

impl<'a> Delivery<'a> {
    fn validate(&self) -> Result<(), Error> {
        if self.previous.len() > MAX_HOPS {
            return Err(Error::HopLimit);
        }
        let mut seen = BTreeSet::new();
        for recipient in self.previous.iter().copied().chain([self.recipient]) {
            if !address(recipient) {
                return Err(Error::InvalidMessage);
            }
            if !seen.insert(recipient.to_ascii_lowercase()) {
                return Err(Error::DeliveryLoop);
            }
        }
        Ok(())
    }

    fn next(&self, recipient: &'a str) -> Result<Self, Error> {
        if !address(recipient) {
            return Err(Error::InvalidRule);
        }
        if self.previous.len() >= MAX_HOPS {
            return Err(Error::HopLimit);
        }
        if self.recipient.eq_ignore_ascii_case(recipient)
            || self
                .previous
                .iter()
                .any(|s| s.eq_ignore_ascii_case(recipient))
        {
            return Err(Error::DeliveryLoop);
        }
        let mut previous = self.previous.clone();
        previous.push(self.recipient);
        Ok(Self {
            recipient,
            previous,
        })
    }
}

fn initial_headers(
    message: &Message<'_>,
    policy: &HeaderPolicy,
) -> Result<Vec<(String, String)>, Error> {
    message.delivery.validate()?;
    if message.headers.len() > MAX_HEADERS
        || message.to_cc.len() > 256
        || message
            .headers
            .iter()
            .any(|(k, v)| k.len() > MAX_OPERAND || v.len() > MAX_OPERAND)
    {
        return Err(Error::Limit);
    }
    if !message.to_cc.iter().all(|s| address(s))
        || !message.sender.is_none_or(address)
        || !message.sensitivity_label.is_none_or(|s| valid_text(s, 128))
        || message
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Subject"))
            .count()
            > 1
    {
        return Err(Error::InvalidMessage);
    }
    let mut headers = message.headers.to_vec();
    policy.apply(&mut headers, &[]).map_err(Error::Header)?;
    Ok(headers)
}

fn single(value: &Value) -> Result<&str, Error> {
    value
        .as_str()
        .filter(|s| valid_text(s, MAX_OPERAND))
        .ok_or(Error::InvalidRule)
}

fn operands(value: &Value) -> Result<&[Value], Error> {
    match value {
        Value::Array(items) if items.is_empty() || items.len() > MAX_ENTRIES => {
            Err(Error::InvalidRule)
        }
        Value::Array(items) => Ok(items),
        _ => Ok(std::slice::from_ref(value)),
    }
}

fn texts(value: &Value) -> Result<Vec<&str>, Error> {
    operands(value)?.iter().map(single).collect()
}

fn parameter<'a>(clauses: &'a [Clause], name: &str) -> Result<&'a Value, Error> {
    clauses
        .iter()
        .find(|c| c.name == name)
        .map(|c| &c.value)
        .ok_or(Error::InvalidRule)
}

fn check_clauses(clauses: &[Clause]) -> Result<(), Error> {
    if clauses.len() > MAX_ENTRIES {
        return Err(Error::Limit);
    }
    let mut names = BTreeSet::new();
    let mut bytes = 16_usize << 10;
    for c in clauses {
        if !valid_text(&c.name, 80) || !names.insert(&c.name) {
            return Err(Error::InvalidRule);
        }
        for item in operands(&c.value)? {
            let len = match item {
                Value::String(s) if s.len() <= MAX_OPERAND => s.len(),
                Value::Bool(_) | Value::Number(_) => 8,
                _ => return Err(Error::InvalidRule),
            };
            bytes = bytes.checked_sub(len).ok_or(Error::Limit)?;
        }
    }
    Ok(())
}

fn ordered(rules: &[ExchangeRule]) -> Result<Vec<&ExchangeRule>, Error> {
    if rules.len() > 2 * MAX_RULES_PER_TIER {
        return Err(Error::Limit);
    }
    let mut ordered = Vec::with_capacity(rules.len());
    for kind in [TransportRule, InboxRule] {
        let mut tier = BTreeMap::new();
        for r in rules.iter().filter(|r| r.kind == kind) {
            if r.client_only.is_none()
                || (kind == TransportRule && r.client_only == Some(true))
                || !valid_text(&r.name, 200)
                || !(0..=100).contains(&r.priority)
                || !matches!(
                    (kind, r.mode.as_deref()),
                    (TransportRule, Some("Enforce")) | (InboxRule, None)
                )
                || (r.actions.is_empty() && !r.stop_processing_rules)
            {
                return Err(Error::InvalidRule);
            }
            check_clauses(&r.predicates)?;
            check_clauses(&r.actions)?;
            if tier.insert(r.priority, r).is_some() {
                return Err(Error::DuplicatePriority);
            }
        }
        if tier.len() > MAX_RULES_PER_TIER {
            return Err(Error::Limit);
        }
        ordered.extend(tier.into_values());
    }
    Ok(ordered)
}

// Charge both operands for each search. Rust uses linear-time Two-Way search
// for long substrings. Metacharacters have no special meaning.
fn contains_any<'a>(
    candidates: impl IntoIterator<Item = &'a str>,
    value: &Value,
    budget: &mut usize,
) -> Result<bool, Error> {
    let words: Vec<_> = texts(value)?
        .into_iter()
        .map(str::to_ascii_lowercase)
        .collect();
    for text in candidates {
        let folded = text.to_ascii_lowercase();
        for word in &words {
            let cost = text.len().checked_add(word.len()).ok_or(Error::Limit)?;
            *budget = budget.checked_sub(cost).ok_or(Error::Limit)?;
            if folded.contains(word) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn predicate(
    rule: &ExchangeRule,
    clause: &Clause,
    message: &Message<'_>,
    headers: &[(String, String)],
    budget: &mut usize,
) -> Result<bool, Error> {
    let name = clause.name.strip_prefix("ExceptIf").unwrap_or(&clause.name);
    let value = &clause.value;
    let recipient = message.delivery.recipient;
    match (rule.kind, name) {
        (TransportRule, "MessageSizeOver") => {
            Ok(message.size_bytes >= value.as_u64().ok_or(Error::InvalidRule)?)
        }
        (_, "SensitivityLabelIs") => {
            let labels = texts(value)?;
            if labels.iter().any(|s| s.len() > 128) {
                return Err(Error::InvalidRule);
            }
            Ok(message
                .sensitivity_label
                .is_some_and(|label| labels.iter().any(|s| label.eq_ignore_ascii_case(s))))
        }
        (_, "SentTo" | "From") | (TransportRule, "AnyOfToCcHeader") => {
            let targets = texts(value)?;
            if !targets.iter().all(|s| address(s)) {
                return Err(Error::InvalidRule);
            }
            let matches = |s: &str| targets.iter().any(|target| s.eq_ignore_ascii_case(target));
            Ok(match name {
                "From" => message.sender.is_some_and(matches),
                "SentTo" => matches(recipient),
                _ => message.to_cc.iter().any(|s| matches(s)),
            })
        }
        (TransportRule, "RecipientDomainIs" | "SenderDomainIs") => {
            let domains = texts(value)?;
            if !domains.iter().all(|s| domain(s)) {
                return Err(Error::InvalidRule);
            }
            let mailbox = if name == "SenderDomainIs" {
                message.sender
            } else {
                Some(recipient)
            };
            Ok(mailbox
                .and_then(|s| s.split_once('@'))
                .is_some_and(|(_, host)| domains.iter().any(|d| host.eq_ignore_ascii_case(d))))
        }
        (TransportRule, "RecipientAddressContainsWords")
        | (InboxRule, "SentToAddressContainsWords") => contains_any([recipient], value, budget),
        (_, "FromAddressContainsWords") => contains_any(message.sender, value, budget),
        (_, "SubjectContainsWords" | "HeaderContainsWords") => {
            let field = match (rule.kind, name) {
                (_, "SubjectContainsWords") => Some("Subject"),
                (TransportRule, _) => {
                    let key = if clause.name.starts_with("ExceptIf") {
                        "ExceptIfHeaderContainsMessageHeader"
                    } else {
                        "HeaderContainsMessageHeader"
                    };
                    let field = single(parameter(&rule.predicates, key)?)?;
                    if !field.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
                        return Err(Error::InvalidRule);
                    }
                    Some(field)
                }
                (InboxRule, _) => None,
            };
            let candidates = headers
                .iter()
                .filter(|(key, _)| field.is_none_or(|s| key.eq_ignore_ascii_case(s)))
                .map(|(_, text)| text.as_str());
            contains_any(candidates, value, budget)
        }
        _ => Err(Error::UnsupportedPredicate),
    }
}

fn decision(
    rule: &ExchangeRule,
    message: &Message<'_>,
    headers: &[(String, String)],
    budget: &mut usize,
) -> Result<Outcome, Error> {
    let mut matched = true;
    let mut excepted = false;
    let mut required_size = (0, u64::MAX);
    let mut except_size = None;
    for c in &rule.predicates {
        // The two endpoints describe one inclusive range. Negating each
        // endpoint separately would exclude every size for a bounded range.
        let exception = c.name.strip_prefix("ExceptIf");
        let name = exception.unwrap_or(&c.name);
        if rule.kind == InboxRule
            && matches!(name, "WithinSizeRangeMinimum" | "WithinSizeRangeMaximum")
        {
            let range = if exception.is_some() {
                except_size.get_or_insert((0, u64::MAX))
            } else {
                &mut required_size
            };
            let bound = c.value.as_u64().ok_or(Error::InvalidRule)?;
            if name == "WithinSizeRangeMinimum" {
                range.0 = bound;
            } else {
                range.1 = bound;
            }
            if range.0 > range.1 {
                return Err(Error::InvalidRule);
            }
            continue;
        }
        // A header name qualifies the corresponding word test, never an
        // independent match (especially under ExceptIf).
        if rule.kind == TransportRule {
            match c.name.as_str() {
                "HeaderContainsMessageHeader" => {
                    parameter(&rule.predicates, "HeaderContainsWords")?;
                    continue;
                }
                "ExceptIfHeaderContainsMessageHeader" => {
                    parameter(&rule.predicates, "ExceptIfHeaderContainsWords")?;
                    continue;
                }
                _ => {}
            }
        }
        let hit = predicate(rule, c, message, headers, budget)?;
        if exception.is_some() {
            excepted |= hit;
        } else {
            matched &= hit;
        }
    }
    matched &= (required_size.0..=required_size.1).contains(&message.size_bytes);
    excepted |= except_size.is_some_and(|(min, max)| (min..=max).contains(&message.size_bytes));
    Ok(if !matched {
        Outcome::Unmatched
    } else if excepted {
        Outcome::Excepted
    } else if rule.stop_processing_rules {
        Outcome::Stopped
    } else {
        Outcome::Applied
    })
}

fn apply<'a>(
    rule: &'a ExchangeRule,
    delivery: &Delivery<'a>,
    policy: &HeaderPolicy,
    result: &mut Evaluation<'a>,
) -> Result<bool, Error> {
    let mut terminal = false;
    let mut edits = Vec::new();
    for c in &rule.actions {
        let value = &c.value;
        match (rule.kind, c.name.as_str()) {
            (TransportRule, "SetHeaderName") => edits.push(HeaderAction::SetHeader {
                name: single(value)?,
                value: single(parameter(&rule.actions, "SetHeaderValue")?)?,
            }),
            (TransportRule, "SetHeaderValue") => {
                parameter(&rule.actions, "SetHeaderName")?;
            }
            (TransportRule, "RemoveHeader") => edits.push(HeaderAction::RemoveHeader {
                name: single(value)?,
            }),
            (InboxRule, "MoveToFolder") => {
                let folder = single(value)?;
                if !resolved_folder(folder) {
                    return Err(Error::InvalidRule);
                }
                result.effects.push(Effect::MoveToFolder(folder));
            }
            (InboxRule, "ApplyCategory") => {
                result
                    .effects
                    .extend(texts(value)?.into_iter().map(Effect::ApplyCategory));
            }
            (InboxRule, "MarkAsRead") if value.as_bool() == Some(true) => {
                result.effects.push(Effect::MarkAsRead)
            }
            (_, "DeleteMessage") if value.as_bool() == Some(true) => {
                result.effects.push(Effect::DeleteMessage);
                terminal |= rule.kind == TransportRule;
            }
            (TransportRule, "RedirectMessageTo" | "BlindCopyTo")
            | (InboxRule, "ForwardTo" | "RedirectTo") => {
                for target in texts(value)? {
                    let next = delivery.next(target)?;
                    result.effects.push(match c.name.as_str() {
                        "BlindCopyTo" => Effect::BlindCopy(next),
                        "ForwardTo" => Effect::Forward(next),
                        _ => {
                            terminal = true;
                            Effect::Redirect(next)
                        }
                    });
                }
            }
            _ => return Err(Error::UnsupportedAction),
        }
    }
    if !edits.is_empty() {
        policy
            .apply(&mut result.headers, &edits)
            .map_err(Error::Header)?;
        if result.headers.len() > MAX_HEADERS {
            return Err(Error::Limit);
        }
    }
    Ok(terminal)
}

/// Return a complete plan or a content-free error. No caller-visible mutation
/// occurs on failure. Later rules observe earlier header edits. The original
/// message size, envelope and trusted classification remain fixed for this hop.
pub fn evaluate<'a>(
    rules: &'a [ExchangeRule],
    message: &Message<'a>,
    policy: &HeaderPolicy,
) -> Result<Evaluation<'a>, Error> {
    let mut result = Evaluation {
        headers: initial_headers(message, policy)?,
        effects: Vec::new(),
        audit: Vec::new(),
    };
    let mut budget = MAX_SCAN_BYTES;
    let mut stopped = None;
    for rule in ordered(rules)? {
        if stopped == Some(rule.kind) {
            continue;
        }
        let mut outcome = if !rule.enabled {
            Outcome::Disabled
        } else if rule.client_only == Some(true) {
            Outcome::ClientOnly
        } else {
            decision(rule, message, &result.headers, &mut budget)?
        };
        if matches!(outcome, Outcome::Applied | Outcome::Stopped)
            && apply(rule, &message.delivery, policy, &mut result)?
        {
            outcome = Outcome::Terminated;
        }
        result.audit.push(Trace {
            kind: rule.kind,
            priority: rule.priority,
            outcome,
        });
        match outcome {
            Outcome::Stopped => stopped = Some(rule.kind),
            Outcome::Terminated => break,
            _ => {}
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use Outcome::*;

    fn rule(kind: RuleKind, priority: i32, predicates: Value, actions: Value) -> ExchangeRule {
        serde_json::from_value(json!({
            "Name": "private rule", "Kind": kind, "Priority": priority, "Enabled": true,
            "Mode": (kind == TransportRule).then_some("Enforce"),
            "ClientOnly": false, "StopProcessingRules": true, "Predicates": predicates, "Actions": actions,
        }))
        .unwrap()
    }

    fn message<'a>(headers: &'a [(String, String)]) -> Message<'a> {
        Message {
            delivery: Delivery {
                recipient: "hidden@example.test",
                previous: Vec::new(),
            },
            headers,
            to_cc: &["team@example.test"],
            sender: Some("sender@example.test"),
            size_bytes: 1024,
            sensitivity_label: Some("private-label"),
        }
    }

    fn run<'a>(rules: &'a [ExchangeRule], mail: &Message<'a>) -> Result<Evaluation<'a>, Error> {
        evaluate(rules, mail, &HeaderPolicy::default())
    }

    #[test]
    fn sorted_tiers_see_edits_and_stop_independently_without_leaking_content() {
        let headers = [
            ("sUBJect".into(), "Private project".into()),
            ("X-Route".into(), "unrelated".into()),
            ("x-ROUTE".into(), "Private queue".into()),
        ];
        let mut tag = rule(
            TransportRule,
            4,
            json!([
                {"Name":"HeaderContainsMessageHeader","Value":"X-Route"},
                {"Name":"HeaderContainsWords","Value":["other","QUEUE"]},
                {"Name":"SubjectContainsWords","Value":"project"},
                {"Name":"AnyOfToCcHeader","Value":"TEAM@example.test"},
                {"Name":"SentTo","Value":"HIDDEN@example.test"},
                {"Name":"RecipientDomainIs","Value":"example.test"},
                {"Name":"MessageSizeOver","Value":1024},
                {"Name":"SensitivityLabelIs","Value":"PRIVATE-LABEL"}
            ]),
            json!([
                {"Name":"SetHeaderName","Value":"X-Reviewed"},
                {"Name":"SetHeaderValue","Value":"private approval"}
            ]),
        );
        tag.stop_processing_rules = false;
        let stop = rule(
            TransportRule,
            8,
            json!([
                {"Name":"HeaderContainsWords","Value":"approval"},
                {"Name":"HeaderContainsMessageHeader","Value":"x-reviewed"}
            ]),
            json!([]),
        );
        let file = rule(
            InboxRule,
            0,
            json!([
                {"Name":"WithinSizeRangeMinimum","Value":1024},
                {"Name":"WithinSizeRangeMaximum","Value":1024},
                {"Name":"ExceptIfSubjectContainsWords","Value":"other"}
            ]),
            json!([
                {"Name":"MoveToFolder","Value":"private folder"},
                {"Name":"MarkAsRead","Value":true}
            ]),
        );
        let rules = [
            rule(
                InboxRule,
                4,
                json!([]),
                json!([{"Name":"DeleteMessage","Value":true}]),
            ),
            stop,
            file,
            rule(
                TransportRule,
                9,
                json!([]),
                json!([{"Name":"DeleteMessage","Value":true}]),
            ),
            tag,
        ];
        let plan = run(&rules, &message(&headers)).unwrap();
        assert_eq!(
            plan.audit
                .iter()
                .map(|t| (t.kind, t.priority, t.outcome))
                .collect::<Vec<_>>(),
            [
                (TransportRule, 4, Applied),
                (TransportRule, 8, Stopped),
                (InboxRule, 0, Stopped)
            ]
        );
        assert!(plan.effects == [Effect::MoveToFolder("private folder"), Effect::MarkAsRead]);
        assert_eq!(
            plan.headers.last(),
            Some(&("X-Reviewed".into(), "private approval".into()))
        );
        assert_eq!(headers.len(), 3);
        let trace = format!("{:?}", plan.audit).to_ascii_lowercase();
        for secret in [
            "private",
            "example.test",
            "project",
            "x-route",
            "queue",
            "folder",
            "approval",
        ] {
            assert!(!trace.contains(secret));
        }
    }

    #[test]
    fn unclassified_rules_cannot_run_on_the_server() {
        for kind in [InboxRule, TransportRule] {
            let mut unknown = rule(kind, 1, json!([]), json!([]));
            unknown.client_only = None;
            assert_eq!(
                run(&[unknown], &message(&[])).err(),
                Some(Error::InvalidRule)
            );
        }
    }

    #[test]
    fn client_only_stop_is_visible_but_cannot_act_or_block_server_rules() {
        let mut local = rule(
            InboxRule,
            1,
            json!([]),
            json!([{"Name":"MarkAsRead","Value":true}]),
        );
        local.client_only = Some(true);
        let rules = [local, rule(InboxRule, 2, json!([]), json!([]))];
        let result = run(&rules, &message(&[])).unwrap();
        assert!(result.effects.is_empty());
        assert_eq!(
            result.audit.iter().map(|t| t.outcome).collect::<Vec<_>>(),
            [ClientOnly, Stopped]
        );
    }

    #[test]
    fn disabled_miss_and_any_exception_never_stop_or_act() {
        let headers = [("X-Flag".into(), "hold".into())];
        let mut disabled = rule(TransportRule, 0, json!([]), json!([]));
        disabled.enabled = false;
        let rules = [
            disabled,
            rule(
                TransportRule,
                1,
                json!([
                    {"Name":"SentTo","Value":"team@example.test"},
                    {"Name":"MessageSizeOver","Value":1}
                ]),
                json!([]),
            ),
            rule(
                TransportRule,
                2,
                json!([
                    {"Name":"ExceptIfSentTo","Value":"other@example.test"},
                    {"Name":"ExceptIfHeaderContainsMessageHeader","Value":"X-Flag"},
                    {"Name":"ExceptIfHeaderContainsWords","Value":["no","HOLd"]}
                ]),
                json!([{"Name":"DeleteMessage","Value":true}]),
            ),
            rule(
                TransportRule,
                3,
                json!([
                    {"Name":"ExceptIfSensitivityLabelIs","Value":"private-label"}
                ]),
                json!([]),
            ),
            rule(TransportRule, 4, json!([]), json!([])),
        ];
        let result = run(&rules, &message(&headers)).unwrap();
        assert!(result.effects.is_empty());
        assert_eq!(
            result.audit.iter().map(|t| t.outcome).collect::<Vec<_>>(),
            [Disabled, Unmatched, Excepted, Excepted, Stopped]
        );
    }

    #[test]
    fn except_if_negates_the_whole_size_range() {
        let rules = [rule(
            InboxRule,
            0,
            json!([
                {"Name":"ExceptIfWithinSizeRangeMaximum","Value":20},
                {"Name":"ExceptIfWithinSizeRangeMinimum","Value":10}
            ]),
            json!([]),
        )];
        for (size_bytes, expected) in [(9, Stopped), (10, Excepted), (20, Excepted), (21, Stopped)]
        {
            let mail = Message {
                size_bytes,
                ..message(&[])
            };
            assert_eq!(run(&rules, &mail).unwrap().audit[0].outcome, expected);
        }
        let inverted = rule(
            InboxRule,
            0,
            json!([
                {"Name":"WithinSizeRangeMinimum","Value":21},
                {"Name":"WithinSizeRangeMaximum","Value":20}
            ]),
            json!([]),
        );
        assert_eq!(
            run(&[inverted], &message(&[])).err(),
            Some(Error::InvalidRule)
        );
    }

    #[test]
    fn redirect_then_forward_detects_cycles_across_evaluations() {
        let rules = [
            rule(
                TransportRule,
                1,
                json!([]),
                json!([{"Name":"RedirectMessageTo","Value":"other@example.test"}]),
            ),
            rule(
                InboxRule,
                0,
                json!([]),
                json!([{"Name":"DeleteMessage","Value":true}]),
            ),
        ];
        let result = run(&rules, &message(&[])).unwrap();
        assert_eq!(result.audit.len(), 1);
        assert_eq!(result.audit[0].outcome, Terminated);
        let [Effect::Redirect(next)] = result.effects.as_slice() else {
            panic!("expected redirect")
        };
        assert_eq!(next.previous, ["hidden@example.test"]);
        let routed = Message {
            delivery: next.clone(),
            ..message(&[])
        };
        for name in ["ForwardTo", "RedirectTo"] {
            let back = rule(
                InboxRule,
                1,
                json!([]),
                json!([{"Name":name,"Value":"HIDDEN@example.test"}]),
            );
            assert_eq!(run(&[back], &routed).err(), Some(Error::DeliveryLoop));
        }
        assert_eq!(run(&rules, &routed).err(), Some(Error::DeliveryLoop));
    }

    #[test]
    fn forwarding_forks_independent_paths_and_preserves_local_processing() {
        let mut forward = rule(
            InboxRule,
            0,
            json!([]),
            json!([
                {"Name":"ForwardTo","Value":["one@example.test","two@example.test"]}
            ]),
        );
        forward.stop_processing_rules = false;
        let rules = [
            forward,
            rule(
                InboxRule,
                1,
                json!([]),
                json!([{"Name":"MarkAsRead","Value":true}]),
            ),
        ];
        let plan = run(&rules, &message(&[])).unwrap();
        let [Effect::Forward(one), Effect::Forward(two), Effect::MarkAsRead] =
            plan.effects.as_slice()
        else {
            panic!("expected two forwards followed by local filing");
        };
        assert_eq!(
            [one.recipient, two.recipient],
            ["one@example.test", "two@example.test"]
        );
        assert_eq!(one.previous, ["hidden@example.test"]);
        assert_eq!(two.previous, one.previous);
    }

    #[test]
    fn last_hop_can_deliver_but_cannot_fork_again() {
        let path: Vec<_> = (0..MAX_HOPS)
            .map(|i| format!("hop{i}@example.test"))
            .collect();
        let mut mail = message(&[]);
        mail.delivery.previous = path.iter().map(String::as_str).collect();
        let rules = [rule(
            TransportRule,
            0,
            json!([]),
            json!([{"Name":"BlindCopyTo","Value":"copy@example.test"}]),
        )];
        assert!(run(&[], &mail).is_ok());
        assert_eq!(run(&rules, &mail).err(), Some(Error::HopLimit));
        mail.delivery.previous.push("extra@example.test");
        assert_eq!(run(&[], &mail).err(), Some(Error::HopLimit));
        mail.delivery.previous = vec!["a@example.test", "A@example.test"];
        assert_eq!(run(&[], &mail).err(), Some(Error::DeliveryLoop));
    }

    #[test]
    fn literal_search_and_unsupported_patterns_fail_safely() {
        let literal = [rule(
            InboxRule,
            0,
            json!([{"Name":"SubjectContainsWords","Value":"(a+)+$"}]),
            json!([]),
        )];
        for (subject, expected) in [
            ("a".repeat(980), Unmatched),
            ("test (A+)+$".into(), Stopped),
        ] {
            let headers = [("Subject".into(), subject)];
            assert_eq!(
                run(&literal, &message(&headers)).unwrap().audit[0].outcome,
                expected
            );
        }
        for name in [
            "SubjectMatchesPatterns",
            "ExceptIfSubjectMatchesPatterns",
            "ExceptIfUnknown",
        ] {
            let rule = rule(
                TransportRule,
                0,
                json!([{"Name":name,"Value":"(a+)+$"}]),
                json!([]),
            );
            assert_eq!(
                run(&[rule], &message(&[])).err(),
                Some(Error::UnsupportedPredicate)
            );
        }
    }

    #[test]
    fn multiline_exceptions_cannot_turn_delete_into_an_unconditional_action() {
        let headers = [("Subject".into(), "urgent mail".into())];
        for kind in [InboxRule, TransportRule] {
            for term in ["urgent\u{2028}mail", "urgent\u{2029}mail"] {
                let invalid = rule(
                    kind,
                    0,
                    json!([{"Name":"ExceptIfSubjectContainsWords","Value":term}]),
                    json!([{"Name":"DeleteMessage","Value":true}]),
                );
                assert_eq!(
                    run(&[invalid], &message(&headers)).err(),
                    Some(Error::InvalidRule)
                );
            }
        }
    }

    #[test]
    fn ambiguous_archive_destination_rejects_the_whole_plan() {
        let invalid = rule(
            InboxRule,
            0,
            json!([]),
            json!([
                {"Name":"MarkAsRead","Value":true},
                {"Name":"MoveToFolder","Value":" Archive "}
            ]),
        );
        assert_eq!(
            run(&[invalid], &message(&[])).err(),
            Some(Error::InvalidRule)
        );
    }

    #[test]
    fn malformed_or_ambiguous_input_never_returns_a_partial_plan() {
        let mail = message(&[]);
        let stop = || rule(TransportRule, 0, json!([]), json!([]));
        assert_eq!(
            run(&[stop(), stop()], &mail).err(),
            Some(Error::DuplicatePriority)
        );
        let mut audit_only = stop();
        audit_only.mode = Some("Audit".into());
        assert_eq!(run(&[audit_only], &mail).err(), Some(Error::InvalidRule));
        for predicates in [
            json!([{"Name":"ExceptIfHeaderContainsWords","Value":"x"}]),
            json!([{"Name":"ExceptIfHeaderContainsMessageHeader","Value":"X-Test"}]),
            json!([{"Name":"ExceptIfMessageSizeOver","Value":-1}]),
            json!([{"Name":"ExceptIfSentTo","Value":["hidden@example.test","bad"]}]),
            json!([{"Name":"SubjectContainsWords","Value":[]}]),
            json!([{"Name":"SubjectContainsWords","Value":"x".repeat(MAX_OPERAND+1)}]),
        ] {
            let invalid = rule(TransportRule, 0, predicates, json!([]));
            assert_eq!(run(&[invalid], &mail).err(), Some(Error::InvalidRule));
        }
        let fields = [
            ("Subject".into(), "one".into()),
            ("subject".into(), "two".into()),
        ];
        assert_eq!(
            run(&[], &message(&fields)).err(),
            Some(Error::InvalidMessage)
        );
    }

    #[test]
    fn protected_header_failure_discards_prior_edits() {
        let headers = [("X-Test".into(), "original".into())];
        let mut first = rule(
            TransportRule,
            0,
            json!([]),
            json!([{"Name":"RemoveHeader","Value":"X-Test"}]),
        );
        first.stop_processing_rules = false;
        let second = rule(
            TransportRule,
            1,
            json!([]),
            json!([{"Name":"RemoveHeader","Value":"X-Protected"}]),
        );
        let mut policy = HeaderPolicy::default();
        policy.protect("x-protected").unwrap();
        assert_eq!(
            evaluate(&[first, second], &message(&headers), &policy).err(),
            Some(Error::Header(ActionError::ProtectedHeader))
        );
        assert_eq!(headers[0].1, "original");
    }

    #[test]
    fn both_input_and_total_search_work_are_bounded() {
        let headers = vec![("X".into(), "a".repeat(990)); MAX_HEADERS];
        let rules: Vec<_> = (0..5)
            .map(|priority| {
                rule(
                    InboxRule,
                    priority,
                    json!([{"Name":"HeaderContainsWords","Value":vec!["missing"; MAX_ENTRIES]}]),
                    json!([]),
                )
            })
            .collect();
        assert_eq!(run(&rules, &message(&headers)).err(), Some(Error::Limit));
        let too_many = vec![("X".into(), "a".into()); MAX_HEADERS + 1];
        assert_eq!(run(&[], &message(&too_many)).err(), Some(Error::Limit));
    }
}
