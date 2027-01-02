//! Offline planning for one mailbox's InboxRules and its organization's TransportRules.
//! The input is a normalized inventory, not a PowerShell object dump. Supply every
//! active clause in source order, including unknown names and ExceptIf predicates.
//! Resolve directory identities to SMTP addresses and folders to Setjoin names first.
//! Text searches target Setjoin's case-insensitive substring and plain-text fields.
//! Review transport behavior on both delivery and submission before any cutover.
//! Inbound redirects, blind copies and transport stops require manual remediation.
//! Never apply a subset of a plan with remediation, especially across a stop rule.

use crate::input;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use setjoin_edge_contract::generated::{
    AdminRuleInput, RuleAction, RuleConditionGroup, RuleConditionLeaf, RuleConditionNode as Node,
    RuleConditionOperator as Operator, RuleConditionProgram, RuleConditionValue, RuleInput, RunOn,
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum RuleKind {
    InboxRule,
    TransportRule,
}

/// Use the Exchange parameter name and its operand (true for a switch).
/// Lists retain order. Unknown names and malformed operands survive decoding.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Clause {
    pub name: String,
    // Keep even an unfamiliar parameterless action in the report.
    #[serde(default)]
    pub value: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct ExchangeRule {
    pub kind: RuleKind,
    pub name: String,
    pub priority: i32,
    /// For transport rules, derive this from State independently of Mode.
    pub enabled: bool,
    /// Carry Outlook Rules.Item(...).IsLocalRule through normalized inventories.
    #[serde(alias = "IsLocalRule")]
    pub client_only: Option<bool>,
    /// Required for transport. Audit modes must never become enforcing rules.
    pub mode: Option<String>,
    pub stop_processing_rules: bool,
    pub predicates: Vec<Clause>,
    pub actions: Vec<Clause>,
}

#[derive(Debug, PartialEq, Serialize)]
pub enum TranslatedRule {
    Personal(RuleInput),
    Transport(AdminRuleInput),
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub enum Source {
    Rule,
    Predicate(usize),
    Action(usize),
}

/// Clause positions are zero-based. Do not copy potentially sensitive operands
/// into the remediation list.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Remediation {
    pub source: Source,
    pub name: String,
    pub reason: &'static str,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleReport {
    pub source_index: usize,
    pub kind: RuleKind,
    pub name: String,
    pub priority: i32,
    pub enabled: bool,
    pub stop_processing_rules: bool,
    pub translated: Option<TranslatedRule>,
    pub remediation: Vec<Remediation>,
}

/// Return one entry per input, including disabled and blocked rules, in Setjoin
/// execution order. Equal priorities retain inventory order within each tier.
/// A blocked stop withholds every later draft, even across the transport/inbox boundary.
#[must_use]
pub fn translate_rules(rules: &[ExchangeRule]) -> Vec<RuleReport> {
    let mut ordered: Vec<_> = rules.iter().enumerate().collect();
    ordered.sort_by_key(|(_, r)| (r.kind == RuleKind::InboxRule, r.priority));
    let mut plan = Vec::with_capacity(ordered.len());
    let mut blocked_stop = false;
    for (i, rule) in ordered {
        let report = translate(i, rule, blocked_stop);
        if rule.stop_processing_rules && report.translated.is_none() {
            blocked_stop = true;
        }
        plan.push(report);
    }
    plan
}

fn translate(source_index: usize, rule: &ExchangeRule, blocked_stop: bool) -> RuleReport {
    let personal = rule.kind == RuleKind::InboxRule;
    let mut remediation = Vec::new();
    let mut report = |source, name: &str, reason| {
        remediation.push(Remediation {
            source,
            name: name.into(),
            reason,
        });
    };
    if let Err(reason) = input::validate_name(Some(&rule.name), personal) {
        report(Source::Rule, "Name", reason);
    } else if !single_line(&rule.name) || rule.name.trim().is_empty() {
        report(Source::Rule, "Name", "provide a nonblank single-line name");
    }
    if !(0..=100).contains(&rule.priority) {
        report(
            Source::Rule,
            "Priority",
            "reorder within Setjoin's 0..=100 priority range",
        );
    }
    if !matches!(
        (rule.kind, rule.mode.as_deref()),
        (RuleKind::InboxRule, None) | (RuleKind::TransportRule, Some("Enforce"))
    ) {
        report(
            Source::Rule,
            "Mode",
            "specify Enforce for transport rules and omit Mode for inbox rules",
        );
    }
    match rule.client_only {
        Some(false) => {}
        Some(true) => report(
            Source::Rule,
            "ClientOnly",
            "requires Outlook on the client, review the entire rule before server migration",
        ),
        None => report(
            Source::Rule,
            "ClientOnly",
            "verify whether the rule requires Outlook before server migration",
        ),
    }
    if !personal && rule.stop_processing_rules {
        report(
            Source::Rule,
            "StopProcessingRules",
            "review transport stop scope because Setjoin would also stop mailbox inbox rules",
        );
    }

    let mut nodes = Vec::new();
    let mut predicates = std::collections::BTreeSet::new();
    for (i, clause) in rule.predicates.iter().enumerate() {
        match predicate(clause, rule.kind) {
            Ok(node) if predicates.insert(&clause.name) => nodes.push(node),
            Ok(_) => report(
                Source::Predicate(i),
                &clause.name,
                "resolve repeated Exchange predicate parameters before migration",
            ),
            Err(reason) => report(Source::Predicate(i), &clause.name, reason),
        }
    }
    let conditions = RuleConditionProgram::RuleConditionNodeArray(nodes);
    let mut actions = Vec::new();
    let mut action_names = std::collections::BTreeSet::new();
    for (i, clause) in rule.actions.iter().enumerate() {
        if action_names.contains(&clause.name) {
            report(
                Source::Action(i),
                &clause.name,
                "resolve repeated Exchange action parameters before migration",
            );
        } else if let Err(reason) = append_action(&mut actions, clause, rule.kind) {
            report(Source::Action(i), &clause.name, reason);
        } else {
            action_names.insert(&clause.name);
        }
    }
    if rule.actions.is_empty() && !rule.stop_processing_rules {
        report(
            Source::Rule,
            "Actions",
            "provide an action or an explicit stop",
        );
    }
    if let Err(reason) = validate_program(&conditions, &actions, personal) {
        report(Source::Rule, "Program", reason);
    }
    if blocked_stop {
        report(
            Source::Rule,
            "EarlierStopProcessingRules",
            "resolve the earlier blocked stop rule before migrating this rule",
        );
    }

    // Never emit a partial program. In particular, dropping a predicate or
    // exception could turn a restricted transport rule into a global one.
    let translated = remediation.is_empty().then(|| {
        let draft = RuleInput {
            name: rule.name.clone(),
            priority: Some(rule.priority),
            enabled: Some(rule.enabled),
            run_on: Some(RunOn::Server),
            stop_processing: Some(rule.stop_processing_rules),
            conditions,
            actions,
        };
        if personal {
            TranslatedRule::Personal(draft)
        } else {
            TranslatedRule::Transport(AdminRuleInput {
                name: draft.name,
                priority: draft.priority,
                enabled: draft.enabled,
                run_on: draft.run_on,
                stop_processing: Some(false),
                conditions: draft.conditions,
                actions: draft.actions,
                mailbox_id: None,
                is_transport_rule: Some(true),
            })
        }
    });
    RuleReport {
        source_index,
        kind: rule.kind,
        name: rule.name.clone(),
        priority: rule.priority,
        enabled: rule.enabled,
        stop_processing_rules: rule.stop_processing_rules,
        translated,
        remediation,
    }
}

fn validate_program(
    conditions: &RuleConditionProgram,
    actions: &[RuleAction],
    personal: bool,
) -> Result<(), &'static str> {
    input::validate_programs(Some(conditions), Some(actions), personal)?;
    if personal {
        let conditions = serde_json::to_vec(conditions).map_err(|_| "cannot encode conditions")?;
        let actions = serde_json::to_vec(actions).map_err(|_| "cannot encode actions")?;
        input::validate_personal_program_size(conditions.len(), actions.len())?;
    }
    Ok(())
}

// HeaderPolicy rejects Unicode line and paragraph separators even though
// char::is_control does not. An exception containing either could never fire.
pub(super) fn single_line(text: &str) -> bool {
    !text.chars().any(char::is_control) && !text.contains(['\u{2028}', '\u{2029}'])
}

pub(super) fn resolved_folder(folder: &str) -> bool {
    // Only an exact Archive name denotes the special archive action.
    let trimmed = folder.trim();
    !folder.contains(['\\', '/']) && (trimmed == folder || !trimmed.eq_ignore_ascii_case("archive"))
}

fn strings(value: &Value) -> Result<Vec<&str>, &'static str> {
    let values = match value {
        Value::Array(items) if items.is_empty() => return Err("supply at least one value"),
        Value::Array(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    values
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
                .ok_or("supply nonblank text without NUL")
        })
        .collect()
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn address(value: &str) -> Result<(), &'static str> {
    // Conservative unquoted subset of rule_forwarding_address_valid.
    let invalid = "resolve each recipient or sender to a single SMTP address";
    let (local, domain) = value.split_once('@').ok_or(invalid)?;
    if value.len() > 254
        || local.len() > 64
        || !local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        || !valid_domain(domain)
    {
        return Err(invalid);
    }
    Ok(())
}

fn predicate(clause: &Clause, kind: RuleKind) -> Result<Node, &'static str> {
    use RuleKind::{InboxRule, TransportRule};

    let exception = clause.name.strip_prefix("ExceptIf");
    let name = exception.unwrap_or(&clause.name);
    let mut nodes = Vec::new();
    if kind == InboxRule && name == "HasAttachment" {
        if clause.value != true {
            return Err("supply true for an active attachment switch");
        }
        nodes.push(Node::RuleConditionLeaf(RuleConditionLeaf {
            field: "has_attachments".into(),
            op: "is_true".into(),
            value: None,
        }));
    } else {
        let (fields, op): (&[&str], _) = match (kind, name) {
            (_, "From") => (&["from_addr"], "equals"),
            (_, "SubjectContainsWords") => (&["subject"], "contains"),
            (InboxRule, "BodyContainsWords") => (&["body"], "contains"),
            (_, "SubjectOrBodyContainsWords") => (&["subject", "body"], "contains"),
            (_, "FromAddressContainsWords") => (&["from_addr"], "contains"),
            (TransportRule, "SenderDomainIs") => (&["sender_domain"], "equals"),
            (TransportRule, "AnyOfToCcHeader") => (&["to_or_cc"], "equals"),
            _ => return Err("unsupported predicate or exception for this rule kind"),
        };
        for value in strings(&clause.value)? {
            if matches!(name, "From" | "AnyOfToCcHeader") {
                address(value)?;
            } else if name == "SenderDomainIs" && !valid_domain(value) {
                return Err("provide an exact sender domain without wildcards");
            } else if (fields.contains(&"subject") || fields.contains(&"from_addr"))
                && !single_line(value)
            {
                return Err("supply single-line subject and sender search terms");
            }
            // eval_condition implements contains with LIKE, including its escape character.
            let literal = if op == "contains" {
                value
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            } else {
                value.to_owned()
            };
            for field in fields {
                nodes.push(Node::RuleConditionLeaf(RuleConditionLeaf {
                    field: (*field).into(),
                    op: op.into(),
                    value: Some(RuleConditionValue::String(literal.clone())),
                }));
            }
        }
    }
    // A flat program ANDs clauses. Values within a clause are alternatives.
    // Setjoin NOT matches when none of its children match.
    if exception.is_none() && nodes.len() == 1 {
        return nodes.pop().ok_or("missing predicate");
    }
    Ok(Node::RuleConditionGroup(RuleConditionGroup {
        operator: Some(if exception.is_some() {
            Operator::Not
        } else {
            Operator::Or
        }),
        conditions: nodes,
    }))
}

fn action(kind: &str, param: Option<(&str, &str)>) -> RuleAction {
    RuleAction {
        r#type: kind.into(),
        params: param.map(|(key, value)| [(key.into(), value.into())].into()),
    }
}

fn destinations(value: &Value) -> Result<Vec<&str>, &'static str> {
    let names = strings(value)?;
    if names.iter().any(|name| !single_line(name)) {
        return Err("supply single-line folder and category names");
    }
    Ok(names)
}

fn append_action(
    actions: &mut Vec<RuleAction>,
    clause: &Clause,
    kind: RuleKind,
) -> Result<(), &'static str> {
    use RuleKind::{InboxRule, TransportRule};

    match (kind, clause.name.as_str()) {
        (InboxRule, "MarkAsRead" | "DeleteMessage") => {
            if clause.value != true {
                return Err("supply true for an active action switch");
            }
            actions.push(action(
                if clause.name == "MarkAsRead" {
                    "mark_read"
                } else {
                    "delete"
                },
                None,
            ));
        }
        (InboxRule, "MoveToFolder") => {
            let values = destinations(&clause.value)?;
            let [folder] = values.as_slice() else {
                return Err("resolve to one destination folder");
            };
            if !resolved_folder(folder) {
                return Err("resolve the Exchange folder path to a Setjoin folder name");
            }
            actions.push(if folder.eq_ignore_ascii_case("archive") {
                action("archive", None)
            } else {
                action("move_to", Some(("folder", folder)))
            });
        }
        (InboxRule, "ApplyCategory") => {
            for category in destinations(&clause.value)? {
                actions.push(action("categorize", Some(("category", category))));
            }
        }
        (TransportRule, "RedirectMessageTo") => {
            return Err(
                "inbound redirect only rewrites stored recipients without diverting delivery",
            )
        }
        (TransportRule, "BlindCopyTo") => {
            return Err("inbound Bcc exposes recipients via JMAP without delivering a copy")
        }
        (InboxRule, "ForwardTo" | "ForwardAsAttachmentTo" | "RedirectTo") => {
            return Err("personal rules cannot send mail, review with a mail administrator")
        }
        (TransportRule, "DeleteMessage") => {
            return Err("review transport deletion policy before enabling silent discard")
        }
        _ => return Err("unsupported action for this rule kind"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use RuleKind::{InboxRule, TransportRule};

    fn rule(kind: RuleKind, priority: i32) -> ExchangeRule {
        ExchangeRule {
            kind,
            name: "Example".into(),
            priority,
            enabled: true,
            client_only: Some(false),
            mode: (kind == TransportRule).then(|| "Enforce".into()),
            stop_processing_rules: true,
            predicates: vec![],
            actions: vec![],
        }
    }

    fn clause(name: &str, value: Value) -> Clause {
        Clause {
            name: name.into(),
            value,
        }
    }

    #[test]
    fn legacy_inventory_without_client_only_classification_requires_review() {
        let legacy = serde_json::from_value(json!({
            "Kind":"InboxRule", "Name":"legacy", "Priority":1, "Enabled":true,
            "StopProcessingRules":false, "Predicates":[],
            "Actions":[{"Name":"MarkAsRead","Value":true}]
        }))
        .unwrap();
        let plan = translate_rules(&[legacy]);
        assert!(plan[0].translated.is_none());
        assert_eq!(plan[0].remediation.len(), 1);
        assert_eq!(plan[0].remediation[0].source, Source::Rule);
        assert_eq!(plan[0].remediation[0].name, "ClientOnly");
    }

    #[test]
    fn client_only_stop_withholds_even_server_compatible_actions_and_followups() {
        for marker in ["ClientOnly", "IsLocalRule"] {
            let local = serde_json::from_value(json!({
                "Kind":"InboxRule", "Name":"local", "Priority":1, "Enabled":true,
                (marker):true, "StopProcessingRules":true, "Predicates":[],
                "Actions":[{"Name":"MarkAsRead","Value":true}]
            }))
            .unwrap();
            let plan = translate_rules(&[rule(InboxRule, 2), local]);
            assert_eq!(plan[0].source_index, 1);
            assert_eq!(plan[0].remediation[0].name, "ClientOnly");
            assert_eq!(plan[1].remediation[0].name, "EarlierStopProcessingRules");
            assert!(plan.iter().all(|r| r.translated.is_none()));
        }
    }

    #[test]
    fn stable_delivery_order_includes_disabled_and_stop_only_rules() {
        let mut disabled = rule(InboxRule, 1);
        disabled.enabled = false;
        let non_stopping = |priority| ExchangeRule {
            stop_processing_rules: false,
            actions: vec![clause("BlindCopyTo", json!("audit@example.test"))],
            ..rule(TransportRule, priority)
        };
        let rules = [
            rule(InboxRule, 9),
            non_stopping(100),
            disabled,
            non_stopping(0),
            rule(InboxRule, 1),
        ];
        let plan = translate_rules(&rules);
        assert_eq!(plan, translate_rules(&rules));
        assert_eq!(
            plan.iter().map(|r| r.source_index).collect::<Vec<_>>(),
            [3, 1, 2, 4, 0]
        );
        assert!(plan[..2]
            .iter()
            .all(|r| r.remediation.len() == 1 && r.translated.is_none()));
        assert!(plan[2..]
            .iter()
            .all(|r| r.remediation.is_empty() && r.translated.is_some()));
        let Some(TranslatedRule::Personal(draft)) = &plan[2].translated else {
            panic!("expected a personal rule");
        };
        assert_eq!(draft.enabled, Some(false));
        assert_eq!(draft.stop_processing, Some(true));
        assert_eq!(draft.priority, Some(1));
        assert!(draft.actions.is_empty());
        assert!(translate_rules(&[]).is_empty());
    }

    #[test]
    fn inbox_conditions_preserve_alternatives_exceptions_and_literal_substrings() {
        let source = serde_json::from_value(json!({
            "Kind":"InboxRule", "Name":"File", "Enabled":true, "Priority":3,
            "ClientOnly":false, "StopProcessingRules":false,
            "Predicates":[
                {"Name":"From","Value":["a@example.test","b@example.test"]},
                {"Name":"SubjectOrBodyContainsWords","Value":"50%_off\\sale"},
                {"Name":"HasAttachment","Value":true},
                {"Name":"ExceptIfSubjectContainsWords","Value":["urgent","today"]}
            ],
            "Actions":[
                {"Name":"MoveToFolder","Value":"Sales"},
                {"Name":"ApplyCategory","Value":["Blue","Green"]},
                {"Name":"MarkAsRead","Value":true}
            ]
        }))
        .unwrap();
        let plan = translate_rules(&[source]);
        let Some(TranslatedRule::Personal(draft)) = &plan[0].translated else {
            panic!("expected a personal rule");
        };
        assert_eq!(
            serde_json::to_value(draft).unwrap(),
            json!({
                "name":"File","enabled":true,"priority":3,"stopProcessing":false,"runOn":"server",
                "conditions":[
                    {"operator":"OR","conditions":[
                        {"field":"from_addr","op":"equals","value":"a@example.test"},
                        {"field":"from_addr","op":"equals","value":"b@example.test"}
                    ]},
                    {"operator":"OR","conditions":[
                        {"field":"subject","op":"contains","value":"50\\%\\_off\\\\sale"},
                        {"field":"body","op":"contains","value":"50\\%\\_off\\\\sale"}
                    ]},
                    {"field":"has_attachments","op":"is_true"},
                    {"operator":"NOT","conditions":[
                        {"field":"subject","op":"contains","value":"urgent"},
                        {"field":"subject","op":"contains","value":"today"}
                    ]}
                ],
                "actions":[
                    {"type":"move_to","params":{"folder":"Sales"}},
                    {"type":"categorize","params":{"category":"Blue"}},
                    {"type":"categorize","params":{"category":"Green"}},
                    {"type":"mark_read"}
                ]
            })
        );
    }

    #[test]
    fn transport_recipient_actions_require_review_without_exposing_addresses() {
        let mut source = rule(TransportRule, 0);
        source.stop_processing_rules = false;
        source.predicates = vec![
            clause("SenderDomainIs", json!("example.test")),
            clause("AnyOfToCcHeader", json!("team@example.test")),
        ];
        source.actions = vec![
            clause("RedirectMessageTo", json!("ops@example.test")),
            clause("BlindCopyTo", json!(["a@example.test", "b@example.test"])),
        ];
        let plan = translate_rules(&[source]);
        assert!(plan[0].translated.is_none());
        assert_eq!(
            plan[0]
                .remediation
                .iter()
                .map(|r| (&r.source, r.name.as_str()))
                .collect::<Vec<_>>(),
            [
                (&Source::Action(0), "RedirectMessageTo"),
                (&Source::Action(1), "BlindCopyTo"),
            ]
        );
        assert!(!serde_json::to_string(&plan)
            .unwrap()
            .contains("@example.test"));
    }

    #[test]
    fn transport_stop_alone_requires_review() {
        let plan = translate_rules(&[rule(TransportRule, 0)]);
        assert!(plan[0].translated.is_none());
        assert_eq!(plan[0].remediation.len(), 1);
        assert_eq!(plan[0].remediation[0].source, Source::Rule);
        assert_eq!(plan[0].remediation[0].name, "StopProcessingRules");
    }

    #[test]
    fn blocked_transport_stop_preserves_diagnostics_and_blocks_both_tiers() {
        let mut source = rule(TransportRule, 5);
        source.mode = Some("Audit".into());
        source.predicates = vec![
            clause("SubjectContainsWords", json!("private")),
            clause("ExceptIfFromMemberOf", json!("private")),
            clause("MessageContainsDataClassifications", json!({"private":1})),
        ];
        source.actions = vec![
            clause("RejectMessageReasonText", json!("private")),
            clause("Quarantine", json!(true)),
            clause("Quarantine", json!(true)),
        ];
        let mut later = rule(InboxRule, 0);
        later.stop_processing_rules = false;
        later.actions = vec![clause("MarkAsRead", json!(true))];
        let plan = translate_rules(&[later, rule(TransportRule, 6), source, rule(InboxRule, 1)]);
        assert_eq!(
            plan.iter().map(|r| r.source_index).collect::<Vec<_>>(),
            [2, 1, 0, 3]
        );
        let blocked = &plan[0];
        assert!(blocked.translated.is_none());
        assert!(blocked.stop_processing_rules);
        assert_eq!(
            blocked
                .remediation
                .iter()
                .map(|r| (&r.source, r.name.as_str()))
                .collect::<Vec<_>>(),
            [
                (&Source::Rule, "Mode"),
                (&Source::Rule, "StopProcessingRules"),
                (&Source::Predicate(1), "ExceptIfFromMemberOf"),
                (&Source::Predicate(2), "MessageContainsDataClassifications"),
                (&Source::Action(0), "RejectMessageReasonText"),
                (&Source::Action(1), "Quarantine"),
                (&Source::Action(2), "Quarantine"),
            ]
        );
        assert!(!serde_json::to_string(blocked).unwrap().contains("private"));
        assert_eq!(plan[1].remediation[0].name, "StopProcessingRules");
        for downstream in &plan[1..] {
            assert!(downstream.translated.is_none());
            assert!(downstream
                .remediation
                .iter()
                .any(|r| r.source == Source::Rule && r.name == "EarlierStopProcessingRules"));
        }
    }

    #[test]
    fn blocked_inbox_stop_respects_stable_order_for_equal_priorities() {
        let mut blocked = rule(InboxRule, 2);
        blocked.actions = vec![clause("ForwardTo", json!("outside@example.test"))];
        let plan = translate_rules(&[
            rule(InboxRule, 3),
            rule(InboxRule, 2),
            blocked,
            rule(InboxRule, 2),
        ]);
        assert_eq!(
            plan.iter().map(|r| r.source_index).collect::<Vec<_>>(),
            [1, 2, 3, 0]
        );
        assert!(plan[0].translated.is_some());
        assert_eq!(plan[1].remediation[0].name, "ForwardTo");
        assert!(plan[1].translated.is_none());
        for downstream in &plan[2..] {
            assert!(downstream.translated.is_none());
            assert_eq!(downstream.remediation.len(), 1);
            assert_eq!(downstream.remediation[0].name, "EarlierStopProcessingRules");
        }
    }

    #[test]
    fn multiline_names_and_subject_exceptions_withhold_stop_and_later_drafts() {
        for separator in ['\r', '\n', '\u{2028}', '\u{2029}'] {
            let text = format!("urgent{separator}mail");
            let mut named = rule(InboxRule, 1);
            named.name = text.clone();
            let mut excepted = rule(InboxRule, 1);
            excepted.predicates = vec![clause("ExceptIfSubjectContainsWords", json!(text))];
            excepted.actions = vec![clause("DeleteMessage", json!(true))];
            for (stop, source) in [(named, Source::Rule), (excepted, Source::Predicate(0))] {
                let plan = translate_rules(&[stop, rule(InboxRule, 2)]);
                assert!(plan.iter().all(|r| r.translated.is_none()));
                assert_eq!(plan[0].remediation[0].source, source);
                assert_eq!(plan[1].remediation[0].name, "EarlierStopProcessingRules");
            }
        }
    }

    #[test]
    fn malformed_header_search_terms_block_the_stop_and_later_drafts() {
        for name in [
            "ExceptIfSubjectContainsWords",
            "SubjectOrBodyContainsWords",
            "ExceptIfSubjectOrBodyContainsWords",
            "ExceptIfFromAddressContainsWords",
        ] {
            let mut stop = rule(InboxRule, 1);
            stop.predicates = vec![clause(name, json!(["keep", "urgent\r\n"]))];
            stop.actions = vec![clause("DeleteMessage", json!(true))];
            let plan = translate_rules(&[rule(InboxRule, 2), stop]);
            assert!(plan.iter().all(|r| r.translated.is_none()));
            assert_eq!(plan[0].remediation.len(), 1);
            assert_eq!(plan[0].remediation[0].source, Source::Predicate(0));
            assert_eq!(plan[0].remediation[0].name, name);
            assert_eq!(plan[1].remediation[0].name, "EarlierStopProcessingRules");
        }
    }

    #[test]
    fn repeated_sender_predicates_block_the_stop_and_later_drafts() {
        let mut stop = rule(InboxRule, 1);
        stop.predicates = vec![
            clause("From", json!("a@example.test")),
            clause("ExceptIfFrom", json!("b@example.test")),
            clause("From", json!("c@example.test")),
        ];
        let plan = translate_rules(&[rule(InboxRule, 2), stop]);
        assert!(plan.iter().all(|r| r.translated.is_none()));
        assert_eq!(plan[0].remediation.len(), 1);
        assert_eq!(plan[0].remediation[0].source, Source::Predicate(2));
        assert_eq!(plan[0].remediation[0].name, "From");
        assert_eq!(plan[1].remediation[0].name, "EarlierStopProcessingRules");
    }

    #[test]
    fn repeated_action_parameters_block_the_stop_and_later_drafts() {
        for (name, first, second) in [
            ("ApplyCategory", json!("Blue"), json!("Green")),
            ("MarkAsRead", json!(true), json!(true)),
            ("DeleteMessage", json!(true), json!(true)),
        ] {
            let mut stop = rule(InboxRule, 1);
            stop.actions = vec![clause(name, first), clause(name, second)];
            let plan = translate_rules(&[rule(InboxRule, 2), stop]);
            assert!(plan.iter().all(|r| r.translated.is_none()));
            assert_eq!(plan[0].remediation.len(), 1);
            assert_eq!(plan[0].remediation[0].source, Source::Action(1));
            assert_eq!(plan[0].remediation[0].name, name);
            assert_eq!(plan[1].remediation[0].name, "EarlierStopProcessingRules");
        }
    }

    #[test]
    fn repeated_folder_moves_block_the_whole_stop_and_later_drafts() {
        for (first, second) in [("Sales", "Archive"), ("Archive", "Sales")] {
            let mut stop = rule(InboxRule, 1);
            stop.actions = vec![
                clause("MoveToFolder", json!(first)),
                clause("MarkAsRead", json!(true)),
                clause("MoveToFolder", json!(second)),
            ];
            let plan = translate_rules(&[rule(InboxRule, 2), stop]);
            assert!(plan.iter().all(|r| r.translated.is_none()));
            assert_eq!(plan[0].remediation[0].source, Source::Action(2));
            assert_eq!(plan[0].remediation[0].name, "MoveToFolder");
            assert_eq!(plan[1].remediation[0].name, "EarlierStopProcessingRules");
        }
    }

    #[test]
    fn control_characters_in_destinations_block_the_stop_and_later_drafts() {
        for (name, value) in [
            ("MoveToFolder", json!("Archive\u{2028}")),
            ("MoveToFolder", json!("Archive\r\n")),
            ("MoveToFolder", json!("Sa\tles")),
            ("ApplyCategory", json!(["Blue", "Green\u{7f}"])),
            ("ApplyCategory", json!(["Blue", "Green\u{2029}"])),
        ] {
            let mut stop = rule(InboxRule, 1);
            stop.actions = vec![clause(name, value)];
            let plan = translate_rules(&[rule(InboxRule, 2), stop]);
            assert!(plan.iter().all(|r| r.translated.is_none()));
            assert_eq!(plan[0].remediation[0].source, Source::Action(0));
            assert_eq!(plan[0].remediation[0].name, name);
            assert_eq!(plan[1].remediation[0].name, "EarlierStopProcessingRules");
        }
    }

    #[test]
    fn padded_folder_cannot_silently_become_the_archive_action() {
        let mut stop = rule(InboxRule, 1);
        stop.actions = vec![clause("MoveToFolder", json!(" Archive "))];
        let plan = translate_rules(&[stop, rule(InboxRule, 2)]);
        assert!(plan.iter().all(|r| r.translated.is_none()));
        assert_eq!(plan[0].remediation[0].source, Source::Action(0));
        assert_eq!(plan[1].remediation[0].name, "EarlierStopProcessingRules");

        let mut exact = rule(InboxRule, 1);
        exact.actions = vec![clause("MoveToFolder", json!("Archive"))];
        let plan = translate_rules(&[exact]);
        assert!(matches!(
            &plan[0].translated,
            Some(TranslatedRule::Personal(draft)) if draft.actions == [action("archive", None)]
        ));
    }

    #[test]
    fn malformed_operands_and_personal_sends_cannot_yield_a_partial_rule() {
        let mut source = rule(InboxRule, 101);
        source.predicates = vec![
            clause("From", json!([])),
            clause("BodyContainsWords", json!(["valid", null])),
            clause("HasAttachment", json!(false)),
        ];
        source.actions = vec![
            clause("DeleteMessage", json!(true)),
            clause("ForwardTo", json!("outside@example.test")),
            clause("MoveToFolder", json!("Inbox\\Projects")),
            clause("MarkAsRead", json!("false")),
        ];
        let plan = translate_rules(&[source]);
        assert_eq!(plan[0].remediation.len(), 7);
        assert!(plan[0].translated.is_none());
    }

    #[test]
    fn every_transport_recipient_action_is_blocked_regardless_of_operands() {
        for actions in [
            vec![clause("RedirectMessageTo", json!("a@example.test"))],
            vec![clause(
                "RedirectMessageTo",
                json!(["a@example.test", "b@example.test"]),
            )],
            vec![
                clause("BlindCopyTo", json!("a@example.test")),
                clause("RedirectMessageTo", json!("b@example.test")),
            ],
            vec![clause(
                "BlindCopyTo",
                json!(["a@example.test", "unresolved"]),
            )],
        ] {
            let mut source = rule(TransportRule, 1);
            source.stop_processing_rules = false;
            let action_count = actions.len();
            source.actions = actions;
            let plan = translate_rules(&[source]);
            assert!(plan[0].translated.is_none());
            assert_eq!(plan[0].remediation.len(), action_count);
        }
    }

    #[test]
    fn transport_without_mode_or_with_unresolved_clauses_requires_review() {
        let source = serde_json::from_value(json!({
            "Kind":"TransportRule", "Name":"Block", "Enabled":false, "Priority":0,
            "ClientOnly":false, "StopProcessingRules":true,
            "Predicates":[{"Name":"SenderDomainIs","Value":"*.example.test"}],
            "Actions":[{"Name":"DeleteMessage","Value":true},{"Name":"FutureAction"}]
        }))
        .unwrap();
        let plan = translate_rules(&[source]);
        assert!(plan[0].translated.is_none());
        assert_eq!(
            plan[0]
                .remediation
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            [
                "Mode",
                "StopProcessingRules",
                "SenderDomainIs",
                "DeleteMessage",
                "FutureAction"
            ]
        );
    }

    #[test]
    fn expanded_programs_are_checked_against_personal_limits() {
        for words in [vec!["x".to_owned(); 20], vec!["x".repeat(16 << 10)]] {
            let mut source = rule(InboxRule, 1);
            source.predicates = vec![clause("SubjectContainsWords", json!(words))];
            let plan = translate_rules(&[source]);
            assert!(plan[0].translated.is_none());
            assert_eq!(plan[0].remediation[0].name, "Program");
        }
    }
}
