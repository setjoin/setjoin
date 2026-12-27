//! Validation of EdgeContract rule programs before entering a write transaction.
use setjoin_edge_contract::generated::{
    RuleAction, RuleConditionLeaf, RuleConditionNode, RuleConditionProgram, RuleConditionValue,
    RuleTemplateParameter, RunOn,
};

pub(crate) const PERSONAL_PROGRAM_BYTES: usize = 16 << 10;
pub(crate) const MAX_ENTRIES: usize = 20;
pub(crate) const MAX_DEPTH: usize = 8;

/// Condition fields accepted by the Rust pre-validator and the SQL reducer.
pub const CONDITION_FIELDS: [&str; 9] = [
    "list_id",
    "to_or_cc",
    "from_addr",
    "subject",
    "body",
    "spam_score",
    "size_bytes",
    "has_attachments",
    "sender_domain",
];
/// Text comparison operators accepted by the Rust pre-validator and the SQL reducer.
pub const TEXT_OPERATORS: [&str; 7] = [
    "equals",
    "not_equals",
    "contains",
    "not_contains",
    "starts_with",
    "matches_regex",
    "in_list",
];
/// Numeric, size and flag operators accepted by the Rust pre-validator and the SQL reducer.
pub const NON_TEXT_OPERATORS: [&str; 5] = ["gt", "lt", "gt_bytes", "lt_bytes", "is_true"];
/// Action types accepted by the Rust pre-validator and `rule_validate_actions`.
pub const ACTION_TYPES: [&str; 13] = [
    "move_to",
    "archive",
    "mute_thread",
    "flag",
    "mark_read",
    "categorize",
    "delete",
    "discard",
    "forward_to",
    "add_header",
    "bcc",
    "append_footer",
    "redirect",
];
/// Send-time actions forbidden on self-service personal rules.
pub const PERSONAL_FORBIDDEN_ACTIONS: [&str; 5] = [
    "forward_to",
    "redirect",
    "bcc",
    "append_footer",
    "add_header",
];
/// Wire value used when a create request omits `runOn`.
pub const DEFAULT_RUN_ON: &str = "server";
/// Persisted `run_on` values accepted by the schema and wire enum.
pub const RUN_ON_VALUES: [&str; 3] = ["server", "client", "both"];

pub fn validate_personal_program_size(
    conditions: usize,
    actions: usize,
) -> Result<(), &'static str> {
    if conditions > PERSONAL_PROGRAM_BYTES {
        return Err("conditions is too long");
    }
    if actions > PERSONAL_PROGRAM_BYTES {
        return Err("actions is too long");
    }
    Ok(())
}

/// Persisted wire label for a `run_on` value.
pub fn run_on(value: &RunOn) -> &'static str {
    match value {
        RunOn::Server => "server",
        RunOn::Client => "client",
        RunOn::Both => "both",
    }
}

/// Preserve every explicit `run_on` value; only an omitted value defaults to `server`.
/// In particular, `client` is never silently rewritten to `server`.
pub(crate) fn run_on_or_default(value: Option<&RunOn>) -> &'static str {
    value.map_or(DEFAULT_RUN_ON, run_on)
}

/// Server delivery executes `server` and `both` rules; `client` is explicitly client-only.
pub fn server_executes(value: &RunOn) -> bool {
    matches!(value, RunOn::Server | RunOn::Both)
}

/// The client engine executes `client` and `both` rules; `server` is explicitly server-only.
pub fn client_executes(value: &RunOn) -> bool {
    matches!(value, RunOn::Client | RunOn::Both)
}

pub fn validate_name(name: Option<&str>, personal: bool) -> Result<(), &'static str> {
    if let Some(name) = name {
        if name.is_empty() || (!personal && name.trim().is_empty()) {
            return Err("name is required");
        }
        if personal && name.len() > 200 {
            return Err("name is too long");
        }
    }
    Ok(())
}

pub(crate) fn validate_leaf(leaf: &RuleConditionLeaf, personal: bool) -> Result<(), &'static str> {
    if leaf.field == "protected" {
        return if personal && leaf.op == "is_true" && leaf.value.is_none() {
            Ok(())
        } else {
            Err("invalid protected condition")
        };
    }
    if !CONDITION_FIELDS.contains(&leaf.field.as_str()) {
        return Err("unknown rule condition field");
    }
    let text_op = TEXT_OPERATORS.contains(&leaf.op.as_str());
    if !text_op && !NON_TEXT_OPERATORS.contains(&leaf.op.as_str()) {
        return Err("unknown rule condition operator");
    }
    if matches!(leaf.field.as_str(), "list_id" | "to_or_cc")
        && (!text_op
            || !matches!(&leaf.value, Some(RuleConditionValue::String(v)) if !v.trim().is_empty()))
    {
        return Err("invalid rule header comparison");
    }
    if leaf.op != "is_true" && leaf.value.is_none() {
        return Err("condition operand is required");
    }
    if leaf.op == "matches_regex"
        && matches!(&leaf.value, Some(RuleConditionValue::String(value)) if value.contains('\0'))
    {
        return Err("invalid rule regular expression");
    }
    // PostgreSQL validates numeric ranges and compiles its own POSIX regex syntax
    // in rule_validate_conditions, inside the write transaction.
    Ok(())
}

fn walk_nodes(
    nodes: &[RuleConditionNode],
    depth: usize,
    entries: &mut usize,
    personal: bool,
) -> Result<(), &'static str> {
    for node in nodes {
        *entries += 1;
        match node {
            RuleConditionNode::RuleConditionLeaf(leaf) => validate_leaf(leaf, personal)?,
            RuleConditionNode::RuleConditionGroup(group) => {
                if depth > MAX_DEPTH {
                    return Err("rule conditions are nested too deeply");
                }
                walk_nodes(&group.conditions, depth + 1, entries, personal)?;
            }
        }
    }
    Ok(())
}

pub fn validate_programs(
    conditions: Option<&RuleConditionProgram>,
    actions: Option<&[RuleAction]>,
    personal: bool,
) -> Result<(), &'static str> {
    if let Some(conditions) = conditions {
        let mut entries = 0;
        match conditions {
            RuleConditionProgram::RuleConditionNodeArray(nodes) => {
                walk_nodes(nodes, 1, &mut entries, personal)?
            }
            RuleConditionProgram::RuleConditionGroup(group) => {
                entries = 1;
                walk_nodes(&group.conditions, 2, &mut entries, personal)?;
            }
            RuleConditionProgram::RuleConditionLeaf(leaf) => validate_leaf(leaf, personal)?,
        }
        if personal && entries > MAX_ENTRIES {
            return Err("conditions has too many entries");
        }
    }
    if let Some(actions) = actions {
        if personal && actions.len() > MAX_ENTRIES {
            return Err("actions has too many entries");
        }
        for action in actions {
            let kind = action.r#type.as_str();
            if personal && PERSONAL_FORBIDDEN_ACTIONS.contains(&kind) {
                return Err("send-time action is not allowed on personal rules (organize-only)");
            }
            if !ACTION_TYPES.contains(&kind) {
                return Err("unknown rule action type");
            }
        }
    }
    Ok(())
}

pub fn validate_template(
    name: Option<&str>,
    category: Option<&str>,
    parameters: Option<&[RuleTemplateParameter]>,
    conditions: Option<&RuleConditionProgram>,
    actions: Option<&[RuleAction]>,
) -> Result<(), &'static str> {
    validate_name(name, false)?;
    if category.is_some_and(|category| {
        !matches!(
            category,
            "forwarding" | "organization" | "automation" | "security" | "general"
        )
    }) {
        return Err("invalid template category");
    }
    let mut keys = std::collections::BTreeSet::new();
    for parameter in parameters.into_iter().flatten() {
        if parameter.key.trim().is_empty()
            || parameter.key.contains(['{', '}'])
            || !matches!(parameter.r#type.as_str(), "email" | "text")
            || !keys.insert(&parameter.key)
        {
            return Err("invalid template parameter declaration");
        }
    }
    validate_programs(conditions, actions, false)
}

pub(crate) fn json<T: serde::Serialize + ?Sized>(
    value: &T,
) -> Result<String, setjoin_pg::StatementFailure> {
    serde_json::to_string(value).map_err(|_| super::invalid())
}

pub(crate) fn optional_json<T: serde::Serialize + ?Sized>(
    value: Option<&T>,
) -> Result<Option<String>, setjoin_pg::StatementFailure> {
    value.map(json).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use setjoin_edge_contract::generated::{
        AdminRuleUpdateInput, RuleTemplateUpdateInput, RuleUpdateInput,
    };

    #[test]
    fn validates_personal_program_depth_entries_and_actions() {
        let mut node = json!({"field":"has_attachments","op":"is_true"});
        for _ in 0..8 {
            node = json!({"operator":"NOT","conditions":[node]});
        }
        let validate = |node| {
            let program = serde_json::from_value(node).unwrap();
            validate_programs(Some(&program), None, true)
        };
        assert!(validate(node.clone()).is_ok());
        assert!(validate(json!({"conditions":[node]})).is_err());
        assert!(validate(json!({"field":"subject","op":"unknown","value":"x"})).is_err());
        assert!(validate(json!({"field":"subject","op":"contains"})).is_err());
        assert!(validate(json!({"field":"subject","op":"matches_regex","value":"\0"})).is_err());
        assert!(validate(json!(vec![
            json!({"field":"subject","op":"equals","value":"x"});
            21
        ]))
        .is_err());
        let actions = serde_json::from_value::<Vec<RuleAction>>(json!([{"type":"forward_to",
            "params":{"address":"recipient@example.test"}}]))
        .unwrap();
        assert!(validate_programs(None, Some(&actions), true).is_err());
        assert!(validate_programs(None, Some(&actions), false).is_ok());
        assert!(validate_name(Some(&"\u{e9}".repeat(101)), true).is_err());
    }

    #[test]
    fn protected_conditions_are_computed_only_for_personal_rules() {
        let validate = |node, personal| {
            let program = serde_json::from_value(node).unwrap();
            validate_programs(Some(&program), None, personal)
        };
        let exception =
            json!({"operator":"NOT","conditions":[{"field":"protected","op":"is_true"}]});
        let mut program = vec![json!({"field":"subject","op":"contains","value":"x"}); 18];
        program.push(exception.clone());
        assert!(validate(json!(program), true).is_ok());
        assert!(validate(json!(program), false).is_err());
        program.push(json!({"field":"protected","op":"is_true"}));
        assert!(validate(json!(program), true).is_err());
        assert!(validate(
            json!({"field":"protected","op":"is_true","value":false}),
            true
        )
        .is_err());
        assert!(validate(json!({"field":"protected","op":"equals","value":"x"}), true).is_err());
    }

    #[test]
    fn personal_program_caps_include_the_boundary() {
        assert!(validate_personal_program_size(16 << 10, 16 << 10).is_ok());
        assert!(validate_personal_program_size((16 << 10) + 1, 0).is_err());
        assert!(validate_personal_program_size(0, (16 << 10) + 1).is_err());
    }

    #[test]
    fn run_on_preserves_every_value_and_defaults_only_when_omitted() {
        let cases = [
            (None, "server"),
            (Some(RunOn::Server), "server"),
            (Some(RunOn::Client), "client"),
            (Some(RunOn::Both), "both"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                run_on_or_default(input.as_ref()),
                expected,
                "explicit {input:?}"
            );
        }
        assert_eq!(RUN_ON_VALUES, ["server", "client", "both"]);
        assert_eq!(run_on(&RunOn::Server), RUN_ON_VALUES[0]);
        assert_eq!(run_on(&RunOn::Client), RUN_ON_VALUES[1]);
        assert_eq!(run_on(&RunOn::Both), RUN_ON_VALUES[2]);
        for (value, server, client) in [
            (RunOn::Server, true, false),
            (RunOn::Client, false, true),
            (RunOn::Both, true, true),
        ] {
            assert_eq!(
                server_executes(&value),
                server,
                "server execution for {value:?}"
            );
            assert_eq!(
                client_executes(&value),
                client,
                "client execution for {value:?}"
            );
        }
    }

    #[test]
    fn action_prevalidation_covers_supported_and_rejects_unknown_actions() {
        let unique = ACTION_TYPES
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), ACTION_TYPES.len());
        assert_eq!(ACTION_TYPES.len(), 13);
        let forbidden = PERSONAL_FORBIDDEN_ACTIONS
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(forbidden.len(), PERSONAL_FORBIDDEN_ACTIONS.len());
        assert!(forbidden.is_subset(&unique));

        let action = |name: &str| {
            let mut params = std::collections::BTreeMap::new();
            match name {
                "move_to" => {
                    params.insert("folder".to_owned(), "Inbox".to_owned());
                }
                "forward_to" | "redirect" | "bcc" => {
                    params.insert("address".to_owned(), "target@example.test".to_owned());
                }
                "categorize" => {
                    params.insert("category".to_owned(), "Updates".to_owned());
                }
                "add_header" => {
                    params.insert("value".to_owned(), "synthetic".to_owned());
                }
                "append_footer" => {
                    params.insert("text".to_owned(), "synthetic footer".to_owned());
                }
                _ => {}
            }
            RuleAction {
                r#type: name.to_owned(),
                params: (!params.is_empty()).then_some(params),
            }
        };
        for name in ACTION_TYPES {
            let actions = vec![action(name)];
            assert!(
                validate_programs(None, Some(&actions), false).is_ok(),
                "admin must accept {name}"
            );
            assert_eq!(
                validate_programs(None, Some(&actions), true).is_ok(),
                !forbidden.contains(name),
                "personal rule decision for {name}"
            );
        }
        for name in [
            "reply",
            "reject",
            "play_sound",
            "highlight_color",
            "desktop_notification",
            "local_move",
            "FORWARD_TO",
            "",
        ] {
            let actions = vec![action(name)];
            assert!(
                validate_programs(None, Some(&actions), false).is_err(),
                "unknown action {name:?} must be rejected for admin rules"
            );
            assert!(
                validate_programs(None, Some(&actions), true).is_err(),
                "unknown action {name:?} must be rejected for personal rules"
            );
        }
    }

    #[test]
    fn condition_lists_contain_no_duplicates_or_unknown_entries() {
        let fields = CONDITION_FIELDS
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(fields.len(), CONDITION_FIELDS.len());
        let operators = TEXT_OPERATORS
            .into_iter()
            .chain(NON_TEXT_OPERATORS)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            operators.len(),
            TEXT_OPERATORS.len() + NON_TEXT_OPERATORS.len()
        );
        for field in CONDITION_FIELDS {
            let leaf = serde_json::from_value(json!({
                "field": field,
                "op": "equals",
                "value": "synthetic",
            }))
            .expect("condition leaf");
            assert!(validate_leaf(&leaf, true).is_ok(), "{field}");
        }
        for operator in TEXT_OPERATORS {
            let leaf = serde_json::from_value(json!({
                "field": "subject",
                "op": operator,
                "value": "synthetic",
            }))
            .expect("condition leaf");
            assert!(validate_leaf(&leaf, true).is_ok(), "{operator}");
        }
        for operator in NON_TEXT_OPERATORS {
            let mut raw = json!({"field": "spam_score", "op": operator});
            if operator != "is_true" {
                raw["value"] = json!("1");
            }
            let leaf = serde_json::from_value(raw).expect("condition leaf");
            assert!(validate_leaf(&leaf, true).is_ok(), "{operator}");
        }
    }

    #[test]
    fn partial_updates_reject_null_and_keep_explicit_zero_values() {
        for key in [
            "name",
            "enabled",
            "priority",
            "runOn",
            "conditions",
            "actions",
            "stopProcessing",
        ] {
            let object = serde_json::Value::Object(
                [(key.to_owned(), serde_json::Value::Null)]
                    .into_iter()
                    .collect(),
            );
            assert!(serde_json::from_value::<RuleUpdateInput>(object.clone()).is_err());
            assert!(serde_json::from_value::<AdminRuleUpdateInput>(object).is_err());
        }
        for key in [
            "name",
            "enabled",
            "conditions",
            "actions",
            "sortOrder",
            "category",
            "parameters",
        ] {
            let object = serde_json::Value::Object(
                [(key.to_owned(), serde_json::Value::Null)]
                    .into_iter()
                    .collect(),
            );
            assert!(serde_json::from_value::<RuleTemplateUpdateInput>(object).is_err());
        }
        let body: RuleUpdateInput = serde_json::from_value(
            json!({"enabled":false,"priority":0,"conditions":[],"actions":[]}),
        )
        .unwrap();
        assert_eq!(body.name, None);
        assert_eq!(body.enabled, Some(false));
        assert_eq!(body.priority, Some(0));
        assert!(body.conditions.is_some());
        assert_eq!(body.actions, Some(vec![]));
    }
}
