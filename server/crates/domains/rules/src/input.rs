//! Validation of EdgeContract rule programs before entering a write transaction.
use setjoin_edge_contract::generated::{
    RuleAction, RuleConditionLeaf, RuleConditionNode, RuleConditionProgram, RuleConditionValue,
    RuleTemplateParameter, RunOn,
};

const PERSONAL_PROGRAM_BYTES: usize = 16 << 10;
const MAX_ENTRIES: usize = 20;
const MAX_DEPTH: usize = 8;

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

pub(crate) fn run_on(value: &RunOn) -> &'static str {
    match value {
        RunOn::Server => "server",
        RunOn::Client => "client",
        RunOn::Both => "both",
    }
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

fn validate_leaf(leaf: &RuleConditionLeaf, personal: bool) -> Result<(), &'static str> {
    if leaf.field == "protected" {
        return if personal && leaf.op == "is_true" && leaf.value.is_none() {
            Ok(())
        } else {
            Err("invalid protected condition")
        };
    }
    if !matches!(
        leaf.field.as_str(),
        "list_id"
            | "to_or_cc"
            | "from_addr"
            | "subject"
            | "body"
            | "spam_score"
            | "size_bytes"
            | "has_attachments"
            | "sender_domain"
    ) {
        return Err("unknown rule condition field");
    }
    let text_op = matches!(
        leaf.op.as_str(),
        "equals"
            | "not_equals"
            | "contains"
            | "not_contains"
            | "starts_with"
            | "matches_regex"
            | "in_list"
    );
    if !text_op
        && !matches!(
            leaf.op.as_str(),
            "gt" | "lt" | "gt_bytes" | "lt_bytes" | "is_true"
        )
    {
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
            if personal
                && matches!(
                    kind,
                    "forward_to" | "redirect" | "bcc" | "append_footer" | "add_header"
                )
            {
                return Err("send-time action is not allowed on personal rules (organize-only)");
            }
            if !matches!(
                kind,
                "move_to"
                    | "archive"
                    | "mute_thread"
                    | "flag"
                    | "mark_read"
                    | "categorize"
                    | "delete"
                    | "discard"
                    | "forward_to"
                    | "add_header"
                    | "bcc"
                    | "append_footer"
                    | "redirect"
            ) {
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
