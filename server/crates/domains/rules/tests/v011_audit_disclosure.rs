//! Offline #754 regression. Exercise rule validation and denial metadata directly.
//! Structural contract guards cover the SQL executed by PostgreSQL, including
//! the snapshot expressions in both installation paths.
#![forbid(unsafe_code)]

use serde_json::json;
use setjoin_edge_contract::generated::{AdminRuleUpdateInput, RuleAction, RuleConditionProgram};
use setjoin_rules::{
    authority::DeniedOperation,
    input,
    sql::{ADMIN_UPDATE, AUTHORITY_DENIED_AUDIT},
};
use setjoin_sql_catalog::{SqlAuditPosture, SqlScope, Type};

#[test]
fn admin_update_refusals_do_not_echo_private_program_fields() {
    let validate = |field: &str, action: &str| {
        let update: AdminRuleUpdateInput = serde_json::from_value(json!({
            "name": "private-rule-marker",
            "conditions": {"field": field, "op": "contains", "value": "private-subject-marker"},
            "actions": [{"type": action, "params": {"address": "private-target@example.test"}}]
        }))
        .expect("admin rule update");
        input::validate_name(update.name.as_deref(), false)?;
        input::validate_programs(update.conditions.as_ref(), update.actions.as_deref(), false)
    };
    assert_eq!(validate("subject", "forward_to"), Ok(()));
    assert_eq!(
        validate("private-field-marker", "forward_to"),
        Err("unknown rule condition field")
    );
    assert_eq!(
        validate("subject", "private-action-marker"),
        Err("unknown rule action type")
    );
}

#[test]
fn structural_contract_update_audits_only_scope_enabled_and_priority_after_write() {
    assert_eq!(ADMIN_UPDATE.scope, SqlScope::AdminWrite);
    assert_eq!(ADMIN_UPDATE.audit, SqlAuditPosture::ReducerWritesCoreAudit);
    assert_eq!(
        ADMIN_UPDATE.sql,
        "SELECT rule_config_update($1,$2,$3,$4,$5,$6,$7,$8,$9::text::jsonb,$10::text::jsonb,$11)::text"
    );

    let reducer = include_str!("../../../../../sql/reducers/rule_config_update.sql");
    let migration = include_str!("../../../../../sql/dbschema/V011__rule_audit_metadata.sql");
    let (_, installed) = migration
        .split_once("CREATE OR REPLACE FUNCTION public.rule_config_update(")
        .expect("V011 must install rule_config_update");
    for source in [reducer, installed] {
        let body = source.split("$$").nth(1).expect("update body");
        let sql = body
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .flat_map(str::split_whitespace)
            .collect::<Vec<_>>()
            .join(" ");

        // An allowed key paired with a program expression would still leak.
        assert_eq!(sql.matches("jsonb_build_object").count(), 2);
        // Each snapshot is declared, populated once and passed straight to audit_write.
        assert_eq!(sql.matches("v_before").count(), 3);
        assert_eq!(sql.matches("v_after").count(), 3);
        assert!(sql.contains(concat!(
            "WITH locked AS MATERIALIZED ( SELECT mailbox_id, is_transport_rule, ",
            "enabled, priority, conditions FROM public.rules "
        )));
        assert!(sql.contains(concat!(
            "SELECT jsonb_build_object('mailbox_id', mailbox_id, ",
            "'is_transport_rule', is_transport_rule, 'enabled', enabled, 'priority', priority), ",
            "mailbox_id, NULLIF(COALESCE(p_mailbox_id, mailbox_id), 0), ",
            "COALESCE(p_is_transport, is_transport_rule), NOT is_transport_rule, ",
            "COALESCE(p_conditions, conditions) ",
            "INTO v_before, v_old_mailbox, v_mailbox, v_transport, v_was_personal, ",
            "v_conditions FROM locked;"
        )));
        assert_eq!(sql.matches("audit_write").count(), 1);
        assert!(sql.contains(concat!(
            "RETURNING jsonb_build_object('mailbox_id', r.mailbox_id, ",
            "'is_transport_rule', r.is_transport_rule, 'enabled', r.enabled, 'priority', r.priority) ",
            "INTO v_after; IF NOT FOUND THEN RETURN false; END IF; ",
            "PERFORM public.audit_write(p_actor, 'rule_config_update', 'rule', p_rule_id, ",
            "v_before, v_after, NULL, NULL, 'core');"
        )));
    }
}

#[test]
fn structural_contract_console_denials_bind_only_actor_and_operation_labels() {
    let denied = AUTHORITY_DENIED_AUDIT;
    assert_eq!(denied.scope, SqlScope::UserScoped);
    assert_eq!(denied.audit, SqlAuditPosture::Standard);
    assert_eq!(denied.params, &[Type::INT8, Type::TEXT, Type::TEXT]);
    assert_eq!(
        denied.sql,
        concat!(
            "SELECT audit_write(NULL,'console.denied','console',NULL,",
            "jsonb_build_object('actor_id',$1::bigint,'surface',$2::text,'operation',$3::text),",
            "NULL,NULL,NULL,'core')::text"
        )
    );
}

#[test]
fn console_denials_project_only_closed_operation_labels() {
    assert_eq!(
        DeniedOperation::ALL.map(DeniedOperation::metadata),
        [
            ("rule", "list"),
            ("rule", "create"),
            ("rule", "forwarding_create"),
            ("rule", "instantiate"),
            ("rule", "read"),
            ("rule", "update"),
            ("rule", "delete"),
            ("rule", "forwarding_update"),
            ("rule_template", "list"),
            ("rule_template", "create"),
            ("rule_template", "read"),
            ("rule_template", "update"),
            ("rule_template", "delete"),
            ("rule_template", "resolve"),
            ("rule_template", "visibility_read"),
            ("rule_template", "visibility_set"),
            ("transport_policy", "replay"),
            ("dlp_policy", "replay"),
            ("console", "unknown"),
        ]
    );
}

#[test]
fn forwarding_refusal_does_not_echo_the_condition_or_destination() {
    let conditions: RuleConditionProgram = serde_json::from_value(json!({
        "field": "subject", "op": "contains", "value": "private-subject-marker"
    }))
    .expect("subject condition");
    let actions: Vec<RuleAction> = serde_json::from_value(json!([{
        "type": "forward_to", "params": {"address": "private-target@example.test"}
    }]))
    .expect("forwarding action");
    let validate = |personal| input::validate_programs(Some(&conditions), Some(&actions), personal);
    assert_eq!(validate(false), Ok(()));
    assert_eq!(
        validate(true),
        Err("send-time action is not allowed on personal rules (organize-only)")
    );
}
