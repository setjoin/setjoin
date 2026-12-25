//! DB-free A07 (#978) rule-audit and route-contract checks.
//!
//! The live HTTP/preview/audit integration cases run through `rules_oracle`.
//! These checks keep the static denied-operation projection, the admin route
//! table, and the metadata-only audit expectations aligned without a database.

use crate::common::rule_audit;
use serde_json::Value;
use setjoin_rules::authority::DeniedOperation;
use std::collections::BTreeSet;

#[test]
fn denied_operation_metadata_covers_all_registered_admin_rules() {
    assert_eq!(DeniedOperation::ALL.len(), 19);
    let mut metadata = BTreeSet::new();
    for operation in DeniedOperation::ALL {
        let pair = operation.metadata();
        for label in [pair.0, pair.1] {
            assert!(!label.is_empty());
            assert!(
                label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "denied metadata label {label:?} must stay content-free"
            );
        }
        assert!(
            metadata.insert(pair),
            "duplicate denied metadata for {operation:?}"
        );
    }
    assert_eq!(metadata.len(), DeniedOperation::ALL.len());

    let admin = rule_audit::ADMIN
        .iter()
        .map(|&(_, path, surface, operation)| {
            assert!(path.starts_with("/admin/"));
            (surface, operation)
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(rule_audit::ADMIN.len(), 16);
    assert_eq!(admin.len(), 16);
    assert!(
        admin.is_subset(&metadata),
        "every registered admin rule route needs a denied operation projection"
    );
    assert_eq!(metadata.len() - admin.len(), 3);
    for extra in [
        ("rule", "forwarding_create"),
        ("rule", "instantiate"),
        ("console", "unknown"),
    ] {
        assert!(metadata.contains(&extra));
    }
    assert_eq!(
        DeniedOperation::RuleForwardingUpdate.metadata(),
        ("rule", "forwarding_update")
    );
    assert_eq!(
        DeniedOperation::RuleForwardingCreate.metadata(),
        ("rule", "forwarding_create")
    );
    assert_eq!(
        DeniedOperation::RuleInstantiate.metadata(),
        ("rule", "instantiate")
    );
    assert_eq!(
        DeniedOperation::TransportReplay.metadata(),
        ("transport_policy", "replay")
    );
    assert_eq!(
        DeniedOperation::DlpReplay.metadata(),
        ("dlp_policy", "replay")
    );
}

#[test]
fn rule_registrations_remain_http_only_without_client_or_jmap_rule_methods() {
    let mut routes = setjoin_edge_contract::routes::rule_registrations().collect::<Vec<_>>();
    routes.sort_unstable();
    assert_eq!(routes.len(), 24);
    let admin = routes
        .iter()
        .copied()
        .filter(|(_, path)| path.starts_with("/admin/"))
        .collect::<Vec<_>>();
    assert_eq!(admin.len(), 16);
    let personal = routes
        .iter()
        .copied()
        .filter(|(_, path)| path.starts_with("/settings/"))
        .collect::<Vec<_>>();
    assert_eq!(personal.len(), 8);
    let mut expected_personal = vec![
        ("DELETE", "/settings/rules/{id}"),
        ("GET", "/settings/rule-templates"),
        ("GET", "/settings/rules-list"),
        ("GET", "/settings/rules/apply/{actionId}"),
        ("POST", "/settings/rules"),
        ("POST", "/settings/rules/replay"),
        ("POST", "/settings/rules/{id}/apply"),
        ("PUT", "/settings/rules/{id}"),
    ];
    expected_personal.sort_unstable();
    assert_eq!(personal, expected_personal);
    for (method, path) in &routes {
        assert!(
            path.starts_with("/settings/") || path.starts_with("/admin/"),
            "unexpected rule route {method} {path}"
        );
        assert!(matches!(
            *method,
            "GET" | "POST" | "PUT" | "DELETE" | "PATCH"
        ));
        let lower = path.to_ascii_lowercase();
        assert!(
            !lower.contains("jmap"),
            "JMAP Rule method is not implemented"
        );
        assert!(
            !lower.contains("client"),
            "client-only execution is not a server route: {path}"
        );
    }
}

#[test]
fn console_denied_expectation_is_metadata_only() {
    let denied = rule_audit::denied(42, "rule", "forwarding_update");
    let object = denied.as_object().expect("denied expectation object");
    let keys = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected_keys = [
        "user_id",
        "action",
        "target_type",
        "target_id",
        "before_state",
        "after_state",
        "ip",
        "notes",
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    assert_eq!(keys, expected_keys);
    assert_eq!(denied["user_id"], Value::Null);
    assert_eq!(denied["action"], "console.denied");
    assert_eq!(denied["target_type"], "console");
    assert_eq!(denied["target_id"], Value::Null);
    assert_eq!(denied["after_state"], Value::Null);
    assert_eq!(denied["ip"], Value::Null);
    assert_eq!(denied["notes"], Value::Null);
    let before = denied["before_state"]
        .as_object()
        .expect("denied before_state object");
    let before_keys = before.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected_before = ["actor_id", "surface", "operation"]
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(before_keys, expected_before);
    assert_eq!(denied["before_state"]["actor_id"], serde_json::json!(42));
    assert_eq!(denied["before_state"]["surface"], "rule");
    assert_eq!(denied["before_state"]["operation"], "forwarding_update");
    let text = denied.to_string();
    for forbidden in [
        "@",
        "missingPermission",
        "/admin",
        "/settings",
        "mailbox_id",
        "rule_name",
    ] {
        assert!(!text.contains(forbidden), "denied audit leaked {forbidden}");
    }
}

#[test]
fn admin_replay_access_expectation_stays_content_free() {
    for action in ["rules.admin_replay", "dlp.admin_replay"] {
        let access = rule_audit::access(7, action);
        let object = access.as_object().expect("access expectation object");
        let keys = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
        let expected_keys = [
            "user_id",
            "action",
            "target_type",
            "target_id",
            "before_state",
            "after_state",
            "ip",
            "notes",
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(keys, expected_keys);
        assert_eq!(access["user_id"], serde_json::json!(7));
        assert_eq!(access["action"], action);
        assert_eq!(access["target_type"], "mail_policy");
        assert_eq!(access["target_id"], Value::Null);
        assert_eq!(access["before_state"], Value::Null);
        assert_eq!(access["after_state"], Value::Null);
        assert_eq!(access["notes"], Value::Null);
        let text = access.to_string();
        assert!(!text.contains('@'));
        assert!(!text.contains("/admin/"));
    }
}
