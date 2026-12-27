#![forbid(unsafe_code)]

use serde_json::{json, Value};
use setjoin_conditional_access::policy::eval::{evaluate, Context, Policy, Snapshot};

fn global(id: i64, state: &str, actions: Value) -> Policy {
    Policy::from_document(json!({
        "id": id, "name": format!("policy-{id}"), "priority": id,
        "scope_type": "global", "state": state, "conditions": {}, "actions": actions
    }))
}

#[test]
fn enforcing_block_preempts_later_allow_but_report_only_continues() {
    let mut snapshot = Snapshot {
        policies: vec![global(1, "report_only", json!({"action": "block"}))],
        ..Default::default()
    };
    let ctx = Context::default();
    let preview = evaluate(&snapshot, &ctx);
    assert_eq!(preview.decision, "allow");
    assert_eq!(preview.policy_id, 0);
    assert!(preview.report_only);
    assert_eq!(preview.would_decision, "block");

    snapshot
        .policies
        .push(global(2, "on", json!({"action": "allow"})));
    let observed = evaluate(&snapshot, &ctx);
    assert_eq!(observed.decision, "allow");
    assert_eq!(observed.policy_id, 2);
    assert!(!observed.report_only);
    assert!(observed.would_decision.is_empty());
    assert_eq!(observed.evaluated[0]["outcome"], "would_block");
    assert_eq!(observed.evaluated[1]["outcome"], "applied");

    snapshot.policies[0] = global(1, "on", json!({"action": "block"}));
    let enforced = evaluate(&snapshot, &ctx);
    assert_eq!(enforced.decision, "block");
    assert_eq!(enforced.policy_id, 1);
    assert!(!enforced.report_only);
    assert_eq!(enforced.evaluated[0]["outcome"], "applied");
    assert_eq!(enforced.evaluated[1]["outcome"], "skipped");
}

#[test]
fn all_grants_block_in_either_order_and_reject_unknown_or_empty_grants() {
    for grants in [
        json!([{"type": "allow"}, {"type": "block"}]),
        json!([{"type": "block"}, {"type": "allow"}]),
        json!([{"type": "allow"}, {"type": "unknown"}]),
        json!([]),
    ] {
        let snapshot = Snapshot {
            policies: vec![global(
                1,
                "on",
                json!({"operator": "all", "grants": grants}),
            )],
            ..Default::default()
        };
        let result = evaluate(&snapshot, &Context::default());
        assert_eq!(result.decision, "block", "{grants}");
        assert_eq!(result.policy_id, 1);
    }
}

#[test]
fn group_allow_requires_managed_device_and_named_network_before_fallback_block() {
    // No match defaults to allow, so the last policy explicitly closes the boundary.
    let mut snapshot = Snapshot {
        policies: vec![
            Policy::from_document(json!({
                "id": 1, "priority": 1, "name": "managed members", "state": "on",
                "scope_type": "group", "scope_target": "42", "exclude_groups": [99],
                "conditions": {"device_trust": "managed", "location_in": 7},
                "actions": {"action": "allow"}
            })),
            global(2, "on", json!({"action": "block"})),
        ],
        locations: Some(vec![
            json!({"id": 7, "ip_ranges": ["192.0.2.0/25"]}),
            json!({"id": 8, "ip_ranges": ["192.0.2.128/25"]}),
        ]),
        ..Default::default()
    };
    let member = Context {
        user_id: 17,
        group_ids: vec![42],
        trust_tier: "managed".into(),
        source_ip: "192.0.2.127".into(),
        ..Default::default()
    };
    let allowed = evaluate(&snapshot, &member);
    assert_eq!(allowed.decision, "allow");
    assert_eq!(allowed.policy_id, 1);

    for (groups, tier, ip, failure) in [
        (vec![], "managed", "192.0.2.127", "scope:group"),
        (vec![42], "", "192.0.2.127", "device_trust"),
        (vec![42], "unknown", "192.0.2.127", "device_trust"),
        (vec![42], "managed", "192.0.2.128", "location_in"),
        (vec![42], "managed", "", "location_in"),
        (vec![42], "managed", "invalid", "location_in"),
    ] {
        let ctx = Context {
            group_ids: groups,
            trust_tier: tier.into(),
            source_ip: ip.into(),
            ..member.clone()
        };
        let result = evaluate(&snapshot, &ctx);
        assert_eq!(result.decision, "block", "{failure}: {tier:?} {ip:?}");
        assert_eq!(result.policy_id, 2);
        assert_eq!(result.evaluated[0]["first_failed"], failure);
    }

    let excluded = evaluate(
        &snapshot,
        &Context {
            group_ids: vec![42, 99],
            ..member.clone()
        },
    );
    assert_eq!(excluded.evaluated[0]["outcome"], "excluded");
    assert_eq!(excluded.decision, "block");
    assert_eq!(excluded.policy_id, 2);

    snapshot.locations = None;
    let missing = evaluate(&snapshot, &member);
    assert_eq!(missing.evaluated[0]["first_failed"], "location_in");
    assert_eq!(missing.decision, "block");
    assert_eq!(missing.policy_id, 2);
}

#[test]
fn compliance_requires_both_binding_and_explicit_approval() {
    let snapshot = Snapshot {
        policies: vec![global(1, "on", json!({"require_compliant_device": true}))],
        ..Default::default()
    };
    for (device_bound, state, expected) in [
        (true, "approved", "allow"),
        (false, "approved", "block"),
        (true, "", "block"),
        (true, "unknown", "block"),
    ] {
        let ctx = Context {
            device_bound,
            enroll_state: state.into(),
            ..Default::default()
        };
        let result = evaluate(&snapshot, &ctx);
        assert_eq!(result.policy_id, 1);
        assert_eq!(
            result.decision, expected,
            "bound={device_bound}, state={state:?}"
        );
    }
}
