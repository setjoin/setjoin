#![forbid(unsafe_code)]

use serde_json::json;
use setjoin_contracts::ids::{Generation, MailboxId};
use setjoin_edge_contract::generated::{RuleAction, RuleConditionProgram};
use setjoin_rules::{
    forward_target_guard as forward,
    input::{validate_personal_program_size, validate_programs},
    rule_action_throttle as throttle, sieve_redirect_cap_guard as sieve,
};

#[test]
fn personal_actions_are_bounded_and_cannot_send_mail() {
    let mut actions = vec![
        RuleAction {
            r#type: "archive".into(),
            params: None
        };
        20
    ];
    assert_eq!(validate_programs(None, Some(&actions), true), Ok(()));
    actions.push(actions[0].clone());
    assert_eq!(
        validate_programs(None, Some(&actions), true),
        Err("actions has too many entries")
    );
    actions.truncate(2);
    for kind in [
        "forward_to",
        "redirect",
        "bcc",
        "append_footer",
        "add_header",
    ] {
        actions[1].r#type = kind.into();
        assert_eq!(validate_programs(None, Some(&actions), false), Ok(()));
        assert_eq!(
            validate_programs(None, Some(&actions), true),
            Err("send-time action is not allowed on personal rules (organize-only)"),
            "{kind}"
        );
    }
    actions[1].r#type = "redirect_all".into();
    assert_eq!(
        validate_programs(None, Some(&actions), false),
        Err("unknown rule action type")
    );
}

#[test]
fn personal_programs_have_independent_byte_limits() {
    let cap = 16 * 1024;
    assert_eq!(validate_personal_program_size(cap, cap), Ok(()));
    assert_eq!(
        validate_personal_program_size(cap + 1, 1),
        Err("conditions is too long")
    );
    assert_eq!(
        validate_personal_program_size(1, cap + 1),
        Err("actions is too long")
    );
}

#[test]
fn invalid_leaf_rejects_the_whole_disjunction() {
    let valid = json!({"field":"subject","op":"contains","value":"invoice"});
    let check = |leaf| {
        let program: RuleConditionProgram = serde_json::from_value(json!({
            "operator":"OR", "conditions":[valid, leaf]
        }))
        .unwrap();
        validate_programs(Some(&program), None, true)
    };
    assert_eq!(check(json!({"field":"protected","op":"is_true"})), Ok(()));
    for (leaf, reason) in [
        (
            json!({"field":"tenant_id","op":"equals","value":7}),
            "unknown rule condition field",
        ),
        (
            json!({"field":"subject","op":"similar","value":"x"}),
            "unknown rule condition operator",
        ),
        (
            json!({"field":"subject","op":"contains"}),
            "condition operand is required",
        ),
        (
            json!({"field":"to_or_cc","op":"equals","value":"  "}),
            "invalid rule header comparison",
        ),
        (
            json!({"field":"protected","op":"is_true","value":false}),
            "invalid protected condition",
        ),
        (
            json!({"field":"subject","op":"matches_regex","value":"x\0y"}),
            "invalid rule regular expression",
        ),
    ] {
        assert_eq!(check(leaf), Err(reason));
    }
}

#[test]
fn forwarding_rejects_a_loop_anywhere_in_the_expanded_batch() {
    use forward::{
        Classification::Normal,
        Denial,
        Target::{Bcc, Redirect},
    };
    let policy = forward::Policy {
        tenant_id: 7,
        internal_domains: &["example.com"],
        allowed_external_domains: &["example.org"],
        trusted_external_domains: &[],
        max_recipients: 2,
    };
    let source = "owner@example.com";
    let partner = Redirect("user@example.org");
    let archive = Bcc("archive@example.com");
    let batch = [partner, archive];
    assert_eq!(policy.validate(7, source, Normal, &batch), Ok(()));
    assert_eq!(
        policy.validate(8, source, Normal, &batch),
        Err(Denial::InvalidScope)
    );
    assert_eq!(
        policy.validate(7, source, Normal, &[partner, archive, archive]),
        Err(Denial::FanOutExceeded)
    );
    for target in [Redirect("OWNER@example.com"), Bcc("owner@EXAMPLE.COM")] {
        assert_eq!(
            policy.validate(7, source, Normal, &[partner, target]),
            Err(Denial::DeliveryLoop)
        );
    }
}

const RULE: throttle::Trigger = throttle::Trigger {
    tenant_id: 7,
    rule_id: 11,
};
const LIMITS: throttle::Limits = throttle::Limits {
    per_rule: 1000,
    per_sender: 1000,
    per_tenant: 1000,
};

fn attempt(actions: &[throttle::Action]) -> throttle::Attempt<'_> {
    throttle::Attempt {
        trigger: RULE,
        sender_key: [1; 32],
        previous: Some(&[]),
        actions,
        bulk_message: false,
        suppress_responses: false,
        bulk_redirect_approval: None,
    }
}

#[test]
fn split_redirects_share_approval_and_expanded_delivery_limits() {
    use throttle::{
        evaluate,
        Action::{Notify, Redirect},
        Denial,
    };
    let mut request = attempt(&[Redirect(1), Redirect(1), Notify(498)]);
    for approval in [
        None,
        Some(throttle::Trigger {
            tenant_id: 8,
            ..RULE
        }),
    ] {
        request.bulk_redirect_approval = approval;
        assert_eq!(
            evaluate(&request, LIMITS, Some(&[]), 100).err(),
            Some(Denial::BulkRedirectNotApproved)
        );
    }
    request.bulk_redirect_approval = Some(RULE);
    let admitted = evaluate(&request, LIMITS, Some(&[]), 100).unwrap();
    assert_eq!(admitted.charge.deliveries, 500);
    for actions in [
        &[Redirect(2), Notify(499)][..],
        &[Redirect(1), Notify(usize::MAX)],
        &[Notify(0)],
        &[Notify(1); 21],
    ] {
        request.actions = actions;
        assert_eq!(
            evaluate(&request, LIMITS, Some(&[]), 100).err(),
            Some(Denial::InvalidActions)
        );
    }
}

#[test]
fn redirect_chain_rejects_reentry_and_missing_history() {
    use throttle::{evaluate, Action::Redirect, Denial};
    let original = attempt(&[Redirect(1)]);
    let first = evaluate(&original, LIMITS, Some(&[]), 100).unwrap();
    let mut next = attempt(&[Redirect(1)]);
    next.trigger.rule_id = 12;
    next.previous = Some(&first.chain);
    let second = evaluate(&next, LIMITS, Some(&[first.charge]), 101).unwrap();
    assert_eq!(second.chain, [RULE, next.trigger]);
    let mut returning = attempt(&[Redirect(1)]);
    returning.previous = Some(&second.chain);
    let history = [first.charge, second.charge];
    assert_eq!(
        evaluate(&returning, LIMITS, Some(&history), 102).err(),
        Some(Denial::RuleLoop)
    );
    returning.previous = None;
    assert_eq!(
        evaluate(&returning, LIMITS, Some(&history), 102).err(),
        Some(Denial::InvalidChain)
    );
}

#[test]
fn distinct_forwarding_rules_still_exhaust_the_hop_budget() {
    use throttle::{evaluate, Action::Redirect, Denial};
    let mut chain = Vec::new();
    let mut history = Vec::new();
    for rule_id in 1..=10 {
        let mut hop = attempt(&[Redirect(1)]);
        hop.trigger.rule_id = rule_id;
        hop.previous = Some(&chain);
        let admitted = evaluate(&hop, LIMITS, Some(&history), 100).unwrap();
        history.push(admitted.charge);
        chain = admitted.chain;
    }
    let mut next = attempt(&[Redirect(1)]);
    next.trigger.rule_id = 11;
    next.previous = Some(&chain);
    assert_eq!(
        evaluate(&next, LIMITS, Some(&history), 100).err(),
        Some(Denial::HopLimit)
    );
}

#[test]
fn sieve_revocation_is_isolated_by_tenant_mailbox_and_revision() {
    use sieve::{Binding, Denial, Guard, Snapshot};
    let binding = Binding {
        tenant_id: 7,
        mailbox_id: MailboxId::new(11).unwrap(),
        script_id: 42,
        generation: Generation(1),
    };
    let mut guard = Guard::new(binding).unwrap();
    let live = Snapshot {
        binding,
        legal_hold: false,
        immutable: false,
        locked: false,
        revoked: false,
        quarantined: false,
        policy: None,
    };
    let foreign = [
        Binding {
            tenant_id: 8,
            ..binding
        },
        Binding {
            mailbox_id: MailboxId::new(12).unwrap(),
            ..binding
        },
        Binding {
            generation: Generation(2),
            ..binding
        },
    ];
    for other in foreign {
        assert_eq!(
            guard.observe(&Snapshot {
                binding: other,
                revoked: true,
                ..live
            }),
            Err(Denial::InvalidBinding)
        );
    }
    assert_eq!(guard.observe(&live), Ok(()));
    assert_eq!(
        guard.observe(&Snapshot {
            revoked: true,
            ..live
        }),
        Err(Denial::Revoked)
    );
    for other in foreign {
        assert_eq!(
            guard.observe(&Snapshot {
                binding: other,
                ..live
            }),
            Err(Denial::InvalidBinding)
        );
    }
    assert_eq!(guard.observe(&live), Err(Denial::Revoked));
}
