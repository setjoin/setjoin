use super::*;
use serde_json::json;

fn mailbox() -> MailboxId {
    MailboxId::new(7).unwrap()
}

fn rule(id: i64, conditions: &RuleConditionProgram) -> PersonalRule<'_> {
    PersonalRule {
        mailbox: mailbox(),
        id,
        priority: 1,
        run_on: RunOn::Server,
        enabled: true,
        enabled_for: None,
        match_count: 0,
        rescue_count: 0,
        conditions,
        stop_processing: false,
        dismissed: false,
    }
}

fn all_mail() -> RuleConditionProgram {
    RuleConditionProgram::RuleConditionNodeArray(Vec::new())
}

#[test]
fn regret_requires_three_rescues_and_at_least_one_in_ten_even_at_bigint_limit() {
    let conditions = all_mail();
    for (matches, rescues, expected) in [
        (2, 2, false),
        (3, 3, true),
        (31, 3, false),
        (30, 3, true),
        (40, 4, true),
        (i64::MAX, i64::MAX / 10, false),
        (i64::MAX, i64::MAX / 10 + 1, true),
        (i64::MAX, i64::MAX, true),
    ] {
        let mut row = rule(2, &conditions);
        row.match_count = matches;
        row.rescue_count = rescues;
        let findings = diagnose(mailbox(), &[row]).unwrap();
        assert_eq!(
            findings,
            if expected {
                vec![Finding::HighRegret { rule_id: 2 }]
            } else {
                vec![]
            }
        );
    }
}

#[test]
fn dead_requires_continuous_enablement_and_no_matches() {
    let conditions = all_mail();
    let mut row = rule(9, &conditions);
    let sixty_days = Duration::from_secs(60 * 86_400);
    for duration in [None, Some(sixty_days - Duration::from_nanos(1))] {
        row.enabled_for = duration;
        assert!(diagnose(mailbox(), std::slice::from_ref(&row))
            .unwrap()
            .is_empty());
    }
    row.enabled_for = Some(sixty_days);
    assert_eq!(
        diagnose(mailbox(), std::slice::from_ref(&row)).unwrap(),
        [Finding::Dead { rule_id: 9 }]
    );
    row.match_count = 1;
    assert!(diagnose(mailbox(), &[row]).unwrap().is_empty());
}

#[test]
fn earlier_stop_in_delivery_order_wins_even_if_dismissed() {
    let conditions = all_mail();
    let mut first = rule(8, &conditions);
    first.dismissed = true;
    first.stop_processing = true;
    first.priority = 0;
    first.run_on = RunOn::Both;
    first.enabled_for = Some(Duration::MAX);
    let mut second = rule(3, &conditions);
    second.stop_processing = true;
    let mut third = rule(4, &conditions);
    third.match_count = 20;
    third.rescue_count = 3;
    let mut rows = [third, first, second];
    let expected = [
        Finding::Shadowed { rule_id: 3, by: 8 },
        Finding::HighRegret { rule_id: 4 },
        Finding::Shadowed { rule_id: 4, by: 8 },
    ];
    assert_eq!(diagnose(mailbox(), &rows).unwrap(), expected);
    rows.reverse();
    assert_eq!(diagnose(mailbox(), &rows).unwrap(), expected);
    rows[1].stop_processing = false;
    assert_eq!(
        diagnose(mailbox(), &rows).unwrap(),
        [
            Finding::HighRegret { rule_id: 4 },
            Finding::Shadowed { rule_id: 4, by: 3 },
        ]
    );
}

#[test]
fn disabled_client_and_other_mailbox_rules_neither_block_nor_produce_findings() {
    let conditions = all_mail();
    let mut rows = (1..=4).map(|id| rule(id, &conditions)).collect::<Vec<_>>();
    for row in &mut rows[..3] {
        row.stop_processing = true;
        row.enabled_for = Some(Duration::MAX);
    }
    rows[0].mailbox = MailboxId::new(8).unwrap();
    rows[1].enabled = false;
    rows[2].run_on = RunOn::Client;
    assert!(diagnose(mailbox(), &rows).unwrap().is_empty());
}

#[test]
fn subset_proof_handles_nested_conjunctions_without_guessing_other_operators() {
    let sender = json!({"field":"from_addr","op":"equals","value":"a@example.org"});
    let subject = json!({"field":"subject","op":"equals","value":"news"});
    let broad = serde_json::from_value(sender.clone()).unwrap();
    let narrow = serde_json::from_value(json!([
        subject, {"operator":"AND","conditions":[sender]}
    ]))
    .unwrap();
    let mut first = rule(1, &broad);
    first.stop_processing = true;
    let mut second = rule(2, &narrow);
    assert_eq!(
        diagnose(mailbox(), &[first.clone(), second.clone()]).unwrap(),
        [Finding::Shadowed { rule_id: 2, by: 1 }]
    );
    first.conditions = &narrow;
    second.conditions = &broad;
    assert!(diagnose(mailbox(), &[first, second]).unwrap().is_empty());
    for ambiguous in [
        json!({"operator":"OR", "conditions":[sender,subject]}),
        json!({"operator":"NOT", "conditions":[sender]}),
        json!({"field":"protected","op":"is_true"}),
        json!({"field":"list_id","op":"equals","value":""}),
        json!({"field":"from_addr","op":"matches_regex","value":"["}),
    ] {
        let other = serde_json::from_value(ambiguous).unwrap();
        let mut blocker = rule(1, &other);
        blocker.stop_processing = true;
        assert!(diagnose(mailbox(), &[blocker.clone(), rule(2, &broad)])
            .unwrap()
            .is_empty());
        assert!(diagnose(mailbox(), &[blocker, rule(2, &other)])
            .unwrap()
            .is_empty());
    }
}

#[test]
fn an_earlier_sender_stop_also_shadows_the_rule_with_the_replay_exception() {
    // #804 and docs/ref/RULES.md. Exclude protected appends this NOT to the conjunction.
    let sender = json!({"field":"from_addr","op":"equals","value":"a@example.org"});
    let exception = json!({
        "operator":"NOT","conditions":[{"field":"protected","op":"is_true"}]
    });
    let broad = serde_json::from_value(sender.clone()).unwrap();
    let mut first = rule(8, &broad);
    first.priority = 0;
    first.stop_processing = true;
    first.dismissed = true;
    for narrowed in [
        json!([sender, exception]),
        json!({"operator":"AND","conditions":[exception, {"conditions":[sender]}]}),
    ] {
        let narrow = serde_json::from_value(narrowed).unwrap();
        let later = rule(3, &narrow);
        let mut rows = [later, first.clone()];
        let expected = [Finding::Shadowed { rule_id: 3, by: 8 }];
        assert_eq!(diagnose(mailbox(), &rows).unwrap(), expected);
        rows.reverse();
        assert_eq!(diagnose(mailbox(), &rows).unwrap(), expected);
        rows[0].priority = 1;
        assert!(diagnose(mailbox(), &rows).unwrap().is_empty());
        rows[0].priority = 0;
        rows[0].mailbox = MailboxId::new(12).unwrap();
        assert!(diagnose(mailbox(), &rows).unwrap().is_empty());
    }
}

#[test]
fn shadowing_requires_a_mandatory_sender_and_a_proven_earlier_stop() {
    let sender = json!({"field":"from_addr","op":"equals","value":"a@example.org"});
    let subject = json!({"field":"subject","op":"equals","value":"news"});
    let protected = json!({"field":"protected","op":"is_true"});
    let exception = json!({"operator":"NOT","conditions":[protected]});
    let broad = serde_json::from_value(sender.clone()).unwrap();
    let narrow = serde_json::from_value(json!([sender, exception])).unwrap();
    for conditions in [
        json!({"operator":"OR","conditions":[sender, protected]}),
        json!({"operator":"NOT","conditions":[sender]}),
        json!([{"operator":"OR","conditions":[sender, subject]}, exception]),
        json!([{"operator":"NOT","conditions":[sender]}, exception]),
        protected,
        exception,
    ] {
        let other = serde_json::from_value(conditions).unwrap();
        let mut first = rule(1, &broad);
        first.stop_processing = true;
        assert!(diagnose(mailbox(), &[first, rule(2, &other)])
            .unwrap()
            .is_empty());
    }
    // The protected signal may change during delivery. It cannot prove that
    // an earlier rule always stops its successor, even with the same sender.
    let mut conditional = rule(1, &narrow);
    conditional.stop_processing = true;
    assert!(diagnose(mailbox(), &[conditional, rule(2, &broad)])
        .unwrap()
        .is_empty());
    assert!(diagnose(mailbox(), &[rule(1, &broad), rule(2, &narrow)])
        .unwrap()
        .is_empty());
}

#[test]
fn invalid_or_oversized_snapshots_fail_as_a_unit() {
    let conditions = all_mail();
    for (matches, rescues) in [(0, -1), (-1, 0), (0, 1)] {
        let mut row = rule(1, &conditions);
        row.match_count = matches;
        row.rescue_count = rescues;
        assert!(diagnose(mailbox(), &[row]).is_err());
    }
    for priority in [-1, 101] {
        let mut row = rule(1, &conditions);
        row.priority = priority;
        assert!(diagnose(mailbox(), &[row]).is_err());
    }
    assert!(diagnose(mailbox(), &[rule(0, &conditions)]).is_err());
    assert!(diagnose(mailbox(), &[rule(1, &conditions), rule(1, &conditions)]).is_err());
    let mut rows = (1..=100)
        .map(|id| rule(id, &conditions))
        .collect::<Vec<_>>();
    assert!(diagnose(mailbox(), &rows).unwrap().is_empty());
    rows.push(rule(101, &conditions));
    assert!(diagnose(mailbox(), &rows).is_err());
}
