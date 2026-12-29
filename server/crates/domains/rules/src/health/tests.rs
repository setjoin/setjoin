use super::*;
use cleanup::{offers, plan, Action, Dismissal, Offer, Plan, Rejection, Scope, Snapshot};
use serde_json::json;
use setjoin_contracts::ids::ActorId;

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
    for row in &mut rows {
        row.mailbox = MailboxId::new(8).unwrap();
    }
    assert!(diagnose(mailbox(), &rows).is_err());
}

fn scope() -> Scope {
    Scope {
        tenant_id: 1,
        owner: ActorId::new(2).unwrap(),
        mailbox: mailbox(),
    }
}

fn snapshot<'a>(rules: &'a [PersonalRule<'a>]) -> Snapshot<'a> {
    Snapshot {
        scope: scope(),
        revision: 7,
        rules,
        dismissals: &[],
    }
}

fn offer(finding: Finding, action: Action) -> Offer {
    Offer {
        scope: scope(),
        revision: 7,
        finding,
        action,
    }
}

#[test]
fn offers_follow_delivery_order_and_only_confirm_the_exact_cleanup() {
    let conditions = all_mail();
    let mut first = rule(9, &conditions);
    first.priority = 0;
    first.stop_processing = true;
    first.match_count = 30;
    first.rescue_count = 3;
    let mut later = rule(1, &conditions);
    later.enabled_for = Some(Duration::from_secs(60 * 86_400));
    let rows = [later, first];
    let current = snapshot(&rows);
    let regret = Finding::HighRegret { rule_id: 9 };
    let dead = Finding::Dead { rule_id: 1 };
    let shadow = Finding::Shadowed { rule_id: 1, by: 9 };
    let expected = [
        offer(regret, Action::Narrow),
        offer(regret, Action::ExcludeProtected),
        offer(regret, Action::Dismiss),
        offer(dead, Action::Disable),
        offer(dead, Action::Delete),
        offer(dead, Action::Dismiss),
        offer(shadow, Action::Reorder),
        offer(shadow, Action::Merge),
        offer(shadow, Action::Dismiss),
    ];
    assert_eq!(offers(scope(), &current).unwrap(), expected);
    for item in expected {
        assert_eq!(
            plan(scope(), &current, item, None),
            Err(Rejection::Unconfirmed)
        );
        if item.action != Action::Dismiss {
            assert_eq!(
                plan(scope(), &current, item, Some(item)),
                Ok(Plan::Change(item))
            );
        }
    }
    let delete = offer(dead, Action::Delete);
    assert_eq!(
        plan(
            scope(),
            &current,
            delete,
            Some(offer(dead, Action::Disable))
        ),
        Err(Rejection::Unconfirmed)
    );
    for forged in [
        offer(regret, Action::Delete),
        offer(dead, Action::Merge),
        offer(shadow, Action::Narrow),
        offer(Finding::Shadowed { rule_id: 1, by: 5 }, Action::Merge),
        offer(Finding::Dead { rule_id: 9 }, Action::Delete),
        Offer {
            revision: 6,
            ..delete
        },
    ] {
        assert_eq!(
            plan(scope(), &current, forged, Some(forged)),
            Err(Rejection::Unavailable)
        );
    }
}

#[test]
fn delivery_id_tiebreak_cannot_authorize_shadow_cleanup() {
    let conditions = all_mail();
    let mut rows = [rule(1, &conditions), rule(2, &conditions)];
    rows[0].stop_processing = true;
    rows[0].priority = 0;
    let shadow = Finding::Shadowed { rule_id: 2, by: 1 };
    let choices = [Action::Reorder, Action::Merge, Action::Dismiss].map(|a| offer(shadow, a));
    assert_eq!(offers(scope(), &snapshot(&rows)).unwrap(), choices);

    rows[0].priority = rows[1].priority;
    assert_eq!(diagnose(mailbox(), &rows).unwrap(), [shadow]);
    let tied = snapshot(&rows);
    assert_eq!(offers(scope(), &tied), Ok(vec![]));
    for choice in choices {
        assert_eq!(
            plan(scope(), &tied, choice, Some(choice)),
            Err(Rejection::Unavailable)
        );
    }
}

#[test]
fn reloaded_dismissal_hides_all_findings_for_one_rule_and_preserves_its_stop() {
    let conditions = all_mail();
    let mut first = rule(1, &conditions);
    first.stop_processing = true;
    first.enabled_for = Some(Duration::MAX);
    let mut second = first.clone();
    second.id = 2;
    first.priority = 0;
    let rows = [second, first];
    let current = snapshot(&rows);
    let dismiss = offer(Finding::Dead { rule_id: 1 }, Action::Dismiss);
    let key = Dismissal {
        scope: scope(),
        rule_id: 1,
    };
    assert_eq!(
        plan(scope(), &current, dismiss, Some(dismiss)),
        Ok(Plan::Dismiss(key))
    );
    let saved = [key];
    let reloaded = Snapshot {
        dismissals: &saved,
        ..snapshot(&rows)
    };
    let shadow = Finding::Shadowed { rule_id: 2, by: 1 };
    let visible = offers(scope(), &reloaded).unwrap();
    assert_eq!(visible.len(), 6);
    assert!(visible.contains(&offer(shadow, Action::Merge)));
    assert!(visible.contains(&offer(Finding::Dead { rule_id: 2 }, Action::Disable)));
    assert_eq!(
        plan(scope(), &reloaded, dismiss, Some(dismiss)),
        Err(Rejection::Unavailable)
    );

    let hide_second = offer(shadow, Action::Dismiss);
    let second_key = Dismissal {
        scope: scope(),
        rule_id: 2,
    };
    assert_eq!(
        plan(scope(), &reloaded, hide_second, Some(hide_second)),
        Ok(Plan::Dismiss(second_key))
    );
    let both = [key, second_key];
    let next = Snapshot {
        revision: 8,
        dismissals: &both,
        ..snapshot(&rows)
    };
    assert!(offers(scope(), &next).unwrap().is_empty());
    assert!(rows.iter().all(|row| !row.dismissed));
}

#[test]
fn confirmation_rechecks_live_reachability_and_scope() {
    let conditions = all_mail();
    let mut first = rule(1, &conditions);
    first.priority = 0;
    first.stop_processing = true;
    let later = rule(2, &conditions);
    let rows = [first.clone(), later.clone()];
    let current = snapshot(&rows);
    let merge = offer(Finding::Shadowed { rule_id: 2, by: 1 }, Action::Merge);
    assert!(offers(scope(), &current).unwrap().contains(&merge));
    for foreign in [
        Scope {
            tenant_id: 2,
            ..scope()
        },
        Scope {
            owner: ActorId::new(3).unwrap(),
            ..scope()
        },
        Scope {
            mailbox: MailboxId::new(8).unwrap(),
            ..scope()
        },
    ] {
        assert_eq!(offers(foreign, &current), Err(InvalidSnapshot));
        let forged = Offer {
            scope: foreign,
            ..merge
        };
        assert_eq!(
            plan(scope(), &current, forged, Some(forged)),
            Err(Rejection::Unavailable)
        );
        let keys = [Dismissal {
            scope: foreign,
            rule_id: 2,
        }];
        let mixed = Snapshot {
            dismissals: &keys,
            ..snapshot(&rows)
        };
        assert_eq!(offers(scope(), &mixed), Err(InvalidSnapshot));
    }
    first.stop_processing = false;
    let changed = [first, later.clone()];
    assert_eq!(
        plan(scope(), &snapshot(&changed), merge, Some(merge)),
        Err(Rejection::Unavailable)
    );
    let mut foreign = rule(3, &conditions);
    foreign.mailbox = MailboxId::new(8).unwrap();
    let mixed = [later, foreign];
    assert_eq!(
        plan(scope(), &snapshot(&mixed), merge, Some(merge)),
        Err(Rejection::InvalidSnapshot)
    );
}

#[test]
fn invalid_state_or_dismissal_inventory_rejects_the_snapshot() {
    let conditions = all_mail();
    let rows = [rule(1, &conditions)];
    let invalid = Scope {
        tenant_id: 0,
        ..scope()
    };
    assert_eq!(
        offers(
            invalid,
            &Snapshot {
                scope: invalid,
                ..snapshot(&rows)
            }
        ),
        Err(InvalidSnapshot)
    );
    assert_eq!(
        offers(
            scope(),
            &Snapshot {
                revision: 0,
                ..snapshot(&rows)
            }
        ),
        Err(InvalidSnapshot)
    );
    let key = Dismissal {
        scope: scope(),
        rule_id: 1,
    };
    for keys in [
        vec![key, key],
        vec![Dismissal { rule_id: 2, ..key }],
        vec![key; 101],
    ] {
        assert_eq!(
            offers(
                scope(),
                &Snapshot {
                    dismissals: &keys,
                    ..snapshot(&rows)
                }
            ),
            Err(InvalidSnapshot)
        );
    }
}

#[test]
fn full_inventory_accepts_one_dismissal_per_rule() {
    let conditions = all_mail();
    let rows = (1..=100)
        .map(|id| {
            let mut row = rule(id, &conditions);
            row.priority = if id == 1 { 0 } else { 1 };
            row.enabled_for = Some(Duration::MAX);
            row.stop_processing = true;
            row
        })
        .collect::<Vec<_>>();
    let keys = (1..=100)
        .map(|rule_id| Dismissal {
            scope: scope(),
            rule_id,
        })
        .collect::<Vec<_>>();
    // All rules are dead and the first stop shadows the 99 successors.
    assert_eq!(offers(scope(), &snapshot(&rows)).unwrap().len(), 597);
    let current = Snapshot {
        dismissals: &keys,
        ..snapshot(&rows)
    };
    assert!(offers(scope(), &current).unwrap().is_empty());
}

#[test]
fn malformed_operands_in_hidden_rows_block_the_whole_review() {
    let conditions = all_mail();
    let mut dead = rule(1, &conditions);
    dead.enabled_for = Some(Duration::MAX);
    let check = |program: &RuleConditionProgram| {
        let mut hidden = rule(2, program);
        hidden.enabled = false;
        hidden.dismissed = true;
        let rows = [dead.clone(), hidden];
        assert_eq!(offers(scope(), &snapshot(&rows)), Err(InvalidSnapshot));
    };
    check(&serde_json::from_value(json!({"field":"list_id","op":"equals","value":""})).unwrap());
    for number in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        check(&RuleConditionProgram::RuleConditionNodeArray(vec![
            RuleConditionNode::RuleConditionLeaf(RuleConditionLeaf {
                field: "spam_score".into(),
                op: "gt".into(),
                value: Some(RuleConditionValue::Float64(number)),
            }),
        ]));
    }
}

#[test]
fn condition_budgets_include_group_roots_and_escaped_json_bytes() {
    let check = |value| {
        let program = serde_json::from_value(value).unwrap();
        diagnose(mailbox(), &[rule(1, &program)])
    };
    let leaf = json!({"field":"subject","op":"equals","value":"x"});
    let mut nested = leaf.clone();
    for _ in 0..8 {
        nested = json!({"conditions":[nested]});
    }
    assert!(check(nested.clone()).is_ok());
    assert_eq!(check(json!({"conditions":[nested]})), Err(InvalidSnapshot));
    assert!(check(json!({"conditions":vec![leaf.clone(); 19]})).is_ok());
    assert_eq!(
        check(json!({"conditions":vec![leaf; 20]})),
        Err(InvalidSnapshot)
    );
    let subject = |text: &str| json!({"field":"subject","op":"equals","value":text});
    let room = 16_384 - serde_json::to_vec(&subject("")).unwrap().len();
    assert!(check(subject(&"x".repeat(room))).is_ok());
    assert_eq!(check(subject(&"x".repeat(room + 1))), Err(InvalidSnapshot));
    assert_eq!(check(subject(&"\n".repeat(room))), Err(InvalidSnapshot));
    assert_eq!(check(subject("a\0b")), Err(InvalidSnapshot));
}
