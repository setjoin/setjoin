//! Read-only Rule Health review for the authenticated primary mailbox owner.
//! Supply the live scope independently of the complete, server-loaded snapshot.
//! A confirmed plan describes intent only. No edits or dismissals are persisted.

use crate::health::cleanup;
pub use crate::health::{
    cleanup::{Action as Choice, Dismissal, Offer, Plan, Rejection, Scope, Snapshot},
    Finding, InvalidSnapshot, PersonalRule,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupAction {
    NarrowOrExclude,
    Disable,
    Delete,
    Reorder,
    Merge,
    Dismiss,
}

impl From<Choice> for CleanupAction {
    fn from(choice: Choice) -> Self {
        match choice {
            Choice::Narrow | Choice::ExcludeProtected => Self::NarrowOrExclude,
            Choice::Disable => Self::Disable,
            Choice::Delete => Self::Delete,
            Choice::Reorder => Self::Reorder,
            Choice::Merge => Self::Merge,
            Choice::Dismiss => Self::Dismiss,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub finding: Finding,
    pub actions: Vec<Descriptor>,
}

/// Display one action but retain the exact offers for independent confirmation.
/// In particular, opening NarrowOrExclude never selects a default edit.
#[derive(Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub action: CleanupAction,
    pub choices: Vec<Offer>,
}

// Delivery breaks priority ties by ID. Only a strictly higher priority qualifies
// for cleanup. The engine returns the first covering stop in delivery order, so
// a tie cannot hide a qualifying earlier stop.
fn eligible(finding: Finding, rules: &[PersonalRule<'_>]) -> bool {
    let Finding::Shadowed { rule_id, by } = finding else {
        return true;
    };
    let priority = |id| rules.iter().find(|r| r.id == id).map(|r| r.priority);
    priority(by)
        .zip(priority(rule_id))
        .is_some_and(|(stop, target)| stop < target)
}

/// Return findings in delivery order. The scoped planner validates every row
/// and applies scoped dismissals through [crate::health::diagnose]. It checks
/// `rescues >= 3 && rescues * 10 >= matches` in widened integers. Zero matches
/// preclude regret and require 60 continuous enabled days for a dead finding.
/// Shadow proofs use stable equality conjunctions in delivery order.
pub fn diagnose(scope: Scope, snapshot: &Snapshot<'_>) -> Result<Vec<Diagnostic>, InvalidSnapshot> {
    let offers = cleanup::offers(scope, snapshot)?;
    let mut diagnostics = Vec::new();
    for group in offers.chunk_by(|a, b| a.finding == b.finding) {
        let finding = group.first().ok_or(InvalidSnapshot)?.finding;
        if !eligible(finding, snapshot.rules) {
            continue;
        }
        let mut actions: Vec<Descriptor> = Vec::new();
        for &offer in group {
            let action = CleanupAction::from(offer.action);
            if let Some(existing) = actions.iter_mut().find(|d| d.action == action) {
                existing.choices.push(offer);
            } else {
                actions.push(Descriptor {
                    action,
                    choices: vec![offer],
                });
            }
        }
        diagnostics.push(Diagnostic { finding, actions });
    }
    Ok(diagnostics)
}

/// Recheck the displayed choice against fresh evidence and the user's explicit
/// confirmation. Even a dismissal must still have an eligible finding.
pub fn confirm(
    scope: Scope,
    current: &Snapshot<'_>,
    requested: Offer,
    confirmed: Option<Offer>,
) -> Result<Plan, Rejection> {
    let plan = cleanup::plan(scope, current, requested, confirmed)?;
    if !eligible(requested.finding, current.rules) {
        return Err(Rejection::Unavailable);
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use setjoin_contracts::ids::{ActorId, MailboxId};
    use setjoin_edge_contract::generated::{RuleConditionProgram, RunOn};
    use std::slice::from_ref;
    use std::time::Duration;

    const SIXTY_DAYS: Duration = Duration::from_secs(60 * 86_400);

    fn owner() -> Scope {
        Scope {
            tenant_id: 11,
            owner: ActorId::new(23).unwrap(),
            mailbox: MailboxId::new(41).unwrap(),
        }
    }

    fn all_mail() -> RuleConditionProgram {
        RuleConditionProgram::RuleConditionNodeArray(Vec::new())
    }

    fn rule(id: i64, priority: i32, conditions: &RuleConditionProgram) -> PersonalRule<'_> {
        PersonalRule {
            mailbox: owner().mailbox,
            id,
            priority,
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

    fn snapshot<'a>(rules: &'a [PersonalRule<'a>]) -> Snapshot<'a> {
        Snapshot {
            scope: owner(),
            revision: 5,
            rules,
            dismissals: &[],
        }
    }

    fn findings(rules: &[PersonalRule<'_>]) -> Vec<Finding> {
        diagnose(owner(), &snapshot(rules))
            .unwrap()
            .into_iter()
            .map(|entry| entry.finding)
            .collect()
    }

    #[test]
    fn regret_requires_both_thresholds_without_rounding_or_overflow() {
        let any = all_mail();
        for (matches, rescues, expected) in [
            (0, 0, false),
            (10, 2, false),
            (30, 3, true),
            (31, 3, false),
            (1_000, 99, false),
            (1_000, 100, true),
            (1_000, 101, true),
            (i64::MAX, i64::MAX / 10, false),
            (i64::MAX, i64::MAX / 10 + 1, true),
            (i64::MAX, i64::MAX, true),
        ] {
            let mut row = rule(1, 0, &any);
            row.match_count = matches;
            row.rescue_count = rescues;
            let regret = Finding::HighRegret { rule_id: 1 };
            assert_eq!(
                findings(&[row]),
                expected.then_some(regret).as_slice(),
                "{rescues} rescues in {matches} matches"
            );
        }
    }

    #[test]
    fn dead_needs_proven_continuous_enablement_and_zero_matches() {
        let any = all_mail();
        let mut row = rule(1, 0, &any);
        for age in [
            None,
            Some(Duration::from_secs(59 * 86_400)),
            Some(SIXTY_DAYS - Duration::from_nanos(1)),
        ] {
            row.enabled_for = age;
            assert!(findings(from_ref(&row)).is_empty());
        }
        row.enabled_for = Some(SIXTY_DAYS);
        assert_eq!(findings(from_ref(&row)), [Finding::Dead { rule_id: 1 }]);
        row.match_count = 1;
        assert!(findings(&[row]).is_empty());
    }

    #[test]
    fn first_covering_stop_wins_independently_of_input_order() {
        let sender = json!({"field":"from_addr","op":"equals","value":"a@example.org"});
        let subject = json!({"field":"subject","op":"equals","value":"report"});
        let broad = serde_json::from_value(sender.clone()).unwrap();
        let narrow = serde_json::from_value(json!([
            subject, {"operator":"AND","conditions":[sender]}
        ]))
        .unwrap();
        let mut first = rule(8, 0, &broad);
        first.stop_processing = true;
        first.run_on = RunOn::Both;
        let mut second = rule(5, 1, &narrow);
        second.stop_processing = true;
        let mut rows = [rule(2, 2, &narrow), second, first];
        let expected = [
            Finding::Shadowed { rule_id: 5, by: 8 },
            Finding::Shadowed { rule_id: 2, by: 8 },
        ];
        assert_eq!(findings(&rows), expected);
        rows.reverse();
        assert_eq!(findings(&rows), expected);
        rows[0].stop_processing = false;
        assert_eq!(findings(&rows), [Finding::Shadowed { rule_id: 2, by: 5 }]);
        rows[1].priority = 3;
        assert!(findings(&rows).is_empty());
    }

    #[test]
    fn shadow_proof_trims_only_sql_header_whitespace() {
        let shadow = Finding::Shadowed { rule_id: 2, by: 8 };
        for (field, stop, later, expected) in [
            (
                "to_or_cc",
                " \t\ra@example.org\n\x0c\x0b",
                "a@example.org",
                true,
            ),
            ("to_or_cc", "a@example.org", "\ta@example.org ", true),
            (
                "list_id",
                " news.example.org ",
                "\nnews.example.org\t",
                true,
            ),
            ("to_or_cc", " a@example.org ", "b@example.org", false),
            ("to_or_cc", "a@example.org", "a@ example.org", false),
            ("to_or_cc", "a@example.org", "\u{a0}a@example.org", false),
            ("list_id", " news.example.org ", "other.example.org", false),
            ("from_addr", " a@example.org ", "a@example.org", false),
            ("subject", " report ", "report", false),
            ("subject", "weekly", "report", false), // Only the body matches this value.
        ] {
            let broad = serde_json::from_value(json!({
                "field":field,"op":"equals","value":stop
            }))
            .unwrap();
            let narrow = serde_json::from_value(json!({"operator":"AND","conditions":[
                {"field":field,"op":"equals","value":later},
                {"field":"body","op":"equals","value":"weekly"}
            ]}))
            .unwrap();
            let mut first = rule(8, 0, &broad);
            first.stop_processing = true;
            assert_eq!(
                findings(&[rule(2, 1, &narrow), first]),
                expected.then_some(shadow).as_slice(),
                "{field} {stop:?} vs {later:?}"
            );
        }
    }

    #[test]
    fn extra_conditions_can_narrow_a_shadowed_rule_but_cannot_prove_a_stop() {
        let sender = json!({"field":"from_addr","op":"equals","value":"a@example.org"});
        let subject = json!({"field":"subject","op":"contains","value":"report"});
        let attached = json!({"field":"has_attachments","op":"is_true"});
        let either = json!({"operator":"OR","conditions":[subject, attached]});
        let broad = serde_json::from_value(sender.clone()).unwrap();
        let mut stop = rule(8, 0, &broad);
        stop.stop_processing = true;
        let shadow = Finding::Shadowed { rule_id: 2, by: 8 };
        for program in [
            json!([subject, sender]),
            json!({"operator":"AND","conditions":[sender, either]}),
            json!([{"operator":"NOT","conditions":[subject]}, {"conditions":[sender]}]),
        ] {
            let narrow = serde_json::from_value(program).unwrap();
            let mut rows = [rule(2, 1, &narrow), stop.clone()];
            assert_eq!(findings(&rows), [shadow]);
            rows[0].conditions = &broad;
            rows[1].conditions = &narrow;
            assert!(findings(&rows).is_empty());
        }

        let any = all_mail();
        let conditional = serde_json::from_value(json!({
            "operator":"OR","conditions":[sender, subject]
        }))
        .unwrap();
        stop.conditions = &any;
        let mut rows = [rule(2, 1, &conditional), stop];
        let review = diagnose(owner(), &snapshot(&rows)).unwrap();
        let merge = offered(&review, shadow, Choice::Merge);
        rows[1].conditions = &broad;
        assert_eq!(
            confirm(owner(), &snapshot(&rows), merge, Some(merge)),
            Err(Rejection::Unavailable)
        );
    }

    #[test]
    fn partial_overlap_or_unproven_conditions_cannot_shadow() {
        let sender = json!({"field":"sender_domain","op":"equals","value":"example.org"});
        let subject = json!({"field":"subject","op":"equals","value":"report"});
        let broad = serde_json::from_value(sender.clone()).unwrap();
        for other in [
            json!([sender, subject]),
            json!({"field":"sender_domain","op":"equals","value":"other.example"}),
            json!({"operator":"NOT","conditions":[sender]}),
            json!({"field":"protected","op":"is_true"}),
        ] {
            let condition = serde_json::from_value(other).unwrap();
            let mut first = rule(1, 0, &condition);
            first.stop_processing = true;
            assert!(findings(&[first, rule(2, 1, &broad)]).is_empty());
        }
        let either = serde_json::from_value(json!({
            "operator":"OR","conditions":[sender, subject]
        }))
        .unwrap();
        let mut first = rule(1, 0, &broad);
        first.stop_processing = true;
        assert!(findings(&[first, rule(2, 1, &either)]).is_empty());
    }

    #[test]
    fn disabled_and_client_only_rules_neither_block_nor_receive_findings() {
        let any = all_mail();
        let mut rows = [rule(1, 0, &any), rule(2, 1, &any), rule(3, 2, &any)];
        rows[0].stop_processing = true;
        rows[0].enabled_for = Some(SIXTY_DAYS);
        rows[1].stop_processing = true;
        rows[1].match_count = 30;
        rows[1].rescue_count = 3;
        rows[0].enabled = false;
        rows[1].run_on = RunOn::Client;
        assert!(findings(&rows).is_empty());
        rows[0].enabled = true;
        rows[0].run_on = RunOn::Client;
        rows[1].enabled = false;
        rows[1].run_on = RunOn::Server;
        assert!(findings(&rows).is_empty());
        rows[2].stop_processing = true;
        rows[2].priority = 0;
        rows[0].priority = 3;
        assert!(findings(&rows).is_empty());
    }

    fn review_rules(any: &RuleConditionProgram) -> [PersonalRule<'_>; 2] {
        let mut first = rule(1, 0, any);
        first.stop_processing = true;
        first.match_count = 30;
        first.rescue_count = 3;
        let mut second = rule(2, 1, any);
        second.enabled_for = Some(SIXTY_DAYS);
        [first, second]
    }

    fn offered(review: &[Diagnostic], finding: Finding, choice: Choice) -> Offer {
        review
            .iter()
            .flat_map(|entry| &entry.actions)
            .flat_map(|descriptor| &descriptor.choices)
            .find(|offer| offer.finding == finding && offer.action == choice)
            .copied()
            .unwrap()
    }

    #[test]
    fn grouped_actions_still_require_the_exact_choice_for_each_finding() {
        use CleanupAction::*;
        let any = all_mail();
        let rows = review_rules(&any);
        let current = snapshot(&rows);
        let review = diagnose(owner(), &current).unwrap();
        let expected = [
            (
                Finding::HighRegret { rule_id: 1 },
                vec![NarrowOrExclude, Dismiss],
            ),
            (Finding::Dead { rule_id: 2 }, vec![Disable, Delete, Dismiss]),
            (
                Finding::Shadowed { rule_id: 2, by: 1 },
                vec![Reorder, Merge, Dismiss],
            ),
        ];
        assert_eq!(review.len(), expected.len());
        for (diagnostic, (finding, actions)) in review.iter().zip(expected) {
            assert_eq!(diagnostic.finding, finding);
            let actual: Vec<_> = diagnostic.actions.iter().map(|d| d.action).collect();
            assert_eq!(actual, actions);
            let rule_id = match finding {
                Finding::HighRegret { rule_id }
                | Finding::Dead { rule_id }
                | Finding::Shadowed { rule_id, .. } => rule_id,
            };
            let key = Dismissal {
                scope: owner(),
                rule_id,
            };
            for &offer in diagnostic.actions.iter().flat_map(|d| &d.choices) {
                assert_eq!(offer.finding, finding);
                assert_eq!(
                    confirm(owner(), &current, offer, None),
                    Err(Rejection::Unconfirmed)
                );
                let plan = confirm(owner(), &current, offer, Some(offer)).unwrap();
                if offer.action == Choice::Dismiss {
                    assert_eq!(plan, Plan::Dismiss(key));
                } else {
                    assert_eq!(plan, Plan::Change(offer));
                }
            }
        }
        let choices = &review[0].actions[0].choices;
        assert_eq!(choices.len(), 2);
        assert_eq!(choices[0].action, Choice::Narrow);
        assert_eq!(choices[1].action, Choice::ExcludeProtected);
        assert_eq!(
            confirm(owner(), &current, choices[0], Some(choices[1])),
            Err(Rejection::Unconfirmed)
        );
        assert_eq!(diagnose(owner(), &current).unwrap(), review);
        assert!(rows.iter().all(|row| row.enabled && !row.dismissed));
    }

    #[test]
    fn dismissal_suppresses_all_findings_for_one_rule_only_after_reload() {
        let any = all_mail();
        let rows = review_rules(&any);
        let current = snapshot(&rows);
        let review = diagnose(owner(), &current).unwrap();
        let dismiss = offered(&review, Finding::Dead { rule_id: 2 }, Choice::Dismiss);
        let key = Dismissal {
            scope: owner(),
            rule_id: 2,
        };
        assert_eq!(
            confirm(owner(), &current, dismiss, Some(dismiss)),
            Ok(Plan::Dismiss(key))
        );
        assert_eq!(diagnose(owner(), &current).unwrap().len(), 3);
        let reloaded = Snapshot {
            dismissals: from_ref(&key),
            ..snapshot(&rows)
        };
        assert_eq!(diagnose(owner(), &reloaded).unwrap(), review[..1]);
        assert_eq!(
            confirm(owner(), &reloaded, dismiss, Some(dismiss)),
            Err(Rejection::Unavailable)
        );
        let first_key = Dismissal { rule_id: 1, ..key };
        let hidden_stop = Snapshot {
            dismissals: from_ref(&first_key),
            ..snapshot(&rows)
        };
        assert_eq!(diagnose(owner(), &hidden_stop).unwrap(), review[1..]);
    }

    #[test]
    fn forged_stale_and_equal_priority_merges_are_denied() {
        let any = all_mail();
        let mut rows = review_rules(&any);
        let current = snapshot(&rows);
        let review = diagnose(owner(), &current).unwrap();
        let shadow = Finding::Shadowed { rule_id: 2, by: 1 };
        let merge = offered(&review, shadow, Choice::Merge);
        for forged in [
            Offer {
                finding: Finding::Shadowed { rule_id: 2, by: 9 },
                ..merge
            },
            Offer {
                action: Choice::Delete,
                ..merge
            },
            Offer {
                revision: 4,
                ..merge
            },
        ] {
            assert_eq!(
                confirm(owner(), &current, forged, Some(forged)),
                Err(Rejection::Unavailable)
            );
        }
        // ID still orders the stop first, but the priority is now tied.
        rows[1].priority = 0;
        let tied = snapshot(&rows);
        assert_eq!(diagnose(owner(), &tied).unwrap(), review[..2]);
        assert_eq!(
            confirm(owner(), &tied, merge, Some(merge)),
            Err(Rejection::Unavailable)
        );
        rows[1].priority = 1;
        rows[0].stop_processing = false;
        assert_eq!(
            confirm(owner(), &snapshot(&rows), merge, Some(merge)),
            Err(Rejection::Unavailable)
        );
    }

    #[test]
    fn mismatched_tenant_user_or_mailbox_cannot_read_confirm_or_hide() {
        let any = all_mail();
        let rows = review_rules(&any);
        let current = snapshot(&rows);
        let review = diagnose(owner(), &current).unwrap();
        let delete = offered(&review, Finding::Dead { rule_id: 2 }, Choice::Delete);
        for foreign in [
            Scope {
                tenant_id: 12,
                ..owner()
            },
            Scope {
                owner: ActorId::new(24).unwrap(),
                ..owner()
            },
            Scope {
                mailbox: MailboxId::new(42).unwrap(),
                ..owner()
            },
        ] {
            assert_eq!(diagnose(foreign, &current), Err(InvalidSnapshot));
            assert_eq!(
                confirm(foreign, &current, delete, Some(delete)),
                Err(Rejection::InvalidSnapshot)
            );
            let forged = Offer {
                scope: foreign,
                ..delete
            };
            assert_eq!(
                confirm(owner(), &current, forged, Some(forged)),
                Err(Rejection::Unavailable)
            );
            let foreign_key = Dismissal {
                scope: foreign,
                rule_id: 2,
            };
            let mixed = Snapshot {
                dismissals: from_ref(&foreign_key),
                ..snapshot(&rows)
            };
            assert_eq!(diagnose(owner(), &mixed), Err(InvalidSnapshot));
            assert_eq!(
                confirm(owner(), &mixed, delete, Some(delete)),
                Err(Rejection::InvalidSnapshot)
            );
        }
    }

    #[test]
    fn one_bad_row_rejects_the_entire_review_even_if_hidden() {
        let any = all_mail();
        let mut rows = review_rules(&any);
        let valid = rows[1].clone();
        for (matches, rescues) in [(0, 3), (1, 2), (-1, 0), (1, -1)] {
            rows[1].match_count = matches;
            rows[1].rescue_count = rescues;
            assert_eq!(diagnose(owner(), &snapshot(&rows)), Err(InvalidSnapshot));
        }
        rows[1] = valid;
        rows[1].dismissed = true;
        rows[1].enabled = false;
        rows[1].id = 1;
        assert_eq!(diagnose(owner(), &snapshot(&rows)), Err(InvalidSnapshot));
        rows[1].id = 2;
        rows[1].mailbox = MailboxId::new(42).unwrap();
        assert_eq!(diagnose(owner(), &snapshot(&rows)), Err(InvalidSnapshot));
    }

    #[test]
    fn missing_authority_revision_and_inconsistent_dismissals_fail_closed() {
        let any = all_mail();
        let rows = review_rules(&any);
        let mut current = snapshot(&rows);
        current.scope.tenant_id = 0;
        assert_eq!(diagnose(current.scope, &current), Err(InvalidSnapshot));
        current.scope = owner();
        current.revision = 0;
        assert_eq!(diagnose(owner(), &current), Err(InvalidSnapshot));
        let key = Dismissal {
            scope: owner(),
            rule_id: 1,
        };
        for keys in [vec![key, key], vec![Dismissal { rule_id: 3, ..key }]] {
            let invalid = Snapshot {
                dismissals: &keys,
                ..snapshot(&rows)
            };
            assert_eq!(diagnose(owner(), &invalid), Err(InvalidSnapshot));
        }
    }
}
