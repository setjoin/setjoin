//! Smart Rules #804, from personal rule evidence to confirmation and snapshot reload.

use std::slice::from_ref;
use std::time::Duration;

use serde_json::json;
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_edge_contract::generated::{RuleConditionProgram, RunOn};
use setjoin_rules::rule_health::{
    confirm, diagnose, Choice, CleanupAction, Dismissal, Finding, InvalidSnapshot, Offer,
    PersonalRule, Plan, Rejection, Scope, Snapshot,
};

const SIXTY_DAYS: Duration = Duration::from_secs(60 * 86_400);

fn owner() -> Scope {
    Scope {
        tenant_id: 12,
        owner: ActorId::new(34).unwrap(),
        mailbox: MailboxId::new(56).unwrap(),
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
        conditions,
        run_on: RunOn::Server,
        enabled: true,
        enabled_for: None,
        match_count: 0,
        rescue_count: 0,
        stop_processing: false,
        dismissed: false,
    }
}

fn snapshot<'a>(rules: &'a [PersonalRule<'a>]) -> Snapshot<'a> {
    Snapshot {
        scope: owner(),
        revision: 7,
        rules,
        dismissals: &[],
    }
}

fn findings(current: &Snapshot<'_>) -> Vec<Finding> {
    diagnose(owner(), current)
        .unwrap()
        .into_iter()
        .map(|entry| entry.finding)
        .collect()
}

fn offered(current: &Snapshot<'_>, finding: Finding, action: Choice) -> Offer {
    diagnose(owner(), current)
        .unwrap()
        .iter()
        .find(|entry| entry.finding == finding)
        .unwrap()
        .actions
        .iter()
        .flat_map(|descriptor| &descriptor.choices)
        .find(|offer| offer.action == action)
        .copied()
        .unwrap()
}

#[test]
fn high_regret_checks_both_thresholds_without_rounding_or_overflow() {
    let any = all_mail();
    let mut row = rule(1, 0, &any);
    for (matches, rescues, qualifies) in [
        (0, 0, false),
        (2, 2, false),
        (20, 2, false),
        (29, 3, true),
        (30, 3, true),
        (31, 3, false),
        (10_001, 1_000, false),
        (10_001, 1_001, true),
        (i64::MAX, i64::MAX / 10, false),
        (i64::MAX, i64::MAX / 10 + 1, true),
        (i64::MAX, i64::MAX, true),
    ] {
        row.match_count = matches;
        row.rescue_count = rescues;
        let expected = qualifies.then_some(Finding::HighRegret { rule_id: 1 });
        assert_eq!(
            findings(&snapshot(from_ref(&row))),
            expected.as_slice(),
            "{rescues} rescues in {matches} matches"
        );
    }
}

#[test]
fn narrowing_and_excluding_protected_mail_require_distinct_confirmations() {
    let any = all_mail();
    let mut row = rule(1, 0, &any);
    row.match_count = 30;
    row.rescue_count = 3;
    let current = snapshot(from_ref(&row));
    let review = diagnose(owner(), &current).unwrap();
    let group = &review[0].actions[0];
    assert_eq!(group.action, CleanupAction::NarrowOrExclude);
    let narrow = Offer {
        scope: owner(),
        revision: current.revision,
        finding: Finding::HighRegret { rule_id: 1 },
        action: Choice::Narrow,
    };
    let exclude = Offer {
        action: Choice::ExcludeProtected,
        ..narrow
    };
    assert_eq!(group.choices, [narrow, exclude]);
    assert_eq!(
        confirm(owner(), &current, narrow, Some(exclude)),
        Err(Rejection::Unconfirmed)
    );
    assert_eq!(
        confirm(owner(), &current, exclude, Some(exclude)),
        Ok(Plan::Change(exclude))
    );
    row.match_count += 1;
    assert_eq!(
        confirm(owner(), &snapshot(from_ref(&row)), exclude, Some(exclude)),
        Err(Rejection::Unavailable)
    );
}

#[test]
fn dead_requires_a_continuous_sixty_day_interval_and_no_matches() {
    let any = all_mail();
    let mut row = rule(2, 0, &any);
    let tick = Duration::from_nanos(1);
    for (age, matches, dead) in [
        (None, 0, false),
        (Some(SIXTY_DAYS - tick), 0, false),
        (Some(SIXTY_DAYS), 0, true),
        (Some(SIXTY_DAYS + tick), 0, true),
        (Some(SIXTY_DAYS + tick), 1, false),
        (Some(Duration::ZERO), 0, false),
    ] {
        row.enabled_for = age;
        row.match_count = matches;
        let expected = dead.then_some(Finding::Dead { rule_id: 2 });
        assert_eq!(
            findings(&snapshot(from_ref(&row))),
            expected.as_slice(),
            "enabled for {age:?} with {matches} matches"
        );
    }
}

#[test]
fn shadow_confirmation_tracks_the_first_covering_stop_in_delivery_order() {
    let sender = json!({"field":"sender_domain","op":"equals","value":"example.org"});
    let subject = json!({"field":"subject","op":"equals","value":"report"});
    let broad = serde_json::from_value(sender.clone()).unwrap();
    let narrow = serde_json::from_value(json!([sender, subject])).unwrap();
    let either = serde_json::from_value(json!({
        "operator":"OR","conditions":[sender, subject]
    }))
    .unwrap();
    let mut first = rule(8, 0, &broad);
    first.run_on = RunOn::Both;
    first.stop_processing = true;
    let mut second = rule(3, 1, &narrow);
    second.stop_processing = true;
    let mut rows = [rule(5, 2, &narrow), second, first];
    let current = snapshot(&rows);
    let shadow = Finding::Shadowed { rule_id: 5, by: 8 };
    assert_eq!(
        findings(&current),
        [Finding::Shadowed { rule_id: 3, by: 8 }, shadow]
    );
    let merge = offered(&current, shadow, Choice::Merge);
    assert_eq!(
        confirm(owner(), &current, merge, Some(merge)),
        Ok(Plan::Change(merge))
    );

    rows[2].stop_processing = false;
    let replacement = snapshot(&rows);
    let changed = Finding::Shadowed { rule_id: 5, by: 3 };
    assert_eq!(findings(&replacement), [changed]);
    assert_eq!(
        confirm(owner(), &replacement, merge, Some(merge)),
        Err(Rejection::Unavailable)
    );
    let reorder = offered(&replacement, changed, Choice::Reorder);
    // ID 3 still sorts first on a tie, but cleanup requires strictly higher priority.
    rows[1].priority = 2;
    assert!(findings(&snapshot(&rows)).is_empty());
    assert_eq!(
        confirm(owner(), &snapshot(&rows), reorder, Some(reorder)),
        Err(Rejection::Unavailable)
    );
    rows[1].priority = 3;
    assert!(findings(&snapshot(&rows)).is_empty());
    rows[1].priority = 1;
    for target in [&broad, &either] {
        rows[0].conditions = target;
        assert!(findings(&snapshot(&rows)).is_empty());
    }
}

#[test]
fn disabled_and_client_only_rules_neither_stop_delivery_nor_receive_findings() {
    let any = all_mail();
    let mut disabled = rule(1, 1, &any);
    disabled.enabled = false;
    disabled.stop_processing = true;
    disabled.enabled_for = Some(SIXTY_DAYS);
    let mut client = rule(2, 2, &any);
    client.run_on = RunOn::Client;
    client.stop_processing = true;
    client.match_count = 30;
    client.rescue_count = 3;
    let mut active = rule(3, 3, &any);
    active.stop_processing = true;
    active.enabled_for = Some(SIXTY_DAYS);
    let mut rows = [disabled, client, active];
    let expected = [Finding::Dead { rule_id: 3 }];
    assert_eq!(findings(&snapshot(&rows)), expected);
    rows[2].priority = 0;
    assert_eq!(findings(&snapshot(&rows)), expected);
    rows[0].enabled = true;
    rows[0].run_on = RunOn::Client;
    rows[1].enabled = false;
    rows[1].run_on = RunOn::Server;
    assert_eq!(findings(&snapshot(&rows)), expected);
    rows[2].priority = 3;
    assert_eq!(findings(&snapshot(&rows)), expected);
}

#[test]
fn a_matching_rule_id_and_revision_cannot_cross_tenant_owner_or_mailbox() {
    let any = all_mail();
    let mut row = rule(4, 0, &any);
    row.enabled_for = Some(SIXTY_DAYS);
    let current = snapshot(from_ref(&row));
    let dismiss = offered(&current, Finding::Dead { rule_id: 4 }, Choice::Dismiss);
    for foreign in [
        Scope {
            tenant_id: 13,
            ..owner()
        },
        Scope {
            owner: ActorId::new(35).unwrap(),
            ..owner()
        },
        Scope {
            mailbox: MailboxId::new(57).unwrap(),
            ..owner()
        },
    ] {
        assert_eq!(diagnose(foreign, &current), Err(InvalidSnapshot));
        assert_eq!(
            confirm(foreign, &current, dismiss, Some(dismiss)),
            Err(Rejection::InvalidSnapshot)
        );
        let other = Offer {
            scope: foreign,
            ..dismiss
        };
        assert_eq!(
            confirm(owner(), &current, other, Some(other)),
            Err(Rejection::Unavailable)
        );
        let keys = [Dismissal {
            scope: foreign,
            rule_id: 4,
        }];
        let mixed = Snapshot {
            dismissals: &keys,
            ..current
        };
        assert_eq!(diagnose(owner(), &mixed), Err(InvalidSnapshot));
        assert_eq!(
            confirm(owner(), &mixed, dismiss, Some(dismiss)),
            Err(Rejection::InvalidSnapshot)
        );
    }

    let mut hidden = rule(5, 1, &any);
    hidden.mailbox = MailboxId::new(57).unwrap();
    hidden.enabled = false;
    hidden.dismissed = true;
    let rows = [row, hidden];
    assert_eq!(diagnose(owner(), &snapshot(&rows)), Err(InvalidSnapshot));
}

fn confirmed_key(current: &Snapshot<'_>, offer: Offer, rule_id: i64) -> Dismissal {
    let Plan::Dismiss(key) = confirm(owner(), current, offer, Some(offer)).unwrap() else {
        panic!("expected a dismissal key");
    };
    assert_eq!(
        key,
        Dismissal {
            scope: owner(),
            rule_id
        }
    );
    key
}

#[test]
fn reloaded_dismissals_follow_the_rule_across_revisions_and_preserve_stops() {
    let any = all_mail();
    let mut stop = rule(1, 0, &any);
    stop.stop_processing = true;
    stop.enabled_for = Some(SIXTY_DAYS);
    let mut target = rule(2, 1, &any);
    target.enabled_for = Some(SIXTY_DAYS);
    let rows = [stop, target];
    let current = snapshot(&rows);
    let dead = Finding::Dead { rule_id: 1 };
    let sibling = Finding::Dead { rule_id: 2 };
    let shadow = Finding::Shadowed { rule_id: 2, by: 1 };
    let dismiss = offered(&current, dead, Choice::Dismiss);
    let delete = offered(&current, sibling, Choice::Delete);
    assert_eq!(
        confirm(owner(), &current, dismiss, None),
        Err(Rejection::Unconfirmed)
    );
    let key = confirmed_key(&current, dismiss, 1);
    assert_eq!(findings(&current), [dead, sibling, shadow]);

    // The caller reloads the confirmed key alongside new evidence for the same rule.
    let mut fresh = rows.clone();
    fresh[0].match_count = 30;
    fresh[0].rescue_count = 3;
    let next = Snapshot {
        revision: current.revision + 1,
        ..snapshot(&fresh)
    };
    assert_eq!(
        findings(&next),
        [Finding::HighRegret { rule_id: 1 }, sibling, shadow]
    );
    let reloaded = Snapshot {
        dismissals: from_ref(&key),
        ..next
    };
    assert_eq!(findings(&reloaded), [sibling, shadow]);
    assert_eq!(
        confirm(owner(), &reloaded, delete, Some(delete)),
        Err(Rejection::Unavailable)
    );
    let hide_target = offered(&reloaded, shadow, Choice::Dismiss);
    let keys = [key, confirmed_key(&reloaded, hide_target, 2)];
    let both = Snapshot {
        dismissals: &keys,
        ..reloaded
    };
    assert!(findings(&both).is_empty());
    assert_eq!(
        confirm(owner(), &both, hide_target, Some(hide_target)),
        Err(Rejection::Unavailable)
    );
}
