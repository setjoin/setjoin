use super::*;
use setjoin_edge_contract::generated::{
    ProtectedRuleMatch, RuleConditionGroup, RuleConditionOperator, RuleProtectionReason,
    RuleReplayMatch,
};

const NOW: SystemTime = SystemTime::UNIX_EPOCH;
const SENDER: &str = "news@example.org";
const LIST: &str = "news.example.org";

fn mailbox() -> MailboxId {
    MailboxId::new(14).unwrap()
}

fn message(id: i64) -> Message<'static> {
    Message {
        mailbox: mailbox(),
        id: MessageId::new(id).unwrap(),
        received_at: NOW - Duration::from_secs(20 * 86_400),
        list_id: Some(LIST),
        from_addr: SENDER,
    }
}

fn event(id: i64) -> ManualEvent<'static> {
    ManualEvent {
        message: message(id),
        at: NOW,
        action: Organization::Archive,
    }
}

fn worklist() -> Probes {
    triage(NOW, event(3), &[event(1), event(2)], &Dismissals::new()).unwrap()
}

#[test]
fn input_order_and_retries_cannot_manufacture_a_third_message() {
    let mut first = event(1);
    first.at = NOW - Duration::from_secs(14 * 86_400);
    let latest = event(3);
    let empty = Dismissals::new();
    assert!(triage(NOW, latest, &[first, first, latest], &empty).is_none());
    let expected = worklist();
    let probes = triage(NOW, latest, &[event(2), first, latest], &empty).unwrap();
    assert_eq!(probes.inputs(), expected.inputs());
    first.at -= Duration::from_micros(1);
    assert!(triage(NOW, latest, &[event(2), first], &empty).is_none());
    first.at = NOW + Duration::from_secs(1);
    assert!(triage(NOW, latest, &[event(2), first], &empty).is_none());
    first.at = NOW;
    first.message.mailbox = MailboxId::new(15).unwrap();
    assert!(triage(NOW, latest, &[event(2), first], &empty).is_none());
    first.message = message(1);
    first.message.received_at = NOW + Duration::from_secs(1);
    assert!(triage(NOW, latest, &[event(2), first], &empty).is_none());
}

#[test]
fn trigger_requires_a_shared_list_or_address_and_the_same_manual_destination() {
    let mut older = [event(1), event(2)];
    let mut latest = event(3);
    let empty = Dismissals::new();
    older[0].message.from_addr = "other@example.org";
    older[1].message.from_addr = "third@example.org";
    assert!(triage(NOW, latest, &older, &empty).is_some());
    latest.message.list_id = None;
    assert!(triage(NOW, latest, &older, &empty).is_none());
    for row in &mut older {
        row.message.from_addr = SENDER;
    }
    let sender_only = triage(NOW, latest, &older, &empty).unwrap();
    assert_eq!(sender_only.inputs().len(), 2);
    for (action, kind, key) in [
        (Organization::MoveTo("News"), "move_to", "folder"),
        (Organization::Tag("News"), "categorize", "category"),
    ] {
        latest.action = action;
        older[0].action = action;
        assert!(triage(NOW, latest, &older, &empty).is_none());
        older[1].action = action;
        let probes = triage(NOW, latest, &older, &empty).unwrap();
        let expected = RuleAction {
            r#type: kind.into(),
            params: Some([(key.into(), "News".into())].into()),
        };
        assert_eq!(probes.inputs()[0].actions, [expected]);
    }
}

#[test]
fn deterministic_probes_are_valid_personal_replay_programs() {
    let probes = worklist();
    assert_eq!(probes.inputs().len(), 3);
    for (input, (field, value)) in probes.inputs().iter().zip([
        ("list_id", LIST),
        ("from_addr", SENDER),
        ("sender_domain", "example.org"),
    ]) {
        assert_eq!(
            input.conditions,
            RuleConditionProgram::RuleConditionLeaf(RuleConditionLeaf {
                field: field.into(),
                op: "equals".into(),
                value: Some(RuleConditionValue::String(value.into())),
            })
        );
        assert_eq!(
            input.actions,
            [RuleAction {
                r#type: "archive".into(),
                params: None
            }]
        );
        crate::input::validate_programs(Some(&input.conditions), Some(&input.actions), true)
            .unwrap();
        let json = serde_json::to_string(input).unwrap();
        assert_eq!(
            serde_json::from_str::<RuleReplayInput>(&json).unwrap(),
            *input
        );
    }
}

fn result(hurt: bool) -> RuleReplayResult {
    let sample = RuleReplayMatch {
        message_id: 9,
        from_addr: SENDER.into(),
        subject: String::new(),
        received_at: "1970-01-01T00:00:00.000000Z".into(),
    };
    let collision = ProtectedRuleMatch {
        message_id: sample.message_id,
        from_addr: sample.from_addr.clone(),
        subject: sample.subject.clone(),
        received_at: sample.received_at.clone(),
        reasons: vec![RuleProtectionReason::Trusted],
    };
    RuleReplayResult {
        total_scanned: 1000,
        match_count: 1,
        sample_matches: vec![sample],
        hurt_count: i32::from(hurt),
        hurt_matches: if hurt { vec![collision] } else { vec![] },
        suggested_exception: hurt.then(|| RuleConditionGroup {
            operator: Some(RuleConditionOperator::NOT),
            conditions: vec![
                setjoin_edge_contract::generated::RuleConditionNode::RuleConditionLeaf(
                    RuleConditionLeaf {
                        field: "protected".into(),
                        op: "is_true".into(),
                        value: None,
                    },
                ),
            ],
        }),
    }
}

fn report<'a>(input: &'a RuleReplayInput, result: &'a RuleReplayResult) -> Replay<'a> {
    Replay {
        mailbox: mailbox(),
        as_of: NOW,
        days: 90,
        input,
        result,
    }
}

// The filings are recent, but the messages themselves predate the replay window.
fn recent_filings_of_old_mail() -> [ManualEvent<'static>; 3] {
    [1, 2, 3].map(|id| {
        let mut filing = event(id);
        filing.message.received_at = NOW - Duration::from_secs(91 * 86_400);
        filing
    })
}

fn no_hits() -> RuleReplayResult {
    RuleReplayResult {
        match_count: 0,
        sample_matches: vec![],
        ..result(false)
    }
}

#[test]
fn every_probe_must_scan_the_same_population_even_after_a_safe_prefix() {
    // rule_personal_replay.sql counts the recent messages before applying each predicate.
    let rows = recent_filings_of_old_mail();
    let probes = triage(NOW, rows[2], &rows, &Dismissals::new()).unwrap();
    let inputs = probes.inputs();
    for total_scanned in [2, 1000] {
        let miss = RuleReplayResult {
            total_scanned,
            ..no_hits()
        };
        let hit = RuleReplayResult {
            total_scanned,
            ..result(false)
        };
        let changed = RuleReplayResult {
            total_scanned: total_scanned - 1,
            ..result(false)
        };
        let list = report(&inputs[0], &miss);
        let address = report(&inputs[1], &hit);
        let domain = report(&inputs[2], &hit);
        assert_eq!(probes.suggestion(&[list]), None);
        assert_eq!(probes.suggestion(&[list, address]), Some(&inputs[1]));
        assert_eq!(
            probes.suggestion(&[list, address, domain]),
            Some(&inputs[1])
        );
        assert_eq!(probes.suggestion(&[address, list]), None);
        assert_eq!(probes.suggestion(&[list, address, domain, domain]), None);
        assert_eq!(
            probes.suggestion(&[list, report(&inputs[1], &changed)]),
            None
        );
        assert_eq!(
            probes.suggestion(&[list, address, report(&inputs[2], &changed)]),
            None
        );
    }
}

#[test]
fn a_dismissed_sibling_address_vetoes_only_the_shared_domain_in_its_mailbox() {
    // #768. The only recent domain hit is a sender the mailbox owner dismissed.
    let rows = recent_filings_of_old_mail();
    let sibling = "other@example.org";
    let all = triage(NOW, rows[2], &rows, &Dismissals::new()).unwrap();
    let inputs = all.inputs();
    assert_eq!(inputs.len(), 3);
    let miss = no_hits();
    let mut hit = result(false);
    hit.sample_matches[0].from_addr = sibling.into();
    let reports = [
        report(&inputs[0], &miss),
        report(&inputs[1], &miss),
        report(&inputs[2], &hit),
    ];
    for (owner, address) in [
        (MailboxId::new(15).unwrap(), sibling),
        (mailbox(), "other@sub.example.org"),
        (mailbox(), "other@notexample.org"),
    ] {
        let ignored = Dismissals::from([(owner, Subject::FromAddr(address))]);
        let probes = triage(NOW, rows[2], &rows, &ignored).unwrap();
        assert_eq!(probes.inputs(), inputs);
        assert_eq!(probes.suggestion(&reports), Some(&inputs[2]));
    }
    let ignored = Dismissals::from([(mailbox(), Subject::FromAddr(sibling))]);
    let probes = triage(NOW, rows[2], &rows, &ignored).unwrap();
    assert_eq!(probes.inputs(), &inputs[..2]);
    assert_eq!(probes.suggestion(&reports), None);
    let exact = result(false);
    assert_eq!(
        probes.suggestion(&[reports[0], report(&inputs[1], &exact)]),
        Some(&inputs[1])
    );
}

#[test]
fn first_zero_hurt_result_wins_only_after_complete_ordered_probes() {
    let probes = worklist();
    let inputs = probes.inputs();
    let safe = result(false);
    let hurt = result(true);
    assert_eq!(probes.suggestion(&[]), None);
    assert_eq!(probes.suggestion(&[report(&inputs[1], &safe)]), None);
    for safe_index in 0..=3 {
        let reports = inputs
            .iter()
            .enumerate()
            .map(|(index, input)| report(input, if index == safe_index { &safe } else { &hurt }))
            .collect::<Vec<_>>();
        assert_eq!(probes.suggestion(&reports), inputs.get(safe_index));
    }
}

#[test]
fn missing_inconsistent_or_mismatched_replays_cannot_authorize_a_suggestion() {
    let probes = worklist();
    let inputs = probes.inputs();
    let safe = result(false);
    let valid = report(&inputs[0], &safe);
    let mut different_action = inputs[0].clone();
    different_action.actions.clear();
    for invalid in [
        Replay {
            mailbox: MailboxId::new(19).unwrap(),
            ..valid
        },
        Replay { days: 89, ..valid },
        Replay {
            as_of: NOW - Duration::from_secs(1),
            ..valid
        },
        Replay {
            input: &different_action,
            ..valid
        },
    ] {
        assert_eq!(
            probes.suggestion(&[invalid, report(&inputs[1], &safe)]),
            None
        );
    }
    for malformed in [
        RuleReplayResult {
            total_scanned: 1001,
            ..safe.clone()
        },
        RuleReplayResult {
            total_scanned: 0,
            ..safe.clone()
        },
        RuleReplayResult {
            match_count: -1,
            ..safe.clone()
        },
        RuleReplayResult {
            hurt_count: -1,
            ..safe.clone()
        },
        RuleReplayResult {
            hurt_count: 2,
            ..safe.clone()
        },
        RuleReplayResult {
            sample_matches: vec![],
            ..safe.clone()
        },
        RuleReplayResult {
            hurt_matches: result(true).hurt_matches,
            ..safe.clone()
        },
        RuleReplayResult {
            suggested_exception: result(true).suggested_exception,
            ..safe.clone()
        },
    ] {
        let reports = [report(&inputs[0], &malformed), report(&inputs[1], &safe)];
        assert_eq!(probes.suggestion(&reports), None);
    }
}

fn delivery(id: i64) -> Delivery<'static> {
    Delivery {
        message: message(id),
        bulk: true,
        opened: false,
        read: false,
        replied: false,
        safe_sender: false,
        contact: false,
        vip: false,
    }
}

#[test]
fn noise_requires_five_distinct_messages_in_the_last_thirty_days() {
    let mut rows = (1..=5).map(delivery).collect::<Vec<_>>();
    let empty = Dismissals::new();
    assert!(low_engagement(mailbox(), NOW, &rows[..4], &empty).is_empty());
    rows[0].message.received_at = NOW - Duration::from_secs(30 * 86_400);
    let expected = [Subject::ListId(LIST), Subject::FromAddr(SENDER)];
    assert_eq!(low_engagement(mailbox(), NOW, &rows, &empty), expected);
    rows[0].message.received_at -= Duration::from_micros(1);
    rows.push(delivery(2));
    assert!(low_engagement(mailbox(), NOW, &rows, &empty).is_empty());
    rows[0].message.received_at = NOW + Duration::from_secs(1);
    assert!(low_engagement(mailbox(), NOW, &rows, &empty).is_empty());
    rows[0].message.received_at = NOW;
    rows[0].message.mailbox = MailboxId::new(15).unwrap();
    assert!(low_engagement(mailbox(), NOW, &rows, &empty).is_empty());
}

#[test]
fn one_engaged_or_protected_message_vetoes_the_entire_group_in_any_order() {
    let base = delivery(6);
    for disqualifier in [
        Delivery {
            opened: true,
            ..base
        },
        Delivery { read: true, ..base },
        Delivery {
            replied: true,
            ..base
        },
        Delivery {
            safe_sender: true,
            ..base
        },
        Delivery {
            contact: true,
            ..base
        },
        Delivery { vip: true, ..base },
    ] {
        let mut rows = (1..=5).map(delivery).collect::<Vec<_>>();
        rows.push(disqualifier);
        assert!(low_engagement(mailbox(), NOW, &rows, &Dismissals::new()).is_empty());
        rows.reverse();
        assert!(low_engagement(mailbox(), NOW, &rows, &Dismissals::new()).is_empty());
    }
}

#[test]
fn list_and_bulk_evidence_are_independent() {
    let mut rows = (1..=5).map(delivery).collect::<Vec<_>>();
    let empty = Dismissals::new();
    rows[0].bulk = false;
    assert_eq!(
        low_engagement(mailbox(), NOW, &rows, &empty),
        [Subject::ListId(LIST)]
    );
    rows[0].message.list_id = None;
    assert!(low_engagement(mailbox(), NOW, &rows, &empty).is_empty());
    rows[0].bulk = true;
    assert_eq!(
        low_engagement(mailbox(), NOW, &rows, &empty),
        [Subject::FromAddr(SENDER)]
    );
}

#[test]
fn dismissed_subjects_cannot_return_under_a_broader_predicate_or_cross_mailboxes() {
    let rows = (1..=5).map(delivery).collect::<Vec<_>>();
    for key in [
        Subject::ListId(LIST),
        Subject::FromAddr(SENDER),
        Subject::SenderDomain("example.org"),
    ] {
        let local = Dismissals::from([(mailbox(), key)]);
        assert!(triage(NOW, event(3), &[event(1), event(2)], &local).is_none());
        assert!(low_engagement(mailbox(), NOW, &rows, &local).is_empty());
        let other = Dismissals::from([(MailboxId::new(9).unwrap(), key)]);
        assert!(triage(NOW, event(3), &[event(1), event(2)], &other).is_some());
        assert_eq!(low_engagement(mailbox(), NOW, &rows, &other).len(), 2);
    }
}

#[test]
fn invalid_destinations_and_oversized_programs_never_reach_replay() {
    let oversized = "a".repeat(16 << 10);
    for action in [
        Organization::MoveTo(" Archive "),
        Organization::MoveTo(" "),
        Organization::Tag("bad\0label"),
        Organization::Tag(&oversized),
    ] {
        let rows = [1, 2, 3].map(|id| ManualEvent {
            action,
            ..event(id)
        });
        assert!(triage(NOW, rows[2], &rows, &Dismissals::new()).is_none());
    }
    for bad in ["", "@example.org", "a@@b", "bad\nname@example.org"] {
        let mut rows = [event(1), event(2), event(3)];
        for row in &mut rows {
            row.message.from_addr = bad;
            row.message.list_id = None;
        }
        assert!(triage(NOW, rows[2], &rows, &Dismissals::new()).is_none());
    }
}

#[test]
fn no_hits_incomplete_samples_or_duplicate_reports_cannot_suggest_a_rule() {
    let probes = worklist();
    let input = &probes.inputs()[0];
    let mut safe = result(false);
    assert_eq!(probes.suggestion(&[report(input, &safe); 2]), None);
    safe.match_count = 26;
    safe.sample_matches = (1..=25)
        .map(|id| RuleReplayMatch {
            message_id: id,
            ..safe.sample_matches[0].clone()
        })
        .collect();
    assert_eq!(probes.suggestion(&[report(input, &safe)]), Some(input));
    safe.sample_matches.pop();
    assert_eq!(probes.suggestion(&[report(input, &safe)]), None);
    safe.match_count = 0;
    safe.sample_matches.clear();
    assert_eq!(probes.suggestion(&[report(input, &safe)]), None);
}

#[test]
fn opted_out_senders_do_not_supply_evidence_under_a_shared_list() {
    let mut history = [event(1), event(2), event(4)];
    history[2].message.from_addr = "other@example.org";
    let dismissals = Dismissals::from([(mailbox(), Subject::FromAddr("other@example.org"))]);
    assert!(triage(NOW, event(3), &history, &dismissals).is_none());
    history.reverse();
    assert!(triage(NOW, event(3), &history, &dismissals).is_none());
}
