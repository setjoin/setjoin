use super::*;
use review::{archive_probe, Action, Decision, ScopedReplay, Snapshot, VerifiedOneClick};
use setjoin_contracts::ids::ActorId;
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
            operator: Some(RuleConditionOperator::Not),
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
fn replay_samples_must_fall_within_the_snapshot_window() {
    let probes = worklist();
    let inputs = probes.inputs();
    let safe = result(false);
    let first = report(&inputs[0], &safe);
    let mut hit = safe.clone();
    hit.sample_matches[0].received_at = "1969-10-03T00:00:00.000000Z".into();
    assert_eq!(
        probes.suggestion(&[report(&inputs[0], &hit)]),
        Some(&inputs[0])
    );
    for at in ["1969-10-02T23:59:59.999999Z", "1970-01-01T00:00:00.000001Z"] {
        hit.sample_matches[0].received_at = at.into();
        assert_eq!(probes.suggestion(&[report(&inputs[0], &hit)]), None);
        assert_eq!(probes.suggestion(&[first, report(&inputs[1], &hit)]), None);
    }
}

#[test]
fn equal_counts_cannot_hide_disjoint_sender_and_domain_hits() {
    let probes = worklist();
    let inputs = probes.inputs();
    let miss = no_hits();
    let sender = result(false);
    let list = report(&inputs[0], &miss);
    let address = report(&inputs[1], &sender);
    let mut domain = sender.clone();
    domain.sample_matches[0].message_id += 1;
    for from in [SENDER, "other@example.org"] {
        domain.sample_matches[0].from_addr = from.into();
        assert_eq!(
            probes.suggestion(&[list, address, report(&inputs[2], &domain)]),
            None
        );
    }
    domain.match_count = 2;
    domain.sample_matches.push(sender.sample_matches[0].clone());
    assert_eq!(
        probes.suggestion(&[list, address, report(&inputs[2], &domain)]),
        Some(&inputs[1])
    );
}

#[test]
fn domain_replay_must_cover_the_exact_sender_even_beyond_the_sample_cap() {
    let probes = worklist();
    let inputs = probes.inputs();
    let miss = no_hits();
    let mut sender = result(false);
    sender.match_count = 26;
    sender.sample_matches = (1..=25)
        .map(|message_id| RuleReplayMatch {
            message_id,
            ..sender.sample_matches[0].clone()
        })
        .collect();
    let mut domain = sender.clone();
    let list = report(&inputs[0], &miss);
    let address = report(&inputs[1], &sender);
    assert_eq!(
        probes.suggestion(&[list, address, report(&inputs[2], &domain)]),
        Some(&inputs[1])
    );
    domain.match_count = 25;
    assert_eq!(
        probes.suggestion(&[list, address, report(&inputs[2], &domain)]),
        None
    );
    sender.total_scanned = 26;
    let mut sibling = result(false);
    sibling.total_scanned = 26;
    sibling.sample_matches[0].message_id = 26;
    sibling.sample_matches[0].from_addr = "other@example.org".into();
    assert_eq!(
        probes.suggestion(&[report(&inputs[0], &sibling), report(&inputs[1], &sender)]),
        None
    );
}

#[test]
fn equal_scan_counts_cannot_hide_incompatible_replay_samples() {
    let rows = recent_filings_of_old_mail();
    let probes = triage(NOW, rows[2], &rows, &Dismissals::new()).unwrap();
    let inputs = probes.inputs();
    let hit = RuleReplayResult {
        total_scanned: 1,
        ..result(false)
    };
    let first = report(&inputs[0], &hit);
    let mut later = hit.clone();
    assert_eq!(
        probes.suggestion(&[first, report(&inputs[1], &later)]),
        Some(&inputs[0])
    );
    later.sample_matches[0].message_id += 1;
    assert_eq!(
        probes.suggestion(&[first, report(&inputs[1], &later)]),
        None
    );
    later.sample_matches[0].message_id -= 1;
    later.sample_matches[0].subject = "changed".into();
    assert_eq!(
        probes.suggestion(&[first, report(&inputs[1], &later)]),
        None
    );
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
fn list_replay_respects_mailbox_opt_outs_absent_from_filing_history() {
    let rows = recent_filings_of_old_mail();
    let mut hit = result(false);
    hit.sample_matches[0].from_addr = "other@example.net".into();
    let mut exact = result(false);
    exact.sample_matches[0].message_id += 1;
    for key in [
        Subject::FromAddr("other@example.net"),
        Subject::SenderDomain("example.net"),
    ] {
        let local = Dismissals::from([(mailbox(), key)]);
        let probes = triage(NOW, rows[2], &rows, &local).unwrap();
        let inputs = probes.inputs();
        let list = report(&inputs[0], &hit);
        assert_eq!(probes.suggestion(&[list]), None);
        assert_eq!(
            probes.suggestion(&[list, report(&inputs[1], &exact)]),
            Some(&inputs[1])
        );
        let foreign = Dismissals::from([(MailboxId::new(15).unwrap(), key)]);
        let other = triage(NOW, rows[2], &rows, &foreign).unwrap();
        assert_eq!(other.suggestion(&[list]), Some(&inputs[0]));
    }
}

#[test]
fn list_opt_out_check_requires_all_hits_but_allows_exact_sender_fallback() {
    let rows = recent_filings_of_old_mail();
    let dismissed = Dismissals::from([(mailbox(), Subject::FromAddr("other@example.net"))]);
    let probes = triage(NOW, rows[2], &rows, &dismissed).unwrap();
    let inputs = probes.inputs();
    let mut hit = result(false);
    hit.match_count = 25;
    hit.sample_matches = (1..=25)
        .map(|message_id| RuleReplayMatch {
            message_id,
            ..hit.sample_matches[0].clone()
        })
        .collect();
    assert_eq!(
        probes.suggestion(&[report(&inputs[0], &hit)]),
        Some(&inputs[0])
    );
    hit.match_count = 26;
    let list = report(&inputs[0], &hit);
    assert_eq!(probes.suggestion(&[list]), None);
    assert_eq!(
        probes.suggestion(&[list, report(&inputs[1], &hit)]),
        Some(&inputs[1])
    );
}

fn protected_list_hit() -> RuleReplayResult {
    let mut hit = result(true);
    hit.sample_matches[0].message_id = 10;
    hit.hurt_matches[0].message_id = 10;
    hit.sample_matches[0].from_addr = "editor@example.net".into();
    hit.hurt_matches[0].from_addr = "editor@example.net".into();
    hit
}

#[test]
fn first_zero_hurt_result_wins_only_after_complete_ordered_probes() {
    let probes = worklist();
    let inputs = probes.inputs();
    let safe = result(false);
    let hurt = result(true);
    assert_eq!(probes.suggestion(&[]), None);
    assert_eq!(probes.suggestion(&[report(&inputs[1], &safe)]), None);
    let mut list = safe.clone();
    list.sample_matches[0].message_id = 11;
    list.sample_matches[0].from_addr = "other@example.net".into();
    let protected = protected_list_hit();
    let miss = no_hits();
    let mut sibling = safe.clone();
    sibling.sample_matches[0].from_addr = "other@example.org".into();
    for (safe_index, results) in [
        (0, [&list, &hurt, &hurt]),
        (1, [&protected, &safe, &safe]),
        (2, [&protected, &miss, &sibling]),
        (3, [&hurt, &hurt, &hurt]),
    ] {
        let reports = inputs
            .iter()
            .zip(results)
            .map(|(input, result)| report(input, result))
            .collect::<Vec<_>>();
        assert_eq!(probes.suggestion(&reports), inputs.get(safe_index));
    }
}

#[test]
fn conflicting_protection_vetoes_both_a_safe_prefix_and_a_fallback() {
    let probes = worklist();
    let inputs = probes.inputs();
    let miss = no_hits();
    let safe = result(false);
    let hurt = result(true);
    for (first, second) in [(&safe, &hurt), (&hurt, &safe)] {
        let list = report(&inputs[0], first);
        assert_eq!(probes.suggestion(&[list, report(&inputs[1], second)]), None);
        let reports = [
            report(&inputs[0], &miss),
            report(&inputs[1], first),
            report(&inputs[2], second),
        ];
        assert_eq!(probes.suggestion(&reports), None);
    }
}

#[test]
fn unsampled_list_hits_must_leave_room_for_protected_mail() {
    let probes = worklist();
    let inputs = probes.inputs();
    let mut sender = result(true);
    sender.total_scanned = 26;
    let mut list = result(false);
    list.total_scanned = 26;
    list.match_count = 25;
    list.sample_matches = (10..35)
        .map(|message_id| RuleReplayMatch {
            message_id,
            from_addr: "editor@example.net".into(),
            ..list.sample_matches[0].clone()
        })
        .collect();
    let address = report(&inputs[1], &sender);
    let domain = report(&inputs[2], &sender);
    assert_eq!(
        probes.suggestion(&[report(&inputs[0], &list), address, domain]),
        Some(&inputs[0])
    );
    list.match_count = 26;
    assert_eq!(
        probes.suggestion(&[report(&inputs[0], &list), address, domain]),
        None
    );
}

#[test]
fn domain_must_include_each_protected_sender_hit_before_offering_a_safe_list() {
    let probes = worklist();
    let inputs = probes.inputs();
    let mut list = result(false);
    list.sample_matches[0].message_id = 11;
    list.sample_matches[0].from_addr = "editor@example.net".into();
    let sender = result(true);
    let mut domain = sender.clone();
    domain.match_count = 2;
    domain.sample_matches.push(RuleReplayMatch {
        message_id: 10,
        from_addr: "other@example.org".into(),
        ..sender.sample_matches[0].clone()
    });
    let first = report(&inputs[0], &list);
    let address = report(&inputs[1], &sender);
    assert_eq!(
        probes.suggestion(&[first, address, report(&inputs[2], &domain)]),
        Some(&inputs[0])
    );
    domain.hurt_matches[0].message_id = 10;
    domain.hurt_matches[0].from_addr = "other@example.org".into();
    assert_eq!(
        probes.suggestion(&[first, address, report(&inputs[2], &domain)]),
        None
    );
}

fn capped_protected_hits(from: &str) -> RuleReplayResult {
    let mut sender = result(true);
    sender.match_count = 26;
    sender.hurt_count = 25;
    sender.sample_matches = (10..35)
        .rev()
        .map(|message_id| RuleReplayMatch {
            message_id,
            from_addr: from.into(),
            ..sender.sample_matches[0].clone()
        })
        .collect();
    sender.hurt_matches = (10..35)
        .rev()
        .map(|message_id| ProtectedRuleMatch {
            message_id,
            from_addr: from.into(),
            ..sender.hurt_matches[0].clone()
        })
        .collect();
    sender
}

#[test]
fn domain_counts_must_cover_unsampled_sender_hits_by_protection_status() {
    let probes = worklist();
    let inputs = probes.inputs();
    let mut list = result(false);
    list.sample_matches[0].from_addr = "editor@example.net".into();
    let first = report(&inputs[0], &list);
    let sender = capped_protected_hits(SENDER);
    let all_protected = RuleReplayResult {
        hurt_count: 26,
        ..sender.clone()
    };
    let check = |address: &RuleReplayResult, domain: &RuleReplayResult| {
        probes.suggestion(&[
            first,
            report(&inputs[1], address),
            report(&inputs[2], domain),
        ])
    };
    assert_eq!(check(&sender, &sender), Some(&inputs[0]));
    assert_eq!(check(&sender, &all_protected), None);
    assert_eq!(check(&all_protected, &sender), None);
}

#[test]
fn capped_sender_and_domain_counts_must_leave_room_for_safe_list_hits() {
    let probes = worklist();
    let inputs = probes.inputs();
    let mut list = result(false);
    let miss = no_hits();
    // Message 9 is absent from both capped samples but matches the predicate.
    for (index, from) in [(1, SENDER), (2, "other@example.org")] {
        let mut later = capped_protected_hits(from);
        list.sample_matches[0].from_addr = from.into();
        for (matches, hurt, expected) in [
            (26, 25, Some(&inputs[0])),
            (26, 26, None),
            (27, 26, Some(&inputs[0])),
        ] {
            later.match_count = matches;
            later.hurt_count = hurt;
            let mut reports = vec![report(&inputs[0], &list)];
            if index == 2 {
                reports.push(report(&inputs[1], &miss));
            }
            reports.push(report(&inputs[index], &later));
            assert_eq!(probes.suggestion(&reports), expected);
        }
    }
}

#[test]
fn domain_must_count_safe_sibling_and_unsampled_sender_separately() {
    let probes = worklist();
    let inputs = probes.inputs();
    let mut list = result(false);
    list.sample_matches[0].from_addr = "other@example.org".into();
    let sender = capped_protected_hits(SENDER);
    let mut domain = sender.clone();
    domain.match_count = 27;
    let check = |domain: &RuleReplayResult| {
        probes.suggestion(&[
            report(&inputs[0], &list),
            report(&inputs[1], &sender),
            report(&inputs[2], domain),
        ])
    };
    // Both the sibling and the 26th exact sender hit are unprotected.
    assert_eq!(check(&domain), Some(&inputs[0]));
    domain.hurt_count = 26;
    assert_eq!(check(&domain), None);
}

#[test]
fn protected_sender_hit_cannot_hide_beyond_the_domain_sample_cap() {
    let probes = worklist();
    let inputs = probes.inputs();
    let miss = no_hits();
    let hurt = result(true);
    let mut domain = result(false);
    domain.match_count = 26;
    domain.sample_matches = (10..35)
        .map(|message_id| RuleReplayMatch {
            message_id,
            from_addr: "other@example.org".into(),
            ..domain.sample_matches[0].clone()
        })
        .collect();
    let reports = [
        report(&inputs[0], &miss),
        report(&inputs[1], &hurt),
        report(&inputs[2], &domain),
    ];
    assert_eq!(probes.suggestion(&reports), None);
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
fn protected_samples_must_fit_the_match_count_even_after_the_sample_cap() {
    let probes = worklist();
    let inputs = probes.inputs();
    let safe = result(false);
    let first = report(&inputs[0], &safe);
    let mut later = result(true);
    later.match_count = 26;
    later.sample_matches = (3..=27)
        .rev()
        .map(|message_id| RuleReplayMatch {
            message_id,
            ..safe.sample_matches[0].clone()
        })
        .collect();
    later.hurt_count = 2;
    later.hurt_matches = [3, 2]
        .map(|message_id| ProtectedRuleMatch {
            message_id,
            ..later.hurt_matches[0].clone()
        })
        .into();
    assert_eq!(
        probes.suggestion(&[first, report(&inputs[1], &later)]),
        Some(&inputs[0])
    );
    later.hurt_matches[1].received_at = "1969-10-02T23:59:59.999999Z".into();
    assert_eq!(
        probes.suggestion(&[first, report(&inputs[1], &later)]),
        None
    );
    later.hurt_matches[1].received_at = safe.sample_matches[0].received_at.clone();
    later.hurt_matches[0].message_id = 2;
    later.hurt_matches[1].message_id = 1;
    assert_eq!(
        probes.suggestion(&[first, report(&inputs[1], &later)]),
        None
    );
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

fn snapshot() -> Snapshot {
    Snapshot {
        tenant_id: 10,
        owner: ActorId::new(11).unwrap(),
        mailbox: mailbox(),
        revision: 1,
        as_of: NOW,
    }
}

fn scoped<'a>(input: &'a RuleReplayInput, result: &'a RuleReplayResult) -> ScopedReplay<'a> {
    ScopedReplay {
        snapshot: snapshot(),
        report: report(input, result),
    }
}

#[test]
fn triage_confirmation_uses_the_first_safe_predicate_and_exact_destination() {
    let rows = [1, 2, 3].map(|id| ManualEvent {
        action: Organization::MoveTo("Receipts"),
        ..event(id)
    });
    let empty = Dismissals::new();
    let probes = triage(NOW, rows[2], &rows, &empty).unwrap();
    let inputs = probes.inputs();
    let hurt = protected_list_hit();
    let safe = result(false);
    let reports = [scoped(&inputs[0], &hurt), scoped(&inputs[1], &safe)];
    let current = snapshot();
    assert!(current
        .triage_offer(rows[2], &rows, &empty, &reports[..1])
        .is_none());
    let offer = || {
        current
            .triage_offer(rows[2], &rows, &empty, &reports)
            .unwrap()
    };
    assert_eq!(offer().subject(), Subject::FromAddr(SENDER));
    assert_eq!(offer().rule(), Some(&inputs[1]));
    for decision in [Decision::Decline, Decision::Bundle, Decision::Unsubscribe] {
        assert_eq!(offer().confirm(current, decision), None);
    }
    let plan = offer().confirm(current, Decision::CreateRule).unwrap();
    assert_eq!(plan.snapshot, current);
    assert_eq!(plan.action, Action::CreateRule(inputs[1].clone()));
    let opt_out = offer()
        .confirm(current, Decision::DontSuggestAgain)
        .unwrap();
    assert_eq!(opt_out.action, Action::DontSuggestAgain);
    let dismissed = Dismissals::from([(opt_out.snapshot.mailbox, opt_out.subject)]);
    assert!(current
        .triage_offer(rows[2], &rows, &dismissed, &reports)
        .is_none());
}

#[test]
fn changed_owner_tenant_mailbox_or_snapshot_rejects_replay_and_confirmation() {
    let current = snapshot();
    let empty = Dismissals::new();
    let probes = worklist();
    let inputs = probes.inputs();
    let safe = result(false);
    let first = scoped(&inputs[0], &safe);
    let rows = [event(1), event(2)];
    let offer =
        |reports: &[ScopedReplay<'_>]| current.triage_offer(event(3), &rows, &empty, reports);
    for changed in [
        Snapshot {
            tenant_id: 99,
            ..current
        },
        Snapshot {
            owner: ActorId::new(21).unwrap(),
            ..current
        },
        Snapshot {
            mailbox: MailboxId::new(22).unwrap(),
            ..current
        },
        Snapshot {
            revision: 2,
            ..current
        },
        Snapshot {
            as_of: NOW + Duration::from_secs(1),
            ..current
        },
    ] {
        let later = ScopedReplay {
            snapshot: changed,
            ..scoped(&inputs[1], &safe)
        };
        assert!(offer(&[first, later]).is_none());
        assert_eq!(
            offer(&[first])
                .unwrap()
                .confirm(changed, Decision::CreateRule),
            None
        );
        assert_eq!(
            offer(&[first])
                .unwrap()
                .confirm(changed, Decision::DontSuggestAgain),
            None
        );
    }
    let foreign = Dismissals::from([(MailboxId::new(22).unwrap(), Subject::ListId(LIST))]);
    assert!(current
        .triage_offer(event(3), &rows, &foreign, &[first])
        .is_none());
}

#[test]
fn ordinary_mail_engagement_blocks_direct_list_cleanup_through_day_thirty() {
    let mut rows = [1, 2, 3, 4, 5, 6].map(delivery);
    rows[5].bulk = false;
    rows[5].message.list_id = None;
    rows[5].message.received_at = NOW - NOISE_WINDOW;
    rows[5].read = true;
    let empty = Dismissals::new();
    let offer = |rows: &[Delivery<'_>]| {
        snapshot().cleanup_offer(Subject::ListId(LIST), rows, &empty, None, None)
    };
    assert!(offer(&rows).is_none());
    rows.reverse();
    assert!(offer(&rows).is_none());
    rows[0].message.received_at -= Duration::from_micros(1);
    assert!(offer(&rows).is_some());
}

#[test]
fn archive_replay_checks_dismissed_list_senders_beyond_the_engagement_window() {
    let rows = [1, 2, 3, 4, 5].map(delivery);
    let list = Subject::ListId(LIST);
    let draft = archive_probe(list).unwrap();
    let mut hit = result(false);
    hit.sample_matches[0].received_at = "1969-12-01T00:00:00.000000Z".into();
    hit.sample_matches[0].from_addr = "other@example.net".into();
    for message_id in 1..=5 {
        hit.sample_matches.push(RuleReplayMatch {
            message_id,
            received_at: "1969-12-12T00:00:00.000000Z".into(),
            from_addr: SENDER.into(),
            subject: String::new(),
        });
    }
    hit.match_count = 6;
    let archive = Some(scoped(&draft, &hit));
    let dismissed = Dismissals::from([(mailbox(), Subject::FromAddr("other@example.net"))]);
    assert!(snapshot()
        .cleanup_offer(list, &rows, &Dismissals::new(), archive, None)
        .is_some());
    assert!(snapshot()
        .cleanup_offer(list, &rows, &dismissed, archive, None)
        .is_none());
}

#[test]
fn cleanup_offers_only_replayed_archive_and_verified_in_group_one_click() {
    let current = snapshot();
    let rows = (1..=5).map(delivery).collect::<Vec<_>>();
    let empty = Dismissals::new();
    let key = Subject::ListId(LIST);
    let proof = VerifiedOneClick {
        snapshot: current,
        message_id: rows[0].message.id,
        received_at: rows[0].message.received_at,
    };
    let offer = |archive, proof| current.cleanup_offer(key, &rows, &empty, archive, proof);
    let plain = || offer(None, None).unwrap();
    assert_eq!(plain().rule(), None);
    assert_eq!(plain().one_click(), None);
    assert_eq!(plain().confirm(current, Decision::CreateRule), None);
    assert_eq!(plain().confirm(current, Decision::Unsubscribe), None);
    assert_eq!(
        plain().confirm(current, Decision::Bundle).unwrap().action,
        Action::Bundle
    );
    let opt_out = plain()
        .confirm(current, Decision::DontSuggestAgain)
        .unwrap();
    let dismissed = Dismissals::from([(opt_out.snapshot.mailbox, opt_out.subject)]);
    assert!(current
        .cleanup_offer(key, &rows, &dismissed, None, None)
        .is_none());

    let draft = archive_probe(key).unwrap();
    let other = archive_probe(Subject::FromAddr(SENDER)).unwrap();
    assert!(archive_probe(Subject::SenderDomain("example.org")).is_none());
    let safe = result(false);
    let hurt = result(true);
    assert!(offer(Some(scoped(&other, &safe)), None).is_none());
    assert!(offer(Some(scoped(&draft, &hurt)), None).is_none());
    let approved = offer(Some(scoped(&draft, &safe)), Some(proof)).unwrap();
    assert_eq!(approved.rule(), Some(&draft));
    assert_eq!(
        approved
            .confirm(current, Decision::CreateRule)
            .unwrap()
            .action,
        Action::CreateRule(draft.clone())
    );
    assert_eq!(
        offer(None, Some(proof))
            .unwrap()
            .confirm(current, Decision::Unsubscribe)
            .unwrap()
            .action,
        Action::Unsubscribe(proof)
    );
    for invalid in [
        VerifiedOneClick {
            snapshot: Snapshot {
                tenant_id: 33,
                ..current
            },
            ..proof
        },
        VerifiedOneClick {
            message_id: MessageId::new(6).unwrap(),
            ..proof
        },
        VerifiedOneClick {
            received_at: NOW,
            ..proof
        },
    ] {
        assert!(offer(None, Some(invalid)).is_none());
    }
    let mut mixed = rows.clone();
    mixed.push(delivery(6));
    mixed[0].message.list_id = Some("other.example.org");
    assert!(current
        .cleanup_offer(key, &mixed, &empty, None, Some(proof))
        .is_none());
    mixed[0].bulk = false;
    assert!(current
        .cleanup_offer(Subject::FromAddr(SENDER), &mixed, &empty, None, Some(proof))
        .is_none());
}

#[test]
fn invalid_evidence_after_a_qualifying_prefix_blocks_both_planners() {
    let empty = Dismissals::new();
    let long = "a".repeat(256);
    for invalid in [
        Message {
            mailbox: MailboxId::new(99).unwrap(),
            ..message(6)
        },
        Message {
            received_at: NOW + Duration::from_secs(1),
            ..message(6)
        },
        Message {
            list_id: Some(&long),
            ..message(6)
        },
        Message {
            list_id: Some("other.example.org"),
            ..message(1)
        },
        Message {
            from_addr: "News@example.org",
            ..message(6)
        },
        Message {
            from_addr: "a@bad..example.org",
            ..message(6)
        },
        Message {
            from_addr: "a@-example.org",
            ..message(6)
        },
        Message {
            from_addr: &long,
            ..message(6)
        },
    ] {
        let history = [
            event(1),
            event(2),
            ManualEvent {
                message: invalid,
                ..event(6)
            },
        ];
        assert!(triage(NOW, event(3), &history, &empty).is_none());
        let mut rows = (1..=5).map(delivery).collect::<Vec<_>>();
        rows.push(Delivery {
            message: invalid,
            ..delivery(6)
        });
        assert!(low_engagement(mailbox(), NOW, &rows, &empty).is_empty());
    }
}

#[test]
fn snapshot_limits_are_inclusive_and_never_truncate() {
    let empty = Dismissals::new();
    let mut history = vec![event(1); MAX_ROWS];
    history[0] = event(2);
    let mut rows = vec![delivery(1); MAX_ROWS];
    rows[..5].copy_from_slice(&[1, 2, 3, 4, 5].map(delivery));
    assert!(triage(NOW, event(3), &history, &empty).is_some());
    assert_eq!(low_engagement(mailbox(), NOW, &rows, &empty).len(), 2);
    history.push(event(1));
    rows.push(delivery(1));
    assert!(triage(NOW, event(3), &history, &empty).is_none());
    assert!(low_engagement(mailbox(), NOW, &rows, &empty).is_empty());
    let keys = (0..=MAX_ROWS)
        .map(|id| format!("list{id}.example.org"))
        .collect::<Vec<_>>();
    let dismissed = keys
        .iter()
        .map(|id| (mailbox(), Subject::ListId(id)))
        .collect();
    assert!(triage(NOW, event(3), &history[..2], &dismissed).is_none());
    assert!(low_engagement(mailbox(), NOW, &rows[..5], &dismissed).is_empty());
}

#[test]
fn malformed_headers_exceptions_and_nonfinite_predicates_veto_a_safe_prefix() {
    let probes = worklist();
    let inputs = probes.inputs();
    let safe = result(false);
    let first = report(&inputs[0], &safe);
    let mut oversized = safe.clone();
    oversized.sample_matches[0].subject = "x".repeat(999);
    let mut wrong = safe.clone();
    wrong.sample_matches[0].from_addr = "other@example.org".into();
    let mut duplicate = safe.clone();
    duplicate.match_count = 2;
    duplicate
        .sample_matches
        .push(safe.sample_matches[0].clone());
    let mut invalid_time = safe.clone();
    invalid_time.sample_matches[0].received_at = "invalid".into();
    let mut bad_exception = result(true);
    bad_exception
        .suggested_exception
        .as_mut()
        .unwrap()
        .conditions
        .clear();
    let mut missing_reason = result(true);
    missing_reason.hurt_matches[0].reasons.clear();
    for bad in [
        oversized,
        wrong,
        duplicate,
        invalid_time,
        bad_exception,
        missing_reason,
    ] {
        assert_eq!(probes.suggestion(&[first, report(&inputs[1], &bad)]), None);
    }
    for number in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut changed = inputs[1].clone();
        changed.conditions = RuleConditionProgram::RuleConditionLeaf(RuleConditionLeaf {
            field: "from_addr".into(),
            op: "equals".into(),
            value: Some(RuleConditionValue::Float64(number)),
        });
        assert_eq!(probes.suggestion(&[first, report(&changed, &safe)]), None);
    }
}
