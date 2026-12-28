//! Smart Rules #768, from scoped mailbox evidence to a confirmed in-memory plan.

use std::time::{Duration, SystemTime};

use serde_json::json;
use setjoin_contracts::ids::{ActorId, MailboxId, MessageId};
use setjoin_edge_contract::generated::{
    ProtectedRuleMatch, RuleConditionGroup, RuleConditionLeaf, RuleConditionNode,
    RuleConditionOperator, RuleProtectionReason, RuleReplayInput, RuleReplayMatch,
    RuleReplayResult,
};
use setjoin_rules::hygiene::{
    low_engagement,
    review::{archive_probe, Action, Decision, Plan, ScopedReplay, Snapshot, VerifiedOneClick},
    triage, Delivery, Dismissals, ManualEvent, Message, Organization, Replay, Subject, MAX_ROWS,
};
use setjoin_rules::input::validate_programs;

const DAY: Duration = Duration::from_secs(86_400);
const TICK: Duration = Duration::from_micros(1);
const LIST: &str = "digest.example.org";
const SENDER: &str = "daily@example.org";

fn snapshot() -> Snapshot {
    Snapshot {
        tenant_id: 12,
        owner: ActorId::new(34).unwrap(),
        mailbox: MailboxId::new(56).unwrap(),
        revision: 7,
        as_of: SystemTime::UNIX_EPOCH + DAY * 40,
    }
}

fn message(id: i64) -> Message<'static> {
    Message {
        mailbox: snapshot().mailbox,
        id: MessageId::new(id).unwrap(),
        received_at: snapshot().as_of - DAY * 20,
        list_id: Some(LIST),
        from_addr: SENDER,
    }
}

fn filing(id: i64) -> ManualEvent<'static> {
    ManualEvent {
        message: message(id),
        at: snapshot().as_of,
        action: Organization::MoveTo("Reading"),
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

fn hits(count: i32) -> RuleReplayResult {
    RuleReplayResult {
        total_scanned: 1000,
        match_count: count,
        sample_matches: (1..=count.min(25))
            .map(|id| RuleReplayMatch {
                message_id: id.into(),
                received_at: "1970-01-21T00:00:00.000000Z".into(),
                from_addr: SENDER.into(),
                subject: "Digest".into(),
            })
            .collect(),
        hurt_count: 0,
        hurt_matches: vec![],
        suggested_exception: None,
    }
}

fn with_protected_list_hit(mut result: RuleReplayResult) -> RuleReplayResult {
    let reply = RuleReplayMatch {
        message_id: 20,
        received_at: "1970-01-21T00:00:00.000000Z".into(),
        from_addr: "editor@example.org".into(),
        subject: "Personal reply".into(),
    };
    result.match_count += 1;
    result.sample_matches.push(reply.clone());
    result.hurt_count = 1;
    result.hurt_matches.push(ProtectedRuleMatch {
        message_id: reply.message_id,
        received_at: reply.received_at,
        from_addr: reply.from_addr,
        subject: reply.subject,
        reasons: vec![RuleProtectionReason::Replied],
    });
    result.suggested_exception = Some(RuleConditionGroup {
        operator: Some(RuleConditionOperator::NOT),
        conditions: vec![RuleConditionNode::RuleConditionLeaf(RuleConditionLeaf {
            field: "protected".into(),
            op: "is_true".into(),
            value: None,
        })],
    });
    result
}

fn replay<'a>(input: &'a RuleReplayInput, result: &'a RuleReplayResult) -> ScopedReplay<'a> {
    let s = snapshot();
    ScopedReplay {
        snapshot: s,
        report: Replay {
            mailbox: s.mailbox,
            as_of: s.as_of,
            days: 90,
            input,
            result,
        },
    }
}

#[test]
fn three_distinct_filings_must_share_one_key_and_destination_within_fourteen_days() {
    let s = snapshot();
    let empty = Dismissals::new();
    let [mut first, mut second, trigger] = [1, 2, 3].map(filing);
    first.at -= DAY * 14;
    first.message.from_addr = "editor@example.org";
    second.message.list_id = None;
    let qualifies =
        |history: &[ManualEvent<'_>]| triage(s.as_of, trigger, history, &empty).is_some();

    // Two list matches and two address matches cannot be added together.
    assert!(!qualifies(&[first, second, trigger, first]));
    second.message.list_id = Some(LIST);
    assert!(qualifies(&[second, first, trigger]));
    assert!(!qualifies(&[first, first, trigger]));
    first.at -= TICK;
    assert!(!qualifies(&[first, second]));
    first.at += TICK;
    first.action = Organization::MoveTo("Receipts");
    assert!(!qualifies(&[first, second]));
    first.action = trigger.action;
    first.message.list_id = None;
    second.message.list_id = None;
    second.message.from_addr = "weekly@example.org";
    assert!(!qualifies(&[first, second]));
    first.message.from_addr = SENDER;
    second.message.from_addr = SENDER;
    assert!(qualifies(&[first, second]));
}

#[test]
fn protected_list_falls_back_to_exact_sender_and_confirmation_preserves_the_folder() {
    let s = snapshot();
    let empty = Dismissals::new();
    let rows = [1, 2, 3].map(filing);
    let probes = triage(s.as_of, rows[2], &rows, &empty).unwrap();
    let [list, sender, domain] = probes.inputs() else {
        panic!("expected list, sender and domain probes");
    };
    for (input, field, value) in [
        (list, "list_id", LIST),
        (sender, "from_addr", SENDER),
        (domain, "sender_domain", "example.org"),
    ] {
        assert_eq!(
            serde_json::to_value(input).unwrap(),
            json!({
                "conditions": {"field": field, "op": "equals", "value": value},
                "actions": [{"type": "move_to", "params": {"folder": "Reading"}}]
            })
        );
        validate_programs(Some(&input.conditions), Some(&input.actions), true).unwrap();
    }

    let clean = hits(3);
    let hurt = with_protected_list_hit(clean.clone());
    let reports = [replay(list, &hurt), replay(sender, &clean)];
    let offer = |reports: &[ScopedReplay<'_>]| s.triage_offer(rows[2], &rows, &empty, reports);
    assert!(offer(&reports[..1]).is_none());
    assert!(offer(&reports[1..]).is_none());
    let selected = offer(&reports).unwrap();
    assert_eq!(selected.subject(), Subject::FromAddr(SENDER));
    assert_eq!(selected.rule(), Some(sender));
    assert_eq!(
        selected.confirm(s, Decision::CreateRule),
        Some(Plan {
            snapshot: s,
            subject: Subject::FromAddr(SENDER),
            action: Action::CreateRule(sender.clone()),
        })
    );
    let next = Snapshot { revision: 8, ..s };
    assert_eq!(
        offer(&reports).unwrap().confirm(next, Decision::CreateRule),
        None
    );
    assert_eq!(offer(&reports).unwrap().confirm(s, Decision::Bundle), None);
}

#[test]
fn replay_validates_the_entire_prefix_even_at_scan_and_sample_limits() {
    let s = snapshot();
    let rows = [1, 2, 3].map(filing);
    let empty = Dismissals::new();
    let probes = triage(s.as_of, rows[2], &rows, &empty).unwrap();
    let inputs = probes.inputs();
    let miss = hits(0);
    let clean = hits(26);
    let list = replay(&inputs[0], &clean);
    let sender = replay(&inputs[1], &clean);
    let offer = |reports: &[ScopedReplay<'_>]| s.triage_offer(rows[2], &rows, &empty, reports);
    assert_eq!(offer(&[list, sender]).unwrap().rule(), Some(&inputs[0]));
    let no_hits = replay(&inputs[0], &miss);
    assert!(offer(&[no_hits]).is_none());
    assert_eq!(offer(&[no_hits, sender]).unwrap().rule(), Some(&inputs[1]));

    let mut stale = sender;
    stale.snapshot.revision += 1;
    let mut short = sender;
    short.report.days = 89;
    let mut foreign = sender;
    foreign.report.mailbox = MailboxId::new(57).unwrap();
    let mut partial = clean.clone();
    partial.sample_matches.pop();
    let mut oversized = clean.clone();
    oversized.sample_matches.push(RuleReplayMatch {
        message_id: 26,
        ..clean.sample_matches[0].clone()
    });
    let mut other_population = clean.clone();
    other_population.total_scanned -= 1;
    for invalid in [
        list,
        stale,
        short,
        foreign,
        replay(&inputs[1], &partial),
        replay(&inputs[1], &oversized),
        replay(&inputs[1], &other_population),
    ] {
        assert!(offer(&[list, invalid]).is_none());
    }
    let mut over = clean.clone();
    over.total_scanned += 1;
    assert!(offer(&[replay(&inputs[0], &over)]).is_none());
}

#[test]
fn five_distinct_deliveries_through_day_thirty_qualify_list_and_bulk_independently() {
    let s = snapshot();
    let empty = Dismissals::new();
    let groups = |rows: &[Delivery<'static>]| low_engagement(s.mailbox, s.as_of, rows, &empty);
    let mut rows = [1, 2, 3, 4, 5].map(delivery);
    let list = Subject::ListId(LIST);
    let sender = Subject::FromAddr(SENDER);
    assert!(groups(&rows[..4]).is_empty());
    rows[4] = rows[3];
    assert!(groups(&rows).is_empty());
    rows[4] = delivery(5);
    rows[4].message.received_at = s.as_of - DAY * 30;
    assert_eq!(groups(&rows), [list, sender]);
    rows[4].message.received_at -= TICK;
    assert!(groups(&rows).is_empty());
    rows[4].message.received_at += TICK;
    rows[4].bulk = false;
    assert_eq!(groups(&rows), [list]);
    rows[4].message.list_id = None;
    assert!(groups(&rows).is_empty());
    rows[4].bulk = true;
    assert_eq!(groups(&rows), [sender]);
}

#[test]
fn late_engagement_or_protection_vetoes_only_the_affected_groups() {
    let s = snapshot();
    let empty = Dismissals::new();
    let mut rows = [1, 2, 3, 4, 5].map(delivery).to_vec();
    for mut other in [7, 8, 9, 10, 11].map(delivery) {
        other.message.from_addr = "alerts@example.org";
        other.message.list_id = None;
        rows.push(other);
    }
    let base = delivery(6);
    let unaffected = Subject::FromAddr("alerts@example.org");
    assert_eq!(
        low_engagement(s.mailbox, s.as_of, &rows, &empty),
        [Subject::ListId(LIST), unaffected, Subject::FromAddr(SENDER)]
    );
    for veto in [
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
        rows.push(veto);
        assert_eq!(
            low_engagement(s.mailbox, s.as_of, &rows, &empty),
            [unaffected]
        );
        rows.pop();
    }
}

#[test]
fn cleanup_binds_archive_replay_and_one_click_proof_to_the_selected_group() {
    let s = snapshot();
    let empty = Dismissals::new();
    let mut rows = [1, 2, 3, 4, 5, 6].map(delivery);
    rows[5].message.list_id = None;
    let list = Subject::ListId(LIST);
    let offer = |report: Option<ScopedReplay<'_>>, proof| {
        s.cleanup_offer(list, &rows, &empty, report, proof)
    };
    let plain = || offer(None, None).unwrap();
    for choice in [
        Decision::Decline,
        Decision::CreateRule,
        Decision::Unsubscribe,
    ] {
        assert_eq!(plain().confirm(s, choice), None);
    }
    assert_eq!(
        plain().confirm(s, Decision::Bundle).unwrap().action,
        Action::Bundle
    );
    assert!(archive_probe(Subject::SenderDomain("example.org")).is_none());
    let archive = archive_probe(list).unwrap();
    let sender = archive_probe(Subject::FromAddr(SENDER)).unwrap();
    let clean = hits(5);
    let hurt = with_protected_list_hit(clean.clone());
    assert!(offer(Some(replay(&sender, &clean)), None).is_none());
    assert!(offer(Some(replay(&archive, &hurt)), None).is_none());
    let rule = offer(Some(replay(&archive, &clean)), None).unwrap();
    assert_eq!(
        serde_json::to_value(&archive).unwrap(),
        json!({
            "conditions": {"field": "list_id", "op": "equals", "value": LIST},
            "actions": [{"type": "archive"}]
        })
    );
    assert_eq!(
        rule.confirm(s, Decision::CreateRule).unwrap().action,
        Action::CreateRule(archive)
    );

    let mut proof = VerifiedOneClick {
        snapshot: s,
        message_id: rows[5].message.id,
        received_at: rows[5].message.received_at,
    };
    assert!(offer(None, Some(proof)).is_none());
    proof.message_id = rows[0].message.id;
    let verified = offer(None, Some(proof)).unwrap();
    assert_eq!(
        verified.confirm(s, Decision::Unsubscribe).unwrap().action,
        Action::Unsubscribe(proof)
    );
    proof.received_at += TICK;
    assert!(offer(None, Some(proof)).is_none());
}

#[test]
fn confirmed_sender_opt_out_also_blocks_broader_triage_probes_after_reload() {
    let s = snapshot();
    let rows = [1, 2, 3, 4, 5].map(delivery);
    let sender = Subject::FromAddr(SENDER);
    let plan = s
        .cleanup_offer(sender, &rows, &Dismissals::new(), None, None)
        .unwrap()
        .confirm(s, Decision::DontSuggestAgain)
        .unwrap();
    assert_eq!(plan.action, Action::DontSuggestAgain);
    assert_eq!(plan.subject, sender);
    let dismissed = Dismissals::from([(plan.snapshot.mailbox, plan.subject)]);
    let later = s.as_of + DAY;
    assert!(low_engagement(s.mailbox, later, &rows, &dismissed).is_empty());
    let mut events = [1, 2, 3].map(filing);
    assert!(triage(later, events[2], &events, &dismissed).is_none());
    for event in &mut events {
        event.message.from_addr = "other@example.org";
        event.message.list_id = None;
    }
    let all = triage(later, events[2], &events, &Dismissals::new()).unwrap();
    let limited = triage(later, events[2], &events, &dismissed).unwrap();
    assert_eq!(all.inputs().len(), 2);
    assert_eq!(limited.inputs(), &all.inputs()[..1]);
}

#[test]
fn evidence_caps_apply_before_deduplication_and_never_truncate() {
    let s = snapshot();
    let empty = Dismissals::new();
    assert_eq!(MAX_ROWS, 4096);
    let mut history = vec![filing(1); MAX_ROWS];
    let mut deliveries = vec![delivery(1); MAX_ROWS];
    history[1] = filing(2);
    deliveries[..5].copy_from_slice(&[1, 2, 3, 4, 5].map(delivery));
    let eligible = |dismissed: &Dismissals<'_>| {
        (
            triage(s.as_of, filing(3), &history, dismissed).is_some(),
            low_engagement(s.mailbox, s.as_of, &deliveries, dismissed).len(),
        )
    };
    let keys = (0..=MAX_ROWS)
        .map(|id| format!("other{id}.example.org"))
        .collect::<Vec<_>>();
    let mut dismissed: Dismissals<'_> = keys[..MAX_ROWS]
        .iter()
        .map(|key| (s.mailbox, Subject::ListId(key)))
        .collect();
    assert_eq!(eligible(&dismissed), (true, 2));
    dismissed.insert((s.mailbox, Subject::ListId(&keys[MAX_ROWS])));
    assert_eq!(eligible(&dismissed), (false, 0));
    // A foreign final row must veto an already qualifying prefix even at the cap.
    let other = MailboxId::new(57).unwrap();
    history[MAX_ROWS - 1].message = message(6);
    history[MAX_ROWS - 1].message.mailbox = other;
    deliveries[MAX_ROWS - 1].message = history[MAX_ROWS - 1].message;
    assert!(triage(s.as_of, filing(3), &history, &empty).is_none());
    assert!(low_engagement(s.mailbox, s.as_of, &deliveries, &empty).is_empty());
    history[MAX_ROWS - 1] = filing(1);
    deliveries[MAX_ROWS - 1] = delivery(1);
    history.push(filing(1));
    deliveries.push(delivery(1));
    assert!(triage(s.as_of, filing(3), &history, &empty).is_none());
    assert!(low_engagement(s.mailbox, s.as_of, &deliveries, &empty).is_empty());
}
