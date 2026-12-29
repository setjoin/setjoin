use super::*;
use Decision::*;

const OWNER: Scope = Scope {
    tenant_id: 1,
    mailbox_id: 7,
};

fn sample(message_id: i64, subject: &str) -> Sample<'_> {
    Sample {
        scope: OWNER,
        message_id,
        received_seconds: 0,
        subject,
        sender_key: 42,
        vacation_eligible: true,
    }
}

fn rule<'a>(id: i64, priority: i32) -> Rule<'a> {
    Rule {
        id,
        priority,
        scope: OWNER,
        enabled: true,
        run_on: Some(RunOn::Server),
        subject_contains: None,
        except_subject_contains: None,
        stop_processing: true,
        actions: Actions {
            mark_read: true,
            ..Actions::default()
        },
    }
}

// Same insertion order and outcomes as sql/tests/rules_a07.pg.
fn inventory() -> [Rule<'static>; 4] {
    let mut fallback = rule(1, 40);
    fallback.subject_contains = Some("order");
    fallback.actions = Actions {
        flag: true,
        ..Actions::default()
    };
    let mut disabled = rule(2, 10);
    disabled.enabled = false;
    let mut desktop = rule(3, 20);
    desktop.run_on = Some(RunOn::Client);
    let mut process = rule(4, 30);
    process.run_on = Some(RunOn::Both);
    process.subject_contains = Some("order");
    process.except_subject_contains = Some("hold");
    process.actions = Actions {
        category: Some("Orders"),
        stored_forward: true,
        ..Actions::default()
    };
    [fallback, disabled, desktop, process]
}

#[test]
fn hit_stops_fallback_but_allows_vacation_and_exact_retry_has_no_new_effects() {
    let order = sample(1, "order");
    let result = plan(OWNER, &inventory(), &[order, order]).unwrap();
    let [hit, retry] = result.deliveries.as_slice() else {
        panic!("expected original and replay");
    };
    assert_eq!(hit.trace, [(2, Disabled), (3, ClientOnly), (4, Stopped)]);
    assert_eq!(hit.categories, ["Orders"]);
    assert!(!hit.read && !hit.flagged);
    assert_eq!(hit.forward_rules, [4]);
    assert_eq!(hit.reply, Reply::Planned);
    assert_eq!(
        serde_json::to_string(&hit.audit).unwrap(),
        r#"[{"rule_id":4}]"#
    );

    assert_eq!(retry.trace, hit.trace);
    assert_eq!(retry.categories, hit.categories);
    assert!(!retry.read && !retry.flagged);
    assert!(retry.forward_rules.is_empty() && retry.audit.is_empty());
    assert_eq!(retry.reply, Reply::Replay);
}

#[test]
fn exception_skips_actions_and_stop_while_miss_keeps_initial_flags() {
    let attempts = [
        sample(1, "order"),
        sample(2, "Order-HOLD"),
        sample(3, "other"),
        sample(4, "other"),
    ];
    let result = plan(OWNER, &inventory(), &attempts).unwrap();
    let [hit, held, miss, another] = result.deliveries.as_slice() else {
        panic!("expected four distinct deliveries");
    };
    assert_eq!(hit.reply, Reply::Planned);
    assert_eq!(
        held.trace,
        [(2, Disabled), (3, ClientOnly), (4, Excepted), (1, Stopped)]
    );
    assert!(held.flagged && !held.read);
    assert_eq!(held.audit, [MatchAudit { rule_id: 1 }]);
    for delivery in [miss, another] {
        assert_eq!(
            delivery.trace,
            [(2, Disabled), (3, ClientOnly), (4, Miss), (1, Miss)]
        );
        assert!(!delivery.flagged && !delivery.read);
        assert!(delivery.audit.is_empty());
    }
    for delivery in [held, miss, another] {
        assert!(delivery.categories.is_empty() && delivery.forward_rules.is_empty());
        assert_eq!(delivery.reply, Reply::Cooldown);
    }
}

#[test]
fn equal_priorities_use_id_and_stop_without_actions_has_no_audit() {
    let mut first = rule(1, 0);
    first.stop_processing = false;
    first.actions.category = Some("One");
    let mut second = first.clone();
    second.id = 2;
    let mut stop = rule(3, 0);
    stop.actions = Actions::default();
    let rules = [rule(4, 0), stop, second, first];
    let result = plan(OWNER, &rules, &[sample(1, "test")]).unwrap();
    let delivery = result.deliveries.first().unwrap();
    assert_eq!(delivery.trace, [(1, Applied), (2, Applied), (3, Stopped)]);
    assert!(delivery.read);
    assert_eq!(delivery.categories, ["One"]);
    assert_eq!(
        delivery.audit,
        [MatchAudit { rule_id: 1 }, MatchAudit { rule_id: 2 }]
    );
}

#[test]
fn tied_stop_only_rule_falls_through_on_exception_without_changing_vacation() {
    let mut stop = rule(1, 10);
    stop.actions = Actions::default();
    stop.except_subject_contains = Some("urgent");
    let mut forward = rule(2, 10);
    forward.actions.stored_forward = true;
    let suppressed = Sample {
        vacation_eligible: false,
        ..sample(1, "URGENT")
    };
    let attempts = [
        suppressed,
        sample(2, "ordinary"),
        suppressed,
        sample(3, "urgent"),
    ];
    let result = plan(OWNER, &[forward, stop], &attempts).unwrap();
    let [first, stopped, retry, recent] = result.deliveries.as_slice() else {
        panic!("expected four attempts");
    };

    for delivery in [first, retry, recent] {
        assert_eq!(delivery.trace, [(1, Excepted), (2, Stopped)]);
        assert!(delivery.read);
    }
    for delivery in [first, recent] {
        assert_eq!(delivery.forward_rules, [2]);
        assert_eq!(delivery.audit, [MatchAudit { rule_id: 2 }]);
    }
    assert_eq!(first.reply, Reply::Ineligible);
    assert_eq!(stopped.trace, [(1, Stopped)]);
    assert!(!stopped.read);
    assert!(stopped.forward_rules.is_empty() && stopped.audit.is_empty());
    assert_eq!(stopped.reply, Reply::Planned);
    assert!(retry.forward_rules.is_empty() && retry.audit.is_empty());
    assert_eq!(retry.reply, Reply::Replay);
    assert_eq!(recent.reply, Reply::Cooldown);
}

#[test]
fn client_inventory_survives_stops_and_disabled_rows_and_unknown_blocks_plan() {
    let mut local = rule(5, 100);
    local.enabled = false;
    local.run_on = Some(RunOn::Client);
    local.actions = Actions::default();
    local.stop_processing = false;
    let mut rules = inventory().to_vec();
    rules.push(local);
    let mail = [sample(1, "order")];
    let result = plan(OWNER, &rules, &mail).unwrap();
    assert_eq!(result.client_only, [3, 5]);
    rules.last_mut().unwrap().run_on = None;
    assert_eq!(
        plan(OWNER, &rules, &mail).err(),
        Some(Error::Unclassified(5))
    );
}

#[test]
fn empty_server_program_and_invalid_rule_fields_block_the_batch() {
    let mut empty = rule(1, 0);
    empty.stop_processing = false;
    empty.actions = Actions::default();
    let mut malformed = rule(2, 0);
    malformed.actions.category = Some("private\nlabel");
    for invalid in [empty, malformed, rule(0, 0), rule(1, -1), rule(1, 101)] {
        assert_eq!(
            plan(OWNER, &[invalid], &[sample(1, "order")]).err(),
            Some(Error::InvalidRule)
        );
    }
}

#[test]
fn replies_are_per_sender_and_only_new_eligible_mail_consumes_the_window() {
    let mut blocked = sample(1, "order");
    blocked.vacation_eligible = false;
    let first = sample(2, "order");
    let mut other = sample(3, "other");
    other.sender_key = 43;
    let mut early = sample(4, "order");
    early.received_seconds = 86_399;
    let mut boundary = sample(5, "order");
    boundary.received_seconds = 86_400;
    let attempts = [blocked, first, other, early, boundary, first];
    let result = plan(OWNER, &inventory(), &attempts).unwrap();
    let [denied, start, separate, recent, next, retry] = result.deliveries.as_slice() else {
        panic!("expected six attempts");
    };
    assert_eq!(denied.reply, Reply::Ineligible);
    assert_eq!(start.reply, Reply::Planned);
    assert_eq!(separate.reply, Reply::Planned);
    assert_eq!(recent.reply, Reply::Cooldown);
    assert_eq!(next.reply, Reply::Planned);
    for new_order in [denied, start, recent, next] {
        assert_eq!(new_order.forward_rules, [4]);
    }
    assert_eq!(retry.reply, Reply::Replay);
    assert!(retry.forward_rules.is_empty() && retry.audit.is_empty());
}

#[test]
fn scope_and_identity_checks_apply_to_the_entire_batch() {
    let mail = sample(1, "order");
    for scope in [
        Scope {
            tenant_id: 2,
            ..OWNER
        },
        Scope {
            mailbox_id: 8,
            ..OWNER
        },
    ] {
        let mut foreign = rule(2, 100);
        foreign.enabled = false;
        foreign.scope = scope;
        assert_eq!(
            plan(OWNER, &[rule(1, 0), foreign], &[mail]).err(),
            Some(Error::InvalidScope)
        );
        assert_eq!(
            plan(OWNER, &[], &[mail, Sample { scope, ..mail }]).err(),
            Some(Error::InvalidScope)
        );
    }
    let invalid = Scope {
        tenant_id: 0,
        ..OWNER
    };
    assert_eq!(plan(invalid, &[], &[mail]).err(), Some(Error::InvalidScope));
    assert_eq!(
        plan(OWNER, &[rule(1, 0), rule(1, 1)], &[mail]).err(),
        Some(Error::InvalidRule)
    );
    for changed in [
        Sample {
            subject: "other",
            ..mail
        },
        Sample {
            sender_key: 43,
            ..mail
        },
        Sample {
            received_seconds: 1,
            ..mail
        },
        Sample {
            vacation_eligible: false,
            ..mail
        },
    ] {
        assert_eq!(
            plan(OWNER, &inventory(), &[mail, changed]).err(),
            Some(Error::ConflictingRetry)
        );
    }
    let later = Sample {
        received_seconds: u64::MAX,
        ..sample(2, "other")
    };
    assert_eq!(
        plan(OWNER, &[], &[later, mail]).err(),
        Some(Error::OutOfOrder)
    );
}

#[test]
fn caps_are_inclusive_and_invalid_terms_cannot_broaden_a_match() {
    let subject = "s".repeat(MAX_SUBJECT_BYTES);
    let mail = sample(1, &subject);
    let mut rules: Vec<_> = (1..=PERSONAL_RULE_CAP).map(|id| rule(id, 0)).collect();
    assert!(plan(OWNER, &rules, &[mail; MAX_ATTEMPTS]).is_ok());
    rules.push(rule(101, 0));
    assert_eq!(plan(OWNER, &rules, &[mail]).err(), Some(Error::Limit));
    assert_eq!(
        plan(OWNER, &[], &[mail; MAX_ATTEMPTS + 1]).err(),
        Some(Error::Limit)
    );
    assert_eq!(plan(OWNER, &[], &[]).err(), Some(Error::Limit));
    for invalid in [
        sample(0, "test"),
        sample(1, "x\r\ny"),
        sample(1, &"x".repeat(997)),
    ] {
        assert_eq!(
            plan(OWNER, &[], &[invalid]).err(),
            Some(Error::InvalidSample)
        );
    }
    for bad in ["", " ", "%", "_", "\\", "x\n", &"x".repeat(129)] {
        let mut invalid = rule(2, 100);
        invalid.except_subject_contains = Some(bad);
        assert_eq!(
            plan(OWNER, &[rule(1, 0), invalid], &[mail]).err(),
            Some(Error::InvalidRule)
        );
    }
}
