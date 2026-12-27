use super::*;
use crate::retention_label_cascade::{Decision, RetentionAction, Source};

const MAILBOX: Mailbox = Mailbox {
    tenant_id: 7,
    mailbox_id: 19,
};
const FIRST: Record = Record {
    mailbox: MAILBOX,
    item_id: 41,
    version: Generation(3),
};
const LAST: Record = Record {
    item_id: 42,
    ..FIRST
};
const CLEAR: Holds = Holds {
    litigation: false,
    in_place: false,
    retention_lock: false,
};
const TAG: RetentionPolicyTag = RetentionPolicyTag {
    id: 1,
    action: RetentionAction::DeleteAndAllowRecovery,
    retention_days: Some(1),
};
const POLICY: Retention = Retention {
    record: FIRST,
    start: 0,
    tags: PolicyTags {
        personal: Some(TAG),
        folder: Some(RetentionPolicyTag {
            id: 2,
            retention_days: Some(3),
            ..TAG
        }),
        default: None,
    },
    archive: Some(RetentionPolicyTag {
        id: 3,
        action: RetentionAction::MoveToArchive,
        ..TAG
    }),
    holds: Some(CLEAR),
};
const NOW: i64 = 259_200;

fn scope() -> Scope {
    Scope {
        mailbox: MAILBOX,
        actor: ActorId::new(13).unwrap(),
        session: Generation(2),
        case_id: 31,
        search_id: 32,
        export_id: 33,
    }
}

fn guard(now: i64) -> Result<Guard, Error> {
    let session = (scope().actor, scope().session);
    Guard::admit(MAILBOX, now, Some(7), session, session, true, |required| {
        required == ["mail.export"] || required == crate::MAIL_CONSOLE
    })
}

#[test]
fn retention_read_and_mail_export_are_independent_permissions() -> Result<(), Error> {
    let session = (scope().actor, scope().session);
    let with = |permission| {
        Guard::admit(MAILBOX, NOW, Some(7), session, session, true, |required| {
            required.contains(&permission)
        })
    };
    let read = |guard: Guard| guard.review(FIRST, Some(State::Archived), Some(POLICY));
    assert!(read(with("reports.read")?).is_ok());
    assert_eq!(read(with("mail.export")?).err(), Some(Error::Forbidden));
    let originals = pins();
    let receipt = audit(&originals);
    let export = |guard: Guard| guard.verify_export(scope(), &items(), Some(&receipt));
    assert!(export(with("mail.export")?).is_ok());
    assert_eq!(export(with("reports.read")?).err(), Some(Error::Forbidden));
    Ok(())
}

#[test]
fn requires_direct_same_tenant_actor_and_current_global_permission() {
    let session = (scope().actor, scope().session);
    let other = (ActorId::new(14).unwrap(), session.1);
    for (tenant, admin, direct, permission) in [
        (None, session, true, "mail.export"),
        (Some(8), session, true, "mail.export"),
        (Some(7), other, true, "mail.export"),
        (Some(7), (session.0, Generation(1)), true, "mail.export"),
        (Some(7), session, false, "mail.export"),
        (Some(7), session, true, "audit.export"),
    ] {
        let result = Guard::admit(MAILBOX, NOW, tenant, session, admin, direct, |required| {
            required == [permission]
        });
        assert_eq!(result.err(), Some(Error::Forbidden));
    }
    for now in [-1, i64::MAX] {
        assert_eq!(guard(now).err(), Some(Error::InvalidTime));
    }
}

#[test]
fn observed_state_is_independent_of_archive_and_longest_preservation_term() -> Result<(), Error> {
    for state in [
        State::Visible,
        State::Archived,
        State::DeletedItems,
        State::Restored,
    ] {
        let review = guard(86_400)?.review(FIRST, Some(state), Some(POLICY))?;
        assert!(review.state == state);
        assert_eq!(review.deletion, OrdinaryDeletion::NoRecoveryClock);
        let policy = review.tracks.policy;
        assert_eq!(policy.inherited, Some((Source::Item, TAG)));
        assert_eq!(policy.preservation.map(|p| p.0), Some(Source::Folder));
        assert_eq!(policy.decision, Decision::RetainNotDue);
        assert_eq!(
            review.tracks.archive.map(|a| a.decision),
            Some(Decision::MoveToArchive)
        );
    }
    Ok(())
}

#[test]
fn elapsed_recovery_and_policy_clocks_cannot_override_a_hold() -> Result<(), Error> {
    let state = Some(State::Recoverable {
        deleted_at: 172_800,
        sweep_days: Some(1),
    });
    let before = guard(259_199)?.review(FIRST, state, Some(POLICY))?;
    assert_eq!(before.deletion, OrdinaryDeletion::WithinWindow);
    assert_eq!(before.tracks.policy.decision, Decision::RetainNotDue);
    let due = guard(NOW)?.review(FIRST, state, Some(POLICY))?;
    assert_eq!(due.deletion, OrdinaryDeletion::WindowElapsed);
    assert_eq!(due.tracks.policy.decision, Decision::RetainExpired);
    for holds in [
        Holds {
            litigation: true,
            ..CLEAR
        },
        Holds {
            in_place: true,
            ..CLEAR
        },
        Holds {
            retention_lock: true,
            ..CLEAR
        },
    ] {
        let policy = Retention {
            holds: Some(holds),
            ..POLICY
        };
        let held = guard(NOW)?.review(FIRST, state, Some(policy))?;
        assert_eq!(held.deletion, OrdinaryDeletion::WindowElapsed);
        assert_eq!(held.tracks.policy.holds, holds);
        assert_eq!(held.tracks.policy.decision, Decision::RetainUnderHold);
        assert_eq!(
            held.tracks.archive.map(|a| a.decision),
            Some(Decision::RetainUnderHold)
        );
    }
    Ok(())
}

#[test]
fn missing_or_conflicting_evidence_never_proves_removal() -> Result<(), Error> {
    let visible = Some(State::Visible);
    let review = |state, policy| guard(NOW)?.review(FIRST, state, policy);
    assert_eq!(
        review(None, Some(POLICY)).err(),
        Some(Error::UncertainState)
    );
    for policy in [
        None,
        Some(Retention {
            holds: None,
            ..POLICY
        }),
    ] {
        assert_eq!(
            review(visible, policy).err(),
            Some(Error::UncertainProtection)
        );
    }
    for record in [
        LAST,
        Record {
            version: Generation(4),
            ..FIRST
        },
    ] {
        let policy = Retention { record, ..POLICY };
        assert_eq!(review(visible, Some(policy)).err(), Some(Error::Forbidden));
    }
    let invalid = Retention {
        tags: PolicyTags {
            default: Some(RetentionPolicyTag {
                id: 4,
                retention_days: Some(i64::MAX),
                ..TAG
            }),
            ..POLICY.tags
        },
        ..POLICY
    };
    assert_eq!(
        review(visible, Some(invalid)).err(),
        Some(Error::InvalidPolicy)
    );
    let clock = |deleted_at, sweep_days| {
        review(
            Some(State::Recoverable {
                deleted_at,
                sweep_days,
            }),
            Some(POLICY),
        )
        .map(|r| r.deletion)
    };
    assert_eq!(clock(0, None), Err(Error::UncertainState));
    assert_eq!(clock(0, Some(-1)), Err(Error::InvalidPolicy));
    assert_eq!(clock(259_201, Some(0)), Err(Error::InvalidTime));
    assert_eq!(clock(0, Some(0)), Ok(OrdinaryDeletion::SweepDisabled));
    assert_eq!(clock(0, Some(i32::MAX)), Ok(OrdinaryDeletion::WithinWindow));
    Ok(())
}

fn grant(record: Record) -> Grant {
    Grant {
        scope: scope(),
        record,
        case_active: true,
        completed_search_match: true,
        may_export: true,
        expires_at: 259_201,
    }
}

const SAMPLE: &[u8] = b"synthetic-private-mail";

fn items() -> [ExportItem<'static>; 2] {
    [FIRST, LAST].map(|record| ExportItem {
        record,
        grant: Some(grant(record)),
        delivered: Some(SAMPLE),
    })
}

fn pins() -> [Pin; 2] {
    [FIRST, LAST].map(|record| Pin {
        version: record.version,
        content: ItemDigest::from_bytes(record.item_id, SAMPLE),
    })
}

fn audit(originals: &[Pin]) -> AuditReceipt<'_> {
    AuditReceipt {
        scope: scope(),
        audit_id: 99,
        originals,
    }
}

fn verify(items: &[ExportItem<'_>], audit: Option<&AuditReceipt<'_>>) -> Result<Summary, Error> {
    guard(NOW)?
        .verify_export(scope(), items, audit)
        .map(|r| r.summary())
}

#[test]
fn identical_bytes_still_require_two_grants_and_two_controlled_records() -> Result<(), Error> {
    let originals = pins();
    let receipt = audit(&originals);
    let verified = guard(NOW)?.verify_export(scope(), &items(), Some(&receipt))?;
    assert!(std::ptr::eq(verified.audit(), &receipt));
    assert_eq!(
        format!("{:?}", verified.summary()),
        "Summary { item_count: 2, total_bytes: 44 }"
    );
    Ok(())
}

#[test]
fn final_item_denial_precedes_any_content_check() {
    let [first, last] = items();
    let unreadable = ExportItem {
        delivered: None,
        ..first
    };
    let valid = grant(LAST);
    for grant in [
        None,
        Some(grant(FIRST)),
        Some(Grant {
            case_active: false,
            ..valid
        }),
        Some(Grant {
            completed_search_match: false,
            ..valid
        }),
        Some(Grant {
            may_export: false,
            ..valid
        }),
        Some(Grant {
            expires_at: NOW,
            ..valid
        }),
        Some(Grant {
            record: Record {
                version: Generation(4),
                ..LAST
            },
            ..valid
        }),
    ] {
        let rows = [unreadable, ExportItem { grant, ..last }];
        assert_eq!(verify(&rows, Some(&audit(&pins()))), Err(Error::Forbidden));
    }
}

#[test]
fn grants_and_audit_cannot_be_replayed_across_scope() -> Result<(), Error> {
    let [first, last] = items();
    let originals = pins();
    let receipt = audit(&originals);
    for changed in [
        Scope {
            mailbox: Mailbox {
                tenant_id: 8,
                ..MAILBOX
            },
            ..scope()
        },
        Scope {
            mailbox: Mailbox {
                mailbox_id: 20,
                ..MAILBOX
            },
            ..scope()
        },
        Scope {
            actor: ActorId::new(22).unwrap(),
            ..scope()
        },
        Scope {
            session: Generation(1),
            ..scope()
        },
        Scope {
            case_id: 71,
            ..scope()
        },
        Scope {
            search_id: 72,
            ..scope()
        },
        Scope {
            export_id: 73,
            ..scope()
        },
    ] {
        let foreign = Grant {
            scope: changed,
            ..grant(LAST)
        };
        let rows = [
            first,
            ExportItem {
                grant: Some(foreign),
                ..last
            },
        ];
        assert_eq!(verify(&rows, Some(&receipt)), Err(Error::Forbidden));
        let wrong = AuditReceipt {
            scope: changed,
            ..audit(&originals)
        };
        assert_eq!(verify(&items(), Some(&wrong)), Err(Error::UncertainAudit));
        assert!(guard(NOW)?
            .verify_export(changed, &items(), Some(&receipt))
            .is_err());
    }
    Ok(())
}

#[test]
fn matching_grant_cannot_rebind_a_foreign_or_invalid_record() -> Result<(), Error> {
    let originals = pins();
    let receipt = audit(&originals);
    let [first, last] = items();
    for mailbox in [
        Mailbox {
            tenant_id: 8,
            ..MAILBOX
        },
        Mailbox {
            mailbox_id: 20,
            ..MAILBOX
        },
    ] {
        let record = Record { mailbox, ..LAST };
        let policy = Retention { record, ..POLICY };
        assert_eq!(
            guard(NOW)?
                .review(record, Some(State::Visible), Some(policy))
                .err(),
            Some(Error::Forbidden)
        );
        let foreign = ExportItem {
            record,
            grant: Some(grant(record)),
            ..last
        };
        assert_eq!(
            verify(&[first, foreign], Some(&receipt)),
            Err(Error::Forbidden)
        );
    }
    for record in [
        Record { item_id: 0, ..LAST },
        Record {
            version: Generation(0),
            ..LAST
        },
    ] {
        let invalid = ExportItem {
            record,
            grant: Some(grant(record)),
            ..last
        };
        assert_eq!(
            verify(&[first, invalid], Some(&receipt)),
            Err(Error::InvalidRecord)
        );
    }
    Ok(())
}

#[test]
fn missing_audit_or_incomplete_or_altered_delivery_keeps_original_inventory() {
    let originals = pins();
    let receipt = audit(&originals);
    let [first, last] = items();
    assert_eq!(verify(&items(), None), Err(Error::UncertainAudit));
    let uncommitted = AuditReceipt {
        audit_id: 0,
        ..audit(&originals)
    };
    assert_eq!(
        verify(&items(), Some(&uncommitted)),
        Err(Error::UncertainAudit)
    );
    for rows in [[first].as_slice(), [last, first].as_slice()] {
        assert_eq!(verify(rows, Some(&receipt)), Err(Error::UncertainIntegrity));
    }
    for delivered in [
        None,
        Some(b"short".as_slice()),
        Some(b"synthetic-private-MAIL".as_slice()),
    ] {
        let rows = [first, ExportItem { delivered, ..last }];
        let result = verify(&rows, Some(&receipt));
        assert_eq!(result, Err(Error::UncertainIntegrity));
        assert_eq!(format!("{result:?}"), "Err(UncertainIntegrity)");
    }
    let [a, b] = pins();
    let stale = Pin {
        version: Generation(2),
        ..b
    };
    assert_eq!(
        verify(&items(), Some(&audit(&[a, stale]))),
        Err(Error::UncertainIntegrity)
    );
    assert!(verify(&items(), Some(&receipt)).is_ok());
}

#[test]
fn selection_and_logical_bytes_are_bounded_even_for_aliases() {
    let [first, _] = items();
    let oversized = vec![first; MAX_ITEMS + 1];
    for rows in [oversized.as_slice(), &[], &[first, first]] {
        assert_eq!(verify(rows, None), Err(Error::InvalidSelection));
    }
    assert_eq!(add_bytes(0, 0), Err(Error::SizeLimit));
    assert_eq!(add_bytes(0, MAX_ITEM_BYTES + 1), Err(Error::SizeLimit));
    assert_eq!(
        add_bytes(MAX_EXPORT_BYTES - MAX_ITEM_BYTES, MAX_ITEM_BYTES),
        Ok(MAX_EXPORT_BYTES)
    );
    assert_eq!(add_bytes(MAX_EXPORT_BYTES, 1), Err(Error::SizeLimit));
    assert_eq!(add_bytes(u64::MAX, 1), Err(Error::SizeLimit));
}
