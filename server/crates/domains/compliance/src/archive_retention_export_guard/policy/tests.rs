#![forbid(unsafe_code)]

use super::super::{Holds, ItemDigest, MAX_ITEMS, MAX_ITEM_BYTES};
use super::*;
use crate::retention_label_cascade::RetentionAction;

const BOX: Mailbox = Mailbox {
    tenant_id: 7,
    mailbox_id: 31,
};
const SCOPE: ExportScope = ExportScope {
    mailbox: BOX,
    start_us: 99,
    end_us: 200,
    purge_on_export: false,
};
const NOW: i64 = 86_400_000_100;
const TAG: RetentionPolicyTag = RetentionPolicyTag {
    id: 1,
    action: RetentionAction::MoveToArchive,
    retention_days: Some(1),
};
const ARCHIVE: Operation = Operation::Archive(TAG);
const FREE: Capacity = Capacity {
    mailbox: BOX,
    used_bytes: 10,
    limit_bytes: 1024,
};
const CLEAR: Holds = Holds {
    litigation: false,
    in_place: false,
    retention_lock: false,
};
const HELD: Holds = Holds {
    litigation: true,
    ..CLEAR
};

fn session(can_archive: bool) -> Session {
    Session {
        tenant: Some(7),
        actor: ActorId::new(12).unwrap(),
        generation: Generation(3),
        can_archive,
    }
}

fn grant(operation: Operation) -> Grant {
    let member = session(false);
    Grant {
        actor: member.actor,
        generation: member.generation,
        approved: Request {
            scope: SCOPE,
            operation,
        },
    }
}

fn row(id: i64, timestamp_us: i64, holds: Holds) -> Record {
    Record {
        mailbox: BOX,
        timestamp_us,
        content: ItemDigest::from_bytes(id, b"abc"),
        holds: Some(holds),
    }
}

fn preview(operation: Operation, rows: &[Record], capacity: Capacity) -> Result<Preview, Denial> {
    let grant = grant(operation);
    session(operation != Operation::Export).preview(grant, grant.approved, rows, capacity, NOW)
}

#[test]
fn archive_copies_only_due_unheld_messages_with_no_reclamation_credit() -> Result<(), Denial> {
    let rows = [
        row(1, 99, HELD),
        row(
            2,
            99,
            Holds {
                in_place: true,
                ..CLEAR
            },
        ),
        row(
            3,
            99,
            Holds {
                retention_lock: true,
                ..CLEAR
            },
        ),
        row(4, 100, CLEAR),
        row(5, 101, CLEAR),
    ];
    let exact = Capacity {
        limit_bytes: 13,
        ..FREE
    };
    let plan = preview(ARCHIVE, &rows, exact)?;
    let impact = plan.impact();
    assert_eq!((impact.selected, impact.held, impact.not_due), (1, 3, 1));
    assert_eq!((impact.selected_bytes, impact.projected_bytes), (3, 13));
    let copies = plan.confirm_archive(preview(ARCHIVE, &rows, exact)?)?;
    assert!(copies.eq([row(4, 100, CLEAR)]));

    let held = || preview(ARCHIVE, &[row(1, 99, HELD)], FREE);
    assert_eq!(
        held()?.confirm_archive(held()?).err(),
        Some(Denial::NoSelection)
    );
    let over = || {
        preview(
            ARCHIVE,
            &rows,
            Capacity {
                limit_bytes: 12,
                ..FREE
            },
        )
    };
    assert_eq!(over()?.impact().projected_bytes, 13);
    assert_eq!(
        over()?.confirm_archive(over()?).err(),
        Some(Denial::InsufficientCapacity)
    );
    Ok(())
}

#[test]
fn exact_authority_is_required_even_for_preview() {
    let rows = [row(1, 99, CLEAR)];
    let export = grant(Operation::Export);
    let archive = grant(ARCHIVE);
    let denied = |session: Session, grant: Grant, request: Request| {
        assert_eq!(
            session.preview(grant, request, &rows, FREE, NOW).err(),
            Some(Denial::Evidence(Error::Forbidden))
        );
    };
    denied(session(false), archive, archive.approved);
    denied(session(true), archive, export.approved);
    denied(session(true), export, archive.approved);
    denied(
        Session {
            generation: Generation(0),
            ..session(false)
        },
        Grant {
            generation: Generation(0),
            ..export
        },
        export.approved,
    );
    denied(
        Session {
            tenant: Some(8),
            ..session(false)
        },
        export,
        export.approved,
    );
    denied(
        Session {
            generation: Generation(4),
            ..session(false)
        },
        export,
        export.approved,
    );
    denied(
        Session {
            actor: ActorId::new(14).unwrap(),
            ..session(false)
        },
        export,
        export.approved,
    );
    denied(
        session(false),
        export,
        Request {
            scope: ExportScope {
                end_us: 201,
                ..SCOPE
            },
            ..export.approved
        },
    );
    let purge = Request {
        scope: ExportScope {
            purge_on_export: true,
            ..SCOPE
        },
        ..export.approved
    };
    denied(
        session(true),
        Grant {
            approved: purge,
            ..export
        },
        purge,
    );
}

#[test]
fn invalid_or_destructive_policies_fail_even_when_all_mail_is_held() {
    for tag in [
        RetentionPolicyTag { id: 0, ..TAG },
        RetentionPolicyTag {
            retention_days: None,
            ..TAG
        },
        RetentionPolicyTag {
            retention_days: Some(0),
            ..TAG
        },
        RetentionPolicyTag {
            retention_days: Some(i64::MAX),
            ..TAG
        },
        RetentionPolicyTag {
            action: RetentionAction::PermanentlyDelete,
            ..TAG
        },
    ] {
        assert_eq!(
            preview(Operation::Archive(tag), &[row(1, 99, HELD)], FREE).err(),
            Some(Denial::InvalidPolicy)
        );
    }
}

#[test]
fn nonempty_records_cannot_claim_the_empty_content_digest() {
    let mut record = row(1, 99, CLEAR);
    record.content.sha256 = ItemDigest::from_bytes(1, b"").sha256;
    for operation in [ARCHIVE, Operation::Export] {
        assert_eq!(
            preview(operation, &[record], FREE).err(),
            Some(Denial::Evidence(Error::InvalidItem))
        );
    }
}

#[test]
fn incomplete_foreign_and_oversize_evidence_is_never_truncated() {
    let first = row(1, 99, CLEAR);
    let foreign = Mailbox {
        tenant_id: 8,
        ..BOX
    };
    let other = Mailbox {
        mailbox_id: 32,
        ..BOX
    };
    let reject = |rows: &[Record], capacity: Capacity, expected: Error| {
        assert_eq!(
            preview(ARCHIVE, rows, capacity).err(),
            Some(Denial::Evidence(expected))
        );
    };
    reject(&[], FREE, Error::InvalidCount);
    reject(&[first; MAX_ITEMS + 1], FREE, Error::InvalidCount);
    reject(&[first, first], FREE, Error::InvalidItem);
    reject(&[row(1, 200, CLEAR)], FREE, Error::InvalidOrder);
    reject(
        &[Record {
            holds: None,
            ..first
        }],
        FREE,
        Error::IncompleteHolds,
    );
    for mailbox in [foreign, other] {
        reject(&[Record { mailbox, ..first }], FREE, Error::Forbidden);
        reject(&[first], Capacity { mailbox, ..FREE }, Error::Forbidden);
    }
    let missing = ItemDigest {
        sha256: Digest([0; 32]),
        ..first.content
    };
    reject(
        &[Record {
            content: missing,
            ..first
        }],
        FREE,
        Error::InvalidItem,
    );
    let huge = ItemDigest {
        byte_count: MAX_ITEM_BYTES + 1,
        ..first.content
    };
    reject(
        &[Record {
            content: huge,
            ..first
        }],
        FREE,
        Error::SizeLimit,
    );
    reject(
        &[first],
        Capacity {
            limit_bytes: 0,
            ..FREE
        },
        Error::SizeLimit,
    );
    reject(
        &[first],
        Capacity {
            used_bytes: u64::MAX,
            limit_bytes: u64::MAX,
            ..FREE
        },
        Error::SizeLimit,
    );
}

#[test]
fn confirmation_rechecks_identity_and_holds_even_when_totals_match() -> Result<(), Denial> {
    let rows = [row(1, 99, CLEAR), row(2, 99, HELD)];
    let original = || preview(ARCHIVE, &rows, FREE);
    let changed = [row(1, 99, HELD), row(2, 99, CLEAR)];
    let replaced = [row(3, 99, CLEAR), row(4, 99, HELD)];
    let renewed = Grant {
        generation: Generation(4),
        ..grant(ARCHIVE)
    };
    let later_session = Session {
        generation: renewed.generation,
        ..session(true)
    };
    let at = |now| session(true).preview(grant(ARCHIVE), renewed.approved, &rows, FREE, now);
    assert_eq!(
        at(i64::MAX).err(),
        Some(Denial::Evidence(Error::InvalidWindow))
    );
    for live in [
        at(NOW - 1)?,
        later_session.preview(renewed, renewed.approved, &rows, FREE, NOW)?,
        preview(ARCHIVE, &changed, FREE)?,
        preview(ARCHIVE, &replaced, FREE)?,
        preview(
            ARCHIVE,
            &rows,
            Capacity {
                limit_bytes: 999,
                ..FREE
            },
        )?,
    ] {
        assert_eq!(
            original()?.confirm_archive(live).err(),
            Some(Denial::StalePreview)
        );
    }
    Ok(())
}

fn verifier() -> Result<ExportGuard, Error> {
    ExportGuard::admit(Some(7), |p| p == ["audit.export"], SCOPE, NOW)
}

#[test]
fn member_export_requires_the_exact_preview_and_complete_mime_bytes() -> Result<(), Denial> {
    let bytes = b"Content-Disposition: attachment\r\n\r\nABC";
    let attachment = ArchiveItem {
        mailbox: BOX,
        archived_at_us: 99,
        content: ItemDigest::from_bytes(1, bytes),
        bytes,
        holds: Some(HELD),
    };
    let other = ArchiveItem {
        archived_at_us: 199,
        content: ItemDigest::from_bytes(2, b"abc"),
        bytes: b"abc",
        holds: Some(CLEAR),
        ..attachment
    };
    let items = [attachment, other];
    let records = items.map(|item| item.record());
    let plan = || preview(Operation::Export, &records, FREE);
    let verify = |items: &[ArchiveItem<'_>], manifest: &Manifest, pin| {
        plan()?.verify_export(plan()?, verifier()?, items, manifest, pin)
    };
    let manifest = verifier()?.build(&items)?;
    let pin = manifest.chain_sha256;
    let impact = verify(&items, &manifest, pin)?;
    assert_eq!((impact.selected, impact.held), (2, 1));
    assert_eq!(impact.selected_bytes, manifest.total_bytes);
    assert_eq!(
        plan()?.confirm_archive(plan()?).err(),
        Some(Error::Forbidden.into())
    );

    let mismatch = Some(Denial::Evidence(Error::IntegrityMismatch));
    let altered = ArchiveItem {
        bytes: b"Content-Disposition: attachment\r\n\r\nABD",
        ..attachment
    };
    assert_eq!(verify(&[altered, other], &manifest, pin).err(), mismatch);
    assert_eq!(verify(&items, &manifest, Digest([0; 32])).err(), mismatch);
    // Even a correctly pinned subset or replacement is not the reviewed inventory.
    let subset = verifier()?.build(&[other])?;
    assert_eq!(
        verify(&[other], &subset, subset.chain_sha256).err(),
        mismatch
    );
    let swapped = [
        ArchiveItem {
            holds: Some(CLEAR),
            ..attachment
        },
        other,
    ];
    let repinned = verifier()?.build(&swapped)?;
    assert_eq!(
        verify(&swapped, &repinned, repinned.chain_sha256).err(),
        mismatch
    );
    Ok(())
}
