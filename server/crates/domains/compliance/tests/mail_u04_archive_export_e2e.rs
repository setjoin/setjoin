//! U04 (#1017) offline evidence for archive copies and controlled exports.
//! Session admission and confirmation need live principals. These tests exercise
//! the grant comparisons and the public policy, storage and evidence checks.

use setjoin_compliance::{
    archive_retention_export_guard::{
        policy::{Grant, Operation, Request},
        ExportScope, Holds, ItemDigest, Mailbox, MAX_EXPORT_BYTES, MAX_ITEMS, MAX_ITEM_BYTES,
        MAX_WINDOW_US,
    },
    archive_stub_resolver::{
        verify_stub, ArchiveHolds, ArchiveItem, ArchiveStub, PrimaryItem, StubError,
    },
    auto_expand_archive::{
        Access, ArchivePlanner, ArchivePolicy, Error as ArchiveError, ShardQuota,
    },
    custodian_bundle::HoldSnapshot,
    ediscovery_export_manifest::{ExportItem, ExportManifest, ExportObject, ManifestError},
    ediscovery_hold::{HoldBinding, HoldManager, HoldScope},
    exchange_governance_engine::Protection,
    mailbox_audit_query as audit,
    retention_label_cascade::{
        resolve, Decision, Error as PolicyError, PolicyTags, RetentionAction, RetentionPolicyTag,
        Source,
    },
};
use setjoin_contracts::ids::{ActorId, Generation};

const MAILBOX: Mailbox = Mailbox {
    tenant_id: 7,
    mailbox_id: 31,
};
const CLEAR: Holds = Holds {
    litigation: false,
    in_place: false,
    retention_lock: false,
};
const TAG: RetentionPolicyTag = RetentionPolicyTag {
    id: 17,
    action: RetentionAction::MoveToArchive,
    retention_days: Some(30),
};
const MESSAGE: &[u8] = b"Subject: receipt\r\nContent-Disposition: attachment\r\n\r\nABC";
const ALTERED: &[u8] = b"Subject: receipt\r\nContent-Disposition: attachment\r\n\r\nABD";
const HOLD: HoldBinding = HoldBinding {
    hold_id: 41,
    scope: HoldScope {
        case_id: 23,
        custodian_id: 13,
        mailbox_id: MAILBOX.mailbox_id,
        search_id: None,
    },
    placed_at_unix_seconds: 1,
};

#[test]
fn approval_binds_the_operation_and_exact_mailbox_window() {
    let scope = ExportScope {
        mailbox: MAILBOX,
        start_us: 100,
        end_us: 100 + MAX_WINDOW_US,
        purge_on_export: false,
    };
    let grant = Grant {
        actor: ActorId::new(13).unwrap(),
        generation: Generation(2),
        approved: Request {
            scope,
            operation: Operation::Export,
        },
    };
    // These are the request and grant comparisons used at preview and recheck.
    let mut renewed = grant;
    renewed.generation = Generation(3);
    assert!(grant != renewed);
    let mut archive = grant.approved;
    archive.operation = Operation::Archive(TAG);
    assert!(grant.approved != archive);
    let mut purge = grant.approved;
    purge.scope.purge_on_export = true;
    assert!(grant.approved != purge);

    let audit_scope = |owner: Mailbox| audit::Scope::Mailbox {
        tenant_id: owner.tenant_id,
        mailbox_id: owner.mailbox_id,
    };
    let mailbox = audit_scope(grant.approved.scope.mailbox);
    let query = audit::Query {
        scope: mailbox,
        start_us: scope.start_us,
        end_us: scope.end_us,
        logon_types: &[audit::LogonType::Owner],
        limit: 2,
        before: None,
    };
    let plan = audit::plan(mailbox, query).unwrap();
    let row = |occurred_at_us| audit::AuditRow {
        key: audit::Cursor {
            occurred_at_us,
            id: 1,
        },
        tenant_id: MAILBOX.tenant_id,
        mailbox_id: MAILBOX.mailbox_id,
        actor_user_id: Some(grant.actor.get()),
        logon_type: audit::LogonType::Owner,
        action: "mail.export",
        message_id: Some(19),
        details: None,
    };
    let first = row(scope.start_us);
    let last = row(scope.end_us - 1);
    assert_eq!(plan.project_page(&[last, first]).unwrap().rows.len(), 2);
    assert_eq!(
        plan.project_page(&[last, row(scope.start_us - 1)]),
        Err(audit::Error::InvalidRow)
    );
    assert_eq!(
        plan.project_row(&row(scope.end_us)),
        Err(audit::Error::InvalidRow)
    );
    let mut wider = grant.approved;
    wider.scope.end_us += 1;
    assert!(grant.approved != wider);
    let expanded = audit::Query {
        end_us: wider.scope.end_us,
        ..query
    };
    assert_eq!(
        audit::plan(mailbox, expanded).err(),
        Some(audit::Error::InvalidWindow)
    );
    let mut foreign = grant.approved;
    foreign.scope.mailbox.mailbox_id += 1;
    assert!(grant.approved != foreign);
    let other = audit::Query {
        scope: audit_scope(foreign.scope.mailbox),
        ..query
    };
    assert_eq!(
        audit::plan(mailbox, other).err(),
        Some(audit::Error::ScopeDenied)
    );
}

#[test]
fn only_a_due_unheld_copy_can_spend_the_last_bytes_of_archive_capacity() {
    let due = 30 * 86_400;
    let evaluate = |tag, holds, now| resolve(PolicyTags::default(), Some(tag), holds, 0, now);
    assert_eq!(
        evaluate(TAG, CLEAR, due - 1).unwrap().decision,
        Decision::RetainNotDue
    );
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
        assert_eq!(
            evaluate(TAG, holds, due).unwrap().decision,
            Decision::RetainUnderHold
        );
    }
    for action in [
        RetentionAction::PermanentlyDelete,
        RetentionAction::DeleteAndAllowRecovery,
    ] {
        assert_eq!(
            evaluate(RetentionPolicyTag { action, ..TAG }, CLEAR, due),
            Err(PolicyError::InvalidArchiveAction)
        );
    }
    let invalid = RetentionPolicyTag {
        retention_days: Some(0),
        ..TAG
    };
    assert_eq!(
        evaluate(invalid, CLEAR, due),
        Err(PolicyError::InvalidPeriod(Source::Archive))
    );

    assert_eq!(
        evaluate(TAG, CLEAR, due).unwrap().decision,
        Decision::MoveToArchive
    );
    let bytes = ItemDigest::from_bytes(19, MESSAGE).byte_count;
    let quota = ShardQuota {
        warning_bytes: 10,
        auto_expand_bytes: 20,
        prohibit_bytes: 10 + bytes,
    };
    let policy = ArchivePolicy {
        primary: quota,
        auxiliary: quota,
        max_shards: 1,
        max_tenant_bytes: quota.prohibit_bytes,
    };
    let mut archive = ArchivePlanner::new(MAILBOX.tenant_id, policy, Access::Active).unwrap();
    archive.append(10).unwrap();
    assert_eq!(archive.append(bytes + 1), Err(ArchiveError::Prohibited));
    assert_eq!(archive.used_bytes(), 10);
    assert_eq!(
        archive.append(bytes).unwrap().used_bytes,
        quota.prohibit_bytes
    );
    assert_eq!(archive.append(1), Err(ArchiveError::Prohibited));
    assert_eq!(archive.used_bytes(), quota.prohibit_bytes);
}

fn registry() -> HoldManager {
    let mut registry = HoldManager::default();
    registry.place(HOLD).unwrap();
    registry
}

fn export_item(item_id: i64, bytes: &[u8]) -> ExportItem<'_> {
    ExportItem {
        binding: HOLD,
        snapshot: HoldSnapshot {
            case_id: HOLD.scope.case_id,
            custodian_id: HOLD.scope.custodian_id,
            hold_epoch: 1,
            max_indexable_bytes: MAX_ITEM_BYTES,
        },
        item_id,
        bytes,
    }
}

#[test]
fn existing_archive_copy_must_preserve_the_hold_and_the_complete_attachment() {
    let holds = registry();
    let primary = PrimaryItem {
        owner: MAILBOX,
        content: ItemDigest::from_bytes(19, MESSAGE),
        protection: Some(Protection {
            holds: CLEAR,
            matched_search_ids: Some(&[]),
        }),
    };
    let stub = ArchiveStub {
        owner: MAILBOX,
        primary_item_id: primary.content.item_id,
        shard_id: 1,
        target: ItemDigest::from_bytes(91, MESSAGE),
    };
    let protected = ArchiveHolds {
        flags: CLEAR,
        bindings: &[HOLD],
    };
    let copy = ArchiveItem {
        binding: stub,
        bytes: Some(MESSAGE),
        holds: Some(protected),
    };
    let check = |item| verify_stub(&holds, primary, stub, &[item]);
    let verified = check(copy).unwrap();
    assert_eq!(verified.preserved_bindings, 1);
    assert_eq!(verified.verified_bytes, primary.content.byte_count);
    // The metadata limit precedes the length mismatch with the small fixture.
    let mut oversized = primary;
    oversized.content.byte_count = MAX_ITEM_BYTES + 1;
    assert_eq!(
        verify_stub(&holds, oversized, stub, &[copy]),
        Err(StubError::SizeLimit)
    );
    let mut foreign = copy;
    foreign.binding.owner.tenant_id += 1;
    assert_eq!(check(foreign), Err(StubError::OwnerMismatch));
    let dropped = ArchiveHolds {
        bindings: &[],
        ..protected
    };
    assert_eq!(
        check(ArchiveItem {
            holds: Some(dropped),
            ..copy
        }),
        Err(StubError::HoldNotPreserved)
    );
    assert_eq!(
        check(ArchiveItem {
            holds: None,
            ..copy
        }),
        Err(StubError::InvalidHoldEvidence)
    );
    assert_eq!(
        check(ArchiveItem {
            bytes: Some(ALTERED),
            ..copy
        }),
        Err(StubError::ContentMismatch)
    );

    let item = export_item(stub.primary_item_id, copy.bytes.unwrap());
    let manifest = ExportManifest::build(&holds, &[item]).unwrap();
    let pin = manifest.manifest_digest;
    let object = ExportObject {
        sha256: primary.content.sha256,
        bytes: MESSAGE,
    };
    let verify = |object| manifest.verify(pin, &holds, &[object]);
    let summary = verify(object).unwrap();
    assert_eq!(summary.exported_bytes, verified.verified_bytes);
    assert_eq!(summary.item_count, 1);
    assert_eq!(
        verify(ExportObject {
            bytes: ALTERED,
            ..object
        }),
        Err(ManifestError::ContentMismatch)
    );
    let replacement = ExportManifest::build(&holds, &[export_item(item.item_id, ALTERED)]).unwrap();
    let changed = ExportObject {
        sha256: ItemDigest::from_bytes(item.item_id, ALTERED).sha256,
        bytes: ALTERED,
    };
    assert!(replacement
        .verify(replacement.manifest_digest, &holds, &[changed])
        .is_ok());
    assert_eq!(
        replacement.verify(pin, &holds, &[changed]),
        Err(ManifestError::DigestMismatch)
    );
    assert_eq!(
        manifest.verify(pin, &HoldManager::default(), &[object]),
        Err(ManifestError::HoldMismatch)
    );
}

#[test]
fn duplicate_bodies_spend_the_full_item_and_logical_byte_budgets() {
    let holds = registry();
    let rows: Vec<_> = (1..=MAX_ITEMS + 1)
        .map(|id| export_item(i64::try_from(id).unwrap(), MESSAGE))
        .collect();
    for invalid in [&rows[..0], &rows[..]] {
        assert_eq!(
            ExportManifest::build(&holds, invalid).err(),
            Some(ManifestError::InvalidCount)
        );
    }
    let manifest = ExportManifest::build(&holds, &rows[..MAX_ITEMS]).unwrap();
    let object = ExportObject {
        sha256: ItemDigest::from_bytes(1, MESSAGE).sha256,
        bytes: MESSAGE,
    };
    let summary = manifest
        .verify(manifest.manifest_digest, &holds, &[object])
        .unwrap();
    assert_eq!(summary.item_count, MAX_ITEMS);
    assert_eq!(summary.duplicate_count, MAX_ITEMS - 1);
    assert_eq!(summary.primary_count, 1);
    assert_eq!(summary.exported_bytes, MESSAGE.len() as u64);
    assert_eq!(summary.logical_bytes, (MESSAGE.len() * MAX_ITEMS) as u64);

    // Exceed the logical limit by one byte without allocating a full export.
    let block = vec![0; 2 * 1024 * 1024];
    let count = usize::try_from(MAX_EXPORT_BYTES / block.len() as u64).unwrap();
    let mut oversized: Vec<_> = rows[..count]
        .iter()
        .map(|row| export_item(row.item_id, &block))
        .collect();
    oversized.push(export_item(rows[count].item_id, b"x"));
    assert_eq!(
        ExportManifest::build(&holds, &oversized).err(),
        Some(ManifestError::SizeLimit)
    );
}
