//! A17 (#983) offline checks across mailbox retention, holds and investigation exports.
//! The principal-bound review guard has its own unit tests. These exercise the
//! public policy and evidence APIs with one mailbox and overlapping searches.

use setjoin_compliance::{
    archive_stub_resolver::Mailbox,
    custodian_bundle::{HoldSnapshot, ItemDigest},
    ediscovery_bundle_verify::{BundleError, BundleManifest, BundleScope, Format},
    ediscovery_export_manifest::{ExportItem, ExportObject, ManifestError},
    ediscovery_hold::{HoldBinding, HoldError, HoldManager, HoldScope, ReleaseApproval},
    hold_scope_resolver::{self as scope, Coverage, Hold, Item, Scope, SearchMatches},
    mail_retention_review::{Record, Retention},
    retention_delete_block_guard::{Binding, Denial, Limits, RetentionDeleteBlockGuard, Snapshot},
    retention_label_cascade::{
        resolve_tracks, Decision, PolicyTags, RetentionAction, RetentionPolicyTag, RetentionTracks,
        Source,
    },
};
use setjoin_contracts::ids::Generation;

const DAY: i64 = 86_400;
const START: i64 = 1_700_000_000;
const DUE: i64 = START + 30 * DAY;
const MAILBOX: Mailbox = Mailbox {
    tenant_id: 7,
    mailbox_id: 11,
};
const MESSAGE: Record = Record {
    mailbox: MAILBOX,
    item_id: 31,
    version: Generation(4),
};
const SEARCH: i64 = 53;
const CASE_HOLD: HoldBinding = HoldBinding {
    hold_id: 61,
    scope: HoldScope {
        case_id: 17,
        custodian_id: 23,
        mailbox_id: MAILBOX.mailbox_id,
        search_id: Some(SEARCH),
    },
    placed_at_unix_seconds: START + DAY,
};
const QUERY: Hold = query_hold(CASE_HOLD);

const fn query_hold(binding: HoldBinding) -> Hold {
    Hold {
        tenant_id: MAILBOX.tenant_id,
        hold_id: binding.hold_id,
        scope: Scope::InPlaceQuery {
            mailbox_id: binding.scope.mailbox_id,
            search_id: binding.scope.search_id.unwrap(),
        },
        placed_at_unix_seconds: binding.placed_at_unix_seconds,
        expires_at_unix_seconds: None,
        released_at_unix_seconds: None,
    }
}

fn item(record: Record) -> Item {
    Item {
        tenant_id: record.mailbox.tenant_id,
        mailbox_id: record.mailbox.mailbox_id,
        item_id: record.item_id,
    }
}

fn matches(search_ids: &[i64]) -> SearchMatches<'_> {
    SearchMatches {
        item: item(MESSAGE),
        search_ids,
    }
}

fn policy(protection: &scope::Resolution) -> Retention {
    Retention {
        record: MESSAGE,
        start: START,
        tags: PolicyTags {
            personal: Some(RetentionPolicyTag {
                id: 1,
                action: RetentionAction::DeleteAndAllowRecovery,
                retention_days: Some(7),
            }),
            folder: None,
            default: Some(RetentionPolicyTag {
                id: 2,
                action: RetentionAction::PermanentlyDelete,
                retention_days: Some(30),
            }),
        },
        archive: Some(RetentionPolicyTag {
            id: 3,
            action: RetentionAction::MoveToArchive,
            retention_days: Some(14),
        }),
        holds: Some(protection.retention_holds()),
    }
}

fn tracks(protection: &scope::Resolution, now: i64) -> RetentionTracks {
    let p = policy(protection);
    resolve_tracks(p.tags, p.archive, p.holds.unwrap(), p.start, now).unwrap()
}

#[test]
fn only_a_confirmed_search_miss_leaves_the_two_deadlines_unblocked() {
    let resolve = |membership, now| {
        scope::resolve(MAILBOX.tenant_id, item(MESSAGE), &[QUERY], membership, now)
    };
    let miss = resolve(Some(matches(&[])), DUE - 1).unwrap();
    assert_eq!(miss.coverage(), Coverage::Clear);
    let before = tracks(&miss, DUE - 1);
    assert_eq!(before.policy.inherited.unwrap().0, Source::Item);
    assert_eq!(before.policy.preservation.unwrap().0, Source::Default);
    assert_eq!(before.policy.decision, Decision::RetainNotDue);
    assert_eq!(before.archive.unwrap().decision, Decision::MoveToArchive);
    let due = resolve(Some(matches(&[])), DUE).unwrap();
    assert_eq!(tracks(&due, DUE).policy.decision, Decision::RetainExpired);

    let unknown = resolve(None, DUE).unwrap();
    assert_eq!(
        unknown.preview_release(MAILBOX.tenant_id, QUERY.hold_id),
        Err(scope::Error::IncompleteSearch)
    );
    let hit = resolve(Some(matches(&[SEARCH])), DUE).unwrap();
    for protection in [&unknown, &hit] {
        assert_eq!(protection.active(), &[QUERY]);
        let held = tracks(protection, DUE);
        assert_eq!(held.policy.decision, Decision::RetainUnderHold);
        assert_eq!(held.archive.unwrap().decision, Decision::RetainUnderHold);
    }
    let mut unrelated = matches(&[]);
    unrelated.item.item_id += 1;
    assert_eq!(
        resolve(Some(unrelated), DUE),
        Err(scope::Error::ItemMismatch)
    );
    let mut foreign = matches(&[]);
    foreign.item.tenant_id += 1;
    assert_eq!(
        resolve(Some(foreign), DUE),
        Err(scope::Error::TenantMismatch)
    );
}

#[test]
fn releasing_a_query_cannot_shorten_an_overlapping_preservation_lock() {
    let lock = Hold {
        hold_id: 62,
        scope: Scope::PreservationLock {
            mailbox_id: Some(MAILBOX.mailbox_id),
        },
        expires_at_unix_seconds: Some(DUE + DAY),
        ..QUERY
    };
    let resolve = |now| {
        scope::resolve(
            MAILBOX.tenant_id,
            item(MESSAGE),
            &[QUERY, lock],
            Some(matches(&[SEARCH])),
            now,
        )
        .unwrap()
    };
    let held = resolve(DUE + DAY - 1);
    assert_eq!(held.coverage(), Coverage::Indefinite);
    let preview = held
        .preview_release(MAILBOX.tenant_id, QUERY.hold_id)
        .unwrap();
    assert_eq!(preview.coverage(), Coverage::UntilUnixSeconds(DUE + DAY));
    assert_eq!(
        preview.preview_release(MAILBOX.tenant_id, lock.hold_id),
        Err(scope::Error::PreservationLocked)
    );
    let remaining = tracks(&preview, DUE + DAY - 1);
    assert_eq!(remaining.policy.decision, Decision::RetainUnderHold);
    assert_eq!(
        remaining.archive.unwrap().decision,
        Decision::RetainUnderHold
    );
    assert_eq!(held.active(), &[lock, QUERY]);
    assert_eq!(resolve(DUE + DAY).active(), &[QUERY]);
}

#[test]
fn retention_evidence_is_bound_to_the_mailbox_version_and_original_start() {
    let held = scope::resolve(MAILBOX.tenant_id, item(MESSAGE), &[QUERY], None, DUE).unwrap();
    let p = policy(&held);
    let binding = Binding {
        item: item(p.record),
        generation: p.record.version,
        start_unix_seconds: p.start,
    };
    let limits = Limits {
        tenant_id: MAILBOX.tenant_id,
        minimum_days: 1,
        maximum_days: 365,
    };
    let mut guard = RetentionDeleteBlockGuard::new(binding, limits).unwrap();
    let snapshot = Snapshot {
        binding,
        retention_days: 30,
        locked: false,
        holds: p.holds,
    };
    for other in [
        Binding {
            generation: Generation(3),
            ..binding
        },
        Binding {
            start_unix_seconds: START + 1,
            ..binding
        },
        Binding {
            item: Item {
                mailbox_id: MAILBOX.mailbox_id + 1,
                ..binding.item
            },
            ..binding
        },
    ] {
        assert_eq!(
            guard.observe(Snapshot {
                binding: other,
                ..snapshot
            }),
            Err(Denial::Forbidden)
        );
    }
    assert_eq!(guard.observe(snapshot), Ok(()));
}

const CASE: BundleScope = BundleScope {
    tenant_id: MAILBOX.tenant_id,
    case_id: CASE_HOLD.scope.case_id,
    format: Format::Eml,
};
const FIRST: &[u8] = b"Subject: statement\r\n\r\nApril\r\n";
const LAST: &[u8] = b"Subject: receipt\r\n\r\nAmount: 40\r\n";
const ALTERED: &[u8] = b"Subject: receipt\r\n\r\nAmount: 49\r\n";

fn collection() -> [ExportItem<'static>; 2] {
    let first = ExportItem {
        binding: CASE_HOLD,
        snapshot: HoldSnapshot {
            case_id: CASE.case_id,
            custodian_id: CASE_HOLD.scope.custodian_id,
            hold_epoch: 2,
            max_indexable_bytes: 1024,
        },
        item_id: MESSAGE.item_id,
        bytes: FIRST,
    };
    let last = ExportItem {
        item_id: MESSAGE.item_id + 1,
        bytes: LAST,
        ..first
    };
    [first, last]
}

fn delivery() -> [ExportObject<'static>; 2] {
    collection().map(|item| ExportObject {
        sha256: ItemDigest::from_bytes(item.item_id, item.bytes).sha256,
        bytes: item.bytes,
    })
}

#[test]
fn investigation_requires_the_complete_ordered_delivery_and_original_case_pin() {
    let mut holds = HoldManager::default();
    holds.place(CASE_HOLD).unwrap();
    let chunks = [FIRST, LAST];
    let bundle = BundleManifest::build(CASE, &holds, &collection(), &[], &chunks).unwrap();
    let pin = bundle.digest;
    let objects = delivery();
    let summary = bundle.verify(CASE, pin, &holds, &objects, &chunks).unwrap();
    assert_eq!(summary.inventory.item_count, 2);
    assert_eq!(
        summary.inventory.logical_bytes,
        (FIRST.len() + LAST.len()) as u64
    );
    assert_eq!(summary.bundle_bytes, summary.inventory.logical_bytes);

    let other_case = BundleScope {
        case_id: CASE.case_id + 1,
        ..CASE
    };
    assert_eq!(
        bundle.verify(other_case, pin, &holds, &objects, &chunks),
        Err(BundleError::InvalidScope)
    );
    assert_eq!(
        bundle.verify(CASE, pin, &holds, &objects, &[FIRST]),
        Err(BundleError::Truncated)
    );
    assert_eq!(
        bundle.verify(CASE, pin, &holds, &objects, &[LAST, FIRST]),
        Err(BundleError::ChunkMismatch)
    );
    assert_eq!(
        bundle.verify(CASE, pin, &holds, &objects[..1], &chunks),
        Err(BundleError::Manifest(ManifestError::InventoryMismatch))
    );
    let mut altered = objects;
    altered[1].bytes = ALTERED;
    assert_eq!(
        bundle.verify(CASE, pin, &holds, &altered, &chunks),
        Err(BundleError::Manifest(ManifestError::ContentMismatch))
    );

    // A valid export of just the first message cannot stand in for this case inventory.
    let prefix = BundleManifest::build(CASE, &holds, &collection()[..1], &[], &[FIRST]).unwrap();
    assert_eq!(
        prefix.verify(CASE, pin, &holds, &objects[..1], &[FIRST]),
        Err(BundleError::DigestMismatch)
    );
}

#[test]
fn changing_only_the_search_breaks_both_the_live_binding_and_the_case_pin() {
    let mut holds = HoldManager::default();
    holds.place(CASE_HOLD).unwrap();
    let chunks = [FIRST, LAST];
    let bundle = BundleManifest::build(CASE, &holds, &collection(), &[], &chunks).unwrap();
    let pin = bundle.digest;
    let mut other = CASE_HOLD;
    other.scope.search_id = Some(SEARCH + 1);
    let mut wrong_registry = HoldManager::default();
    wrong_registry.place(other).unwrap();
    assert_eq!(
        bundle.verify(CASE, pin, &wrong_registry, &delivery(), &chunks),
        Err(BundleError::Manifest(ManifestError::HoldMismatch))
    );
    let mut rebound = collection();
    for row in &mut rebound {
        row.binding = other;
    }
    let replacement = BundleManifest::build(CASE, &wrong_registry, &rebound, &[], &chunks).unwrap();
    assert_eq!(
        replacement.verify(CASE, pin, &wrong_registry, &delivery(), &chunks),
        Err(BundleError::DigestMismatch)
    );
}

#[test]
fn release_invalidates_the_export_while_another_search_still_protects_the_mail() {
    let mut holds = HoldManager::default();
    holds.place(CASE_HOLD).unwrap();
    let mut other = CASE_HOLD;
    other.hold_id += 1;
    other.scope.search_id = Some(SEARCH + 1);
    holds.place(other).unwrap();
    let chunks = [FIRST, LAST];
    let bundle = BundleManifest::build(CASE, &holds, &collection(), &[], &chunks).unwrap();
    let pin = bundle.digest;
    let approvals = [71, 72].map(|approver_id| ReleaseApproval {
        hold_id: CASE_HOLD.hold_id,
        request_id: 81,
        approver_id,
        approved_at_unix_seconds: DUE,
    });
    assert_eq!(
        holds.release(CASE_HOLD.hold_id, &[approvals[0]; 2], DUE),
        Err(HoldError::InvalidApprovals)
    );
    let verified = bundle
        .verify(CASE, pin, &holds, &delivery(), &chunks)
        .unwrap();
    assert_eq!(verified.inventory.item_count, 2);
    holds.release(CASE_HOLD.hold_id, &approvals, DUE).unwrap();
    assert_eq!(
        bundle.verify(CASE, pin, &holds, &delivery(), &chunks),
        Err(BundleError::Manifest(ManifestError::HoldMismatch))
    );
    let active: Vec<_> = holds
        .active_for_mailbox(MAILBOX.mailbox_id)
        .map(|hold| query_hold(hold.binding))
        .collect();
    let remaining = scope::resolve(
        MAILBOX.tenant_id,
        item(MESSAGE),
        &active,
        Some(matches(&[SEARCH, SEARCH + 1])),
        DUE,
    )
    .unwrap();
    assert_eq!(remaining.active(), &[query_hold(other)]);
    assert_eq!(
        tracks(&remaining, DUE).policy.decision,
        Decision::RetainUnderHold
    );
}
