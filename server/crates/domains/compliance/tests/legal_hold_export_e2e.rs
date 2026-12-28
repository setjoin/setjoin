//! Follow one search hit through retention and a case-bound EML export.

use setjoin_compliance::{
    auto_expand_archive::{Access, ArchivePlanner, ArchivePolicy, ShardQuota},
    custodian_bundle::HoldSnapshot,
    ediscovery_bundle_verify::{BundleError, BundleManifest, BundleScope, Format},
    ediscovery_export_manifest::{ExportItem, ExportObject, ManifestError},
    ediscovery_hold::{HoldBinding, HoldManager, HoldScope, ReleaseApproval},
    exchange_governance_engine::{Decision, Error, GovernanceEngine, Plan, Protection, Request},
    mailbox_audit_log::{Action, AuditPolicy, BypassList, MailboxAccess},
    mrm_retention_tags::{
        Decision as Retention, Holds, PolicyTags, RetentionAction::PermanentlyDelete,
        RetentionPolicyTag,
    },
};
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};

const START: i64 = 1_700_000_000;
const DUE: i64 = START + 30 * 86_400;
const SEARCH: i64 = 17;
const HIT: Option<&[i64]> = Some(&[SEARCH]);
const MESSAGE: i64 = 23;
const EML: &[u8] = b"Subject: invoice\r\n\r\nAmount: 100\r\n";
const ALTERED: &[u8] = b"Subject: invoice\r\n\r\nAmount: 900\r\n";
const SCOPE: BundleScope = BundleScope {
    tenant_id: 3,
    case_id: 5,
    format: Format::Eml,
};
const HOLD: HoldBinding = HoldBinding {
    hold_id: 7,
    scope: HoldScope {
        case_id: SCOPE.case_id,
        custodian_id: 11,
        mailbox_id: 13,
        search_id: Some(SEARCH),
    },
    placed_at_unix_seconds: DUE - 1,
};
const ACCESS: MailboxAccess = MailboxAccess {
    tenant_id: SCOPE.tenant_id,
    mailbox_id: HOLD.scope.mailbox_id,
    owner_user_id: HOLD.scope.custodian_id,
    actor_user_id: HOLD.scope.custodian_id,
    admin_access: false,
    action: Action::HardDelete,
    message_id: Some(MESSAGE),
    occurred_at_us: DUE * 1_000_000,
};

fn active_hold() -> HoldManager {
    let mut holds = HoldManager::default();
    holds.place(HOLD).expect("place search hold");
    holds
}

fn purge<'a>(
    holds: &HoldManager,
    access: MailboxAccess,
    matched_search_ids: Option<&'a [i64]>,
) -> Result<Plan<'a>, Error> {
    let quota = ShardQuota {
        warning_bytes: 80,
        auto_expand_bytes: 90,
        prohibit_bytes: 100,
    };
    let policy = ArchivePolicy {
        primary: quota,
        auxiliary: quota,
        max_shards: 2,
        max_tenant_bytes: 200,
    };
    let archive =
        ArchivePlanner::new(SCOPE.tenant_id, policy, Access::Active).map_err(Error::Archive)?;
    let engine = GovernanceEngine {
        tenant_id: SCOPE.tenant_id,
        holds,
        audit_policy: &AuditPolicy::default(),
        bypass: &BypassList::default(),
        dlp_rules: &[],
        journal_rules: &[],
        archive: &archive,
    };
    engine.evaluate(
        access,
        Request::Retention {
            protection: Protection {
                holds: Holds {
                    litigation: false,
                    in_place: false,
                    retention_lock: false,
                },
                matched_search_ids,
            },
            tags: PolicyTags {
                personal: Some(RetentionPolicyTag {
                    id: 29,
                    action: PermanentlyDelete,
                    retention_days: Some(30),
                }),
                ..PolicyTags::default()
            },
            start_unix_seconds: START,
        },
    )
}

fn export(scope: BundleScope, holds: &HoldManager, bytes: &[u8]) -> BundleManifest {
    let item = ExportItem {
        binding: HOLD,
        snapshot: HoldSnapshot {
            case_id: HOLD.scope.case_id,
            custodian_id: HOLD.scope.custodian_id,
            hold_epoch: 1,
            max_indexable_bytes: 1024,
        },
        item_id: MESSAGE,
        bytes,
    };
    BundleManifest::build(scope, holds, &[item], &[], &[bytes]).expect("build held EML export")
}

fn original() -> ExportObject<'static> {
    ExportObject {
        sha256: Digest(Sha256::digest(EML).into()),
        bytes: EML,
    }
}

#[test]
fn search_hold_vetoes_due_purge_and_release_invalidates_export() -> Result<(), Error> {
    let mut holds = active_hold();
    // Unknown membership cannot rule out a hit. Only a confirmed miss can purge.
    for membership in [HIT, None] {
        let held = purge(&holds, ACCESS, membership)?;
        assert_eq!(held.audit.decision, Decision::RetainUnderHold);
        assert!(!held.allows_action());
    }
    let unrelated = MailboxAccess {
        message_id: Some(MESSAGE + 1),
        ..ACCESS
    };
    let miss = purge(&holds, unrelated, Some(&[]))?;
    assert_eq!(
        miss.audit.decision,
        Decision::Retention(Retention::Apply(PermanentlyDelete))
    );
    assert!(miss.allows_action());

    let bundle = export(SCOPE, &holds, EML);
    let pin = bundle.digest;
    let summary = bundle
        .verify(SCOPE, pin, &holds, &[original()], &[EML])
        .expect("verify held message against the case pin");
    assert_eq!(summary.inventory.item_count, 1);
    assert_eq!(summary.inventory.primary_count, 1);
    assert_eq!(summary.inventory.exported_bytes, EML.len() as u64);
    assert_eq!(summary.bundle_bytes, EML.len() as u64);
    assert!(!purge(&holds, ACCESS, HIT)?.allows_action());

    let approvals = [31, 37].map(|approver_id| ReleaseApproval {
        hold_id: HOLD.hold_id,
        request_id: 41,
        approver_id,
        approved_at_unix_seconds: DUE + 1,
    });
    holds
        .release(HOLD.hold_id, &approvals, DUE + 2)
        .expect("release hold");
    let later = MailboxAccess {
        occurred_at_us: (DUE + 3) * 1_000_000,
        ..ACCESS
    };
    let released = purge(&holds, later, HIT)?;
    assert_eq!(
        released.audit.decision,
        Decision::Retention(Retention::Apply(PermanentlyDelete))
    );
    assert!(released.allows_action());
    assert_eq!(
        bundle.verify(SCOPE, pin, &holds, &[original()], &[EML]),
        Err(BundleError::Manifest(ManifestError::HoldMismatch))
    );
    Ok(())
}

#[test]
fn case_pin_rejects_changed_objects_chunks_and_rebuilt_delivery() {
    let holds = active_hold();
    let bundle = export(SCOPE, &holds, EML);
    let pin = bundle.digest;
    assert_eq!(
        bundle.verify(SCOPE, pin, &holds, &[], &[EML]),
        Err(BundleError::Manifest(ManifestError::InventoryMismatch))
    );
    let changed = ExportObject {
        bytes: ALTERED,
        ..original()
    };
    assert_eq!(
        bundle.verify(SCOPE, pin, &holds, &[changed], &[EML]),
        Err(BundleError::Manifest(ManifestError::ContentMismatch))
    );
    assert_eq!(
        bundle.verify(SCOPE, pin, &holds, &[original()], &[ALTERED]),
        Err(BundleError::ChunkMismatch)
    );
    let replacement = export(SCOPE, &holds, ALTERED);
    let rehashed = ExportObject {
        sha256: Digest(Sha256::digest(ALTERED).into()),
        bytes: ALTERED,
    };
    assert_eq!(
        replacement.verify(SCOPE, pin, &holds, &[rehashed], &[ALTERED]),
        Err(BundleError::DigestMismatch)
    );
}

#[test]
fn matching_case_hold_and_message_ids_cannot_cross_tenants() {
    let local = active_hold();
    let foreign = BundleScope {
        tenant_id: SCOPE.tenant_id + 1,
        ..SCOPE
    };
    let access = MailboxAccess {
        tenant_id: foreign.tenant_id,
        ..ACCESS
    };
    assert!(matches!(
        purge(&local, access, HIT),
        Err(Error::TenantMismatch)
    ));

    let bundle = export(SCOPE, &local, EML);
    let other = active_hold();
    let foreign_bundle = export(foreign, &other, EML);
    assert_ne!(bundle.digest, foreign_bundle.digest);
    assert_eq!(
        bundle.verify(foreign, bundle.digest, &other, &[original()], &[EML]),
        Err(BundleError::InvalidScope)
    );
    assert_eq!(
        foreign_bundle.verify(foreign, bundle.digest, &other, &[original()], &[EML]),
        Err(BundleError::DigestMismatch)
    );
}
