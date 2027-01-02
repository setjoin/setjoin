//! Offline Exchange SE CU1 cutover readiness for one mailbox at one checkpoint.
//! The caller binds complete snapshots to the signed evidence, resolves trusted
//! owners independently and supplies the current Unix time. This check performs
//! no I/O and grants no authority. Recheck the live state at cutover.
#![forbid(unsafe_code)]

use crate::{
    migration_shadow::{MigrationError, MigrationShadow, Transition},
    permission_migrator::PermissionReport,
    three_way_reconcile,
    write_fence::{CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceError, WriteFence},
};
use serde::Serialize;
use std::collections::BTreeSet;

/// Supply disposable reconstructions of the shadow and fence. Their real
/// transitions run locally and neither resulting state escapes the evaluator.
pub struct Preflight<'a> {
    pub shadow: MigrationShadow,
    pub fence: WriteFence,
    pub checkpoint: &'a CutoverCheckpoint,
    pub owners: &'a CutoverOwners,
    pub receipt: Option<&'a CutoverReceipt>,
    pub now: u64,
    pub reconciliation: &'a three_way_reconcile::Report,
    /// Include every trustee. Exclude only explicitly resolved or reviewed
    /// nonblocking remediations. Unclassified findings block by default.
    pub permissions: &'a [PermissionReport<'a>],
}

/// Declaration order is report order. Never include identifiers, evidence,
/// signatures, permission text or other caller data in a blocker.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Blocker {
    InvalidAuthorityEpoch,
    NotInShadow,
    FoldersNotCaughtUp,
    UnexplainedLoss,
    OutsideRollbackWindow,
    InvalidCheckpoint,
    MissingReceipt,
    DuplicateApprover,
    InvalidSignature,
    FenceRejected,
    PermissionRemediation,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[must_use]
pub struct PreflightReport {
    blockers: BTreeSet<Blocker>,
}

impl PreflightReport {
    pub fn is_ready(&self) -> bool {
        self.blockers.is_empty()
    }

    pub fn blockers(&self) -> &BTreeSet<Blocker> {
        &self.blockers
    }
}

/// Check independent requirements even when another check has failed.
pub fn evaluate(mut input: Preflight<'_>) -> PreflightReport {
    let mut blockers = BTreeSet::new();
    let epoch = input.shadow.authority_epoch();
    let checkpoint = input.checkpoint;
    if epoch == 0
        || epoch != input.fence.authority_epoch()
        || epoch.checked_add(1) != Some(checkpoint.authority_epoch)
    {
        blockers.insert(Blocker::InvalidAuthorityEpoch);
    }

    // Only the shadow transition can inspect the entire fixed inventory,
    // including unpublished tombstones, more pages and expired cursors.
    if let Err(error) = input.shadow.transition(epoch, Transition::Cutover) {
        blockers.insert(match error {
            MigrationError::SyncIncomplete => Blocker::FoldersNotCaughtUp,
            MigrationError::MeetingMismatch => Blocker::UnexplainedLoss,
            MigrationError::EpochOverflow | MigrationError::StaleEpoch => {
                Blocker::InvalidAuthorityEpoch
            }
            _ => Blocker::NotInShadow,
        });
    }
    if !input.reconciliation.cutover_allowed() {
        blockers.insert(Blocker::UnexplainedLoss);
    }
    if !(checkpoint.cutover_at..checkpoint.rollback_until).contains(&input.now) {
        blockers.insert(Blocker::OutsideRollbackWindow);
    }

    // The fence binds the run and verifies both role-specific signatures
    // against the exact checkpoint before admitting a transfer.
    if let Some(receipt) = input.receipt {
        let mut fence = input.fence;
        if let Err(error) = fence.cutover(checkpoint.clone(), input.owners, receipt, input.now) {
            blockers.insert(match error {
                FenceError::EpochMismatch | FenceError::EpochOverflow => {
                    Blocker::InvalidAuthorityEpoch
                }
                FenceError::InvalidCheckpoint => Blocker::InvalidCheckpoint,
                FenceError::DuplicateApprover => Blocker::DuplicateApprover,
                FenceError::InvalidSignature => Blocker::InvalidSignature,
                FenceError::OutsideRollbackWindow => Blocker::OutsideRollbackWindow,
                _ => Blocker::FenceRejected,
            });
        }
    } else {
        blockers.insert(Blocker::MissingReceipt);
    }
    if input.permissions.first().is_some_and(|first| {
        first.mailbox_id <= 0
            || input.permissions.iter().any(|report| {
                report.mailbox_id != first.mailbox_id
                    || report.user_id <= 0
                    || !report.remediations.is_empty()
            })
    }) {
        blockers.insert(Blocker::PermissionRemediation);
    }
    PreflightReport { blockers }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        migration_shadow::{RecurringMeeting, SeriesIdentity, SyncPage, Tombstone, Watermark},
        permission_migrator::{map_permissions, ExchangePermission},
        three_way_reconcile::{reconcile, EntityKey, Entry},
        write_fence::Approver,
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use setjoin_contracts::ids::ActorId;

    fn page(through: u64) -> SyncPage {
        SyncPage {
            through,
            sync_state: format!("private-cursor-{through}"),
            more_changes: false,
            tombstones: vec![],
        }
    }

    fn shadow(epoch: u64) -> MigrationShadow {
        let folders = ["first", "second"];
        let mut shadow = MigrationShadow::new(epoch, folders).unwrap();
        shadow.transition(epoch, Transition::StartCopy).unwrap();
        for folder in folders {
            shadow
                .stage_page(folder, &Watermark::default(), page(1))
                .unwrap();
        }
        shadow.transition(epoch, Transition::EnterShadow).unwrap();
        shadow
    }

    struct Evidence {
        checkpoint: CutoverCheckpoint,
        owners: CutoverOwners,
        receipt: CutoverReceipt,
        reconciliation: three_way_reconcile::Report,
    }

    impl Evidence {
        fn signed() -> Self {
            Self::signed_at_epoch(2)
        }

        fn signed_at_epoch(authority_epoch: u64) -> Self {
            let checkpoint = CutoverCheckpoint {
                run_id: 7,
                authority_epoch,
                evidence_sha256: [3; 32],
                cutover_at: 100,
                rollback_until: 200,
                reversible_writes: BTreeSet::new(),
                max_writes: 0,
            };
            let owner = |id: u8| {
                let key = Ed25519KeyPair::from_seed_unchecked(&[id; 32]).unwrap();
                let approver =
                    Approver::ed25519(ActorId::new(id.into()).unwrap(), key.public_key().as_ref())
                        .unwrap();
                (approver, key)
            };
            let (customer_acceptance, customer) = owner(1);
            let (product_release, release) = owner(2);
            let owners = CutoverOwners {
                customer_acceptance,
                product_release,
            };
            let digest = checkpoint.signing_digest(&owners, None).unwrap();
            Self {
                checkpoint,
                owners,
                receipt: CutoverReceipt {
                    signing_algorithm: None,
                    customer_signature: customer.sign(&digest).as_ref().to_vec(),
                    release_signature: release.sign(&digest).as_ref().to_vec(),
                },
                reconciliation: reconcile(&[], &[], &[]),
            }
        }

        fn input(&self) -> Preflight<'_> {
            Preflight {
                shadow: shadow(1),
                fence: WriteFence::new(7, 1).unwrap(),
                checkpoint: &self.checkpoint,
                owners: &self.owners,
                receipt: Some(&self.receipt),
                now: 100,
                reconciliation: &self.reconciliation,
                permissions: &[],
            }
        }
    }

    fn blocked(input: Preflight<'_>, reason: Blocker) {
        let report = evaluate(input);
        assert!(!report.is_ready());
        assert_eq!(report.blockers(), &BTreeSet::from([reason]));
    }

    #[test]
    fn rollback_window_includes_start_and_excludes_end() {
        let evidence = Evidence::signed();
        for now in [100, 199] {
            let mut input = evidence.input();
            input.now = now;
            assert!(evaluate(input).is_ready());
        }
        for now in [99, 200] {
            let mut input = evidence.input();
            input.now = now;
            blocked(input, Blocker::OutsideRollbackWindow);
        }
    }

    #[test]
    fn epochs_must_agree_and_advance_once_without_overflow() {
        let evidence = Evidence::signed();
        for epoch in [0, 2, u64::MAX] {
            let mut input = evidence.input();
            input.shadow = shadow(epoch);
            blocked(input, Blocker::InvalidAuthorityEpoch);
        }
        let mut input = evidence.input();
        input.fence = WriteFence::new(7, 2).unwrap();
        blocked(input, Blocker::InvalidAuthorityEpoch);

        let mut input = evidence.input();
        input.fence = WriteFence::new(8, 1).unwrap();
        blocked(input, Blocker::InvalidCheckpoint);
    }

    #[test]
    fn cutover_must_leave_an_epoch_for_rollback() {
        for next in [u64::MAX - 1, u64::MAX] {
            let evidence = Evidence::signed_at_epoch(next);
            let mut input = evidence.input();
            input.shadow = shadow(next - 1);
            input.fence = WriteFence::new(7, next - 1).unwrap();
            if next == u64::MAX {
                blocked(input, Blocker::InvalidAuthorityEpoch);
            } else {
                assert!(evaluate(input).is_ready());
            }
        }
    }

    #[test]
    fn phase_and_every_folder_are_rechecked_after_entering_shadow() {
        let evidence = Evidence::signed();
        let mut input = evidence.input();
        input.shadow = MigrationShadow::new(1, ["first"]).unwrap();
        blocked(input, Blocker::NotInShadow);

        let mut pending = page(2);
        pending.tombstones.push(Tombstone {
            sequence: 2,
            source_id: "private-id".into(),
            version: "v".into(),
        });
        for next in [
            pending,
            SyncPage {
                more_changes: true,
                ..page(2)
            },
        ] {
            let mut input = evidence.input();
            let from = input.shadow.watermark("second").unwrap().clone();
            input.shadow.stage_page("second", &from, next).unwrap();
            blocked(input, Blocker::FoldersNotCaughtUp);
        }
    }

    #[test]
    fn unresolved_meeting_in_shadow_reports_reconciliation_loss() {
        let evidence = Evidence::signed();
        let mut input = evidence.input();
        let meeting = RecurringMeeting {
            master: SeriesIdentity {
                uid: "series",
                global_object_id: &[],
            },
            original_starts: &[],
            recurrence_ids: &[],
            exdates: &[],
        };
        assert_eq!(
            input
                .shadow
                .reconcile_meeting("first", "series", &meeting, &meeting),
            Err(MigrationError::MeetingMismatch)
        );
        blocked(input, Blocker::UnexplainedLoss);
    }

    #[test]
    fn both_distinct_owners_must_sign_this_checkpoint() {
        let mut evidence = Evidence::signed();
        let mut input = evidence.input();
        input.receipt = None;
        blocked(input, Blocker::MissingReceipt);

        let owners = evidence.owners.clone();
        evidence.owners.product_release.actor = owners.customer_acceptance.actor;
        blocked(evidence.input(), Blocker::DuplicateApprover);
        evidence.owners = owners.clone();
        evidence.owners.product_release.public_key = owners.customer_acceptance.public_key.clone();
        blocked(evidence.input(), Blocker::DuplicateApprover);
        evidence.owners = owners;

        evidence.receipt.release_signature[0] ^= 1;
        blocked(evidence.input(), Blocker::InvalidSignature);
        evidence.receipt.release_signature[0] ^= 1;
        evidence.checkpoint.evidence_sha256[0] ^= 1;
        blocked(evidence.input(), Blocker::InvalidSignature);
        evidence.checkpoint.evidence_sha256 = [0; 32];
        blocked(evidence.input(), Blocker::InvalidCheckpoint);
    }

    #[test]
    fn empty_rights_still_require_valid_trustees_for_one_mailbox() {
        let evidence = Evidence::signed();
        for (mailbox, user) in [(0, 1), (9, 0), (-1, 1), (9, -1)] {
            let permissions = [map_permissions(mailbox, user, &[])];
            let mut input = evidence.input();
            input.permissions = &permissions;
            blocked(input, Blocker::PermissionRemediation);
        }
        let mut permissions = [map_permissions(9, 1, &[]), map_permissions(9, 2, &[])];
        let mut input = evidence.input();
        input.permissions = &permissions;
        assert!(evaluate(input).is_ready());

        permissions[1] = map_permissions(8, 2, &[]);
        let mut input = evidence.input();
        input.permissions = &permissions;
        blocked(input, Blocker::PermissionRemediation);
    }

    #[test]
    fn one_unreviewed_trustee_or_one_lost_entry_alone_blocks_cutover() {
        let evidence = Evidence::signed();
        let permissions = [
            map_permissions(7, 1, &[]),
            map_permissions(7, 2, &[ExchangePermission::GrantSendOnBehalfTo]),
        ];
        let mut input = evidence.input();
        input.permissions = &permissions;
        blocked(input, Blocker::PermissionRemediation);

        let loss = reconcile(&[acl()], &[], &[]);
        let mut input = evidence.input();
        input.reconciliation = &loss;
        blocked(input, Blocker::UnexplainedLoss);
    }

    fn acl() -> Entry {
        Entry {
            key: EntityKey::Acl {
                scope: "private-scope".into(),
                principal: "private-principal".into(),
            },
            sha256: [9; 32],
        }
    }

    #[test]
    fn combined_blockers_are_unique_ordered_and_content_free() {
        let evidence = Evidence::signed();
        let loss = reconcile(&[acl()], &[], &[]);
        let mut permissions = [
            map_permissions(7, 1, &[]),
            map_permissions(
                7,
                2,
                &[ExchangePermission::MailboxPermission("private-right")],
            ),
            map_permissions(7, 3, &[ExchangePermission::GrantSendOnBehalfTo]),
        ];
        let check = |reports: &[PermissionReport<'_>]| {
            let mut input = evidence.input();
            let from = input.shadow.watermark("second").unwrap().clone();
            input.shadow.expire_sync_state("second", &from).unwrap();
            input.reconciliation = &loss;
            input.permissions = reports;
            input.now = 200;
            input.receipt = None;
            evaluate(input)
        };
        let report = check(&permissions);
        permissions.reverse();
        assert_eq!(check(&permissions), report);
        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"{"blockers":["folders_not_caught_up","unexplained_loss","outside_rollback_window","missing_receipt","permission_remediation"]}"#
        );
    }
}
