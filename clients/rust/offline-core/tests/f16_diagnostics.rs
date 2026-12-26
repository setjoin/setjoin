#![forbid(unsafe_code)]

use offline_core::diagnostics::{
    Access, Action, Binding, Fault, ManagementScope, Recovery, RecoveryError, Report,
    RootCondition, Scope, Snapshot, Step,
};
use std::num::NonZeroU64;
use uuid::Uuid;

const NOW: u64 = 1_718_409_600_000; // 2024-06-15 UTC
const STALL: NonZeroU64 = NonZeroU64::new(60_000).unwrap();

fn sample(condition: RootCondition) -> Snapshot {
    Snapshot {
        binding: Binding {
            server_id: Uuid::from_u128(1),
            organization_id: Uuid::from_u128(2),
            scope: Scope {
                account_id: "private-account".into(),
                space_id: "private-space".into(),
            },
            device_id: Uuid::from_u128(3),
            root_id: Uuid::from_u128(4),
        },
        access: Access::Granted,
        condition,
        observed_at_ms: NOW,
        last_ack_ms: Some(NOW - STALL.get()),
        changes_behind: 7,
        unsynced: Some(0),
        idle_ms: STALL.get(),
        revision: 12,
    }
}

fn management(grants: &[Binding]) -> ManagementScope<'_> {
    ManagementScope {
        server_id: Uuid::from_u128(1),
        organization_id: Uuid::from_u128(2),
        managed_roots: grants,
    }
}

fn diagnosis(snapshot: &Snapshot) -> Result<(Option<Fault>, Step), RecoveryError> {
    let owner = &snapshot.binding;
    let reports = management(std::slice::from_ref(owner)).reports_for_device(
        owner.device_id,
        std::slice::from_ref(snapshot),
        STALL,
    )?;
    assert_eq!(reports.len(), 1);
    let recovery = Recovery::start(owner, snapshot, STALL)?;
    Ok((reports[0].fault, recovery.step()))
}

#[test]
fn device_report_omits_unmanaged_roots_and_private_metadata() -> Result<(), RecoveryError> {
    let mut offline = sample(RootCondition::NetworkUnavailable);
    offline.binding.scope.space_id = "/private/fixture.txt".into();
    offline.binding.scope.account_id = "synthetic-token".into();
    let mut restricted = sample(RootCondition::Ready);
    restricted.binding.device_id = Uuid::from_u128(5);
    restricted.access = Access::PolicyDenied;
    restricted.last_ack_ms = None;
    let mut foreign = offline.clone();
    foreign.binding.organization_id = Uuid::from_u128(6);
    foreign.last_ack_ms = Some(NOW + 1);
    let mut unmanaged = offline.clone();
    unmanaged.binding.root_id = Uuid::from_u128(7);
    unmanaged.last_ack_ms = Some(NOW + 1);
    let mut missing = sample(RootCondition::MissingRoot);
    missing.binding.root_id = Uuid::from_u128(8);
    let grants = [
        offline.binding.clone(),
        restricted.binding.clone(),
        foreign.binding.clone(),
        missing.binding.clone(),
    ];
    let admin = management(&grants);
    let device = offline.binding.device_id;
    let samples = [foreign, missing, restricted, unmanaged, offline];
    let reports = admin.reports_for_device(device, &samples, STALL)?;
    assert_eq!(reports.len(), 2);
    assert_eq!(
        reports[0],
        Report {
            device_id: device,
            root_id: Uuid::from_u128(4),
            last_ack_ms: Some(NOW - STALL.get()),
            changes_behind: 7,
            unsynced: Some(0),
            fault: Some(Fault::Network),
        }
    );
    assert_eq!(reports[1].root_id, Uuid::from_u128(8));
    assert_eq!(reports[1].fault, Some(Fault::MissingRoot));
    let log = format!("{reports:?}");
    for private in ["private", "fixture.txt", "synthetic-token"] {
        assert!(!log.contains(private));
    }
    let denied = admin.reports_for_device(Uuid::from_u128(5), &samples, STALL)?;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].fault, Some(Fault::PolicyDenied));
    assert_eq!(denied[0].last_ack_ms, None);
    assert!(management(&[])
        .reports_for_device(device, &samples, STALL)?
        .is_empty());
    assert!(admin
        .reports_for_device(Uuid::from_u128(99), &samples, STALL)?
        .is_empty());
    Ok(())
}

#[test]
fn explicit_failures_outrank_stalls_and_access_outranks_corruption() -> Result<(), RecoveryError> {
    use RootCondition::*;
    for (condition, fault, step) in [
        (NetworkUnavailable, Fault::Network, Step::Retry),
        (QuotaExceeded, Fault::Quota, Step::RestoreQuota),
        (DiskFull, Fault::DiskFull, Step::FreeDiskSpace),
        (MissingRoot, Fault::MissingRoot, Step::RepairRoot),
        (PermanentError, Fault::Permanent, Step::ContactSupport),
        (CorruptIndex, Fault::Corrupt, Step::QuarantineIndex),
        (Ready, Fault::Stalled, Step::Retry),
    ] {
        assert_eq!(diagnosis(&sample(condition))?, (Some(fault), step));
    }
    for (access, fault, step) in [
        (Access::Revoked, Fault::Revoked, Step::RequestEnrollment),
        (
            Access::PolicyDenied,
            Fault::PolicyDenied,
            Step::ReviewPolicy,
        ),
        (
            Access::AuthExpired,
            Fault::AuthExpired,
            Step::Reauthenticate,
        ),
    ] {
        let mut live = sample(CorruptIndex);
        live.access = access;
        assert_eq!(diagnosis(&live)?, (Some(fault), step));
    }
    Ok(())
}

#[test]
fn first_sync_stalls_only_with_pending_work_at_the_threshold() -> Result<(), RecoveryError> {
    let mut live = sample(RootCondition::Ready);
    live.last_ack_ms = None;
    live.idle_ms -= 1;
    assert_eq!(diagnosis(&live)?, (None, Step::NoAction));
    live.idle_ms += 1;
    assert_eq!(diagnosis(&live)?, (Some(Fault::Stalled), Step::Retry));
    live.changes_behind = 0;
    live.idle_ms = u64::MAX;
    assert_eq!(diagnosis(&live)?, (None, Step::NoAction));
    live.unsynced = Some(1);
    assert_eq!(diagnosis(&live)?, (Some(Fault::Stalled), Step::Retry));
    live.last_ack_ms = Some(NOW + 1);
    assert_eq!(diagnosis(&live), Err(RecoveryError::InvalidTime));
    Ok(())
}

#[test]
fn reauthentication_cannot_change_any_part_of_the_binding() -> Result<(), RecoveryError> {
    let mut live = sample(RootCondition::Ready);
    live.access = Access::AuthExpired;
    let owner = live.binding.clone();
    let mut flow = Recovery::start(&owner, &live, STALL)?;
    assert_eq!(
        flow.advance(&owner, &live, Action::Recheck),
        Err(RecoveryError::Reassess)
    );
    live.access = Access::Granted;
    let other = Uuid::from_u128(42);
    for change in [
        Binding {
            server_id: other,
            ..owner.clone()
        },
        Binding {
            organization_id: other,
            ..owner.clone()
        },
        Binding {
            device_id: other,
            ..owner.clone()
        },
        Binding {
            root_id: other,
            ..owner.clone()
        },
        Binding {
            scope: Scope {
                account_id: "other".into(),
                ..owner.scope.clone()
            },
            ..owner.clone()
        },
        Binding {
            scope: Scope {
                space_id: "other".into(),
                ..owner.scope.clone()
            },
            ..owner.clone()
        },
    ] {
        assert!(matches!(
            Recovery::start(&change, &live, STALL),
            Err(RecoveryError::OutOfScope)
        ));
        assert_eq!(
            flow.advance(&change, &live, Action::Recheck),
            Err(RecoveryError::OutOfScope)
        );
        let switched = Snapshot {
            binding: change,
            ..live.clone()
        };
        assert_eq!(
            flow.advance(&owner, &switched, Action::Recheck),
            Err(RecoveryError::OutOfScope)
        );
        assert_eq!(flow.step(), Step::Reauthenticate);
    }
    assert_eq!(flow.advance(&owner, &live, Action::Recheck)?, Step::Retry);
    Ok(())
}

#[test]
fn empty_identifiers_never_match_even_themselves() {
    let mut live = sample(RootCondition::Ready);
    live.binding.scope.account_id = "  ".into();
    assert!(matches!(
        Recovery::start(&live.binding, &live, STALL),
        Err(RecoveryError::OutOfScope)
    ));
    live.binding.scope.account_id = "account".into();
    live.binding.root_id = Uuid::nil();
    assert!(matches!(
        Recovery::start(&live.binding, &live, STALL),
        Err(RecoveryError::OutOfScope)
    ));
}

#[test]
fn denial_and_permanent_errors_allow_exit_but_no_local_override() -> Result<(), RecoveryError> {
    for (access, condition) in [
        (Access::PolicyDenied, RootCondition::Ready),
        (Access::Revoked, RootCondition::NetworkUnavailable),
        (Access::Granted, RootCondition::PermanentError),
        (Access::Granted, RootCondition::MissingRoot),
    ] {
        let mut live = sample(condition);
        live.access = access;
        live.unsynced = Some(3);
        let owner = &live.binding;
        let mut flow = Recovery::start(owner, &live, STALL)?;
        let initial = flow.step();
        for action in [
            Action::Retry,
            Action::Recheck,
            Action::QuarantineIndex,
            Action::ConfirmMetadataReset,
        ] {
            assert!(flow.advance(owner, &live, action).is_err());
            assert_eq!(flow.step(), initial);
        }
        assert_eq!(flow.advance(owner, &live, Action::Cancel)?, Step::Cancelled);
        assert_eq!(live.unsynced, Some(3));
    }
    Ok(())
}

#[test]
fn capacity_requires_recheck_and_retry_requires_new_clean_ack() -> Result<(), RecoveryError> {
    for condition in [RootCondition::QuotaExceeded, RootCondition::DiskFull] {
        let mut live = sample(condition);
        live.unsynced = Some(2);
        let owner = live.binding.clone();
        let mut flow = Recovery::start(&owner, &live, STALL)?;
        assert_eq!(
            flow.advance(&owner, &live, Action::Retry),
            Err(RecoveryError::WrongStep)
        );
        assert_eq!(
            flow.advance(&owner, &live, Action::Recheck),
            Err(RecoveryError::Reassess)
        );
        live.condition = RootCondition::Ready;
        assert_eq!(flow.advance(&owner, &live, Action::Recheck)?, Step::Retry);
        assert_eq!(flow.advance(&owner, &live, Action::Retry)?, Step::Verify);
        assert_eq!(
            flow.advance(&owner, &live, Action::Retry),
            Err(RecoveryError::WrongStep)
        );
        live.observed_at_ms = NOW + 10;
        live.last_ack_ms = Some(NOW + 10);
        assert_eq!(
            flow.advance(&owner, &live, Action::Verify),
            Err(RecoveryError::Unverified)
        );
        live.changes_behind = 0;
        assert_eq!(
            flow.advance(&owner, &live, Action::Verify),
            Err(RecoveryError::Unverified)
        );
        live.unsynced = Some(0);
        live.last_ack_ms = Some(NOW);
        assert_eq!(
            flow.advance(&owner, &live, Action::Verify),
            Err(RecoveryError::Unverified)
        );
        live.last_ack_ms = Some(NOW + 10);
        assert_eq!(flow.advance(&owner, &live, Action::Verify)?, Step::Complete);
        assert_eq!(
            flow.advance(&owner, &live, Action::Cancel),
            Err(RecoveryError::WrongStep)
        );
    }
    Ok(())
}

#[test]
fn unknown_or_dirty_inventory_cannot_be_reset_even_after_quarantine() -> Result<(), RecoveryError> {
    for unsynced in [None, Some(1), Some(u64::MAX)] {
        let mut live = sample(RootCondition::CorruptIndex);
        live.unsynced = unsynced;
        let owner = &live.binding;
        let mut flow = Recovery::start(owner, &live, STALL)?;
        assert_eq!(
            flow.advance(owner, &live, Action::QuarantineIndex)?,
            Step::PreserveLocalWork
        );
        assert_eq!(live.unsynced, unsynced);
        live.unsynced = Some(0);
        assert_eq!(
            flow.advance(owner, &live, Action::ConfirmMetadataReset),
            Err(RecoveryError::Unsynced)
        );
        assert_eq!(flow.advance(owner, &live, Action::Cancel)?, Step::Cancelled);
        assert_eq!(
            flow.advance(owner, &live, Action::ConfirmMetadataReset),
            Err(RecoveryError::WrongStep)
        );
    }
    Ok(())
}

#[test]
fn reset_needs_separate_approval_and_revalidates_the_review() -> Result<(), RecoveryError> {
    let mut live = sample(RootCondition::CorruptIndex);
    let owner = live.binding.clone();
    let mut flow = Recovery::start(&owner, &live, STALL)?;
    let reset = Action::ConfirmMetadataReset;
    assert_eq!(
        flow.advance(&owner, &live, reset),
        Err(RecoveryError::WrongStep)
    );
    assert_eq!(
        flow.advance(&owner, &live, Action::QuarantineIndex)?,
        Step::ConfirmMetadataReset
    );
    live.observed_at_ms -= 1;
    assert_eq!(
        flow.advance(&owner, &live, reset),
        Err(RecoveryError::InvalidTime)
    );
    assert_eq!(flow.step(), Step::ConfirmMetadataReset);
    live.observed_at_ms = NOW;
    assert_eq!(
        flow.advance(&owner, &live, Action::Cancel)?,
        Step::Cancelled
    );
    assert_eq!(
        flow.advance(&owner, &live, reset),
        Err(RecoveryError::WrongStep)
    );
    Ok(())
}

#[test]
fn replay_cannot_revive_an_invalidated_reset() -> Result<(), RecoveryError> {
    let original = sample(RootCondition::CorruptIndex);
    let owner = &original.binding;
    let reset = Action::ConfirmMetadataReset;
    for (access, unsynced, revision, error) in [
        (Access::Revoked, Some(0), 12, RecoveryError::Reassess),
        (Access::PolicyDenied, Some(0), 12, RecoveryError::Reassess),
        (Access::AuthExpired, Some(0), 12, RecoveryError::Reassess),
        (Access::Granted, Some(1), 12, RecoveryError::Unsynced),
        (Access::Granted, None, 12, RecoveryError::Unsynced),
        (Access::Granted, Some(0), 13, RecoveryError::StaleReview),
    ] {
        let mut flow = Recovery::start(owner, &original, STALL)?;
        flow.advance(owner, &original, Action::QuarantineIndex)?;
        let changed = Snapshot {
            access,
            unsynced,
            revision,
            observed_at_ms: NOW + 1,
            ..original.clone()
        };
        assert_eq!(flow.advance(owner, &changed, reset), Err(error));
        assert_ne!(flow.step(), Step::ConfirmMetadataReset);
        assert!(flow.advance(owner, &original, reset).is_err());
    }
    Ok(())
}

#[test]
fn metadata_rebuild_requires_the_same_root_to_catch_up() -> Result<(), RecoveryError> {
    let mut live = sample(RootCondition::CorruptIndex);
    let owner = live.binding.clone();
    let mut flow = Recovery::start(&owner, &live, STALL)?;
    let reset = Action::ConfirmMetadataReset;
    flow.advance(&owner, &live, Action::QuarantineIndex)?;
    assert_eq!(flow.advance(&owner, &live, reset)?, Step::Verify);
    assert_eq!(
        flow.advance(&owner, &live, reset),
        Err(RecoveryError::WrongStep)
    );
    live.condition = RootCondition::Ready;
    live.revision += 1;
    live.changes_behind = 0;
    live.observed_at_ms += 1;
    live.last_ack_ms = Some(live.observed_at_ms);
    live.binding.root_id = Uuid::from_u128(9);
    assert_eq!(
        flow.advance(&owner, &live, Action::Verify),
        Err(RecoveryError::OutOfScope)
    );
    live.binding = owner.clone();
    assert_eq!(flow.advance(&owner, &live, Action::Verify)?, Step::Complete);
    Ok(())
}
