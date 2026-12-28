//! H08 (#1154) binds a single Drive quarantine batch to its cutover approvals.

// The standalone gate lives in Approvals. Share it only in this test target.
#[path = "../../approvals/src/file_freeze_gate.rs"]
mod file_freeze_gate;

use file_freeze_gate::{Action, Approval, Binding, Denial, FileFreezeGate, State};
use setjoin_contracts::ids::{ActorId, Digest, SpaceId};
use setjoin_drive::quarantine_batch_resume::{
    dry_run, BatchError, BatchScope, Checkpoint, FileRevision, RevisionKey, TargetReadback,
};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

const SCOPE: BatchScope = BatchScope {
    tenant_id: 12,
    space_id: 34,
    batch_id: 56,
};
const KEY: RevisionKey = RevisionKey {
    file_id: 78,
    revision: 1,
};

fn source() -> FileRevision<'static> {
    FileRevision {
        scope: SCOPE,
        key: KEY,
        version: 1,
        path: "reports/status.txt",
        bytes: 5,
        sha256: Sha256::digest(b"final").into(),
    }
}

fn readback(content: &[u8]) -> TargetReadback<'static> {
    TargetReadback {
        target_file_id: 90,
        observed: FileRevision {
            scope: SCOPE,
            key: KEY,
            version: 1,
            path: "reports/status.txt",
            bytes: content.len() as u64,
            sha256: Sha256::digest(content).into(),
        },
    }
}

fn binding(checkpoint: &Checkpoint, epoch: u64) -> Binding {
    Binding {
        tenant_id: checkpoint.scope.tenant_id,
        space_id: SpaceId::new(checkpoint.scope.space_id).unwrap(),
        batch_id: checkpoint.scope.batch_id,
        manifest_sha256: Digest(checkpoint.manifest_sha256),
        epoch,
    }
}

fn vote(binding: Binding, reviewer: i64) -> Approval {
    Approval {
        binding,
        approver: ActorId::new(reviewer).unwrap(),
    }
}

#[test]
fn writes_stay_frozen_until_the_reconciled_manifest_is_cut_over() {
    let plan = dry_run(SCOPE, &[source()]).unwrap();
    let saved = plan.resume(SCOPE, None, &[]).unwrap().pause();
    let pinned = binding(&saved, 1);
    let mut gate = FileFreezeGate::new(pinned, ActorId::new(1).unwrap()).unwrap();
    assert_eq!(gate.state(), State::Preparing);
    assert_eq!(gate.check_write(&pinned), Ok(()));
    assert_eq!(gate.apply(&pinned, Action::Freeze), Ok(State::Frozen));
    assert_eq!(gate.check_write(&pinned), Err(Denial::WritesFrozen));
    assert_eq!(
        gate.apply(&pinned, Action::BeginReconciliation),
        Ok(State::Reconciling)
    );

    let missing = plan.resume(SCOPE, Some(&saved), &[]).unwrap();
    assert_eq!(missing.verify_complete(), Err(BatchError::Incomplete));
    assert_eq!(
        plan.resume(SCOPE, Some(&saved), &[readback(b"draft")]),
        Err(BatchError::DigestMismatch)
    );
    assert_eq!(
        gate.apply(&pinned, Action::Complete),
        Err(Denial::InvalidTransition)
    );
    assert_eq!(gate.check_write(&pinned), Err(Denial::WritesFrozen));

    let verified = plan
        .resume(SCOPE, Some(&saved), &[readback(b"final")])
        .unwrap()
        .verify_complete()
        .unwrap();
    assert_eq!(verified.receipts, BTreeMap::from([(KEY, 90)]));
    let live = binding(&verified, pinned.epoch);
    assert_eq!(live, pinned);

    // A path-only change must invalidate the manifest even with identical bytes.
    let renamed = FileRevision {
        path: "reports/archive.txt",
        ..source()
    };
    let changed = dry_run(SCOPE, &[renamed]).unwrap();
    let changed_checkpoint = changed.resume(SCOPE, None, &[]).unwrap().pause();
    let drift = binding(&changed_checkpoint, live.epoch);
    let other_batch = Binding {
        batch_id: 57,
        ..live
    };
    let first = vote(live, 2);
    for (second, denial) in [
        (vote(live, 1), Denial::SelfApproval),
        (first, Denial::DuplicateApprover),
        (vote(drift, 3), Denial::ManifestDrift),
        (vote(other_batch, 3), Denial::ScopeMismatch),
    ] {
        assert_eq!(
            gate.apply(&live, Action::ApproveCutover([first, second])),
            Err(denial)
        );
        assert_eq!(gate.state(), State::Reconciling);
        assert_eq!(gate.check_write(&live), Err(Denial::WritesFrozen));
    }

    let approve = Action::ApproveCutover([first, vote(live, 3)]);
    assert_eq!(gate.apply(&live, approve), Ok(State::ApprovedCutover));
    assert_eq!(gate.check_write(&live), Err(Denial::WritesFrozen));
    assert_eq!(
        gate.apply(&drift, Action::Complete),
        Err(Denial::ManifestDrift)
    );
    assert_eq!(gate.state(), State::ApprovedCutover);
    assert_eq!(gate.check_write(&live), Err(Denial::WritesFrozen));
    assert_eq!(gate.apply(&live, Action::Complete), Ok(State::Completed));
    assert_eq!(gate.check_write(&live), Ok(()));
    assert_eq!(
        gate.apply(&live, Action::RollBack),
        Err(Denial::InvalidTransition)
    );
    assert_eq!(gate.state(), State::Completed);
}

#[test]
fn rollback_releases_writes_but_its_votes_cannot_authorize_a_retry() {
    let plan = dry_run(SCOPE, &[source()]).unwrap();
    let verified = plan
        .resume(SCOPE, None, &[readback(b"final")])
        .unwrap()
        .verify_complete()
        .unwrap();
    let original = binding(&verified, 1);
    let requester = ActorId::new(1).unwrap();
    let mut gate = FileFreezeGate::new(original, requester).unwrap();
    gate.apply(&original, Action::Freeze).unwrap();
    gate.apply(&original, Action::BeginReconciliation).unwrap();
    let votes = Action::ApproveCutover([vote(original, 2), vote(original, 3)]);
    assert_eq!(gate.apply(&original, votes), Ok(State::ApprovedCutover));
    assert_eq!(
        gate.apply(&original, Action::RollBack),
        Ok(State::RolledBack)
    );
    assert_eq!(gate.check_write(&original), Ok(()));
    assert_eq!(
        gate.apply(&original, Action::Complete),
        Err(Denial::InvalidTransition)
    );

    let current = binding(&verified, 2);
    let mut retry = FileFreezeGate::new(current, requester).unwrap();
    retry.apply(&current, Action::Freeze).unwrap();
    retry.apply(&current, Action::BeginReconciliation).unwrap();
    let rechecked = plan
        .resume(SCOPE, Some(&verified), &[readback(b"final")])
        .unwrap()
        .verify_complete()
        .unwrap();
    assert_eq!(rechecked, verified);
    assert_eq!(retry.apply(&current, votes), Err(Denial::EpochMismatch));
    assert_eq!(retry.state(), State::Reconciling);
    assert_eq!(retry.check_write(&current), Err(Denial::WritesFrozen));
    let fresh = Action::ApproveCutover([vote(current, 2), vote(current, 3)]);
    assert_eq!(retry.apply(&current, fresh), Ok(State::ApprovedCutover));
    assert_eq!(
        retry.apply(&current, Action::Complete),
        Ok(State::Completed)
    );
    assert_eq!(retry.check_write(&current), Ok(()));
}
