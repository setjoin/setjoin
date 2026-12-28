//! F02 (#1039). Replay complete mirror observations across restarts in memory.

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId};
use setjoin_drive::{
    sync_fault_diagnosis::{RootBinding, SyncAccess},
    sync_offline_replay::{
        Action, Checkpoint, File, Head, Inventory, Local, Remote, ReplayError, ReplayGuard,
        ScanFailure, ScanRequest, Trigger,
    },
    sync_root_relocation::Content,
};
use sha2::{Digest, Sha256};
use std::num::{NonZeroU128, NonZeroU64};

fn root() -> RootBinding {
    RootBinding {
        tenant_id: 1,
        domain_id: 2,
        owner: ActorId::new(3).unwrap(),
        space: SpaceId::new(4).unwrap(),
        device_id: 5,
        root_id: 6,
    }
}

fn file(slot: u128, bytes: &[u8]) -> File {
    File {
        slot: NonZeroU128::new(slot).unwrap(),
        content: Content {
            sha256: Sha256::digest(bytes).into(),
            size: bytes.len() as u64,
        },
    }
}

fn head(id: i64, revision: u64, file: File) -> Head {
    Head {
        node: NodeId::new(id).unwrap(),
        revision: NonZeroU64::new(revision).unwrap(),
        file,
    }
}

fn restart(pass: u64) -> (ReplayGuard, ScanRequest) {
    let pass = NonZeroU64::new(pass).unwrap();
    let guard = ReplayGuard::start(root(), pass).unwrap();
    let request = guard.pending().expect("restart requires a full scan");
    assert_eq!(request.trigger, Trigger::Restart);
    assert_eq!(request.pass, pass);
    assert!(request.root == root());
    (guard, request)
}

fn scan<T>(request: ScanRequest, rows: &[T]) -> Inventory<'_, T> {
    Inventory {
        request,
        complete: Ok(rows),
    }
}

#[test]
fn offline_create_edit_and_delete_survive_restart_and_lost_acknowledgement() {
    let draft = head(11, 7, file(1, b"total=120"));
    let obsolete = head(12, 4, file(2, b"old notes"));
    let base = [draft, obsolete];
    let checkpoint = Some(Checkpoint {
        root: root(),
        heads: &base,
    });
    let created = file(3, b"new notes");
    let edited = file(1, b"total=125");
    let disk = [
        Local::Untracked(created),
        Local::ConfirmedMissing(obsolete.node),
        Local::Tracked {
            node: draft.node,
            file: edited,
        },
    ];
    let server = [Remote::Live(obsolete), Remote::Live(draft)];
    let (mut guard, request) = restart(41);
    let plan = guard
        .plan(
            SyncAccess::Granted,
            checkpoint,
            scan(request, &disk),
            scan(request, &server),
        )
        .unwrap();
    assert!(plan.request == request);
    assert_eq!(
        plan.actions,
        [
            Action::Push {
                expected: draft,
                local: edited,
            },
            Action::TrashRemote(obsolete),
            Action::UploadNew(created),
        ]
    );
    assert!(guard.pending().is_none());

    // The server committed all three operations before the local index was saved.
    let updated = head(11, 8, edited);
    let uploaded = head(13, 1, created);
    let committed = [
        Remote::Live(uploaded),
        Remote::Tombstone {
            node: obsolete.node,
            revision: NonZeroU64::new(5).unwrap(),
        },
        Remote::Live(updated),
    ];
    let (mut recovered, fresh) = restart(42);
    let stale = recovered.plan(
        SyncAccess::Granted,
        checkpoint,
        scan(request, &disk),
        scan(request, &server),
    );
    assert_eq!(stale.err(), Some(ReplayError::StaleScan));
    let replay = recovered
        .plan(
            SyncAccess::Granted,
            checkpoint,
            scan(fresh, &disk),
            scan(fresh, &committed),
        )
        .unwrap();
    assert_eq!(
        replay.actions,
        [
            Action::Bind(updated),
            Action::ForgetMapping(obsolete.node),
            Action::Bind(uploaded),
        ]
    );
    assert!(recovered.pending().is_none());

    // Once the bindings are durable, a new full inventory has no work left.
    let heads = [updated, uploaded];
    let local = heads.map(|h| Local::Tracked {
        node: h.node,
        file: h.file,
    });
    let (mut settled, next) = restart(43);
    let plan = settled
        .plan(
            SyncAccess::Granted,
            Some(Checkpoint {
                root: root(),
                heads: &heads,
            }),
            scan(next, &local),
            scan(next, &heads.map(Remote::Live)),
        )
        .unwrap();
    assert!(plan.actions.is_empty());
}

#[test]
fn incomplete_walk_and_omitted_file_cannot_authorize_remote_trash() {
    let old = head(21, 3, file(1, b"old"));
    let base = [old];
    let checkpoint = Some(Checkpoint {
        root: root(),
        heads: &base,
    });
    let created = file(2, b"new");
    let server = [Remote::Live(old)];
    let (mut guard, first) = restart(51);
    let failed = guard.plan(
        SyncAccess::Granted,
        checkpoint,
        Inventory {
            request: first,
            complete: Err(ScanFailure::Incomplete),
        },
        scan(first, &server),
    );
    assert_eq!(
        failed.err(),
        Some(ReplayError::LocalScan(ScanFailure::Incomplete))
    );

    let retry = guard.pending().unwrap();
    assert!(retry.pass > first.pass);
    let omitted = guard.plan(
        SyncAccess::Granted,
        checkpoint,
        scan(retry, &[Local::Untracked(created)]),
        scan(retry, &server),
    );
    assert_eq!(omitted.err(), Some(ReplayError::MissingEvidence));

    let fresh = guard.pending().unwrap();
    assert_eq!(fresh.trigger, Trigger::Restart);
    let disk = [Local::Untracked(created), Local::ConfirmedMissing(old.node)];
    let stale = guard.plan(
        SyncAccess::Granted,
        checkpoint,
        scan(fresh, &disk),
        scan(retry, &server),
    );
    assert_eq!(stale.err(), Some(ReplayError::StaleScan));
    let plan = guard
        .plan(
            SyncAccess::Granted,
            checkpoint,
            scan(fresh, &disk),
            scan(fresh, &server),
        )
        .unwrap();
    assert_eq!(
        plan.actions,
        [Action::TrashRemote(old), Action::UploadNew(created)]
    );
}

#[test]
fn concurrent_remote_changes_preserve_all_three_offline_conflicts() {
    let edited = head(31, 2, file(1, b"draft"));
    let removed = head(32, 9, file(2, b"minutes"));
    let collision = head(33, 1, file(3, b"remote copy"));
    let disk = [
        Local::Untracked(file(3, b"local copy")),
        Local::Tracked {
            node: edited.node,
            file: file(1, b"revised draft"),
        },
        Local::ConfirmedMissing(removed.node),
    ];
    let server = [
        Remote::Live(collision),
        Remote::Live(head(32, 10, file(2, b"amended minutes"))),
        Remote::Tombstone {
            node: edited.node,
            revision: NonZeroU64::new(3).unwrap(),
        },
    ];
    let (mut guard, request) = restart(61);
    let plan = guard
        .plan(
            SyncAccess::Granted,
            Some(Checkpoint {
                root: root(),
                heads: &[edited, removed],
            }),
            scan(request, &disk),
            scan(request, &server),
        )
        .unwrap();
    assert_eq!(
        plan.actions,
        [
            Action::Conflict(edited.node),
            Action::Conflict(removed.node),
            Action::Conflict(collision.node),
        ]
    );
}
