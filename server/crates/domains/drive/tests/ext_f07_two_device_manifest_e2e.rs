//! F07 (#1150) automated preflight with two synthetic Windows roots.
//! These observations exercise Drive planning only. Live device parity remains unverified.

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId};
use setjoin_drive::{
    sync_fault_diagnosis::{RootBinding, SyncAccess},
    sync_offline_replay::{
        Action, Checkpoint, File, Head, Inventory, Local, Remote, ReplayError, ReplayGuard,
        ScanFailure, ScanRequest, Trigger, MAX_FILES,
    },
    sync_root_relocation::Content,
};
use sha2::{Digest, Sha256};
use std::num::{NonZeroU128, NonZeroU64};

fn device(id: u128) -> ReplayGuard {
    let root = RootBinding {
        tenant_id: 1,
        domain_id: 2,
        owner: ActorId::new(3).unwrap(),
        space: SpaceId::new(4).unwrap(),
        device_id: id,
        root_id: 100 + id,
    };
    ReplayGuard::start(root, NonZeroU64::MIN).unwrap()
}

fn file(slot: u128, bytes: &[u8]) -> File {
    File {
        slot: NonZeroU128::new(slot).unwrap(),
        content: Content {
            size: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        },
    }
}

fn head(id: i64, file: File) -> Head {
    Head {
        node: NodeId::new(id).unwrap(),
        revision: NonZeroU64::MIN,
        file,
    }
}

// Test oracle over shared, host-normalized slots. Fixed-width fields keep
// equal payloads at different destinations distinct across enumeration orders.
fn manifest(files: &[File]) -> (usize, [u8; 32]) {
    let mut ordered = files.to_vec();
    ordered.sort_unstable_by_key(|file| file.slot);
    let mut hash = Sha256::new();
    hash.update((ordered.len() as u64).to_be_bytes());
    for file in ordered {
        hash.update(file.slot.get().to_be_bytes());
        hash.update(file.content.size.to_be_bytes());
        hash.update(file.content.sha256);
    }
    (files.len(), hash.finalize().into())
}

fn scan<T>(request: ScanRequest, rows: &[T]) -> Inventory<'_, T> {
    Inventory {
        request,
        complete: Ok(rows),
    }
}

fn first_sync(
    guard: &mut ReplayGuard,
    files: &[File],
    heads: &[Head],
) -> Result<Vec<Action>, ReplayError> {
    let request = guard.pending().unwrap();
    let local: Vec<_> = files.iter().copied().map(Local::Untracked).collect();
    let remote: Vec<_> = heads.iter().copied().map(Remote::Live).collect();
    let plan = guard.plan(
        SyncAccess::Granted,
        None,
        scan(request, &local),
        scan(request, &remote),
    )?;
    assert!(plan.request == request);
    assert!(guard.pending().is_none());
    Ok(plan.actions)
}

#[test]
fn equal_counts_and_payloads_can_hide_both_a_missing_and_an_extra_file() {
    let mut a = device(1);
    let mut b = device(2);
    let common = head(11, file(1, b"shared"));
    let only_b = head(12, file(2, b""));
    let only_a = file(3, b"");
    let disk_a = [only_a, file(1, b"shared")];
    let disk_b = [file(1, b"shared"), file(2, b"")];
    let (count_a, digest_a) = manifest(&disk_a);
    let (count_b, digest_b) = manifest(&disk_b);
    assert_eq!((count_a, count_b), (2, 2));
    assert_ne!(digest_a, digest_b);

    // B's files are already published. A needs both directions of transfer.
    let published = [only_b, common];
    assert_eq!(
        first_sync(&mut a, &disk_a, &published).unwrap(),
        [
            Action::Bind(common),
            Action::DownloadNew(only_b),
            Action::UploadNew(only_a),
        ]
    );

    // Observe a fresh server listing after A's upload commits.
    let uploaded = head(13, file(3, b""));
    let committed = [uploaded, common, only_b];
    assert_eq!(
        first_sync(&mut b, &disk_b, &committed).unwrap(),
        [
            Action::Bind(common),
            Action::Bind(only_b),
            Action::DownloadNew(uploaded),
        ]
    );

    // Independently rescan both materialized roots after saving their indexes.
    let expected = manifest(&committed.map(|h| h.file));
    assert_eq!(expected.0, 3);
    let after_a = [
        (uploaded, disk_a[0]),
        (common, disk_a[1]),
        (only_b, file(2, b"")),
    ];
    let after_b = [
        (common, disk_b[0]),
        (only_b, disk_b[1]),
        (uploaded, file(3, b"")),
    ];
    for (guard, observed) in [(&mut a, after_a), (&mut b, after_b)] {
        assert_eq!(manifest(&observed.map(|(_, file)| file)), expected);
        guard.request(Trigger::SafetyPoll).unwrap();
        let request = guard.pending().unwrap();
        let local = observed.map(|(head, file)| Local::Tracked {
            node: head.node,
            file,
        });
        let checkpoint = Checkpoint {
            root: request.root,
            heads: &committed,
        };
        let plan = guard
            .plan(
                SyncAccess::Granted,
                Some(checkpoint),
                scan(request, &local),
                scan(request, &committed.map(Remote::Live)),
            )
            .unwrap();
        assert!(plan.actions.is_empty());
    }
}

#[test]
fn matching_slot_requires_both_digest_and_size_before_binding() {
    let published = head(11, file(1, b"draft A"));
    let mut wrong_size = published.file;
    wrong_size.content.size += 1;
    let mut guard = device(2);
    for changed in [file(1, b"draft B"), wrong_size] {
        assert_ne!(manifest(&[changed]), manifest(&[published.file]));
        assert_eq!(
            first_sync(&mut guard, &[changed], &[published]).unwrap(),
            [Action::Conflict(published.node)]
        );
        guard.request(Trigger::SafetyPoll).unwrap();
    }
    assert_eq!(
        first_sync(&mut guard, &[file(1, b"draft A")], &[published]).unwrap(),
        [Action::Bind(published)]
    );
}

#[test]
fn foreign_incomplete_or_omitted_observations_cannot_prove_convergence() {
    let a = device(1).pending().unwrap();
    let mut b = device(2);
    let first = b.pending().unwrap();
    let shared = head(11, file(1, b"shared"));
    let other = head(12, file(2, b"other"));
    let heads = [shared, other];
    let checkpoint = Some(Checkpoint {
        root: first.root,
        heads: &heads,
    });
    let local = heads.map(|h| Local::Tracked {
        node: h.node,
        file: h.file,
    });
    let remote = heads.map(Remote::Live);
    let foreign = b.plan(
        SyncAccess::Granted,
        checkpoint,
        scan(a, &local),
        scan(first, &remote),
    );
    assert_eq!(foreign.err(), Some(ReplayError::OutOfScope));
    let partial = b.plan(
        SyncAccess::Granted,
        checkpoint,
        scan(first, &local),
        Inventory {
            request: first,
            complete: Err(ScanFailure::Incomplete),
        },
    );
    assert_eq!(
        partial.err(),
        Some(ReplayError::RemoteScan(ScanFailure::Incomplete))
    );
    let retry = b.pending().unwrap();
    assert!(retry.pass > first.pass);
    let stale = b.plan(
        SyncAccess::Granted,
        checkpoint,
        scan(first, &local),
        scan(retry, &remote),
    );
    assert_eq!(stale.err(), Some(ReplayError::StaleScan));
    let omitted = b.plan(
        SyncAccess::Granted,
        checkpoint,
        scan(retry, &local),
        scan(retry, &remote[..1]),
    );
    assert_eq!(omitted.err(), Some(ReplayError::MissingEvidence));
    let fresh = b.pending().unwrap();
    assert!(fresh.pass > retry.pass);
    let empty = b.plan(
        SyncAccess::Granted,
        checkpoint,
        scan(fresh, &[]),
        scan(fresh, &remote),
    );
    assert_eq!(empty.err(), Some(ReplayError::EmptyRoot));
    let complete = b.pending().unwrap();
    let plan = b
        .plan(
            SyncAccess::Granted,
            checkpoint,
            scan(complete, &local),
            scan(complete, &remote),
        )
        .unwrap();
    assert!(plan.actions.is_empty());
}

#[test]
fn union_counts_each_shared_slot_once_and_never_truncates_extras() {
    let mut guard = device(1);
    let published = head(11, file(1, b"same"));
    let mut files: Vec<_> = (1..=MAX_FILES)
        .map(|id| file(id as u128, b"same"))
        .collect();
    let actions = first_sync(&mut guard, &files, &[published]).unwrap();
    assert_eq!(actions.len(), MAX_FILES);
    assert_eq!(actions[0], Action::Bind(published));
    assert!(actions[1..]
        .iter()
        .copied()
        .eq(files[1..].iter().copied().map(Action::UploadNew)));

    guard.request(Trigger::SafetyPoll).unwrap();
    files[0] = file(MAX_FILES as u128 + 1, b"same");
    assert_eq!(
        first_sync(&mut guard, &files, &[published]),
        Err(ReplayError::TooManyFiles)
    );
    files[0] = files[1];
    assert_eq!(
        first_sync(&mut guard, &files, &[published]),
        Err(ReplayError::SlotCollision)
    );
}
