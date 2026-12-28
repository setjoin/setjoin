//! F06 (#1117). Exercise restore planning and a returning device's inventory
//! replay in memory. The host supplies the observed revision after a commit.

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId};
use setjoin_drive::{
    sync_fault_diagnosis::{RootBinding, SyncAccess},
    sync_offline_replay::{Action, Checkpoint, File, Head, Inventory, Local, Remote, ReplayGuard},
    sync_restore_history::{
        plan_restore, FileHead, FileScope, FileState, Origin, Protection, RestoreAction,
        RestoreError, RestorePlan, RestoreRequest, RestoreSource,
    },
    sync_root_relocation::Content,
};
use sha2::{Digest, Sha256};
use std::num::{NonZeroU128, NonZeroU64};

const CURRENT: &[u8] = b"synced draft";
const EARLIER: &[u8] = b"first draft";
const PURGE: u64 = 200;
const LIVE: FileHead = FileHead {
    file: FileScope {
        tenant_id: 11,
        space_id: 22,
        file_id: 33,
    },
    version_id: 42,
    generation: 9,
    state: FileState::Live,
};
const DELETED: FileHead = FileHead {
    generation: 10,
    state: FileState::Deleted,
    ..LIVE
};
const TRASH: RestoreRequest = RestoreRequest {
    file: LIVE.file,
    source_version_id: 42,
    expected_generation: 10,
};
const HISTORY: RestoreRequest = RestoreRequest {
    file: LIVE.file,
    // Version IDs are opaque. The earlier revision has the larger ID.
    source_version_id: 73,
    expected_generation: 9,
};

fn content(bytes: &[u8]) -> Content {
    Content {
        sha256: Sha256::digest(bytes).into(),
        size: bytes.len() as u64,
    }
}

fn held_source(version_id: i64, generation: u64, origin: Origin, bytes: &[u8]) -> RestoreSource {
    let sha256 = content(bytes).sha256;
    RestoreSource {
        file: LIVE.file,
        version_id,
        generation,
        origin,
        sha256,
        protection: Protection {
            legal_hold: true,
            delete_protected: false,
            worm_until_secs: None,
            strong_reference: Some(sha256),
        },
    }
}

fn trash() -> RestoreSource {
    let origin = Origin::RecycleBin {
        deleted_at_secs: 100,
        purge_at_secs: PURGE,
    };
    held_source(DELETED.version_id, DELETED.generation, origin, CURRENT)
}

fn history() -> RestoreSource {
    let origin = Origin::VersionHistory {
        purge_at_secs: Some(PURGE),
    };
    held_source(73, 4, origin, EARLIER)
}

fn synced_head(generation: u64, content: Content) -> Head {
    Head {
        node: NodeId::new(LIVE.file.file_id).unwrap(),
        revision: NonZeroU64::new(generation).unwrap(),
        file: File {
            slot: NonZeroU128::MIN,
            content,
        },
    }
}

fn restored_head(plan: RestorePlan, generation: u64, bytes: &[u8]) -> Head {
    let content = Content {
        sha256: plan.source.sha256,
        size: bytes.len() as u64,
    };
    synced_head(generation, content)
}

fn replay(base: Head, local_bytes: &[u8], remote: &[Remote]) -> Vec<Action> {
    let root = RootBinding {
        tenant_id: LIVE.file.tenant_id,
        domain_id: 12,
        owner: ActorId::new(13).unwrap(),
        space: SpaceId::new(LIVE.file.space_id).unwrap(),
        device_id: 14,
        root_id: 15,
    };
    let mut guard = ReplayGuard::start(root, NonZeroU64::MIN).unwrap();
    let request = guard.pending().unwrap();
    let local = Local::Tracked {
        node: base.node,
        file: File {
            content: content(local_bytes),
            ..base.file
        },
    };
    guard
        .plan(
            SyncAccess::Granted,
            Some(Checkpoint {
                root,
                heads: &[base],
            }),
            Inventory {
                request,
                complete: Ok(&[local]),
            },
            Inventory {
                request,
                complete: Ok(remote),
            },
        )
        .unwrap()
        .actions
}

#[test]
fn undelete_downloads_a_removed_file_and_rebinds_a_copy_that_missed_the_deletion() {
    let base = synced_head(LIVE.generation, content(CURRENT));
    let revision = NonZeroU64::new(DELETED.generation).unwrap();
    let tombstone = Remote::Tombstone {
        node: base.node,
        revision,
    };
    assert_eq!(
        replay(base, CURRENT, &[tombstone]),
        [Action::RemoveLocal {
            expected: base,
            deleted_at: revision,
        }]
    );

    let source = trash();
    let plan = plan_restore(TRASH, source, DELETED, CURRENT, PURGE - 1).unwrap();
    assert_eq!(
        plan,
        RestorePlan {
            source,
            expected_head: DELETED,
            action: RestoreAction::Undelete,
        }
    );
    let restored = restored_head(plan, 11, CURRENT);
    assert_eq!(
        replay(base, CURRENT, &[Remote::Live(restored)]),
        [Action::Bind(restored)]
    );

    // A device that processed the deletion now tracks only a sibling.
    // An empty local inventory would stop replay for the entire root.
    let sibling = Head {
        node: NodeId::new(34).unwrap(),
        revision: NonZeroU64::MIN,
        file: File {
            slot: NonZeroU128::new(2).unwrap(),
            content: content(b"notes"),
        },
    };
    let remote = [Remote::Live(sibling), Remote::Live(restored)];
    assert_eq!(
        replay(sibling, b"notes", &remote),
        [Action::DownloadNew(restored)]
    );
}

#[test]
fn historical_revision_is_pulled_without_overwriting_a_local_edit() {
    let source = history();
    let plan = plan_restore(HISTORY, source, LIVE, EARLIER, PURGE - 1).unwrap();
    assert_eq!(
        plan,
        RestorePlan {
            source,
            expected_head: LIVE,
            action: RestoreAction::AppendRevision,
        }
    );
    let base = synced_head(LIVE.generation, content(CURRENT));
    let restored = restored_head(plan, 10, EARLIER);
    let remote = [Remote::Live(restored)];
    assert_eq!(
        replay(base, CURRENT, &remote),
        [Action::Pull {
            expected: base.file,
            remote: restored,
        }]
    );
    assert_eq!(
        replay(base, b"offline draft", &remote),
        [Action::Conflict(restored.node)]
    );
}

#[test]
fn a_second_deletion_of_the_same_version_diverts_both_selections_to_a_branch() {
    let newer = FileHead {
        generation: 12,
        ..DELETED
    };
    // A refreshed trash listing cannot silently replace the selected deletion.
    let refreshed = RestoreSource {
        generation: newer.generation,
        ..trash()
    };
    assert_eq!(
        plan_restore(TRASH, refreshed, newer, CURRENT, PURGE - 1),
        Err(RestoreError::InvalidGeneration)
    );

    for (request, source, bytes) in [(TRASH, trash(), CURRENT), (HISTORY, history(), EARLIER)] {
        assert_eq!(
            plan_restore(request, source, newer, bytes, PURGE - 1),
            Ok(RestorePlan {
                source,
                expected_head: newer,
                action: RestoreAction::ConflictBranch,
            })
        );
        assert_eq!(
            plan_restore(request, source, newer, b"corrupt", PURGE - 1),
            Err(RestoreError::DigestMismatch)
        );
        assert_eq!(
            plan_restore(request, source, newer, bytes, PURGE),
            Err(RestoreError::Expired)
        );
        let purged = FileHead {
            state: FileState::Purged,
            ..newer
        };
        assert_eq!(
            plan_restore(request, source, purged, bytes, PURGE - 1),
            Err(RestoreError::Purged)
        );
    }
}

#[test]
fn a_held_revision_requires_its_own_reference_and_file_scope() {
    let mut source = history();
    source.protection.strong_reference = Some(trash().sha256);
    assert_eq!(
        plan_restore(HISTORY, source, LIVE, EARLIER, 150),
        Err(RestoreError::InvalidProtectedReference)
    );
    let mut foreign = history();
    foreign.file.tenant_id += 1;
    assert_eq!(
        plan_restore(HISTORY, foreign, LIVE, EARLIER, 150),
        Err(RestoreError::ScopeMismatch)
    );
}
