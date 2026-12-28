//! F03 (#1116). Follow a rename and an offline edit through the public
//! replay and keep-both planners for a mirror without branches.

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId};
use setjoin_drive::{
    sync_fault_diagnosis::{RootBinding, SyncAccess},
    sync_offline_replay::{Action, Checkpoint, File, Head, Inventory, Local, Remote, ReplayGuard},
    sync_rename_conflict::{
        Change, ConflictError, Device, Lineage, Node, Operation, Preservation, Snapshot, Version,
    },
    sync_root_relocation::Content,
};
use sha2::{Digest, Sha256};
use std::num::{NonZeroU128, NonZeroU64};

const ORIGINAL: &[u8] = b"travel,120\n";
const EDITED: &[u8] = b"travel,125\n";
const SOURCE: Node = Node {
    tenant_id: 1,
    space_id: 12,
    parent_id: 30,
    node_id: 41,
};
const COPY: Node = Node {
    node_id: 52,
    ..SOURCE
};
const RENAME: Operation<'static> = Operation {
    node: SOURCE,
    base_revision: 17,
    device: Device {
        device_id: 8,
        device_epoch: 2,
        grant_epoch: 5,
    },
    change: Change::Rename("Approved.csv"),
};
const EDITOR: Device = Device {
    device_id: 9,
    device_epoch: 3,
    grant_epoch: 7,
};

fn content(bytes: &[u8]) -> Content {
    Content {
        sha256: Sha256::digest(bytes).into(),
        size: bytes.len() as u64,
    }
}

fn snapshot<'a>() -> Snapshot<'a> {
    Snapshot {
        base: Version {
            node: SOURCE,
            name: "Budget.Q1.csv".into(),
            sha256: content(ORIGINAL).sha256,
        },
        revision: 17,
        active_devices: [RENAME.device, EDITOR],
        copy_node: COPY,
        siblings: &[(61, "Budget.Q2.csv")],
    }
}

fn edit(sha256: [u8; 32]) -> Operation<'static> {
    Operation {
        device: EDITOR,
        change: Change::Modify(sha256),
        ..RENAME
    }
}

#[test]
fn offline_edit_and_remote_rename_preserve_both_versions_in_either_order() {
    let mut state = snapshot();
    let root = RootBinding {
        tenant_id: SOURCE.tenant_id,
        domain_id: 2,
        owner: ActorId::new(3).unwrap(),
        space: SpaceId::new(SOURCE.space_id).unwrap(),
        device_id: u128::try_from(EDITOR.device_id).unwrap(),
        root_id: 4,
    };
    let base = Head {
        node: NodeId::new(SOURCE.node_id).unwrap(),
        revision: NonZeroU64::new(state.revision).unwrap(),
        file: File {
            slot: NonZeroU128::MIN,
            content: content(ORIGINAL),
        },
    };
    // Only the local digest and the remote name slot diverge from the checkpoint.
    let edited = File {
        content: content(EDITED),
        ..base.file
    };
    let renamed = Head {
        revision: base.revision.checked_add(1).unwrap(),
        file: File {
            slot: NonZeroU128::new(2).unwrap(),
            ..base.file
        },
        ..base
    };
    let mut replay = ReplayGuard::start(root, NonZeroU64::MIN).unwrap();
    let request = replay.pending().unwrap();
    let plan = replay
        .plan(
            SyncAccess::Granted,
            Some(Checkpoint {
                root,
                heads: &[base],
            }),
            Inventory {
                request,
                complete: Ok(&[Local::Tracked {
                    node: base.node,
                    file: edited,
                }]),
            },
            Inventory {
                request,
                complete: Ok(&[Remote::Live(renamed)]),
            },
        )
        .unwrap();
    assert_eq!(plan.actions, [Action::Conflict(base.node)]);

    let modify = edit(edited.content.sha256);
    let expected = Ok(Preservation {
        canonical: Version {
            node: SOURCE,
            name: "Approved.csv".into(),
            sha256: base.file.content.sha256,
        },
        conflict_copy: Version {
            node: COPY,
            name: "Budget.Q1 (Conflict copy 52).csv".into(),
            sha256: edited.content.sha256,
        },
        lineage: Lineage {
            source: SOURCE,
            base_revision: base.revision.get(),
            original_name: "Budget.Q1.csv".into(),
            renamed_by: RENAME.device,
            modified_by: EDITOR,
        },
    });
    assert_eq!(state.resolve(RENAME, modify), expected);
    assert_eq!(state.resolve(modify, RENAME), expected);
    state.active_devices.reverse();
    assert_eq!(state.resolve(RENAME, modify), expected);
}

#[test]
fn retry_rechecks_both_destinations_and_the_reserved_sibling() -> Result<(), ConflictError> {
    let modify = edit(content(EDITED).sha256);
    let initial = snapshot().resolve(RENAME, modify)?;
    for occupied in [
        (62, "APPROVED.csv"),
        (62, "budget.q1 (conflict copy 52).CSV"),
        (COPY.node_id, "Other.csv"),
    ] {
        let siblings = [occupied];
        let state = Snapshot {
            siblings: &siblings,
            ..snapshot()
        };
        assert_eq!(
            state.resolve(modify, RENAME),
            Err(ConflictError::DestinationOccupied)
        );
    }
    assert_eq!(snapshot().resolve(modify, RENAME)?, initial);
    Ok(())
}

#[test]
fn stale_or_unrelated_changes_cannot_fork_the_file() {
    let state = snapshot();
    let modify = edit(content(EDITED).sha256);
    for (change, error) in [
        (edit(state.base.sha256), ConflictError::NotConcurrent),
        (
            Operation {
                device: RENAME.device,
                ..modify
            },
            ConflictError::NotConcurrent,
        ),
        (
            Operation {
                base_revision: state.revision - 1,
                ..modify
            },
            ConflictError::WrongRevision,
        ),
        (
            Operation {
                device: Device {
                    grant_epoch: EDITOR.grant_epoch - 1,
                    ..EDITOR
                },
                ..modify
            },
            ConflictError::StaleEpoch,
        ),
        (
            Operation {
                node: COPY,
                ..modify
            },
            ConflictError::WrongScope,
        ),
    ] {
        assert_eq!(state.resolve(RENAME, change), Err(error));
        assert_eq!(state.resolve(change, RENAME), Err(error));
    }
}
