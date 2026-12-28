//! E14 (#1115) exercises two devices syncing one private sticky note in memory.

use setjoin_notes::note_dual_sync::{
    Content::{self, Text, Tombstone},
    Device::{A, B},
    DualSync, Scope, Snapshot, SyncError, View,
};

const NOTE: Scope = Scope {
    tenant_id: 11,
    user_id: 23,
    note_id: [14; 16],
};

fn snapshot(revision: i64, content: Content<'_>) -> Snapshot<'_> {
    Snapshot {
        scope: NOTE,
        revision,
        content,
    }
}

fn pair() -> Result<DualSync<'static>, SyncError> {
    DualSync::new(NOTE, snapshot(7, Text("Book a room")))
}

fn assert_pending(sync: &DualSync<'_>) {
    assert_eq!(
        sync.verify_convergence(NOTE),
        Err(SyncError::PendingDelivery)
    );
}

fn assert_converged(sync: &DualSync<'_>, expected: View<'_>) {
    assert_eq!(sync.view(NOTE, A), Ok(expected));
    assert_eq!(sync.view(NOTE, B), Ok(expected));
    assert_eq!(sync.verify_convergence(NOTE), Ok(expected));
}

#[test]
fn both_devices_edit_then_delete_the_observed_revision() -> Result<(), SyncError> {
    let mut sync = pair()?;
    let edit = sync.write(NOTE, A, 7, Text("Room 4"))?;
    let edited = View::Current(snapshot(8, Text("Room 4")));
    assert_eq!(sync.view(NOTE, A)?, edited);
    assert_eq!(
        sync.view(NOTE, B)?,
        View::Current(snapshot(7, Text("Book a room")))
    );
    assert_pending(&sync);
    assert_eq!(sync.deliver(NOTE, &edit)?, edited);
    assert_converged(&sync, edited);

    let reply = sync.write(NOTE, B, 8, Text("Room 4 at noon"))?;
    let confirmed = View::Current(snapshot(9, Text("Room 4 at noon")));
    assert_eq!(sync.view(NOTE, A)?, edited);
    assert_eq!(sync.view(NOTE, B)?, confirmed);
    assert_pending(&sync);
    assert_eq!(sync.deliver(NOTE, &reply)?, confirmed);
    assert!(matches!(
        sync.write(NOTE, A, 8, Tombstone),
        Err(SyncError::StaleRevision)
    ));
    assert_converged(&sync, confirmed);

    let delete = sync.write(NOTE, A, 9, Tombstone)?;
    let deleted = View::Current(snapshot(10, Tombstone));
    assert_eq!(sync.view(NOTE, A)?, deleted);
    assert_eq!(sync.view(NOTE, B)?, confirmed);
    assert_pending(&sync);
    for packet in [&delete, &reply, &edit, &delete] {
        assert_eq!(sync.deliver(NOTE, packet)?, deleted);
        assert_converged(&sync, deleted);
    }
    for device in [A, B] {
        assert!(matches!(
            sync.write(NOTE, device, 10, Text("Reopen")),
            Err(SyncError::Deleted)
        ));
    }
    assert_converged(&sync, deleted);
    Ok(())
}

#[test]
fn delete_covers_only_the_last_edit_seen_by_the_deleter() -> Result<(), SyncError> {
    for (editor, deleter) in [(A, B), (B, A)] {
        let mut sync = pair()?;
        let seen = sync.write(NOTE, editor, 7, Text("Room 4"))?;
        let shared = View::Current(snapshot(8, Text("Room 4")));
        assert_eq!(sync.deliver(NOTE, &seen)?, shared);
        assert_converged(&sync, shared);

        let delete = sync.write(NOTE, deleter, 8, Tombstone)?;
        let draft = sync.write(NOTE, editor, 8, Text("Room 5"))?;
        let latest = sync.write(NOTE, editor, 9, Text("Room 6"))?;
        let conflict = |pending| View::DeleteVsUpdate {
            deleted_by: deleter,
            tombstone: snapshot(9, Tombstone),
            pending,
        };
        let first = conflict(snapshot(9, Text("Room 5")));
        let final_view = conflict(snapshot(10, Text("Room 6")));
        assert_eq!(sync.deliver(NOTE, &draft)?, first);
        assert_eq!(sync.deliver(NOTE, &delete)?, final_view);
        assert_eq!(sync.view(NOTE, deleter)?, first);
        assert_pending(&sync);

        // A newer delivery can advance the recoverable draft even during a conflict.
        for packet in [&latest, &seen, &draft, &delete, &latest] {
            assert_eq!(sync.deliver(NOTE, packet)?, final_view);
            assert_converged(&sync, final_view);
        }
        for device in [A, B] {
            assert!(matches!(
                sync.write(NOTE, device, 10, Text("Overwrite")),
                Err(SyncError::Conflict)
            ));
        }
        assert_converged(&sync, final_view);
    }
    Ok(())
}

#[test]
fn matching_tombstones_still_require_the_other_delete() -> Result<(), SyncError> {
    let mut sync = pair()?;
    let edit = sync.write(NOTE, B, 7, Text("Room 4"))?;
    let later_delete = sync.write(NOTE, B, 8, Tombstone)?;
    let offline_delete = sync.write(NOTE, A, 7, Tombstone)?;
    assert_eq!(
        sync.deliver(NOTE, &edit)?,
        View::DeleteVsUpdate {
            deleted_by: A,
            tombstone: snapshot(8, Tombstone),
            pending: snapshot(8, Text("Room 4")),
        }
    );

    let deleted = View::Current(snapshot(9, Tombstone));
    assert_eq!(sync.deliver(NOTE, &later_delete)?, deleted);
    assert_eq!(sync.view(NOTE, A)?, deleted);
    assert_eq!(sync.view(NOTE, B)?, deleted);
    assert_pending(&sync);
    assert_eq!(sync.deliver(NOTE, &offline_delete)?, deleted);
    assert_eq!(sync.deliver(NOTE, &edit)?, deleted);
    assert_converged(&sync, deleted);
    Ok(())
}

#[test]
fn unrelated_delete_cannot_replace_concurrent_edits() -> Result<(), SyncError> {
    let mut sync = pair()?;
    let mut independent = pair()?;
    let delete = independent.write(NOTE, A, 7, Tombstone)?;
    let a = sync.write(NOTE, A, 7, Text("Room 4"))?;
    let b = sync.write(NOTE, B, 7, Text("Room 5"))?;
    let edits = View::ConcurrentUpdates {
        a: snapshot(8, Text("Room 4")),
        b: snapshot(8, Text("Room 5")),
    };
    assert_eq!(sync.deliver(NOTE, &b)?, edits);
    assert_eq!(sync.deliver(NOTE, &delete), Err(SyncError::Denied));
    let other_user = Scope {
        user_id: 24,
        ..NOTE
    };
    assert_eq!(sync.deliver(other_user, &a), Err(SyncError::Denied));
    assert_eq!(
        sync.view(NOTE, B)?,
        View::Current(snapshot(8, Text("Room 5")))
    );
    assert_pending(&sync);
    assert_eq!(sync.deliver(NOTE, &a)?, edits);
    for device in [A, B] {
        assert!(matches!(
            sync.write(NOTE, device, 8, Tombstone),
            Err(SyncError::Conflict)
        ));
    }
    assert_converged(&sync, edits);
    Ok(())
}
