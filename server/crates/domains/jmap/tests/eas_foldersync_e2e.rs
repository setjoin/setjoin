//! Exercise the public FolderSync planner at the device/checkpoint boundary (#1560).

use setjoin_http_wire::eas_folder_sync::{
    Change, Command, Folder, Request, Success, SyncKey, MAX_FOLDERS,
};
use setjoin_jmap::eas_foldersync_cursor_guard::{
    folder_sync, to_jmap, Access, Binding, Checkpoint, Delta, Denial, Live, Mailbox, MailboxChange,
    Scope, Snapshot,
};

const SCOPE: Scope = Scope {
    tenant_id: 11,
    company_id: 22,
    mailbox_id: 33,
};
const START: Live = Live {
    binding: Binding {
        scope: SCOPE,
        actor_id: 44,
        device_id: 55,
        enrollment: 7,
        grant_generation: 3,
    },
    access: Access::ReadWrite,
    folder_key: SyncKey(0),
    high_water: SyncKey(7 << 32),
    jmap_state: 40,
};
const INBOX: Mailbox<'static> = Mailbox {
    scope: SCOPE,
    id: 101,
    folder: Folder {
        server_id: "2",
        parent_id: "0",
        display_name: "Inbox",
        folder_type: 2,
    },
};
const PROJECTS: Mailbox<'static> = Mailbox {
    scope: SCOPE,
    id: 202,
    folder: Folder {
        server_id: "10",
        parent_id: "2",
        display_name: "Projects",
        folder_type: 12,
    },
};
const ROWS: &[Mailbox<'static>] = &[INBOX, PROJECTS];

fn snapshot<'a>(live: Live, mailboxes: &'a [Mailbox<'a>]) -> Snapshot<'a> {
    Snapshot {
        binding: live.binding,
        jmap_state: live.jmap_state,
        complete: true,
        mailboxes,
    }
}

fn sync<'a>(
    live: Live,
    previous: Option<&'a Checkpoint>,
    rows: &'a [Mailbox<'a>],
) -> Result<Delta<'a>, Denial> {
    folder_sync(live, previous, live.folder_key, snapshot(live, rows))
}

fn committed(live: Live, next: &Checkpoint) -> Live {
    Live {
        folder_key: next.sync_key(),
        high_water: next.sync_key(),
        ..live
    }
}

fn encode(live: Live, delta: &Delta<'_>) -> Vec<u8> {
    let hierarchy: Vec<_> = delta.next.folders().collect();
    Request {
        sync_key: live.folder_key,
        command: Command::FolderSync,
    }
    .validate(live.folder_key, &hierarchy)
    .expect("valid checkpoint hierarchy")
    .encode_success(delta.next.sync_key(), Success::Changes(&delta.changes))
    .expect("encodable FolderSync response")
}

#[test]
fn create_move_and_delete_follow_the_last_committed_mapping() -> Result<(), Denial> {
    let first = sync(START, None, &[INBOX])?;
    assert_eq!(first.changes, [Change::Add("2")]);
    assert_eq!(first.next.sync_key(), SyncKey(START.high_water.0 + 1));
    let mut live = committed(START, &first.next);

    let create = Request {
        sync_key: live.folder_key,
        command: Command::FolderCreate {
            parent_id: "2",
            display_name: "Projects",
            folder_type: 12,
        },
    };
    let bytes = create.encode().expect("encode create");
    let decoded = Request::decode(&bytes).expect("decode create");
    assert_eq!(
        to_jmap(live, &first.next, decoded)?,
        MailboxChange::Create {
            parent_id: Some(101),
            name: "Projects",
        }
    );

    // The mailbox write and intervening item syncs advance independent counters.
    live.jmap_state += 1;
    live.high_water.0 += 5;
    assert_eq!(
        to_jmap(live, &first.next, create),
        Err(Denial::InvalidCursor)
    );
    let added = sync(live, Some(&first.next), ROWS)?;
    assert_eq!(added.changes, [Change::Add("10")]);
    assert_eq!(added.next.sync_key(), SyncKey(live.high_water.0 + 1));
    assert_eq!(added.next.jmap_state(), live.jmap_state);
    live = committed(live, &added.next);
    let update = Request {
        sync_key: live.folder_key,
        command: Command::FolderUpdate {
            server_id: "10",
            parent_id: "0",
            display_name: "Archive",
        },
    };
    assert_eq!(
        to_jmap(live, &added.next, update)?,
        MailboxChange::Update {
            id: 202,
            parent_id: None,
            name: "Archive",
        }
    );

    let mut archive = PROJECTS;
    archive.folder.parent_id = "0";
    archive.folder.display_name = "Archive";
    live.jmap_state += 1;
    let rows = [archive, INBOX];
    let moved = sync(live, Some(&added.next), &rows)?;
    assert_eq!(moved.changes, [Change::Update("10")]);
    assert_eq!(
        moved.next.folders().collect::<Vec<_>>(),
        [archive.folder, INBOX.folder]
    );
    live = committed(live, &moved.next);
    assert_eq!(
        to_jmap(live, &moved.next, update),
        Err(Denial::InvalidCursor)
    );
    let delete = Request {
        sync_key: live.folder_key,
        command: Command::FolderDelete { server_id: "10" },
    };
    assert_eq!(
        to_jmap(live, &moved.next, delete)?,
        MailboxChange::Destroy { id: 202 }
    );

    live.jmap_state += 1;
    let removed = sync(live, Some(&moved.next), &[INBOX])?;
    assert_eq!(removed.changes, [Change::Delete("10")]);
    live = committed(live, &removed.next);
    let retry = Request {
        sync_key: live.folder_key,
        ..delete
    };
    assert_eq!(
        to_jmap(live, &removed.next, retry),
        Err(Denial::InvalidCommand)
    );
    let idle = sync(live, Some(&removed.next), &[INBOX])?;
    assert!(idle.changes.is_empty());
    assert_eq!(idle.next.sync_key(), SyncKey(live.folder_key.0 + 1));
    Ok(())
}

#[test]
fn foreign_checkpoints_snapshots_and_individual_rows_are_rejected() -> Result<(), Denial> {
    let saved = sync(START, None, ROWS)?.next;
    let live = committed(START, &saved);
    let delete = Request {
        sync_key: saved.sync_key(),
        command: Command::FolderDelete { server_id: "10" },
    };
    for scope in [
        Scope {
            tenant_id: 99,
            ..SCOPE
        },
        Scope {
            company_id: 99,
            ..SCOPE
        },
        Scope {
            mailbox_id: 99,
            ..SCOPE
        },
    ] {
        let binding = Binding {
            scope,
            ..live.binding
        };
        let foreign = Live { binding, ..live };
        assert_eq!(
            sync(foreign, Some(&saved), &[]).err(),
            Some(Denial::InvalidCursor)
        );
        assert_eq!(to_jmap(foreign, &saved, delete), Err(Denial::InvalidCursor));

        let page = snapshot(foreign, ROWS);
        assert_eq!(
            folder_sync(live, Some(&saved), saved.sync_key(), page).err(),
            Some(Denial::InvalidSnapshot)
        );
        let mixed = [INBOX, Mailbox { scope, ..PROJECTS }];
        assert_eq!(
            sync(live, Some(&saved), &mixed).err(),
            Some(Denial::InvalidSnapshot)
        );
    }
    assert_eq!(
        to_jmap(live, &saved, delete)?,
        MailboxChange::Destroy { id: 202 }
    );
    Ok(())
}

#[test]
fn revocation_precedes_stale_grants_and_stale_grants_precede_bad_input() -> Result<(), Denial> {
    let saved = sync(START, None, ROWS)?.next;
    let mut live = committed(START, &saved);
    let delete = Request {
        sync_key: saved.sync_key(),
        command: Command::FolderDelete { server_id: "2" },
    };
    assert_eq!(to_jmap(live, &saved, delete), Err(Denial::InvalidCommand));

    // Grant rotation invalidates the checkpoint even if the device key still matches.
    live.binding.grant_generation += 1;
    for (access, denial) in [
        (Access::Revoked, Denial::Forbidden),
        (Access::ReadWrite, Denial::InvalidCursor),
    ] {
        live.access = access;
        let partial = Snapshot {
            complete: false,
            ..snapshot(live, &[])
        };
        assert_eq!(
            folder_sync(live, Some(&saved), saved.sync_key(), partial).err(),
            Some(denial)
        );
        assert_eq!(to_jmap(live, &saved, delete), Err(denial));
    }

    // An explicit reset under the new grant keeps the device high-water mark.
    live.access = Access::ReadOnly;
    live.folder_key = SyncKey(0);
    let reset = sync(live, None, ROWS)?.next;
    assert_eq!(reset.sync_key(), SyncKey(saved.sync_key().0 + 1));
    live = committed(live, &reset);
    let request = Request {
        sync_key: reset.sync_key(),
        command: Command::FolderDelete { server_id: "10" },
    };
    assert_eq!(to_jmap(live, &reset, request), Err(Denial::Forbidden));
    live.access = Access::ReadWrite;
    assert_eq!(
        to_jmap(live, &reset, request)?,
        MailboxChange::Destroy { id: 202 }
    );
    live.access = Access::Revoked;
    assert_eq!(to_jmap(live, &reset, request), Err(Denial::Forbidden));
    assert_eq!(
        sync(live, Some(&reset), ROWS).err(),
        Some(Denial::Forbidden)
    );
    Ok(())
}

#[test]
fn retries_after_a_partial_read_are_independent_of_row_order() -> Result<(), Denial> {
    let saved = sync(START, None, ROWS)?.next;
    let mut live = committed(START, &saved);
    live.jmap_state += 1;
    let partial = Snapshot {
        complete: false,
        ..snapshot(live, &[])
    };
    assert_eq!(
        folder_sync(live, Some(&saved), saved.sync_key(), partial).err(),
        Some(Denial::InvalidSnapshot)
    );

    let mut renamed = INBOX;
    renamed.folder.display_name = "Posteingang";
    let mut reports = PROJECTS;
    reports.id = 303;
    reports.folder.server_id = "11";
    reports.folder.display_name = "Reports";
    let parent_first = [renamed, reports];
    let child_first = [reports, renamed];
    let a = sync(live, Some(&saved), &parent_first)?;
    let b = sync(live, Some(&saved), &child_first)?;
    assert_eq!(
        a.changes,
        [Change::Add("11"), Change::Update("2"), Change::Delete("10")]
    );
    assert_eq!(a.changes, b.changes);
    assert!(a.next.folders().eq(b.next.folders()));
    assert_eq!(a.next.sync_key(), b.next.sync_key());
    assert_eq!(encode(live, &a), encode(live, &b));

    let advanced = committed(live, &a.next);
    let replay = snapshot(advanced, &parent_first);
    assert_eq!(
        folder_sync(advanced, Some(&a.next), saved.sync_key(), replay).err(),
        Some(Denial::InvalidCursor)
    );
    assert!(sync(advanced, Some(&a.next), &child_first)?
        .changes
        .is_empty());
    Ok(())
}

#[test]
fn full_snapshot_and_tombstones_are_never_silently_truncated() -> Result<(), Denial> {
    let names: Vec<_> = (0..=MAX_FOLDERS)
        .map(|i| format!("folder-{i:05}"))
        .collect();
    let rows: Vec<_> = names
        .iter()
        .zip(1000_i64..)
        .map(|(name, id)| Mailbox {
            scope: SCOPE,
            id,
            folder: Folder {
                server_id: name,
                parent_id: "0",
                display_name: name,
                folder_type: 12,
            },
        })
        .collect();
    assert_eq!(
        sync(START, None, &rows).err(),
        Some(Denial::InvalidSnapshot)
    );

    let (full, replacement) = rows.split_at(MAX_FOLDERS);
    let first = sync(START, None, full)?;
    let ids = full.iter().map(|row| row.folder.server_id);
    assert_eq!(
        first.changes,
        ids.clone().map(Change::Add).collect::<Vec<_>>()
    );
    assert!(first.next.folders().eq(full.iter().map(|row| row.folder)));
    let mut live = committed(START, &first.next);
    live.jmap_state += 1;

    // One new folder plus MAX_FOLDERS deletions exceeds the delta budget by one.
    assert_eq!(
        sync(live, Some(&first.next), replacement).err(),
        Some(Denial::TooManyChanges)
    );
    let empty = sync(live, Some(&first.next), &[])?;
    assert_eq!(empty.changes, ids.map(Change::Delete).collect::<Vec<_>>());
    assert_eq!(empty.next.folders().count(), 0);
    assert_eq!(empty.next.sync_key(), SyncKey(live.folder_key.0 + 1));
    Ok(())
}

#[test]
fn last_key_is_usable_once_without_carry_or_integer_wraparound() -> Result<(), Denial> {
    for enrollment in [START.binding.enrollment, u32::MAX] {
        let last = (u64::from(enrollment) << 32) | u64::from(u32::MAX);
        let mut live = START;
        live.binding.enrollment = enrollment;
        live.high_water = SyncKey(last - 1);
        let saved = sync(live, None, ROWS)?.next;
        assert_eq!(saved.sync_key(), SyncKey(last));
        live = committed(live, &saved);
        assert_eq!(
            sync(live, Some(&saved), ROWS).err(),
            Some(Denial::KeyExhausted)
        );

        live.high_water = SyncKey(last - 1);
        assert_eq!(
            sync(live, Some(&saved), ROWS).err(),
            Some(Denial::InvalidCursor)
        );
    }
    Ok(())
}
