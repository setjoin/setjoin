//! Pure FolderSync planning for one enrolled partnership. Load the last committed
//! checkpoint independently of the request. Serialize publication with grant checks
//! and commit the checkpoint and device high-water mark together after encoding.
//! Assign unique enrollments across partnerships. Rotate the grant generation
//! on revocation or visibility changes.

use setjoin_http_wire::eas_folder_sync::{
    validate_hierarchy, Change, Command, Folder, Request, SyncKey, MAX_FOLDERS,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub scope: Scope,
    pub actor_id: i64,
    pub device_id: i64,
    pub enrollment: u32,
    pub grant_generation: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Access {
    Revoked,
    ReadOnly,
    ReadWrite,
}

/// Fresh trusted evidence. Item sync can advance high_water independently
/// of folder_key. Only a new or explicitly reset hierarchy has key zero.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub access: Access,
    pub folder_key: SyncKey,
    pub high_water: SyncKey,
    pub jmap_state: i64,
}

/// Project each authorized JMAP mailbox and its stable EAS representation
/// from the same read. Server IDs are opaque, including numeric-looking IDs.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Mailbox<'a> {
    pub scope: Scope,
    pub id: i64,
    pub folder: Folder<'a>,
}

pub struct Snapshot<'a> {
    pub binding: Binding,
    pub jmap_state: i64,
    pub complete: bool,
    pub mailboxes: &'a [Mailbox<'a>],
}

struct StoredFolder {
    id: i64,
    parent_id: String,
    display_name: String,
    folder_type: u8,
}

impl StoredFolder {
    fn folder<'a>(&'a self, server_id: &'a str) -> Folder<'a> {
        Folder {
            server_id,
            parent_id: &self.parent_id,
            display_name: &self.display_name,
            folder_type: self.folder_type,
        }
    }
}

/// Own the mapping so a committed checkpoint can outlive the request buffers.
pub struct Checkpoint {
    binding: Binding,
    key: SyncKey,
    state: i64,
    folders: BTreeMap<String, StoredFolder>,
}

impl Checkpoint {
    pub fn sync_key(&self) -> SyncKey {
        self.key
    }

    pub fn jmap_state(&self) -> i64 {
        self.state
    }

    /// The exact hierarchy to use when encoding the proposed delta.
    pub fn folders(&self) -> impl Iterator<Item = Folder<'_>> {
        self.folders.iter().map(|(id, row)| row.folder(id))
    }
}

pub struct Delta<'a> {
    pub changes: Vec<Change<'a>>,
    pub next: Checkpoint,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidCursor,
    InvalidSnapshot,
    InvalidCommand,
    TooManyChanges,
    KeyExhausted,
}

fn authorize(live: Live, previous: Option<&Checkpoint>, requested: SyncKey) -> Result<(), Denial> {
    let binding = live.binding;
    if !matches!(live.access, Access::ReadOnly | Access::ReadWrite)
        || binding.scope.tenant_id <= 0
        || binding.scope.company_id <= 0
        || binding.scope.mailbox_id <= 0
        || binding.actor_id <= 0
        || binding.device_id <= 0
        || binding.enrollment == 0
        || binding.grant_generation == 0
    {
        return Err(Denial::Forbidden);
    }

    let enrollment = u64::from(binding.enrollment);
    if requested != live.folder_key
        || live.high_water.0 >> 32 != enrollment
        || live.jmap_state < 0
        || previous.map_or(SyncKey(0), |old| old.key) != requested
        || previous.is_some_and(|old| {
            old.binding != binding
                || old.key.0 >> 32 != enrollment
                || old.key.0 > live.high_water.0
                || old.state > live.jmap_state
        })
    {
        return Err(Denial::InvalidCursor);
    }
    Ok(())
}

/// Diff a complete hierarchy, even when the JMAP journal cannot supply changes.
/// A failed read must never turn missing rows into tombstones.
pub fn folder_sync<'a>(
    live: Live,
    previous: Option<&'a Checkpoint>,
    requested: SyncKey,
    snapshot: Snapshot<'a>,
) -> Result<Delta<'a>, Denial> {
    authorize(live, previous, requested)?;
    if snapshot.binding != live.binding
        || snapshot.jmap_state != live.jmap_state
        || !snapshot.complete
        || snapshot.mailboxes.len() > MAX_FOLDERS
    {
        return Err(Denial::InvalidSnapshot);
    }
    // Match the enrolled device issuer. Never carry into another enrollment.
    let SyncKey(last) = live.high_water;
    let key = last.checked_add(1).ok_or(Denial::KeyExhausted)?;
    if key >> 32 != u64::from(live.binding.enrollment) {
        return Err(Denial::KeyExhausted);
    }

    let mut ids = BTreeSet::new();
    let mut hierarchy = Vec::with_capacity(snapshot.mailboxes.len());
    for &row in snapshot.mailboxes {
        // Only generic, default mail and user-created mail folders map to Mailbox.
        if row.scope != live.binding.scope
            || row.id <= 0
            || !matches!(row.folder.folder_type, 1..=6 | 12)
            || !ids.insert(row.id)
        {
            return Err(Denial::InvalidSnapshot);
        }
        hierarchy.push(row.folder);
    }
    validate_hierarchy(&hierarchy).map_err(|_| Denial::InvalidSnapshot)?;

    // Stable order regardless of storage order. Refuse to rebind either ID.
    let mut rows = snapshot.mailboxes.to_vec();
    rows.sort_unstable_by_key(|row| row.folder.server_id);
    let mut folders = BTreeMap::new();
    let mut changes = Vec::new();
    for row in rows {
        let id = row.folder.server_id;
        match previous.and_then(|old| old.folders.get(id)) {
            None => changes.push(Change::Add(id)),
            Some(old) if old.id != row.id => return Err(Denial::InvalidSnapshot),
            Some(old) if old.folder(id) != row.folder => changes.push(Change::Update(id)),
            Some(_) => {}
        }
        folders.insert(
            id.to_owned(),
            StoredFolder {
                id: row.id,
                parent_id: row.folder.parent_id.to_owned(),
                display_name: row.folder.display_name.to_owned(),
                folder_type: row.folder.folder_type,
            },
        );
    }
    if let Some(old) = previous {
        for (id, row) in &old.folders {
            if !folders.contains_key(id) {
                if ids.contains(&row.id) {
                    return Err(Denial::InvalidSnapshot);
                }
                changes.push(Change::Delete(id));
            }
        }
        if old.state == live.jmap_state && !changes.is_empty() {
            return Err(Denial::InvalidSnapshot);
        }
    }
    if changes.len() > MAX_FOLDERS {
        return Err(Denial::TooManyChanges);
    }
    Ok(Delta {
        changes,
        next: Checkpoint {
            binding: live.binding,
            key: SyncKey(key),
            state: live.jmap_state,
            folders,
        },
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxChange<'a> {
    Create {
        parent_id: Option<i64>,
        name: &'a str,
    },
    Update {
        id: i64,
        parent_id: Option<i64>,
        name: &'a str,
    },
    Destroy {
        id: i64,
    },
}

/// Translate one EAS mutation against the exact synchronized JMAP state.
/// Recheck Mailbox/set permissions and state under the writer's lock. A plan
/// cannot advance either cursor or predict the state after a successful write.
pub fn to_jmap<'a>(
    live: Live,
    checkpoint: &Checkpoint,
    request: Request<'a>,
) -> Result<MailboxChange<'a>, Denial> {
    authorize(live, Some(checkpoint), request.sync_key)?;
    if live.access != Access::ReadWrite {
        return Err(Denial::Forbidden);
    }
    if checkpoint.state != live.jmap_state {
        return Err(Denial::InvalidCursor);
    }
    let hierarchy: Vec<_> = checkpoint.folders().collect();
    request
        .validate(checkpoint.key, &hierarchy)
        .map_err(|_| Denial::InvalidCommand)?;
    let resolve = |id: &str| {
        checkpoint
            .folders
            .get(id)
            .map(|row| row.id)
            .ok_or(Denial::InvalidCommand)
    };
    let parent = |id: &str| {
        if id == "0" {
            Ok(None)
        } else {
            resolve(id).map(Some)
        }
    };
    match request.command {
        Command::FolderCreate {
            parent_id,
            display_name,
            folder_type: 1 | 12,
        } => Ok(MailboxChange::Create {
            parent_id: parent(parent_id)?,
            name: display_name,
        }),
        Command::FolderUpdate {
            server_id,
            parent_id,
            display_name,
        } => Ok(MailboxChange::Update {
            id: resolve(server_id)?,
            parent_id: parent(parent_id)?,
            name: display_name,
        }),
        Command::FolderDelete { server_id } => Ok(MailboxChange::Destroy {
            id: resolve(server_id)?,
        }),
        _ => Err(Denial::InvalidCommand),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        company_id: 2,
        mailbox_id: 3,
    };
    const BINDING: Binding = Binding {
        scope: SCOPE,
        actor_id: 4,
        device_id: 5,
        enrollment: 6,
        grant_generation: 7,
    };
    const INITIAL: Live = Live {
        binding: BINDING,
        access: Access::ReadWrite,
        folder_key: SyncKey(0),
        high_water: SyncKey(6 << 32),
        jmap_state: 0,
    };
    const FIRST: SyncKey = SyncKey((6 << 32) + 1);
    const CURRENT: Live = Live {
        folder_key: FIRST,
        high_water: FIRST,
        ..INITIAL
    };
    const INBOX: Mailbox<'static> = Mailbox {
        scope: SCOPE,
        id: 10,
        folder: Folder {
            server_id: "inbox",
            parent_id: "0",
            display_name: "Inbox",
            folder_type: 2,
        },
    };
    const USER: Mailbox<'static> = Mailbox {
        scope: SCOPE,
        id: 20,
        folder: Folder {
            server_id: "work",
            parent_id: "inbox",
            display_name: "Work",
            folder_type: 12,
        },
    };
    const ROWS: &[Mailbox<'static>] = &[USER, INBOX];

    fn snapshot<'a>(live: Live, mailboxes: &'a [Mailbox<'a>]) -> Snapshot<'a> {
        Snapshot {
            binding: live.binding,
            jmap_state: live.jmap_state,
            complete: true,
            mailboxes,
        }
    }

    fn initial() -> Result<Checkpoint, Denial> {
        Ok(folder_sync(INITIAL, None, SyncKey(0), snapshot(INITIAL, ROWS))?.next)
    }

    fn request(command: Command<'_>) -> Request<'_> {
        Request {
            sync_key: FIRST,
            command,
        }
    }

    #[test]
    fn full_then_incremental_then_unchanged() -> Result<(), Denial> {
        let first = folder_sync(INITIAL, None, SyncKey(0), snapshot(INITIAL, ROWS))?;
        assert_eq!(first.changes, [Change::Add("inbox"), Change::Add("work")]);
        assert_eq!(first.next.sync_key(), FIRST);
        assert_eq!(first.next.jmap_state(), 0);

        let live = Live {
            jmap_state: 9,
            high_water: SyncKey(FIRST.0 + 3),
            ..CURRENT
        };
        let mut moved = USER;
        moved.folder.parent_id = "0";
        moved.folder.display_name = "Projects";
        let mut added = moved;
        added.id = 30;
        added.folder.server_id = "new";
        added.folder.display_name = "New";
        let rows = [moved, added];
        let page = folder_sync(live, Some(&first.next), FIRST, snapshot(live, &rows))?;
        assert_eq!(
            page.changes,
            [
                Change::Add("new"),
                Change::Update("work"),
                Change::Delete("inbox")
            ]
        );
        let key = SyncKey(live.high_water.0 + 1);
        assert_eq!(page.next.sync_key(), key);
        assert_eq!(page.next.jmap_state(), 9);
        let live = Live {
            folder_key: key,
            high_water: key,
            ..live
        };
        let reordered = [added, moved];
        let same = folder_sync(live, Some(&page.next), key, snapshot(live, &reordered))?;
        assert!(same.changes.is_empty());
        assert_eq!(same.next.sync_key(), SyncKey(key.0 + 1));
        Ok(())
    }

    #[test]
    fn rejects_reset_replay_future_and_missing_checkpoint() -> Result<(), Denial> {
        let old = initial()?;
        let next = SyncKey(FIRST.0 + 1);
        let advanced = Live {
            folder_key: next,
            high_water: next,
            ..CURRENT
        };
        for (live, saved, key) in [
            (INITIAL, None, FIRST),
            (CURRENT, None, FIRST),
            (CURRENT, Some(&old), SyncKey(0)),
            (CURRENT, Some(&old), next),
            (advanced, Some(&old), FIRST),
            (advanced, Some(&old), next),
            (INITIAL, Some(&old), SyncKey(0)),
        ] {
            assert_eq!(
                folder_sync(live, saved, key, snapshot(live, ROWS)).err(),
                Some(Denial::InvalidCursor)
            );
        }
        Ok(())
    }

    // Vary one dimension at a time, leaving the cursor counters unchanged.
    fn changed_bindings(value: u32) -> [Binding; 7] {
        let mut cases = [BINDING; 7];
        cases[0].scope.tenant_id = i64::from(value);
        cases[1].scope.company_id = i64::from(value);
        cases[2].scope.mailbox_id = i64::from(value);
        cases[3].actor_id = i64::from(value);
        cases[4].device_id = i64::from(value);
        cases[5].enrollment = value;
        cases[6].grant_generation = u64::from(value);
        cases
    }

    #[test]
    fn mismatched_binding_rejects_both_directions() -> Result<(), Denial> {
        let old = initial()?;
        let delete = request(Command::FolderDelete { server_id: "work" });
        for binding in changed_bindings(9) {
            let live = Live { binding, ..CURRENT };
            assert_eq!(
                folder_sync(live, Some(&old), FIRST, snapshot(live, &[])).err(),
                Some(Denial::InvalidCursor)
            );
            assert_eq!(to_jmap(live, &old, delete), Err(Denial::InvalidCursor));
            let foreign = Snapshot {
                binding,
                ..snapshot(INITIAL, &[])
            };
            assert_eq!(
                folder_sync(INITIAL, None, SyncKey(0), foreign).err(),
                Some(Denial::InvalidSnapshot)
            );
        }
        Ok(())
    }

    #[test]
    fn missing_identity_and_revoked_or_read_only_access() -> Result<(), Denial> {
        for binding in changed_bindings(0) {
            let live = Live { binding, ..INITIAL };
            assert_eq!(
                folder_sync(live, None, SyncKey(0), snapshot(live, &[])).err(),
                Some(Denial::Forbidden)
            );
        }
        let old = initial()?;
        let delete = request(Command::FolderDelete { server_id: "work" });
        for access in [Access::ReadOnly, Access::Revoked] {
            let live = Live { access, ..CURRENT };
            assert_eq!(to_jmap(live, &old, delete), Err(Denial::Forbidden));
            let result = folder_sync(live, Some(&old), FIRST, snapshot(live, ROWS));
            if access == Access::Revoked {
                assert_eq!(result.err(), Some(Denial::Forbidden));
            } else {
                assert!(result?.changes.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn refuses_partial_foreign_and_inconsistent_reads_before_deletion() -> Result<(), Denial> {
        let old = initial()?;
        let live = Live {
            jmap_state: 1,
            ..CURRENT
        };
        for scope in changed_bindings(9)
            .into_iter()
            .map(|binding| binding.scope)
            .filter(|scope| *scope != SCOPE)
        {
            let rows = [INBOX, Mailbox { scope, ..USER }];
            assert_eq!(
                folder_sync(live, Some(&old), FIRST, snapshot(live, &rows)).err(),
                Some(Denial::InvalidSnapshot)
            );
        }
        for page in [
            Snapshot {
                complete: false,
                ..snapshot(live, &[])
            },
            snapshot(CURRENT, &[]),
            Snapshot {
                jmap_state: 2,
                ..snapshot(live, &[])
            },
        ] {
            assert_eq!(
                folder_sync(live, Some(&old), FIRST, page).err(),
                Some(Denial::InvalidSnapshot)
            );
        }
        assert_eq!(
            folder_sync(CURRENT, Some(&old), FIRST, snapshot(CURRENT, &[])).err(),
            Some(Denial::InvalidSnapshot)
        );
        let empty = folder_sync(live, Some(&old), FIRST, snapshot(live, &[]))?;
        assert_eq!(
            empty.changes,
            [Change::Delete("inbox"), Change::Delete("work")]
        );
        let advanced = Live {
            folder_key: empty.next.sync_key(),
            high_water: empty.next.sync_key(),
            ..CURRENT
        };
        assert_eq!(
            folder_sync(
                advanced,
                Some(&empty.next),
                advanced.folder_key,
                snapshot(advanced, &[])
            )
            .err(),
            Some(Denial::InvalidCursor)
        );
        Ok(())
    }

    #[test]
    fn rejects_collisions_rebinding_and_invalid_hierarchies() -> Result<(), Denial> {
        let old = initial()?;
        let live = Live {
            jmap_state: 1,
            ..CURRENT
        };
        let mut cases = [USER; 8];
        cases[0].id = 0;
        cases[1].id = INBOX.id;
        cases[2].id = 30;
        cases[3].folder.server_id = "inbox";
        cases[4].folder.server_id = "replacement";
        cases[5].folder.parent_id = "work";
        cases[6].folder.parent_id = "missing";
        cases[7].folder.folder_type = 13;
        for row in cases {
            assert_eq!(
                folder_sync(live, Some(&old), FIRST, snapshot(live, &[INBOX, row])).err(),
                Some(Denial::InvalidSnapshot)
            );
        }
        Ok(())
    }

    #[test]
    fn refuses_oversized_snapshots_and_never_truncates_a_delta() -> Result<(), Denial> {
        let names: Vec<_> = (0..=MAX_FOLDERS).map(|i| format!("user-{i}")).collect();
        let rows: Vec<_> = names
            .iter()
            .zip(100_i64..)
            .map(|(name, id)| Mailbox {
                scope: SCOPE,
                id,
                folder: Folder {
                    server_id: name.as_str(),
                    parent_id: "0",
                    display_name: name.as_str(),
                    folder_type: 12,
                },
            })
            .collect();
        assert_eq!(
            folder_sync(INITIAL, None, SyncKey(0), snapshot(INITIAL, &rows)).err(),
            Some(Denial::InvalidSnapshot)
        );
        let full = &rows[..MAX_FOLDERS];
        let page = folder_sync(INITIAL, None, SyncKey(0), snapshot(INITIAL, full))?;
        assert_eq!(page.changes.len(), MAX_FOLDERS);
        let live = Live {
            jmap_state: 1,
            ..CURRENT
        };
        assert_eq!(
            folder_sync(live, Some(&page.next), FIRST, snapshot(live, ROWS)).err(),
            Some(Denial::TooManyChanges)
        );
        Ok(())
    }

    #[test]
    fn high_water_cannot_regress_or_cross_enrollments() -> Result<(), Denial> {
        let old = initial()?;
        for high_water in [INITIAL.high_water, SyncKey(7 << 32)] {
            let live = Live {
                high_water,
                ..CURRENT
            };
            assert_eq!(
                folder_sync(live, Some(&old), FIRST, snapshot(live, ROWS)).err(),
                Some(Denial::InvalidCursor)
            );
        }
        for enrollment in [6, u32::MAX] {
            let live = Live {
                binding: Binding {
                    enrollment,
                    ..BINDING
                },
                high_water: SyncKey((u64::from(enrollment) << 32) | u64::from(u32::MAX)),
                ..INITIAL
            };
            assert_eq!(
                folder_sync(live, None, SyncKey(0), snapshot(live, &[])).err(),
                Some(Denial::KeyExhausted)
            );
        }
        Ok(())
    }

    #[test]
    fn maps_create_move_and_destroy_without_consuming_a_key() -> Result<(), Denial> {
        let old = initial()?;
        let create = request(Command::FolderCreate {
            parent_id: "work",
            display_name: "Reports",
            folder_type: 12,
        });
        assert_eq!(
            to_jmap(CURRENT, &old, create)?,
            MailboxChange::Create {
                parent_id: Some(20),
                name: "Reports"
            }
        );
        let update = request(Command::FolderUpdate {
            server_id: "work",
            parent_id: "0",
            display_name: "Projects",
        });
        assert_eq!(
            to_jmap(CURRENT, &old, update)?,
            MailboxChange::Update {
                id: 20,
                parent_id: None,
                name: "Projects"
            }
        );
        let delete = request(Command::FolderDelete { server_id: "work" });
        assert_eq!(
            to_jmap(CURRENT, &old, delete)?,
            MailboxChange::Destroy { id: 20 }
        );
        assert_eq!(old.sync_key(), FIRST);
        assert_eq!(old.jmap_state(), 0);
        Ok(())
    }

    #[test]
    fn planned_rename_round_trips_through_the_folder_sync_encoder() -> Result<(), Denial> {
        use setjoin_http_wire::eas_folder_sync::Success;

        let old = initial()?;
        let rename = request(Command::FolderUpdate {
            server_id: "work",
            parent_id: "inbox",
            display_name: "Reports",
        });
        let mut renamed = USER;
        let MailboxChange::Update {
            id,
            parent_id,
            name,
        } = to_jmap(CURRENT, &old, rename)?
        else {
            return Err(Denial::InvalidCommand);
        };
        assert_eq!((id, parent_id), (USER.id, Some(INBOX.id)));
        renamed.folder.display_name = name;
        let live = Live {
            jmap_state: 1,
            ..CURRENT
        };
        let rows = [INBOX, renamed];
        let page = folder_sync(live, Some(&old), FIRST, snapshot(live, &rows))?;
        assert_eq!(page.changes, [Change::Update("work")]);
        let hierarchy: Vec<_> = page.next.folders().collect();
        assert!(hierarchy.contains(&renamed.folder));
        let encoded = request(Command::FolderSync)
            .validate(FIRST, &hierarchy)
            .and_then(|validated| {
                validated.encode_success(page.next.sync_key(), Success::Changes(&page.changes))
            });
        assert!(encoded.is_ok());
        Ok(())
    }

    #[test]
    fn reverse_requires_fresh_state_and_valid_mutable_targets() -> Result<(), Denial> {
        let old = initial()?;
        let delete = request(Command::FolderDelete { server_id: "work" });
        let live = Live {
            jmap_state: 1,
            ..CURRENT
        };
        assert_eq!(to_jmap(live, &old, delete), Err(Denial::InvalidCursor));
        let stale = Request {
            sync_key: SyncKey(0),
            ..delete
        };
        assert_eq!(to_jmap(CURRENT, &old, stale), Err(Denial::InvalidCursor));
        for command in [
            Command::FolderSync,
            Command::FolderDelete { server_id: "inbox" },
            Command::FolderDelete {
                server_id: "foreign",
            },
            Command::FolderUpdate {
                server_id: "work",
                parent_id: "work",
                display_name: "Cycle",
            },
            Command::FolderCreate {
                parent_id: "foreign",
                display_name: "New",
                folder_type: 12,
            },
            Command::FolderCreate {
                parent_id: "0",
                display_name: "New",
                folder_type: 13,
            },
        ] {
            assert_eq!(
                to_jmap(CURRENT, &old, request(command)),
                Err(Denial::InvalidCommand)
            );
        }
        Ok(())
    }
}
