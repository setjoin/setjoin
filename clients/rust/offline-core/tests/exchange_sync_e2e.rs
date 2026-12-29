//! Exercise the managed mail store and the host's in-memory edit queue together.

use guard_core::GuardCore;
use offline_core::a01::{A01AccessState, A01OwnerRecord, A01Session};
use offline_core::exchange_sync_watermark::{
    Change, Collection, Conflict, Error, Resolution, Scope, Store, Stream, Version, Watermark,
};
use offline_core::offline_edit::{
    Access, Decision, EditQueue, QueueError, Scope as EditScope, Snapshot,
};
use offline_core::OfflineCore;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tempfile::TempDir;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const NOW: i64 = 1_700_000_000_000;

fn open(dir: &TempDir, key: [u8; 32]) -> Test<Arc<OfflineCore>> {
    let guard = GuardCore::new_with_key(":memory:".into(), key)?;
    let core = OfflineCore::for_shell(guard);
    let path = dir.path().join("mail.db");
    core.open_store(
        "mail".into(),
        path.to_str().ok_or("invalid fixture path")?.into(),
        "standard".into(),
    )?;
    Ok(core)
}

fn session(core: &Arc<OfflineCore>, account: &str) -> Test<A01Session> {
    let owner = core.a01_register_owner(&A01OwnerRecord::new(
        "https://mail.example.test",
        1,
        account,
        "fixture@example.test",
        NOW,
        NOW,
    ))?;
    core.a01_set_offline_license(&owner, account, NOW + 1000, false, NOW)?;
    let mut session = A01Session::open(core.clone(), owner, account);
    assert_eq!(session.unlock(NOW)?, A01AccessState::Allowed);
    Ok(session)
}

fn inbox() -> Scope {
    eas_scope(Collection::Items("inbox".into()))
}

fn eas_scope(collection: Collection) -> Scope {
    Scope {
        tenant_id: 1,
        mailbox_id: 2,
        grant_generation: 3,
        stream: Stream::Eas {
            device_id: "device-1".into(),
            enrollment: 1,
            collection,
        },
    }
}

#[test]
fn eas_rejects_replay_clock_rollback_and_key_overflow_across_reopen() -> Test {
    use Watermark::EasSyncKey;

    let dir = tempfile::tempdir()?;
    let key = rand::random();
    {
        let core = open(&dir, key)?;
        let account = session(&core, "11")?;
        let store = Store::new(&account, inbox())?;
        let first = store.initialize(EasSyncKey(7), NOW)?;
        let current = store.apply(&first, Change::Advance(EasSyncKey(8)), NOW + 1)?;
        assert!(matches!(
            store.apply(&first, Change::Advance(EasSyncKey(9)), NOW + 2),
            Err(Error::StaleSnapshot)
        ));
        for (next, time) in [(7, NOW + 2), (8, NOW + 2), (9, NOW)] {
            assert!(matches!(
                store.apply(&current, Change::Advance(EasSyncKey(next)), time),
                Err(Error::NonMonotonic)
            ));
        }
        let saved = store.load(NOW + 2)?;
        assert_eq!(saved.watermark(), &EasSyncKey(8));
        assert_eq!(saved.updated_at_ms(), NOW + 1);

        let max: Watermark = serde_json::from_str(r#"{"EasSyncKey":18446744073709551615}"#)?;
        let last = store.apply(&current, Change::Advance(max), NOW + 2)?;
        assert!(
            serde_json::from_str::<Watermark>(r#"{"EasSyncKey":18446744073709551616}"#)
                .unwrap_err()
                .is_data()
        );
        assert!(matches!(
            store.apply(&last, Change::Advance(EasSyncKey(0)), NOW + 3),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            store.apply(&last, Change::Advance(EasSyncKey(1)), NOW + 3),
            Err(Error::NonMonotonic)
        ));
    }
    let core = open(&dir, key)?;
    let account = session(&core, "11")?;
    let saved = Store::new(&account, inbox())?.load(NOW + 3)?;
    assert_eq!(saved.watermark(), &EasSyncKey(u64::MAX));
    assert_eq!(saved.updated_at_ms(), NOW + 2);
    Ok(())
}

#[test]
fn eas_reopens_each_collection_at_its_last_delivered_page() -> Test {
    use Watermark::EasSyncKey;

    // Match the enrollment-one WBXML trace in http-adapters' offline_replay.
    // The server issued the contact Add before the archive conflict page,
    // but the client received those replies in reverse order after restart.
    let dir = tempfile::tempdir()?;
    let key = rand::random();
    let base = 1_u64 << 32;
    let folders = eas_scope(Collection::Hierarchy);
    let people = eas_scope(Collection::Items("people".into()));
    let archive = eas_scope(Collection::Items("archive".into()));
    {
        let core = open(&dir, key)?;
        let account = session(&core, "11")?;
        for (stream, step) in [(&folders, 1), (&people, 2), (&archive, 3)] {
            Store::new(&account, stream.clone())?.initialize(EasSyncKey(base + step), NOW)?;
        }
    }
    {
        let core = open(&dir, key)?;
        let account = session(&core, "11")?;
        for (stream, previous, delivered) in [(&archive, 3, 5), (&people, 2, 4)] {
            let store = Store::new(&account, stream.clone())?;
            let saved = store.load(NOW + 1)?;
            assert_eq!(saved.watermark(), &EasSyncKey(base + previous));
            let page = || Change::Advance(EasSyncKey(base + delivered));
            let current = store.apply(&saved, page(), NOW + 1)?;
            assert!(matches!(
                store.apply(&current, page(), NOW + 2),
                Err(Error::NonMonotonic)
            ));
        }
    }
    {
        let core = open(&dir, key)?;
        let account = session(&core, "11")?;
        for (stream, previous, next) in [(&people, 4, 6), (&archive, 5, 7)] {
            let store = Store::new(&account, stream.clone())?;
            let saved = store.load(NOW + 3)?;
            assert_eq!(saved.watermark(), &EasSyncKey(base + previous));
            assert_eq!(saved.updated_at_ms(), NOW + 1);
            store.apply(&saved, Change::Advance(EasSyncKey(base + next)), NOW + 3)?;
        }
    }
    let core = open(&dir, key)?;
    let account = session(&core, "11")?;
    let expected = [
        (folders, 1, NOW),
        (people, 6, NOW + 3),
        (archive, 7, NOW + 3),
    ];
    for (stream, step, time) in expected {
        let final_page = Store::new(&account, stream)?.load(NOW + 4)?;
        assert_eq!(final_page.watermark(), &EasSyncKey(base + step));
        assert_eq!(final_page.updated_at_ms(), time);
    }
    Ok(())
}

#[test]
fn identical_checkpoints_cannot_be_replayed_across_tenants_mailboxes_or_accounts() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir, rand::random())?;
    let account = session(&core, "11")?;
    let store = Store::new(&account, inbox())?;
    let first = store.initialize(Watermark::EasSyncKey(7), NOW)?;
    let advance = || Change::Advance(Watermark::EasSyncKey(8));
    for scope in [
        Scope {
            tenant_id: 9,
            ..inbox()
        },
        Scope {
            mailbox_id: 9,
            ..inbox()
        },
        Scope {
            grant_generation: 9,
            ..inbox()
        },
    ] {
        let other = Store::new(&account, scope)?;
        assert!(matches!(other.load(NOW), Err(Error::ResetRequired)));
        other.initialize(Watermark::EasSyncKey(7), NOW)?;
        assert!(matches!(
            other.apply(&first, advance(), NOW + 1),
            Err(Error::StaleSnapshot)
        ));
        assert_eq!(other.load(NOW + 1)?.watermark(), &Watermark::EasSyncKey(7));
    }

    let replacement = session(&core, "22")?;
    assert!(matches!(
        store.apply(&first, advance(), NOW + 1),
        Err(Error::Access(A01AccessState::Locked))
    ));
    let other = Store::new(&replacement, inbox())?;
    assert!(matches!(other.load(NOW), Err(Error::ResetRequired)));
    let own = other.initialize(Watermark::EasSyncKey(7), NOW)?;
    assert!(matches!(
        other.apply(&first, advance(), NOW + 1),
        Err(Error::StaleSnapshot)
    ));
    other.apply(&own, advance(), NOW + 1)?;
    assert_eq!(other.load(NOW + 1)?.watermark(), &Watermark::EasSyncKey(8));
    let original = session(&core, "11")?;
    let saved = Store::new(&original, inbox())?.load(NOW + 1)?;
    assert_eq!(saved.watermark(), &Watermark::EasSyncKey(7));
    Ok(())
}

#[test]
fn ics3_server_receipts_advance_only_the_reviewed_stream_across_restart() -> Test {
    // Pin the two SyncState::checkpoint vectors from http-wire's
    // trusted_restart_preserves_sparse_floor_before_checking_echoes.
    // Two replicas, a CN hole on A and a confirmed deletion of A:4.
    // Revision 10 clears B:1's read flag without changing any content.
    let floor = Watermark::MapiIcs(hex::decode(concat!(
        "49435333010000000000000007000000000000002a00000000000000",
        "4900010101010101010101010101010101015200000000000100000000000252",
        "0000000000050000000000050002020202020202020202020202020202520000",
        "0000000200000000000300",
        "3c00010101010101010101010101010101015200000000000100000000000200",
        "020202020202020202020202020202025200000000000100000000000100",
        "1e00010101010101010101010101010101015200000000000300000000000400",
        "1e00020202020202020202020202020202025200000000000100000000000100",
        "1e00010101010101010101010101010101015200000000000400000000000400",
        "0900000000000000",
        "3522ff95"
    ))?);
    let next = Watermark::MapiIcs(hex::decode(concat!(
        "49435333010000000000000007000000000000002a00000000000000",
        "4900010101010101010101010101010101015200000000000100000000000252",
        "0000000000050000000000050002020202020202020202020202020202520000",
        "0000000200000000000300",
        "3c00010101010101010101010101010101015200000000000100000000000200",
        "020202020202020202020202020202025200000000000100000000000100",
        "1e00010101010101010101010101010101015200000000000300000000000400",
        "0000",
        "1e00010101010101010101010101010101015200000000000400000000000400",
        "0a00000000000000",
        "20e47849"
    ))?);
    let scope = Scope {
        mailbox_id: 7,
        stream: Stream::MapiIcs {
            folder_id: 42,
            configuration_id: 5,
        },
        ..inbox()
    };
    let dir = tempfile::tempdir()?;
    let key = rand::random();
    {
        let core = open(&dir, key)?;
        let account = session(&core, "11")?;
        let store = Store::new(&account, scope.clone())?;
        let reviewed = store.initialize(floor.clone(), NOW)?;
        let advance = || Change::Advance(next.clone());
        for other_scope in [
            Scope {
                grant_generation: 4,
                ..scope.clone()
            },
            Scope {
                stream: Stream::MapiIcs {
                    folder_id: 42,
                    configuration_id: 6,
                },
                ..scope.clone()
            },
        ] {
            let other = Store::new(&account, other_scope)?;
            other.initialize(floor.clone(), NOW)?;
            assert!(matches!(
                other.apply(&reviewed, advance(), NOW + 1),
                Err(Error::StaleSnapshot)
            ));
            assert_eq!(other.load(NOW + 1)?.watermark(), &floor);
        }
        let saved = store.apply(&reviewed, advance(), NOW + 1)?;
        assert!(matches!(
            store.apply(&reviewed, advance(), NOW + 2),
            Err(Error::StaleSnapshot)
        ));
        let replacement = session(&core, "22")?;
        assert!(matches!(
            store.apply(&saved, advance(), NOW + 2),
            Err(Error::Access(A01AccessState::Locked))
        ));
        let other = Store::new(&replacement, scope.clone())?;
        assert!(matches!(other.load(NOW + 2), Err(Error::ResetRequired)));
        other.initialize(floor.clone(), NOW)?;
        assert!(matches!(
            other.apply(&reviewed, advance(), NOW + 2),
            Err(Error::StaleSnapshot)
        ));
        assert_eq!(other.load(NOW + 2)?.watermark(), &floor);
    }
    let core = open(&dir, key)?;
    let account = session(&core, "11")?;
    let store = Store::new(&account, scope)?;
    let saved = store.load(NOW + 3)?;
    assert_eq!(saved.watermark(), &next);
    for stale in [floor, next.clone()] {
        assert!(matches!(
            store.apply(&saved, Change::Advance(stale), NOW + 3),
            Err(Error::NonMonotonic)
        ));
    }
    let unchanged = store.load(NOW + 3)?;
    assert_eq!(unchanged.watermark(), &next);
    assert_eq!(unchanged.updated_at_ms(), NOW + 1);
    Ok(())
}

fn assert_edit_isolation(queue: &mut EditQueue, remote: Snapshot) {
    let owner = remote.scope;
    for foreign in [
        EditScope {
            tenant_id: 9,
            ..owner
        },
        EditScope {
            owner_id: 22,
            ..owner
        },
        EditScope {
            generation: 4,
            ..owner
        },
    ] {
        assert_eq!(
            queue.entries(Access::Granted(foreign)).unwrap_err(),
            QueueError::WrongScope
        );
        let wrong_head = Snapshot {
            scope: foreign,
            ..remote
        };
        assert_eq!(
            queue.acknowledge_preserved(Access::Granted(owner), 1, wrong_head),
            Err(QueueError::WrongScope)
        );
    }
}

#[test]
fn advancing_ics_preserves_the_reviewed_edit_while_an_unrelated_edit_completes() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir, rand::random())?;
    let account = session(&core, "11")?;
    let scope = Scope {
        stream: Stream::MapiIcs {
            folder_id: 4,
            configuration_id: 5,
        },
        ..inbox()
    };
    let store = Store::new(&account, scope)?;
    // ICS2 receipts for tenant 1, mailbox 2, folder 4. Both messages stay
    // live on replica 03..03 while the seen range grows from 1 to 1..=2.
    let initial = Watermark::MapiIcs(hex::decode(concat!(
        "49435332010000000000000002000000000000000400000000000000",
        "1e00030303030303030303030303030303035200000000000100000000000100",
        "1e00030303030303030303030303030303035200000000000100000000000200",
        "0000316966be"
    ))?);
    let next = Watermark::MapiIcs(hex::decode(concat!(
        "49435332010000000000000002000000000000000400000000000000",
        "1e00030303030303030303030303030303035200000000000100000000000200",
        "1e00030303030303030303030303030303035200000000000100000000000200",
        "0000cf1286da"
    ))?);
    let first = store.initialize(initial.clone(), NOW)?;
    let owner = EditScope {
        tenant_id: 1,
        owner_id: 11,
        generation: 3,
    };
    let access = Access::Granted(owner);
    let mut queue = EditQueue::new(access)?;
    let base = Snapshot {
        scope: owner,
        object_id: 1,
        sha256: [1; 32],
    };
    let remote = Snapshot {
        sha256: [2; 32],
        ..base
    };
    let other = Snapshot {
        object_id: 2,
        ..base
    };
    queue.enqueue(access, 1, base, b"local copy")?;
    queue.enqueue(access, 2, other, b"independent edit")?;
    assert!(matches!(
        queue.reconcile(access, 1, remote)?,
        Decision::Conflict
    ));
    assert_edit_isolation(&mut queue, remote);
    let edit = &queue.entries(access)?[0];
    assert_eq!(edit.base, base);
    assert_eq!(edit.conflicting_sha256, Some(remote.sha256));
    let preserved = edit.payload().to_vec();
    assert_eq!(preserved.as_slice(), b"local copy");

    // The host uses the pinned digests as version IDs in the OST queue.
    let conflict = Conflict {
        replica: [3; 16],
        counter: u64::try_from(edit.base.object_id)?,
        base: hex::encode(edit.base.sha256),
        local: Version::Present(hex::encode(edit.local_sha256)),
        server: Version::Present(hex::encode(remote.sha256)),
    };
    let overflow = Conflict {
        counter: 1 << 48,
        ..conflict.clone()
    };
    assert!(matches!(
        store.apply(&first, Change::Enqueue(overflow), NOW + 1),
        Err(Error::InvalidInput)
    ));
    let queued = store.apply(&first, Change::Enqueue(conflict.clone()), NOW + 1)?;
    let advanced = store.apply(&queued, Change::Advance(next.clone()), NOW + 2)?;
    assert!(matches!(
        store.apply(&advanced, Change::Advance(initial), NOW + 3),
        Err(Error::NonMonotonic)
    ));
    let saved = store.load(NOW + 3)?;
    assert_eq!(saved.watermark(), &next);
    assert_eq!(saved.updated_at_ms(), NOW + 2);
    assert_eq!(saved.pending().len(), 1);
    assert_eq!(saved.pending()[0].conflict, conflict);
    assert_eq!(saved.pending()[0].resolution, None);

    let applied = Snapshot {
        sha256: Sha256::digest(b"independent edit").into(),
        ..other
    };
    assert!(matches!(
        queue.reconcile(access, 2, applied)?,
        Decision::AlreadyApplied
    ));
    assert!(matches!(
        queue.reconcile(access, 1, base)?,
        Decision::Conflict
    ));
    let [remaining] = queue.entries(access)? else {
        return Err("expected only the conflicting edit".into());
    };
    assert_eq!(remaining.payload(), preserved.as_slice());
    assert_eq!(remaining.conflicting_sha256, Some(remote.sha256));
    assert_eq!(
        saved.pending()[0].conflict.local,
        Version::Present(hex::encode(Sha256::digest(&preserved)))
    );
    assert_eq!(
        queue.acknowledge_preserved(access, 1, base),
        Err(QueueError::NotReviewed)
    );
    let resolved = store.apply(&saved, Change::Resolve(Resolution::KeepBoth), NOW + 3)?;
    assert_eq!(resolved.pending()[0].resolution, Some(Resolution::KeepBoth));
    queue.acknowledge_preserved(access, 1, remote)?;
    assert!(queue.entries(access)?.is_empty());
    store.apply(&resolved, Change::Acknowledge, NOW + 4)?;
    let done = store.load(NOW + 4)?;
    assert!(done.pending().is_empty());
    assert_eq!(done.watermark(), &next);
    Ok(())
}
