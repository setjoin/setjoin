use super::*;
use crate::{a01::A01OwnerRecord, OfflineCore};
use guard_core::GuardCore;
use std::sync::Arc;
use tempfile::TempDir;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const NOW: i64 = 1_700_000_000_000;

fn open(dir: &TempDir) -> Test<Arc<OfflineCore>> {
    let guard = GuardCore::new_with_key(":memory:".into(), [7; 32])?;
    let core = OfflineCore::for_shell(guard);
    let path = dir.path().join("mail.db");
    core.open_store(
        "mail".into(),
        path.to_str().ok_or("invalid fixture path")?.into(),
        "standard".into(),
    )?;
    Ok(core)
}

fn session(core: &Arc<OfflineCore>, account: &str) -> Test<(String, A01Session)> {
    let owner = core.a01_register_owner(&A01OwnerRecord::new(
        "https://mail.example.test",
        1,
        account,
        "fixture@example.test",
        NOW,
        NOW,
    ))?;
    core.a01_set_offline_license(&owner, account, NOW + 1000, false, NOW)?;
    let mut session = A01Session::open(core.clone(), &owner, account);
    assert_eq!(session.unlock(NOW)?, A01AccessState::Allowed);
    Ok((owner, session))
}

fn mapi() -> Scope {
    Scope {
        tenant_id: 1,
        mailbox_id: 2,
        grant_generation: 3,
        stream: Stream::MapiIcs {
            folder_id: 4,
            configuration_id: 5,
        },
    }
}

fn eas(collection: Collection) -> Scope {
    Scope {
        stream: Stream::Eas {
            device_id: "device-1".into(),
            enrollment: 1,
            collection,
        },
        ..mapi()
    }
}

fn checkpoint(changes: &[(u64, u64)], live: &[(u64, u64)], retired: &[(u64, u64)]) -> Vec<u8> {
    receipt(b"ICS2", &[changes, live, retired], &[])
}

fn ics3(
    changes: &[(u64, u64)],
    live: &[(u64, u64)],
    retired: &[(u64, u64)],
    read: &[(u64, u64)],
    deleted: &[(u64, u64)],
    revision: i64,
) -> Vec<u8> {
    receipt(
        b"ICS3",
        &[changes, live, retired, read, deleted],
        &revision.to_le_bytes(),
    )
}

fn header(version: &[u8; 4]) -> Vec<u8> {
    let mut bytes = version.to_vec();
    for id in [1_u64, 2, 4] {
        bytes.extend(id.to_le_bytes());
    }
    bytes
}

fn receipt(version: &[u8; 4], sets: &[&[(u64, u64)]], trailer: &[u8]) -> Vec<u8> {
    let mut bytes = header(version);
    for &ranges in sets {
        let mut set = Vec::new();
        if !ranges.is_empty() {
            group(&mut set, [3; 16], ranges);
        }
        bytes.extend(
            u16::try_from(set.len())
                .expect("small fixture")
                .to_le_bytes(),
        );
        bytes.extend(set);
    }
    bytes.extend(trailer);
    bytes.extend(ics::crc32(&bytes).to_le_bytes());
    bytes
}

fn group(set: &mut Vec<u8>, replica: [u8; 16], ranges: &[(u64, u64)]) {
    set.extend(replica);
    for (first, last) in ranges {
        set.push(0x52);
        set.extend_from_slice(&first.to_be_bytes()[2..]);
        set.extend_from_slice(&last.to_be_bytes()[2..]);
    }
    set.push(0);
}

fn reseal(receipt: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut bytes = receipt[..receipt.len() - 4].to_vec();
    edit(&mut bytes);
    bytes.extend(ics::crc32(&bytes).to_le_bytes());
    bytes
}

fn baseline() -> Watermark {
    Watermark::MapiIcs(checkpoint(&[(1, 1)], &[(1, 200)], &[]))
}

fn conflict(counter: u64) -> Conflict {
    Conflict {
        replica: [3; 16],
        counter,
        base: "v1".into(),
        local: Version::Present("local-v2".into()),
        server: Version::Present("remote-v2".into()),
    }
}

#[test]
fn durable_fifo_and_resolution_survive_reopen() -> Test {
    let dir = tempfile::tempdir()?;
    {
        let core = open(&dir)?;
        let (_, session) = session(&core, "11")?;
        let store = Store::new(&session, mapi())?;
        assert!(matches!(store.load(NOW), Err(Error::ResetRequired)));
        let first = store.initialize(baseline(), NOW)?;
        let queued = store.apply(&first, Change::Enqueue(conflict(1)), NOW)?;
        assert!(matches!(
            store.apply(&first, Change::Enqueue(conflict(2)), NOW),
            Err(Error::StaleSnapshot)
        ));
        assert!(matches!(
            store.apply(&queued, Change::Enqueue(conflict(1)), NOW),
            Err(Error::DuplicateConflict)
        ));
        assert!(matches!(
            store.apply(&queued, Change::Acknowledge, NOW),
            Err(Error::InvalidResolution)
        ));
        let both = store.apply(&queued, Change::Enqueue(conflict(2)), NOW)?;
        let decided = store.apply(&both, Change::Resolve(Resolution::KeepBoth), NOW + 1)?;
        assert!(matches!(
            store.apply(&decided, Change::Resolve(Resolution::KeepServer), NOW + 1),
            Err(Error::InvalidResolution)
        ));
        Store::new(&session, eas(Collection::Hierarchy))?
            .initialize(Watermark::EasSyncKey(u64::MAX), NOW)?;
    }
    let core = open(&dir)?;
    let (_, session) = session(&core, "11")?;
    let store = Store::new(&session, mapi())?;
    let loaded = store.load(NOW + 2)?;
    assert_eq!(loaded.watermark(), &baseline());
    assert_eq!(loaded.updated_at_ms(), NOW + 1);
    assert_eq!(loaded.pending().len(), 2);
    assert_eq!(loaded.pending()[0].conflict, conflict(1));
    assert_eq!(loaded.pending()[0].resolution, Some(Resolution::KeepBoth));
    let remaining = store.apply(&loaded, Change::Acknowledge, NOW + 2)?;
    assert_eq!(remaining.pending().len(), 1);
    assert_eq!(remaining.pending()[0].conflict, conflict(2));
    assert_eq!(remaining.pending()[0].resolution, None);
    assert!(matches!(
        store.apply(&loaded, Change::Acknowledge, NOW + 2),
        Err(Error::StaleSnapshot)
    ));
    assert_eq!(
        Store::new(&session, eas(Collection::Hierarchy))?
            .load(NOW + 2)?
            .watermark(),
        &Watermark::EasSyncKey(u64::MAX)
    );
    Ok(())
}

#[test]
fn eas_scopes_fence_replays_and_cross_stream_snapshots() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (_, session) = session(&core, "11")?;
    let scope = eas(Collection::Hierarchy);
    let store = Store::new(&session, scope.clone())?;
    let first = store.initialize(Watermark::EasSyncKey(7), NOW)?;
    for other in [
        Scope {
            tenant_id: 9,
            ..scope.clone()
        },
        Scope {
            mailbox_id: 9,
            ..scope.clone()
        },
        Scope {
            grant_generation: 9,
            ..scope.clone()
        },
        eas(Collection::Items("Hierarchy".into())),
        Scope {
            stream: Stream::Eas {
                device_id: "device-1".into(),
                enrollment: 2,
                collection: Collection::Hierarchy,
            },
            ..scope.clone()
        },
        Scope {
            stream: Stream::Eas {
                device_id: "device-2".into(),
                enrollment: 1,
                collection: Collection::Hierarchy,
            },
            ..scope.clone()
        },
    ] {
        let other = Store::new(&session, other)?;
        assert!(matches!(other.load(NOW), Err(Error::ResetRequired)));
        other.initialize(Watermark::EasSyncKey(7), NOW)?;
        assert!(matches!(
            other.apply(&first, Change::Advance(Watermark::EasSyncKey(9)), NOW),
            Err(Error::StaleSnapshot)
        ));
    }
    assert!(matches!(
        store.initialize(Watermark::EasSyncKey(8), NOW),
        Err(Error::StaleSnapshot)
    ));
    for key in [6, 7] {
        assert!(matches!(
            store.apply(&first, Change::Advance(Watermark::EasSyncKey(key)), NOW),
            Err(Error::NonMonotonic)
        ));
    }
    for change in [
        Change::Advance(baseline()),
        Change::Advance(Watermark::EasSyncKey(0)),
        Change::Enqueue(conflict(1)),
    ] {
        assert!(matches!(
            store.apply(&first, change, NOW),
            Err(Error::InvalidInput)
        ));
    }
    let advance = || Change::Advance(Watermark::EasSyncKey(u64::MAX));
    assert!(matches!(
        store.apply(&first, advance(), NOW - 1),
        Err(Error::NonMonotonic)
    ));
    let last = store.apply(&first, advance(), NOW)?;
    assert!(matches!(
        store.apply(&last, advance(), NOW),
        Err(Error::NonMonotonic)
    ));
    assert_eq!(
        store.load(NOW)?.watermark(),
        &Watermark::EasSyncKey(u64::MAX)
    );
    Ok(())
}

#[test]
fn ics_requires_full_change_coverage_and_preserves_retirement_history() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (_, session) = session(&core, "11")?;
    let store = Store::new(&session, mapi())?;
    let initial = Watermark::MapiIcs(checkpoint(&[(1, 1), (3, 3)], &[(1, 3)], &[]));
    let floor = store.initialize(initial.clone(), NOW)?;
    for next in [
        initial,
        Watermark::MapiIcs(checkpoint(&[(2, 4)], &[(1, 3)], &[])),
        Watermark::MapiIcs(checkpoint(&[(1, 4)], &[(1, 2)], &[])),
        Watermark::MapiIcs(checkpoint(&[(1, 4)], &[(1, 3)], &[(4, 4)])),
    ] {
        assert!(matches!(
            store.apply(&floor, Change::Advance(next), NOW),
            Err(Error::NonMonotonic)
        ));
    }
    // Filling a CN hole advances even though the maximum stays at three.
    let next = Watermark::MapiIcs(checkpoint(&[(1, 3)], &[(1, 1), (3, 3)], &[(2, 2)]));
    let saved = store.apply(&floor, Change::Advance(next), NOW)?;
    let lost = Watermark::MapiIcs(checkpoint(&[(1, 4)], &[(1, 1), (3, 3)], &[]));
    assert!(matches!(
        store.apply(&saved, Change::Advance(lost), NOW),
        Err(Error::NonMonotonic)
    ));
    let restored = Watermark::MapiIcs(checkpoint(&[(1, 4)], &[(1, 3)], &[]));
    store.apply(&saved, Change::Advance(restored.clone()), NOW)?;
    assert_eq!(store.load(NOW)?.watermark(), &restored);
    Ok(())
}

#[test]
fn ics3_deletion_evidence_survives_until_the_message_returns_to_ics2() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (_, account) = session(&core, "11")?;
    let store = Store::new(&account, mapi())?;
    let start = Watermark::MapiIcs(checkpoint(&[(1, 1)], &[(1, 3)], &[]));
    let floor = store.initialize(start, NOW)?;
    // ID 2 moved out of the folder. Only ID 3 was confirmed deleted.
    let deleted = Watermark::MapiIcs(ics3(&[(1, 2)], &[(1, 1)], &[(2, 3)], &[], &[(3, 3)], 0));
    let saved = store.apply(&floor, Change::Advance(deleted.clone()), NOW + 1)?;
    for next in [
        checkpoint(&[(1, 3)], &[(1, 1)], &[(2, 3)]),
        ics3(&[(1, 3)], &[(1, 1)], &[(2, 3)], &[], &[(2, 3)], 0),
        ics3(&[(1, 2)], &[(1, 1)], &[(2, 3)], &[], &[(3, 3)], 0),
    ] {
        assert!(matches!(
            store.apply(&saved, Change::Advance(Watermark::MapiIcs(next)), NOW + 2),
            Err(Error::NonMonotonic)
        ));
    }
    assert_eq!(store.load(NOW + 2)?.watermark(), &deleted);
    let returned = Watermark::MapiIcs(checkpoint(&[(1, 3)], &[(1, 1), (3, 3)], &[(2, 2)]));
    store.apply(&saved, Change::Advance(returned.clone()), NOW + 2)?;
    assert_eq!(store.load(NOW + 2)?.watermark(), &returned);
    Ok(())
}

#[test]
fn ics3_rejected_successors_preserve_the_exact_record_after_reopen() -> Test {
    use crate::a01::{A01BodyRecord, A01CacheState, A01MailboxRecord, A01MessageRecord};

    let dir = tempfile::tempdir()?;
    let cn = &[(1, 2), (4, 4)];
    let live = &[(1, 3)];
    let retired = &[(4, 5)];
    let deleted = &[(5, 5)];
    let first = ics3(cn, live, retired, &[(1, 1)], deleted, 8);
    let next = ics3(cn, live, retired, &[(2, 2)], deleted, 9);
    let (saved, cached) = {
        let core = open(&dir)?;
        let (owner, account) = session(&core, "11")?;
        core.a01_put_mailbox(&A01MailboxRecord::new(&owner, "11", "4", "inbox"))?;
        let mut message = A01MessageRecord::new(
            &owner,
            "11",
            "2",
            "Cached",
            A01CacheState::MetadataOnly,
            NOW,
        );
        message.tag_ids.push("4".into());
        message.synced_at = NOW - 1;
        core.a01_upsert_message(&message)?;
        let mut body = A01BodyRecord::new(&owner, "11", "2", "Original text");
        body.downloaded_at = NOW;
        core.a01_store_body(&body)?;
        let cached = account.get_body("2", NOW)?;
        assert_eq!(
            cached.body.as_ref().map(|b| b.text_body.as_str()),
            Some("Original text")
        );
        let store = Store::new(&account, mapi())?;
        let floor = store.initialize(Watermark::MapiIcs(first.clone()), NOW)?;
        let queued = store.apply(&floor, Change::Enqueue(conflict(2)), NOW + 1)?;
        for stale in [
            first,
            // A read revision cannot cover a CN hole, a move or new deletion evidence.
            ics3(&[(1, 1), (4, 5)], live, retired, &[], deleted, 9),
            ics3(cn, &[(1, 2)], &[(3, 5)], &[], deleted, 9),
            ics3(cn, live, retired, &[], retired, 9),
            // Filling the CN hole cannot mask read rollback or retained flag changes.
            ics3(&[(1, 4)], live, retired, &[(1, 1)], deleted, 7),
            ics3(&[(1, 4)], live, retired, &[], deleted, 8),
            ics3(&[(1, 4)], live, retired, &[(1, 2)], deleted, 8),
            checkpoint(&[(1, 4)], &[(1, 5)], &[]),
        ] {
            assert!(matches!(
                store.apply(&queued, Change::Advance(Watermark::MapiIcs(stale)), NOW + 2),
                Err(Error::NonMonotonic)
            ));
        }
        for bad in [
            reseal(&next, |b| b[4] ^= 8),
            reseal(&next, |b| b[12] ^= 8),
            reseal(&next, |b| b[20] ^= 8),
            reseal(&next, |b| b.push(0)),
            ics3(cn, live, retired, retired, deleted, 9),
            ics3(cn, live, retired, &[], live, 9),
        ] {
            assert!(matches!(
                store.apply(&queued, Change::Advance(Watermark::MapiIcs(bad)), NOW + 2),
                Err(Error::ResetRequired)
            ));
        }
        let huge = ics3(&[(1, 300)], live, retired, &[], deleted, 9);
        assert!(matches!(
            store.apply(&queued, Change::Advance(Watermark::MapiIcs(huge)), NOW + 2),
            Err(Error::Overflow)
        ));
        assert_eq!(store.load(NOW + 2)?.digest, queued.digest);
        assert_eq!(account.get_body("2", NOW + 2)?, cached);
        (queued, cached)
    };
    let core = open(&dir)?;
    let (_, account) = session(&core, "11")?;
    let store = Store::new(&account, mapi())?;
    let reopened = store.load(NOW + 3)?;
    assert_eq!(reopened.digest, saved.digest);
    assert_eq!(reopened.pending(), saved.pending());
    assert_eq!(reopened.watermark(), saved.watermark());
    assert_eq!(account.get_body("2", NOW + 3)?, cached);
    let advanced = store.apply(
        &reopened,
        Change::Advance(Watermark::MapiIcs(next)),
        NOW + 3,
    )?;
    // A read flag can arrive with a new ID or disappear with a removal at
    // the same read revision. Here the missing CN is filled at the same time.
    let mixed = ics3(
        &[(1, 4)],
        &[(1, 1), (3, 3), (6, 6)],
        &[(2, 2), (4, 5)],
        &[(6, 6)],
        &[(2, 2), (5, 5)],
        9,
    );
    let current = store.apply(
        &advanced,
        Change::Advance(Watermark::MapiIcs(mixed)),
        NOW + 4,
    )?;
    assert_eq!(current.pending(), saved.pending());
    Ok(())
}

#[test]
fn invalid_ics_envelopes_and_ambiguous_sets_require_reset() {
    assert_eq!(ics::crc32(b"123456789"), 0xcbf4_3926);
    let valid = checkpoint(&[(1, 3)], &[], &[]);
    for end in 0..valid.len() {
        assert!(matches!(
            ics::decode(&valid[..end], 1, 2, 4),
            Err(Error::ResetRequired)
        ));
    }
    assert!(matches!(
        ics::decode(&valid, 1, 2, 5),
        Err(Error::ResetRequired)
    ));
    let mut damaged = valid;
    damaged[30] ^= 1;
    let many: Vec<_> = (1..=513).map(|n| (2 * n, 2 * n)).collect();
    for bytes in [
        damaged,
        vec![0; 32769],
        checkpoint(&[(0, 1)], &[], &[]),
        checkpoint(&[(3, 2)], &[], &[]),
        checkpoint(&[(1, 2), (2, 4)], &[], &[]),
        checkpoint(&[(1, 2), (3, 4)], &[], &[]),
        checkpoint(&many, &[], &[]),
        checkpoint(&[], &[(1, 1_048_577)], &[]),
        checkpoint(&[], &[(1, 2)], &[(2, 2)]),
    ] {
        assert!(matches!(
            ics::decode(&bytes, 1, 2, 4),
            Err(Error::ResetRequired)
        ));
    }
}

#[test]
fn ics3_extensions_must_be_canonical_even_with_a_valid_checksum() {
    let live = &[(1, 1), (3, 3)];
    let retired = &[(2, 2), (4, 4)];
    let valid = ics3(&[], live, retired, live, retired, i64::MAX);
    assert!(ics::decode(&valid, 1, 2, 4).is_ok());
    for end in 0..valid.len() - 4 {
        let short = reseal(&valid, |b| b.truncate(end));
        assert!(matches!(
            ics::decode(&short, 1, 2, 4),
            Err(Error::ResetRequired)
        ));
    }
    let mut damaged = valid.clone();
    let last_revision_byte = damaged.len() - 5;
    damaged[last_revision_byte] ^= 1;
    for bytes in [
        damaged,
        reseal(&valid, |b| b[3] = b'4'),
        reseal(&valid, |b| b[3] = b'2'),
        reseal(&valid, |b| b.extend([0, 0])),
        ics3(&[], live, retired, &[], &[], 0),
        ics3(&[], live, retired, live, retired, 0),
        ics3(&[], live, retired, &[], retired, -1),
        ics3(&[], live, retired, &[(1, 3)], &[], 1),
        ics3(&[], live, retired, &[], &[(2, 4)], 1),
        ics3(&[], &[(1, 3)], &[], &[(1, 1), (2, 2)], &[], 1),
        ics3(&[], &[], &[(1, 3)], &[], &[(2, 3), (1, 1)], 0),
    ] {
        assert!(matches!(
            ics::decode(&bytes, 1, 2, 4),
            Err(Error::ResetRequired)
        ));
    }
}

#[test]
fn ics3_sparse_ranges_and_message_totals_stay_bounded() -> Test {
    let max_cn = 0xffff_ffff_ffff;
    let sparse: Vec<_> = (1..=513).map(|n| (2 * n, 2 * n)).collect();
    let full = &[(1, 1_048_576)];
    let decode = |bytes: Vec<u8>| ics::decode(&bytes, 1, 2, 4);
    let floor = decode(ics3(&[(1, max_cn)], full, &[], &sparse[..512], &[], 1))?;
    for invalid in [
        ics3(&[], full, &[], &sparse, &[], 1),
        ics3(&[], &[], full, &[], &sparse, 0),
        ics3(&[], &sparse[..512], &[(1, 1)], &[], &[], 1),
        ics3(&[], full, &[(1_048_577, 1_048_577)], &[], &[], 1),
    ] {
        assert!(matches!(decode(invalid), Err(Error::ResetRequired)));
    }
    // Both endpoints fit, but subtraction would create 513 fragments.
    let split = decode(ics3(&[(1, max_cn)], full, &[], full, &[], 2))?;
    assert!(matches!(
        split.check_successor(&floor),
        Err(Error::Overflow)
    ));

    // 50 envelope bytes, 1088 GUID groups with one range each, and six
    // additional ranges in the first read group use exactly 32 KiB.
    for read_groups in [64, 65] {
        let mut bytes = header(b"ICS3");
        for (index, groups) in [512, 512, 0, read_groups, 0].into_iter().enumerate() {
            let mut set = Vec::new();
            for id in 1_u128..=groups {
                let ranges = if index == 3 && id == 1 {
                    &sparse[..7]
                } else {
                    &[(1, 14)][..]
                };
                group(&mut set, id.to_be_bytes(), ranges);
            }
            bytes.extend(u16::try_from(set.len())?.to_le_bytes());
            bytes.extend(set);
        }
        bytes.extend(1_i64.to_le_bytes());
        bytes.extend(ics::crc32(&bytes).to_le_bytes());
        if read_groups == 64 {
            assert_eq!(bytes.len(), 32 * 1024);
            decode(bytes)?;
        } else {
            assert!(matches!(decode(bytes), Err(Error::ResetRequired)));
        }
    }
    Ok(())
}

#[test]
fn ics3_page_limits_count_changes_and_object_transitions_separately() -> Test {
    let max_cn = 0xffff_ffff_ffff;
    let decode = |bytes: Vec<u8>| ics::decode(&bytes, 1, 2, 4);
    let legacy = decode(checkpoint(&[(1, max_cn - 256)], &[(1, 256)], &[]))?;
    // Enabling read tracking refreshes all retained IDs, even when unread.
    let full = decode(ics3(&[(1, max_cn)], &[(1, 256)], &[], &[], &[], 1))?;
    full.check_successor(&legacy)?;
    let same_cn = decode(checkpoint(&[(1, max_cn)], &[(1, 256)], &[]))?;
    full.check_successor(&same_cn)?;
    let unchanged_flags = decode(ics3(&[(1, max_cn)], &[(1, 256)], &[], &[], &[], 2))?;
    unchanged_flags.check_successor(&full)?;
    let too_many_ids = decode(ics3(&[(1, max_cn)], &[(1, 257)], &[], &[], &[], 1))?;
    assert!(matches!(
        too_many_ids.check_successor(&legacy),
        Err(Error::Overflow)
    ));
    let too_many_cns = decode(checkpoint(&[(1, max_cn - 257)], &[(1, 256)], &[]))?;
    assert!(matches!(
        full.check_successor(&too_many_cns),
        Err(Error::Overflow)
    ));
    let flags = decode(ics3(&[(1, max_cn)], &[(1, 257)], &[], &[(1, 257)], &[], 2))?;
    assert!(matches!(
        flags.check_successor(&too_many_ids),
        Err(Error::Overflow)
    ));
    Ok(())
}

#[test]
fn text_scope_cannot_hide_or_duplicate_a_checkpoint() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (owner, session) = session(&core, "11")?;
    let store = Store::new(&session, mapi())?;
    let first = store.initialize(baseline(), NOW)?;
    let saved = store.apply(&first, Change::Enqueue(conflict(1)), NOW)?;
    core.a01_with_conn(|conn| {
        assert_eq!(
            conn.execute(
                "INSERT INTO exchange_sync(owner_id, scope, record)
                 SELECT owner_id, CAST(scope AS TEXT), record FROM exchange_sync
                  WHERE owner_id=?1 AND scope=?2",
                params![owner, store.key],
            )?,
            1
        );
        Ok(())
    })?;
    assert!(matches!(store.load(NOW), Err(Error::ResetRequired)));
    assert!(matches!(
        store.apply(&saved, Change::Resolve(Resolution::KeepServer), NOW),
        Err(Error::ResetRequired)
    ));
    core.a01_with_conn(|conn| {
        assert_eq!(
            conn.execute(
                "DELETE FROM exchange_sync WHERE owner_id=?1 AND scope=?2",
                params![owner, store.key],
            )?,
            1
        );
        Ok(())
    })?;
    assert!(matches!(
        store.initialize(baseline(), NOW),
        Err(Error::ResetRequired)
    ));
    Ok(())
}

#[test]
fn corrupt_storage_never_becomes_an_empty_stream() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (owner, session) = session(&core, "11")?;
    let store = Store::new(&session, mapi())?;
    let first = store.initialize(baseline(), NOW)?;
    let mut body = serde_json::to_vec(&first.state)?;
    let mut corrupted = store.digest(&owner, &body).to_vec();
    body[0] ^= 1;
    corrupted.extend(body);
    let invalid = State {
        watermark: Watermark::MapiIcs(vec![0]),
        ..first.state
    };
    let body = serde_json::to_vec(&invalid)?;
    let mut rehashed = store.digest(&owner, &body).to_vec();
    rehashed.extend(body);
    for record in [vec![], corrupted, rehashed, vec![0; MAX_RECORD_BYTES + 1]] {
        core.a01_with_conn(|conn| {
            conn.execute(
                "UPDATE exchange_sync SET record=?3 WHERE owner_id=?1 AND scope=?2",
                params![owner, store.key, record],
            )?;
            Ok(())
        })?;
        assert!(matches!(store.load(NOW), Err(Error::ResetRequired)));
        assert!(matches!(
            store.initialize(baseline(), NOW),
            Err(Error::ResetRequired)
        ));
        assert!(matches!(store.load(NOW), Err(Error::ResetRequired)));
    }
    Ok(())
}

#[test]
fn failed_update_rolls_back_and_invalid_persisted_sync_key_requires_reset() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (owner, mut session) = session(&core, "11")?;
    let scope = eas(Collection::Items("inbox".into()));
    let store = Store::new(&session, scope.clone())?;
    let first = store.initialize(Watermark::EasSyncKey(12), NOW)?;
    core.a01_with_conn(|conn| {
        conn.execute_batch(
            "CREATE TEMP TRIGGER reject_write AFTER UPDATE ON exchange_sync
             BEGIN SELECT RAISE(ABORT, 'fixture failure'); END",
        )?;
        Ok(())
    })?;
    assert!(matches!(
        store.apply(&first, Change::Advance(Watermark::EasSyncKey(13)), NOW),
        Err(Error::Storage(_))
    ));
    assert!(!session.is_unlocked());
    assert_eq!(session.unlock(NOW)?, A01AccessState::Allowed);
    let store = Store::new(&session, scope)?;
    assert_eq!(store.load(NOW)?.watermark(), first.watermark());

    let body = serde_json::to_vec(&State {
        watermark: Watermark::EasSyncKey(0),
        ..first.state
    })?;
    let mut record = store.digest(&owner, &body).to_vec();
    record.extend(body);
    core.a01_with_conn(|conn| {
        conn.execute_batch("DROP TRIGGER reject_write")?;
        conn.execute(
            "UPDATE exchange_sync SET record=?3 WHERE owner_id=?1 AND scope=?2",
            params![owner, store.key, record],
        )?;
        Ok(())
    })?;
    assert!(matches!(store.load(NOW), Err(Error::ResetRequired)));
    Ok(())
}

#[test]
fn pre_exchange_v3_upgrades_but_a_foreign_table_is_preserved_and_refused() -> Test {
    use crate::migrations::{apply_migrations, detect_schema_version};

    let conn = Connection::open_in_memory()?;
    apply_migrations(&conn, "mail", 3)?;
    conn.execute_batch("DROP TABLE exchange_sync")?;
    assert_eq!(detect_schema_version(&conn)?.version, 3);
    apply_migrations(&conn, "mail", 3)?;
    conn.execute_batch(
        "DROP TABLE exchange_sync;
         CREATE TABLE exchange_sync (other TEXT);
         INSERT INTO exchange_sync VALUES ('preserve')",
    )?;
    assert!(apply_migrations(&conn, "mail", 3).is_err());
    let value: String = conn.query_row("SELECT other FROM exchange_sync", [], |row| row.get(0))?;
    assert_eq!(value, "preserve");
    Ok(())
}

#[test]
fn full_queue_preserves_work_and_only_acknowledgement_frees_capacity() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (_, session) = session(&core, "11")?;
    let store = Store::new(&session, mapi())?;
    let mut saved = store.initialize(baseline(), NOW)?;
    for n in 1..=MAX_CONFLICTS {
        saved = store.apply(&saved, Change::Enqueue(conflict(u64::try_from(n)?)), NOW)?;
    }
    let extra = || Change::Enqueue(conflict(200));
    assert!(matches!(
        store.apply(&saved, extra(), NOW),
        Err(Error::QueueFull)
    ));
    assert_eq!(store.load(NOW)?.pending(), saved.pending());
    let decided = store.apply(&saved, Change::Resolve(Resolution::KeepServer), NOW)?;
    assert!(matches!(
        store.apply(&decided, extra(), NOW),
        Err(Error::QueueFull)
    ));
    let shorter = store.apply(&decided, Change::Acknowledge, NOW)?;
    let full = store.apply(&shorter, extra(), NOW)?;
    assert_eq!(full.pending().len(), MAX_CONFLICTS);
    assert_eq!(full.pending().back().map(|p| p.conflict.counter), Some(200));
    Ok(())
}

#[test]
fn invalid_scope_versions_and_revision_overflow_are_rejected() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (_, session) = session(&core, "11")?;
    for scope in [
        Scope {
            grant_generation: 0,
            ..mapi()
        },
        Scope {
            tenant_id: -1,
            ..mapi()
        },
        eas(Collection::Items(String::new())),
        eas(Collection::Items(" item".into())),
        eas(Collection::Items("x".repeat(129))),
    ] {
        assert!(matches!(
            Store::new(&session, scope),
            Err(Error::InvalidInput)
        ));
    }
    let store = Store::new(&session, mapi())?;
    let mut saved = store.initialize(baseline(), NOW)?;
    for bad in [
        conflict(0),
        conflict(1 << 48),
        Conflict {
            replica: [0; 16],
            ..conflict(1)
        },
        Conflict {
            base: String::new(),
            ..conflict(1)
        },
        Conflict {
            local: conflict(1).server,
            ..conflict(1)
        },
    ] {
        assert!(matches!(
            store.apply(&saved, Change::Enqueue(bad), NOW),
            Err(Error::InvalidInput)
        ));
    }
    let deletion = Conflict {
        server: Version::Deleted,
        ..conflict(1)
    };
    let queued = store.apply(&saved, Change::Enqueue(deletion), NOW)?;
    assert!(matches!(
        store.apply(&queued, Change::Resolve(Resolution::KeepBoth), NOW),
        Err(Error::InvalidInput)
    ));
    store.apply(&queued, Change::Resolve(Resolution::KeepLocal), NOW)?;
    saved.state.revision = u64::MAX;
    assert!(matches!(
        saved
            .state
            .apply(&mapi(), Change::Enqueue(conflict(1)), NOW),
        Err(Error::Overflow)
    ));
    Ok(())
}

#[test]
fn owner_access_wipe_and_renderer_boundaries() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir)?;
    let (owner, first) = session(&core, "11")?;
    let stream = Store::new(&first, mapi())?;
    let reviewed = stream.initialize(baseline(), NOW)?;
    assert!(core
        .query(
            "mail".into(),
            "SELECT record FROM exchange_sync".into(),
            "[]".into()
        )
        .is_err());
    assert!(core
        .exec(
            "mail".into(),
            "DELETE FROM exchange_sync".into(),
            "[]".into()
        )
        .is_err());
    let (_, second) = session(&core, "22")?;
    assert!(matches!(
        stream.load(NOW),
        Err(Error::Access(A01AccessState::Locked))
    ));
    let other = Store::new(&second, mapi())?;
    assert!(matches!(other.load(NOW), Err(Error::ResetRequired)));
    other.initialize(baseline(), NOW)?;
    assert!(matches!(
        other.apply(&reviewed, Change::Enqueue(conflict(1)), NOW),
        Err(Error::StaleSnapshot)
    ));
    core.a01_wipe_owner(&owner)?;
    assert_eq!(other.load(NOW)?.watermark(), &baseline());
    assert!(matches!(
        other.load(NOW + 1000),
        Err(Error::Access(A01AccessState::LicenseExpired))
    ));
    let (_, replacement) = session(&core, "11")?;
    assert!(matches!(
        Store::new(&replacement, mapi())?.load(NOW),
        Err(Error::ResetRequired)
    ));
    Ok(())
}
