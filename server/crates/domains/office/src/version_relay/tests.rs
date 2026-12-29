use super::*;
use serde_json::json;
use std::fmt::Write;

const SESSION: &str = "00000000-0000-4000-8000-000000000001";
const OTHER: &str = "00000000-0000-4000-8000-000000000002";
const FIRST: &str = "00000000-0000-4000-8000-000000000003";
const SECOND: &str = "00000000-0000-4000-8000-000000000004";
const LOCK: Digest = Digest([7; 32]);

fn file() -> File {
    File {
        tenant_id: 12,
        space: SpaceId::new(17).expect("space"),
        node: NodeId::new(34).expect("node"),
    }
}

fn version(id: i64, bytes: &[u8]) -> Version {
    Version {
        id: VersionId::new(id).expect("version"),
        size: u64::try_from(bytes.len()).expect("fixture size"),
        sha256: Digest::from_hex(&crate::token_hash_bytes(bytes)).expect("fixture digest"),
    }
}

fn initial() -> Version {
    version(1, b"original")
}

fn relay() -> VersionRelay {
    VersionRelay::new(file(), initial()).expect("file")
}

fn launch(actor: i64, session: &str, base: Version) -> Launch {
    let mut digest = String::with_capacity(64);
    for byte in base.sha256.0 {
        write!(digest, "{byte:02x}").expect("hex");
    }
    Launch(json!({
        "actorUserId": actor, "spaceId": 17, "fileNodeId": 34,
        "launchId": if actor == 1 { FIRST } else { SECOND },
        "sessionId": session, "providerId": "p02fake", "canWrite": true,
        "fenceGeneration": 3, "aclMode": "acl", "aclEpoch": 9,
        "versionId": base.id.get(), "size": base.size,
        "contentSha256": digest
    }))
}

fn live(actor: i64, projection: &Launch) -> Live<'_> {
    Live {
        grant: Some(Grant {
            file: file(),
            actor: ActorId::new(actor).expect("actor"),
            expires_at: 100,
        }),
        projection,
        now: 10,
        lock: FileLock::Free,
        presented_lock: None,
        checkout: Checkout::Writable,
    }
}

fn held(file: File, session: &str, epoch: i64) -> FileLock<'_> {
    FileLock::Held {
        file,
        session,
        fence: 3,
        epoch,
        sha256: LOCK,
        expires_at: 50,
    }
}

fn main_save(actor: i64, base: Version, saved: Version) -> Confirmation {
    Confirmation {
        receipt: Receipt {
            file: file(),
            author: ActorId::new(actor).expect("actor"),
            base: base.id,
            saved,
            branch_id: None,
        },
        main_after: saved,
        replayed: false,
    }
}

#[test]
fn two_sessions_reopen_current_size_and_version_and_replay_without_rewinding() {
    let mut relay = relay();
    let a = launch(1, SESSION, initial());
    let first = relay.open(live(1, &a)).expect("first editor");
    let v2 = version(2, b"A");
    let saved = main_save(1, initial(), v2);
    assert_eq!(
        relay.verify_save(live(1, &a), &first, "key", b"A", Some(saved)),
        Ok(saved.receipt)
    );
    let stale = launch(2, OTHER, initial());
    assert_eq!(relay.open(live(2, &stale)), Err(Error::StaleProjection));
    let b = launch(2, OTHER, v2);
    let second = relay.open(live(2, &b)).expect("second editor");
    assert_eq!(second.base(), v2);
    let v3 = version(3, b"A and B");
    let next = main_save(2, v2, v3);
    assert_eq!(
        relay.verify_save(live(2, &b), &second, "key", b"A and B", Some(next)),
        Ok(next.receipt)
    );
    let fresh = launch(1, SESSION, v3);
    let replay = Confirmation {
        main_after: v3,
        replayed: true,
        ..saved
    };
    let reopened = relay.open(live(1, &fresh)).expect("reopen");
    assert_eq!(reopened.base(), v3);
    assert_eq!(
        relay.verify_save(live(1, &fresh), &reopened, "key", b"A", Some(replay)),
        Err(Error::ReplayMismatch)
    );
    assert_eq!(
        relay.verify_save(live(1, &fresh), &first, "key", b"A", Some(replay)),
        Ok(saved.receipt)
    );
    assert_eq!(relay.records.len(), 2);
    assert_eq!(relay.open(live(1, &fresh)).expect("reopen").base(), v3);
}

#[test]
fn save_projection_cannot_predate_the_opened_base() -> Result<(), Error> {
    let mut relay = relay();
    let old = launch(1, SESSION, initial());
    let first = relay.open(live(1, &old))?;
    let v2 = version(2, b"A");
    let saved = main_save(1, initial(), v2);
    relay.verify_save(live(1, &old), &first, "a", b"A", Some(saved))?;

    let current = launch(1, SESSION, v2);
    let edit = relay.open(live(1, &current))?;
    let next = main_save(1, v2, version(3, b"B"));
    assert_eq!(
        relay.verify_save(live(1, &old), &edit, "b", b"B", Some(next)),
        Err(Error::StaleProjection)
    );
    assert_eq!(relay.main, v2);
    assert_eq!(relay.records.len(), 1);
    assert_eq!(
        relay.verify_save(live(1, &current), &edit, "b", b"B", Some(next)),
        Ok(next.receipt)
    );
    Ok(())
}

#[test]
fn interleaved_edits_keep_the_stale_writers_branch_and_replay_it_once() {
    let mut relay = relay();
    let a = launch(1, SESSION, initial());
    let b = launch(2, SESSION, initial());
    let first = relay.open(live(1, &a)).expect("first");
    let second = relay.open(live(2, &b)).expect("second");
    let saved = main_save(1, initial(), version(2, b"A"));
    relay
        .verify_save(live(1, &a), &first, "a", b"A", Some(saved))
        .expect("main");
    let current = launch(2, SESSION, saved.main_after);
    let access = live(2, &current);
    let mut stale = main_save(2, initial(), version(3, b"B"));
    assert_eq!(
        relay.verify_save(access, &second, "b", b"B", Some(stale)),
        Err(Error::ResultMismatch)
    );
    stale.receipt.branch_id = Some(31);
    assert_eq!(
        relay.verify_save(access, &second, "b", b"B", Some(stale)),
        Err(Error::ResultMismatch)
    );
    stale.main_after = saved.main_after;
    assert_eq!(
        relay.verify_save(access, &second, "b", b"B", Some(stale)),
        Ok(stale.receipt)
    );
    stale.replayed = true;
    assert_eq!(
        relay.verify_save(access, &second, "b", b"B", Some(stale)),
        Ok(stale.receipt)
    );
    stale.receipt.branch_id = Some(32);
    assert_eq!(
        relay.verify_save(access, &second, "b", b"B", Some(stale)),
        Err(Error::ReplayMismatch)
    );
    assert_eq!(relay.records.len(), 2);
    assert_eq!(
        relay.open(access).expect("still main").base(),
        saved.main_after
    );
}

#[test]
fn authority_precedes_receipt_lookup_and_shared_keys_cannot_change_writers_or_bytes() {
    let mut relay = relay();
    let a = launch(1, SESSION, initial());
    let b = launch(2, SESSION, initial());
    let access = live(1, &a);
    let first = relay.open(access).expect("first");
    let second = relay.open(live(2, &b)).expect("second");
    let mut result = main_save(1, initial(), version(2, b"A"));
    relay
        .verify_save(access, &first, "a", b"A", Some(result))
        .expect("save");
    assert_eq!(
        relay.verify_save(access, &first, "a", b"A", Some(result)),
        Err(Error::ReplayMismatch)
    );
    result.replayed = true;
    assert_eq!(
        relay.verify_save(access, &first, "a", b"B", Some(result)),
        Err(Error::ReplayMismatch)
    );
    assert_eq!(
        relay.verify_save(live(2, &b), &second, "a", b"A", Some(result)),
        Err(Error::ReplayMismatch)
    );
    let revoked = Live {
        grant: None,
        ..access
    };
    for key in ["a", "unknown"] {
        assert_eq!(
            relay.verify_save(revoked, &first, key, b"B", Some(result)),
            Err(Error::Denied)
        );
    }
    assert_eq!(relay.open(revoked), Err(Error::Denied));
    assert_eq!(relay.records.len(), 1);
    assert_eq!(relay.main, result.main_after);
}

#[test]
fn lock_is_scoped_fenced_and_required_through_commit() {
    let mut relay = relay();
    let a = launch(1, SESSION, initial());
    let locked = Live {
        lock: held(file(), SESSION, 1),
        presented_lock: Some(LOCK),
        ..live(1, &a)
    };
    let edit = relay.open(locked).expect("lock holder");
    let result = main_save(1, initial(), version(2, b"A"));
    let other_file = File {
        node: NodeId::new(35).expect("node"),
        ..file()
    };
    for invalid in [
        Live {
            lock: FileLock::Blocked,
            ..locked
        },
        Live {
            lock: held(other_file, SESSION, 1),
            ..locked
        },
        Live {
            lock: held(file(), OTHER, 1),
            ..locked
        },
        Live {
            lock: held(file(), SESSION, 2),
            ..locked
        },
        Live {
            presented_lock: Some(Digest([8; 32])),
            ..locked
        },
        Live {
            presented_lock: None,
            ..locked
        },
        Live {
            checkout: Checkout::Blocked,
            ..locked
        },
        live(1, &a),
        Live { now: 50, ..locked },
    ] {
        assert_eq!(
            relay.verify_save(invalid, &edit, "a", b"A", Some(result)),
            Err(Error::LockMismatch)
        );
    }
    assert_eq!(relay.open(locked), Err(Error::Denied));
    assert_eq!(relay.open(Live { now: 100, ..locked }), Err(Error::Denied));
    assert!(relay.records.is_empty());
    assert_eq!(relay.main, initial());
}

#[test]
fn soft_checkout_preserves_main_even_with_a_current_base_and_valid_wopi_lock() {
    let mut relay = relay();
    let a = launch(1, SESSION, initial());
    let access = Live {
        lock: held(file(), SESSION, 1),
        presented_lock: Some(LOCK),
        checkout: Checkout::SoftConflict,
        ..live(1, &a)
    };
    let edit = relay.open(access).expect("locked");
    let mut result = main_save(1, initial(), version(2, b"A"));
    assert_eq!(
        relay.verify_save(access, &edit, "a", b"A", Some(result)),
        Err(Error::ResultMismatch)
    );
    result.receipt.branch_id = Some(42);
    result.main_after = initial();
    assert_eq!(
        relay.verify_save(access, &edit, "a", b"A", Some(result)),
        Ok(result.receipt)
    );
    // V013 checks live authority before replay, but a receipt read needs
    // no new lock. A different operation after expiry must still fail.
    let expired = Live { now: 50, ..access };
    result.replayed = true;
    assert_eq!(
        relay.verify_save(expired, &edit, "a", b"A", Some(result)),
        Ok(result.receipt)
    );
    result.replayed = false;
    assert_eq!(
        relay.verify_save(expired, &edit, "b", b"A", Some(result)),
        Err(Error::LockMismatch)
    );
    assert_eq!(relay.records.len(), 1);
    assert_eq!(relay.main, initial());
}

#[test]
fn denied_opens_and_saves_do_not_advance_relay_time() {
    let a = launch(1, SESSION, initial());
    let b = launch(2, OTHER, initial());
    let access = live(1, &a);
    let second = live(2, &b);
    let mut foreign = access.grant.expect("grant");
    foreign.file.tenant_id = 13;
    let saved = main_save(1, initial(), version(2, b"A"));

    // At MAX every grant has expired. At 99 the other writer has a live grant.
    for now in [u64::MAX, 99] {
        let mut relay = relay();
        let edit = relay.open(access).expect("original writer");
        for grant in [None, Some(foreign)] {
            let denied = Live {
                grant,
                now,
                ..access
            };
            assert_eq!(relay.open(denied), Err(Error::Denied));
            assert_eq!(relay.open(access).as_ref(), Ok(&edit));
        }

        let other = Live { now, ..second };
        assert_eq!(
            relay.verify_save(other, &edit, "a", b"A", Some(saved)),
            Err(Error::Denied)
        );
        assert_eq!(
            relay.verify_save(access, &edit, "a", b"A", Some(saved)),
            Ok(saved.receipt)
        );
    }
}

#[test]
fn live_scope_fence_and_projection_must_match_the_original_edit() {
    let mut relay = relay();
    let a = launch(1, SESSION, initial());
    let access = live(1, &a);
    let edit = relay.open(access).expect("open");
    let result = main_save(1, initial(), version(2, b"A"));
    for field in [
        ("canWrite", json!(false)),
        ("spaceId", json!(18)),
        ("fileNodeId", json!(35)),
        ("actorUserId", json!(2)),
        ("providerId", json!("another")),
        ("sessionId", json!(OTHER)),
        ("launchId", json!(SECOND)),
        ("fenceGeneration", json!(4)),
        ("aclMode", json!("legacy")),
        ("aclEpoch", json!(10)),
    ] {
        let mut changed = launch(1, SESSION, initial());
        *changed.0.get_mut(field.0).expect("field") = field.1;
        assert_eq!(
            relay.verify_save(live(1, &changed), &edit, "a", b"A", Some(result)),
            Err(Error::Denied)
        );
    }
    let mut foreign = access.grant.expect("grant");
    foreign.file.tenant_id = 13;
    let invalid = Live {
        grant: Some(foreign),
        ..access
    };
    assert_eq!(relay.open(invalid), Err(Error::Denied));
    assert_eq!(
        relay.verify_save(invalid, &edit, "a", b"A", Some(result)),
        Err(Error::Denied)
    );
    assert_eq!(relay.main, initial());
    assert!(relay.records.is_empty());
}

#[test]
fn invalid_metadata_never_pins_a_base() {
    let mut relay = relay();
    for bad in [
        Version {
            size: 0,
            ..initial()
        },
        Version {
            size: u64::MAX,
            ..initial()
        },
        Version {
            sha256: Digest([0; 32]),
            ..initial()
        },
    ] {
        assert!(matches!(
            VersionRelay::new(file(), bad),
            Err(Error::InvalidVersion)
        ));
        assert_eq!(
            relay.open(live(1, &launch(1, SESSION, bad))),
            Err(Error::InvalidVersion)
        );
    }
    for stale in [
        Version {
            size: 1,
            ..initial()
        },
        Version {
            sha256: Digest([1; 32]),
            ..initial()
        },
        version(2, b"original"),
    ] {
        assert_eq!(
            relay.open(live(1, &launch(1, SESSION, stale))),
            Err(Error::StaleProjection)
        );
    }
}

#[test]
fn older_child_versions_cannot_advance_main_or_claim_a_conflict_key() {
    let base = version(7, b"base");
    let mut relay = VersionRelay::new(file(), base).expect("file");
    let projection = launch(1, SESSION, base);
    let access = live(1, &projection);
    let edit = relay.open(access).expect("open");
    let mut older = main_save(1, base, version(6, b"A"));
    assert_eq!(
        relay.verify_save(access, &edit, "a", b"A", Some(older)),
        Err(Error::ResultMismatch)
    );
    let conflict = Live {
        checkout: Checkout::SoftConflict,
        ..access
    };
    older.receipt.branch_id = Some(31);
    older.main_after = base;
    assert_eq!(
        relay.verify_save(conflict, &edit, "a", b"A", Some(older)),
        Err(Error::ResultMismatch)
    );
    assert_eq!(relay.main, base);
    assert!(relay.records.is_empty());
    let valid = main_save(1, base, version(9, b"A"));
    assert_eq!(
        relay.verify_save(access, &edit, "a", b"A", Some(valid)),
        Ok(valid.receipt)
    );
}

#[test]
fn refused_and_unknown_results_leave_the_original_and_key_available() {
    let mut relay = relay();
    let a = launch(1, SESSION, initial());
    let access = live(1, &a);
    let edit = relay.open(access).expect("open");
    let valid = main_save(1, initial(), version(2, b"A"));
    let oversized = "k".repeat(201);
    for invalid in ["", " ", "n\0ul", oversized.as_str()] {
        assert_eq!(
            relay.verify_save(access, &edit, invalid, b"A", Some(valid)),
            Err(Error::InvalidSave)
        );
    }
    assert_eq!(
        relay.verify_save(access, &edit, "a", b"", Some(valid)),
        Err(Error::InvalidSave)
    );
    assert_eq!(
        relay.verify_save(access, &edit, "a", b"A", None),
        Err(Error::Unconfirmed)
    );
    let foreign = File {
        tenant_id: 13,
        ..file()
    };
    for invalid in [
        Confirmation {
            receipt: Receipt {
                file: foreign,
                ..valid.receipt
            },
            ..valid
        },
        main_save(2, initial(), version(2, b"A")),
        main_save(1, version(3, b"foreign"), version(2, b"A")),
        main_save(1, initial(), version(1, b"A")),
        main_save(1, initial(), version(2, b"B")),
        main_save(1, initial(), version(2, b"AA")),
        Confirmation {
            main_after: initial(),
            ..valid
        },
    ] {
        assert_eq!(
            relay.verify_save(access, &edit, "a", b"A", Some(invalid)),
            Err(Error::ResultMismatch)
        );
    }
    assert_eq!(relay.open(access).expect("intact"), edit);
    assert!(relay.records.is_empty());
    assert_eq!(
        relay.verify_save(access, &edit, "a", b"A", Some(valid)),
        Ok(valid.receipt)
    );
}

#[test]
fn full_history_refuses_new_versions_and_keeps_the_first_receipt() {
    let mut relay = relay();
    let mut head = initial();
    let a = launch(1, SESSION, head);
    let first = relay.open(live(1, &a)).expect("first");
    for index in 0..MAX_SAVES {
        let projection = launch(1, SESSION, head);
        let access = live(1, &projection);
        let edit = relay.open(access).expect("reopen");
        let bytes = index.to_le_bytes();
        let id = i64::try_from(index)
            .expect("bounded")
            .checked_add(2)
            .expect("id");
        let saved = version(id, &bytes);
        let result = main_save(1, head, saved);
        relay
            .verify_save(access, &edit, &index.to_string(), &bytes, Some(result))
            .expect("room");
        head = saved;
    }
    let current = launch(1, SESSION, head);
    let access = live(1, &current);
    let edit = relay.open(access).expect("full");
    let extra = main_save(1, head, version(999, b"extra"));
    assert_eq!(
        relay.verify_save(access, &edit, "extra", b"extra", Some(extra)),
        Err(Error::Full)
    );
    let bytes = 0usize.to_le_bytes();
    let replay = Confirmation {
        replayed: true,
        main_after: head,
        ..main_save(1, initial(), version(2, &bytes))
    };
    assert_eq!(
        relay.verify_save(access, &first, "0", &bytes, Some(replay)),
        Ok(replay.receipt)
    );
    assert_eq!(relay.records.len(), MAX_SAVES);
    assert_eq!(relay.main, head);
}
