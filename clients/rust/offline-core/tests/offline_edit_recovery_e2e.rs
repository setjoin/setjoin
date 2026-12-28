//! #1065. EditQueue is volatile. This test host checkpoints one owner's outstanding
//! edits in a dedicated SQLCipher store and supplies fresh access on reconnect.

use guard_core::GuardCore;
use offline_core::offline_edit::{Access, Decision, EditQueue, QueueError, Scope, Snapshot};
use offline_core::OfflineCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tempfile::TempDir;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

const APP: &str = "offline-edits";
const OWNER: Scope = Scope {
    tenant_id: 7,
    owner_id: 23,
    generation: 4,
};
const GRANT: Access = Access::Granted(OWNER);

fn head(object_id: i64, bytes: &[u8]) -> Snapshot {
    Snapshot {
        scope: OWNER,
        object_id,
        sha256: Sha256::digest(bytes).into(),
    }
}

fn open(dir: &TempDir, key: [u8; 32]) -> Test<Arc<OfflineCore>> {
    let core = OfflineCore::new(GuardCore::new_with_key(":memory:".into(), key)?);
    let path = dir.path().join("edits.db");
    core.open_store(
        APP.into(),
        path.to_str().ok_or("invalid fixture path")?.into(),
        "standard".into(),
    )?;
    Ok(core)
}

// Keep the original scope and first divergent head across restarts. Neither
// the reconnecting identity nor the latest server head can replace them.
#[derive(Serialize, Deserialize)]
struct Record {
    id: i64,
    tenant_id: i64,
    owner_id: i64,
    generation: i64,
    object_id: i64,
    base: [u8; 32],
    payload: Vec<u8>,
    conflict: Option<[u8; 32]>,
}

fn checkpoint(core: &OfflineCore, queue: &mut EditQueue) -> Test {
    let records: Vec<_> = queue
        .entries(GRANT)?
        .iter()
        .map(|edit| Record {
            id: edit.edit_id,
            tenant_id: edit.base.scope.tenant_id,
            owner_id: edit.base.scope.owner_id,
            generation: edit.base.scope.generation,
            object_id: edit.base.object_id,
            base: edit.base.sha256,
            payload: edit.payload().to_vec(),
            conflict: edit.conflicting_sha256,
        })
        .collect();
    let changed = core.exec(
        APP.into(),
        "INSERT INTO oc_outbound (id, payload) VALUES (?1, ?2)
         ON CONFLICT(id) DO UPDATE SET payload = excluded.payload WHERE id = ?1"
            .into(),
        json!([OWNER.owner_id, serde_json::to_string(&records)?]).to_string(),
    )?;
    assert_eq!(changed, 1);
    Ok(())
}

fn recover(core: &OfflineCore, access: Access) -> Test<EditQueue> {
    // Recheck the journal's original generation before reading any bytes.
    let mut queue = EditQueue::new(GRANT)?;
    queue.revalidate(access)?;
    let rows: Value = serde_json::from_str(&core.query(
        APP.into(),
        "SELECT payload FROM oc_outbound WHERE id = ?1".into(),
        json!([OWNER.owner_id]).to_string(),
    )?)?;
    let saved = rows[0]["payload"].as_str().ok_or("missing checkpoint")?;
    for record in serde_json::from_str::<Vec<Record>>(saved)? {
        let base = Snapshot {
            scope: Scope {
                tenant_id: record.tenant_id,
                owner_id: record.owner_id,
                generation: record.generation,
            },
            object_id: record.object_id,
            sha256: record.base,
        };
        queue.enqueue(access, record.id, base, &record.payload)?;
        if let Some(sha256) = record.conflict {
            let pinned = Snapshot { sha256, ..base };
            assert!(matches!(
                queue.reconcile(access, record.id, pinned)?,
                Decision::Conflict
            ));
        }
    }
    Ok(queue)
}

fn assert_recovery_blocked(core: &OfflineCore, access: Access, expected: QueueError) {
    let error = recover(core, access).unwrap_err();
    assert_eq!(error.downcast_ref::<QueueError>(), Some(&expected));
}

#[test]
fn crash_after_dispatch_replays_in_order_without_rewriting_an_applied_edit() -> Test {
    let dir = tempfile::tempdir()?;
    let key = rand::random();
    let base = head(41, b"original");
    let first = b"first\0revision";
    let second = b"second\xffrevision";
    let applied = head(41, first);
    {
        let core = open(&dir, key)?;
        let mut queue = EditQueue::new(GRANT)?;
        queue.enqueue(GRANT, 10, base, first)?;
        queue.enqueue(GRANT, 11, applied, second)?;
        checkpoint(&core, &mut queue)?;
        let Decision::WriteIfBaseMatches(edit) = queue.reconcile(GRANT, 10, base)? else {
            return Err("expected a conditional first write".into());
        };
        assert_eq!(edit.base, base);
        assert_eq!(edit.payload(), first);
        // Lose the dispatch before it reaches the server.
    }
    {
        let core = open(&dir, key)?;
        let mut queue = recover(&core, GRANT)?;
        let Decision::WriteIfBaseMatches(retry) = queue.reconcile(GRANT, 10, base)? else {
            return Err("the unchanged head must permit a conditional retry".into());
        };
        assert_eq!(retry.edit_id, 10);
        assert_eq!(retry.base, base);
        assert_eq!(retry.payload(), first);
        assert_eq!(retry.local_sha256, applied.sha256);
        // The server accepts the retry. Lose all local handles before its reply.
    }

    let core = open(&dir, key)?;
    let mut queue = recover(&core, GRANT)?;
    queue.enqueue(GRANT, 10, base, first)?;
    assert_eq!(queue.entries(GRANT)?.len(), 2);
    assert_eq!(
        queue.enqueue(GRANT, 10, base, second),
        Err(QueueError::StaleEdit)
    );
    assert_eq!(
        queue.reconcile(GRANT, 11, applied).unwrap_err(),
        QueueError::WrongEdit
    );
    assert!(matches!(
        queue.reconcile(GRANT, 10, applied)?,
        Decision::AlreadyApplied
    ));
    assert_eq!(
        queue.reconcile(GRANT, 10, applied).unwrap_err(),
        QueueError::WrongEdit
    );
    let Decision::WriteIfBaseMatches(edit) = queue.reconcile(GRANT, 11, applied)? else {
        return Err("expected the successor against the first revision".into());
    };
    assert_eq!(edit.edit_id, 11);
    assert_eq!(edit.base, applied);
    assert_eq!(edit.payload(), second);
    assert_eq!(edit.local_sha256, head(41, second).sha256);
    assert!(matches!(
        queue.reconcile(GRANT, 11, head(41, second))?,
        Decision::AlreadyApplied
    ));
    assert!(queue.entries(GRANT)?.is_empty());
    checkpoint(&core, &mut queue)?;
    drop(core);
    let reopened = open(&dir, key)?;
    assert!(recover(&reopened, GRANT)?.entries(GRANT)?.is_empty());
    Ok(())
}

#[test]
fn recovered_conflict_keeps_the_first_head_through_denial_and_server_changes() -> Test {
    let dir = tempfile::tempdir()?;
    let key = rand::random();
    let base = head(52, b"original");
    let remote = head(52, b"first divergence");
    let later = head(52, b"another change");
    let local = b"offline revision";
    {
        let core = open(&dir, key)?;
        let mut queue = EditQueue::new(GRANT)?;
        queue.enqueue(GRANT, 1, base, local)?;
        queue.enqueue(GRANT, 2, head(53, b"other"), b"independent")?;
        assert!(matches!(
            queue.reconcile(GRANT, 1, remote)?,
            Decision::Conflict
        ));
        checkpoint(&core, &mut queue)?;
    }

    let core = open(&dir, key)?;
    let denied = Access::Denied(OWNER);
    assert_recovery_blocked(&core, denied, QueueError::Denied);
    let mut queue = recover(&core, GRANT)?;
    assert_eq!(queue.entries(denied).unwrap_err(), QueueError::Denied);
    assert_eq!(
        queue
            .reconcile(denied, 2, head(53, b"independent"))
            .unwrap_err(),
        QueueError::Denied
    );
    assert_eq!(
        queue.acknowledge_preserved(denied, 1, remote),
        Err(QueueError::Denied)
    );
    assert!(matches!(
        queue.reconcile(GRANT, 2, head(53, b"independent"))?,
        Decision::AlreadyApplied
    ));
    for current in [later, base, head(52, local)] {
        assert!(matches!(
            queue.reconcile(GRANT, 1, current)?,
            Decision::Conflict
        ));
    }
    assert_eq!(
        queue.acknowledge_preserved(GRANT, 1, later),
        Err(QueueError::NotReviewed)
    );
    let [edit] = queue.entries(GRANT)? else {
        return Err("expected one preserved conflict".into());
    };
    assert_eq!(edit.base, base);
    assert_eq!(edit.conflicting_sha256, Some(remote.sha256));
    let preserved = edit.payload().to_vec();
    queue.acknowledge_preserved(GRANT, 1, remote)?;
    assert_eq!(preserved.as_slice(), local);
    assert!(queue.entries(GRANT)?.is_empty());
    Ok(())
}

#[test]
fn reconnect_revocation_fences_late_receipts_and_reused_ids_in_a_new_generation() -> Test {
    let dir = tempfile::tempdir()?;
    let key = rand::random();
    let base = head(64, b"base");
    let receipt = head(64, b"pending");
    let remote = head(65, b"diverged");
    {
        let core = open(&dir, key)?;
        let mut queue = EditQueue::new(GRANT)?;
        queue.enqueue(GRANT, 1, base, b"pending")?;
        queue.enqueue(GRANT, 2, head(65, b"base"), b"conflicting")?;
        assert!(matches!(
            queue.reconcile(GRANT, 2, remote)?,
            Decision::Conflict
        ));
        checkpoint(&core, &mut queue)?;
    }

    let core = open(&dir, key)?;
    let next = Scope {
        generation: OWNER.generation + 1,
        ..OWNER
    };
    let renewed = Access::Granted(next);
    assert_recovery_blocked(&core, renewed, QueueError::WrongScope);
    let mut queue = recover(&core, GRANT)?;
    assert_eq!(
        queue.revalidate(Access::Revoked(next)),
        Err(QueueError::WrongScope)
    );
    assert_eq!(queue.entries(GRANT)?.len(), 2);
    assert!(matches!(
        queue.reconcile(GRANT, 1, base)?,
        Decision::WriteIfBaseMatches(_)
    ));
    let revoked = Access::Revoked(OWNER);
    assert_eq!(
        queue.reconcile(revoked, 1, receipt).unwrap_err(),
        QueueError::Revoked
    );
    assert_eq!(queue.revalidate(renewed), Err(QueueError::Revoked));
    assert_eq!(queue.entries(GRANT).unwrap_err(), QueueError::Revoked);
    assert_eq!(
        queue.reconcile(GRANT, 1, receipt).unwrap_err(),
        QueueError::Revoked
    );
    assert_eq!(
        queue.acknowledge_preserved(GRANT, 2, remote),
        Err(QueueError::Revoked)
    );
    assert_eq!(
        queue.enqueue(GRANT, 3, base, b"late"),
        Err(QueueError::Revoked)
    );

    // The host also retires its dedicated on-disk journal.
    assert_recovery_blocked(&core, revoked, QueueError::Revoked);
    core.wipe(APP.into())?;
    assert!(!dir.path().join("edits.db").try_exists()?);
    let mut fresh = EditQueue::new(renewed)?;
    assert_eq!(
        fresh.enqueue(renewed, 1, base, b"pending"),
        Err(QueueError::WrongScope)
    );
    let current = Snapshot {
        scope: next,
        ..base
    };
    fresh.enqueue(renewed, 1, current, b"pending")?;
    let current_receipt = Snapshot {
        scope: next,
        ..receipt
    };
    assert_eq!(
        fresh.reconcile(GRANT, 1, current_receipt).unwrap_err(),
        QueueError::WrongScope
    );
    assert_eq!(
        fresh.reconcile(renewed, 1, receipt).unwrap_err(),
        QueueError::WrongScope
    );
    assert_eq!(fresh.revalidate(revoked), Err(QueueError::WrongScope));
    assert!(matches!(
        fresh.reconcile(renewed, 1, current_receipt)?,
        Decision::AlreadyApplied
    ));
    Ok(())
}
