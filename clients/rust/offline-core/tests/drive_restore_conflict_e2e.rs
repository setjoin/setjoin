//! Exercise the native Drive store and the host-side recovery decisions offline.

use guard_core::GuardCore;
use offline_core::conflict::{
    ConflictError, CopyAction, CopyTarget, Journal, Locale, ObjectId, Provenance, Resolution,
    Scope, Snapshot, State,
};
use offline_core::restore::{
    self, DeleteEvent, LiveTarget, ObjectState, Permission, RestoreConfirmation, RestoreError,
    RestoreSource,
};
use offline_core::transfer_policy::{
    Chunk, Failure, Limits, Network, Quota, QuotaLevel, Refusal, State as UploadState,
    TransferPolicy, UploadId, UploadPlan,
};
use offline_core::{OfflineCore, OfflineError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::Arc;
use tempfile::TempDir;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const ORIGINAL: &[u8] = b"first draft";
const BASE: &[u8] = b"shared revision";
const LOCAL: &[u8] = b"offline changes";

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn open(dir: &TempDir, key: [u8; 32]) -> Test<Arc<OfflineCore>> {
    let core = OfflineCore::new(GuardCore::new_with_key(":memory:".into(), key)?);
    let path = dir.path().join("drive.db");
    core.open_store(
        "drive".into(),
        path.to_str().ok_or("invalid fixture path")?.into(),
        "standard".into(),
    )?;
    Ok(core)
}

// Use an already authorized handle so parallel tests need no global mirror policy.
fn import(core: &OfflineCore, bytes: &[u8]) -> Test<Chunk> {
    let mut file = tempfile::tempfile()?;
    file.write_all(bytes)?;
    let sha = digest(bytes);
    let raw = core.drive_import_verified_from_handle("drive", &mut file, &sha)?;
    let manifest: Value = serde_json::from_str(&raw)?;
    assert_eq!(manifest["contentSha256"], sha);
    assert_eq!(manifest["size"], bytes.len());
    assert_eq!(
        manifest["chunks"],
        json!([{"sha256": sha, "size": bytes.len()}])
    );
    assert!(core.drive_has_chunk("drive".into(), sha)?);
    let chunk = &manifest["chunks"][0];
    let mut sha256 = [0; 32];
    hex::decode_to_slice(chunk["sha256"].as_str().unwrap(), &mut sha256)?;
    Ok(Chunk {
        sha256,
        bytes: chunk["size"].as_u64().unwrap(),
    })
}

fn document() -> ObjectState {
    ObjectState {
        id: restore::ObjectId {
            account_id: "account-a".into(),
            space_id: "team".into(),
            object_id: "report".into(),
        },
        path: "drafts/report.txt".into(),
        trashed: false,
        restore_epoch: 7,
        versions: [(1, digest(ORIGINAL)), (2, digest(BASE))].into(),
    }
}

fn review(object: &ObjectState, source: RestoreSource) -> (RestoreConfirmation, LiveTarget) {
    let permission = Permission {
        revision: 4,
        can_write: true,
        can_restore: true,
    };
    let head_version = *object.versions.keys().next_back().unwrap();
    let (source_version, path) = match source {
        RestoreSource::Trash => (head_version, "recovered/report.txt".to_owned()),
        RestoreSource::History => (1, object.path.clone()),
    };
    let confirmation = RestoreConfirmation {
        id: object.id.clone(),
        target_path: path.clone(),
        source,
        source_version,
        source_sha256: object.versions[&source_version].clone(),
        head_version,
        restore_epoch: object.restore_epoch,
        permission,
    };
    let live = LiveTarget {
        id: object.id.clone(),
        path,
        permission,
        name_collision: false,
        retention_active: false,
        legal_hold: false,
    };
    (confirmation, live)
}

#[test]
fn trash_restore_survives_reopen_and_fences_a_delayed_delete_at_the_same_head() -> Test {
    let dir = tempfile::tempdir()?;
    let key = rand::random();
    let core = open(&dir, key)?;
    let chunk = import(&core, BASE)?;
    let mut object = document();
    let delete = DeleteEvent {
        id: object.id.clone(),
        base_version: 2,
        base_restore_epoch: object.restore_epoch,
    };
    assert_eq!(object.apply_delete(&delete), Ok(()));
    let (confirmed, live) = review(&object, RestoreSource::Trash);
    assert_eq!(confirmed.source_sha256, hex::encode(chunk.sha256));
    assert_eq!(object.restore(&confirmed, &live, BASE), Ok(2));
    assert_eq!(object.versions, document().versions);
    assert_eq!(object.restore_epoch, 8);
    assert_eq!(object.path, live.path);
    assert!(!object.trashed);

    // The host persists the new epoch and the queued delete's original bases together.
    core.exec(
        "drive".into(),
        "CREATE TABLE recovery(account TEXT, space TEXT, payload TEXT,
         PRIMARY KEY(account, space))"
            .into(),
        "[]".into(),
    )?;
    let payload = serde_json::to_string(&(&object, &delete))?;
    core.exec(
        "drive".into(),
        "INSERT INTO recovery VALUES (?1, ?2, ?3)".into(),
        json!([object.id.account_id, object.id.space_id, payload]).to_string(),
    )?;
    drop(core);
    let core = open(&dir, key)?;
    let rows: Value = serde_json::from_str(&core.query(
        "drive".into(),
        "SELECT payload FROM recovery WHERE account = ?1 AND space = ?2".into(),
        json!([object.id.account_id, object.id.space_id]).to_string(),
    )?)?;
    let (mut recovered, queued): (ObjectState, DeleteEvent) =
        serde_json::from_str(rows[0]["payload"].as_str().unwrap())?;
    assert_eq!(recovered, object);
    assert_eq!(queued, delete);
    assert!(core.drive_has_chunk("drive".into(), recovered.versions[&2].clone())?);
    assert_eq!(
        recovered.apply_delete(&queued),
        Err(RestoreError::StaleDelete)
    );
    assert_eq!(recovered, object);
    let fresh = DeleteEvent {
        base_restore_epoch: recovered.restore_epoch,
        ..queued
    };
    assert_eq!(recovered.apply_delete(&fresh), Ok(()));
    assert!(recovered.trashed);
    Ok(())
}

// A second device restores version 1 while this device edits version 2 offline.
fn divergent(local_sha: String) -> Provenance {
    let mut object = document();
    let base = Snapshot {
        scope: Scope {
            account_id: object.id.account_id.clone(),
            space_id: object.id.space_id.clone(),
        },
        object_id: ObjectId(object.id.object_id.clone()),
        device_id: "shared".into(),
        version: 2,
        sha256: object.versions[&2].clone(),
        parent_folder: ObjectId("drafts".into()),
        filename: "report.txt".into(),
    };
    let (confirmed, live) = review(&object, RestoreSource::History);
    let head = object.restore(&confirmed, &live, ORIGINAL).unwrap();
    assert_eq!(head, 3);
    assert_eq!(object.restore_epoch, 8);
    assert_eq!(object.versions[&2], base.sha256);
    assert_eq!(object.versions[&head], object.versions[&1]);
    let remote = Snapshot {
        device_id: "remote".into(),
        version: head,
        sha256: object.versions[&head].clone(),
        ..base.clone()
    };
    let local = Snapshot {
        device_id: "local".into(),
        sha256: local_sha,
        ..base.clone()
    };
    Provenance {
        base,
        local,
        remote,
    }
}

#[test]
fn history_restore_conflict_stays_bound_to_the_reviewed_scope_object_and_heads() -> Test {
    let edits = divergent(digest(LOCAL));
    let scope = edits.base.scope.clone();
    let mut journal = Journal::new(scope.clone());
    let entry = journal.stage(edits.clone(), Locale::En)?;
    assert_eq!(
        entry.plan_copy(CopyTarget::Vacant)?,
        CopyAction::CreateExclusive
    );
    let copy = entry.copy.clone();
    assert_eq!(copy.sha256, edits.local.sha256);
    let saved = journal.checkpoint()?;
    let mut journal = Journal::restore(scope.clone(), &saved)?;
    for foreign in [
        Scope {
            account_id: "account-b".into(),
            ..scope.clone()
        },
        Scope {
            space_id: "personal".into(),
            ..scope.clone()
        },
    ] {
        assert_eq!(
            Journal::restore(foreign.clone(), &saved).unwrap_err(),
            ConflictError::WrongScope
        );
        let mut mixed = edits.clone();
        mixed.remote.scope = foreign;
        assert_eq!(
            journal.stage(mixed.clone(), Locale::En),
            Err(ConflictError::WrongScope)
        );
        assert_eq!(
            journal.confirm(&copy, &edits.local, &mixed.remote, Resolution::KeepBoth),
            Err(ConflictError::WrongScope)
        );
    }
    let mut replacement = edits.clone();
    replacement.remote.object_id = ObjectId("replacement".into());
    assert_eq!(
        journal.stage(replacement, Locale::En),
        Err(ConflictError::DifferentObject)
    );
    assert_eq!(
        journal.confirm(&copy, &edits.local, &edits.base, Resolution::KeepBoth),
        Err(ConflictError::StaleHead)
    );
    assert_eq!(journal.checkpoint()?, saved);
    let resolved = journal.confirm(&copy, &edits.local, &edits.remote, Resolution::KeepBoth)?;
    assert_eq!(resolved.state(), State::Committed(Resolution::KeepBoth));
    assert!(resolved.append().is_none());
    assert_eq!(resolved.provenance.remote, edits.remote);
    Ok(())
}

fn commit_local(edits: &Provenance) -> Test<(String, Vec<u8>)> {
    let scope = edits.base.scope.clone();
    let mut journal = Journal::new(scope.clone());
    let mut copy = journal.stage(edits.clone(), Locale::En)?.copy.clone();
    let mut journal = Journal::restore(scope, &journal.checkpoint()?)?;
    assert!(journal.entry(&copy.id)?.append().is_none());
    copy.sha256 = digest(LOCAL);
    journal.confirm(
        &copy,
        &edits.local,
        &edits.remote,
        Resolution::KeepLocalAsNewVersion,
    )?;
    Ok((copy.id, journal.checkpoint()?))
}

#[test]
fn committed_local_copy_must_pass_quota_link_and_integrity_checks_once() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir, rand::random())?;
    let chunk = import(&core, LOCAL)?;
    let edits = divergent(hex::encode(chunk.sha256));
    let scope = edits.base.scope.clone();
    let (copy_id, saved) = commit_local(&edits)?;
    let journal = Journal::restore(scope.clone(), &saved)?;
    let append = journal.entry(&copy_id)?.append().unwrap();
    assert_eq!(append.source, &edits.local);
    assert_eq!(append.expected_head, &edits.remote);
    assert_eq!(append.idempotency_key, copy_id);
    let id = UploadId {
        scope: append.source.scope.clone(),
        object_id: append.source.object_id.clone(),
        operation_id: append.idempotency_key.into(),
    };
    let plan = || UploadPlan {
        file_sha256: chunk.sha256,
        storage_growth: chunk.bytes,
        missing: vec![chunk],
    };
    let limits = Limits {
        allow_roaming: false,
        allow_metered: true,
        bytes_per_second: chunk.bytes,
        metered_bytes: 4,
    };
    let quota = Quota {
        used: 0,
        limit: chunk.bytes,
    };
    let mut policy = TransferPolicy::new(scope.account_id.clone(), quota, limits);
    policy.register_space(
        &scope,
        Quota {
            limit: chunk.bytes - 1,
            ..quota
        },
    )?;
    assert_eq!(
        policy.start(&id, plan()),
        Err(Refusal::Quota {
            level: QuotaLevel::Space,
            shortfall: 1
        })
    );
    policy.set_quotas(&scope, chunk.bytes, chunk.bytes)?;
    policy.start(&id, plan())?;
    let wifi = Network::Online {
        metered: false,
        roaming: false,
    };
    let metered = Network::Online {
        metered: true,
        roaming: false,
    };
    let roaming = Network::Online {
        metered: false,
        roaming: true,
    };
    let mut foreign = id.clone();
    foreign.scope.space_id = "personal".into();
    assert_eq!(policy.dispatch(&foreign, wifi, 1), Err(Refusal::WrongScope));
    assert_eq!(
        policy.dispatch(&id, Network::Offline, 1),
        Err(Refusal::Offline)
    );
    assert_eq!(policy.dispatch(&id, roaming, 1), Err(Refusal::Roaming));
    assert_eq!(policy.progress(&id)?.dispatched, 0);
    let first = policy.dispatch(&id, metered, 1)?;
    assert_eq!((first.offset, first.bytes), (0, 4));
    let mut received = LOCAL[..2].to_vec();
    policy.acknowledge(&first, received.len() as u64)?;
    assert_eq!(
        policy.dispatch(&id, metered, 2),
        Err(Refusal::MeteredBudget {
            shortfall: u128::from(chunk.bytes - 2)
        })
    );
    assert_eq!(
        policy.finish(&id, wifi, chunk.sha256),
        Err(Refusal::Incomplete)
    );
    let retry = policy.dispatch(&id, wifi, 2)?;
    assert_eq!(retry.chunk, chunk);
    assert_eq!((retry.offset, retry.bytes), (2, chunk.bytes - 2));
    received.extend_from_slice(&LOCAL[retry.offset as usize..]);
    policy.acknowledge(&retry, retry.bytes)?;
    assert_eq!(
        policy.finish(&id, wifi, Sha256::digest(ORIGINAL).into()),
        Err(Refusal::Integrity)
    );
    assert_eq!(policy.progress(&id)?.failure, Some(Failure::Integrity));
    policy.finish(&id, wifi, Sha256::digest(&received).into())?;
    assert_eq!(policy.progress(&id)?.state, UploadState::Completed);
    assert_eq!(
        policy.finish(&id, wifi, chunk.sha256),
        Err(Refusal::Completed)
    );
    assert_eq!(policy.start(&id, plan()), Err(Refusal::AlreadyRegistered));
    Ok(())
}

#[test]
fn damaged_snapshot_neither_enters_the_vault_nor_advances_history() -> Test {
    let dir = tempfile::tempdir()?;
    let core = open(&dir, rand::random())?;
    let mut object = document();
    let (confirmed, live) = review(&object, RestoreSource::History);
    let mut damaged = ORIGINAL.to_vec();
    damaged[0] ^= 1;
    let mut file = tempfile::tempfile()?;
    file.write_all(&damaged)?;
    assert!(matches!(
        core.drive_import_verified_from_handle("drive", &mut file, &confirmed.source_sha256),
        Err(OfflineError::Integrity(_))
    ));
    assert!(!core.drive_has_chunk("drive".into(), digest(&damaged))?);
    assert_eq!(
        object.restore(&confirmed, &live, &damaged),
        Err(RestoreError::CorruptDigest)
    );
    assert_eq!(object, document());
    let chunk = import(&core, ORIGINAL)?;
    assert_eq!(object.restore(&confirmed, &live, ORIGINAL), Ok(3));
    assert_eq!(object.versions[&3], hex::encode(chunk.sha256));
    Ok(())
}

#[test]
fn damaged_checkpoint_and_inconsistent_copy_cannot_produce_an_append() -> Test {
    let edits = divergent(digest(LOCAL));
    let scope = edits.base.scope.clone();
    let (copy_id, saved) = commit_local(&edits)?;
    let (payload, _) = saved.split_last_chunk::<32>().unwrap();
    let mut damaged = saved.clone();
    *damaged.last_mut().unwrap() ^= 1;

    // Even an intact checksum cannot make the restored remote bytes a local copy.
    let mut record: Value = serde_json::from_slice(payload)?;
    record[1][0]["copy"]["sha256"] = json!(edits.remote.sha256);
    let mut inconsistent = serde_json::to_vec(&record)?;
    inconsistent.extend_from_slice(&Sha256::digest(&inconsistent));
    for invalid in [payload, damaged.as_slice(), inconsistent.as_slice()] {
        assert_eq!(
            Journal::restore(scope.clone(), invalid).unwrap_err(),
            ConflictError::InvalidCheckpoint
        );
    }
    let recovered = Journal::restore(scope, &saved)?;
    let append = recovered.entry(&copy_id)?.append().unwrap();
    assert_eq!(append.source, &edits.local);
    assert_eq!(append.expected_head, &edits.remote);
    Ok(())
}
