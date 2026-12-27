use offline_core::restore::{
    DeleteEvent, LiveTarget, ObjectId, ObjectState, Permission, RestoreConfirmation, RestoreError,
    RestoreSource,
};
use sha2::{Digest, Sha256};

const OLD: &[u8] = b"2024-06-15 draft";
const NEW: &[u8] = b"reviewed draft";

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fixture(source: RestoreSource) -> (ObjectState, RestoreConfirmation, LiveTarget) {
    let id = ObjectId {
        account_id: "account-a".into(),
        space_id: "space-a".into(),
        object_id: "report".into(),
    };
    let permission = Permission {
        revision: 17,
        can_write: true,
        can_restore: true,
    };
    let object = ObjectState {
        id: id.clone(),
        path: "reports/draft.txt".into(),
        trashed: source == RestoreSource::Trash,
        restore_epoch: 4,
        versions: [(2, sha(OLD)), (7, sha(NEW))].into(),
    };
    let (source_version, source_sha256, target_path) = match source {
        RestoreSource::Trash => (7, sha(NEW), "recovered/report.txt".to_owned()),
        RestoreSource::History => (2, sha(OLD), object.path.clone()),
    };
    let confirmed = RestoreConfirmation {
        id: id.clone(),
        target_path: target_path.clone(),
        source,
        source_version,
        source_sha256,
        head_version: 7,
        restore_epoch: 4,
        permission,
    };
    let live = LiveTarget {
        id,
        path: target_path,
        permission,
        name_collision: false,
        retention_active: false,
        legal_hold: false,
    };
    (object, confirmed, live)
}

fn refused(
    object: &ObjectState,
    confirmed: &RestoreConfirmation,
    live: &LiveTarget,
    bytes: &[u8],
    reason: RestoreError,
) {
    let mut actual = object.clone();
    assert_eq!(actual.restore(confirmed, live, bytes), Err(reason));
    assert_eq!(&actual, object);
}

#[test]
fn trash_restore_uses_confirmed_destination_and_keeps_the_head() {
    let (mut object, confirmed, live) = fixture(RestoreSource::Trash);
    let versions = object.versions.clone();
    assert_eq!(object.restore(&confirmed, &live, NEW), Ok(7));
    assert_eq!(object.path, "recovered/report.txt");
    assert!(!object.trashed);
    assert_eq!(object.restore_epoch, 5);
    assert_eq!(object.versions, versions);
}

#[test]
fn history_appends_even_when_restoring_the_same_content_again() {
    let (mut object, mut confirmed, live) = fixture(RestoreSource::History);
    assert_eq!(object.restore(&confirmed, &live, OLD), Ok(8));
    refused(&object, &confirmed, &live, OLD, RestoreError::StaleHead);
    confirmed.head_version = 8;
    confirmed.restore_epoch = 5;
    assert_eq!(object.restore(&confirmed, &live, OLD), Ok(9));
    assert_eq!(object.restore_epoch, 6);
    assert_eq!(
        object.versions,
        [(2, sha(OLD)), (7, sha(NEW)), (8, sha(OLD)), (9, sha(OLD))].into()
    );
}

#[test]
fn reconnect_rejects_old_delete_but_accepts_one_based_on_restore() -> serde_json::Result<()> {
    let (mut object, confirmed, live) = fixture(RestoreSource::Trash);
    let queued = serde_json::to_vec(&DeleteEvent {
        id: object.id.clone(),
        base_version: 7,
        base_restore_epoch: 4,
    })?;
    assert_eq!(object.restore(&confirmed, &live, NEW), Ok(7));
    let checkpoint = serde_json::to_vec(&object)?;
    let mut resumed: ObjectState = serde_json::from_slice(&checkpoint)?;
    let delayed: DeleteEvent = serde_json::from_slice(&queued)?;
    assert_eq!(
        resumed.apply_delete(&delayed),
        Err(RestoreError::StaleDelete)
    );
    assert_eq!(resumed, object);

    let delete = DeleteEvent {
        id: resumed.id.clone(),
        base_version: 7,
        base_restore_epoch: resumed.restore_epoch,
    };
    assert_eq!(resumed.apply_delete(&delete), Ok(()));
    assert!(resumed.trashed);
    refused(
        &resumed,
        &confirmed,
        &live,
        NEW,
        RestoreError::StaleConfirmation,
    );
    let next = RestoreConfirmation {
        restore_epoch: 5,
        ..confirmed
    };
    assert_eq!(resumed.restore(&next, &live, NEW), Ok(7));
    assert_eq!(
        resumed.apply_delete(&delete),
        Err(RestoreError::StaleDelete)
    );
    assert!(!resumed.trashed);
    Ok(())
}

#[test]
fn reconnect_cannot_default_a_missing_restore_epoch() {
    let (object, _, _) = fixture(RestoreSource::History);
    let checkpoint = serde_json::json!({
        "id": object.id,
        "path": object.path,
        "trashed": object.trashed,
        "versions": object.versions,
    });
    assert!(serde_json::from_value::<ObjectState>(checkpoint).is_err());
    let legacy_delete = serde_json::json!({ "id": object.id, "base_version": 7 });
    assert!(serde_json::from_value::<DeleteEvent>(legacy_delete).is_err());
}

#[test]
fn delete_requires_both_bases_and_the_same_object() {
    let (mut object, confirmed, live) = fixture(RestoreSource::History);
    assert_eq!(object.restore(&confirmed, &live, OLD), Ok(8));
    let restored = object.clone();
    for (base_version, base_restore_epoch) in [(7, 5), (8, 4), (8, 6), (9, 5)] {
        let delete = DeleteEvent {
            id: object.id.clone(),
            base_version,
            base_restore_epoch,
        };
        assert_eq!(object.apply_delete(&delete), Err(RestoreError::StaleDelete));
    }
    let foreign = DeleteEvent {
        id: ObjectId {
            space_id: "other".into(),
            ..object.id.clone()
        },
        base_version: 8,
        base_restore_epoch: 5,
    };
    assert_eq!(
        object.apply_delete(&foreign),
        Err(RestoreError::SpaceMismatch)
    );
    assert_eq!(object, restored);
}

#[test]
fn collision_retention_and_legal_hold_block_both_restore_modes() {
    for (source, bytes) in [(RestoreSource::Trash, NEW), (RestoreSource::History, OLD)] {
        let (object, confirmed, mut live) = fixture(source);
        live.name_collision = true;
        refused(
            &object,
            &confirmed,
            &live,
            bytes,
            RestoreError::NameCollision,
        );
        live.name_collision = false;
        live.retention_active = true;
        refused(
            &object,
            &confirmed,
            &live,
            bytes,
            RestoreError::RetentionActive,
        );
        live.retention_active = false;
        live.legal_hold = true;
        refused(&object, &confirmed, &live, bytes, RestoreError::LegalHold);
    }
}

#[test]
fn permission_must_be_granted_at_confirmation_and_still_live() {
    let (object, mut confirmed, mut live) = fixture(RestoreSource::History);
    let granted = live.permission;
    for changed in [
        Permission {
            can_write: false,
            ..granted
        },
        Permission {
            can_restore: false,
            ..granted
        },
        Permission {
            revision: 18,
            ..granted
        },
    ] {
        live.permission = changed;
        refused(
            &object,
            &confirmed,
            &live,
            OLD,
            RestoreError::PermissionChanged,
        );
    }
    live.permission = granted;
    confirmed.permission.can_restore = false;
    refused(
        &object,
        &confirmed,
        &live,
        OLD,
        RestoreError::PermissionChanged,
    );
    live.permission.can_restore = false;
    refused(
        &object,
        &confirmed,
        &live,
        OLD,
        RestoreError::PermissionChanged,
    );
}

#[test]
fn scope_must_match_confirmation_and_live_target_independently() {
    let (object, mut confirmed, mut live) = fixture(RestoreSource::Trash);
    for (id, reason) in [
        (
            ObjectId {
                account_id: "b".into(),
                ..object.id.clone()
            },
            RestoreError::AccountMismatch,
        ),
        (
            ObjectId {
                space_id: "b".into(),
                ..object.id.clone()
            },
            RestoreError::SpaceMismatch,
        ),
        (
            ObjectId {
                object_id: "b".into(),
                ..object.id.clone()
            },
            RestoreError::ObjectMismatch,
        ),
    ] {
        confirmed.id = id.clone();
        refused(&object, &confirmed, &live, NEW, reason);
        confirmed.id = object.id.clone();
        live.id = id;
        refused(&object, &confirmed, &live, NEW, reason);
        live.id = object.id.clone();
    }
}

#[test]
fn changed_or_ambiguous_path_cannot_redirect_a_restore() {
    let (object, mut confirmed, mut live) = fixture(RestoreSource::Trash);
    live.path = "other/report.txt".into();
    refused(
        &object,
        &confirmed,
        &live,
        NEW,
        RestoreError::TargetPathChanged,
    );
    for path in ["", "../other", "reports//file", "/file", "reports\\file"] {
        live.path = path.into();
        confirmed.target_path = path.into();
        refused(
            &object,
            &confirmed,
            &live,
            NEW,
            RestoreError::InvalidTargetPath,
        );
    }
    let (mut object, confirmed, live) = fixture(RestoreSource::History);
    object.path = "renamed.txt".into();
    refused(
        &object,
        &confirmed,
        &live,
        OLD,
        RestoreError::TargetPathChanged,
    );
}

#[test]
fn source_must_match_the_operation_and_the_current_head() {
    let (mut object, mut confirmed, live) = fixture(RestoreSource::Trash);
    confirmed.source_version = 2;
    confirmed.source_sha256 = sha(OLD);
    refused(&object, &confirmed, &live, OLD, RestoreError::InvalidSource);
    object.versions.insert(8, sha(NEW));
    refused(&object, &confirmed, &live, OLD, RestoreError::StaleHead);

    let (object, mut confirmed, live) = fixture(RestoreSource::History);
    confirmed.source_version = 7;
    refused(&object, &confirmed, &live, OLD, RestoreError::InvalidSource);
    confirmed.source_version = 3;
    refused(
        &object,
        &confirmed,
        &live,
        OLD,
        RestoreError::MissingSnapshot,
    );
}

#[test]
fn verify_bytes_even_when_both_digests_agree() {
    let (mut object, mut confirmed, live) = fixture(RestoreSource::History);
    refused(&object, &confirmed, &live, NEW, RestoreError::CorruptDigest);
    confirmed.source_sha256 = sha(NEW);
    refused(&object, &confirmed, &live, NEW, RestoreError::CorruptDigest);
    confirmed.source_sha256 = "bad".into();
    object.versions.insert(2, "bad".into());
    refused(&object, &confirmed, &live, OLD, RestoreError::CorruptDigest);
    object.versions.insert(2, String::new());
    refused(&object, &confirmed, &live, OLD, RestoreError::MissingDigest);
}

#[test]
fn exhausted_counters_never_wrap_or_partially_restore() {
    let (mut object, mut confirmed, live) = fixture(RestoreSource::History);
    object.versions.insert(u64::MAX, sha(NEW));
    confirmed.head_version = u64::MAX;
    refused(
        &object,
        &confirmed,
        &live,
        OLD,
        RestoreError::CounterExhausted,
    );
    let (mut object, mut confirmed, live) = fixture(RestoreSource::Trash);
    object.restore_epoch = u64::MAX;
    confirmed.restore_epoch = u64::MAX;
    refused(
        &object,
        &confirmed,
        &live,
        NEW,
        RestoreError::CounterExhausted,
    );
}
