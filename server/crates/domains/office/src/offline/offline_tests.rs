use super::*;
use serde_json::json;
use std::time::{Duration, UNIX_EPOCH};

const BASE_SHA: &str = "9599915bd8cd62b6b42e6c37b5b681a76991a7c5be1fde9971278ce65b99d550";
const LOCAL_SHA: &str = "25bf8e1a2393f1108d37029b3df5593236c755742ec93465bbafa9b290bddcf6";

fn access() -> Access {
    let now = UNIX_EPOCH + Duration::from_secs(1_718_409_600); // 2024-06-15 UTC
    let active = Owner {
        user_id: ActorId::new(7).unwrap(),
        account_id: MailboxId::new(13).unwrap(),
    };
    Access {
        active,
        now,
        policy: Policy::Allowed(Grant {
            owner: active,
            space_id: SpaceId::new(17).unwrap(),
            node_id: NodeId::new(34).unwrap(),
            version_id: VersionId::new(65).unwrap(),
            expires_at: now + Duration::from_secs(60),
        }),
    }
}

fn launch() -> Launch {
    Launch(json!({
        "actorUserId": 7, "spaceId": 17, "fileNodeId": 34, "versionId": 65,
        "canWrite": true, "size": 9, "contentSha256": BASE_SHA
    }))
}

fn copy() -> OfflineCopy {
    OfflineCopy::admit(access(), &launch(), b"confirmed").unwrap()
}

fn edited() -> OfflineCopy {
    let mut doc = copy();
    doc.stage(access(), b"local", 5).unwrap();
    doc.commit(access()).unwrap();
    doc
}

fn assert_copies(doc: &mut OfflineCopy) {
    let view = doc.preview(access()).unwrap();
    assert_eq!(view.grant, access().grant().unwrap());
    assert_eq!(view.base.bytes, b"confirmed");
    assert_eq!(view.base.sha256, Digest::from_hex(BASE_SHA).unwrap());
    let local = view.local.unwrap();
    assert_eq!(local.bytes, b"local");
    assert_eq!(local.sha256, Digest::from_hex(LOCAL_SHA).unwrap());
}

#[test]
fn offline_permission_is_explicit_and_pinned_to_the_projected_version() {
    let a = access();
    for (policy, error) in [
        (Policy::Denied, Error::Denied),
        (Policy::Revoked, Error::Revoked),
    ] {
        assert_eq!(
            OfflineCopy::admit(Access { policy, ..a }, &launch(), b"confirmed").err(),
            Some(error)
        );
    }
    for field in [
        "actorUserId",
        "spaceId",
        "fileNodeId",
        "versionId",
        "canWrite",
    ] {
        let mut wrong = launch();
        wrong.0[field] = json!(99);
        assert_eq!(
            OfflineCopy::admit(a, &wrong, b"confirmed").err(),
            Some(Error::InvalidProjection)
        );
    }
    for bytes in [b"corrupted".as_slice(), b"partial"] {
        assert_eq!(
            OfflineCopy::admit(a, &launch(), bytes).err(),
            Some(Error::Integrity)
        );
    }
    let mut doc = copy();
    let view = doc.preview(a).unwrap();
    assert_eq!(view.grant, a.grant().unwrap());
    assert_eq!(view.base.sha256, Digest::from_hex(BASE_SHA).unwrap());
    assert!(view.local.is_none());
    assert_eq!(doc.reconnect(a, &launch()).err(), Some(Error::NoChanges));
}

#[test]
fn restart_discards_only_unpublished_bytes_and_never_uploads_a_pending_edit() {
    let a = access();
    let mut doc = copy();
    doc.stage(a, b"first", 5).unwrap();
    doc.recover(a).unwrap();
    assert!(doc.preview(a).unwrap().local.is_none());
    assert_eq!(doc.commit(a), Err(Error::NoPendingWrite));

    let mut doc = edited();
    doc.stage(a, b"replacement", 11).unwrap();
    assert_copies(&mut doc);
    assert_eq!(doc.stage(a, b"overwrite", 9), Err(Error::PendingWrite));
    assert_eq!(doc.reconnect(a, &launch()).err(), Some(Error::PendingWrite));
    doc.recover(a).unwrap();
    doc.recover(a).unwrap();
    assert_copies(&mut doc);
    let upload = doc.reconnect(a, &launch()).unwrap();
    assert_eq!(upload.expected_base, VersionId::new(65).unwrap());
    assert_eq!(upload.edit.bytes, b"local");
    assert_eq!(upload.edit.sha256, Digest::from_hex(LOCAL_SHA).unwrap());
}

#[test]
fn disk_full_and_torn_temp_keep_the_last_good_edit() {
    let a = access();
    let mut doc = edited();
    assert_eq!(doc.stage(a, b"updated", 6), Err(Error::DiskFull));
    assert_eq!(doc.commit(a), Err(Error::NoPendingWrite));
    assert_copies(&mut doc);
    doc.stage(a, b"updated", 7).unwrap();
    if let State::Staged(temp) = &mut doc.state {
        temp.bytes.truncate(1);
    }
    assert_eq!(doc.commit(a), Err(Error::Integrity));
    doc.recover(a).unwrap();
    assert_copies(&mut doc);
    doc.stage(a, b"updated", 7).unwrap();
    doc.commit(a).unwrap();
    doc.recover(a).unwrap();
    assert_eq!(doc.preview(a).unwrap().local.unwrap().bytes, b"updated");
}

#[test]
fn concurrent_edit_freezes_both_copies_and_returns_stable_receipts() {
    let mut doc = edited();
    let mut head = launch();
    head.0["versionId"] = json!(66);
    head.0["size"] = json!(5);
    head.0["contentSha256"] =
        json!("d9298a10d1b0735837dc4bd85dac641b0f3cef27a47e5d53a54f2f3f5b2fcffa");
    let conflict = Error::Conflict(Conflict {
        base_version: VersionId::new(65).unwrap(),
        server_version: VersionId::new(66).unwrap(),
        base_sha256: Digest::from_hex(BASE_SHA).unwrap(),
        local_sha256: Digest::from_hex(LOCAL_SHA).unwrap(),
    });
    assert_eq!(doc.reconnect(access(), &head).err(), Some(conflict));
    let mut other = access();
    other.active.account_id = MailboxId::new(14).unwrap();
    assert_blocked(&mut doc, other, Error::WrongOwner);
    doc.recover(access()).unwrap();
    assert_eq!(doc.reconnect(access(), &launch()).err(), Some(conflict));
    assert_eq!(doc.stage(access(), b"overwrite", 9), Err(conflict));
    assert_copies(&mut doc);
}

fn assert_blocked(doc: &mut OfflineCopy, a: Access, error: Error) {
    assert_eq!(doc.reconnect(a, &launch()).err(), Some(error));
    assert_eq!(doc.preview(a).err(), Some(error));
    assert_eq!(doc.stage(a, b"other", 5), Err(error));
    assert_eq!(doc.commit(a), Err(error));
    assert_eq!(doc.recover(a), Err(error));
}

#[test]
fn expiry_is_exclusive_and_revocation_and_expiry_survive_stale_grant_replay() {
    let a = access();
    let expired = Access {
        now: a.grant().unwrap().expires_at,
        ..a
    };
    assert_eq!(
        OfflineCopy::admit(expired, &launch(), b"confirmed").err(),
        Some(Error::Expired)
    );
    let revoked = Access {
        policy: Policy::Revoked,
        ..a
    };
    for (invalid, error) in [(expired, Error::Expired), (revoked, Error::Revoked)] {
        let mut doc = edited();
        assert_blocked(&mut doc, invalid, error);
        assert_blocked(&mut doc, a, error);

        let mut doc = edited();
        doc.stage(a, b"updated", 7).unwrap();
        assert_eq!(doc.commit(invalid), Err(error));
        assert_blocked(&mut doc, a, error);
    }
}

#[test]
fn a_new_grant_cannot_extend_the_original_expiry() {
    let a = access();
    let original = a.grant().unwrap();
    let renewal = Grant {
        expires_at: original.expires_at + Duration::from_secs(60),
        ..original
    };
    let mut doc = edited();
    let mut renewed = Access {
        policy: Policy::Allowed(renewal),
        ..a
    };
    assert_eq!(doc.preview(renewed).err(), Some(Error::Denied));
    renewed.now = original.expires_at;
    assert_eq!(doc.preview(renewed).err(), Some(Error::Expired));
    assert_blocked(&mut doc, a, Error::Expired);
}

#[test]
fn switched_user_or_account_cannot_read_upload_or_discard_another_owners_edit() {
    let a = access();
    let mut doc = edited();
    for active in [
        Owner {
            user_id: ActorId::new(8).unwrap(),
            ..a.active
        },
        Owner {
            account_id: MailboxId::new(14).unwrap(),
            ..a.active
        },
    ] {
        let switched = Access { active, ..a };
        assert_eq!(
            OfflineCopy::admit(switched, &launch(), b"confirmed").err(),
            Some(Error::WrongOwner)
        );
        assert_blocked(&mut doc, switched, Error::WrongOwner);
        assert_blocked(
            &mut doc,
            Access {
                policy: Policy::Revoked,
                ..switched
            },
            Error::WrongOwner,
        );
    }
    let replacement = Grant {
        node_id: NodeId::new(35).unwrap(),
        ..a.grant().unwrap()
    };
    assert_blocked(
        &mut doc,
        Access {
            policy: Policy::Allowed(replacement),
            ..a
        },
        Error::Denied,
    );
    assert_blocked(
        &mut doc,
        Access {
            policy: Policy::Denied,
            ..a
        },
        Error::Denied,
    );
    assert_copies(&mut doc);
}

#[test]
fn reconnect_rechecks_write_access_file_and_digest_and_rejects_corrupt_local_data() {
    let mut doc = edited();
    let mut head = launch();
    head.0["canWrite"] = json!(false);
    assert_eq!(
        doc.reconnect(access(), &head).err(),
        Some(Error::InvalidProjection)
    );
    let mut head = launch();
    head.0["fileNodeId"] = json!(35);
    assert_eq!(
        doc.reconnect(access(), &head).err(),
        Some(Error::InvalidProjection)
    );
    let mut head = launch();
    head.0["contentSha256"] = json!(LOCAL_SHA);
    assert_eq!(doc.reconnect(access(), &head).err(), Some(Error::Integrity));
    assert_copies(&mut doc);
    doc.local.as_mut().unwrap().bytes.clear();
    assert_blocked(&mut doc, access(), Error::Integrity);
    let mut doc = edited();
    doc.base.bytes.clear();
    assert_blocked(&mut doc, access(), Error::Integrity);
}
