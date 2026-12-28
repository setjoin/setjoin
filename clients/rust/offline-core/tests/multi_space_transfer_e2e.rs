//! In-memory Drive sync flows. The host supplies grants, receipts and cloud metadata.

use offline_core::multi_space::{
    Access, Content, FolderState, Location, MultiSpace, RootKey, SpaceKey, SyncError, Target,
    Upload, UploadPlan,
};
use offline_core::on_demand::{CacheError, CloudFile, FileRecord, State};
use offline_core::transfer_policy::{
    self, Chunk, Failure, Limits, Network, ObjectId, Quota, QuotaLevel, Refusal, Scope,
    TransferPolicy, UploadId,
};
use sha2::{Digest, Sha256};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FILE: &str = "report.txt";
const DATA: &[u8] = b"abcdef";
const WIFI: Network = Network::Online {
    metered: false,
    roaming: false,
};
const METERED: Network = Network::Online {
    metered: true,
    roaming: false,
};

fn register(sync: &mut MultiSpace, space: &str) -> Test<RootKey> {
    let key = RootKey {
        space: SpaceKey::new("https://drive.example.test", "alice", space)?,
        root_id: "root".into(),
    };
    let target = Target {
        space: key.space.clone(),
        object_id: "folder".into(),
        display_name: "Reports".into(),
        access: Access::ReadWrite,
    };
    sync.register(
        key.clone(),
        target,
        Location {
            path: &format!("/sync/{space}"),
            state: FolderState::Clear,
        },
    )?;
    Ok(key)
}

fn roots() -> Test<(MultiSpace, RootKey, RootKey)> {
    let mut sync = MultiSpace::default();
    let team = register(&mut sync, "team")?;
    let personal = register(&mut sync, "personal")?;
    Ok((sync, team, personal))
}

fn edit(root: &RootKey, operation: &str) -> UploadId {
    let (_, account, space) = root.space.parts();
    UploadId {
        scope: Scope {
            account_id: account.into(),
            space_id: space.into(),
        },
        object_id: ObjectId("report".into()),
        operation_id: operation.into(),
    }
}

fn content(bytes: &[u8]) -> Content {
    Content {
        sha256: Sha256::digest(bytes).into(),
        size: bytes.len() as u64,
    }
}

fn pending(sync: &MultiSpace, root: &RootKey) -> Test<Upload> {
    match sync.plan_upload(root, FILE, content(DATA))? {
        UploadPlan::Transfer(upload) => Ok(upload),
        plan => Err(format!("expected a pending transfer, got {plan:?}").into()),
    }
}

fn plan() -> transfer_policy::UploadPlan {
    let file = content(DATA);
    transfer_policy::UploadPlan {
        file_sha256: file.sha256,
        storage_growth: file.size,
        missing: vec![Chunk {
            sha256: file.sha256,
            bytes: file.size,
        }],
    }
}

fn policy(scope: &Scope) -> Test<TransferPolicy> {
    let limits = Limits {
        allow_roaming: false,
        allow_metered: true,
        bytes_per_second: 4,
        metered_bytes: 5,
    };
    let mut policy = TransferPolicy::new(
        scope.account_id.clone(),
        Quota { used: 0, limit: 12 },
        limits,
    );
    policy.register_space(scope, Quota { used: 0, limit: 6 })?;
    Ok(policy)
}

fn cloud(id: &UploadId, version: u64, bytes: &[u8]) -> CloudFile {
    let file = content(bytes);
    CloudFile {
        scope: id.scope.clone(),
        object_id: id.object_id.clone(),
        filename: FILE.into(),
        version,
        size: file.size,
        sha256: file.sha256,
    }
}

#[test]
fn interrupted_upload_resumes_at_the_receipt_and_round_trips_on_demand() -> Test {
    let (mut sync, team, personal) = roots()?;
    let id = edit(&team, "publish");
    let mut policy = policy(&id.scope)?;
    let upload = pending(&sync, &team)?;
    policy.start(&id, plan())?;

    let first = policy.dispatch(&id, METERED, 10)?;
    assert_eq!((first.offset, first.bytes), (0, 4));
    let mut received = DATA[..2].to_vec();
    policy.acknowledge(&first, received.len() as u64)?;
    let progress = policy.progress(&id)?;
    assert_eq!((progress.dispatched, progress.confirmed), (4, 2));
    assert_eq!(progress.failure, Some(Failure::Interrupted));
    sync.acknowledge(&team, upload, progress.confirmed)?;
    sync.set_excluded(&team, FILE, true)?;
    assert!(matches!(
        sync.plan_upload(&team, FILE, content(DATA))?,
        UploadPlan::Excluded
    ));
    assert_eq!(pending(&sync, &personal)?.offset(), 0);
    sync.set_excluded(&team, FILE, false)?;
    assert_eq!(
        policy.finish(&id, WIFI, content(DATA).sha256),
        Err(Refusal::Incomplete)
    );

    let resume = pending(&sync, &team)?;
    let retry = policy.dispatch(&id, WIFI, 11)?;
    assert_eq!(retry.offset, resume.offset());
    assert_eq!((retry.offset, retry.bytes), (2, 4));
    let start = retry.offset as usize;
    received.extend_from_slice(&DATA[start..start + retry.bytes as usize]);
    policy.acknowledge(&retry, retry.bytes)?;
    assert_eq!(
        policy.finish(&id, WIFI, content(b"broken").sha256),
        Err(Refusal::Integrity)
    );
    assert_eq!(pending(&sync, &team)?.offset(), 2);
    policy.finish(&id, WIFI, content(&received).sha256)?;
    let done = policy.progress(&id)?;
    assert_eq!(done.state, transfer_policy::State::Completed);
    assert_eq!(done.failure, None);
    sync.acknowledge(&team, resume, done.confirmed)?;
    assert!(matches!(
        sync.plan_upload(&team, FILE, content(DATA))?,
        UploadPlan::Current
    ));
    assert_eq!(pending(&sync, &personal)?.offset(), 0);

    let mut record = FileRecord::placeholder(&id.scope, cloud(&id, 1, &received), 100)?;
    let mut file = record.session(&id.scope)?;
    assert_eq!(file.open(20).unwrap_err(), CacheError::CloudOnly);
    let download = file.begin(21)?;
    file.append(22, &download, &received[..2], 2)?;
    assert_eq!(file.listing(22)?.state, State::Hydrating { received: 2 });
    assert_eq!(file.open(22).unwrap_err(), CacheError::CloudOnly);
    file.append(23, &download, &received[2..], 4)?;
    file.finish(24, &download)?;
    let handle = file.open(25)?;
    assert_eq!(file.read(25, &handle)?, DATA);
    Ok(())
}

#[test]
fn spaces_share_dispatch_caps_but_cannot_settle_each_others_work() -> Test {
    let (mut sync, team, personal) = roots()?;
    let a = edit(&team, "first");
    let b = edit(&personal, "second");
    let mut policy = policy(&a.scope)?;
    policy.register_space(&b.scope, Quota { used: 0, limit: 6 })?;
    policy.start(&a, plan())?;
    policy.start(&b, plan())?;
    assert_eq!(
        policy.cancel(&edit(&personal, "first")),
        Err(Refusal::WrongScope)
    );
    let wrong_root = pending(&sync, &team)?;
    assert_eq!(
        sync.acknowledge(&personal, wrong_root, 2),
        Err(SyncError::Stale)
    );

    assert_eq!(
        policy.dispatch(&a, Network::Offline, 1),
        Err(Refusal::Offline)
    );
    let roaming = Network::Online {
        metered: false,
        roaming: true,
    };
    assert_eq!(policy.dispatch(&a, roaming, 1), Err(Refusal::Roaming));
    let grant = policy.dispatch(&a, METERED, 1)?;
    assert_eq!(grant.bytes, 4);
    policy.acknowledge(&grant, 0)?;
    assert_eq!(
        policy.failed_files(&a.scope).collect::<Vec<_>>(),
        vec![(&a, Failure::Interrupted)]
    );
    assert_eq!(policy.failed_files(&b.scope).count(), 0);
    assert_eq!(
        policy.dispatch(&b, WIFI, 1),
        Err(Refusal::Throttled { retry_at: 2 })
    );

    let last = policy.dispatch(&b, METERED, 2)?;
    assert_eq!((last.offset, last.bytes), (0, 1));
    policy.acknowledge(&last, 1)?;
    assert_eq!(
        policy.dispatch(&a, METERED, 2),
        Err(Refusal::MeteredBudget { shortfall: 6 })
    );
    assert_eq!(
        policy.dispatch(&b, METERED, 3),
        Err(Refusal::MeteredBudget { shortfall: 5 })
    );
    let next = policy.dispatch(&b, WIFI, 3)?;
    assert_eq!((next.offset, next.bytes), (1, 4));
    policy.acknowledge(&next, next.bytes)?;
    assert_eq!(policy.progress(&a)?.confirmed, 0);
    assert_eq!(policy.progress(&b)?.confirmed, 5);
    Ok(())
}

#[test]
fn quota_refusals_leave_room_for_other_spaces_and_cancellation_releases_storage() -> Test {
    let (_, team, personal) = roots()?;
    let a = edit(&team, "team-edit");
    let b = edit(&personal, "personal-edit");
    let mut policy = policy(&a.scope)?;
    policy.register_space(&b.scope, Quota { used: 0, limit: 6 })?;
    policy.set_quotas(&a.scope, 12, 5)?;
    assert_eq!(
        policy.start(&a, plan()),
        Err(Refusal::Quota {
            level: QuotaLevel::Space,
            shortfall: 1
        })
    );
    policy.start(&b, plan())?;
    policy.set_quotas(&a.scope, 10, 6)?;
    assert_eq!(
        policy.start(&a, plan()),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 2
        })
    );
    policy.set_quotas(&a.scope, 12, 6)?;
    policy.start(&a, plan())?;
    policy.set_quotas(&b.scope, 11, 6)?;
    assert_eq!(
        policy.dispatch(&a, WIFI, 1),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 1
        })
    );
    policy.cancel(&b)?;
    let grant = policy.dispatch(&a, WIFI, 1)?;
    assert_eq!(grant.bytes, 4);
    policy.acknowledge(&grant, 4)?;
    policy.set_quotas(&b.scope, 12, 6)?;
    policy.start(&edit(&personal, "replacement"), plan())?;
    assert_eq!(policy.dispatch(&b, WIFI, 2), Err(Refusal::Cancelled));
    Ok(())
}

#[test]
fn revocation_fences_the_root_shortcut_and_cached_copy_only_in_its_space() -> Test {
    let (mut sync, team, personal) = roots()?;
    let target = sync.root(&team)?.subtree.clone();
    sync.add_shortcut(&personal, "shared", target.clone())?;
    assert_eq!(sync.shortcut(&personal, "shared")?, &target);
    let outstanding = pending(&sync, &team)?;
    let a = edit(&team, "team-edit");
    let b = edit(&personal, "personal-edit");
    let mut team_record = FileRecord::placeholder(&a.scope, cloud(&a, 1, DATA), 100)?;
    let mut personal_record = FileRecord::placeholder(&b.scope, cloud(&b, 1, DATA), 100)?;
    assert!(matches!(
        team_record.session(&b.scope),
        Err(CacheError::WrongScope)
    ));
    let mut shared = team_record.session(&a.scope)?;
    let mut own = personal_record.session(&b.scope)?;
    let fetch = shared.begin(1)?;
    let other = own.begin(1)?;
    shared.append(2, &fetch, DATA, 6)?;
    assert_eq!(own.finish(2, &fetch), Err(CacheError::Stale));
    shared.finish(3, &fetch)?;
    shared.set_pinned(4, true)?;
    let handle = shared.open(5)?;
    assert_eq!(shared.read(6, &handle)?, DATA);

    // The host applies the same revocation to the registry and the cache.
    sync.revoke(&SpaceKey::new(
        "https://DRIVE.example.test:443",
        "alice",
        "team",
    )?);
    shared.revoke();
    assert_eq!(
        sync.acknowledge(&team, outstanding, 6),
        Err(SyncError::Revoked)
    );
    assert_eq!(sync.shortcut(&personal, "shared"), Err(SyncError::Revoked));
    assert_eq!(shared.read(7, &handle), Err(CacheError::AccessDenied));
    assert_eq!(pending(&sync, &personal)?.offset(), 0);
    own.append(7, &other, DATA, 6)?;
    own.finish(8, &other)?;
    assert_eq!(own.read(9, &handle), Err(CacheError::Stale));
    let own_handle = own.open(9)?;
    assert_eq!(own.read(9, &own_handle)?, DATA);
    Ok(())
}

#[test]
fn failed_fetches_preserve_the_pinned_version_until_verified_refresh_or_expiry() -> Test {
    let (_, team, _) = roots()?;
    let id = edit(&team, "refresh");
    let mut record = FileRecord::placeholder(&id.scope, cloud(&id, 1, DATA), 100)?;
    let mut file = record.session(&id.scope)?;
    let initial = file.begin(1)?;
    file.append(2, &initial, DATA, 6)?;
    file.finish(3, &initial)?;
    file.set_pinned(4, true)?;
    let updated = b"second";
    file.update_cloud(5, cloud(&id, 2, updated))?;
    let short = file.begin(6)?;
    assert_eq!(
        file.append(7, &short, updated, 5),
        Err(CacheError::DiskFull)
    );
    let corrupt = file.begin(8)?;
    assert_eq!(file.finish(9, &short), Err(CacheError::Stale));
    file.append(10, &corrupt, DATA, 6)?;
    assert_eq!(file.finish(11, &corrupt), Err(CacheError::Integrity));
    let listing = file.listing(12)?;
    assert_eq!(listing.state, State::Pinned);
    assert_eq!(listing.cloud.version, 2);
    assert_eq!(listing.local_version, Some(1));
    let old = file.open(13)?;
    assert_eq!(file.read(13, &old)?, DATA);
    drop(old);

    let retry = file.begin(14)?;
    file.append(15, &retry, updated, 6)?;
    file.finish(16, &retry)?;
    assert_eq!(file.listing(17)?.local_version, Some(2));
    assert_eq!(file.dehydrate(18), Err(CacheError::Pinned));
    let current = file.open(99)?;
    assert_eq!(file.read(99, &current)?, updated);
    assert_eq!(file.read(100, &current), Err(CacheError::AccessDenied));
    let mut restarted = record.session(&id.scope)?;
    assert_eq!(restarted.open(99).unwrap_err(), CacheError::AccessDenied);
    Ok(())
}
