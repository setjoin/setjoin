#![forbid(unsafe_code)]

use offline_core::transfer_policy::{
    Chunk, Failure, Limits, Network, ObjectId, Quota, QuotaLevel, Refusal, Scope, State,
    TransferPolicy, UploadId, UploadPlan,
};
use sha2::{Digest, Sha256};

const WIFI: Network = Network::Online {
    metered: false,
    roaming: false,
};
const METERED: Network = Network::Online {
    metered: true,
    roaming: false,
};
const ROAMING: Network = Network::Online {
    metered: true,
    roaming: true,
};

fn upload(space: &str, operation: &str) -> UploadId {
    UploadId {
        scope: Scope {
            account_id: "alice".into(),
            space_id: space.into(),
        },
        object_id: ObjectId("report".into()),
        operation_id: operation.into(),
    }
}

fn quota(limit: u64) -> Quota {
    Quota { used: 0, limit }
}

fn policy(id: &UploadId) -> Result<TransferPolicy, Refusal> {
    let limits = Limits {
        allow_roaming: false,
        allow_metered: true,
        bytes_per_second: u64::MAX,
        metered_bytes: u64::MAX,
    };
    let mut policy = TransferPolicy::new(id.scope.account_id.clone(), quota(u64::MAX), limits);
    policy.register_space(&id.scope, quota(u64::MAX))?;
    Ok(policy)
}

fn chunk(tag: u8, bytes: u64) -> Chunk {
    Chunk {
        sha256: [tag; 32],
        bytes,
    }
}

fn plan(bytes: u64) -> UploadPlan {
    UploadPlan {
        file_sha256: [1; 32],
        storage_growth: bytes,
        missing: vec![chunk(1, bytes)],
    }
}

#[test]
fn partial_edit_sends_one_changed_chunk_and_verifies_the_assembled_file() -> Result<(), Refusal> {
    const SIZE: usize = 4 * 1024 * 1024;
    let id = upload("team", "edit");
    let mut policy = policy(&id)?;
    let mut remote = vec![0_u8; 3 * SIZE];
    let mut target = remote.clone();
    target[SIZE + 17] = 42;
    let changed = &target[SIZE..2 * SIZE];
    let digest: [u8; 32] = Sha256::digest(&target).into();
    let missing = Chunk {
        sha256: Sha256::digest(changed).into(),
        bytes: SIZE as u64,
    };
    policy.set_quotas(&id.scope, 0, 0)?;
    policy.start(
        &id,
        UploadPlan {
            file_sha256: digest,
            storage_growth: 0,
            missing: vec![missing],
        },
    )?;
    assert_eq!(policy.finish(&id, WIFI, digest), Err(Refusal::Incomplete));
    let grant = policy.dispatch(&id, WIFI, 0)?;
    assert_eq!(grant.chunk, missing);
    assert_eq!((grant.offset, grant.bytes), (0, SIZE as u64));
    policy.acknowledge(&grant, grant.bytes)?;
    assert_eq!(policy.dispatch(&id, WIFI, 1), Err(Refusal::ReadyToVerify));
    assert_eq!(
        policy.finish(&id, WIFI, Sha256::digest(&remote).into()),
        Err(Refusal::Integrity)
    );
    assert_eq!(
        policy.failed_files(&id.scope).collect::<Vec<_>>(),
        vec![(&id, Failure::Integrity)]
    );
    remote[SIZE..2 * SIZE].copy_from_slice(changed);
    policy.finish(&id, WIFI, Sha256::digest(&remote).into())?;
    assert_eq!(target, remote);
    let progress = policy.progress(&id)?;
    assert_eq!(
        (progress.dispatched, progress.confirmed),
        (SIZE as u64, SIZE as u64)
    );
    assert_eq!(progress.state, State::Completed);
    assert_eq!(policy.failed_files(&id.scope).count(), 0);
    assert_eq!(policy.finish(&id, WIFI, digest), Err(Refusal::Completed));
    assert_eq!(policy.start(&id, plan(1)), Err(Refusal::AlreadyRegistered));
    assert_eq!(policy.dispatch(&id, WIFI, 2), Err(Refusal::Completed));
    Ok(())
}

#[test]
fn reservations_are_atomic_and_scoped_to_the_account_and_space() -> Result<(), Refusal> {
    let a = upload("team", "a");
    let b = upload("personal", "b");
    let mut policy = policy(&a)?;
    policy.set_quotas(&a.scope, 10, 6)?;
    policy.register_space(&b.scope, quota(4))?;
    let mut other = a.clone();
    other.scope.account_id = "bob".into();
    assert_eq!(
        policy.register_space(&other.scope, quota(10)),
        Err(Refusal::WrongScope)
    );
    assert_eq!(policy.start(&other, plan(1)), Err(Refusal::WrongScope));
    assert_eq!(
        policy.start(&a, plan(7)),
        Err(Refusal::Quota {
            level: QuotaLevel::Space,
            shortfall: 1,
        })
    );
    policy.start(&a, plan(6))?;
    assert_eq!(policy.progress(&other), Err(Refusal::WrongScope));
    let mut wrong = a.clone();
    wrong.scope = b.scope.clone();
    assert_eq!(policy.dispatch(&wrong, WIFI, 0), Err(Refusal::WrongScope));
    wrong = a.clone();
    wrong.object_id = ObjectId("different".into());
    assert_eq!(policy.set_paused(&wrong, true), Err(Refusal::WrongScope));
    assert_eq!(
        policy.start(&b, plan(5)),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 1,
        })
    );
    policy.start(&b, plan(4))?;
    assert_eq!(
        policy.register_space(&b.scope, quota(99)),
        Err(Refusal::AlreadyRegistered)
    );
    policy.set_quotas(&b.scope, 9, 3)?;
    assert_eq!(
        policy.dispatch(&a, WIFI, 1),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 1,
        })
    );
    policy.set_quotas(&b.scope, 10, 3)?;
    assert_eq!(
        policy.dispatch(&b, WIFI, 1),
        Err(Refusal::Quota {
            level: QuotaLevel::Space,
            shortfall: 1,
        })
    );
    let grant = policy.dispatch(&a, WIFI, 1)?;
    policy.acknowledge(&grant, 6)?;
    policy.finish(&a, WIFI, [1; 32])?;
    policy.set_quotas(&b.scope, 10, 4)?;
    assert_eq!(policy.dispatch(&b, WIFI, 1)?.bytes, 4);
    Ok(())
}

#[test]
fn cancellation_releases_storage_once_and_keeps_metered_spend() -> Result<(), Refusal> {
    let a = upload("team", "old");
    let b = upload("team", "replacement");
    let mut policy = policy(&a)?;
    policy.limits.metered_bytes = 4;
    policy.start(&a, plan(4))?;
    let grant = policy.dispatch(&a, METERED, 0)?;
    assert_eq!(policy.cancel(&a), Err(Refusal::InFlight));
    policy.acknowledge(&grant, 2)?;
    policy.set_paused(&a, true)?;
    policy.set_quotas(&a.scope, 2, 2)?;
    assert_eq!(policy.dispatch(&a, WIFI, 1), Err(Refusal::Paused));
    policy.cancel(&a)?;
    assert_eq!(policy.cancel(&a), Err(Refusal::Cancelled));
    assert_eq!(policy.set_paused(&a, false), Err(Refusal::Cancelled));
    assert_eq!(policy.acknowledge(&grant, 2), Err(Refusal::InvalidAck));
    assert_eq!(policy.start(&a, plan(2)), Err(Refusal::AlreadyRegistered));
    policy.start(&b, plan(2))?;
    assert_eq!(
        policy.dispatch(&b, METERED, 1),
        Err(Refusal::MeteredBudget { shortfall: 2 })
    );
    let grant = policy.dispatch(&b, WIFI, 1)?;
    policy.acknowledge(&grant, 2)?;
    policy.finish(&b, WIFI, [1; 32])?;
    assert_eq!(policy.cancel(&b), Err(Refusal::Completed));
    Ok(())
}

#[test]
fn user_pause_precedes_link_changes_and_preserves_confirmed_prefixes() -> Result<(), Refusal> {
    let id = upload("team", "resume");
    let mut policy = policy(&id)?;
    let mut edit = plan(8);
    edit.missing = vec![chunk(1, 3), chunk(2, 5), chunk(1, 3)];
    policy.start(&id, edit)?;
    let first = policy.dispatch(&id, WIFI, 0)?;
    assert_eq!(policy.dispatch(&id, WIFI, 0), Err(Refusal::InFlight));
    policy.set_paused(&id, true)?;
    policy.acknowledge(&first, 3)?;
    assert_eq!(policy.acknowledge(&first, 3), Err(Refusal::InvalidAck));
    policy.limits.allow_metered = false;
    for network in [Network::Offline, ROAMING, METERED, WIFI] {
        assert_eq!(policy.dispatch(&id, network, 1), Err(Refusal::Paused));
    }
    policy.set_paused(&id, false)?;
    assert_eq!(
        policy.dispatch(&id, Network::Offline, 1),
        Err(Refusal::Offline)
    );
    assert_eq!(policy.dispatch(&id, ROAMING, 1), Err(Refusal::Roaming));
    policy.limits.allow_roaming = true;
    assert_eq!(policy.dispatch(&id, ROAMING, 1), Err(Refusal::Metered));
    policy.limits.allow_metered = true;
    let second = policy.dispatch(&id, ROAMING, 1)?;
    assert_eq!(second.chunk, chunk(2, 5));
    assert_eq!(policy.acknowledge(&second, 6), Err(Refusal::InvalidAck));
    assert_eq!(policy.progress(&id)?.confirmed, 3);
    policy.acknowledge(&second, 2)?;
    let partial = policy.progress(&id)?;
    assert_eq!((partial.confirmed, partial.completed_chunks), (5, 1));
    assert_eq!(partial.failure, Some(Failure::Interrupted));
    assert_eq!(policy.failed_files(&upload("other", "x").scope).count(), 0);
    let retry = policy.dispatch(&id, WIFI, 2)?;
    assert_eq!(
        (retry.chunk, retry.offset, retry.bytes),
        (chunk(2, 5), 2, 3)
    );
    policy.acknowledge(&retry, 0)?;
    let current = policy.dispatch(&id, WIFI, 3)?;
    assert_eq!(policy.acknowledge(&retry, 3), Err(Refusal::InvalidAck));
    assert_eq!(policy.finish(&id, WIFI, [1; 32]), Err(Refusal::InFlight));
    policy.acknowledge(&current, 3)?;
    let done = policy.progress(&id)?;
    assert_eq!(
        (done.total_missing, done.confirmed, done.dispatched),
        (8, 8, 14)
    );
    assert_eq!(done.completed_chunks, 2);
    assert_eq!(done.failure, None);
    policy.set_paused(&id, true)?;
    assert_eq!(policy.finish(&id, WIFI, [1; 32]), Err(Refusal::Paused));
    policy.set_paused(&id, false)?;
    policy.finish(&id, WIFI, [1; 32])
}

#[test]
fn rate_and_metered_spend_are_shared_across_spaces_and_survive_retries() -> Result<(), Refusal> {
    let a = upload("team", "a");
    let b = upload("other", "b");
    let mut policy = policy(&a)?;
    policy.register_space(&b.scope, quota(10))?;
    policy.limits.bytes_per_second = 4;
    policy.limits.metered_bytes = 5;
    policy.start(&a, plan(3))?;
    policy.start(&b, plan(8))?;
    let first = policy.dispatch(&a, METERED, 10)?;
    let last = policy.dispatch(&b, METERED, 10)?;
    assert_eq!((first.bytes, last.bytes), (3, 1));
    policy.acknowledge(&first, 0)?;
    policy.acknowledge(&last, 1)?;
    assert_eq!(
        policy.dispatch(&a, WIFI, 10),
        Err(Refusal::Throttled { retry_at: 11 })
    );
    assert_eq!(policy.dispatch(&a, WIFI, 9), Err(Refusal::ClockRollback));
    let retry = policy.dispatch(&a, METERED, 11)?;
    assert_eq!(retry.bytes, 1);
    policy.acknowledge(&retry, 1)?;
    assert_eq!(
        policy.dispatch(&a, METERED, 11),
        Err(Refusal::MeteredBudget { shortfall: 2 })
    );
    policy.limits.metered_bytes = 3;
    assert_eq!(
        policy.dispatch(&b, METERED, 11),
        Err(Refusal::MeteredBudget { shortfall: 9 })
    );
    let free = policy.dispatch(&b, WIFI, 11)?;
    assert_eq!((free.offset, free.bytes), (1, 3));
    policy.acknowledge(&free, 3)?;
    policy.limits.bytes_per_second = 0;
    assert_eq!(
        policy.dispatch(&b, WIFI, 12),
        Err(Refusal::BandwidthDisabled)
    );
    policy.limits.bytes_per_second = 2;
    policy.limits.metered_bytes = 7;
    let final_range = policy.dispatch(&a, METERED, 12)?;
    assert_eq!((final_range.offset, final_range.bytes), (1, 2));
    policy.acknowledge(&final_range, 2)?;
    policy.finish(&a, METERED, [1; 32])
}

#[test]
fn invalid_manifests_and_extreme_counters_fail_without_partial_mutation() -> Result<(), Refusal> {
    let id = upload("team", "max");
    let mut policy = policy(&id)?;
    assert_eq!(policy.start(&id, plan(0)), Err(Refusal::InvalidPlan));
    let mut inconsistent = plan(2);
    inconsistent.missing.push(chunk(1, 3));
    assert_eq!(policy.start(&id, inconsistent), Err(Refusal::InvalidPlan));
    let mut oversized = plan(u64::MAX);
    oversized.missing.push(chunk(2, 1));
    assert_eq!(policy.start(&id, oversized), Err(Refusal::Overflow));
    policy.start(&id, plan(u64::MAX))?;
    let other = upload("team", "another");
    assert_eq!(
        policy.start(&other, plan(1)),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 1,
        })
    );
    policy.set_quotas(&id.scope, 0, 0)?;
    assert_eq!(
        policy.start(&other, plan(u64::MAX)),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 2 * u128::from(u64::MAX),
        })
    );
    policy.set_quotas(&id.scope, u64::MAX, u64::MAX)?;
    let grant = policy.dispatch(&id, METERED, 0)?;
    policy.acknowledge(&grant, 0)?;
    let before = policy.progress(&id)?;
    assert_eq!(policy.dispatch(&id, WIFI, 1), Err(Refusal::Overflow));
    assert_eq!(policy.progress(&id)?, before);
    assert_eq!(
        policy.dispatch(&id, METERED, 1),
        Err(Refusal::MeteredBudget {
            shortfall: u128::from(u64::MAX),
        })
    );
    Ok(())
}

#[test]
fn no_missing_bytes_need_no_bandwidth_and_time_never_wraps() -> Result<(), Refusal> {
    let id = upload("team", "deduplicated");
    let mut policy = policy(&id)?;
    let mut reused = plan(1);
    reused.missing.clear();
    policy.start(&id, reused)?;
    policy.limits.bytes_per_second = 0;
    assert_eq!(policy.dispatch(&id, WIFI, 0), Err(Refusal::ReadyToVerify));
    policy.finish(&id, WIFI, [1; 32])?;
    assert_eq!(policy.progress(&id)?.dispatched, 0);
    let next = upload("team", "next");
    policy.start(&next, plan(2))?;
    policy.limits.bytes_per_second = 1;
    let first = policy.dispatch(&next, WIFI, u64::MAX)?;
    policy.acknowledge(&first, 1)?;
    assert_eq!(
        policy.dispatch(&next, WIFI, u64::MAX),
        Err(Refusal::Overflow)
    );
    assert_eq!(policy.progress(&next)?.confirmed, 1);
    Ok(())
}
