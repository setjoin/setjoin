//! F12 (#1119) transfer lifecycles through the public account controller.

use setjoin_contracts::ids::{ActorId, NodeId, OperationId, SpaceId};
use setjoin_drive::transfer_bandwidth_policy::{
    Chunk, Failure, Limits, Network, Quota, QuotaLevel, Refusal, State, TransferBandwidthPolicy,
    TransferId, UploadPlan,
};
use sha2::{Digest, Sha256};

const WIFI: Network = Network::Online {
    roaming: false,
    metered: false,
};
const METERED: Network = Network::Online {
    roaming: false,
    metered: true,
};

fn transfer(space: i64, tag: u8) -> TransferId {
    TransferId {
        account: ActorId::new(1).unwrap(),
        space: SpaceId::new(space).unwrap(),
        file: NodeId::new(i64::from(tag)).unwrap(),
        operation: OperationId([tag; 16]),
    }
}

fn policy(id: TransferId, account: Quota) -> TransferBandwidthPolicy {
    TransferBandwidthPolicy::new(
        id.account,
        account,
        Limits {
            allow_roaming: false,
            allow_metered: true,
            bytes_per_second: 4,
            metered_bytes: 5,
        },
    )
}

fn chunk(data: &[u8]) -> Chunk {
    Chunk {
        sha256: Sha256::digest(data).into(),
        bytes: u64::try_from(data.len()).unwrap(),
    }
}

fn upload(data: &[u8]) -> UploadPlan {
    let file = chunk(data);
    UploadPlan {
        file_bytes: file.bytes,
        file_sha256: file.sha256,
        storage_growth: file.bytes,
        missing: vec![file],
    }
}

#[test]
fn cancellation_releases_both_reservations_but_keeps_network_charges() -> Result<(), Refusal> {
    let a = transfer(10, 1);
    let b = transfer(20, 2);
    let replacement = transfer(10, 3);
    let mut p = policy(a, Quota { used: 5, limit: 12 });
    p.register_space(a.space, Quota { used: 2, limit: 6 })?;
    p.register_space(b.space, Quota { used: 3, limit: 10 })?;

    assert_eq!(
        p.start_or_resume(a, upload(b"abcde")),
        Err(Refusal::Quota {
            level: QuotaLevel::Space,
            shortfall: 1,
        })
    );
    assert_eq!(p.progress(a), Err(Refusal::UnknownTransfer));
    let initial = p.start_or_resume(a, upload(b"abcd"))?;
    assert_eq!(p.start_or_resume(a, upload(b"abcd"))?, initial);
    assert_eq!(
        p.start_or_resume(b, upload(b"wxyz")),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 1,
        })
    );
    p.start_or_resume(b, upload(b"xyz"))?;

    let grant = p.dispatch(a, METERED, 7)?;
    assert_eq!(grant.bytes, 4);
    assert_eq!(p.cancel(a), Err(Refusal::InFlight));
    p.acknowledge(grant, 1)?;
    p.cancel(a)?;
    assert_eq!(
        p.start_or_resume(a, upload(b"abcd")),
        Err(Refusal::Cancelled)
    );
    p.start_or_resume(replacement, upload(b"1234"))?;
    assert_eq!(
        p.dispatch(b, WIFI, 7),
        Err(Refusal::Throttled { retry_at: 8 })
    );
    assert_eq!(p.allowance(replacement, METERED, 8), Ok(1));
    let last = p.dispatch(replacement, METERED, 8)?;
    assert_eq!(last.bytes, 1);
    p.acknowledge(last, 1)?;
    assert_eq!(
        p.dispatch(b, METERED, 8),
        Err(Refusal::MeteredBudget { shortfall: 3 })
    );
    let other = p.dispatch(b, WIFI, 8)?;
    assert_eq!(other.bytes, 3);
    p.acknowledge(other, 3)?;
    assert_eq!(p.finish(b, WIFI, [b"xyz"]), Ok(b.operation));
    let tail = p.dispatch(replacement, WIFI, 9)?;
    assert_eq!((tail.offset, tail.bytes), (1, 3));
    p.acknowledge(tail, 3)?;
    assert_eq!(
        p.finish(replacement, WIFI, [b"1234"]),
        Ok(replacement.operation)
    );
    assert_eq!(
        p.start_or_resume(transfer(20, 4), upload(b"!")),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 1,
        })
    );
    Ok(())
}

#[test]
fn resumed_edit_rechecks_quota_and_hashes_reused_bytes_before_publication() -> Result<(), Refusal> {
    let id = transfer(10, 1);
    let quota = Quota { used: 8, limit: 10 };
    let mut p = policy(id, quota);
    p.register_space(id.space, quota)?;
    let edit = || UploadPlan {
        storage_growth: 2,
        missing: vec![chunk(b"abc"), chunk(b"abc"), chunk(b"z")],
        ..upload(b"oldabcabcz")
    };
    let initial = p.start_or_resume(id, edit())?;
    assert_eq!(initial.total_missing, 4);
    let first = p.dispatch(id, METERED, 1)?;
    assert_eq!((first.chunk, first.bytes), (chunk(b"abc"), 3));
    p.set_paused(id, true)?;
    let paused = p.start_or_resume(id, edit())?;
    assert_eq!(paused.state, State::UserPaused);
    assert_eq!(paused.pending, Some(first));
    assert_eq!(paused.confirmed, 0);
    let moved = TransferId {
        space: SpaceId::new(20).unwrap(),
        ..id
    };
    assert_eq!(p.start_or_resume(moved, edit()), Err(Refusal::WrongScope));
    let mut changed = edit();
    changed.storage_growth = 0;
    assert_eq!(
        p.start_or_resume(id, changed),
        Err(Refusal::ConflictingReplay)
    );
    assert_eq!(p.acknowledge(first, 4), Err(Refusal::InvalidAck));
    assert_eq!(p.progress(id)?, paused);
    p.acknowledge(first, 1)?;
    let checkpoint = p.start_or_resume(id, edit())?;
    assert_eq!(checkpoint.failure, Some(Failure::Interrupted));
    assert_eq!(checkpoint.confirmed, 1);
    assert_eq!(p.dispatch(id, WIFI, 2), Err(Refusal::UserPaused));

    p.set_quotas(id.space, 9, 10)?;
    p.set_paused(id, false)?;
    assert_eq!(
        p.dispatch(id, METERED, 2),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: 1,
        })
    );
    p.set_quotas(id.space, 10, 10)?;
    let retry = p.dispatch(id, METERED, 2)?;
    assert_eq!((retry.offset, retry.bytes), (1, 2));
    p.acknowledge(retry, 2)?;
    assert_eq!(
        p.finish(id, WIFI, [b"oldabcabcz"]),
        Err(Refusal::Incomplete)
    );
    assert_eq!(
        p.dispatch(id, METERED, 2),
        Err(Refusal::MeteredBudget { shortfall: 1 })
    );
    let last = p.dispatch(id, WIFI, 2)?;
    assert_eq!((last.chunk, last.offset, last.bytes), (chunk(b"z"), 0, 1));
    p.acknowledge(last, 1)?;
    let done = p.progress(id)?;
    assert_eq!(
        (done.confirmed, done.dispatched, done.completed_chunks),
        (4, 6, 2)
    );
    assert_eq!(p.dispatch(id, WIFI, 3), Err(Refusal::ReadyToVerify));

    p.set_quotas(id.space, 10, 8)?;
    assert_eq!(
        p.finish(id, WIFI, [b"oldabcabcz"]),
        Err(Refusal::Quota {
            level: QuotaLevel::Space,
            shortfall: 2,
        })
    );
    assert_eq!(p.progress(id)?, done);
    p.set_quotas(id.space, 10, 10)?;
    assert_eq!(p.finish(id, WIFI, [b"badabcabcz"]), Err(Refusal::Integrity));
    assert_eq!(p.progress(id)?.failure, Some(Failure::Integrity));
    assert_eq!(p.finish(id, WIFI, [b"oldab", b"cabcz"]), Ok(id.operation));
    assert_eq!(p.progress(id)?.state, State::Verified);
    assert_eq!(
        p.finish(id, WIFI, [b"oldabcabcz"]),
        Err(Refusal::AlreadyVerified)
    );
    Ok(())
}

#[test]
fn policy_changes_preserve_spend_and_reject_stale_attempts() -> Result<(), Refusal> {
    let id = transfer(10, 1);
    let quota = Quota { used: 0, limit: 6 };
    let mut p = policy(id, quota);
    p.register_space(id.space, quota)?;
    p.start_or_resume(id, upload(b"abcdef"))?;
    let lost = p.dispatch(id, METERED, 10)?;
    assert_eq!((lost.offset, lost.bytes), (0, 4));
    p.acknowledge(lost, 0)?;
    let before = p.progress(id)?;
    let roaming = Network::Online {
        roaming: true,
        metered: false,
    };
    p.limits.allow_metered = false;
    assert_eq!(p.dispatch(id, Network::Offline, 11), Err(Refusal::Offline));
    assert_eq!(p.dispatch(id, roaming, 11), Err(Refusal::Roaming));
    assert_eq!(p.dispatch(id, METERED, 11), Err(Refusal::Metered));
    p.limits.allow_metered = true;
    p.limits.bytes_per_second = 0;
    assert_eq!(p.dispatch(id, WIFI, 11), Err(Refusal::BandwidthDisabled));
    p.limits.bytes_per_second = 3;
    assert_eq!(p.dispatch(id, WIFI, 9), Err(Refusal::ClockRollback));
    assert_eq!(
        p.dispatch(id, WIFI, 10),
        Err(Refusal::Throttled { retry_at: 11 })
    );
    p.limits.metered_bytes = 2;
    assert_eq!(
        p.dispatch(id, METERED, 11),
        Err(Refusal::MeteredBudget { shortfall: 8 })
    );
    assert_eq!(p.progress(id)?, before);

    // Raising the cap in the original second exposes only the difference.
    p.limits.bytes_per_second = 8;
    let retry = p.dispatch(id, WIFI, 10)?;
    assert_eq!((retry.offset, retry.bytes), (0, 4));
    assert_eq!(p.acknowledge(lost, 4), Err(Refusal::InvalidAck));
    assert_eq!(p.progress(id)?.pending, Some(retry));
    p.acknowledge(retry, 4)?;
    p.limits.metered_bytes = 6;
    let tail = p.dispatch(id, METERED, 11)?;
    assert_eq!((tail.offset, tail.bytes), (4, 2));
    p.acknowledge(tail, 2)?;
    assert_eq!(p.finish(id, METERED, [b"abcdef"]), Ok(id.operation));
    Ok(())
}

#[test]
fn quota_shortfalls_remain_exact_beyond_u64() -> Result<(), Refusal> {
    let id = transfer(10, 1);
    let full = Quota {
        used: u64::MAX,
        limit: u64::MAX,
    };
    let mut p = policy(id, full);
    p.register_space(id.space, full)?;
    p.set_quotas(id.space, 0, 0)?;
    assert_eq!(
        p.start_or_resume(id, upload(b"x")),
        Err(Refusal::Quota {
            level: QuotaLevel::Account,
            shortfall: u128::from(u64::MAX) + 1,
        })
    );
    p.set_quotas(id.space, u64::MAX, u64::MAX)?;
    let edit = UploadPlan {
        storage_growth: 0,
        ..upload(b"x")
    };
    p.start_or_resume(id, edit)?;
    let grant = p.dispatch(id, WIFI, 0)?;
    p.acknowledge(grant, 1)?;
    assert_eq!(p.finish(id, WIFI, [b"x"]), Ok(id.operation));
    Ok(())
}

#[test]
fn length_and_retry_time_bounds_preserve_the_last_valid_checkpoint() -> Result<(), Refusal> {
    let id = transfer(10, 1);
    let quota = Quota { used: 0, limit: 1 };
    let mut p = policy(id, quota);
    p.register_space(id.space, quota)?;

    // SHA-256 encodes the length in bits. Exercise the boundary with metadata only.
    let max_bytes = u64::MAX / 8;
    let plan = |bytes| UploadPlan {
        file_bytes: bytes,
        file_sha256: [1; 32],
        storage_growth: 1,
        missing: vec![Chunk {
            sha256: [1; 32],
            bytes,
        }],
    };
    assert_eq!(
        p.start_or_resume(id, plan(max_bytes + 1)),
        Err(Refusal::InvalidPlan)
    );
    let mut overflowing = plan(u64::MAX);
    overflowing.missing.push(chunk(b"x"));
    assert_eq!(p.start_or_resume(id, overflowing), Err(Refusal::Overflow));
    assert_eq!(p.progress(id), Err(Refusal::UnknownTransfer));
    assert_eq!(
        p.start_or_resume(id, plan(max_bytes))?.total_missing,
        max_bytes
    );

    let first = p.dispatch(id, WIFI, u64::MAX)?;
    assert_eq!(first.bytes, 4);
    p.acknowledge(first, 3)?;
    let before = p.progress(id)?;
    assert_eq!(p.dispatch(id, WIFI, u64::MAX), Err(Refusal::Overflow));
    assert_eq!(p.progress(id)?, before);
    p.limits.bytes_per_second = 5;
    let retry = p.dispatch(id, WIFI, u64::MAX)?;
    assert_eq!((retry.offset, retry.bytes), (3, 1));
    p.acknowledge(retry, 1)?;
    p.cancel(id)?;
    Ok(())
}
