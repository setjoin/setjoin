#![forbid(unsafe_code)]

use setjoin_chat::{
    guest_expiry_sweep as sweep, guest_invite_fence as invite, message_edit_ledger::MessageKey,
    outbound_webhook_guard as outbound, pinned_msg_quota_guard as pin,
    reaction_pin_policy::ReactionPinPolicy, retention_purge_fence as purge,
    retention_purge_plan::Holds, thread_depth_budget as depth, thread_lock_acl_guard as lock,
    thread_summary::Parent, webhook_egress_guard as egress, webhook_replay_guard as replay,
};
use sha2::{Digest, Sha256};
use std::{sync::mpsc::TryRecvError, time::Duration};

#[test]
fn single_use_invite_and_membership_evict_at_the_same_deadline() {
    let mut fence = invite::GuestInviteFence::new(
        1,
        "example.com",
        &["example.org", "guest.example.net"],
        &["example.net"],
        60,
    )
    .unwrap();
    let sponsor = invite::Sponsor {
        tenant_id: 1,
        channel_id: 2,
        user_id: 3,
    };
    let token = invite::TokenDigest([1; 32]);
    fence.grant_sponsorship(sponsor).unwrap();
    assert_eq!(
        fence.issue(sponsor, token, "guest.example.net", 1, 60, 100),
        Err(invite::Denial::Blocked)
    );
    let deadline = fence
        .issue(sponsor, token, "example.org", 1, 60, 100)
        .unwrap();
    assert_eq!(deadline, 160);
    let guest = invite::Guest {
        tenant_id: 1,
        channel_id: 2,
        user_id: 4,
        domain: "EXAMPLE.ORG",
    };
    assert_eq!(
        fence
            .redeem(
                token,
                invite::Guest {
                    channel_id: 5,
                    ..guest
                },
                101
            )
            .err(),
        Some(invite::Denial::WrongGuest)
    );
    let (grant, session) = fence.redeem(token, guest, 101).unwrap();
    assert_eq!(
        fence
            .redeem(
                token,
                invite::Guest {
                    user_id: 5,
                    ..guest
                },
                102
            )
            .err(),
        Some(invite::Denial::Exhausted)
    );

    let key = sweep::MembershipKey {
        tenant_id: 1,
        membership_id: 7,
    };
    let membership = sweep::GuestMembership {
        key,
        joined_at_secs: 101,
        expires_at_secs: deadline,
    };
    let status = Some(sweep::GuestStatus {
        key,
        suspended: false,
        domain_blocked: false,
    });
    let mut registry = sweep::GuestExpirySweep::new(1, 101, &[membership]).unwrap();
    let watch = registry.watch(key, 101, status).unwrap();
    assert_eq!(
        registry.sweep(159, |_| status).unwrap().next_expiry_secs,
        Some(deadline)
    );
    assert_eq!(fence.authorize(&grant, guest, 159), Ok(()));
    assert_eq!(session.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(watch.try_recv(), Err(TryRecvError::Empty));

    assert_eq!(
        fence.authorize(&grant, guest, 160),
        Err(invite::Denial::Expired)
    );
    let plan = registry.sweep(160, |_| status).unwrap();
    assert_eq!(plan.audit.expired, 1);
    assert_eq!(plan.next_expiry_secs, None);
    assert_eq!(session.try_recv(), Err(TryRecvError::Disconnected));
    assert_eq!(watch.try_recv(), Err(TryRecvError::Disconnected));
    assert_eq!(
        registry.check(key, 161, status),
        Err(sweep::SweepError::Revoked(sweep::RevocationReason::Expired))
    );
}

#[test]
fn unsafe_dns_consumes_admission_and_kill_switch_revokes_pending_attempts() {
    use egress::Denial::{RateLimited, TimedOut, Webhook};
    let policy = egress::TenantPolicy {
        tenant_id: 1,
        max_per_minute: 1,
        max_payload_bytes: 64,
        timeout_ms: 100,
    };
    let mut guard = egress::WebhookEgressGuard::default();
    let url = "https://hooks.example.com/events";
    let admit = |guard: &mut egress::WebhookEgressGuard, now| {
        guard.admit(policy, url, b"{}", &[1; 32], now)
    };
    assert_eq!(
        admit(&mut guard, 0).err(),
        Some(Webhook(outbound::Denial::Disabled))
    );
    guard.enable();
    let mut attempt = admit(&mut guard, 0).unwrap();
    assert_eq!(
        attempt.resolve(10),
        Ok(("hooks.example.com", Duration::from_millis(90)))
    );
    assert_eq!(
        attempt.dispatch(11, &[[192, 0, 2, 1].into()], 1000).err(),
        Some(Webhook(outbound::Denial::UnsafeDns))
    );
    assert_eq!(admit(&mut guard, 59_999).err(), Some(RateLimited));
    let mut pending = admit(&mut guard, 60_000).unwrap();
    guard.kill_switch();
    guard.enable();
    assert_eq!(
        pending.resolve(60_001),
        Err(Webhook(outbound::Denial::Disabled))
    );
    assert_eq!(admit(&mut guard, 60_001).err(), Some(RateLimited));
    let mut next = admit(&mut guard, 120_000).unwrap();
    assert_eq!(next.resolve(120_100), Err(TimedOut));
}

// The replay API takes a streaming HMAC callback. Use a fixed 32-byte test key.
fn hmac(parts: &[&[u8]]) -> [u8; 32] {
    let pad = |byte: u8| {
        let mut block = [byte; 64];
        block[..32].fill(byte ^ 0x42);
        block
    };
    let mut inner = Sha256::new().chain_update(pad(0x36));
    for part in parts {
        inner.update(part);
    }
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner.finalize())
        .finalize()
        .into()
}

#[test]
fn replay_binds_exact_body_and_reserves_both_identifiers_through_skew_boundary() {
    use replay::Denial::*;
    let mut guard = replay::WebhookReplayGuard::default();
    let policy = replay::TenantPolicy {
        tenant_id: 1,
        max_payload_bytes: 64,
        max_live_deliveries: 1,
    };
    let mut send = |now, timestamp: i64, nonce: &str, id: &str, body: &[u8]| {
        // Frame independently of the receiver's chunk boundaries.
        let mut frame = b"setjoin-chat-incoming-v1\0".to_vec();
        frame.extend(1_i64.to_be_bytes());
        frame.extend(timestamp.to_be_bytes());
        frame.extend(format!("{nonce}\0{id}\0{{}}").as_bytes());
        let tag = hmac(&[&frame]);
        let delivery = replay::Delivery {
            unix_seconds: timestamp,
            nonce,
            delivery_id: id,
            body,
            signature: &tag,
        };
        guard.admit(policy, delivery, now, |parts| Some(hmac(parts)))
    };
    assert_eq!(send(1000, 1300, "n", "d", b"{} "), Err(InvalidSignature));
    assert_eq!(send(1000, 1300, "n", "d", b"{}"), Ok(()));
    assert_eq!(send(1600, 1300, "n", "other", b"{}"), Err(Replay));
    assert_eq!(send(1600, 1300, "other", "d", b"{}"), Err(Replay));
    assert_eq!(send(1600, 1600, "new", "new", b"{}"), Err(TenantCapacity));
    assert_eq!(send(1601, 1300, "n", "d", b"{}"), Err(InvalidTime));
    assert_eq!(send(1601, 1601, "n", "d", b"{}"), Ok(()));
}

const CHANNEL: pin::Channel = pin::Channel {
    tenant_id: 1,
    channel_id: 2,
};
const ACTOR: pin::Actor = pin::Actor {
    tenant_id: 1,
    user_id: 3,
    guest: false,
};
const MODERATOR: pin::Membership = pin::Membership {
    channel: CHANNEL,
    user_id: 3,
    role: pin::Role::Moderator,
    can_post: true,
};

fn message(message_id: i64) -> pin::Message {
    pin::Message {
        channel: CHANNEL,
        message_id,
        tombstoned: false,
    }
}

fn moderator_budget() -> depth::ThreadDepthBudget {
    depth::ThreadDepthBudget {
        channel: CHANNEL,
        archived: false,
        policy: ReactionPinPolicy {
            actor: ACTOR,
            membership: Some(MODERATOR),
        },
    }
}

#[test]
fn direct_reply_admission_rejects_nested_targets_and_locked_roots_even_for_moderators() {
    use setjoin_chat::thread_reply_depth_cap::{Denial, Reply, Snapshot, ThreadReplyDepthCap};
    let budget = moderator_budget();
    let mut cap = ThreadReplyDepthCap::default();
    let mut snapshot = Snapshot {
        root: depth::Ancestor {
            message: message(10),
            parent: Parent::Root,
        },
        locked: true,
        deleted: false,
        reply_count: 1,
        limits: depth::ReplyLimits::default(),
    };
    let mut reply = Reply {
        channel: CHANNEL,
        root_id: 10,
        parent_id: 10,
    };
    assert_eq!(cap.admit(&budget, reply, snapshot, 10), Err(Denial::Locked));
    snapshot.locked = false;
    assert_eq!(cap.admit(&budget, reply, snapshot, 10), Ok(()));
    reply.parent_id = 11;
    assert_eq!(cap.admit(&budget, reply, snapshot, 11), Err(Denial::Denied));
}

#[test]
fn reply_depth_requires_a_complete_chain_and_remaining_reply_capacity() {
    let budget = moderator_budget();
    let mut path = [
        depth::Ancestor {
            message: message(10),
            parent: Parent::Root,
        },
        depth::Ancestor {
            message: message(11),
            parent: Parent::ReplyTo(10),
        },
    ];
    let reply = |path: &[depth::Ancestor], max_depth, reply_count| {
        budget.reply(
            message(11),
            depth::Thread { path, reply_count },
            depth::ReplyLimits {
                max_depth,
                max_replies: 2,
            },
        )
    };
    assert_eq!(reply(&path, 2, 1), Ok(()));
    assert_eq!(reply(&path, 1, 1), Err(depth::BudgetError::DepthLimit));
    assert_eq!(reply(&path, 2, 2), Err(depth::BudgetError::ReplyLimit));
    path[1].parent = Parent::ReplyTo(99);
    assert_eq!(reply(&path, 2, 1), Err(depth::BudgetError::InvalidSnapshot));
}

#[test]
fn locked_override_requires_direct_moderator_and_unlock_preserves_cooldown() {
    let scope = lock::Scope {
        channel: CHANNEL,
        thread_id: 10,
    };
    let mut guard = lock::ThreadLockAclGuard::new(
        scope,
        lock::Settings {
            locked: true,
            slow_mode_ms: 100,
        },
    )
    .unwrap();
    let access = lock::Access {
        scope,
        actor: ACTOR,
        origin: lock::Origin::DirectUser,
        membership: Some(MODERATOR),
        archived: false,
        tombstoned: false,
        allow_locked_moderator_replies: true,
    };
    let delegated = lock::Access {
        origin: lock::Origin::Impersonation,
        ..access
    };
    assert_eq!(
        guard.moderate(delegated, lock::Change::Unlock),
        Err(lock::Denial::Forbidden)
    );
    assert_eq!(guard.admit_reply(delegated, 10), Err(lock::Denial::Locked));
    let member = lock::Access {
        membership: Some(pin::Membership {
            role: pin::Role::Member,
            ..MODERATOR
        }),
        ..access
    };
    assert_eq!(guard.admit_reply(member, 10), Err(lock::Denial::Locked));
    assert_eq!(guard.admit_reply(access, 10), Ok(()));
    assert_eq!(
        guard.moderate(access, lock::Change::Unlock),
        Ok(lock::Decision::Changed)
    );
    assert_eq!(
        guard.admit_reply(member, 109),
        Err(lock::Denial::RateLimited { retry_after_ms: 1 })
    );
    assert_eq!(guard.admit_reply(member, 110), Ok(()));
}

#[test]
fn full_pin_quota_allows_retries_and_removal_but_rejects_partial_snapshots() {
    use pin::{Action::*, Decision::*, Denial::*};
    let rows = [message(10)];
    let mut guard = pin::PinnedMsgQuotaGuard {
        channel: CHANNEL,
        archived: false,
        pins: pin::ChannelPins {
            channel: CHANNEL,
            limit: 1,
            messages: &rows,
        },
        total_rows: 1,
    };
    let target = |id| pin::Target {
        message: message(id),
        deleted: false,
    };
    assert_eq!(
        guard.decide(ACTOR, Some(MODERATOR), target(11), Add),
        Err(PinLimit)
    );
    assert_eq!(
        guard.decide(ACTOR, Some(MODERATOR), target(10), Add),
        Ok(Unchanged)
    );
    assert_eq!(
        guard.decide(ACTOR, Some(MODERATOR), target(10), Remove),
        Ok(Apply(Remove))
    );
    guard.pins.messages = &[];
    assert_eq!(
        guard.decide(ACTOR, Some(MODERATOR), target(11), Add),
        Err(Denied)
    );
    guard.total_rows = 0;
    assert_eq!(
        guard.decide(ACTOR, Some(MODERATOR), target(11), Add),
        Ok(Apply(Add))
    );
}

#[test]
fn purge_cutoff_respects_holds_incomplete_evidence_and_live_replies() {
    use purge::Action::*;
    let clear = Holds {
        legal: false,
        litigation: false,
    };
    let policy = purge::ChannelPolicy {
        tenant_id: 1,
        channel_id: 2,
        tenant_days: Some(1),
        channel_days: None,
        is_gxp: false,
        tenant_holds: Some(clear),
        channel_holds: Some(clear),
    };
    let root = |id| purge::Message {
        tenant_id: 1,
        target: MessageKey {
            channel_id: 2,
            message_id: id,
        },
        seq: id,
        created_at_secs: 100,
        holds: Some(clear),
        tombstoned: false,
        parent: Parent::Root,
        has_live_replies: Some(false),
    };
    let rows = [
        root(1),
        purge::Message {
            holds: None,
            ..root(2)
        },
        purge::Message {
            holds: Some(Holds {
                legal: true,
                ..clear
            }),
            ..root(3)
        },
        purge::Message {
            has_live_replies: None,
            ..root(4)
        },
        root(5),
        purge::Message {
            parent: Parent::ReplyTo(5),
            created_at_secs: 101,
            ..root(6)
        },
    ];
    let plan = purge::plan_purge(policy, 86_500, &rows).unwrap();
    assert_eq!(
        plan.decisions.iter().map(|d| d.action).collect::<Vec<_>>(),
        [
            Purge,
            UnknownHold,
            ActiveHold,
            UnknownReplies,
            Tombstone,
            Retain
        ]
    );
    assert_eq!(plan.audit.to_purge, 1);
    let foreign = purge::Message {
        tenant_id: 2,
        ..root(7)
    };
    assert!(matches!(
        purge::plan_purge(policy, 86_500, &[root(1), foreign]),
        Err(purge::PlanError::InvalidScope)
    ));
}
