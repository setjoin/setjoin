//! Process-local admission for direct replies. Share one guard across channels
//! and sessions. Supply fresh server projections and a monotonic millisecond
//! clock under the admission lock. The writer must recheck access, root state
//! and the complete live reply count under its lock before inserting.
#![forbid(unsafe_code)]

use crate::reaction_pin_policy::{Channel, PolicyError};
use crate::thread_depth_budget::{Ancestor, BudgetError, ReplyLimits, Thread, ThreadDepthBudget};
use std::collections::HashMap;

// Ten replies per actor and 100 per tenant at full credit. Both buckets
// recover continuously and reach full credit after ten idle seconds.
const REFILL_MS: i64 = 10_000;
const ACTOR_COST_MS: i64 = 1_000;
const TENANT_COST_MS: i64 = 100;
pub const MAX_TRACKED_KEYS: usize = 4_096;
/// Reserve room for other tenants even when many different actors post.
pub const MAX_TENANT_KEYS: usize = 101; // 100 actors plus the aggregate

/// Requested destination, independent of the server's root projection.
#[derive(Clone, Copy)]
pub struct Reply {
    pub channel: Channel,
    pub root_id: i64,
    pub parent_id: i64,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub root: Ancestor,
    /// Effective channel or thread lock. Moderators have no bypass.
    pub locked: bool,
    /// Covers deletion before the root becomes a tombstone.
    pub deleted: bool,
    /// All live replies, excluding the root, before any viewer filtering.
    pub reply_count: u64,
    /// Server policy. Zero disables replies and depth can never exceed one.
    pub limits: ReplyLimits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Denied,
    Archived,
    Locked,
    Deleted,
    DepthLimit,
    ReplyLimit,
    InvalidTime,
    RateLimited { retry_after_ms: i64 },
    AtCapacity,
}

impl Snapshot {
    fn check(&self, budget: &ThreadDepthBudget, reply: Reply) -> Result<(), Denial> {
        let root = self.root.message;
        if reply.channel != budget.channel
            || reply.root_id != root.message_id
            || reply.parent_id != reply.root_id
        {
            return Err(Denial::Denied);
        }
        // The shared budget binds the root's channel and the verified actor's
        // active posting membership before diagnostics. A one-row path must
        // prove Parent::Root, even if the configured depth is more permissive.
        let thread = Thread {
            path: std::slice::from_ref(&self.root),
            reply_count: self.reply_count,
        };
        budget
            .reply(root, thread, self.limits)
            .map_err(|error| match error {
                BudgetError::Archived => Denial::Archived,
                BudgetError::Policy(PolicyError::Tombstoned) => Denial::Deleted,
                BudgetError::DepthLimit => Denial::DepthLimit,
                BudgetError::ReplyLimit => Denial::ReplyLimit,
                _ => Denial::Denied,
            })?;
        if self.deleted {
            return Err(Denial::Deleted);
        }
        if self.locked {
            return Err(Denial::Locked);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Key {
    Actor(i64, i64),
    Tenant(i64),
}

impl Key {
    fn tenant(self) -> i64 {
        match self {
            Self::Actor(id, _) | Self::Tenant(id) => id,
        }
    }
}

#[derive(Default)]
pub struct ThreadReplyDepthCap {
    full_at: HashMap<Key, i64>,
    last_ms: i64,
}

impl ThreadReplyDepthCap {
    /// Omit membership for inactive, revoked, unentitled or invisible targets.
    /// A successful admission charges both scopes even if a later write fails.
    pub fn admit(
        &mut self,
        budget: &ThreadDepthBudget,
        reply: Reply,
        snapshot: Snapshot,
        now_ms: i64,
    ) -> Result<(), Denial> {
        snapshot.check(budget, reply)?;
        if now_ms < 0 || now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        let horizon = now_ms.checked_add(REFILL_MS).ok_or(Denial::InvalidTime)?;
        let actor = budget.policy.actor;
        let user = Key::Actor(actor.tenant_id, actor.user_id);
        let tenant = Key::Tenant(actor.tenant_id);
        // Compare against remaining credit before adding costs to absolute
        // timestamps, including at the last representable refill horizon.
        let start = |key| {
            self.full_at
                .get(&key)
                .copied()
                .unwrap_or(now_ms)
                .max(now_ms)
        };
        let user_start = start(user);
        let tenant_start = start(tenant);
        let wait = |start: i64, cost: i64| {
            let credit = horizon.checked_sub(start).ok_or(Denial::InvalidTime)?;
            cost.checked_sub(credit).ok_or(Denial::InvalidTime)
        };
        let retry_after_ms =
            wait(user_start, ACTOR_COST_MS)?.max(wait(tenant_start, TENANT_COST_MS)?);
        if retry_after_ms > 0 {
            return Err(Denial::RateLimited { retry_after_ms });
        }
        let user_full = user_start
            .checked_add(ACTOR_COST_MS)
            .ok_or(Denial::InvalidTime)?;
        let tenant_full = tenant_start
            .checked_add(TENANT_COST_MS)
            .ok_or(Denial::InvalidTime)?;
        self.reserve([user, tenant], now_ms)?;
        self.full_at.insert(user, user_full);
        self.full_at.insert(tenant, tenant_full);
        self.last_ms = now_ms;
        Ok(())
    }

    fn reserve(&mut self, keys: [Key; 2], now_ms: i64) -> Result<(), Denial> {
        let additional = keys
            .iter()
            .filter(|key| !self.full_at.contains_key(key))
            .count();
        let sweep =
            additional > 0 && self.full_at.len() > MAX_TENANT_KEYS.saturating_sub(additional);
        if sweep {
            // Count both proposed charges exactly once. Only fully refilled
            // buckets may be reclaimed, and a denial must leave the map intact.
            let mut total = keys.len();
            let mut local = keys.len();
            let [_, tenant] = keys;
            for (&key, &until) in &self.full_at {
                if until <= now_ms || keys.contains(&key) {
                    continue;
                }
                total = total.checked_add(1).ok_or(Denial::AtCapacity)?;
                if key.tenant() == tenant.tenant() {
                    local = local.checked_add(1).ok_or(Denial::AtCapacity)?;
                }
                if total > MAX_TRACKED_KEYS || local > MAX_TENANT_KEYS {
                    return Err(Denial::AtCapacity);
                }
            }
        }
        self.full_at
            .try_reserve(keys.len())
            .map_err(|_| Denial::AtCapacity)?;
        if sweep {
            self.full_at.retain(|_, until| *until > now_ms);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reaction_pin_policy::{Actor, Membership, Message, ReactionPinPolicy, Role};
    use crate::thread_depth_budget::MAX_THREAD_REPLIES;
    use crate::thread_summary::Parent;
    use Denial::{
        Archived, AtCapacity, Deleted, Denied, DepthLimit, InvalidTime, Locked, RateLimited,
        ReplyLimit,
    };

    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const ACTOR: Actor = Actor {
        tenant_id: 1,
        user_id: 3,
        guest: false,
    };
    const MEMBER: Membership = Membership {
        channel: CHANNEL,
        user_id: ACTOR.user_id,
        role: Role::Member,
        can_post: true,
    };
    const LIVE: ThreadDepthBudget = ThreadDepthBudget {
        policy: ReactionPinPolicy {
            actor: ACTOR,
            membership: Some(MEMBER),
        },
        channel: CHANNEL,
        archived: false,
    };
    const REPLY: Reply = Reply {
        channel: CHANNEL,
        root_id: 4,
        parent_id: 4,
    };
    const OPEN: Snapshot = Snapshot {
        root: Ancestor {
            message: Message {
                channel: CHANNEL,
                message_id: REPLY.root_id,
                tombstoned: false,
            },
            parent: Parent::Root,
        },
        locked: false,
        deleted: false,
        reply_count: 0,
        limits: ReplyLimits {
            max_depth: 1,
            max_replies: MAX_THREAD_REPLIES,
        },
    };

    #[test]
    fn scope_and_active_membership_precede_all_diagnostics() {
        let mut guard = ThreadReplyDepthCap::default();
        let archived = ThreadDepthBudget {
            archived: true,
            ..LIVE
        };
        let closed = Snapshot {
            locked: true,
            deleted: true,
            reply_count: u64::MAX,
            ..OPEN
        };
        let foreign = Channel {
            tenant_id: 9,
            ..CHANNEL
        };
        let other = Channel {
            channel_id: 9,
            ..CHANNEL
        };
        for reply in [
            Reply {
                channel: foreign,
                ..REPLY
            },
            Reply {
                channel: other,
                ..REPLY
            },
            Reply {
                root_id: 7,
                parent_id: 7,
                ..REPLY
            },
            Reply {
                parent_id: 7,
                ..REPLY
            },
        ] {
            assert_eq!(guard.admit(&archived, reply, closed, -1), Err(Denied));
        }
        for channel in [foreign, other] {
            let mut bad = closed;
            bad.root.message.channel = channel;
            assert_eq!(guard.admit(&archived, REPLY, bad, -1), Err(Denied));
        }
        for (actor, membership) in [
            (ACTOR, None),
            (
                ACTOR,
                Some(Membership {
                    can_post: false,
                    ..MEMBER
                }),
            ),
            (
                ACTOR,
                Some(Membership {
                    channel: other,
                    ..MEMBER
                }),
            ),
            (
                ACTOR,
                Some(Membership {
                    channel: foreign,
                    ..MEMBER
                }),
            ),
            (
                ACTOR,
                Some(Membership {
                    user_id: 9,
                    ..MEMBER
                }),
            ),
            (
                Actor {
                    tenant_id: 9,
                    ..ACTOR
                },
                Some(MEMBER),
            ),
            (
                Actor {
                    guest: true,
                    ..ACTOR
                },
                Some(MEMBER),
            ),
        ] {
            let budget = ThreadDepthBudget {
                policy: ReactionPinPolicy { actor, membership },
                archived: true,
                ..LIVE
            };
            assert_eq!(guard.admit(&budget, REPLY, closed, -1), Err(Denied));
        }
        assert!(guard.full_at.is_empty());
    }

    #[test]
    fn closed_targets_never_charge_even_for_moderators() {
        let mut guard = ThreadReplyDepthCap::default();
        let mut moderator = LIVE;
        moderator.policy.membership = Some(Membership {
            role: Role::Moderator,
            ..MEMBER
        });
        let mut tombstone = OPEN;
        tombstone.root.message.tombstoned = true;
        for (snapshot, denial) in [
            (
                Snapshot {
                    locked: true,
                    ..OPEN
                },
                Locked,
            ),
            (
                Snapshot {
                    deleted: true,
                    ..OPEN
                },
                Deleted,
            ),
            (tombstone, Deleted),
        ] {
            assert_eq!(guard.admit(&moderator, REPLY, snapshot, 100), Err(denial));
        }
        moderator.archived = true;
        assert_eq!(guard.admit(&moderator, REPLY, OPEN, 100), Err(Archived));
        assert!(guard.full_at.is_empty());
        assert_eq!(guard.last_ms, 0);
    }

    #[test]
    fn only_proven_roots_accept_direct_replies_even_with_looser_depth_policy() {
        let mut guard = ThreadReplyDepthCap::default();
        let mut snapshot = OPEN;
        snapshot.limits.max_depth = 2;
        for parent in [
            Parent::ReplyTo(7),
            Parent::ReplyTo(REPLY.root_id),
            Parent::Unavailable,
        ] {
            snapshot.root.parent = parent;
            assert_eq!(guard.admit(&LIVE, REPLY, snapshot, 0), Err(Denied));
        }
        snapshot.root.parent = Parent::Root;
        snapshot.limits.max_depth = 0;
        assert_eq!(guard.admit(&LIVE, REPLY, snapshot, 0), Err(DepthLimit));
        assert!(guard.full_at.is_empty());
    }

    #[test]
    fn complete_count_includes_the_last_slot_and_cannot_wrap() {
        let mut guard = ThreadReplyDepthCap::default();
        for (limit, count, result) in [
            (0, 0, Err(ReplyLimit)),
            (2, 1, Ok(())),
            (2, 2, Err(ReplyLimit)),
            (MAX_THREAD_REPLIES, MAX_THREAD_REPLIES - 1, Ok(())),
            (MAX_THREAD_REPLIES, MAX_THREAD_REPLIES, Err(ReplyLimit)),
            (MAX_THREAD_REPLIES, u64::MAX, Err(ReplyLimit)),
            (u64::MAX, 0, Err(Denied)),
        ] {
            let mut snapshot = OPEN;
            snapshot.limits.max_replies = limit;
            snapshot.reply_count = count;
            assert_eq!(guard.admit(&LIVE, REPLY, snapshot, 0), result);
        }
        assert_eq!(
            guard.full_at.get(&Key::Actor(1, 3)),
            Some(&(2 * ACTOR_COST_MS))
        );
    }

    fn send(
        guard: &mut ThreadReplyDepthCap,
        tenant_id: i64,
        user_id: i64,
        channel_id: i64,
        root_id: i64,
        now: i64,
    ) -> Result<(), Denial> {
        let channel = Channel {
            tenant_id,
            channel_id,
        };
        let budget = ThreadDepthBudget {
            channel,
            policy: ReactionPinPolicy {
                actor: Actor {
                    tenant_id,
                    user_id,
                    ..ACTOR
                },
                membership: Some(Membership {
                    channel,
                    user_id,
                    ..MEMBER
                }),
            },
            ..LIVE
        };
        let reply = Reply {
            channel,
            root_id,
            parent_id: root_id,
        };
        let mut snapshot = OPEN;
        snapshot.root.message = Message {
            channel,
            message_id: root_id,
            tombstoned: false,
        };
        guard.admit(&budget, reply, snapshot, now)
    }

    #[test]
    fn matching_nonpositive_ids_are_still_denied() {
        let mut guard = ThreadReplyDepthCap::default();
        for bad in [-1, 0] {
            assert_eq!(send(&mut guard, bad, 3, 2, 4, 0), Err(Denied));
            assert_eq!(send(&mut guard, 1, bad, 2, 4, 0), Err(Denied));
            assert_eq!(send(&mut guard, 1, 3, bad, 4, 0), Err(Denied));
            assert_eq!(send(&mut guard, 1, 3, 2, bad, 0), Err(Denied));
        }
        assert!(guard.full_at.is_empty());
    }

    #[test]
    fn burst_spans_roots_and_channels_and_charges_both_or_neither() -> Result<(), Denial> {
        let mut guard = ThreadReplyDepthCap::default();
        for user in 1..=10 {
            for root in 1..=10 {
                send(&mut guard, 1, user, 2, root, 0)?;
            }
        }
        let before = guard.full_at.clone();
        for (user, now, retry_after_ms) in [(1, 0, 1_000), (11, 0, 100), (11, 99, 1)] {
            assert_eq!(
                send(&mut guard, 1, user, 9, 99, now),
                Err(RateLimited { retry_after_ms })
            );
        }
        assert_eq!(guard.full_at, before);
        send(&mut guard, 2, 1, 2, 1, 99)?;
        send(&mut guard, 1, 11, 9, 99, 100)?;
        assert_eq!(
            send(&mut guard, 1, 1, 9, 99, 999),
            Err(RateLimited { retry_after_ms: 1 })
        );
        send(&mut guard, 1, 1, 9, 99, 1_000)?;
        Ok(())
    }

    #[test]
    fn bad_clocks_do_not_reap_debt_or_poison_the_next_admission() -> Result<(), Denial> {
        let mut guard = ThreadReplyDepthCap::default();
        guard.admit(&LIVE, REPLY, OPEN, 5)?;
        let before = guard.full_at.clone();
        let last_safe = i64::MAX - REFILL_MS;
        for now in [i64::MIN, -1, 4, last_safe + 1, i64::MAX] {
            assert_eq!(guard.admit(&LIVE, REPLY, OPEN, now), Err(InvalidTime));
            assert_eq!(guard.full_at, before);
            assert_eq!(guard.last_ms, 5);
        }
        for _ in 0..10 {
            guard.admit(&LIVE, REPLY, OPEN, last_safe)?;
        }
        assert_eq!(
            guard.admit(&LIVE, REPLY, OPEN, last_safe),
            Err(RateLimited {
                retry_after_ms: ACTOR_COST_MS
            })
        );
        Ok(())
    }

    #[test]
    fn tenant_capacity_preserves_other_tenants_and_reuses_expired_slots() -> Result<(), Denial> {
        let mut guard = ThreadReplyDepthCap::default();
        for user in 1..=100 {
            send(&mut guard, 1, user, 2, 4, 0)?;
        }
        assert_eq!(guard.full_at.len(), MAX_TENANT_KEYS);
        let before = guard.full_at.clone();
        assert_eq!(send(&mut guard, 1, 101, 2, 4, 100), Err(AtCapacity));
        assert_eq!(guard.full_at, before);
        send(&mut guard, 2, 101, 2, 4, 100)?;
        send(&mut guard, 1, 1, 2, 4, 100)?;
        send(&mut guard, 1, 101, 2, 4, 1_000)?;
        assert!(guard.full_at.contains_key(&Key::Actor(1, 1)));
        assert!(!guard.full_at.contains_key(&Key::Actor(1, 2)));
        Ok(())
    }

    #[test]
    fn global_capacity_never_evicts_live_debt() -> Result<(), Denial> {
        let mut guard = ThreadReplyDepthCap::default();
        for tenant in 1..=i64::try_from(MAX_TRACKED_KEYS / 2).unwrap() {
            send(&mut guard, tenant, 1, 2, 4, 0)?;
        }
        let before = guard.full_at.clone();
        assert_eq!(send(&mut guard, i64::MAX, 1, 2, 4, 0), Err(AtCapacity));
        assert_eq!(guard.full_at, before);
        send(&mut guard, 1, 1, 2, 4, 0)?;
        send(&mut guard, i64::MAX, 1, 2, 4, TENANT_COST_MS)?;
        assert_eq!(
            guard.full_at.get(&Key::Tenant(1)),
            Some(&(2 * TENANT_COST_MS))
        );
        Ok(())
    }
}
