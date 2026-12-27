//! Process-local slash-command quotas. Share one guard across all dispatchers
//! and sample a monotonic millisecond clock under the admission lock. Run after
//! command authorization and before every bot handoff, including bot replies.
//! Keep the returned context with the server-side reply. Never infer origin
//! from message text or treat missing bot provenance as a human command.
//!
//! Each actor in a channel can burst five commands and recovers one token
//! every six seconds. Each tenant can burst 1,000 and recovers one every
//! 60 ms. A denial here does not refund the earlier dispatch guard's charge.
#![forbid(unsafe_code)]

use crate::bot_slash_cmd_guard::Dispatch;
use std::collections::HashMap;

// Smooth bursts within the dispatch guard's ten-per-minute user window.
const ACTOR_COST_MS: u64 = 6_000;
const ACTOR_REFILL_MS: u64 = 5 * ACTOR_COST_MS;
const TENANT_COST_MS: u64 = 60;
const TENANT_REFILL_MS: u64 = 1_000 * TENANT_COST_MS;

/// Includes the aggregate tenant buckets. Never discard outstanding debt.
pub const MAX_TRACKED_KEYS: usize = 4_096;
pub const MAX_TENANT_KEYS: usize = MAX_TRACKED_KEYS / 4;
/// A human can invoke a bot, which may invoke one other bot.
pub const MAX_BOT_DEPTH: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    BotLoop,
    InvalidTime,
    AtCapacity,
    RateLimited { retry_after_secs: u64 },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ActorKey {
    tenant_id: i64,
    channel_id: i64,
    actor_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Scope {
    Actor(ActorKey),
    Tenant(i64),
}

/// Only a successful admission can issue the context for a bot reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BotContext {
    key: ActorKey,
    bot_id: i64,
    depth: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    User,
    Bot(BotContext),
}

impl Origin {
    fn handoff(self, dispatch: &Dispatch<'_>) -> Result<BotContext, Denial> {
        let audit = dispatch.audit();
        let key = ActorKey {
            tenant_id: audit.channel.tenant_id,
            channel_id: audit.channel.channel_id,
            actor_id: audit.user_id,
        };
        if key.tenant_id <= 0 || key.channel_id <= 0 || key.actor_id <= 0 || audit.bot_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        let depth = match self {
            Self::User => 1,
            Self::Bot(parent) => {
                if parent.key != key {
                    return Err(Denial::InvalidScope);
                }
                if parent.bot_id == audit.bot_id || parent.depth >= MAX_BOT_DEPTH {
                    return Err(Denial::BotLoop);
                }
                parent.depth.checked_add(1).ok_or(Denial::BotLoop)?
            }
        };
        Ok(BotContext {
            key,
            bot_id: audit.bot_id,
            depth,
        })
    }
}

/// The time until a bucket is full represents its exact token debt. Elapsed
/// milliseconds pay off that debt, including partial tokens between calls.
#[derive(Default)]
pub struct SlashRateGuard {
    full_at: HashMap<Scope, u64>,
    last_ms: u64,
}

impl SlashRateGuard {
    /// Charge both scopes together. A denial spends neither budget. The retry
    /// delay assumes no intervening commands in either scope.
    pub fn admit(
        &mut self,
        dispatch: &Dispatch<'_>,
        origin: Origin,
        now_ms: u64,
    ) -> Result<BotContext, Denial> {
        let context = origin.handoff(dispatch)?;
        let horizon = ACTOR_REFILL_MS.max(TENANT_REFILL_MS);
        if now_ms < self.last_ms || now_ms.checked_add(horizon).is_none() {
            return Err(Denial::InvalidTime);
        }
        self.last_ms = now_ms;
        let actor = Scope::Actor(context.key);
        let tenant = Scope::Tenant(context.key.tenant_id);
        let debt = |scope, cost| {
            self.full_at
                .get(&scope)
                .copied()
                .unwrap_or(now_ms)
                .saturating_sub(now_ms)
                .checked_add(cost)
                .ok_or(Denial::InvalidTime)
        };
        let actor_ms = debt(actor, ACTOR_COST_MS)?;
        let tenant_ms = debt(tenant, TENANT_COST_MS)?;
        let wait_ms = actor_ms
            .saturating_sub(ACTOR_REFILL_MS)
            .max(tenant_ms.saturating_sub(TENANT_REFILL_MS));
        if wait_ms > 0 {
            return Err(Denial::RateLimited {
                retry_after_secs: wait_ms.div_ceil(1_000),
            });
        }
        let actor_full = now_ms.checked_add(actor_ms).ok_or(Denial::InvalidTime)?;
        let tenant_full = now_ms.checked_add(tenant_ms).ok_or(Denial::InvalidTime)?;
        self.reserve(context.key, now_ms)?;
        self.full_at.insert(actor, actor_full);
        self.full_at.insert(tenant, tenant_full);
        Ok(context)
    }

    fn reserve(&mut self, key: ActorKey, now_ms: u64) -> Result<(), Denial> {
        let scopes = [Scope::Actor(key), Scope::Tenant(key.tenant_id)];
        let additional = scopes
            .iter()
            .filter(|scope| !self.full_at.contains_key(scope))
            .count();
        if additional > 0 && self.full_at.len() > MAX_TENANT_KEYS.saturating_sub(additional) {
            // Keep both target slots even if fully refilled. They are already
            // accounted for in the reservation above.
            self.full_at
                .retain(|scope, until| *until > now_ms || scopes.contains(scope));
            let tenant_keys = self
                .full_at
                .keys()
                .filter(|scope| match scope {
                    Scope::Actor(actor) => actor.tenant_id == key.tenant_id,
                    Scope::Tenant(id) => *id == key.tenant_id,
                })
                .count();
            if tenant_keys > MAX_TENANT_KEYS.saturating_sub(additional)
                || self.full_at.len() > MAX_TRACKED_KEYS.saturating_sub(additional)
            {
                return Err(Denial::AtCapacity);
            }
        }
        // An insert can reserve space before discovering an existing key.
        // Cover both insertions before committing either charge.
        self.full_at
            .try_reserve(scopes.len())
            .map_err(|_| Denial::AtCapacity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bot_slash_cmd_guard::{
        Access, Actor, Channel, Command, Membership, Role, SlashCommandGuard,
    };
    use Denial::{AtCapacity, BotLoop, InvalidScope, InvalidTime, RateLimited};

    // Obtain genuine authorized dispatches without coupling these tests to
    // the separate sliding-window counters.
    fn dispatch(tenant_id: i64, channel_id: i64, user_id: i64, bot_id: i64) -> Dispatch<'static> {
        let channel = Channel {
            tenant_id,
            channel_id,
        };
        let access = Access {
            actor: Actor {
                tenant_id,
                user_id,
                guest: false,
            },
            chat_entitled: true,
            membership: Some(Membership {
                channel,
                user_id,
                role: Role::Member,
                can_post: true,
            }),
        };
        let command = Command {
            channel,
            bot_id,
            name: "help",
            required_role: Role::Member,
        };
        SlashCommandGuard::default()
            .admit(access, channel, &[command], "/help", 0)
            .unwrap()
    }

    #[test]
    fn fractional_refill_survives_denials_and_rounds_retry_up() {
        let mut guard = SlashRateGuard::default();
        let command = dispatch(1, 2, 3, 4);
        for _ in 0..5 {
            guard.admit(&command, Origin::User, 0).unwrap();
        }
        let before = guard.full_at.clone();
        for (now, seconds) in [(0, 6), (999, 6), (1_000, 5), (5_999, 1)] {
            assert_eq!(
                guard.admit(&command, Origin::User, now),
                Err(RateLimited {
                    retry_after_secs: seconds
                })
            );
        }
        assert_eq!(guard.full_at, before);
        guard.admit(&command, Origin::User, 6_001).unwrap();
        assert_eq!(
            guard.admit(&command, Origin::User, 11_999),
            Err(RateLimited {
                retry_after_secs: 1
            })
        );
        guard.admit(&command, Origin::User, 12_000).unwrap();
        // Idle time cannot bank more than the burst.
        for _ in 0..5 {
            guard.admit(&command, Origin::User, 100_000).unwrap();
        }
        assert_eq!(
            guard.admit(&command, Origin::User, 100_000),
            Err(RateLimited {
                retry_after_secs: 6
            })
        );
        assert_eq!(guard.full_at.len(), 2);
    }

    #[test]
    fn changing_bot_does_not_split_the_actor_channel_bucket() {
        let mut guard = SlashRateGuard::default();
        for bot in 1..=5 {
            guard
                .admit(&dispatch(1, 2, 3, bot), Origin::User, 1)
                .unwrap();
        }
        assert_eq!(
            guard.admit(&dispatch(1, 2, 3, 6), Origin::User, 1),
            Err(RateLimited {
                retry_after_secs: 6
            })
        );
        for other in [
            dispatch(2, 2, 3, 6),
            dispatch(1, 3, 3, 6),
            dispatch(1, 2, 4, 6),
        ] {
            guard.admit(&other, Origin::User, 1).unwrap();
        }
    }

    #[test]
    fn reply_context_binds_scope_and_stops_self_calls_and_recursion() {
        let mut guard = SlashRateGuard::default();
        let first = dispatch(1, 2, 3, 4);
        let parent = Origin::Bot(guard.admit(&first, Origin::User, 0).unwrap());
        for other in [
            dispatch(2, 2, 3, 5),
            dispatch(1, 3, 3, 5),
            dispatch(1, 2, 4, 5),
        ] {
            assert_eq!(guard.admit(&other, parent, 0), Err(InvalidScope));
        }
        assert_eq!(guard.admit(&first, parent, 0), Err(BotLoop));
        let reply = guard.admit(&dispatch(1, 2, 3, 5), parent, 0).unwrap();
        assert_eq!(reply.depth, MAX_BOT_DEPTH);
        for target in [first, dispatch(1, 2, 3, 6)] {
            assert_eq!(guard.admit(&target, Origin::Bot(reply), 0), Err(BotLoop));
        }
        assert_eq!(guard.full_at.len(), 2);
        assert_eq!(guard.full_at.get(&Scope::Actor(reply.key)), Some(&12_000));
        assert_eq!(guard.full_at.get(&Scope::Tenant(1)), Some(&120));
    }

    #[test]
    fn tenant_budget_spans_rooms_and_reports_the_longer_wait() {
        let mut guard = SlashRateGuard::default();
        for id in 1..=200 {
            let command = dispatch(1, id, id, 4);
            for _ in 0..5 {
                guard.admit(&command, Origin::User, 0).unwrap();
            }
        }
        let next = dispatch(1, 201, 201, 4);
        assert_eq!(
            guard.admit(&dispatch(1, 1, 1, 4), Origin::User, 0),
            Err(RateLimited {
                retry_after_secs: 6
            })
        );
        assert_eq!(
            guard.admit(&next, Origin::User, 59),
            Err(RateLimited {
                retry_after_secs: 1
            })
        );
        assert_eq!(guard.full_at.len(), 201);
        guard
            .admit(&dispatch(2, 201, 201, 4), Origin::User, 59)
            .unwrap();
        let accepted = guard.admit(&next, Origin::User, 60).unwrap();
        assert_eq!(guard.full_at.get(&Scope::Actor(accepted.key)), Some(&6_060));
    }

    #[test]
    fn clock_is_global_even_on_throttling_and_overflow_cannot_poison_it() {
        let mut guard = SlashRateGuard::default();
        let first = dispatch(1, 2, 3, 4);
        let other = dispatch(2, 2, 3, 4);
        for _ in 0..5 {
            guard.admit(&first, Origin::User, 5).unwrap();
        }
        assert_eq!(
            guard.admit(&first, Origin::User, 15),
            Err(RateLimited {
                retry_after_secs: 6
            })
        );
        for now in [14, u64::MAX] {
            assert_eq!(guard.admit(&other, Origin::User, now), Err(InvalidTime));
        }
        assert_eq!(guard.full_at.len(), 2);
        guard.admit(&other, Origin::User, 15).unwrap();
        guard
            .admit(&first, Origin::User, u64::MAX - TENANT_REFILL_MS)
            .unwrap();
    }

    #[test]
    fn tenant_key_cap_preserves_headroom_and_existing_debt() {
        let mut guard = SlashRateGuard::default();
        for user in 1..i64::try_from(MAX_TENANT_KEYS).unwrap() {
            let now = u64::try_from(user).unwrap() * 2;
            guard
                .admit(&dispatch(1, 2, user, 4), Origin::User, now)
                .unwrap();
        }
        let next = dispatch(1, 2, i64::MAX, 4);
        assert_eq!(guard.admit(&next, Origin::User, 2_100), Err(AtCapacity));
        assert_eq!(guard.full_at.len(), MAX_TENANT_KEYS);
        guard
            .admit(&dispatch(2, 2, 1, 4), Origin::User, 2_100)
            .unwrap();
        guard.admit(&next, Origin::User, 6_002).unwrap();
        // The second tenant's aggregate has refilled, its actor is still live.
        assert_eq!(guard.full_at.len(), MAX_TENANT_KEYS + 1);
    }

    #[test]
    fn global_cap_never_evicts_live_keys_or_partially_charges() {
        let mut guard = SlashRateGuard::default();
        for tenant in 1..=i64::try_from(MAX_TRACKED_KEYS / 2).unwrap() {
            guard
                .admit(&dispatch(tenant, 2, 3, 4), Origin::User, 0)
                .unwrap();
        }
        let next = dispatch(i64::MAX, 2, 3, 4);
        assert_eq!(guard.admit(&next, Origin::User, 59), Err(AtCapacity));
        assert_eq!(guard.full_at.len(), MAX_TRACKED_KEYS);
        let first = dispatch(1, 2, 3, 4);
        for _ in 1..5 {
            guard.admit(&first, Origin::User, 59).unwrap();
        }
        guard.admit(&next, Origin::User, 60).unwrap();
        assert_eq!(guard.full_at.len(), MAX_TRACKED_KEYS / 2 + 3);
        assert_eq!(
            guard.admit(&first, Origin::User, 60),
            Err(RateLimited {
                retry_after_secs: 6
            })
        );
    }
}
