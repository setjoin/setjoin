//! Process-local admission for explicit reaction changes. Share one guard across
//! sessions and channels. Sample a monotonic server clock under the same lock.
//! Supply verified authority and complete, current picker emoji projections for
//! the visible target. Recheck them under the writer's lock before applying a
//! change. Never replay a toggle to implement an unchanged decision.
#![forbid(unsafe_code)]

use crate::reaction_pin_policy::{Action, Decision, UserReactions};
use crate::thread_depth_budget::{BudgetError, MessageReactions, ThreadDepthBudget};
use std::collections::HashMap;

pub const MAX_TRACKED_ACTORS: usize = 4_096;
pub const MAX_TENANT_ACTORS: usize = MAX_TRACKED_ACTORS / 4;
pub const BURST: u64 = 10;
pub const INTERVAL_MS: u64 = 1_000;
const REFILL_MS: u64 = BURST * INTERVAL_MS;
const TOLERANCE_MS: u64 = REFILL_MS - INTERVAL_MS;
pub const MAX_SHORTCODE_BYTES: usize = ":white_check_mark:".len();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Budget(BudgetError),
    InvalidTime,
    AtCapacity,
    RateLimited { retry_after_ms: u64 },
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission<'a> {
    /// Use this picker value for the write so aliases share one message slot.
    pub emoji: &'a str,
    pub decision: Decision,
}

// Only exact aliases expand. The shared reaction policy checks every result
// against the picker, rejecting controls, bidi marks and extra graphemes.
fn expand_shortcode(input: &str) -> &str {
    if input.len() > MAX_SHORTCODE_BYTES {
        // Leave oversized input intact for the policy's byte-limit rejection.
        return input;
    }
    match input {
        ":thumbsup:" => "👍",
        ":heart:" => "❤️",
        ":joy:" => "😂",
        ":tada:" => "🎉",
        ":eyes:" => "👀",
        ":white_check_mark:" => "✅",
        _ => input,
    }
}

/// GCRA theoretical arrival time per (tenant, actor), shared by adds and removals.
#[derive(Default)]
pub struct ReactionRateGuard {
    tat_ms: HashMap<(i64, i64), u64>,
    last_ms: u64,
}

impl ReactionRateGuard {
    /// Only admitted changes spend credit, even if the subsequent write fails.
    /// Validate scope, the per-message limit and both snapshots before replay.
    pub fn admit<'a>(
        &mut self,
        budget: &ThreadDepthBudget,
        current: UserReactions<'_>,
        all: MessageReactions<'_>,
        input: &'a str,
        action: Action,
        now_ms: u64,
    ) -> Result<Admission<'a>, Denial> {
        let emoji = expand_shortcode(input);
        let decision = budget
            .reaction(current, all, emoji, action)
            .map_err(Denial::Budget)?;
        if now_ms < self.last_ms || now_ms.checked_add(REFILL_MS).is_none() {
            return Err(Denial::InvalidTime);
        }
        self.last_ms = now_ms;
        if let Decision::Apply(_) = decision {
            let actor = budget.policy.actor;
            self.charge((actor.tenant_id, actor.user_id), now_ms)?;
        }
        Ok(Admission { emoji, decision })
    }

    fn charge(&mut self, key: (i64, i64), now_ms: u64) -> Result<(), Denial> {
        if let Some(tat) = self.tat_ms.get_mut(&key) {
            // At most BURST - 1 intervals may already be outstanding. Compare
            // before adding the new interval so a denial never advances TAT.
            let latest = now_ms
                .checked_add(TOLERANCE_MS)
                .ok_or(Denial::InvalidTime)?;
            if *tat > latest {
                return Err(Denial::RateLimited {
                    retry_after_ms: tat.checked_sub(latest).ok_or(Denial::InvalidTime)?,
                });
            }
            *tat = now_ms
                .max(*tat)
                .checked_add(INTERVAL_MS)
                .ok_or(Denial::InvalidTime)?;
            return Ok(());
        }

        let next = now_ms.checked_add(INTERVAL_MS).ok_or(Denial::InvalidTime)?;
        if self.tat_ms.len() >= MAX_TENANT_ACTORS {
            // Forget only fully refilled actors. Eviction of live debt would
            // allow a new burst by cycling through enough distinct accounts.
            self.tat_ms.retain(|_, tat| *tat > now_ms);
            let tenant_actors = self
                .tat_ms
                .keys()
                .filter(|(tenant, _)| *tenant == key.0)
                .count();
            if tenant_actors >= MAX_TENANT_ACTORS || self.tat_ms.len() >= MAX_TRACKED_ACTORS {
                return Err(Denial::AtCapacity);
            }
        }
        self.tat_ms.try_reserve(1).map_err(|_| Denial::AtCapacity)?;
        self.tat_ms.insert(key, next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reaction_pin_policy::{
        Actor, Channel, Membership, Message, PolicyError, ReactionPinPolicy, Role, ALLOWED_EMOJI,
    };
    use Action::{Add, Remove};
    use BudgetError::{Archived, InvalidSnapshot, Policy, ReactionLimit};
    use Decision::{Apply, Unchanged};
    use Denial::{AtCapacity, Budget, InvalidTime, RateLimited};
    use PolicyError::{Denied, InvalidEmoji, Tombstoned};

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
    const TARGET: Message = Message {
        channel: CHANNEL,
        message_id: 4,
        tombstoned: false,
    };

    fn mine<'a>(emojis: &'a [&'a str]) -> UserReactions<'a> {
        UserReactions {
            message: TARGET,
            user_id: ACTOR.user_id,
            emojis,
        }
    }

    fn all<'a>(emojis: &'a [&'a str]) -> MessageReactions<'a> {
        MessageReactions {
            message: TARGET,
            limit: 2,
            emojis,
        }
    }

    fn add<'a>(
        guard: &mut ReactionRateGuard,
        actor: Actor,
        channel_id: i64,
        input: &'a str,
        now_ms: u64,
    ) -> Result<Admission<'a>, Denial> {
        let channel = Channel {
            tenant_id: actor.tenant_id,
            channel_id,
        };
        let user_id = actor.user_id;
        let message = Message {
            channel,
            message_id: channel_id,
            ..TARGET
        };
        let budget = ThreadDepthBudget {
            channel,
            policy: ReactionPinPolicy {
                actor,
                membership: Some(Membership {
                    channel,
                    user_id,
                    ..MEMBER
                }),
            },
            archived: false,
        };
        guard.admit(
            &budget,
            UserReactions {
                message,
                user_id,
                emojis: &[],
            },
            MessageReactions {
                message,
                ..all(&[])
            },
            input,
            Add,
            now_ms,
        )
    }

    #[test]
    fn exact_shortcodes_and_picker_values_use_the_same_slot() {
        for (alias, emoji) in [
            (":thumbsup:", "👍"),
            (":heart:", "❤️"),
            (":joy:", "😂"),
            (":tada:", "🎉"),
            (":eyes:", "👀"),
            (":white_check_mark:", "✅"),
        ] {
            let mut guard = ReactionRateGuard::default();
            let existing = [emoji];
            for input in [emoji, alias] {
                let full = MessageReactions {
                    limit: 1,
                    ..all(&existing)
                };
                assert_eq!(
                    guard.admit(&LIVE, mine(&[]), full, input, Add, 0),
                    Ok(Admission {
                        emoji,
                        decision: Apply(Add)
                    })
                );
                assert_eq!(
                    guard.admit(&LIVE, mine(&existing), all(&existing), input, Add, 0),
                    Ok(Admission {
                        emoji,
                        decision: Unchanged
                    })
                );
            }
        }
    }

    #[test]
    fn malformed_inputs_never_reach_state_or_diagnostics() {
        let mut guard = ReactionRateGuard::default();
        let oversized = format!(":{}:", "x".repeat(4096));
        for input in [
            "",
            "🔥",
            "❤",
            "👍👍",
            "👍🏽",
            ":unknown:",
            ":HEART:",
            ":joy: ",
            " :joy:",
            ":jo\0y:",
            ":joy:\n",
            "👍\u{85}",
            ":jo\u{200f}y:",
            "\u{202e}:eyes:",
            ":eyes:\u{2069}",
            ":joy:\u{2028}",
            "👍\u{2029}",
            ":white_check_mark:x",
            &oversized,
            "private@example.invalid",
        ] {
            let result = add(&mut guard, ACTOR, 2, input, 100);
            assert_eq!(result, Err(Budget(Policy(InvalidEmoji))));
            assert_eq!(format!("{result:?}"), "Err(Budget(Policy(InvalidEmoji)))");
        }
        assert!(guard.tat_ms.is_empty());
        assert_eq!(guard.last_ms, 0);
    }

    #[test]
    fn membership_scope_and_liveness_are_required_even_for_replay() {
        let mut guard = ReactionRateGuard::default();
        let guest = Actor {
            guest: true,
            ..ACTOR
        };
        for (actor, membership) in [
            (ACTOR, None),
            (
                guest,
                Some(Membership {
                    role: Role::Moderator,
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
                ACTOR,
                Some(Membership {
                    can_post: false,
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
                ACTOR,
                Some(Membership {
                    channel: Channel {
                        channel_id: 9,
                        ..CHANNEL
                    },
                    ..MEMBER
                }),
            ),
        ] {
            let budget = ThreadDepthBudget {
                policy: ReactionPinPolicy { actor, membership },
                ..LIVE
            };
            assert_eq!(
                guard.admit(&budget, mine(&["👍"]), all(&["👍"]), "👍", Add, 0),
                Err(Budget(Policy(Denied)))
            );
        }
        for action in [Add, Remove] {
            let archived = ThreadDepthBudget {
                archived: true,
                ..LIVE
            };
            assert_eq!(
                guard.admit(&archived, mine(&["👍"]), all(&["👍"]), "👍", action, 0),
                Err(Budget(Archived))
            );
            let message = Message {
                tombstoned: true,
                ..TARGET
            };
            let current = UserReactions {
                message,
                ..mine(&["👍"])
            };
            let snapshot = MessageReactions {
                message,
                ..all(&["👍"])
            };
            assert_eq!(
                guard.admit(&LIVE, current, snapshot, "👍", action, 0),
                Err(Budget(Policy(Tombstoned)))
            );
        }
        assert!(guard.tat_ms.is_empty());
    }

    #[test]
    fn malformed_or_mismatched_snapshots_cannot_authorize_a_noop() {
        let mut guard = ReactionRateGuard::default();
        let oversized = ["👍"; ALLOWED_EMOJI.len() + 1];
        for snapshot in [
            all(&[]),
            all(&oversized),
            all(&["👍", ":joy:"]),
            all(&["👍", "👀\u{202e}"]),
            MessageReactions {
                limit: usize::MAX,
                ..all(&["👍"])
            },
            MessageReactions {
                message: Message {
                    message_id: 9,
                    ..TARGET
                },
                ..all(&["👍"])
            },
        ] {
            assert_eq!(
                guard.admit(&LIVE, mine(&["👍"]), snapshot, ":thumbsup:", Add, 0),
                Err(Budget(InvalidSnapshot))
            );
        }
        let foreign = UserReactions {
            user_id: 9,
            ..mine(&["👍"])
        };
        assert_eq!(
            guard.admit(&LIVE, foreign, all(&["👍"]), "👍", Add, 0),
            Err(Budget(Policy(Denied)))
        );
        assert!(guard.tat_ms.is_empty());
    }

    #[test]
    fn cap_counts_distinct_kinds_across_users_and_permits_cleanup() {
        let mut guard = ReactionRateGuard::default();
        assert_eq!(
            guard.admit(&LIVE, mine(&[]), all(&["👍", "❤️"]), ":joy:", Add, 0),
            Err(Budget(ReactionLimit))
        );
        assert!(guard.tat_ms.is_empty());
        assert_eq!(
            guard.admit(&LIVE, mine(&[]), all(&["👍", "👍"]), ":joy:", Add, 0),
            Ok(Admission {
                emoji: "😂",
                decision: Apply(Add)
            })
        );
        let reduced = || MessageReactions {
            limit: 0,
            ..all(&["👍"])
        };
        assert_eq!(
            guard.admit(&LIVE, mine(&[]), reduced(), "👍", Add, 0),
            Err(Budget(ReactionLimit))
        );
        assert_eq!(
            guard.admit(&LIVE, mine(&["👍"]), reduced(), ":thumbsup:", Remove, 0),
            Ok(Admission {
                emoji: "👍",
                decision: Apply(Remove)
            })
        );
    }

    #[test]
    fn one_actor_budget_spans_actions_channels_and_messages_with_exact_retry() {
        let mut guard = ReactionRateGuard::default();
        for channel in 1..10 {
            assert!(add(&mut guard, ACTOR, channel, "👍", 0).is_ok());
        }
        let remove = |guard: &mut ReactionRateGuard, now| {
            guard.admit(&LIVE, mine(&["❤️"]), all(&["❤️"]), ":heart:", Remove, now)
        };
        assert!(remove(&mut guard, 0).is_ok());
        for (now, retry_after_ms) in [(0, 1000), (333, 667), (999, 1)] {
            assert_eq!(
                add(&mut guard, ACTOR, 20, ":joy:", now),
                Err(RateLimited { retry_after_ms })
            );
        }
        // A throttled request advances the shared clock without adding debt.
        let other = Actor {
            user_id: 2,
            ..ACTOR
        };
        assert_eq!(add(&mut guard, other, 20, "👍", 998), Err(InvalidTime));
        for actor in [
            Actor {
                tenant_id: 2,
                ..ACTOR
            },
            other,
        ] {
            assert!(add(&mut guard, actor, 20, "👍", 999).is_ok());
        }
        assert!(remove(&mut guard, 1_001).is_ok());
        assert_eq!(
            remove(&mut guard, 1_001),
            Err(RateLimited {
                retry_after_ms: 999
            })
        );
        assert!(remove(&mut guard, 2_000).is_ok());
        for _ in 0..BURST {
            assert!(remove(&mut guard, 50_000).is_ok());
        }
        assert_eq!(
            remove(&mut guard, 50_000),
            Err(RateLimited {
                retry_after_ms: INTERVAL_MS
            })
        );
    }

    #[test]
    fn competing_sessions_charge_once_per_reaction_change() -> Result<(), Denial> {
        let mut guard = ReactionRateGuard::default();
        // Another user keeps the group present. Only the actor's row changes
        // between the first session's write and the second session's recheck.
        for step in 0..BURST {
            let (action, before, after) = if step % 2 == 0 {
                (Add, mine(&[]), mine(&["👍"]))
            } else {
                (Remove, mine(&["👍"]), mine(&[]))
            };
            let first = guard.admit(&LIVE, before, all(&["👍"]), ":thumbsup:", action, 0)?;
            assert_eq!((first.emoji, first.decision), ("👍", Apply(action)));
            let second = guard.admit(&LIVE, after, all(&["👍"]), "👍", action, 0)?;
            assert_eq!(second.decision, Unchanged);
        }
        assert_eq!(
            guard.admit(&LIVE, mine(&[]), all(&["👍"]), "✅", Add, 0),
            Err(RateLimited {
                retry_after_ms: INTERVAL_MS
            })
        );
        Ok(())
    }

    #[test]
    fn replays_cost_nothing_but_must_pass_clock_checks() {
        let mut guard = ReactionRateGuard::default();
        let replay = |guard: &mut ReactionRateGuard, now| {
            guard.admit(&LIVE, mine(&[]), all(&[]), ":eyes:", Remove, now)
        };
        assert_eq!(
            replay(&mut guard, 100),
            Ok(Admission {
                emoji: "👀",
                decision: Unchanged
            })
        );
        assert!(guard.tat_ms.is_empty());
        assert_eq!(replay(&mut guard, 99), Err(InvalidTime));
        assert_eq!(replay(&mut guard, u64::MAX), Err(InvalidTime));
        assert!(add(&mut guard, ACTOR, 2, "👍", 100).is_ok());
        let last = u64::MAX - BURST * INTERVAL_MS;
        for _ in 0..BURST {
            assert!(add(&mut guard, ACTOR, 2, "👍", last).is_ok());
        }
        assert_eq!(add(&mut guard, ACTOR, 2, "👍", last + 1), Err(InvalidTime));
        assert_eq!(
            add(&mut guard, ACTOR, 2, "👍", last),
            Err(RateLimited {
                retry_after_ms: INTERVAL_MS
            })
        );
    }

    #[test]
    fn global_capacity_still_applies_across_tenants() {
        let mut guard = ReactionRateGuard::default();
        for tenant_id in (1_i64..).take(MAX_TRACKED_ACTORS) {
            let actor = Actor { tenant_id, ..ACTOR };
            assert!(add(&mut guard, actor, 2, "👍", 0).is_ok());
        }
        let next = Actor {
            tenant_id: i64::MAX,
            ..ACTOR
        };
        assert_eq!(add(&mut guard, next, 2, "👍", 999), Err(AtCapacity));
        assert_eq!(guard.tat_ms.len(), MAX_TRACKED_ACTORS);
        assert!(add(&mut guard, next, 2, "👍", 1_000).is_ok());
        assert_eq!(guard.tat_ms.len(), 1);
    }

    #[test]
    fn tenant_capacity_reclaims_only_fully_refilled_actors() {
        let mut guard = ReactionRateGuard::default();
        for user_id in (1_i64..).take(MAX_TENANT_ACTORS) {
            assert!(add(&mut guard, Actor { user_id, ..ACTOR }, 2, "👍", 0).is_ok());
        }
        let next = Actor {
            user_id: i64::MAX,
            ..ACTOR
        };
        for _ in 1..BURST {
            assert!(add(&mut guard, ACTOR, 2, "👍", 0).is_ok());
        }
        assert_eq!(add(&mut guard, next, 2, "👍", 999), Err(AtCapacity));
        assert_eq!(guard.tat_ms.len(), MAX_TENANT_ACTORS);
        let other = Actor {
            tenant_id: 2,
            ..next
        };
        assert!(add(&mut guard, other, 2, "👍", 999).is_ok());
        assert!(add(&mut guard, next, 2, "👍", 1_000).is_ok());
        assert_eq!(guard.tat_ms.len(), 3);
        assert!(add(&mut guard, ACTOR, 2, "👍", 1_000).is_ok());
        assert_eq!(
            add(&mut guard, ACTOR, 2, "👍", 1_000),
            Err(RateLimited {
                retry_after_ms: 1_000
            })
        );
    }
}
