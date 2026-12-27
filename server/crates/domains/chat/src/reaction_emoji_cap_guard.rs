//! Preflight an explicit reaction change for one visible message. Supply current
//! server authority and a complete, actor-specific projection from the same
//! snapshot. The writer must recheck under its lock, use the admitted spelling
//! and skip unchanged writes. Replaying a toggle can undo an earlier success.
#![forbid(unsafe_code)]

use crate::reaction_pin_policy::ALLOWED_EMOJI;
pub use crate::reaction_pin_policy::{Action, Actor, Channel, Decision, Membership, Message, Role};
pub use crate::reaction_rate_guard::Admission;
pub use crate::thread_summary::MAX_REACTION_KINDS;

/// Excludes the two ASCII colons.
pub const MAX_CUSTOM_NAME_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub channel: Channel,
    pub message_id: i64,
}

/// One group from the Chat message projection. The storage key is unique
/// per (message, user, emoji), so each true `mine` consumes one user slot.
#[derive(Clone, Copy)]
pub struct Reaction<'a> {
    pub emoji: &'a str,
    pub count: i64,
    pub mine: bool,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub message: Message,
    /// Verified viewer used to compute every group's `mine` flag.
    pub user_id: i64,
    pub deleted: bool,
    /// Effective archive and lock state, including inherited restrictions.
    pub archived: bool,
    pub locked: bool,
    /// Independent count before any projection limit or filtering.
    pub total_kinds: usize,
    pub reactions: &'a [Reaction<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Denied,
    InvalidPolicy,
    InvalidEmoji,
    InvalidSnapshot,
    Unavailable,
    DistinctLimit,
    UserLimit,
}

/// Trusted scope and effective policy. Both limits are inclusive, up to
/// [MAX_REACTION_KINDS]. Zero allows only cleanup and idempotent retries.
#[derive(Clone, Copy)]
pub struct ReactionEmojiCapGuard {
    pub scope: Scope,
    pub max_distinct: usize,
    pub max_per_user: usize,
}

impl ReactionEmojiCapGuard {
    /// Pass no membership for revoked or ineligible actors. The lookup must
    /// return None for absent or invisible targets, including history gaps.
    pub fn decide<'input, 'rows>(
        &self,
        actor: Actor,
        membership: Option<Membership>,
        target: Scope,
        input: &'input str,
        action: Action,
        lookup: impl FnOnce(Scope, i64) -> Option<Snapshot<'rows>>,
    ) -> Result<Admission<'input>, Denial> {
        let member = membership.ok_or(Denial::Denied)?;
        if target != self.scope
            || target.channel.tenant_id <= 0
            || target.channel.channel_id <= 0
            || target.message_id <= 0
            || actor.tenant_id != target.channel.tenant_id
            || actor.user_id <= 0
            || actor.guest
            || member.channel != target.channel
            || member.user_id != actor.user_id
            || !member.can_post
        {
            return Err(Denial::Denied);
        }
        if self.max_distinct > MAX_REACTION_KINDS || self.max_per_user > MAX_REACTION_KINDS {
            return Err(Denial::InvalidPolicy);
        }
        let emoji = canonical(input).ok_or(Denial::InvalidEmoji)?;
        let current = lookup(target, actor.user_id).ok_or(Denial::Denied)?;
        if current.message.channel != target.channel
            || current.message.message_id != target.message_id
            || current.user_id != actor.user_id
        {
            return Err(Denial::Denied);
        }
        if current.message.tombstoned || current.deleted || current.archived || current.locked {
            return Err(Denial::Unavailable);
        }

        let decision = self.change(current, emoji, action)?;
        Ok(Admission { emoji, decision })
    }

    fn change(
        &self,
        current: Snapshot<'_>,
        emoji: &str,
        action: Action,
    ) -> Result<Decision, Denial> {
        let groups = current.reactions;
        if groups.len() != current.total_kinds || groups.len() > MAX_REACTION_KINDS {
            return Err(Denial::InvalidSnapshot);
        }
        let mut mine = 0usize;
        let mut existing = None;
        for (index, group) in groups.iter().enumerate() {
            // Check the entire bounded projection before admitting even a retry.
            // Aliases in storage would make the exact key for removal ambiguous.
            if group.count <= 0
                || canonical(group.emoji) != Some(group.emoji)
                || groups
                    .iter()
                    .take(index)
                    .any(|prior| prior.emoji == group.emoji)
            {
                return Err(Denial::InvalidSnapshot);
            }
            if group.mine {
                mine = mine.checked_add(1).ok_or(Denial::InvalidSnapshot)?;
            }
            if group.emoji == emoji {
                existing = Some(group);
            }
        }
        match (action, existing.is_some_and(|group| group.mine)) {
            (Action::Add, true) | (Action::Remove, false) => return Ok(Decision::Unchanged),
            (Action::Remove, true) => return Ok(Decision::Apply(Action::Remove)),
            (Action::Add, false) => {}
        }

        // A second user can share a full message's existing slot. After a
        // policy reduction no new adds are allowed while over either limit.
        let distinct = groups
            .len()
            .checked_add(usize::from(existing.is_none()))
            .ok_or(Denial::InvalidSnapshot)?;
        if distinct > self.max_distinct {
            return Err(Denial::DistinctLimit);
        }
        if mine.checked_add(1).ok_or(Denial::InvalidSnapshot)? > self.max_per_user {
            return Err(Denial::UserLimit);
        }
        if let Some(group) = existing {
            group.count.checked_add(1).ok_or(Denial::InvalidSnapshot)?;
        }
        Ok(Decision::Apply(Action::Add))
    }
}

/// Match the picker aliases in reaction_rate_guard. Custom names use a
/// single ASCII spelling, with no trimming, case folding or hidden characters.
fn canonical(input: &str) -> Option<&str> {
    if input.len() > MAX_CUSTOM_NAME_BYTES + 2 {
        return None;
    }
    match input {
        ":thumbsup:" => Some("👍"),
        ":heart:" => Some("❤️"),
        ":joy:" => Some("😂"),
        ":tada:" => Some("🎉"),
        ":eyes:" => Some("👀"),
        ":white_check_mark:" => Some("✅"),
        _ if ALLOWED_EMOJI.contains(&input) => Some(input),
        _ => {
            let name = input.strip_prefix(':')?.strip_suffix(':')?;
            let mut bytes = name.bytes();
            let first = bytes.next()?;
            (matches!(first, b'a'..=b'z' | b'0'..=b'9')
                && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')))
            .then_some(input)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Add, Remove};
    use Decision::{Apply, Unchanged};
    use Denial::*;

    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const TARGET: Scope = Scope {
        channel: CHANNEL,
        message_id: 3,
    };
    const ACTOR: Actor = Actor {
        tenant_id: 1,
        user_id: 4,
        guest: false,
    };
    const MEMBER: Membership = Membership {
        channel: CHANNEL,
        user_id: ACTOR.user_id,
        role: Role::Member,
        can_post: true,
    };
    const GUARD: ReactionEmojiCapGuard = ReactionEmojiCapGuard {
        scope: TARGET,
        max_distinct: 2,
        max_per_user: 1,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        message: Message {
            channel: CHANNEL,
            message_id: TARGET.message_id,
            tombstoned: false,
        },
        user_id: ACTOR.user_id,
        deleted: false,
        archived: false,
        locked: false,
        total_kinds: 0,
        reactions: &[],
    };
    const OTHER: Reaction<'static> = Reaction {
        emoji: "👍",
        count: 50,
        mine: false,
    };
    const MINE: Reaction<'static> = Reaction {
        emoji: ":ship_it-2:",
        count: 1,
        mine: true,
    };

    fn snapshot<'a>(reactions: &'a [Reaction<'a>]) -> Snapshot<'a> {
        Snapshot {
            reactions,
            total_kinds: reactions.len(),
            ..LIVE
        }
    }

    fn decide(
        guard: ReactionEmojiCapGuard,
        current: Snapshot<'_>,
        emoji: &str,
        action: Action,
    ) -> Result<Decision, Denial> {
        guard
            .decide(ACTOR, Some(MEMBER), TARGET, emoji, action, |scope, user| {
                assert_eq!((scope, user), (TARGET, ACTOR.user_id));
                Some(current)
            })
            .map(|admission| admission.decision)
    }

    fn scope(tenant_id: i64, channel_id: i64, message_id: i64) -> Scope {
        Scope {
            channel: Channel {
                tenant_id,
                channel_id,
            },
            message_id,
        }
    }

    fn no_lookup(_: Scope, _: i64) -> Option<Snapshot<'static>> {
        unreachable!("denied before lookup")
    }

    #[test]
    fn invalid_authority_or_scope_never_invokes_lookup() {
        let guest = Actor {
            guest: true,
            ..ACTOR
        };
        let foreign = Actor {
            tenant_id: 9,
            ..ACTOR
        };
        let invalid = Actor {
            user_id: 0,
            ..ACTOR
        };
        let readonly = Membership {
            can_post: false,
            ..MEMBER
        };
        let wrong_user = Membership {
            user_id: 9,
            ..MEMBER
        };
        let zero_user = Membership {
            user_id: 0,
            ..MEMBER
        };
        for (actor, membership) in [
            (ACTOR, None),
            (guest, Some(MEMBER)),
            (foreign, Some(MEMBER)),
            (invalid, Some(zero_user)),
            (ACTOR, Some(wrong_user)),
            (ACTOR, Some(readonly)),
        ] {
            for action in [Add, Remove] {
                assert_eq!(
                    GUARD.decide(actor, membership, TARGET, "👍", action, no_lookup),
                    Err(Denied)
                );
            }
        }
        for target in [scope(9, 2, 3), scope(1, 9, 3), scope(1, 2, 9)] {
            assert_eq!(
                GUARD.decide(ACTOR, Some(MEMBER), target, "👍", Add, no_lookup),
                Err(Denied)
            );
            if target.channel != CHANNEL {
                let member = Membership {
                    channel: target.channel,
                    ..MEMBER
                };
                assert_eq!(
                    GUARD.decide(ACTOR, Some(member), TARGET, "👍", Remove, no_lookup),
                    Err(Denied)
                );
            }
        }
        for scope in [scope(1, 2, 0), scope(1, -1, 3), scope(0, 2, 3)] {
            let guard = ReactionEmojiCapGuard { scope, ..GUARD };
            let actor = Actor {
                tenant_id: scope.channel.tenant_id,
                ..ACTOR
            };
            let member = Membership {
                channel: scope.channel,
                ..MEMBER
            };
            assert_eq!(
                guard.decide(actor, Some(member), scope, "👍", Add, no_lookup),
                Err(Denied)
            );
        }
    }

    #[test]
    fn missing_or_misbound_snapshot_hides_lifecycle_and_quota() {
        assert_eq!(
            GUARD.decide(ACTOR, Some(MEMBER), TARGET, "👍", Add, |_, _| None),
            Err(Denied)
        );
        for (target, user_id) in [
            (TARGET, 9),
            (scope(9, 2, 3), ACTOR.user_id),
            (scope(1, 9, 3), ACTOR.user_id),
            (scope(1, 2, 9), ACTOR.user_id),
        ] {
            let current = Snapshot {
                message: Message {
                    channel: target.channel,
                    message_id: target.message_id,
                    ..LIVE.message
                },
                user_id,
                archived: true,
                total_kinds: usize::MAX,
                ..LIVE
            };
            assert_eq!(decide(GUARD, current, "👍", Remove), Err(Denied));
        }
    }

    #[test]
    fn lifecycle_blocks_changes_and_replays_even_for_moderators() {
        let present = snapshot(&[MINE]);
        let moderator = Membership {
            role: Role::Moderator,
            ..MEMBER
        };
        for current in [
            Snapshot {
                archived: true,
                ..present
            },
            Snapshot {
                locked: true,
                ..present
            },
            Snapshot {
                deleted: true,
                ..present
            },
            Snapshot {
                message: Message {
                    tombstoned: true,
                    ..LIVE.message
                },
                ..present
            },
        ] {
            for action in [Add, Remove] {
                for emoji in [MINE.emoji, OTHER.emoji] {
                    assert_eq!(
                        GUARD.decide(ACTOR, Some(moderator), TARGET, emoji, action, |_, _| Some(
                            current
                        )),
                        Err(Unavailable)
                    );
                }
            }
        }
    }

    #[test]
    fn explicit_changes_are_idempotent_and_only_affect_the_viewer() {
        let full = snapshot(&[OTHER, MINE]);
        assert_eq!(
            decide(GUARD, snapshot(&[OTHER]), MINE.emoji, Add),
            Ok(Apply(Add))
        );
        assert_eq!(decide(GUARD, full, MINE.emoji, Add), Ok(Unchanged));
        assert_eq!(decide(GUARD, full, OTHER.emoji, Add), Err(UserLimit));
        assert_eq!(decide(GUARD, full, OTHER.emoji, Remove), Ok(Unchanged));
        assert_eq!(decide(GUARD, full, MINE.emoji, Remove), Ok(Apply(Remove)));
        assert_eq!(
            decide(GUARD, snapshot(&[OTHER]), MINE.emoji, Remove),
            Ok(Unchanged)
        );
        assert_eq!(decide(GUARD, snapshot(&[OTHER]), "🎉", Add), Ok(Apply(Add)));
    }

    #[test]
    fn sharing_a_full_slot_costs_only_one_user_slot() {
        let guard = ReactionEmojiCapGuard {
            max_per_user: 2,
            ..GUARD
        };
        let full = snapshot(&[OTHER, MINE]);
        assert_eq!(decide(guard, full, "✅", Add), Err(DistinctLimit));
        assert_eq!(decide(guard, full, ":thumbsup:", Add), Ok(Apply(Add)));
        let shared = Reaction {
            mine: true,
            ..OTHER
        };
        assert_eq!(
            decide(guard, snapshot(&[shared, MINE]), ":thumbsup:", Add),
            Ok(Unchanged)
        );
        assert_eq!(
            decide(guard, snapshot(&[shared, MINE]), "👍", Remove),
            Ok(Apply(Remove))
        );
        assert_eq!(decide(guard, full, "✅", Add), Err(DistinctLimit));
    }

    #[test]
    fn policy_reductions_preserve_cleanup_and_replay_only() {
        let current = snapshot(&[MINE, OTHER]);
        for (max_distinct, max_per_user, error) in [
            (1, 2, DistinctLimit),
            (0, 0, DistinctLimit),
            (2, 0, UserLimit),
        ] {
            let guard = ReactionEmojiCapGuard {
                max_distinct,
                max_per_user,
                ..GUARD
            };
            assert_eq!(decide(guard, current, OTHER.emoji, Add), Err(error));
            assert_eq!(decide(guard, current, MINE.emoji, Add), Ok(Unchanged));
            assert_eq!(
                decide(guard, current, MINE.emoji, Remove),
                Ok(Apply(Remove))
            );
        }
        for guard in [
            ReactionEmojiCapGuard {
                max_distinct: MAX_REACTION_KINDS + 1,
                ..GUARD
            },
            ReactionEmojiCapGuard {
                max_per_user: usize::MAX,
                ..GUARD
            },
        ] {
            assert_eq!(
                guard.decide(ACTOR, Some(MEMBER), TARGET, "👍", Remove, no_lookup),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn complete_group_projection_has_an_inclusive_hard_limit() {
        let names: Vec<_> = (0..=MAX_REACTION_KINDS)
            .map(|i| format!(":kind_{i}:"))
            .collect();
        let mut rows: Vec<_> = names
            .iter()
            .map(|name| Reaction {
                emoji: name,
                ..MINE
            })
            .collect();
        let guard = ReactionEmojiCapGuard {
            max_distinct: MAX_REACTION_KINDS,
            max_per_user: MAX_REACTION_KINDS,
            ..GUARD
        };
        assert_eq!(
            decide(guard, snapshot(&rows), "👍", Remove),
            Err(InvalidSnapshot)
        );
        rows.pop();
        assert_eq!(
            decide(guard, snapshot(&rows), "👍", Add),
            Err(DistinctLimit)
        );
        rows.pop();
        assert_eq!(decide(guard, snapshot(&rows), "👍", Add), Ok(Apply(Add)));
    }

    #[test]
    fn bad_evidence_cannot_authorize_replay_or_overflow_a_group() {
        for current in [
            Snapshot {
                total_kinds: 2,
                ..snapshot(&[MINE])
            },
            snapshot(&[MINE, MINE]),
            snapshot(&[MINE, Reaction { count: 0, ..OTHER }]),
            snapshot(&[MINE, Reaction { count: -1, ..OTHER }]),
            snapshot(&[
                MINE,
                Reaction {
                    emoji: ":thumbsup:",
                    ..OTHER
                },
            ]),
            snapshot(&[
                MINE,
                Reaction {
                    emoji: ":bad\u{200b}:",
                    ..OTHER
                },
            ]),
        ] {
            assert_eq!(
                decide(GUARD, current, MINE.emoji, Add),
                Err(InvalidSnapshot)
            );
        }
        let saturated = Reaction {
            count: i64::MAX,
            ..OTHER
        };
        assert_eq!(
            decide(GUARD, snapshot(&[saturated]), "👍", Add),
            Err(InvalidSnapshot)
        );
    }

    #[test]
    fn picker_aliases_return_the_canonical_write_key() {
        for (input, emoji) in [
            (":thumbsup:", "👍"),
            (":heart:", "❤️"),
            (":joy:", "😂"),
            (":tada:", "🎉"),
            (":eyes:", "👀"),
            (":white_check_mark:", "✅"),
        ] {
            let mine = Reaction { emoji, ..MINE };
            let rows = [mine];
            assert_eq!(
                GUARD.decide(ACTOR, Some(MEMBER), TARGET, input, Remove, |_, _| Some(
                    snapshot(&rows)
                )),
                Ok(Admission {
                    emoji,
                    decision: Apply(Remove)
                })
            );
        }
        let longest = format!(":{}:", "x".repeat(MAX_CUSTOM_NAME_BYTES));
        assert_eq!(decide(GUARD, LIVE, &longest, Add), Ok(Apply(Add)));
    }

    #[test]
    fn invalid_input_is_opaque_and_rejected_before_lookup() {
        let oversized = format!(":{}:", "x".repeat(MAX_CUSTOM_NAME_BYTES + 1));
        for input in [
            "",
            " ",
            "❤",
            "👍👍",
            "👍\u{200b}",
            ":",
            "::",
            ":_:",
            ":A:",
            ":a:b:",
            ":a b:",
            " :joy:",
            ":joy:\n",
            ":bad\t:",
            ":x\r:",
            ":x\0:",
            ":x\u{85}:",
            "\u{200b}",
            ":x\u{202e}:",
            ":x\u{2066}:",
            ":\u{200b}:",
            ":x\u{feff}:",
            ":x\u{ad}:",
            ":x\u{34f}:",
            ":x\u{180e}:",
            ":x\u{2028}:",
            ":x\u{2029}:",
            ":x\u{e007f}:",
            "private@example.invalid",
            &oversized,
        ] {
            for action in [Add, Remove] {
                let result = GUARD.decide(ACTOR, Some(MEMBER), TARGET, input, action, no_lookup);
                assert_eq!(result, Err(InvalidEmoji));
                assert_eq!(format!("{result:?}"), "Err(InvalidEmoji)");
            }
        }
    }
}
