//! Pure decisions for explicit reaction and channel pin changes. Supply a verified
//! actor and complete, current server projections, never request-supplied grants.
//! A writer must recheck the decision in the transaction that applies the change.
//! In particular, replaying a toggle can reverse an already successful change.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// Each exact spelling in the Chat picker is one extended grapheme cluster.
/// The heart includes its variation selector and sets the UTF-8 byte ceiling.
pub const ALLOWED_EMOJI: &[&str] = &["👍", "❤️", "😂", "🎉", "👀", "✅"];
pub const MAX_EMOJI_BYTES: usize = 6;

/// Bound the complete projection, including pins awaiting tombstone cleanup.
/// At this bound a new pin must wait for a row to be removed.
pub const MAX_PIN_ROWS: usize = 1_024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    pub tenant_id: i64,
    pub channel_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Actor {
    pub tenant_id: i64,
    pub user_id: i64,
    pub guest: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Member,
    /// Current channel owner or admin.
    Moderator,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Membership {
    pub channel: Channel,
    pub user_id: i64,
    pub role: Role,
    /// Effective write permission, false for read-only members or channels.
    pub can_post: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message {
    pub channel: Channel,
    pub message_id: i64,
    pub tombstoned: bool,
}

/// Project only this user's reactions on this message, even when the set
/// is empty. The amount of work is independent of the number of other users.
pub struct UserReactions<'a> {
    pub message: Message,
    pub user_id: i64,
    pub emojis: &'a [&'a str],
}

pub struct ChannelPins<'a> {
    pub channel: Channel,
    /// Effective channel limit, at most [MAX_PIN_ROWS]. Zero permits only cleanup.
    pub limit: usize,
    pub messages: &'a [Message],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Add,
    Remove,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Apply(Action),
    Unchanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    Denied,
    Tombstoned,
    InvalidEmoji,
    InvalidSnapshot,
    PinLimit,
}

fn allowed(emoji: &str) -> bool {
    // Exact matching rejects controls, bidi overrides, alternate spellings
    // and extra graphemes without normalizing or truncating the input.
    emoji.len() <= MAX_EMOJI_BYTES && ALLOWED_EMOJI.contains(&emoji)
}

fn decide(action: Action, present: bool) -> Decision {
    match (action, present) {
        (Action::Add, true) | (Action::Remove, false) => Decision::Unchanged,
        _ => Decision::Apply(action),
    }
}

pub struct ReactionPinPolicy {
    pub actor: Actor,
    /// Absent for unknown, departed, revoked or unentitled users.
    pub membership: Option<Membership>,
}

impl ReactionPinPolicy {
    fn authorize(&self, message: Message) -> Result<Role, PolicyError> {
        let member = self.membership.ok_or(PolicyError::Denied)?;
        if self.actor.tenant_id <= 0
            || self.actor.user_id <= 0
            || self.actor.guest
            || self.actor.tenant_id != member.channel.tenant_id
            || self.actor.user_id != member.user_id
            || !member.can_post
            || member.channel.channel_id <= 0
            || member.channel != message.channel
            || message.message_id <= 0
        {
            return Err(PolicyError::Denied);
        }
        if message.tombstoned {
            return Err(PolicyError::Tombstoned);
        }
        Ok(member.role)
    }

    pub fn reaction(
        &self,
        current: UserReactions<'_>,
        emoji: &str,
        action: Action,
    ) -> Result<Decision, PolicyError> {
        self.authorize(current.message)?;
        if current.user_id != self.actor.user_id {
            return Err(PolicyError::Denied);
        }
        if !allowed(emoji) {
            return Err(PolicyError::InvalidEmoji);
        }
        if current.emojis.len() > ALLOWED_EMOJI.len() {
            return Err(PolicyError::InvalidSnapshot);
        }
        // The storage key permits each emoji only once per message and user.
        for (index, existing) in current.emojis.iter().enumerate() {
            if !allowed(existing) || current.emojis[..index].contains(existing) {
                return Err(PolicyError::InvalidSnapshot);
            }
        }
        Ok(decide(action, current.emojis.contains(&emoji)))
    }

    pub fn pin(
        &self,
        message: Message,
        pins: ChannelPins<'_>,
        action: Action,
    ) -> Result<Decision, PolicyError> {
        if self.authorize(message)? != Role::Moderator {
            return Err(PolicyError::Denied);
        }
        if pins.channel != message.channel
            || pins.limit > MAX_PIN_ROWS
            || pins.messages.len() > MAX_PIN_ROWS
        {
            return Err(PolicyError::InvalidSnapshot);
        }

        // Count distinct live pins. Conflicting versions cannot establish
        // either the target's liveness or the remaining channel capacity.
        let mut seen = BTreeMap::new();
        for pin in pins.messages {
            if pin.channel != pins.channel || pin.message_id <= 0 {
                return Err(PolicyError::InvalidSnapshot);
            }
            if pin.message_id == message.message_id && pin.tombstoned {
                return Err(PolicyError::Tombstoned);
            }
            let prior = seen.insert(pin.message_id, pin.tombstoned);
            if prior.is_some_and(|deleted| deleted != pin.tombstoned) {
                return Err(PolicyError::InvalidSnapshot);
            }
        }
        let decision = decide(action, seen.contains_key(&message.message_id));
        if decision == Decision::Apply(Action::Add)
            && (pins.messages.len() == MAX_PIN_ROWS
                || seen.values().filter(|&&deleted| !deleted).count() >= pins.limit)
        {
            return Err(PolicyError::PinLimit);
        }
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Add, Remove};
    use Decision::{Apply, Unchanged};
    use PolicyError::{Denied, InvalidEmoji, InvalidSnapshot, PinLimit, Tombstoned};

    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const ACTOR: Actor = Actor {
        tenant_id: 1,
        user_id: 3,
        guest: false,
    };
    const MODERATOR: Membership = Membership {
        channel: CHANNEL,
        user_id: 3,
        role: Role::Moderator,
        can_post: true,
    };
    const MESSAGE: Message = Message {
        channel: CHANNEL,
        message_id: 4,
        tombstoned: false,
    };
    const OTHER: Message = Message {
        message_id: 5,
        ..MESSAGE
    };
    const POLICY: ReactionPinPolicy = ReactionPinPolicy {
        actor: ACTOR,
        membership: Some(MODERATOR),
    };

    fn reactions<'a>(emojis: &'a [&'a str]) -> UserReactions<'a> {
        UserReactions {
            message: MESSAGE,
            user_id: ACTOR.user_id,
            emojis,
        }
    }

    fn pins(limit: usize, messages: &[Message]) -> ChannelPins<'_> {
        ChannelPins {
            channel: CHANNEL,
            limit,
            messages,
        }
    }

    #[test]
    fn missing_or_mismatched_authority_denies_even_replays() {
        for policy in [
            ReactionPinPolicy {
                membership: None,
                ..POLICY
            },
            ReactionPinPolicy {
                actor: Actor {
                    guest: true,
                    ..ACTOR
                },
                ..POLICY
            },
            ReactionPinPolicy {
                actor: Actor {
                    tenant_id: 9,
                    ..ACTOR
                },
                ..POLICY
            },
            ReactionPinPolicy {
                actor: Actor {
                    user_id: 9,
                    ..ACTOR
                },
                ..POLICY
            },
            ReactionPinPolicy {
                membership: Some(Membership {
                    can_post: false,
                    ..MODERATOR
                }),
                ..POLICY
            },
        ] {
            for action in [Add, Remove] {
                assert_eq!(
                    policy.reaction(reactions(&["👍"]), "👍", action),
                    Err(Denied)
                );
                assert_eq!(
                    policy.pin(MESSAGE, pins(1, &[MESSAGE]), action),
                    Err(Denied)
                );
            }
        }
    }

    #[test]
    fn matching_nonpositive_identifiers_never_establish_membership() {
        for (tenant_id, channel_id, user_id) in [(0, 2, 3), (1, -1, 3), (1, 2, 0)] {
            let channel = Channel {
                tenant_id,
                channel_id,
            };
            let policy = ReactionPinPolicy {
                actor: Actor {
                    tenant_id,
                    user_id,
                    ..ACTOR
                },
                membership: Some(Membership {
                    channel,
                    user_id,
                    ..MODERATOR
                }),
            };
            let message = Message { channel, ..MESSAGE };
            let current = UserReactions {
                message,
                user_id,
                emojis: &[],
            };
            let snapshot = ChannelPins {
                channel,
                ..pins(1, &[])
            };
            assert_eq!(policy.reaction(current, "👍", Add), Err(Denied));
            assert_eq!(policy.pin(message, snapshot, Add), Err(Denied));
        }
    }

    #[test]
    fn both_directions_require_a_live_message_in_the_same_tenant_and_channel() {
        for (message, error) in [
            (
                Message {
                    message_id: 0,
                    ..MESSAGE
                },
                Denied,
            ),
            (
                Message {
                    channel: Channel {
                        tenant_id: 9,
                        ..CHANNEL
                    },
                    ..MESSAGE
                },
                Denied,
            ),
            (
                Message {
                    channel: Channel {
                        channel_id: 9,
                        ..CHANNEL
                    },
                    ..MESSAGE
                },
                Denied,
            ),
            (
                Message {
                    tombstoned: true,
                    ..MESSAGE
                },
                Tombstoned,
            ),
        ] {
            for action in [Add, Remove] {
                let current = UserReactions {
                    message,
                    ..reactions(&[])
                };
                assert_eq!(POLICY.reaction(current, "👍", action), Err(error));
                assert_eq!(POLICY.pin(message, pins(1, &[]), action), Err(error));
            }
        }
    }

    #[test]
    fn member_reaction_changes_are_idempotent_per_message_user_and_emoji() {
        let member = ReactionPinPolicy {
            membership: Some(Membership {
                role: Role::Member,
                ..MODERATOR
            }),
            ..POLICY
        };
        assert_eq!(member.reaction(reactions(&[]), "👍", Add), Ok(Apply(Add)));
        assert_eq!(
            member.reaction(reactions(&["👍"]), "👍", Add),
            Ok(Unchanged)
        );
        assert_eq!(
            member.reaction(reactions(&["👍"]), "❤️", Add),
            Ok(Apply(Add))
        );
        assert_eq!(
            member.reaction(reactions(&["👍"]), "👍", Remove),
            Ok(Apply(Remove))
        );
        assert_eq!(
            member.reaction(reactions(&["❤️"]), "👍", Remove),
            Ok(Unchanged)
        );
        let other_message = UserReactions {
            message: OTHER,
            ..reactions(&[])
        };
        assert_eq!(member.reaction(other_message, "👍", Add), Ok(Apply(Add)));
        for action in [Add, Remove] {
            let foreign = UserReactions {
                user_id: 9,
                ..reactions(&["👍"])
            };
            assert_eq!(member.reaction(foreign, "👍", action), Err(Denied));
            assert_eq!(
                member.pin(MESSAGE, pins(1, &[MESSAGE]), action),
                Err(Denied)
            );
        }
    }

    #[test]
    fn duplicate_actor_rows_cannot_authorize_a_change_or_replay() {
        for action in [Add, Remove] {
            for emoji in ["👍", "✅"] {
                let current = reactions(&["👍", "❤️", "👍"]);
                assert_eq!(
                    POLICY.reaction(current, emoji, action),
                    Err(InvalidSnapshot)
                );
            }
        }
    }

    #[test]
    fn only_exact_single_graphemes_from_the_picker_are_accepted() {
        assert_eq!("❤️".len(), MAX_EMOJI_BYTES);
        for emoji in ["👍", "❤️", "😂", "🎉", "👀", "✅"] {
            assert_eq!(POLICY.reaction(reactions(&[]), emoji, Add), Ok(Apply(Add)));
        }
        for invalid in [
            "",
            "x",
            "👍 ",
            "👍\0",
            "\n",
            "\u{202e}✅",
            "\u{2066}",
            "❤",
            "🔥",
            "✅✅",
            "👍👍",
            "👍🏽",
            "❤️\u{fe0f}",
            "\u{200d}",
        ] {
            for action in [Add, Remove] {
                assert_eq!(
                    POLICY.reaction(reactions(&[]), invalid, action),
                    Err(InvalidEmoji)
                );
            }
        }
        for invalid in [&["👍", "x"][..], &["👍"; 7]] {
            assert_eq!(
                POLICY.reaction(reactions(invalid), "👍", Add),
                Err(InvalidSnapshot)
            );
        }
    }

    #[test]
    fn cap_counts_distinct_live_pins_and_never_blocks_cleanup() {
        let deleted = Message {
            message_id: 6,
            tombstoned: true,
            ..MESSAGE
        };
        let current = [OTHER, OTHER, deleted];
        assert_eq!(POLICY.pin(MESSAGE, pins(2, &current), Add), Ok(Apply(Add)));
        assert_eq!(POLICY.pin(MESSAGE, pins(1, &current), Add), Err(PinLimit));
        assert_eq!(
            POLICY.pin(MESSAGE, pins(1, &current), Remove),
            Ok(Unchanged)
        );
        assert_eq!(POLICY.pin(OTHER, pins(1, &current), Add), Ok(Unchanged));
        assert_eq!(
            POLICY.pin(OTHER, pins(0, &current), Remove),
            Ok(Apply(Remove))
        );
        assert_eq!(POLICY.pin(MESSAGE, pins(0, &[]), Add), Err(PinLimit));
    }

    #[test]
    fn full_projection_allows_replay_and_removal_without_growing() {
        let mut rows = [OTHER; MAX_PIN_ROWS];
        for (row, id) in rows.iter_mut().zip(OTHER.message_id..) {
            row.message_id = id;
        }
        let full = || pins(MAX_PIN_ROWS, &rows);
        assert_eq!(POLICY.pin(MESSAGE, full(), Add), Err(PinLimit));
        assert_eq!(POLICY.pin(OTHER, full(), Add), Ok(Unchanged));
        assert_eq!(POLICY.pin(OTHER, full(), Remove), Ok(Apply(Remove)));
    }

    #[test]
    fn reject_foreign_conflicting_or_oversized_pin_snapshots_before_replay() {
        let foreign = Channel {
            tenant_id: 9,
            ..CHANNEL
        };
        let wrong_channel = Message {
            channel: foreign,
            ..OTHER
        };
        let deleted = Message {
            tombstoned: true,
            ..OTHER
        };
        let rows = [MESSAGE; MAX_PIN_ROWS + 1];
        for snapshot in [
            ChannelPins {
                channel: foreign,
                ..pins(1, &[])
            },
            pins(1, &[MESSAGE, wrong_channel]),
            pins(1, &[MESSAGE, OTHER, deleted]),
            pins(1, &[MESSAGE, deleted, OTHER]),
            pins(1, &rows),
            pins(usize::MAX, &[]),
        ] {
            assert_eq!(POLICY.pin(MESSAGE, snapshot, Add), Err(InvalidSnapshot));
        }
        for action in [Add, Remove] {
            assert_eq!(
                POLICY.pin(OTHER, pins(1, &[deleted]), action),
                Err(Tombstoned)
            );
        }
    }
}
