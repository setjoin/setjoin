//! Preflight an explicit pin or unpin against one current server snapshot.
//! The writer must recheck under the channel lock and skip writes for
//! [Decision::Unchanged]. Retrying a toggle could undo a successful pin.
#![forbid(unsafe_code)]

pub use crate::reaction_pin_policy::{
    Action, Actor, Channel, ChannelPins, Decision, Membership, Message, Role, MAX_PIN_ROWS,
};
use crate::reaction_pin_policy::{PolicyError, ReactionPinPolicy};

#[derive(Clone, Copy)]
pub struct Target {
    pub message: Message,
    /// A deletion can be visible before the message becomes a tombstone.
    pub deleted: bool,
}

pub struct PinnedMsgQuotaGuard<'a> {
    pub channel: Channel,
    pub archived: bool,
    /// Complete channel projection with the effective per-channel limit.
    pub pins: ChannelPins<'a>,
    /// Independent row count before pagination, including pending cleanup.
    pub total_rows: usize,
}

/// Scope, authority and malformed evidence share one opaque denial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Denied,
    Archived,
    Unavailable,
    PinLimit,
}

impl PinnedMsgQuotaGuard<'_> {
    /// Supply the verified actor and current effective membership. Only a
    /// writable moderator may change pins, including idempotent requests.
    pub fn decide(
        &self,
        actor: Actor,
        membership: Option<Membership>,
        target: Target,
        action: Action,
    ) -> Result<Decision, Denial> {
        // Bind the actor and target before inspecting channel state.
        let member = membership.ok_or(Denial::Denied)?;
        if self.channel.tenant_id <= 0
            || self.channel.channel_id <= 0
            || actor.tenant_id != self.channel.tenant_id
            || actor.user_id <= 0
            || actor.user_id != member.user_id
            || member.channel != self.channel
            || target.message.channel != self.channel
            || target.message.message_id <= 0
            || actor.guest
            || member.role != Role::Moderator
            || !member.can_post
        {
            return Err(Denial::Denied);
        }

        // Check every row's scope before archive, deletion or replay can
        // short-circuit the shared policy, even if the target appears first.
        let pins = &self.pins;
        if pins.channel != self.channel
            || pins.limit > MAX_PIN_ROWS
            || pins.messages.len() != self.total_rows
            || self.total_rows > MAX_PIN_ROWS
            || pins
                .messages
                .iter()
                .any(|row| row.channel != self.channel || row.message_id <= 0)
        {
            return Err(Denial::Denied);
        }

        if self.archived {
            return Err(Denial::Archived);
        }
        if target.deleted {
            return Err(Denial::Unavailable);
        }

        ReactionPinPolicy { actor, membership }
            .pin(target.message, ChannelPins { ..*pins }, action)
            .map_err(|error| match error {
                PolicyError::Tombstoned => Denial::Unavailable,
                PolicyError::PinLimit => Denial::PinLimit,
                PolicyError::Denied | PolicyError::InvalidSnapshot | PolicyError::InvalidEmoji => {
                    Denial::Denied
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Add, Remove};
    use Decision::{Apply, Unchanged};
    use Denial::{Archived, Denied, PinLimit, Unavailable};

    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const ACTOR: Actor = Actor {
        tenant_id: CHANNEL.tenant_id,
        user_id: 3,
        guest: false,
    };
    const MODERATOR: Membership = Membership {
        channel: CHANNEL,
        user_id: ACTOR.user_id,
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
    const TARGET: Target = Target {
        message: MESSAGE,
        deleted: false,
    };

    fn guard(limit: usize, messages: &[Message]) -> PinnedMsgQuotaGuard<'_> {
        PinnedMsgQuotaGuard {
            channel: CHANNEL,
            archived: false,
            pins: ChannelPins {
                channel: CHANNEL,
                limit,
                messages,
            },
            total_rows: messages.len(),
        }
    }

    #[test]
    fn scope_precedes_archive_deletion_and_replay() {
        for channel in [
            Channel {
                tenant_id: 9,
                ..CHANNEL
            },
            Channel {
                channel_id: 9,
                ..CHANNEL
            },
        ] {
            let foreign = Message { channel, ..MESSAGE };
            let rows = [MESSAGE, foreign];
            let mut mixed = guard(1, &rows);
            let mut wrong_snapshot = guard(1, &[MESSAGE]);
            wrong_snapshot.pins.channel = channel;
            let mut local = guard(1, &[MESSAGE]);
            let grant = Some(Membership {
                channel,
                ..MODERATOR
            });
            for archived in [false, true] {
                local.archived = archived;
                mixed.archived = archived;
                wrong_snapshot.archived = archived;
                for action in [Add, Remove] {
                    assert_eq!(local.decide(ACTOR, grant, TARGET, action), Err(Denied));
                    for deleted in [false, true] {
                        let target = Target {
                            message: foreign,
                            deleted,
                        };
                        assert_eq!(
                            local.decide(ACTOR, Some(MODERATOR), target, action),
                            Err(Denied)
                        );
                    }
                    for snapshot in [&mixed, &wrong_snapshot] {
                        assert_eq!(
                            snapshot.decide(ACTOR, Some(MODERATOR), TARGET, action),
                            Err(Denied)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn unauthorized_callers_cannot_infer_state_even_on_replay() {
        let guest = Actor {
            guest: true,
            ..ACTOR
        };
        let foreign = Actor {
            tenant_id: 9,
            ..ACTOR
        };
        let member = Membership {
            role: Role::Member,
            ..MODERATOR
        };
        let read_only = Membership {
            can_post: false,
            ..MODERATOR
        };
        let another = Membership {
            user_id: 9,
            ..MODERATOR
        };
        for (actor, grant) in [
            (ACTOR, None),
            (guest, Some(MODERATOR)),
            (foreign, Some(MODERATOR)),
            (ACTOR, Some(member)),
            (ACTOR, Some(read_only)),
            (ACTOR, Some(another)),
        ] {
            let mut snapshot = guard(1, &[MESSAGE]);
            for archived in [false, true] {
                snapshot.archived = archived;
                for action in [Add, Remove] {
                    assert_eq!(snapshot.decide(actor, grant, TARGET, action), Err(Denied));
                }
            }
        }
    }

    #[test]
    fn matching_nonpositive_ids_are_invalid() {
        for (tenant_id, channel_id, user_id, message_id) in
            [(0, 2, 3, 4), (1, -2, 3, 4), (1, 2, 0, 4), (1, 2, 3, -4)]
        {
            let channel = Channel {
                tenant_id,
                channel_id,
            };
            let actor = Actor {
                tenant_id,
                user_id,
                ..ACTOR
            };
            let grant = Membership {
                channel,
                user_id,
                ..MODERATOR
            };
            let message = Message {
                channel,
                message_id,
                ..MESSAGE
            };
            let target = Target { message, ..TARGET };
            let mut snapshot = guard(1, &[]);
            snapshot.channel = channel;
            snapshot.pins.channel = channel;
            assert_eq!(
                snapshot.decide(actor, Some(grant), target, Add),
                Err(Denied)
            );
        }
    }

    #[test]
    fn archive_and_either_deletion_signal_block_both_actions() {
        let tombstone = Message {
            tombstoned: true,
            ..MESSAGE
        };
        let stale = [tombstone];
        let live = guard(1, &[MESSAGE]);
        let mut archived = guard(1, &[MESSAGE]);
        archived.archived = true;
        for action in [Add, Remove] {
            assert_eq!(
                archived.decide(ACTOR, Some(MODERATOR), TARGET, action),
                Err(Archived)
            );
            for target in [
                Target {
                    deleted: true,
                    ..TARGET
                },
                Target {
                    message: tombstone,
                    ..TARGET
                },
            ] {
                assert_eq!(
                    live.decide(ACTOR, Some(MODERATOR), target, action),
                    Err(Unavailable)
                );
            }
            assert_eq!(
                guard(1, &stale).decide(ACTOR, Some(MODERATOR), TARGET, action),
                Err(Unavailable)
            );
        }
    }

    #[test]
    fn only_new_pins_consume_distinct_live_capacity() {
        let stale = Message {
            message_id: 6,
            tombstoned: true,
            ..MESSAGE
        };
        let rows = [OTHER, OTHER, stale];
        let decide = |limit, messages: &[Message], action| {
            guard(limit, messages).decide(ACTOR, Some(MODERATOR), TARGET, action)
        };
        assert_eq!(decide(2, &rows, Add), Ok(Apply(Add)));
        assert_eq!(decide(1, &rows, Add), Err(PinLimit));
        assert_eq!(decide(0, &[], Add), Err(PinLimit));
        assert_eq!(decide(1, &rows, Remove), Ok(Unchanged));
        for limit in [0, 1, 2] {
            assert_eq!(decide(limit, &[MESSAGE], Add), Ok(Unchanged));
            assert_eq!(decide(limit, &[MESSAGE], Remove), Ok(Apply(Remove)));
        }
    }

    #[test]
    fn incomplete_conflicting_or_unbounded_evidence_cannot_authorize_replay() {
        let stale = Message {
            tombstoned: true,
            ..OTHER
        };
        let conflict = [MESSAGE, OTHER, stale];
        let invalid_id = [
            MESSAGE,
            Message {
                message_id: 0,
                ..OTHER
            },
        ];
        let oversized = [MESSAGE; MAX_PIN_ROWS + 1];
        let mut partial = guard(2, &[MESSAGE]);
        partial.total_rows = 2;
        for snapshot in [
            partial,
            guard(1, &conflict),
            guard(1, &invalid_id),
            guard(1, &oversized),
            guard(usize::MAX, &[MESSAGE]),
        ] {
            for action in [Add, Remove] {
                assert_eq!(
                    snapshot.decide(ACTOR, Some(MODERATOR), TARGET, action),
                    Err(Denied)
                );
            }
        }
    }
}
