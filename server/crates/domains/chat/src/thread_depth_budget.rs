//! Preflight one Chat write against complete, current server projections.
//! Bind the verified actor, effective limits, archive state and visible target
//! in the same snapshot. Recheck under the writer's lock before committing.
//! A paged history or a viewer's filtered digest cannot establish capacity.
#![forbid(unsafe_code)]

use crate::reaction_pin_policy::{
    Action, Channel, ChannelPins, Decision, Message, PolicyError, ReactionPinPolicy, Role,
    UserReactions, ALLOWED_EMOJI, MAX_EMOJI_BYTES,
};
use crate::thread_summary::Parent;

pub const MAX_THREAD_DEPTH: usize = 32;
pub const MAX_THREAD_REPLIES: u64 = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplyLimits {
    /// Root depth is zero. Zero disables replies.
    pub max_depth: usize,
    /// All live descendants of the root, across every branch.
    pub max_replies: u64,
}

impl Default for ReplyLimits {
    fn default() -> Self {
        Self {
            // The current thread summary displays direct replies only.
            max_depth: 1,
            max_replies: MAX_THREAD_REPLIES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ancestor {
    pub message: Message,
    pub parent: Parent,
}

pub struct Thread<'a> {
    /// Ordered from the explicit root through the requested parent, inclusive.
    pub path: &'a [Ancestor],
    /// Complete live reply count for the first row, excluding the root.
    pub reply_count: u64,
}

pub struct MessageReactions<'a> {
    pub message: Message,
    /// All active kinds across users, bounded by the Chat picker size.
    pub emojis: &'a [&'a str],
    /// Zero permits cleanup only.
    pub limit: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetError {
    Policy(PolicyError),
    Archived,
    InvalidSnapshot,
    DepthLimit,
    ReplyLimit,
    ReactionLimit,
}

impl From<PolicyError> for BudgetError {
    fn from(error: PolicyError) -> Self {
        match error {
            PolicyError::InvalidSnapshot => Self::InvalidSnapshot,
            other => Self::Policy(other),
        }
    }
}

pub struct ThreadDepthBudget {
    pub policy: ReactionPinPolicy,
    pub channel: Channel,
    pub archived: bool,
}

impl ThreadDepthBudget {
    fn writable(&self, target: Message) -> Result<(), BudgetError> {
        let actor = self.policy.actor;
        let member = self.policy.membership.ok_or(PolicyError::Denied)?;
        if actor.tenant_id <= 0
            || actor.user_id <= 0
            || actor.guest
            || actor.tenant_id != self.channel.tenant_id
            || self.channel.channel_id <= 0
            || member.user_id != actor.user_id
            || member.channel != self.channel
            || !member.can_post
            || target.channel != self.channel
            || target.message_id <= 0
        {
            return Err(PolicyError::Denied.into());
        }
        if self.archived {
            return Err(BudgetError::Archived);
        }
        if target.tombstoned {
            return Err(PolicyError::Tombstoned.into());
        }
        Ok(())
    }

    pub fn reply(
        &self,
        parent: Message,
        thread: Thread<'_>,
        limits: ReplyLimits,
    ) -> Result<(), BudgetError> {
        self.writable(parent)?;
        if limits.max_depth > MAX_THREAD_DEPTH || limits.max_replies > MAX_THREAD_REPLIES {
            return Err(BudgetError::InvalidSnapshot);
        }
        // Including the root makes the path length the new reply's depth.
        let depth = thread.path.len();
        if depth > limits.max_depth {
            return Err(BudgetError::DepthLimit);
        }
        if thread.path.last().map(|row| row.message) != Some(parent) {
            return Err(BudgetError::InvalidSnapshot);
        }
        let mut expected = Parent::Root;
        for (index, row) in thread.path.iter().enumerate() {
            let message = row.message;
            if row.parent != expected
                || message.channel != self.channel
                || message.message_id <= 0
                || message.tombstoned
                || thread
                    .path
                    .iter()
                    .take(index)
                    .any(|prior| prior.message.message_id == message.message_id)
            {
                return Err(BudgetError::InvalidSnapshot);
            }
            expected = Parent::ReplyTo(message.message_id);
        }
        // Every non-root row on the path must already count as a live reply.
        let next = thread
            .reply_count
            .checked_add(1)
            .ok_or(BudgetError::ReplyLimit)?;
        if next < u64::try_from(depth).map_err(|_| BudgetError::InvalidSnapshot)? {
            return Err(BudgetError::InvalidSnapshot);
        }
        if next > limits.max_replies {
            return Err(BudgetError::ReplyLimit);
        }
        Ok(())
    }

    /// Preserve moderator checks, distinct live pin counting and replay semantics.
    pub fn pin(
        &self,
        message: Message,
        pins: ChannelPins<'_>,
        action: Action,
    ) -> Result<Decision, BudgetError> {
        if self.policy.membership.map(|member| member.role) != Some(Role::Moderator) {
            return Err(PolicyError::Denied.into());
        }
        self.writable(message)?;
        Ok(self.policy.pin(message, pins, action)?)
    }

    pub fn reaction(
        &self,
        current: UserReactions<'_>,
        all: MessageReactions<'_>,
        emoji: &str,
        action: Action,
    ) -> Result<Decision, BudgetError> {
        if current.user_id != self.policy.actor.user_id {
            return Err(PolicyError::Denied.into());
        }
        self.writable(current.message)?;
        let message = current.message;
        let mine = current.emojis;
        let decision = self.policy.reaction(current, emoji, action)?;
        if all.message != message
            || all.limit > ALLOWED_EMOJI.len()
            || all.emojis.len() > ALLOWED_EMOJI.len()
            || all
                .emojis
                .iter()
                .any(|kind| kind.len() > MAX_EMOJI_BYTES || !ALLOWED_EMOJI.contains(kind))
            || mine.iter().any(|kind| !all.emojis.contains(kind))
        {
            return Err(BudgetError::InvalidSnapshot);
        }
        if decision == Decision::Apply(Action::Add) {
            // Count picker entries once, regardless of how many users reacted.
            let kinds = ALLOWED_EMOJI
                .iter()
                .filter(|kind| all.emojis.contains(kind))
                .count();
            // After a limit reduction, allow cleanup and exact replays only
            // until the message is back within its budget.
            if kinds > all.limit || (kinds == all.limit && !all.emojis.contains(&emoji)) {
                return Err(BudgetError::ReactionLimit);
            }
        }
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reaction_pin_policy::{Actor, Membership};
    use Action::{Add, Remove};
    use BudgetError::{Archived, DepthLimit, InvalidSnapshot, Policy, ReactionLimit, ReplyLimit};
    use Decision::{Apply, Unchanged};
    use PolicyError::{Denied, InvalidEmoji, PinLimit, Tombstoned};

    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const FOREIGN: Channel = Channel {
        tenant_id: 9,
        ..CHANNEL
    };
    const ACTOR: Actor = Actor {
        tenant_id: 1,
        user_id: 3,
        guest: false,
    };
    const MEMBER: Membership = Membership {
        channel: CHANNEL,
        user_id: ACTOR.user_id,
        role: Role::Moderator,
        can_post: true,
    };
    const GUARD: ThreadDepthBudget = ThreadDepthBudget {
        policy: ReactionPinPolicy {
            actor: ACTOR,
            membership: Some(MEMBER),
        },
        channel: CHANNEL,
        archived: false,
    };
    const ROOT: Message = Message {
        channel: CHANNEL,
        message_id: 10,
        tombstoned: false,
    };
    const CHILD: Message = Message {
        message_id: 11,
        ..ROOT
    };
    const FIRST: Ancestor = Ancestor {
        message: ROOT,
        parent: Parent::Root,
    };
    const SECOND: Ancestor = Ancestor {
        message: CHILD,
        parent: Parent::ReplyTo(ROOT.message_id),
    };
    const LIMITS: ReplyLimits = ReplyLimits {
        max_depth: 2,
        max_replies: 3,
    };

    fn thread(path: &[Ancestor], reply_count: u64) -> Thread<'_> {
        Thread { path, reply_count }
    }

    fn pins(messages: &[Message]) -> ChannelPins<'_> {
        ChannelPins {
            channel: CHANNEL,
            limit: 1,
            messages,
        }
    }

    fn mine<'a>(emojis: &'a [&'a str]) -> UserReactions<'a> {
        UserReactions {
            message: ROOT,
            user_id: ACTOR.user_id,
            emojis,
        }
    }

    fn all<'a>(emojis: &'a [&'a str]) -> MessageReactions<'a> {
        MessageReactions {
            message: ROOT,
            emojis,
            limit: 2,
        }
    }

    #[test]
    fn depth_and_total_reply_count_are_independent_inclusive_limits() {
        let direct = ReplyLimits::default();
        assert_eq!(GUARD.reply(ROOT, thread(&[FIRST], 0), direct), Ok(()));
        let path = [FIRST, SECOND];
        assert_eq!(
            GUARD.reply(CHILD, thread(&path, 1), direct),
            Err(DepthLimit)
        );
        assert_eq!(GUARD.reply(CHILD, thread(&path, 2), LIMITS), Ok(()));
        for count in [3, 4, u64::MAX] {
            assert_eq!(
                GUARD.reply(ROOT, thread(&[FIRST], count), LIMITS),
                Err(ReplyLimit)
            );
            assert_eq!(
                GUARD.reply(CHILD, thread(&path, count), LIMITS),
                Err(ReplyLimit)
            );
        }
        assert_eq!(
            GUARD.reply(CHILD, thread(&path, 0), LIMITS),
            Err(InvalidSnapshot)
        );
    }

    #[test]
    fn disabled_or_out_of_bounds_limits_fail_closed() {
        for (max_depth, max_replies, error) in [
            (0, 1, DepthLimit),
            (1, 0, ReplyLimit),
            (usize::MAX, 1, InvalidSnapshot),
            (1, u64::MAX, InvalidSnapshot),
        ] {
            let limits = ReplyLimits {
                max_depth,
                max_replies,
            };
            assert_eq!(GUARD.reply(ROOT, thread(&[FIRST], 0), limits), Err(error));
        }
        let path = [FIRST; MAX_THREAD_DEPTH + 1];
        let limits = ReplyLimits {
            max_depth: MAX_THREAD_DEPTH,
            ..LIMITS
        };
        assert_eq!(GUARD.reply(ROOT, thread(&path, 0), limits), Err(DepthLimit));
    }

    #[test]
    fn only_a_complete_live_path_to_the_requested_parent_can_consume_a_reply() {
        for bad in [thread(&[], 0), thread(&[FIRST], 0), thread(&[SECOND], 1)] {
            assert_eq!(GUARD.reply(CHILD, bad, LIMITS), Err(InvalidSnapshot));
        }
        for parent in [Parent::Unavailable, Parent::ReplyTo(99), Parent::Root] {
            let path = [FIRST, Ancestor { parent, ..SECOND }];
            assert_eq!(
                GUARD.reply(CHILD, thread(&path, 1), LIMITS),
                Err(InvalidSnapshot)
            );
        }
        let cycle = [
            FIRST,
            Ancestor {
                message: ROOT,
                ..SECOND
            },
        ];
        assert_eq!(
            GUARD.reply(ROOT, thread(&cycle, 1), LIMITS),
            Err(InvalidSnapshot)
        );
        for message in [
            Message {
                channel: FOREIGN,
                ..ROOT
            },
            Message {
                message_id: 0,
                ..ROOT
            },
            Message {
                tombstoned: true,
                ..ROOT
            },
        ] {
            let path = [Ancestor { message, ..FIRST }, SECOND];
            assert_eq!(
                GUARD.reply(CHILD, thread(&path, 1), LIMITS),
                Err(InvalidSnapshot)
            );
        }
    }

    fn assert_locked(guard: ThreadDepthBudget, target: Message, error: BudgetError) {
        assert_eq!(guard.reply(target, thread(&[FIRST], 0), LIMITS), Err(error));
        for action in [Add, Remove] {
            assert_eq!(guard.pin(target, pins(&[ROOT]), action), Err(error));
            let current = UserReactions {
                message: target,
                ..mine(&["👍"])
            };
            assert_eq!(
                guard.reaction(current, all(&["👍"]), "👍", action),
                Err(error)
            );
        }
    }

    #[test]
    fn archive_locks_all_writes_including_removal_and_replay() {
        assert_locked(
            ThreadDepthBudget {
                archived: true,
                ..GUARD
            },
            ROOT,
            Archived,
        );
    }

    #[test]
    fn archive_state_is_hidden_from_non_moderators_and_foreign_reactors() {
        let guard = ThreadDepthBudget {
            policy: ReactionPinPolicy {
                membership: Some(Membership {
                    role: Role::Member,
                    ..MEMBER
                }),
                ..GUARD.policy
            },
            archived: true,
            ..GUARD
        };
        for action in [Add, Remove] {
            assert_eq!(guard.pin(ROOT, pins(&[ROOT]), action), Err(Policy(Denied)));
            let foreign = UserReactions {
                user_id: 4,
                ..mine(&[])
            };
            assert_eq!(
                guard.reaction(foreign, all(&[]), "👍", action),
                Err(Policy(Denied))
            );
            assert_eq!(
                guard.reaction(mine(&[]), all(&[]), "👍", action),
                Err(Archived)
            );
        }
    }

    #[test]
    fn check_authority_and_live_target_before_returning_budget_information() {
        for policy in [
            ReactionPinPolicy {
                membership: None,
                ..GUARD.policy
            },
            ReactionPinPolicy {
                actor: Actor {
                    tenant_id: 9,
                    ..ACTOR
                },
                ..GUARD.policy
            },
            ReactionPinPolicy {
                actor: Actor {
                    guest: true,
                    ..ACTOR
                },
                ..GUARD.policy
            },
            ReactionPinPolicy {
                membership: Some(Membership {
                    can_post: false,
                    ..MEMBER
                }),
                ..GUARD.policy
            },
            ReactionPinPolicy {
                membership: Some(Membership {
                    user_id: 4,
                    ..MEMBER
                }),
                ..GUARD.policy
            },
        ] {
            assert_locked(
                ThreadDepthBudget {
                    policy,
                    archived: true,
                    ..GUARD
                },
                ROOT,
                Policy(Denied),
            );
        }
        for channel in [
            FOREIGN,
            Channel {
                channel_id: 8,
                ..CHANNEL
            },
        ] {
            assert_locked(GUARD, Message { channel, ..ROOT }, Policy(Denied));
            assert_locked(ThreadDepthBudget { channel, ..GUARD }, ROOT, Policy(Denied));
        }
        assert_locked(
            GUARD,
            Message {
                message_id: 0,
                ..ROOT
            },
            Policy(Denied),
        );
        assert_locked(
            GUARD,
            Message {
                tombstoned: true,
                ..ROOT
            },
            Policy(Tombstoned),
        );
    }

    #[test]
    fn pin_budget_is_per_channel_and_moderator_only() {
        assert_eq!(GUARD.pin(ROOT, pins(&[]), Add), Ok(Apply(Add)));
        assert_eq!(GUARD.pin(ROOT, pins(&[CHILD]), Add), Err(Policy(PinLimit)));
        assert_eq!(GUARD.pin(ROOT, pins(&[ROOT]), Add), Ok(Unchanged));
        assert_eq!(GUARD.pin(ROOT, pins(&[ROOT]), Remove), Ok(Apply(Remove)));
        let foreign = ChannelPins {
            channel: FOREIGN,
            ..pins(&[])
        };
        assert_eq!(GUARD.pin(ROOT, foreign, Add), Err(InvalidSnapshot));
        let member = ThreadDepthBudget {
            policy: ReactionPinPolicy {
                membership: Some(Membership {
                    role: Role::Member,
                    ..MEMBER
                }),
                ..GUARD.policy
            },
            ..GUARD
        };
        assert_eq!(member.pin(ROOT, pins(&[]), Add), Err(Policy(Denied)));
        assert_eq!(member.reply(ROOT, thread(&[FIRST], 0), LIMITS), Ok(()));
    }

    #[test]
    fn reaction_slots_are_per_message_and_shared_across_users() {
        let full = || all(&["👍", "❤️"]);
        assert_eq!(
            GUARD.reaction(mine(&[]), all(&["👍", "👍"]), "❤️", Add),
            Ok(Apply(Add))
        );
        assert_eq!(
            GUARD.reaction(mine(&[]), full(), "✅", Add),
            Err(ReactionLimit)
        );
        assert_eq!(GUARD.reaction(mine(&[]), full(), "👍", Add), Ok(Apply(Add)));
        assert_eq!(
            GUARD.reaction(mine(&["👍"]), full(), "👍", Add),
            Ok(Unchanged)
        );
        assert_eq!(
            GUARD.reaction(mine(&["👍"]), full(), "👍", Remove),
            Ok(Apply(Remove))
        );
        assert_eq!(
            GUARD.reaction(mine(&[]), full(), "❤", Add),
            Err(Policy(InvalidEmoji))
        );
    }

    #[test]
    fn reduced_reaction_limit_preserves_cleanup_and_replay() {
        for limit in [0, 1] {
            let reduced = || MessageReactions {
                limit,
                ..all(&["👍", "❤️"])
            };
            assert_eq!(
                GUARD.reaction(mine(&[]), reduced(), "👍", Add),
                Err(ReactionLimit)
            );
            assert_eq!(
                GUARD.reaction(mine(&["👍"]), reduced(), "👍", Add),
                Ok(Unchanged)
            );
            assert_eq!(
                GUARD.reaction(mine(&["👍"]), reduced(), "👍", Remove),
                Ok(Apply(Remove))
            );
        }
    }

    #[test]
    fn inconsistent_or_oversized_reaction_projections_cannot_authorize_replay() {
        let oversized = ["👍"; ALLOWED_EMOJI.len() + 1];
        for snapshot in [
            all(&[]),
            all(&["👍", "👍\u{202e}"]),
            all(&oversized),
            MessageReactions {
                limit: usize::MAX,
                ..all(&["👍"])
            },
            MessageReactions {
                message: CHILD,
                ..all(&["👍"])
            },
            MessageReactions {
                message: Message {
                    channel: FOREIGN,
                    ..ROOT
                },
                ..all(&["👍"])
            },
        ] {
            assert_eq!(
                GUARD.reaction(mine(&["👍"]), snapshot, "👍", Add),
                Err(InvalidSnapshot)
            );
        }
    }
}
