//! Plan an explicit pin change against one complete, current channel snapshot.
//! Supply server policy, verified membership and UTC Unix seconds from the same
//! transaction. Recheck under the channel lock and apply pruning before the
//! requested change atomically. A filtered page cannot establish capacity.
#![forbid(unsafe_code)]

pub use crate::reaction_pin_policy::{
    Action, Actor, Channel, Decision, Membership, Role, MAX_PIN_ROWS,
};

// 9999-12-31T23:59:59Z, inclusive.
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageState {
    Live,
    Tombstoned,
    Deleted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinMessage {
    pub channel: Channel,
    pub message_id: i64,
    pub state: MessageState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pin {
    /// Current message state, even when the pin predates a deletion.
    pub message: PinMessage,
    /// The pin is inactive at this instant. None means no deadline.
    pub expires_at_secs: Option<i64>,
}

pub struct PinList<'a> {
    /// Bind the lookup independently of the rows, including an empty result.
    pub channel: Channel,
    pub pins: &'a [Pin],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Pin(Pin),
    Unpin(PinMessage),
    Prune,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinError {
    Denied,
    InvalidPolicy,
    InvalidTime,
    InvalidSnapshot,
    UnavailableMessage,
    PinLimit,
    AllocationFailed,
}

/// Both lists are in ascending message ID order within this channel.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct PinPlan {
    pub channel: Channel,
    /// Only the explicit change. Even Unchanged can include automatic pruning.
    pub decision: Decision,
    /// An expired pin may be pruned and then pinned again in the same plan.
    pub pruned_ids: Vec<i64>,
    pub active: Vec<Pin>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinLimitGuard {
    pub channel: Channel,
    /// Zero disables new pins. A lower limit never evicts live pins.
    pub limit: usize,
    pub restricted: bool,
}

impl PinLimitGuard {
    fn authorize(&self, actor: Actor, membership: Option<Membership>) -> Result<(), PinError> {
        let member = membership.ok_or(PinError::Denied)?;
        if actor.tenant_id <= 0
            || actor.user_id <= 0
            || actor.guest
            || actor.tenant_id != self.channel.tenant_id
            || self.channel.channel_id <= 0
            || member.channel != self.channel
            || member.user_id != actor.user_id
            || !member.can_post
            || (self.restricted && member.role != Role::Moderator)
        {
            return Err(PinError::Denied);
        }
        Ok(())
    }

    /// Pass None for absent, revoked or unentitled membership. All operations,
    /// including cleanup and retries, require current write access.
    pub fn plan(
        &self,
        actor: Actor,
        membership: Option<Membership>,
        current: PinList<'_>,
        now_secs: i64,
        change: Change,
    ) -> Result<PinPlan, PinError> {
        self.authorize(actor, membership)?;
        if self.limit > MAX_PIN_ROWS {
            return Err(PinError::InvalidPolicy);
        }
        if !(0..=MAX_UTC_SECS).contains(&now_secs) {
            return Err(PinError::InvalidTime);
        }
        if current.channel != self.channel || current.pins.len() > MAX_PIN_ROWS {
            return Err(PinError::InvalidSnapshot);
        }
        let target = match change {
            Change::Pin(pin) => Some(pin.message),
            Change::Unpin(message) => Some(message),
            Change::Prune => None,
        };
        if let Some(message) = target {
            if message.channel != self.channel || message.message_id <= 0 {
                return Err(PinError::Denied);
            }
            if message.state != MessageState::Live {
                return Err(PinError::UnavailableMessage);
            }
        }
        if let Change::Pin(pin) = change {
            if pin
                .expires_at_secs
                .is_some_and(|end| end <= now_secs || end > MAX_UTC_SECS)
            {
                return Err(PinError::InvalidTime);
            }
        }

        let mut active = current.validated_pins(target)?;
        let mut pruned_ids = Vec::new();
        pruned_ids
            .try_reserve_exact(active.len())
            .map_err(|_| PinError::AllocationFailed)?;
        active.retain(|pin| {
            if pin.message.state != MessageState::Live
                || pin.expires_at_secs.is_some_and(|end| end <= now_secs)
            {
                pruned_ids.push(pin.message.message_id);
                return false;
            }
            true
        });

        let decision = match change {
            // Retrying a pin cannot renew or remove its existing deadline.
            Change::Pin(pin) if !active.iter().any(|p| p.message == pin.message) => {
                // Deduplication alone cannot free a physical row at the hard cap.
                if active.len() >= self.limit
                    || (current.pins.len() == MAX_PIN_ROWS && pruned_ids.is_empty())
                {
                    return Err(PinError::PinLimit);
                }
                active
                    .try_reserve_exact(1)
                    .map_err(|_| PinError::AllocationFailed)?;
                active.push(pin);
                active.sort_unstable_by_key(|p| p.message.message_id);
                Decision::Apply(Action::Add)
            }
            Change::Unpin(message) if active.iter().any(|p| p.message == message) => {
                active.retain(|p| p.message != message);
                Decision::Apply(Action::Remove)
            }
            _ => Decision::Unchanged,
        };
        Ok(PinPlan {
            channel: self.channel,
            decision,
            pruned_ids,
            active,
        })
    }
}

impl PinList<'_> {
    fn validated_pins(&self, target: Option<PinMessage>) -> Result<Vec<Pin>, PinError> {
        let mut pins = Vec::new();
        pins.try_reserve_exact(self.pins.len())
            .map_err(|_| PinError::AllocationFailed)?;
        for &pin in self.pins {
            let message = pin.message;
            if message.channel != self.channel
                || message.message_id <= 0
                || pin
                    .expires_at_secs
                    .is_some_and(|end| !(0..=MAX_UTC_SECS).contains(&end))
                || target.is_some_and(|t| t.message_id == message.message_id && t != message)
            {
                return Err(PinError::InvalidSnapshot);
            }
            pins.push(pin);
        }
        // Count identical projections once. Never prune away evidence of a
        // conflicting deadline or message state, even for an expired row.
        pins.sort_unstable_by_key(|p| p.message.message_id);
        pins.dedup();
        if pins
            .chunk_by(|a, b| a.message.message_id == b.message.message_id)
            .any(|group| group.len() > 1)
        {
            return Err(PinError::InvalidSnapshot);
        }
        Ok(pins)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Add, Remove};
    use Decision::{Apply, Unchanged};
    use MessageState::{Deleted, Live, Tombstoned};
    use PinError::{
        Denied, InvalidPolicy, InvalidSnapshot, InvalidTime, PinLimit, UnavailableMessage,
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
    const MODERATOR: Membership = Membership {
        channel: CHANNEL,
        user_id: ACTOR.user_id,
        role: Role::Moderator,
        can_post: true,
    };
    const GUARD: PinLimitGuard = PinLimitGuard {
        channel: CHANNEL,
        limit: 2,
        restricted: true,
    };
    const NOW: i64 = 100;

    fn pin(message_id: i64) -> Pin {
        Pin {
            message: PinMessage {
                channel: CHANNEL,
                message_id,
                state: Live,
            },
            expires_at_secs: None,
        }
    }

    fn timed(id: i64, end: i64) -> Pin {
        Pin {
            expires_at_secs: Some(end),
            ..pin(id)
        }
    }

    fn list(pins: &[Pin]) -> PinList<'_> {
        PinList {
            channel: CHANNEL,
            pins,
        }
    }

    fn plan(pins: &[Pin], change: Change) -> Result<PinPlan, PinError> {
        GUARD.plan(ACTOR, Some(MODERATOR), list(pins), NOW, change)
    }

    #[test]
    fn prune_before_counting_is_order_independent_and_includes_the_deadline() -> Result<(), PinError>
    {
        let mut deleted = pin(4);
        deleted.message.state = Deleted;
        let mut tombstone = pin(2);
        tombstone.message.state = Tombstoned;
        let mut rows = [
            deleted,
            timed(3, NOW),
            timed(8, 101),
            tombstone,
            timed(5, 99),
            deleted,
        ];
        let add = Change::Pin(pin(1));
        let result = plan(&rows, add)?;
        assert_eq!(result.channel, CHANNEL);
        assert_eq!(result.decision, Apply(Add));
        assert_eq!(result.pruned_ids, [2, 3, 4, 5]);
        assert_eq!(result.active, [pin(1), timed(8, 101)]);
        rows.reverse();
        assert_eq!(plan(&rows, add)?, result);
        let clean = plan(&rows, Change::Prune)?;
        assert_eq!(clean.active, [timed(8, 101)]);
        assert_eq!(clean.pruned_ids, result.pruned_ids);
        assert!(plan(&clean.active, Change::Prune)?.pruned_ids.is_empty());
        Ok(())
    }

    #[test]
    fn count_distinct_pins_and_preserve_deadlines_on_replay_at_capacity() -> Result<(), PinError> {
        let rows = [timed(7, 120), timed(7, 120)];
        let full = plan(&rows, Change::Pin(pin(9)))?;
        assert_eq!(full.active, [timed(7, 120), pin(9)]);
        assert_eq!(plan(&full.active, Change::Pin(pin(8))), Err(PinLimit));
        let retry = plan(&full.active, Change::Pin(pin(7)))?;
        assert_eq!(retry.decision, Unchanged);
        assert_eq!(retry.active, full.active);
        let repin = plan(&[timed(7, NOW)], Change::Pin(timed(7, 110)))?;
        assert_eq!(repin.decision, Apply(Add));
        assert_eq!(repin.pruned_ids, [7]);
        assert_eq!(repin.active, [timed(7, 110)]);
        Ok(())
    }

    #[test]
    fn zero_limit_allows_cleanup_without_silently_evicting_live_pins() -> Result<(), PinError> {
        let guard = PinLimitGuard { limit: 0, ..GUARD };
        let run =
            |pins: &[Pin], change| guard.plan(ACTOR, Some(MODERATOR), list(pins), NOW, change);
        assert_eq!(run(&[], Change::Pin(pin(1))), Err(PinLimit));
        let remove = Change::Unpin(pin(2).message);
        let result = run(&[pin(1), pin(2), timed(3, NOW)], remove)?;
        assert_eq!(result.decision, Apply(Remove));
        assert_eq!(result.active, [pin(1)]);
        assert_eq!(result.pruned_ids, [3]);
        assert_eq!(run(&result.active, remove)?.decision, Unchanged);
        Ok(())
    }

    #[test]
    fn restricted_channels_require_moderation_even_for_no_ops() -> Result<(), PinError> {
        let member = Some(Membership {
            role: Role::Member,
            ..MODERATOR
        });
        let open = PinLimitGuard {
            restricted: false,
            ..GUARD
        };
        let with_pin = [pin(1)];
        for change in [
            Change::Pin(pin(1)),
            Change::Unpin(pin(1).message),
            Change::Prune,
        ] {
            for pins in [with_pin.as_slice(), &[]] {
                assert_eq!(
                    GUARD.plan(ACTOR, member, list(pins), NOW, change),
                    Err(Denied)
                );
                assert_eq!(
                    open.plan(ACTOR, member, list(pins), NOW, change)?,
                    plan(pins, change)?
                );
            }
        }
        Ok(())
    }

    #[test]
    fn membership_must_be_current_writable_and_bound_to_the_actor_and_channel() {
        let foreign = Channel {
            channel_id: 9,
            ..CHANNEL
        };
        for (actor, membership) in [
            (ACTOR, None),
            (
                Actor {
                    guest: true,
                    ..ACTOR
                },
                Some(MODERATOR),
            ),
            (
                Actor {
                    tenant_id: 9,
                    ..ACTOR
                },
                Some(MODERATOR),
            ),
            (
                ACTOR,
                Some(Membership {
                    user_id: 9,
                    ..MODERATOR
                }),
            ),
            (
                ACTOR,
                Some(Membership {
                    channel: foreign,
                    ..MODERATOR
                }),
            ),
            (
                ACTOR,
                Some(Membership {
                    can_post: false,
                    ..MODERATOR
                }),
            ),
        ] {
            for restricted in [false, true] {
                let guard = PinLimitGuard {
                    restricted,
                    ..GUARD
                };
                for change in [
                    Change::Pin(pin(1)),
                    Change::Unpin(pin(2).message),
                    Change::Prune,
                ] {
                    assert_eq!(
                        guard.plan(actor, membership, list(&[pin(1)]), NOW, change),
                        Err(Denied)
                    );
                }
            }
        }
    }

    #[test]
    fn matching_invalid_ids_never_establish_authority() {
        for (tenant_id, channel_id, user_id) in [(0, 2, 3), (1, -1, 3), (1, 2, 0)] {
            let channel = Channel {
                tenant_id,
                channel_id,
            };
            let guard = PinLimitGuard { channel, ..GUARD };
            let actor = Actor {
                tenant_id,
                user_id,
                ..ACTOR
            };
            let member = Membership {
                channel,
                user_id,
                ..MODERATOR
            };
            let empty = PinList { channel, pins: &[] };
            assert_eq!(
                guard.plan(actor, Some(member), empty, NOW, Change::Prune),
                Err(Denied)
            );
        }
    }

    #[test]
    fn reject_foreign_targets_empty_lookups_and_stale_foreign_rows() {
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
            let mut foreign = pin(2);
            foreign.message.channel = channel;
            for change in [Change::Pin(foreign), Change::Unpin(foreign.message)] {
                assert_eq!(plan(&[], change), Err(Denied));
            }
            let empty = PinList { channel, pins: &[] };
            assert_eq!(
                GUARD.plan(ACTOR, Some(MODERATOR), empty, NOW, Change::Prune),
                Err(InvalidSnapshot)
            );
            foreign.expires_at_secs = Some(NOW);
            assert_eq!(
                plan(&[pin(1), foreign], Change::Pin(pin(1))),
                Err(InvalidSnapshot)
            );
        }
        assert_eq!(plan(&[], Change::Pin(pin(0))), Err(Denied));
        assert_eq!(plan(&[pin(-1)], Change::Prune), Err(InvalidSnapshot));
    }

    #[test]
    fn reject_dead_targets_and_conflicting_projections_before_cleanup() {
        for state in [Deleted, Tombstoned] {
            let mut dead = pin(1);
            dead.message.state = state;
            for change in [Change::Pin(dead), Change::Unpin(dead.message)] {
                assert_eq!(plan(&[], change), Err(UnavailableMessage));
            }
            for change in [Change::Pin(pin(1)), Change::Unpin(pin(1).message)] {
                assert_eq!(plan(&[dead], change), Err(InvalidSnapshot));
            }
            for conflict in [dead, timed(1, NOW), timed(1, 101)] {
                assert_eq!(
                    plan(&[pin(1), conflict], Change::Prune),
                    Err(InvalidSnapshot)
                );
                assert_eq!(
                    plan(&[conflict, pin(1)], Change::Prune),
                    Err(InvalidSnapshot)
                );
            }
        }
    }

    #[test]
    fn invalid_policy_clock_and_expiry_cannot_pass_on_replay() {
        let rows = [pin(1)];
        let retry = Change::Pin(pin(1));
        let guard = PinLimitGuard {
            limit: usize::MAX,
            ..GUARD
        };
        assert_eq!(
            guard.plan(ACTOR, Some(MODERATOR), list(&rows), NOW, retry),
            Err(InvalidPolicy)
        );
        for bad in [-1, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                GUARD.plan(ACTOR, Some(MODERATOR), list(&rows), bad, retry),
                Err(InvalidTime)
            );
            assert_eq!(plan(&[timed(2, bad)], retry), Err(InvalidSnapshot));
        }
        for end in [-1, 99, NOW, i64::MAX] {
            assert_eq!(plan(&rows, Change::Pin(timed(1, end))), Err(InvalidTime));
        }
    }

    #[test]
    fn bound_raw_input_even_when_every_pin_expires() -> Result<(), PinError> {
        let guard = PinLimitGuard {
            limit: MAX_PIN_ROWS,
            ..GUARD
        };
        let mut rows: Vec<_> = (1_i64..).take(MAX_PIN_ROWS).map(pin).collect();
        let run = |pins: &[Pin]| {
            guard.plan(
                ACTOR,
                Some(MODERATOR),
                list(pins),
                NOW,
                Change::Pin(pin(i64::MAX)),
            )
        };
        assert_eq!(run(&rows), Err(PinLimit));
        rows.fill(pin(1));
        assert_eq!(run(&rows), Err(PinLimit));
        rows.fill(timed(1, NOW));
        assert_eq!(run(&rows)?.active, [pin(i64::MAX)]);
        rows.push(timed(1, NOW));
        assert_eq!(run(&rows), Err(InvalidSnapshot));
        Ok(())
    }
}
