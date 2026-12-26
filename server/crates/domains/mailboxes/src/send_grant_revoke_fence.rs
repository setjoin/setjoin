//! Revocation for one authenticated actor, mailbox and explicit send right.
//! Load the current fence under the submission lock on every use, including
//! retries and scheduled handoff. A missing or uncertain read must supply None.
//! The caller must persist epochs and apply cancellations through the reducer
//! that serializes revocation with final handoff.
//! A successful check cannot be cached or used to authorize a later send.
#![forbid(unsafe_code)]

use crate::delegate_send_policy::{DelegateSend, SendMode};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, MailboxId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantState {
    Active,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantChange<'a> {
    Revoke,
    Reissue { grant_instance: &'a str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceError {
    MissingFence,
    ScopeMismatch,
    InvalidGrantInstance,
    ReusedGrantInstance,
    ReplacedGrant,
    Revoked,
    EpochMismatch,
    EpochExhausted,
}

/// Keep the last UUID on a tombstone so a regrant must rotate it. The two
/// send modes have independent histories, even for the same actor and mailbox.
pub struct SendGrantFence {
    actor_id: ActorId,
    mailbox_id: MailboxId,
    mode: SendMode,
    instance: String,
    epoch: u64,
    state: GrantState,
}

fn canonical_instance(value: &str) -> Result<String, FenceError> {
    // The longest supported spelling is a UUID URN.
    if value.len() > 45 {
        return Err(FenceError::InvalidGrantInstance);
    }
    parse_nonzero_uuid(value).ok_or(FenceError::InvalidGrantInstance)
}

impl SendGrantFence {
    /// Restore trusted directory state, never a queued item's own claims.
    /// Reserve the final epoch for revocation so every active grant can close.
    pub fn new(grant: DelegateSend<'_>, epoch: u64, state: GrantState) -> Result<Self, FenceError> {
        if epoch == 0 {
            return Err(FenceError::EpochMismatch);
        }
        if state == GrantState::Active && epoch == u64::MAX {
            return Err(FenceError::EpochExhausted);
        }
        Ok(Self {
            actor_id: grant.actor_id,
            mailbox_id: grant.mailbox_id,
            mode: grant.mode,
            instance: canonical_instance(grant.grant_instance)?,
            epoch,
            state,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Apply the next change for this exact actor, mailbox and mode. Epochs
    /// must advance by one. Consume the old fence even on failure so a gap or
    /// conflict requires a fresh read before evaluating further work.
    pub fn advance(mut self, next_epoch: u64, change: GrantChange<'_>) -> Result<Self, FenceError> {
        use FenceError::*;

        if self.epoch.checked_add(1).ok_or(EpochExhausted)? != next_epoch {
            return Err(EpochMismatch);
        }
        match change {
            GrantChange::Revoke => {
                if self.state == GrantState::Revoked {
                    return Err(Revoked);
                }
                self.state = GrantState::Revoked;
            }
            GrantChange::Reissue { grant_instance } => {
                if next_epoch == u64::MAX {
                    return Err(EpochExhausted);
                }
                let replacement = canonical_instance(grant_instance)?;
                if replacement == self.instance {
                    return Err(ReusedGrantInstance);
                }
                self.instance = replacement;
                self.state = GrantState::Active;
            }
        }
        self.epoch = next_epoch;
        Ok(self)
    }

    fn check(&self, pinned: DelegateSend<'_>, epoch: u64) -> Result<(), FenceError> {
        use FenceError::*;

        if pinned.actor_id != self.actor_id
            || pinned.mailbox_id != self.mailbox_id
            || pinned.mode != self.mode
        {
            return Err(ScopeMismatch);
        }
        if self.state == GrantState::Revoked {
            return Err(Revoked);
        }
        if epoch != self.epoch {
            return Err(EpochMismatch);
        }
        if canonical_instance(pinned.grant_instance)? != self.instance {
            return Err(ReplacedGrant);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantUse {
    PendingDraft,
    ScheduledSend,
    CachedToken,
}

/// Invalidate the send intent, preserving the source draft and completed mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalidation {
    CancelPending(FenceError),
    CancelScheduled(FenceError),
    EvictToken(FenceError),
}

/// Evaluate one item with its original, server-pinned UUID and epoch. Neither
/// a future due time nor an unexpired token gives a revoked grant any grace.
/// Never refresh a failed item by substituting the current grant or epoch.
pub fn evaluate(
    live: Option<&SendGrantFence>,
    pinned: DelegateSend<'_>,
    pinned_epoch: u64,
    usage: GrantUse,
) -> Result<(), Invalidation> {
    live.ok_or(FenceError::MissingFence)
        .and_then(|fence| fence.check(pinned, pinned_epoch))
        .map_err(|reason| match usage {
            GrantUse::PendingDraft => Invalidation::CancelPending(reason),
            GrantUse::ScheduledSend => Invalidation::CancelScheduled(reason),
            GrantUse::CachedToken => Invalidation::EvictToken(reason),
        })
}

#[cfg(test)]
mod tests {
    use super::FenceError::*;
    use super::GrantChange::{Reissue, Revoke};
    use super::GrantUse::{CachedToken, PendingDraft, ScheduledSend};
    use super::Invalidation::{CancelPending, CancelScheduled, EvictToken};
    use super::SendMode::{SendAs, SendOnBehalf};
    use super::*;

    const ORIGINAL: &str = "aaaaaaaa-1111-4222-8333-444444444444";
    const ROTATED: &str = "bbbbbbbb-1111-4222-8333-444444444444";
    const REPLACE: GrantChange<'static> = Reissue {
        grant_instance: ROTATED,
    };

    fn grant(mode: SendMode) -> DelegateSend<'static> {
        DelegateSend {
            actor_id: ActorId::new(17).expect("positive actor"),
            mailbox_id: MailboxId::new(23).expect("positive mailbox"),
            mode,
            grant_instance: ORIGINAL,
        }
    }

    fn assert_invalidated(
        live: Option<&SendGrantFence>,
        send: DelegateSend<'_>,
        epoch: u64,
        reason: FenceError,
    ) {
        for (usage, action) in [
            (PendingDraft, CancelPending(reason)),
            (ScheduledSend, CancelScheduled(reason)),
            (CachedToken, EvictToken(reason)),
        ] {
            assert_eq!(evaluate(live, send, epoch, usage), Err(action));
        }
    }

    #[test]
    fn revocation_immediately_invalidates_every_use_in_both_modes() -> Result<(), FenceError> {
        for mode in [SendAs, SendOnBehalf] {
            let send = grant(mode);
            let live = SendGrantFence::new(send, 7, GrantState::Active)?;
            for usage in [PendingDraft, ScheduledSend, CachedToken] {
                assert_eq!(evaluate(Some(&live), send, 7, usage), Ok(()));
            }
            let revoked = live.advance(8, Revoke)?;
            assert_eq!(revoked.epoch(), 8);
            for epoch in [7, 8, 9] {
                assert_invalidated(Some(&revoked), send, epoch, Revoked);
            }
            assert_invalidated(None, send, 7, MissingFence);
        }
        Ok(())
    }

    #[test]
    fn regrant_never_refreshes_old_work() -> Result<(), FenceError> {
        for mode in [SendAs, SendOnBehalf] {
            let old = grant(mode);
            let new = DelegateSend {
                grant_instance: ROTATED,
                ..old
            };
            let live = SendGrantFence::new(old, 3, GrantState::Active)?
                .advance(4, Revoke)?
                .advance(5, REPLACE)?;
            assert_invalidated(Some(&live), old, 3, EpochMismatch);
            assert_invalidated(Some(&live), old, 5, ReplacedGrant);
            for epoch in [0, 3, 4, 6, u64::MAX] {
                assert_invalidated(Some(&live), new, epoch, EpochMismatch);
            }
            assert_eq!(evaluate(Some(&live), new, 5, PendingDraft), Ok(()));
        }
        Ok(())
    }

    #[test]
    fn returning_to_an_older_uuid_does_not_restore_its_epoch() -> Result<(), FenceError> {
        let original = grant(SendAs);
        let rotated = SendGrantFence::new(original, 1, GrantState::Active)?.advance(2, REPLACE)?;
        assert_invalidated(Some(&rotated), original, 2, ReplacedGrant);
        let current = rotated.advance(
            3,
            Reissue {
                grant_instance: ORIGINAL,
            },
        )?;
        assert_invalidated(Some(&current), original, 1, EpochMismatch);
        assert_eq!(evaluate(Some(&current), original, 3, ScheduledSend), Ok(()));
        Ok(())
    }

    #[test]
    fn actor_mailbox_and_mode_are_independent_even_with_identical_uuid() -> Result<(), FenceError> {
        let send = grant(SendAs);
        let behalf = grant(SendOnBehalf);
        let live = SendGrantFence::new(send, 1, GrantState::Active)?;
        let other = SendGrantFence::new(behalf, 1, GrantState::Active)?;
        for wrong in [
            behalf,
            DelegateSend {
                actor_id: ActorId::new(18).expect("positive actor"),
                ..send
            },
            DelegateSend {
                mailbox_id: MailboxId::new(24).expect("positive mailbox"),
                ..send
            },
        ] {
            assert_invalidated(Some(&live), wrong, 1, ScopeMismatch);
        }
        let revoked = live.advance(2, Revoke)?;
        assert_invalidated(Some(&revoked), send, 1, Revoked);
        assert_eq!(evaluate(Some(&other), behalf, 1, ScheduledSend), Ok(()));
        Ok(())
    }

    #[test]
    fn transitions_reject_zero_replay_regression_and_gaps() -> Result<(), FenceError> {
        let send = grant(SendAs);
        for state in [GrantState::Active, GrantState::Revoked] {
            assert_eq!(
                SendGrantFence::new(send, 0, state).err(),
                Some(EpochMismatch)
            );
            for next in [0, 6, 7, 9, u64::MAX] {
                for change in [Revoke, REPLACE] {
                    let live = SendGrantFence::new(send, 7, state)?;
                    assert_eq!(live.advance(next, change).err(), Some(EpochMismatch));
                }
            }
        }
        let restored = SendGrantFence::new(send, 8, GrantState::Revoked)?;
        assert_invalidated(Some(&restored), send, 8, Revoked);
        assert_eq!(restored.advance(9, Revoke).err(), Some(Revoked));
        Ok(())
    }

    #[test]
    fn final_epoch_can_only_close_and_never_wraps() -> Result<(), FenceError> {
        let send = grant(SendOnBehalf);
        let active = |epoch| SendGrantFence::new(send, epoch, GrantState::Active);
        assert_eq!(active(u64::MAX).err(), Some(EpochExhausted));
        assert_eq!(
            active(u64::MAX - 1)?.advance(u64::MAX, REPLACE).err(),
            Some(EpochExhausted)
        );
        let closed = active(u64::MAX - 1)?.advance(u64::MAX, Revoke)?;
        assert_invalidated(Some(&closed), send, u64::MAX, Revoked);
        assert_eq!(closed.advance(0, REPLACE).err(), Some(EpochExhausted));
        Ok(())
    }

    #[test]
    fn uuid_validation_is_bounded_and_rotation_uses_canonical_identity() -> Result<(), FenceError> {
        let send = grant(SendAs);
        let active = || SendGrantFence::new(send, 1, GrantState::Active);
        let live = active()?;
        let upper = ORIGINAL.to_ascii_uppercase();
        let same = DelegateSend {
            grant_instance: &upper,
            ..send
        };
        assert_eq!(evaluate(Some(&live), same, 1, CachedToken), Ok(()));
        let reuse = Reissue {
            grant_instance: &upper,
        };
        assert_eq!(
            live.advance(2, Revoke)?.advance(3, reuse).err(),
            Some(ReusedGrantInstance)
        );
        for grant_instance in [
            "",
            "bad",
            "00000000-0000-0000-0000-000000000000",
            &"a".repeat(46),
        ] {
            let bad = DelegateSend {
                grant_instance,
                ..send
            };
            assert_eq!(
                SendGrantFence::new(bad, 1, GrantState::Active).err(),
                Some(InvalidGrantInstance)
            );
            assert_invalidated(Some(&active()?), bad, 1, InvalidGrantInstance);
            assert_eq!(
                active()?.advance(2, Reissue { grant_instance }).err(),
                Some(InvalidGrantInstance)
            );
        }
        Ok(())
    }
}
