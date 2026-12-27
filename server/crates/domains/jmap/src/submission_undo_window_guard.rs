//! Process-local undo window for one personal EmailSubmission (RFC 8621 §7).
//! Share one guard per submission across cancel handlers and dispatch workers.
//! Sample live evidence and Unix seconds under the same lock. Only a successful
//! transition authorizes its action. The reducer still owns the durable claim,
//! including across processes, restarts and uncertain commits.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

/// Match the account undo-send ceiling. Zero permits immediate dispatch.
pub const MAX_UNDO_SECS: i64 = 30;
/// Last whole second representable by a four-digit JMAP UTCDate.
const MAX_DATE: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub submission_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Pending,
    Cancelled,
    Dispatched,
    Revoked,
}

/// Trusted submission record. Supply terminal evidence even when the delay
/// is unavailable or corrupt. Never use a client-supplied undoStatus here.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// Delay accepted for this submission, independent of later preferences.
    pub undo_secs: i64,
}

/// Internal diagnostics only. No message content or identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    StillHeld,
    WindowClosed,
    Cancelled,
    Dispatched,
    Revoked,
}

impl State {
    fn require_pending(self) -> Result<(), Denial> {
        match self {
            Self::Pending => Ok(()),
            Self::Cancelled => Err(Denial::Cancelled),
            Self::Dispatched => Err(Denial::Dispatched),
            Self::Revoked => Err(Denial::Revoked),
        }
    }
}

#[derive(Clone, Copy)]
struct Access {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    can_submit_as_owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<(&UserPrincipal, &MailboxPrincipal)> for Access {
    fn from((user, mailbox): (&UserPrincipal, &MailboxPrincipal)) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account_id: mailbox.mailbox(),
            can_submit_as_owner: mailbox.authority().is_owner() && mailbox.authority().can_submit(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        }
    }
}

impl Access {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user != (binding.actor_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account_id != binding.account_id
            || !self.can_submit_as_owner
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Action {
    Cancel,
    Dispatch,
}

pub struct SubmissionUndoWindowGuard {
    binding: Binding,
    state: State,
    undo_secs: i64,
    send_at: i64,
    last_now: i64,
}

impl SubmissionUndoWindowGuard {
    /// Open once at acceptance. Never recreate a window on a retry.
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Live,
        now: i64,
    ) -> Result<Self, Denial> {
        Self::open((user, mailbox), live, now)
    }

    fn open(access: impl Into<Access>, live: Live, now: i64) -> Result<Self, Denial> {
        let binding = live.binding;
        if binding.tenant_id <= 0
            || binding.submission_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        live.state.require_pending()?;
        access.into().require_direct_user(binding)?;
        if !(0..=MAX_UNDO_SECS).contains(&live.undo_secs) {
            return Err(Denial::InvalidPolicy);
        }
        let send_at = now
            .checked_add(live.undo_secs)
            .filter(|&at| now >= 0 && at <= MAX_DATE)
            .ok_or(Denial::InvalidTime)?;
        Ok(Self {
            binding,
            state: State::Pending,
            undo_secs: live.undo_secs,
            send_at,
            last_now: now,
        })
    }

    /// Record the first matching terminal fact without needing a clock or
    /// principal. A pending observation alone conveys no authority.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if self.state == State::Pending && live.state != State::Pending {
            self.state = live.state;
        }
        self.state.require_pending()
    }

    /// Cancel strictly before the original send time.
    pub fn cancel(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Live,
        now: i64,
    ) -> Result<(), Denial> {
        self.transition((user, mailbox), live, now, Action::Cancel)
    }

    /// Claim dispatch exactly once, at or after the original send time.
    pub fn dispatch(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Live,
        now: i64,
    ) -> Result<(), Denial> {
        self.transition((user, mailbox), live, now, Action::Dispatch)
    }

    fn transition(
        &mut self,
        access: impl Into<Access>,
        live: Live,
        now: i64,
        action: Action,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        access.into().require_direct_user(self.binding)?;
        // Equality with the validated delay also rejects attempts to retime.
        if live.undo_secs != self.undo_secs {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_DATE).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // A late cancel must fence rollback even while dispatch is pending.
        self.last_now = now;
        self.state = match action {
            Action::Cancel if now >= self.send_at => return Err(Denial::WindowClosed),
            Action::Dispatch if now < self.send_at => return Err(Denial::StillHeld),
            Action::Cancel => State::Cancelled,
            Action::Dispatch => State::Dispatched,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Cancel, Dispatch};

    fn pending() -> Live {
        Live {
            binding: Binding {
                tenant_id: 1,
                account_id: MailboxId::new(2).unwrap(),
                submission_id: 3,
                actor_id: ActorId::new(4).unwrap(),
                generation: Generation(5),
            },
            state: State::Pending,
            undo_secs: 10,
        }
    }

    fn owner() -> Access {
        let b = pending().binding;
        Access {
            domain_id: Some(b.tenant_id),
            user: (b.actor_id, b.generation),
            mailbox_actor: (b.actor_id, b.generation),
            account_id: b.account_id,
            can_submit_as_owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn guard() -> SubmissionUndoWindowGuard {
        SubmissionUndoWindowGuard::open(owner(), pending(), 100).unwrap()
    }

    #[test]
    fn rejects_invalid_bindings_even_with_matching_access() {
        let b = pending().binding;
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                submission_id: 0,
                ..b
            },
            Binding {
                submission_id: -1,
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let user = (binding.actor_id, binding.generation);
            let access = Access {
                domain_id: Some(binding.tenant_id),
                user,
                mailbox_actor: user,
                ..owner()
            };
            let live = Live {
                binding,
                ..pending()
            };
            assert!(matches!(
                SubmissionUndoWindowGuard::open(access, live, 100),
                Err(Denial::Forbidden)
            ));
        }
    }

    #[test]
    fn rechecks_direct_owner_before_advancing_time() {
        let a = owner();
        let other = (ActorId::new(6).unwrap(), a.user.1);
        let stale = (a.user.0, Generation(6));
        let mut guard = guard();
        for access in [
            Access {
                domain_id: None,
                ..a
            },
            Access {
                domain_id: Some(6),
                ..a
            },
            Access {
                user: other,
                mailbox_actor: other,
                ..a
            },
            Access {
                user: stale,
                mailbox_actor: stale,
                ..a
            },
            Access {
                mailbox_actor: other,
                ..a
            },
            Access {
                mailbox_actor: stale,
                ..a
            },
            Access {
                account_id: MailboxId::new(6).unwrap(),
                ..a
            },
            Access {
                can_submit_as_owner: false,
                ..a
            },
            Access { guest: true, ..a },
            Access {
                impersonated: true,
                ..a
            },
            Access { agent: true, ..a },
        ] {
            assert!(matches!(
                SubmissionUndoWindowGuard::open(access, pending(), 100),
                Err(Denial::Forbidden)
            ));
            for action in [Cancel, Dispatch] {
                assert_eq!(
                    guard.transition(access, pending(), 110, action),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!(guard.transition(a, pending(), 100, Cancel), Ok(()));
    }

    #[test]
    fn binding_precedes_both_recording_and_reporting_terminal_facts() {
        let b = pending().binding;
        let mut closed = guard();
        assert_eq!(closed.transition(owner(), pending(), 110, Dispatch), Ok(()));
        let mut guard = guard();
        for binding in [
            Binding { tenant_id: 6, ..b },
            Binding {
                account_id: MailboxId::new(6).unwrap(),
                ..b
            },
            Binding {
                submission_id: 6,
                ..b
            },
            Binding {
                actor_id: ActorId::new(6).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(6),
                ..b
            },
        ] {
            let foreign = Live {
                binding,
                state: State::Revoked,
                ..pending()
            };
            assert_eq!(guard.observe(foreign), Err(Denial::Forbidden));
            assert_eq!(closed.observe(foreign), Err(Denial::Forbidden));
        }
        assert_eq!(guard.transition(owner(), pending(), 110, Dispatch), Ok(()));
    }

    #[test]
    fn matching_terminal_facts_survive_bad_access_policy_clock_and_stale_reads() {
        let guest = Access {
            guest: true,
            ..owner()
        };
        for (state, denial) in [
            (State::Revoked, Denial::Revoked),
            (State::Cancelled, Denial::Cancelled),
            (State::Dispatched, Denial::Dispatched),
        ] {
            let live = Live {
                state,
                undo_secs: -1,
                ..pending()
            };
            let mut observed = guard();
            assert_eq!(observed.observe(live), Err(denial));
            assert_eq!(observed.observe(pending()), Err(denial));
            for action in [Cancel, Dispatch] {
                let mut guard = guard();
                assert_eq!(guard.transition(guest, live, -1, action), Err(denial));
                assert_eq!(
                    guard.transition(owner(), pending(), 109, Cancel),
                    Err(denial)
                );
                assert_eq!(
                    guard.transition(owner(), pending(), 110, Dispatch),
                    Err(denial)
                );
                assert_eq!(
                    guard.transition(guest, pending(), i64::MAX, action),
                    Err(denial)
                );
                assert_eq!(guard.last_now, 100);
            }
        }
    }

    #[test]
    fn invalid_or_changed_delay_never_retimes_or_advances_the_clock() {
        let mut guard = guard();
        for undo_secs in [i64::MIN, -1, MAX_UNDO_SECS + 1, i64::MAX] {
            let live = Live {
                undo_secs,
                ..pending()
            };
            assert!(matches!(
                SubmissionUndoWindowGuard::open(owner(), live, 0),
                Err(Denial::InvalidPolicy)
            ));
            assert_eq!(
                guard.transition(owner(), live, 120, Dispatch),
                Err(Denial::InvalidPolicy)
            );
        }
        for undo_secs in [0, MAX_UNDO_SECS] {
            let live = Live {
                undo_secs,
                ..pending()
            };
            assert_eq!(
                guard.transition(owner(), live, 105, Cancel),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, 100);
        assert_eq!(
            guard.transition(owner(), pending(), 109, Dispatch),
            Err(Denial::StillHeld)
        );
        assert_eq!(guard.transition(owner(), pending(), 110, Dispatch), Ok(()));
    }

    #[test]
    fn invalid_clocks_and_unrepresentable_deadlines_fail_closed() {
        for now in [-1, MAX_DATE - 9, i64::MAX - 1, i64::MAX] {
            assert!(matches!(
                SubmissionUndoWindowGuard::open(owner(), pending(), now),
                Err(Denial::InvalidTime)
            ));
        }
        let mut guard = guard();
        for now in [-1, 99, MAX_DATE + 1, i64::MAX] {
            assert_eq!(
                guard.transition(owner(), pending(), now, Dispatch),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(guard.last_now, 100);
        assert_eq!(guard.transition(owner(), pending(), 100, Cancel), Ok(()));
    }

    #[test]
    fn cancellation_wins_before_deadline_and_cannot_be_replayed() {
        let mut guard = guard();
        assert_eq!(
            guard.transition(owner(), pending(), 109, Dispatch),
            Err(Denial::StillHeld)
        );
        assert_eq!(guard.transition(owner(), pending(), 109, Cancel), Ok(()));
        assert_eq!(
            guard.transition(owner(), pending(), 109, Cancel),
            Err(Denial::Cancelled)
        );
        assert_eq!(
            guard.transition(owner(), pending(), 110, Dispatch),
            Err(Denial::Cancelled)
        );
        let stale = Live {
            state: State::Dispatched,
            ..pending()
        };
        assert_eq!(guard.observe(stale), Err(Denial::Cancelled));
    }

    #[test]
    fn deadline_closes_cancel_even_on_rollback_and_allows_only_one_dispatch() {
        for undo_secs in [0, MAX_UNDO_SECS] {
            let live = Live {
                undo_secs,
                ..pending()
            };
            let mut guard = SubmissionUndoWindowGuard::open(owner(), live, 0).unwrap();
            assert_eq!(
                guard.transition(owner(), live, undo_secs, Cancel),
                Err(Denial::WindowClosed)
            );
            assert_eq!(
                guard.transition(owner(), live, undo_secs - 1, Cancel),
                Err(Denial::InvalidTime)
            );
            assert_eq!(guard.transition(owner(), live, undo_secs, Dispatch), Ok(()));
            for action in [Dispatch, Cancel] {
                assert_eq!(
                    guard.transition(owner(), live, undo_secs, action),
                    Err(Denial::Dispatched)
                );
            }
        }
    }
}
