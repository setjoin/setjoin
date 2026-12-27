//! Process-local RFC 8621 §7 fence for personal EmailSubmission. Serialize
//! acceptance, cancellation and dispatch on one tenant guard. Supply fresh
//! evidence under that same lock. Only successful transitions authorize work.
//! The reducer owns the durable claim across processes and restarts. Rebuild
//! from authoritative state before resuming, never from client retries.
//!
//! Use positive, non-reused server submission IDs. Register at acceptance.
//! After history compaction, new registrations at or below the account's
//! retired ID floor fail closed. Existing pending submissions remain usable.
#![forbid(unsafe_code)]

use crate::mailbox_import_quota_guard::MAX_MAILBOXES_PER_TENANT;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::HashMap;

pub const MAX_HOLD_SECS: i64 = 120;
pub const MAX_PENDING_PER_ACCOUNT: usize = 64;
const MAX_CLOSED_PER_ACCOUNT: usize = 64;
// Last Unix second representable by a four-digit JMAP UTCDate.
const MAX_DATE: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub scope: Scope,
    pub submission_id: i64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Zero allows immediate dispatch only.
    pub max_hold_secs: i64,
    /// Applies to new registrations. Reducing the limit must not prevent
    /// canceling or dispatching submissions that already occupy slots.
    pub max_pending_per_account: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UndoStatus {
    Pending,
    Final,
    Canceled,
}

impl UndoStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Final => "final",
            Self::Canceled => "canceled",
        }
    }
}

/// Trusted evidence independent of the requested binding. Supply terminal
/// facts even if the other fields are missing or unusable. Hash the complete
/// effective envelope, including blind recipients, again before each action.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub undo_status: UndoStatus,
    pub revoked: bool,
    pub suspended: bool,
    pub policy: Policy,
    pub hold_secs: i64,
    pub envelope_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Action {
    Register,
    Cancel,
    Dispatch,
}

/// Internal reasons only. Never echo selectors, message data or pins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    Suspended,
    Final,
    Canceled,
    Replay,
    InvalidTime,
    InvalidPolicy,
    InvalidEnvelope,
    PendingLimit,
    Capacity,
    StillHeld,
    WindowClosed,
}

#[derive(Clone, Copy)]
struct Access {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    owner_submit: bool,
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
            owner_submit: mailbox.authority().is_owner() && mailbox.authority().can_submit(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        }
    }
}

impl Access {
    fn require_direct_user(self, scope: Scope) -> Result<(), Denial> {
        if self.domain_id != Some(scope.tenant_id)
            || self.user != (scope.user_id, scope.generation)
            || self.mailbox_actor != self.user
            || self.account_id != scope.account_id
            || !self.owner_submit
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

struct Pending {
    envelope: Pin,
    hold_secs: i64,
    send_at: i64,
    last_now: i64,
}

struct Account {
    scope: Scope,
    terminal: Option<Denial>,
    pending: HashMap<i64, Pending>,
    closed: Vec<(i64, Denial)>,
    retired_through: i64,
}

impl Account {
    fn latch(&mut self, reason: Denial) {
        if self.terminal != Some(Denial::Revoked) {
            self.terminal = Some(reason);
        }
        self.pending.clear();
    }

    // Terminal observation must never need an allocation. Keep the largest
    // closed IDs and fold the smallest into a permanent replay fence.
    fn close(&mut self, id: i64, reason: Denial) {
        self.pending.remove(&id);
        if self.closed.len() < MAX_CLOSED_PER_ACCOUNT {
            self.closed.push((id, reason));
        } else if let Some(oldest) = self.closed.iter_mut().min_by_key(|entry| entry.0) {
            let retired = if id < oldest.0 {
                id
            } else {
                std::mem::replace(oldest, (id, reason)).0
            };
            self.retired_through = self.retired_through.max(retired);
        }
    }

    fn register(&mut self, live: Live, envelope: Pin, now: i64) -> Result<UndoStatus, Denial> {
        let send_at = now
            .checked_add(live.hold_secs)
            .filter(|&at| at <= MAX_DATE)
            .ok_or(Denial::InvalidTime)?;
        let id = live.binding.submission_id;
        if self.pending.contains_key(&id) {
            return Err(Denial::Replay);
        }
        if self.pending.len() >= live.policy.max_pending_per_account {
            return Err(Denial::PendingLimit);
        }
        self.pending.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.pending.insert(
            id,
            Pending {
                envelope,
                hold_secs: live.hold_secs,
                send_at,
                last_now: now,
            },
        );
        Ok(UndoStatus::Pending)
    }
}

pub struct SubmissionUndoGuard {
    tenant_id: i64,
    accounts: HashMap<MailboxId, Account>,
}

impl SubmissionUndoGuard {
    /// Only the trusted roster creates buckets. Reserve terminal storage
    /// independently of pending quota, including for pre-registration events.
    pub fn new(tenant_id: i64, roster: &[Scope]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::Forbidden);
        }
        if roster.len() > MAX_MAILBOXES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let mut accounts = HashMap::new();
        accounts
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &scope in roster {
            if scope.tenant_id != tenant_id || scope.generation == Generation(0) {
                return Err(Denial::Forbidden);
            }
            let mut closed = Vec::new();
            closed
                .try_reserve_exact(MAX_CLOSED_PER_ACCOUNT)
                .map_err(|_| Denial::Capacity)?;
            let account = Account {
                scope,
                terminal: None,
                pending: HashMap::new(),
                closed,
                retired_through: 0,
            };
            if accounts.insert(scope.account_id, account).is_some() {
                return Err(Denial::Forbidden);
            }
        }
        Ok(Self {
            tenant_id,
            accounts,
        })
    }

    /// Clockless evidence intake, even when no principal can be minted.
    /// A clear observation conveys no authority to send or cancel.
    pub fn observe(&mut self, binding: Binding, live: Live) -> Result<(), Denial> {
        let scope = binding.scope;
        let id = binding.submission_id;
        if live.binding != binding
            || scope.tenant_id != self.tenant_id
            || scope.generation == Generation(0)
            || id <= 0
        {
            return Err(Denial::Forbidden);
        }
        let account = self
            .accounts
            .get_mut(&scope.account_id)
            .filter(|a| a.scope == scope)
            .ok_or(Denial::Forbidden)?;
        // Account-level revocation/suspension fences every submission in this scope
        // regardless of undo_status and survives closed-history compaction.
        if live.revoked {
            account.latch(Denial::Revoked);
            return Err(Denial::Revoked);
        }
        if let Some(reason) = account.terminal {
            return Err(reason);
        }
        if live.suspended {
            account.latch(Denial::Suspended);
            return Err(Denial::Suspended);
        }
        if let Some(&(_, reason)) = account.closed.iter().find(|entry| entry.0 == id) {
            return Err(reason);
        }
        if id <= account.retired_through && !account.pending.contains_key(&id) {
            return Err(Denial::Replay);
        }
        let reason = match live.undo_status {
            UndoStatus::Final => Denial::Final,
            UndoStatus::Canceled => Denial::Canceled,
            UndoStatus::Pending => return Ok(()),
        };
        account.close(id, reason);
        Err(reason)
    }

    /// Cancel strictly before sendAt. At or after sendAt only dispatch can
    /// succeed. A successful dispatch claim is single-use even on delivery error.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        binding: Binding,
        live: Live,
        action: Action,
        now: i64,
    ) -> Result<UndoStatus, Denial> {
        self.transition((user, mailbox), binding, live, action, now)
    }

    fn transition(
        &mut self,
        access: impl Into<Access>,
        binding: Binding,
        live: Live,
        action: Action,
        now: i64,
    ) -> Result<UndoStatus, Denial> {
        self.observe(binding, live)?;
        access.into().require_direct_user(binding.scope)?;
        if !(0..=MAX_DATE).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy;
        if policy.tenant_id != self.tenant_id
            || !(0..=MAX_HOLD_SECS).contains(&policy.max_hold_secs)
            || !(0..=MAX_HOLD_SECS).contains(&live.hold_secs)
            || (matches!(action, Action::Register) && live.hold_secs > policy.max_hold_secs)
            || !(1..=MAX_PENDING_PER_ACCOUNT).contains(&policy.max_pending_per_account)
        {
            return Err(Denial::InvalidPolicy);
        }
        let envelope = Pin::new(live.envelope_sha256.into());
        if envelope == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidEnvelope);
        }
        let account = self
            .accounts
            .get_mut(&binding.scope.account_id)
            .ok_or(Denial::Forbidden)?;
        let (status, reason) = match action {
            Action::Register => return account.register(live, envelope, now),
            Action::Cancel => (UndoStatus::Canceled, Denial::Canceled),
            Action::Dispatch => (UndoStatus::Final, Denial::Final),
        };

        let id = binding.submission_id;
        let pending = account.pending.get_mut(&id).ok_or(Denial::Forbidden)?;
        if pending.hold_secs != live.hold_secs {
            return Err(Denial::InvalidPolicy);
        }
        if pending.envelope != envelope {
            return Err(Denial::InvalidEnvelope);
        }
        if now < pending.last_now {
            return Err(Denial::InvalidTime);
        }
        // A late cancellation must fence rollback even before a worker claims it.
        pending.last_now = now;
        if status == UndoStatus::Canceled && now >= pending.send_at {
            return Err(Denial::WindowClosed);
        }
        if status == UndoStatus::Final && now < pending.send_at {
            return Err(Denial::StillHeld);
        }
        account.close(id, reason);
        Ok(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Cancel, Dispatch, Register};

    fn pending(id: i64) -> Live {
        Live {
            binding: Binding {
                scope: Scope {
                    tenant_id: 1,
                    account_id: MailboxId::new(2).unwrap(),
                    user_id: ActorId::new(3).unwrap(),
                    generation: Generation(4),
                },
                submission_id: id,
            },
            undo_status: UndoStatus::Pending,
            revoked: false,
            suspended: false,
            policy: Policy {
                tenant_id: 1,
                max_hold_secs: MAX_HOLD_SECS,
                max_pending_per_account: 2,
            },
            hold_secs: 10,
            envelope_sha256: [7; 32],
        }
    }

    fn owner(live: Live) -> Access {
        let scope = live.binding.scope;
        Access {
            domain_id: Some(scope.tenant_id),
            user: (scope.user_id, scope.generation),
            mailbox_actor: (scope.user_id, scope.generation),
            account_id: scope.account_id,
            owner_submit: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn guard() -> SubmissionUndoGuard {
        SubmissionUndoGuard::new(1, &[pending(1).binding.scope]).unwrap()
    }

    fn apply(
        g: &mut SubmissionUndoGuard,
        live: Live,
        action: Action,
        now: i64,
    ) -> Result<UndoStatus, Denial> {
        g.transition(owner(live), live.binding, live, action, now)
    }

    #[test]
    fn cancel_wins_before_deadline_and_releases_only_its_slot() {
        let mut g = guard();
        let live = pending(1);
        assert_eq!(apply(&mut g, live, Register, 100), Ok(UndoStatus::Pending));
        assert_eq!(apply(&mut g, live, Register, 105), Err(Denial::Replay));
        assert_eq!(apply(&mut g, live, Dispatch, 109), Err(Denial::StillHeld));
        assert_eq!(apply(&mut g, live, Cancel, 109), Ok(UndoStatus::Canceled));
        for action in [Dispatch, Register, Cancel] {
            assert_eq!(apply(&mut g, live, action, 110), Err(Denial::Canceled));
        }
        let stale = Live {
            undo_status: UndoStatus::Final,
            ..live
        };
        assert_eq!(g.observe(live.binding, stale), Err(Denial::Canceled));
        assert_eq!(UndoStatus::Pending.as_str(), "pending");
        assert_eq!(UndoStatus::Canceled.as_str(), "canceled");
        assert_eq!(UndoStatus::Final.as_str(), "final");
    }

    #[test]
    fn dispatch_wins_once_at_deadline_even_after_late_cancel_and_rollback() {
        for delay in [0, MAX_HOLD_SECS] {
            let mut g = guard();
            let mut live = pending(1);
            live.hold_secs = delay;
            live.policy.max_hold_secs = delay;
            let at = 100 + delay;
            assert_eq!(apply(&mut g, live, Register, 100), Ok(UndoStatus::Pending));
            assert_eq!(apply(&mut g, live, Cancel, at), Err(Denial::WindowClosed));
            assert_eq!(
                apply(&mut g, live, Cancel, at - 1),
                Err(Denial::InvalidTime)
            );
            assert_eq!(apply(&mut g, live, Dispatch, at), Ok(UndoStatus::Final));
            for action in [Dispatch, Cancel, Register] {
                assert_eq!(apply(&mut g, live, action, at), Err(Denial::Final));
            }
        }
    }

    #[test]
    fn terminal_observations_win_even_with_invalid_authority_time_policy_and_pin() {
        let live = pending(1);
        let guest = Access {
            guest: true,
            ..owner(live)
        };
        for (evidence, reason) in [
            (
                Live {
                    revoked: true,
                    ..live
                },
                Denial::Revoked,
            ),
            (
                Live {
                    suspended: true,
                    ..live
                },
                Denial::Suspended,
            ),
            (
                Live {
                    undo_status: UndoStatus::Canceled,
                    ..live
                },
                Denial::Canceled,
            ),
            (
                Live {
                    undo_status: UndoStatus::Final,
                    ..live
                },
                Denial::Final,
            ),
        ] {
            let mut g = guard();
            assert_eq!(g.observe(live.binding, evidence), Err(reason));
            assert_eq!(apply(&mut g, live, Register, 0), Err(reason));
            for action in [Register, Cancel, Dispatch] {
                let mut g = guard();
                assert_eq!(apply(&mut g, live, Register, 100), Ok(UndoStatus::Pending));
                let mut bad = evidence;
                bad.policy.max_hold_secs = -1;
                bad.envelope_sha256 = [0; 32];
                assert_eq!(
                    g.transition(guest, live.binding, bad, action, -1),
                    Err(reason)
                );
                assert_eq!(
                    g.transition(guest, live.binding, live, action, i64::MAX),
                    Err(reason)
                );
                assert_eq!(apply(&mut g, live, Dispatch, 110), Err(reason));
                let expected_sibling = if matches!(reason, Denial::Revoked | Denial::Suspended) {
                    Err(reason)
                } else {
                    Ok(UndoStatus::Pending)
                };
                assert_eq!(apply(&mut g, pending(2), Register, 100), expected_sibling);
            }
        }
    }

    #[test]
    fn roster_and_complete_binding_precede_recording_or_reporting_a_fence() {
        let live = pending(1);
        let b = live.binding;
        let scope = b.scope;
        let other = MailboxId::new(9).unwrap();
        for roster in [
            vec![],
            vec![scope, scope],
            vec![Scope {
                generation: Generation(0),
                ..scope
            }],
            vec![Scope {
                tenant_id: 2,
                ..scope
            }],
        ] {
            assert!(matches!(
                SubmissionUndoGuard::new(1, &roster),
                Err(Denial::Forbidden)
            ));
        }
        assert!(matches!(
            SubmissionUndoGuard::new(0, &[scope]),
            Err(Denial::Forbidden)
        ));
        assert!(matches!(
            SubmissionUndoGuard::new(1, &vec![scope; MAX_MAILBOXES_PER_TENANT + 1]),
            Err(Denial::Capacity)
        ));
        let mut g = guard();
        let mut closed = guard();
        let revoked = Live {
            revoked: true,
            ..live
        };
        assert_eq!(closed.observe(b, revoked), Err(Denial::Revoked));
        for different in [
            Scope {
                tenant_id: 9,
                ..scope
            },
            Scope {
                account_id: other,
                ..scope
            },
            Scope {
                user_id: ActorId::new(9).unwrap(),
                ..scope
            },
            Scope {
                generation: Generation(0),
                ..scope
            },
            Scope {
                generation: Generation(9),
                ..scope
            },
        ] {
            let foreign = Live {
                binding: Binding {
                    scope: different,
                    ..b
                },
                ..revoked
            };
            assert_eq!(g.observe(b, foreign), Err(Denial::Forbidden));
            assert_eq!(
                closed.observe(foreign.binding, foreign),
                Err(Denial::Forbidden)
            );
        }
        for id in [-1, 0] {
            assert_eq!(
                apply(&mut g, pending(id), Register, 100),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(closed.observe(b, pending(2)), Err(Denial::Forbidden));
        assert_eq!(
            g.observe(pending(2).binding, revoked),
            Err(Denial::Forbidden)
        );
        assert_eq!(apply(&mut g, live, Register, 100), Ok(UndoStatus::Pending));
    }

    #[test]
    fn every_action_requires_the_same_direct_owner() {
        let live = pending(1);
        let a = owner(live);
        let other = (ActorId::new(9).unwrap(), a.user.1);
        let stale = (a.user.0, Generation(9));
        for bad in [
            Access {
                domain_id: None,
                ..a
            },
            Access {
                domain_id: Some(9),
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
                mailbox_actor: stale,
                ..a
            },
            Access {
                mailbox_actor: other,
                ..a
            },
            Access {
                account_id: MailboxId::new(9).unwrap(),
                ..a
            },
            Access { guest: true, ..a },
            Access {
                impersonated: true,
                ..a
            },
            Access { agent: true, ..a },
            Access {
                owner_submit: false,
                ..a
            },
        ] {
            let mut g = guard();
            assert_eq!(
                g.transition(bad, live.binding, live, Register, 100),
                Err(Denial::Forbidden)
            );
            assert_eq!(apply(&mut g, live, Register, 100), Ok(UndoStatus::Pending));
            for action in [Cancel, Dispatch] {
                assert_eq!(
                    g.transition(bad, live.binding, live, action, 110),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(apply(&mut g, live, Cancel, 100), Ok(UndoStatus::Canceled));
        }
    }

    #[test]
    fn invalid_clocks_policies_and_pins_cannot_move_the_deadline_or_clock() {
        let mut g = guard();
        let live = pending(1);
        let p = live.policy;
        for now in [-1, MAX_DATE - 9, i64::MAX - 1, i64::MAX] {
            assert_eq!(apply(&mut g, live, Register, now), Err(Denial::InvalidTime));
        }
        let zero = Live {
            envelope_sha256: [0; 32],
            ..live
        };
        assert_eq!(
            apply(&mut g, zero, Register, 100),
            Err(Denial::InvalidEnvelope)
        );
        assert_eq!(apply(&mut g, live, Register, 100), Ok(UndoStatus::Pending));
        for now in [-1, 99, MAX_DATE + 1, i64::MAX] {
            assert_eq!(apply(&mut g, live, Dispatch, now), Err(Denial::InvalidTime));
        }
        assert_eq!(
            apply(
                &mut guard(),
                Live {
                    policy: Policy {
                        max_hold_secs: 9,
                        ..p
                    },
                    ..live
                },
                Register,
                100
            ),
            Err(Denial::InvalidPolicy)
        );
        for policy in [
            Policy { tenant_id: 2, ..p },
            Policy {
                max_hold_secs: -1,
                ..p
            },
            Policy {
                max_hold_secs: 121,
                ..p
            },
            Policy {
                max_pending_per_account: 0,
                ..p
            },
            Policy {
                max_pending_per_account: MAX_PENDING_PER_ACCOUNT + 1,
                ..p
            },
        ] {
            let bad = Live { policy, ..live };
            assert_eq!(
                apply(&mut guard(), bad, Register, 100),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                apply(&mut g, bad, Dispatch, 110),
                Err(Denial::InvalidPolicy)
            );
        }
        for hold_secs in [-1, 0, 11, 121, i64::MAX] {
            let bad = Live { hold_secs, ..live };
            assert_eq!(
                apply(&mut g, bad, Dispatch, 110),
                Err(Denial::InvalidPolicy)
            );
        }
        let changed = Live {
            envelope_sha256: [8; 32],
            ..live
        };
        for action in [Dispatch, Cancel] {
            for bad in [zero, changed] {
                assert_eq!(
                    apply(&mut g, bad, action, 110),
                    Err(Denial::InvalidEnvelope)
                );
            }
        }
        assert_eq!(apply(&mut g, live, Dispatch, 100), Err(Denial::StillHeld));
        assert_eq!(apply(&mut g, live, Dispatch, 110), Ok(UndoStatus::Final));
    }

    #[test]
    fn pending_limits_and_replay_are_local_even_for_the_same_submission_number() {
        let mut one = pending(1);
        one.policy.max_pending_per_account = 1;
        let two = Live {
            policy: one.policy,
            ..pending(2)
        };
        let mut other = one;
        other.binding.scope.account_id = MailboxId::new(8).unwrap();
        other.binding.scope.user_id = ActorId::new(9).unwrap();
        let mut g = SubmissionUndoGuard::new(1, &[one.binding.scope, other.binding.scope]).unwrap();
        assert_eq!(apply(&mut g, one, Dispatch, 0), Err(Denial::Forbidden));
        assert_eq!(apply(&mut g, one, Register, 0), Ok(UndoStatus::Pending));
        assert_eq!(apply(&mut g, two, Register, 10), Err(Denial::PendingLimit));
        assert_eq!(apply(&mut g, other, Register, 0), Ok(UndoStatus::Pending));
        assert_eq!(apply(&mut g, one, Dispatch, 10), Ok(UndoStatus::Final));
        assert_eq!(apply(&mut g, two, Register, 10), Ok(UndoStatus::Pending));
        assert_eq!(apply(&mut g, other, Cancel, 2), Ok(UndoStatus::Canceled));
        let revoked = Live {
            revoked: true,
            ..two
        };
        assert_eq!(g.observe(two.binding, revoked), Err(Denial::Revoked));
        assert_eq!(
            apply(
                &mut g,
                Live {
                    policy: one.policy,
                    ..pending(3)
                },
                Register,
                11
            ),
            Err(Denial::Revoked)
        );
    }

    #[test]
    fn account_fence_applies_across_statuses_and_upgrades_suspended_to_revoked() {
        let mut g = guard();
        let one = pending(1);
        let two = pending(2);
        assert_eq!(apply(&mut g, one, Register, 100), Ok(UndoStatus::Pending));
        assert_eq!(apply(&mut g, two, Register, 100), Ok(UndoStatus::Pending));
        let suspended_final = Live {
            undo_status: UndoStatus::Final,
            suspended: true,
            ..one
        };
        assert_eq!(
            g.observe(one.binding, suspended_final),
            Err(Denial::Suspended)
        );
        assert_eq!(apply(&mut g, two, Dispatch, 110), Err(Denial::Suspended));
        assert_eq!(
            apply(&mut g, pending(3), Register, 110),
            Err(Denial::Suspended)
        );
        let revoked_canceled = Live {
            undo_status: UndoStatus::Canceled,
            revoked: true,
            ..one
        };
        assert_eq!(
            g.observe(one.binding, revoked_canceled),
            Err(Denial::Revoked)
        );
        assert_eq!(g.observe(two.binding, two), Err(Denial::Revoked));
    }

    #[test]
    fn tightening_max_hold_secs_blocks_new_register_without_wedging_pending() {
        let mut g = guard();
        let orig = pending(1);
        assert_eq!(apply(&mut g, orig, Register, 100), Ok(UndoStatus::Pending));
        let mut tightened = orig;
        tightened.policy.max_hold_secs = 0;
        let mut new_sub = pending(2);
        new_sub.policy.max_hold_secs = 0;
        assert_eq!(
            apply(&mut g, new_sub, Register, 101),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            apply(&mut g, tightened, Cancel, 105),
            Ok(UndoStatus::Canceled)
        );
        let mut g2 = guard();
        let orig2 = pending(1);
        assert_eq!(
            apply(&mut g2, orig2, Register, 100),
            Ok(UndoStatus::Pending)
        );
        let mut tightened2 = orig2;
        tightened2.policy.max_hold_secs = 5;
        assert_eq!(
            apply(&mut g2, tightened2, Dispatch, 110),
            Ok(UndoStatus::Final)
        );
    }

    #[test]
    fn compact_history_without_reopening_or_displacing_a_pending_submission() {
        let mut g = guard();
        assert_eq!(
            apply(&mut g, pending(1), Register, 100),
            Ok(UndoStatus::Pending)
        );
        let end = i64::try_from(MAX_CLOSED_PER_ACCOUNT).unwrap() + 5;
        for id in 2..=end {
            let live = pending(id);
            assert_eq!(apply(&mut g, live, Register, 100), Ok(UndoStatus::Pending));
            assert_eq!(apply(&mut g, live, Cancel, 100), Ok(UndoStatus::Canceled));
        }
        assert_eq!(
            apply(&mut g, pending(2), Register, 110),
            Err(Denial::Replay)
        );
        assert_eq!(
            apply(&mut g, pending(1), Dispatch, 110),
            Ok(UndoStatus::Final)
        );
        assert_eq!(
            apply(&mut g, pending(1), Register, 111),
            Err(Denial::Replay)
        );
        assert_eq!(
            apply(&mut g, pending(end), Dispatch, 111),
            Err(Denial::Canceled)
        );
    }
}
