//! Preflight the additional Exchange Sent Items copies for one submission.
//! The delegate's personal Sent copy is independent of these flags. Resolve
//! targets, mode and queue depth under the submission lock on every attempt.
//! The reducer must reserve capacity and commit the exact checked targets
//! together with delivery. This guard alone never authorizes a send.
//!
//! Keep one guard per trusted binding across retries. Restore durable fences
//! before reuse and rotate the generation on reissue.
#![forbid(unsafe_code)]

pub use crate::delegate_inbox_guard::Folder;
pub use crate::sent_copy_policy::SendMode;
use crate::sent_copy_policy::{SentCopyLocation, SentCopyPolicy};
use setjoin_authz::principals::{
    DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::HashSet;

/// Hard bound on the tenant queue and on work inspected in one attempt.
pub const MAX_PENDING_COPIES: usize = 4096;
const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Report confirmed lifecycle events even when other reads or login fail.
/// None means unknown and cannot establish clearance.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub locked: Option<bool>,
    pub revoked: Option<bool>,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    /// Exchange MessageCopyForSentAsEnabled.
    pub message_copy_for_sent_as_enabled: bool,
    /// Exchange MessageCopyForSendOnBehalfEnabled.
    pub message_copy_for_send_on_behalf_enabled: bool,
    pub max_pending_copies: usize,
}

/// Trusted storage facts. Use None for incomplete reads. The target list
/// contains only the proposed additional Sent folders for this message in
/// the represented mailbox. Never accept folder IDs from the sender.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub evidence: Evidence,
    pub actor_active: bool,
    pub mailbox_enabled: bool,
    pub mode: SendMode,
    pub policy: Option<Policy>,
    /// Outstanding tenant-wide copies before this submission.
    pub pending_copies: Option<usize>,
    pub targets: &'a [Folder],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    LegalHold,
    Locked,
    Revoked,
    Unavailable,
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    CopyDisabled,
    MissingTarget,
    DuplicateTarget,
    PendingLimit,
    AllocationFailed,
}

/// Only counts leave the guard. Zero additional copies means sender only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    pub additional_copies: usize,
    pub projected_pending: usize,
}

struct Access<'a> {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct: bool,
    authority: &'a MailboxAuthority,
}

impl Access<'_> {
    fn require_direct_user(&self, binding: Binding, mode: SendMode) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.actor_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.mailbox_id != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        let required = match mode {
            SendMode::SendAs => DelegatePermission::SendAs,
            SendMode::SendOnBehalf => DelegatePermission::SendOnBehalf,
        };
        match self.authority {
            MailboxAuthority::Delegated(rights) if rights.contains(&required) => Ok(()),
            _ => Err(Denial::Forbidden),
        }
    }
}

pub struct DelegateSentItemsGuard {
    binding: Binding,
    tenant_ceiling: usize,
    terminal: Option<Denial>,
    last_now: i64,
}

impl DelegateSentItemsGuard {
    pub fn new(binding: Binding, tenant_ceiling: usize) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_PENDING_COPIES).contains(&tenant_ceiling) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            tenant_ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record matching terminal evidence without a principal, policy or clock.
    /// A stronger protection can supersede a prior revocation, never the reverse.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        for (flag, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.locked, Denial::Locked),
            (evidence.revoked, Denial::Revoked),
        ] {
            if self.terminal == Some(reason) || flag == Some(true) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        if evidence.legal_hold.is_none() || evidence.locked.is_none() || evidence.revoked.is_none()
        {
            return Err(Denial::Unavailable);
        }
        Ok(())
    }

    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, now, || Access {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox_id: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none(),
            authority: mailbox.authority(),
        })
    }

    fn check<'a>(
        &mut self,
        live: &Snapshot<'_>,
        now: i64,
        access: impl FnOnce() -> Access<'a>,
    ) -> Result<Decision, Denial> {
        self.observe(live.evidence)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if !live.actor_active || !live.mailbox_enabled {
            return Err(Denial::Forbidden);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id
            || policy.mailbox_id != self.binding.mailbox_id
            || !(1..=self.tenant_ceiling).contains(&policy.max_pending_copies)
        {
            return Err(Denial::InvalidPolicy);
        }
        let additional_copies = live.targets.len();
        let projected_pending = live
            .pending_copies
            .ok_or(Denial::Unavailable)?
            .checked_add(additional_copies)
            .filter(|total| *total <= policy.max_pending_copies)
            .ok_or(Denial::PendingLimit)?;
        if live.targets.iter().any(|folder| {
            folder.tenant_id != self.binding.tenant_id
                || folder.mailbox_id != self.binding.mailbox_id.get()
                || folder.folder_id <= 0
        }) {
            return Err(Denial::InvalidScope);
        }
        access().require_direct_user(self.binding, live.mode)?;
        let copies = SentCopyPolicy::from_exchange_flags(
            policy.message_copy_for_sent_as_enabled,
            policy.message_copy_for_send_on_behalf_enabled,
        );
        let location = match live.mode {
            SendMode::SendAs => copies.send_as,
            SendMode::SendOnBehalf => copies.send_on_behalf,
        };
        match (location, live.targets.is_empty()) {
            (SentCopyLocation::SenderOnly, false) => return Err(Denial::CopyDisabled),
            (SentCopyLocation::BothCopies, true) => return Err(Denial::MissingTarget),
            (SentCopyLocation::SharedMailboxOnly, _) => return Err(Denial::InvalidPolicy),
            (SentCopyLocation::SenderOnly, true) | (SentCopyLocation::BothCopies, false) => {}
        }
        if additional_copies > 1 {
            let mut seen = HashSet::new();
            seen.try_reserve(additional_copies)
                .map_err(|_| Denial::AllocationFailed)?;
            if live
                .targets
                .iter()
                .any(|folder| !seen.insert(folder.folder_id))
            {
                return Err(Denial::DuplicateTarget);
            }
        }
        self.last_now = now;
        Ok(Decision {
            additional_copies,
            projected_pending,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::SendMode::{SendAs, SendOnBehalf};
    use super::*;

    const FIRST: Folder = Folder {
        tenant_id: 7,
        mailbox_id: 23,
        folder_id: 101,
    };
    const SECOND: Folder = Folder {
        folder_id: 102,
        ..FIRST
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: FIRST.tenant_id,
            mailbox_id: MailboxId::new(FIRST.mailbox_id).unwrap(),
            actor_id: ActorId::new(17).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> DelegateSentItemsGuard {
        DelegateSentItemsGuard::new(binding(), 4).unwrap()
    }

    fn snapshot(targets: &[Folder]) -> Snapshot<'_> {
        let binding = binding();
        Snapshot {
            evidence: Evidence {
                binding,
                legal_hold: Some(false),
                locked: Some(false),
                revoked: Some(false),
            },
            actor_active: true,
            mailbox_enabled: true,
            mode: SendAs,
            policy: Some(Policy {
                tenant_id: binding.tenant_id,
                mailbox_id: binding.mailbox_id,
                message_copy_for_sent_as_enabled: true,
                message_copy_for_send_on_behalf_enabled: true,
                max_pending_copies: 3,
            }),
            pending_copies: Some(1),
            targets,
        }
    }

    fn access(authority: &MailboxAuthority) -> Access<'_> {
        let b = binding();
        Access {
            domain: Some(b.tenant_id),
            user: (b.actor_id, b.generation),
            mailbox_actor: (b.actor_id, b.generation),
            mailbox_id: b.mailbox_id,
            direct: true,
            authority,
        }
    }

    fn evaluate(
        guard: &mut DelegateSentItemsGuard,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        let rights = MailboxAuthority::Delegated(
            [DelegatePermission::SendAs, DelegatePermission::SendOnBehalf].into(),
        );
        guard.check(live, now, || access(&rights))
    }

    #[test]
    fn flags_only_control_the_corresponding_additional_copy() {
        for as_enabled in [false, true] {
            for behalf_enabled in [false, true] {
                for (mode, enabled) in [(SendAs, as_enabled), (SendOnBehalf, behalf_enabled)] {
                    let mut live = snapshot(&[FIRST]);
                    live.mode = mode;
                    let policy = live.policy.as_mut().unwrap();
                    policy.message_copy_for_sent_as_enabled = as_enabled;
                    policy.message_copy_for_send_on_behalf_enabled = behalf_enabled;
                    let mut guard = guard();
                    let copy = evaluate(&mut guard, &live, 0);
                    live.targets = &[];
                    let sender_only = evaluate(&mut guard, &live, 0);
                    if enabled {
                        assert_eq!(copy.unwrap().additional_copies, 1);
                        assert_eq!(sender_only, Err(MissingTarget));
                    } else {
                        assert_eq!(copy, Err(CopyDisabled));
                        assert_eq!(sender_only.unwrap().additional_copies, 0);
                    }
                }
            }
        }
    }

    #[test]
    fn only_matching_direct_actor_and_exact_delegated_right() {
        let b = binding();
        let other = ActorId::new(18).unwrap();
        let rights = MailboxAuthority::Delegated([DelegatePermission::SendAs].into());
        for denied in [
            Access {
                domain: None,
                ..access(&rights)
            },
            Access {
                domain: Some(8),
                ..access(&rights)
            },
            Access {
                direct: false,
                ..access(&rights)
            },
            Access {
                user: (other, b.generation),
                mailbox_actor: (other, b.generation),
                ..access(&rights)
            },
            Access {
                user: (b.actor_id, Generation(0)),
                mailbox_actor: (b.actor_id, Generation(0)),
                ..access(&rights)
            },
            Access {
                user: (b.actor_id, Generation(4)),
                mailbox_actor: (b.actor_id, Generation(4)),
                ..access(&rights)
            },
            Access {
                mailbox_actor: (other, b.generation),
                ..access(&rights)
            },
            Access {
                mailbox_actor: (b.actor_id, Generation(4)),
                ..access(&rights)
            },
            Access {
                mailbox_id: MailboxId::new(24).unwrap(),
                ..access(&rights)
            },
        ] {
            assert_eq!(denied.require_direct_user(b, SendAs), Err(Forbidden));
        }
        for (mode, required) in [
            (SendAs, DelegatePermission::SendAs),
            (SendOnBehalf, DelegatePermission::SendOnBehalf),
        ] {
            let mut live = snapshot(&[FIRST]);
            live.mode = mode;
            for permission in [
                DelegatePermission::FullAccess,
                DelegatePermission::Read,
                DelegatePermission::SendAs,
                DelegatePermission::SendOnBehalf,
            ] {
                let authority = MailboxAuthority::Delegated([permission].into());
                let result = guard().check(&live, 1, || access(&authority));
                assert_eq!(result.err(), (permission != required).then_some(Forbidden));
            }
            assert_eq!(
                access(&MailboxAuthority::Owner).require_direct_user(b, mode),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn invalid_bindings_and_foreign_evidence_never_share_a_latch() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                DelegateSentItemsGuard::new(invalid, 1).err(),
                Some(InvalidScope)
            );
        }
        let clean = snapshot(&[FIRST]);
        let held = Evidence {
            legal_hold: Some(true),
            ..clean.evidence
        };
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(24).unwrap(),
                ..b
            },
            Binding {
                actor_id: ActorId::new(18).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let mut guard = guard();
            let foreign = Evidence { binding, ..held };
            assert_eq!(guard.observe(foreign), Err(InvalidScope));
            assert!(evaluate(&mut guard, &clean, 0).is_ok());
            assert_eq!(guard.observe(held), Err(LegalHold));
            assert_eq!(guard.observe(foreign), Err(InvalidScope));
            assert_eq!(guard.observe(clean.evidence), Err(LegalHold));
        }
    }

    #[test]
    fn matching_events_latch_before_principals_clock_policy_or_inactive_state() {
        let clean = snapshot(&[FIRST]);
        for (legal_hold, locked, reason) in [
            (None, None, Revoked),
            (Some(false), Some(true), Locked),
            (Some(true), Some(true), LegalHold),
        ] {
            let mut guard = guard();
            let bad = Snapshot {
                evidence: Evidence {
                    legal_hold,
                    locked,
                    revoked: Some(true),
                    ..clean.evidence
                },
                actor_active: false,
                mailbox_enabled: false,
                policy: None,
                pending_copies: None,
                ..clean
            };
            assert_eq!(guard.check(&bad, -1, || unreachable!()), Err(reason));
            assert_eq!(
                guard.check(&clean, i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(evaluate(&mut guard, &clean, 1), Err(reason));
            assert_eq!(guard.last_now, 0);
        }
        let mut guard = guard();
        let e = clean.evidence;
        assert_eq!(
            guard.observe(Evidence {
                revoked: Some(true),
                ..e
            }),
            Err(Revoked)
        );
        assert_eq!(
            guard.observe(Evidence {
                locked: Some(true),
                ..e
            }),
            Err(Locked)
        );
        assert_eq!(
            guard.observe(Evidence {
                legal_hold: Some(true),
                ..e
            }),
            Err(LegalHold)
        );
        assert_eq!(guard.observe(e), Err(LegalHold));
    }

    #[test]
    fn incomplete_evidence_and_inactive_accounts_fail_without_poisoning_retries() {
        let live = snapshot(&[FIRST]);
        let e = live.evidence;
        let mut guard = guard();
        for evidence in [
            Evidence {
                legal_hold: None,
                ..e
            },
            Evidence { locked: None, ..e },
            Evidence { revoked: None, ..e },
        ] {
            assert_eq!(guard.observe(evidence), Err(Unavailable));
        }
        for denied in [
            Snapshot {
                actor_active: false,
                ..live
            },
            Snapshot {
                mailbox_enabled: false,
                ..live
            },
        ] {
            assert_eq!(guard.check(&denied, 10, || unreachable!()), Err(Forbidden));
        }
        let unknown = Snapshot {
            pending_copies: None,
            ..live
        };
        assert_eq!(evaluate(&mut guard, &unknown, 10), Err(Unavailable));
        assert!(evaluate(&mut guard, &live, 0).is_ok());
    }

    #[test]
    fn policy_and_clock_bounds_never_advance_time_on_refusal() {
        let live = snapshot(&[FIRST]);
        let p = live.policy.unwrap();
        for cap in [0, MAX_PENDING_COPIES + 1, usize::MAX] {
            assert_eq!(
                DelegateSentItemsGuard::new(binding(), cap).err(),
                Some(InvalidPolicy)
            );
        }
        let mut guard = guard();
        assert!(evaluate(&mut guard, &live, 5).is_ok());
        for policy in [
            None,
            Some(Policy { tenant_id: 8, ..p }),
            Some(Policy {
                mailbox_id: MailboxId::new(24).unwrap(),
                ..p
            }),
            Some(Policy {
                max_pending_copies: 0,
                ..p
            }),
            Some(Policy {
                max_pending_copies: 5,
                ..p
            }),
            Some(Policy {
                max_pending_copies: usize::MAX,
                ..p
            }),
        ] {
            let bad = Snapshot { policy, ..live };
            assert_eq!(
                guard.check(&bad, MAX_TIME, || unreachable!()),
                Err(InvalidPolicy)
            );
            assert_eq!(guard.last_now, 5);
        }
        for now in [i64::MIN, -1, 4, MAX_TIME + 1, i64::MAX] {
            assert_eq!(guard.check(&live, now, || unreachable!()), Err(InvalidTime));
        }
        assert!(evaluate(&mut guard, &live, 5).is_ok());
        assert!(evaluate(&mut guard, &live, MAX_TIME).is_ok());
    }

    #[test]
    fn pending_limit_includes_whole_batch_and_never_truncates() {
        let mut guard = guard();
        let mut live = snapshot(&[FIRST, SECOND]);
        for pending in [2, usize::MAX] {
            live.pending_copies = Some(pending);
            assert_eq!(guard.check(&live, 10, || unreachable!()), Err(PendingLimit));
        }
        live.pending_copies = Some(1);
        assert_eq!(
            evaluate(&mut guard, &live, 0),
            Ok(Decision {
                additional_copies: 2,
                projected_pending: 3,
            })
        );
        let mut guard = DelegateSentItemsGuard::new(binding(), MAX_PENDING_COPIES).unwrap();
        let mut live = snapshot(&[FIRST]);
        live.policy.as_mut().unwrap().max_pending_copies = MAX_PENDING_COPIES;
        live.pending_copies = Some(MAX_PENDING_COPIES - 1);
        assert_eq!(
            evaluate(&mut guard, &live, 0).unwrap().projected_pending,
            MAX_PENDING_COPIES
        );
        live.targets = &[FIRST; MAX_PENDING_COPIES + 1];
        live.pending_copies = Some(0);
        assert_eq!(guard.check(&live, 1, || unreachable!()), Err(PendingLimit));
    }

    #[test]
    fn reject_duplicate_invalid_or_foreign_folders_as_a_unit() {
        let mut guard = guard();
        for bad in [
            Folder {
                tenant_id: 8,
                ..SECOND
            },
            Folder {
                mailbox_id: 24,
                ..SECOND
            },
            Folder {
                folder_id: 0,
                ..SECOND
            },
            Folder {
                folder_id: -1,
                ..SECOND
            },
        ] {
            let targets = [FIRST, bad];
            let live = snapshot(&targets);
            assert_eq!(guard.check(&live, 10, || unreachable!()), Err(InvalidScope));
        }
        let mut duplicate = snapshot(&[FIRST, SECOND, FIRST]);
        duplicate.pending_copies = Some(0);
        assert_eq!(evaluate(&mut guard, &duplicate, 10), Err(DuplicateTarget));
        let decision = evaluate(&mut guard, &snapshot(&[FIRST, SECOND]), 0).unwrap();
        assert_eq!(
            format!("{decision:?}"),
            "Decision { additional_copies: 2, projected_pending: 3 }"
        );
    }
}
