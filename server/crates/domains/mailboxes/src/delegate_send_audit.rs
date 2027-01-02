//! Audit one proposed delegated handoff. Supply a fresh, complete snapshot under
//! the submission lock on every attempt, including retries and scheduled sends.
//! A successful report grants no authority. The reducer must fence the grant,
//! charge counters and commit the audit, copies and delivery atomically.
#![forbid(unsafe_code)]

use crate::delegate_send_policy::{
    resolve_effective_sender, DelegateSend, DelegateSendError, LiveDelegation,
};
use crate::delegation_drift_diff::{Grantee, Mailbox};
use crate::sent_copy_policy::{DelegatedSend, SentCopyError, SentCopyPolicy};
use setjoin_contracts::ids::MailboxId;

/// Completed sends for this subject across both modes in [start, end), in
/// Unix seconds. Changing grants or Sent destinations never resets usage.
#[derive(Clone, Copy)]
pub struct RateWindow<T> {
    pub subject: T,
    pub start: u64,
    pub end: u64,
    pub sent: u64,
    pub limit: u64,
}

/// Trusted directory and counter rows. Resolve the personal mailbox from
/// the authenticated actor. Only explicit send rights populate the grant
/// slots, even if a legacy adapter considers FullAccess sufficient.
#[derive(Clone, Copy)]
pub struct LiveState<'a> {
    pub delegation: LiveDelegation<'a>,
    pub personal: Mailbox,
    pub actor_rate: RateWindow<Grantee>,
    pub shared_rate: RateWindow<Mailbox>,
    /// The shared mailbox's per-mode policy. V035 defaults to sender only.
    /// A failed policy lookup invalidates the whole snapshot.
    pub sent_policy: SentCopyPolicy,
}

#[derive(Clone, Copy)]
pub struct SentCopy {
    pub mailbox_id: MailboxId,
    pub content_sha256: [u8; 32],
}

/// Supply every From and Sender occurrence as a single bare address, with
/// duplicates intact. Reject malformed fields and address lists at decoding.
/// The digest covers the final wire message before making either Sent copy.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub from: &'a [&'a str],
    pub sender: &'a [&'a str],
    pub content_sha256: &'a [u8; 32],
    pub copies: &'a [SentCopy],
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct SendAudit {
    /// Canonical actor, shared mailbox, mode and grant UUID, without addresses.
    pub attribution: String,
    pub personal_mailbox_id: MailboxId,
    pub sent_mailbox_ids: Vec<i64>,
    pub actor_sent_after: u64,
    pub shared_sent_after: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditError {
    MissingSnapshot,
    InvalidScope,
    Delegation(DelegateSendError),
    FromMismatch,
    SenderMismatch,
    CopyPolicy(SentCopyError),
    CopyMismatch,
    InvalidRateWindow,
    ActorRateLimited,
    SharedRateLimited,
}

impl<T> RateWindow<T> {
    fn charge(&self, now: u64, denied: AuditError) -> Result<u64, AuditError> {
        if !(self.start..self.end).contains(&now) {
            return Err(AuditError::InvalidRateWindow);
        }
        self.sent
            .checked_add(1)
            .filter(|&n| n <= self.limit)
            .ok_or(denied)
    }
}

/// Both modes require exactly one shared From. SendAs forbids Sender and
/// SendOnBehalf requires exactly one actor Sender. Compare addresses byte
/// for byte and Sent destinations in any order. Project one send per counter.
pub fn audit_delegate_send(
    send: DelegateSend<'_>,
    evidence: Evidence<'_>,
    live: Option<&LiveState<'_>>,
    now: u64,
) -> Result<SendAudit, AuditError> {
    use AuditError::*;

    let live = live.ok_or(MissingSnapshot)?;
    let actor = live.actor_rate.subject;
    let shared = live.shared_rate.subject;
    if !actor.active
        || actor.actor_id != send.actor_id
        || shared.mailbox_id != send.mailbox_id
        || actor.tenant_id <= 0
        || actor.tenant_id != shared.tenant_id
        || actor.tenant_id != live.personal.tenant_id
        || live.personal.mailbox_id == shared.mailbox_id
    {
        return Err(InvalidScope);
    }

    // Bound UUID parsing, including error diagnostics. A UUID URN is 45 bytes.
    if [
        Some(send.grant_instance),
        live.delegation.send_as,
        live.delegation.send_on_behalf,
    ]
    .into_iter()
    .flatten()
    .any(|id| id.len() > 45)
    {
        return Err(Delegation(DelegateSendError::InvalidGrantInstance));
    }
    // The resolver checks the pinned instance of the requested mode only.
    // FullAccess and the other mode cannot stand in for a revoked grant.
    let effective = resolve_effective_sender(send, Some(live.delegation)).map_err(Delegation)?;
    // The directory resolves selectors case-insensitively. An ambiguous
    // address cannot distinguish the delegate from the represented mailbox.
    if effective
        .from()
        .eq_ignore_ascii_case(live.delegation.actor_address)
    {
        return Err(InvalidScope);
    }
    if evidence.from != [effective.from()] {
        return Err(FromMismatch);
    }
    if evidence.sender != effective.sender().as_slice() {
        return Err(SenderMismatch);
    }

    let plan = live
        .sent_policy
        .evaluate(
            DelegatedSend {
                sender_mailbox_id: live.personal.mailbox_id.get(),
                shared_mailbox_id: shared.mailbox_id.get(),
                mode: send.mode,
                grant_active: true,
            },
            evidence.content_sha256,
        )
        .map_err(CopyPolicy)?;
    // Check cardinality before scanning. The plan has at most two distinct
    // destinations, so a duplicate cannot mask a missing mailbox.
    if evidence.copies.len() != plan.mailbox_ids.len()
        || !plan.mailbox_ids.iter().all(|&id| {
            evidence.copies.iter().any(|copy| {
                copy.mailbox_id.get() == id && &copy.content_sha256 == plan.content_sha256
            })
        })
    {
        return Err(CopyMismatch);
    }

    let actor_sent_after = live.actor_rate.charge(now, ActorRateLimited)?;
    let shared_sent_after = live.shared_rate.charge(now, SharedRateLimited)?;
    Ok(SendAudit {
        attribution: effective.audit_descriptor().to_owned(),
        personal_mailbox_id: live.personal.mailbox_id,
        sent_mailbox_ids: plan.mailbox_ids,
        actor_sent_after,
        shared_sent_after,
    })
}

#[cfg(test)]
mod tests {
    use super::AuditError::*;
    use super::*;
    use crate::sent_copy_policy::SendMode::{self, SendAs, SendOnBehalf};
    use crate::sent_copy_policy::SentCopyLocation::{SenderOnly, SharedMailboxOnly};
    use setjoin_contracts::ids::ActorId;

    const ACTOR: &str = "delegate@example.test";
    const SHARED: &str = "team@example.test";
    const AS_ID: &str = "aaaaaaaa-1111-4222-8333-444444444444";
    const BEHALF_ID: &str = "bbbbbbbb-1111-4222-8333-444444444444";
    const DIGEST: [u8; 32] = [42; 32];

    fn fixture(mode: SendMode) -> (DelegateSend<'static>, LiveState<'static>, [SentCopy; 2]) {
        let actor_id = ActorId::new(17).expect("actor");
        let mailbox = |id| Mailbox {
            mailbox_id: MailboxId::new(id).expect("mailbox"),
            tenant_id: 1,
        };
        let personal = mailbox(11);
        let shared = mailbox(23);
        let send = DelegateSend {
            actor_id,
            mailbox_id: shared.mailbox_id,
            mode,
            grant_instance: match mode {
                SendAs => AS_ID,
                SendOnBehalf => BEHALF_ID,
            },
        };
        let live = LiveState {
            delegation: LiveDelegation {
                actor_id,
                mailbox_id: shared.mailbox_id,
                actor_address: ACTOR,
                mailbox_address: SHARED,
                send_as: Some(AS_ID),
                send_on_behalf: Some(BEHALF_ID),
                full_access: false,
            },
            personal,
            actor_rate: RateWindow {
                subject: Grantee {
                    actor_id,
                    tenant_id: 1,
                    active: true,
                },
                start: 10,
                end: 20,
                sent: 2,
                limit: 3,
            },
            shared_rate: RateWindow {
                subject: shared,
                start: 10,
                end: 20,
                sent: 7,
                limit: 8,
            },
            sent_policy: SentCopyPolicy::from_exchange_flags(true, true),
        };
        let copies = [personal, shared].map(|m| SentCopy {
            mailbox_id: m.mailbox_id,
            content_sha256: DIGEST,
        });
        (send, live, copies)
    }

    fn evidence(mode: SendMode, copies: &[SentCopy]) -> Evidence<'_> {
        Evidence {
            from: &[SHARED],
            sender: match mode {
                SendAs => &[],
                SendOnBehalf => &[ACTOR],
            },
            content_sha256: &DIGEST,
            copies,
        }
    }

    #[test]
    fn dual_copy_preserves_attribution_and_charges_once() -> Result<(), AuditError> {
        for (mode, name, grant) in [
            (SendAs, "send_as", AS_ID),
            (SendOnBehalf, "send_on_behalf", BEHALF_ID),
        ] {
            let (send, live, [personal, shared]) = fixture(mode);
            let report =
                audit_delegate_send(send, evidence(mode, &[shared, personal]), Some(&live), 10)?;
            assert_eq!(
                report.attribution,
                format!("actor_id=17 mailbox_id=23 mode={name} grant_instance={grant}")
            );
            assert_eq!(report.personal_mailbox_id.get(), 11);
            assert_eq!(report.sent_mailbox_ids, [11, 23]);
            assert_eq!((report.actor_sent_after, report.shared_sent_after), (3, 8));
        }
        Ok(())
    }

    #[test]
    fn full_access_and_other_mode_cannot_rescue_revoked_or_replaced_grants() {
        for mode in [SendAs, SendOnBehalf] {
            let (send, mut live, copies) = fixture(mode);
            let check = |state: Option<&LiveState<'_>>| {
                audit_delegate_send(send, evidence(mode, &copies), state, 10)
            };
            assert_eq!(check(None), Err(MissingSnapshot));
            live.delegation.full_access = true;
            assert!(check(Some(&live)).is_ok());
            for (current, error) in [
                (None, DelegateSendError::MissingGrant),
                (
                    Some("cccccccc-1111-4222-8333-444444444444"),
                    DelegateSendError::ReplacedGrant,
                ),
                (
                    Some("00000000-0000-0000-0000-000000000000"),
                    DelegateSendError::InvalidGrantInstance,
                ),
            ] {
                match mode {
                    SendAs => live.delegation.send_as = current,
                    SendOnBehalf => live.delegation.send_on_behalf = current,
                }
                assert_eq!(check(Some(&live)), Err(Delegation(error)));
            }
            live.delegation.send_as = None;
            live.delegation.send_on_behalf = None;
            assert_eq!(
                check(Some(&live)),
                Err(Delegation(DelegateSendError::MissingGrant))
            );
        }
    }

    #[test]
    fn exact_originators_reject_duplicates_injection_and_mode_confusion() {
        for mode in [SendAs, SendOnBehalf] {
            let (send, live, copies) = fixture(mode);
            let valid = evidence(mode, &copies);
            let check = |input| audit_delegate_send(send, input, Some(&live), 10);
            for from in [
                &[][..],
                &[ACTOR],
                &[SHARED, SHARED],
                &["Team@example.test"],
                &["team@example.test\r\nBcc: x@example.test"],
            ] {
                assert_eq!(check(Evidence { from, ..valid }), Err(FromMismatch));
            }
            let opposite = match mode {
                SendAs => &[ACTOR][..],
                SendOnBehalf => &[],
            };
            for sender in [opposite, &[SHARED], &[ACTOR, ACTOR], &[""]] {
                assert_eq!(check(Evidence { sender, ..valid }), Err(SenderMismatch));
            }
        }
    }

    #[test]
    fn mode_specific_copies_require_the_exact_destinations_and_content() {
        for mode in [SendAs, SendOnBehalf] {
            let (send, mut live, [personal, shared]) = fixture(mode);
            let check = |state: &LiveState<'_>, copies: &[SentCopy]| {
                audit_delegate_send(send, evidence(mode, copies), Some(state), 19)
            };
            let wrong = SentCopy {
                content_sha256: [0; 32],
                ..shared
            };
            for copies in [
                &[][..],
                &[personal],
                &[personal, personal],
                &[personal, wrong],
                &[personal, shared, shared],
            ] {
                assert_eq!(check(&live, copies), Err(CopyMismatch));
            }
            live.sent_policy = SentCopyPolicy {
                send_as: SenderOnly,
                send_on_behalf: SharedMailboxOnly,
            };
            let (required, forbidden) = match mode {
                SendAs => (personal, shared),
                SendOnBehalf => (shared, personal),
            };
            assert!(check(&live, &[required]).is_ok());
            assert_eq!(check(&live, &[forbidden]), Err(CopyMismatch));
            assert_eq!(check(&live, &[personal, shared]), Err(CopyMismatch));
        }
    }

    #[test]
    fn stale_or_foreign_subjects_and_grants_fail_closed() {
        let (send, live, copies) = fixture(SendAs);
        let check = |state: &LiveState<'_>| {
            audit_delegate_send(send, evidence(SendAs, &copies), Some(state), 10)
        };
        let mut bad = live;
        bad.actor_rate.subject.active = false;
        assert_eq!(check(&bad), Err(InvalidScope));
        bad = live;
        bad.personal.tenant_id = 2;
        assert_eq!(check(&bad), Err(InvalidScope));
        bad = live;
        bad.shared_rate.subject.tenant_id = 2;
        assert_eq!(check(&bad), Err(InvalidScope));
        bad = live;
        bad.actor_rate.subject.actor_id = ActorId::new(19).expect("other actor");
        assert_eq!(check(&bad), Err(InvalidScope));
        bad = live;
        bad.shared_rate.subject = live.personal;
        assert_eq!(check(&bad), Err(InvalidScope));
        bad = live;
        bad.delegation.actor_address = "TEAM@example.test";
        assert_eq!(check(&bad), Err(InvalidScope));
        bad = live;
        bad.delegation.mailbox_id = live.personal.mailbox_id;
        assert_eq!(
            check(&bad),
            Err(Delegation(DelegateSendError::ScopeMismatch))
        );
        let oversized = "1".repeat(46);
        let invalid = DelegateSend {
            grant_instance: &oversized,
            ..send
        };
        assert_eq!(
            audit_delegate_send(invalid, evidence(SendAs, &copies), Some(&live), 10),
            Err(Delegation(DelegateSendError::InvalidGrantInstance))
        );
    }

    #[test]
    fn both_rate_windows_must_be_current_and_have_room_for_one_send() {
        let (send, mut live, copies) = fixture(SendOnBehalf);
        let check = |state: &LiveState<'_>, now| {
            audit_delegate_send(send, evidence(SendOnBehalf, &copies), Some(state), now)
        };
        live.shared_rate.start = 11;
        assert_eq!(check(&live, 10), Err(InvalidRateWindow));
        assert!(check(&live, 11).is_ok());
        live.actor_rate.end = 19;
        assert_eq!(check(&live, 19), Err(InvalidRateWindow));
        for n in [0, 3, u64::MAX] {
            let mut actor_full = live;
            actor_full.actor_rate.sent = n;
            actor_full.actor_rate.limit = n;
            assert_eq!(check(&actor_full, 11), Err(ActorRateLimited));
            let mut shared_full = live;
            shared_full.shared_rate.sent = n;
            shared_full.shared_rate.limit = n;
            assert_eq!(check(&shared_full, 11), Err(SharedRateLimited));
        }
    }
}
