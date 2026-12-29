//! In-memory Exchange policy decisions for one mailbox. Keep the evaluator
//! across deliveries for OOF history. Supply trusted directory data, live
//! grants, holds and current usage at each handoff. Reducers own final
//! authorization and all durable effects.
#![forbid(unsafe_code)]

use crate::delegate_send_policy::{
    resolve_effective_sender, DelegateSend, DelegateSendError, EffectiveSender, LiveDelegation,
};
pub use crate::distribution_group::evaluate as evaluate_group;
use crate::distribution_group::{Address, DeliveryPlan};
use crate::mailbox_quota::{Disposition, MailboxQuotas, QuotaError, Store};
use crate::oof_engine::{AutoReply, Incoming, OofEngine, OofSettings, Suppression};
use crate::recoverable_items::{Event, Item, Outcome, Policy, Usage};
use crate::sent_copy_policy::{DelegatedSend, SentCopyError, SentCopyPlan, SentCopyPolicy};
use setjoin_contracts::ids::MailboxId;

pub struct MailboxPolicy<'a> {
    id: MailboxId,
    address: &'a Address,
    oof: OofEngine<'a>,
    pub quotas: MailboxQuotas,
    pub sent_copies: SentCopyPolicy,
}

/// The delegate's personal mailbox comes from the authenticated account.
/// Its ID can differ from the actor ID.
pub struct Submission<'a> {
    pub send: DelegateSend<'a>,
    pub sender_mailbox_id: MailboxId,
    pub sender_quotas: MailboxQuotas,
    pub sender_used_bytes: u64,
    pub shared_used_bytes: u64,
    pub message_bytes: u64,
    pub content_sha256: &'a [u8; 32],
}

pub struct SendPlan<'live, 'content> {
    pub sender: EffectiveSender<'live>,
    pub copies: SentCopyPlan<'content>,
    pub shared_quota: Disposition,
    /// Only present for a separate personal Sent destination.
    pub sender_quota: Option<Disposition>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SendError {
    Delegation(DelegateSendError),
    Copies(SentCopyError),
    Quota(QuotaError),
    Blocked(MailboxId, Disposition),
}

/// Expand a group once with [`evaluate_group`] and reuse its plan for each
/// mailbox. Rejected or moderated branches confer no delivery rights.
pub enum Route<'a> {
    Direct,
    Group(&'a DeliveryPlan),
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeliveryError {
    NotRecipient,
    Quota(QuotaError),
    ReceiveProhibited,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Delivery<'message, 'settings> {
    pub quota: Disposition,
    /// A send prohibition skips OOF entirely and leaves its history intact.
    pub auto_reply: Option<Result<AutoReply<'message, 'settings>, Suppression>>,
}

impl<'a> MailboxPolicy<'a> {
    pub fn new(
        id: MailboxId,
        address: &'a Address,
        quotas: MailboxQuotas,
        settings: OofSettings<'a>,
        max_senders: usize,
    ) -> Self {
        Self {
            id,
            address,
            oof: OofEngine::new(address.as_str(), settings, max_senders),
            quotas,
            sent_copies: SentCopyPolicy::default(),
        }
    }

    pub fn update_oof(&mut self, settings: OofSettings<'a>) {
        self.oof.update_settings(settings);
    }

    /// Recheck the pinned grant before planning any copies. A shared mailbox
    /// send limit applies even when the policy places no Sent row there.
    pub fn evaluate_send<'live, 'content>(
        &self,
        submission: &Submission<'content>,
        live: Option<LiveDelegation<'live>>,
    ) -> Result<SendPlan<'live, 'content>, SendError> {
        let send = submission.send;
        if send.mailbox_id != self.id {
            return Err(SendError::Delegation(DelegateSendError::ScopeMismatch));
        }
        let sender = resolve_effective_sender(send, live).map_err(SendError::Delegation)?;
        let personal = submission.sender_mailbox_id;
        // Distinct mailboxes must remain distinguishable in the send audit.
        if personal != self.id
            && live.is_some_and(|row| row.actor_address.eq_ignore_ascii_case(sender.from()))
        {
            return Err(SendError::Delegation(DelegateSendError::ScopeMismatch));
        }
        let copies = self
            .sent_copies
            .evaluate(
                DelegatedSend {
                    sender_mailbox_id: personal.get(),
                    shared_mailbox_id: self.id.get(),
                    mode: send.mode,
                    grant_active: true,
                },
                submission.content_sha256,
            )
            .map_err(SendError::Copies)?;

        let check = |id: MailboxId, quotas: MailboxQuotas, used, added| {
            let disposition = quotas
                .evaluate(Store::Primary, used, added)
                .map_err(SendError::Quota)?;
            match disposition {
                Disposition::Allow | Disposition::Warn => Ok(disposition),
                Disposition::DenySend | Disposition::DenyAll => {
                    Err(SendError::Blocked(id, disposition))
                }
            }
        };
        let shared_bytes = if copies.mailbox_ids.contains(&self.id.get()) {
            submission.message_bytes
        } else {
            0
        };
        let shared_quota = check(
            self.id,
            self.quotas,
            submission.shared_used_bytes,
            shared_bytes,
        )?;
        let sender_quota = if personal != self.id && copies.mailbox_ids.contains(&personal.get()) {
            Some(check(
                personal,
                submission.sender_quotas,
                submission.sender_used_bytes,
                submission.message_bytes,
            )?)
        } else {
            None
        };
        Ok(SendPlan {
            sender,
            copies,
            shared_quota,
            sender_quota,
        })
    }

    /// Only an admitted delivery can reserve an OOF sender slot.
    pub fn evaluate_delivery<'m>(
        &mut self,
        route: Route<'_>,
        used_bytes: u64,
        message_bytes: u64,
        now: i64,
        message: Incoming<'m>,
    ) -> Result<Delivery<'m, 'a>, DeliveryError> {
        if let Route::Group(plan) = route {
            if !plan.recipients.contains(self.address) {
                return Err(DeliveryError::NotRecipient);
            }
        }
        let quota = self
            .quotas
            .evaluate(Store::Primary, used_bytes, message_bytes)
            .map_err(DeliveryError::Quota)?;
        let auto_reply = match quota {
            Disposition::DenyAll => return Err(DeliveryError::ReceiveProhibited),
            Disposition::DenySend => None,
            Disposition::Allow | Disposition::Warn => Some(self.oof.evaluate(now, message)),
        };
        Ok(Delivery { quota, auto_reply })
    }

    /// Moving a held item consumes no new bytes. Report store pressure
    /// independently so even an accounting overflow cannot veto preservation.
    pub fn evaluate_recovery(
        &self,
        item: Item,
        event: Event,
        policy: Policy,
        now: i64,
        usage: Usage,
    ) -> (Outcome, Result<Disposition, QuotaError>) {
        let quota = usage
            .total_bytes()
            .and_then(|used| self.quotas.evaluate(Store::RecoverableItems, used, 0));
        (item.transition(event, policy, now), quota)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distribution_group::{ExpansionLimits, Group, GroupKind, Member, Rejection, Sender};
    use crate::mailbox_quota::Thresholds;
    use crate::oof_engine::{ExternalAudience, OofState, SenderKind};
    use crate::recoverable_items::{Folder, Hold};
    use crate::sent_copy_policy::SendMode::{self, SendAs, SendOnBehalf};
    use setjoin_contracts::ids::ActorId;
    use std::collections::BTreeMap;

    const TEAM: &str = "team@example.test";
    const ACTOR: &str = "delegate@example.test";
    const GRANT: &str = "aaaaaaaa-1111-4222-8333-444444444444";
    const SETTINGS: OofSettings<'static> = OofSettings {
        state: OofState::Enabled,
        external_audience: ExternalAudience::None,
        internal_body: "Away",
        external_body: "",
    };

    fn mailbox(address: &Address) -> MailboxPolicy<'_> {
        let quotas = MailboxQuotas {
            primary: Thresholds::new(10, 20, 30).unwrap(),
            in_place_archive: Thresholds::new(40, 50, 60).unwrap(),
            recoverable_items: Thresholds::new(70, 80, 90).unwrap(),
        };
        MailboxPolicy::new(MailboxId::new(23).unwrap(), address, quotas, SETTINGS, 1)
    }

    fn submission(
        mailbox: &MailboxPolicy<'_>,
        mode: SendMode,
    ) -> (Submission<'static>, LiveDelegation<'static>) {
        let send = DelegateSend {
            actor_id: ActorId::new(17).unwrap(),
            mailbox_id: mailbox.id,
            mode,
            grant_instance: GRANT,
        };
        let live = LiveDelegation {
            actor_id: send.actor_id,
            mailbox_id: send.mailbox_id,
            actor_address: ACTOR,
            mailbox_address: TEAM,
            send_as: (mode == SendAs).then_some(GRANT),
            send_on_behalf: (mode == SendOnBehalf).then_some(GRANT),
            full_access: true,
        };
        let request = Submission {
            send,
            sender_mailbox_id: MailboxId::new(11).unwrap(),
            sender_quotas: mailbox.quotas,
            sender_used_bytes: 0,
            shared_used_bytes: 5,
            message_bytes: 5,
            content_sha256: &[42; 32],
        };
        (request, live)
    }

    #[test]
    fn full_access_never_substitutes_for_a_live_send_grant() -> Result<(), SendError> {
        let address = Address::new(TEAM).unwrap();
        let mut mailbox = mailbox(&address);
        mailbox.sent_copies = SentCopyPolicy::from_exchange_flags(true, true);
        for mode in [SendAs, SendOnBehalf] {
            let (request, mut live) = submission(&mailbox, mode);
            let plan = mailbox.evaluate_send(&request, Some(live))?;
            assert_eq!(plan.sender.from(), TEAM);
            assert_eq!(
                plan.sender.sender(),
                (mode == SendOnBehalf).then_some(ACTOR)
            );
            assert_eq!(plan.copies.mailbox_ids, [11, 23]);
            assert!(std::ptr::eq(
                plan.copies.content_sha256,
                request.content_sha256
            ));
            assert_eq!(plan.shared_quota, Disposition::Warn);
            assert_eq!(plan.sender_quota, Some(Disposition::Allow));

            live.send_as = None;
            live.send_on_behalf = None;
            assert_eq!(
                mailbox.evaluate_send(&request, Some(live)).err(),
                Some(SendError::Delegation(DelegateSendError::MissingGrant))
            );
        }
        Ok(())
    }

    #[test]
    fn distinct_mailboxes_cannot_share_a_delegated_sender_address() {
        let address = Address::new(TEAM).unwrap();
        let mailbox = mailbox(&address);
        for mode in [SendAs, SendOnBehalf] {
            let (request, mut live) = submission(&mailbox, mode);
            for actor_address in [TEAM, "TEAM@example.test"] {
                live.actor_address = actor_address;
                assert_eq!(
                    mailbox.evaluate_send(&request, Some(live)).err(),
                    Some(SendError::Delegation(DelegateSendError::ScopeMismatch))
                );
            }
        }
    }

    #[test]
    fn quotas_follow_distinct_sent_destinations_and_fail_closed() -> Result<(), SendError> {
        let address = Address::new(TEAM).unwrap();
        let mut mailbox = mailbox(&address);
        let (mut request, live) = submission(&mailbox, SendAs);
        let plan = mailbox.evaluate_send(&request, Some(live))?;
        assert_eq!(plan.copies.mailbox_ids, [11]);
        assert_eq!(plan.shared_quota, Disposition::Allow);
        assert_eq!(plan.sender_quota, Some(Disposition::Allow));
        mailbox.sent_copies = SentCopyPolicy::from_exchange_flags(true, true);
        request.sender_used_bytes = 15;
        assert_eq!(
            mailbox.evaluate_send(&request, Some(live)).err(),
            Some(SendError::Blocked(
                request.sender_mailbox_id,
                Disposition::DenySend
            ))
        );
        request.sender_used_bytes = u64::MAX;
        assert_eq!(
            mailbox.evaluate_send(&request, Some(live)).err(),
            Some(SendError::Quota(QuotaError::UsageOverflow))
        );

        request.sender_mailbox_id = mailbox.id;
        request.shared_used_bytes = 10;
        let plan = mailbox.evaluate_send(&request, Some(live))?;
        assert_eq!(plan.copies.mailbox_ids, [23]);
        assert_eq!(plan.sender_quota, None);
        assert_eq!(plan.shared_quota, Disposition::Warn);

        let (mut request, live) = submission(&mailbox, SendAs);
        mailbox.sent_copies = SentCopyPolicy::from_exchange_flags(false, true);
        request.shared_used_bytes = 19;
        let plan = mailbox.evaluate_send(&request, Some(live))?;
        assert_eq!(plan.copies.mailbox_ids, [11]);
        request.shared_used_bytes = 20;
        assert_eq!(
            mailbox.evaluate_send(&request, Some(live)).err(),
            Some(SendError::Blocked(mailbox.id, Disposition::DenySend))
        );
        Ok(())
    }

    #[test]
    fn active_holds_block_purge_and_expiry_even_at_capacity() {
        let address = Address::new(TEAM).unwrap();
        let mailbox = mailbox(&address);
        let item = Item::soft_delete(10);
        let usage = Usage {
            deletions: 50,
            versions: 40,
            ..Usage::default()
        };
        for event in [Event::Purge, Event::Sweep] {
            for (hold, folder) in [
                (Hold::Litigation, Folder::Purges),
                (Hold::Discovery, Folder::DiscoveryHolds),
            ] {
                let mut policy = Policy {
                    single_item_recovery: false,
                    retention_seconds: 5,
                    hold,
                };
                let held = Item { folder, ..item };
                assert_eq!(
                    mailbox.evaluate_recovery(item, event, policy, 15, usage),
                    (Outcome::Retain(held), Ok(Disposition::DenyAll))
                );
                policy.hold = Hold::None;
                assert_eq!(
                    mailbox.evaluate_recovery(held, event, policy, 16, usage).0,
                    Outcome::PermanentlyDelete
                );
            }
        }
    }

    fn incoming<'a>(headers: &'a [(&'a str, &'a str)]) -> Incoming<'a> {
        Incoming {
            reverse_path: ACTOR,
            sender_kind: SenderKind::Internal,
            headers,
        }
    }

    fn expand(root: &Address, member: &Address, sender: Sender<'_>) -> DeliveryPlan {
        let group = Group {
            kind: GroupKind::Distribution,
            policy: Default::default(),
            members: vec![Member::Mailbox(member.clone())],
        };
        evaluate_group(
            &BTreeMap::from([(root.clone(), group)]),
            root,
            sender,
            ExpansionLimits::default(),
        )
        .unwrap()
    }

    #[test]
    fn delegated_group_message_replies_once_and_survives_a_held_purge() {
        let team = Address::new(TEAM).unwrap();
        let mut origin = mailbox(&team);
        origin.sent_copies = SentCopyPolicy::from_exchange_flags(true, true);
        let (request, live) = submission(&origin, SendAs);
        let sent = origin.evaluate_send(&request, Some(live)).unwrap();
        assert_eq!(sent.copies.mailbox_ids, [11, 23]);

        let root = Address::new("staff@example.test").unwrap();
        let member = Address::new("member@example.test").unwrap();
        let recipients = expand(
            &root,
            &member,
            Sender {
                authenticated: true,
                identity: Some(&team),
            },
        );
        let mut recipient = MailboxPolicy::new(
            MailboxId::new(37).unwrap(),
            &member,
            origin.quotas,
            SETTINGS,
            1,
        );
        let delivery = recipient
            .evaluate_delivery(
                Route::Group(&recipients),
                0,
                request.message_bytes,
                1,
                Incoming {
                    reverse_path: sent.sender.from(),
                    ..incoming(&[])
                },
            )
            .unwrap();
        assert_eq!(
            delivery.auto_reply,
            Some(Ok(AutoReply {
                to: team.as_str(),
                body: "Away"
            }))
        );
        let returned = origin
            .evaluate_delivery(
                Route::Direct,
                0,
                1,
                2,
                Incoming {
                    reverse_path: AutoReply::REVERSE_PATH,
                    ..incoming(&[AutoReply::AUTO_SUBMITTED])
                },
            )
            .unwrap();
        assert_eq!(
            returned.auto_reply,
            Some(Err(Suppression::InvalidReversePath))
        );

        let policy = Policy {
            single_item_recovery: false,
            retention_seconds: 0,
            hold: Hold::Discovery,
        };
        let usage = Usage {
            deletions: request.message_bytes,
            ..Usage::default()
        };
        assert_eq!(
            recipient.evaluate_recovery(Item::soft_delete(3), Event::Purge, policy, 4, usage),
            (
                Outcome::Retain(Item {
                    folder: Folder::DiscoveryHolds,
                    deleted_at: 3
                }),
                Ok(Disposition::Allow)
            )
        );
    }

    #[test]
    fn group_admission_and_quota_precede_oof_loop_protection() -> Result<(), DeliveryError> {
        let address = Address::new(TEAM).unwrap();
        let mut mailbox = mailbox(&address);
        let root = Address::new("staff@example.test").unwrap();
        let sender = |authenticated| Sender {
            authenticated,
            identity: None,
        };
        let rejected = expand(&root, &address, sender(false));
        assert_eq!(
            rejected.rejected.get(&root),
            Some(&Rejection::AuthenticationRequired)
        );
        assert_eq!(
            mailbox.evaluate_delivery(Route::Group(&rejected), 0, 1, 0, incoming(&[])),
            Err(DeliveryError::NotRecipient)
        );
        let admitted = expand(&root, &address, sender(true));
        let route = || Route::Group(&admitted);
        assert_eq!(
            mailbox.evaluate_delivery(route(), 29, 1, 0, incoming(&[])),
            Err(DeliveryError::ReceiveProhibited)
        );
        assert_eq!(
            mailbox
                .evaluate_delivery(route(), 19, 1, 0, incoming(&[]))?
                .auto_reply,
            None
        );
        let automatic = [AutoReply::AUTO_SUBMITTED];
        assert_eq!(
            mailbox
                .evaluate_delivery(route(), 0, 1, 0, incoming(&automatic))?
                .auto_reply,
            Some(Err(Suppression::AutoSubmitted))
        );
        assert_eq!(
            mailbox
                .evaluate_delivery(route(), 0, 1, 1, incoming(&[]))?
                .auto_reply,
            Some(Ok(AutoReply {
                to: ACTOR,
                body: "Away"
            }))
        );
        mailbox.update_oof(OofSettings {
            internal_body: "Still away",
            ..SETTINGS
        });
        assert_eq!(
            mailbox
                .evaluate_delivery(Route::Direct, 0, 1, 2, incoming(&[]))?
                .auto_reply,
            Some(Err(Suppression::AlreadyReplied))
        );
        Ok(())
    }
}
