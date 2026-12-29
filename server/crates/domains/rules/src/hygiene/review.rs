//! Human review for SR4. Keep the offer server-side until the user's decision.
//! All evidence must come from the same complete, authorized snapshot. This
//! module supplies neither identity proofs nor persistence or network effects.
#![forbid(unsafe_code)]

use super::{
    low_engagement, predicate, probe, recent, triage, Delivery, Dismissals, ManualEvent,
    Organization, Probes, Replay, RuleReplayInput, Subject, MAX_ROWS, NOISE_WINDOW,
};
use setjoin_contracts::ids::{ActorId, MailboxId, MessageId};
use std::time::SystemTime;

/// Server-issued revision covering history, protections and dismissals.
/// Recheck the authenticated primary owner and revision on confirmation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub mailbox: MailboxId,
    pub revision: u64,
    pub as_of: SystemTime,
}

#[derive(Clone, Copy)]
pub struct ScopedReplay<'a> {
    pub snapshot: Snapshot,
    pub report: Replay<'a>,
}

/// Caller attests verified RFC 8058 headers for this exact delivery. Never
/// accept a client URL. The executor must recheck the message and target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedOneClick {
    pub snapshot: Snapshot,
    pub message_id: MessageId,
    pub received_at: SystemTime,
}

/// An immutable offer can be consumed once. Only cleanup offers can bundle
/// or unsubscribe. A rule always carries the exact successful replay input.
pub struct Offer<'a> {
    snapshot: Snapshot,
    subject: Subject<'a>,
    rule: Option<RuleReplayInput>,
    cleanup: bool,
    one_click: Option<VerifiedOneClick>,
}

impl Snapshot {
    fn admits(self, dismissals: &Dismissals<'_>) -> bool {
        self.tenant_id > 0
            && self.revision > 0
            && dismissals.len() <= MAX_ROWS
            && dismissals
                .iter()
                .all(|(mailbox, _)| *mailbox == self.mailbox)
    }

    /// Rebuild the ordered probes from the displayed filing history. A safe
    /// prefix cannot excuse a later report from another snapshot.
    pub fn triage_offer<'a>(
        self,
        trigger: ManualEvent<'a>,
        history: &[ManualEvent<'_>],
        dismissals: &Dismissals<'_>,
        reports: &[ScopedReplay<'_>],
    ) -> Option<Offer<'a>> {
        if !self.admits(dismissals)
            || trigger.message.mailbox != self.mailbox
            || !(1..=3).contains(&reports.len())
            || reports.iter().any(|entry| entry.snapshot != self)
        {
            return None;
        }
        let probes = triage(self.as_of, trigger, history, dismissals)?;
        let reports = reports.iter().map(|entry| entry.report).collect::<Vec<_>>();
        let rule = probes.suggestion(&reports)?;
        let selected = predicate(rule)?;
        let subject = trigger
            .message
            .subjects()
            .find(|s| s.predicate() == selected)?;
        Some(Offer {
            snapshot: self,
            subject,
            rule: Some(rule.clone()),
            cleanup: false,
            one_click: None,
        })
    }

    /// Recheck the selected group against all deliveries, including ordinary
    /// mail. Bundle and opt-out remain available without an archive preview.
    pub fn cleanup_offer<'a>(
        self,
        subject: Subject<'a>,
        deliveries: &[Delivery<'_>],
        dismissals: &Dismissals<'_>,
        archive: Option<ScopedReplay<'_>>,
        one_click: Option<VerifiedOneClick>,
    ) -> Option<Offer<'a>> {
        if !self.admits(dismissals)
            || !subject.valid()
            || !low_engagement(self.mailbox, self.as_of, deliveries, dismissals).contains(&subject)
        {
            return None;
        }
        if let Some(proof) = one_click {
            if proof.snapshot != self
                || !recent(self.as_of, proof.received_at, NOISE_WINDOW)
                || !deliveries.iter().any(|row| {
                    row.message.key() == (proof.message_id, proof.received_at)
                        && match subject {
                            Subject::ListId(id) => row.message.list_id == Some(id),
                            Subject::FromAddr(addr) => row.bulk && row.message.from_addr == addr,
                            Subject::SenderDomain(_) => false,
                        }
                })
            {
                return None;
            }
        }
        let rule = if let Some(entry) = archive {
            if entry.snapshot != self {
                return None;
            }
            let probes = Probes {
                mailbox: self.mailbox,
                as_of: self.as_of,
                inputs: vec![archive_probe(subject)?],
                dismissed_senders: super::dismissed_senders(self.mailbox, dismissals),
            };
            Some(probes.suggestion(&[entry.report])?.clone())
        } else {
            None
        };
        Some(Offer {
            snapshot: self,
            subject,
            rule,
            cleanup: true,
            one_click,
        })
    }
}

/// Preview a single exact cleanup predicate. No widening to a sender domain.
pub fn archive_probe(subject: Subject<'_>) -> Option<RuleReplayInput> {
    if !subject.valid() || matches!(subject, Subject::SenderDomain(_)) {
        return None;
    }
    probe(subject, Organization::Archive.action()?)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Decline,
    CreateRule,
    Bundle,
    Unsubscribe,
    DontSuggestAgain,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    CreateRule(RuleReplayInput),
    Bundle,
    Unsubscribe(VerifiedOneClick),
    DontSuggestAgain,
}

#[derive(Debug, PartialEq)]
pub struct Plan<'a> {
    pub snapshot: Snapshot,
    pub subject: Subject<'a>,
    pub action: Action,
}

impl<'a> Offer<'a> {
    pub fn subject(&self) -> Subject<'a> {
        self.subject
    }

    pub fn rule(&self) -> Option<&RuleReplayInput> {
        self.rule.as_ref()
    }

    pub fn one_click(&self) -> Option<VerifiedOneClick> {
        self.one_click
    }

    /// The authenticated decision selects an offered action only. It cannot
    /// replace a predicate, destination, delivery or dismissal key.
    pub fn confirm(self, current: Snapshot, decision: Decision) -> Option<Plan<'a>> {
        if current != self.snapshot {
            return None;
        }
        let action = match decision {
            Decision::Decline => return None,
            Decision::CreateRule => Action::CreateRule(self.rule?),
            Decision::Bundle if self.cleanup => Action::Bundle,
            Decision::Bundle => return None,
            Decision::Unsubscribe => Action::Unsubscribe(self.one_click?),
            Decision::DontSuggestAgain => Action::DontSuggestAgain,
        };
        Some(Plan {
            snapshot: current,
            subject: self.subject,
            action,
        })
    }
}
