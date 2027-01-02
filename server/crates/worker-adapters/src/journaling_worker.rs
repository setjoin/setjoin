//! EX13-19. Process a rule-selected copy under one exclusive queue claim.
//! Rebuild from the immutable transport snapshot, including its original clock.
//! A retry must reproduce the pinned bytes before it can use a receipt or send.

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_compliance::{
    journal_delivery_policy::{
        plan_replay, DeadLetter, DeadLetterRecord, DeliveryReceipt as PolicyReceipt, Denial,
        FailureCode, FailurePlan, JournalDeliveryPolicy, JournalFailureMode, ReplayPlan,
    },
    journal_rule::JournalCopy,
    journal_wrap_envelope::{
        Expansion, JournalEnvelope, JournalError, Recipient, MAX_ORIGINAL_BYTES, MAX_RECIPIENTS,
    },
    journal_wrap_policy::{self as wrap, Attachment, Message, Policy, Report},
};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::future::Future;

/// Verified queue selection. The digest comes from the transport manifest,
/// independently of the supplied P2 bytes.
#[derive(Clone, Copy)]
pub struct Selection<'a> {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub copy: JournalCopy<'a>,
    pub original_sha256: [u8; 32],
}

/// Verified tenant settings. Absence of the entire policy rejects the operation.
#[derive(Clone, Copy)]
pub struct Settings<'a> {
    pub delivery: JournalDeliveryPolicy,
    pub routes: Policy<'a>,
}

impl<'a> Settings<'a> {
    /// Defaults to DeadLetterWithAlert. Set delivery.mode for a stricter tenant.
    pub fn new(tenant_id: i64, rule_id: i64, routes: Policy<'a>) -> Self {
        Self {
            delivery: JournalDeliveryPolicy {
                tenant_id,
                rule_id,
                journal_mailbox_id: routes.journal.mailbox_id,
                mode: JournalFailureMode::default(),
            },
            routes,
        }
    }
}

/// One final delivery in transport order. Blind list members retain Bcc.
#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    pub recipient: Recipient<'a>,
    pub expanded_from: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct TransportMessage<'a> {
    pub tenant_id: i64,
    pub transport_id: &'a str,
    pub mail_from: &'a str,
    pub internet_message_id: &'a str,
    pub deliveries: &'a [Delivery<'a>],
    pub on_behalf_of: Option<&'a str>,
    pub timestamp_unix: i64,
    pub already_journaled: bool,
    pub original: &'a [u8],
    pub attachments: &'a [Attachment<'a>],
}

#[derive(Debug, Eq, PartialEq)]
pub enum Rejection {
    MissingPolicy,
    SelectionMismatch,
    OriginalMismatch,
    Wrap(wrap::Denial),
    Policy(Denial),
    Unconfirmed,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    Delivered,
    AlreadyDelivered,
    DeadLettered,
    NotDue,
    Quarantined,
}

/// Only definite failures may enter the failure policy.
pub enum DeliveryError {
    Failed(FailureCode),
    Unconfirmed,
}

/// Durable key for one transport delivery. Distinct transports can produce
/// byte-identical reports, including the same Internet Message-ID.
#[derive(Clone, Eq, PartialEq)]
pub struct DeliveryReceipt {
    pub tenant_id: i64,
    pub journal_mailbox_id: i64,
    pub transport_id: String,
    pub report_sha256: [u8; 32],
}

impl DeliveryReceipt {
    /// Bind the transport before the policy checks the tenant, mailbox and digest.
    pub fn for_transport(&self, transport_id: &str) -> Option<PolicyReceipt> {
        (!transport_id.trim().is_empty() && self.transport_id == transport_id).then_some(
            PolicyReceipt {
                tenant_id: self.tenant_id,
                journal_mailbox_id: self.journal_mailbox_id,
                report_sha256: self.report_sha256,
            },
        )
    }
}

#[derive(Default)]
pub struct History {
    pub latest: Option<DeadLetterRecord>,
    pub receipt: Option<DeliveryReceipt>,
}

/// Hold the same claim through settlement. Any lost lease, unreadable state or
/// uncertain commit must return an error. Never log a report or a record.
pub trait JournalClaim {
    fn now_unix(&self) -> u64;

    /// Look up the latest record by tenant and selected copy independently
    /// of the candidate digest. Look up the receipt by all four key fields.
    fn history(
        &mut self,
        selection: Selection<'_>,
        key: &DeliveryReceipt,
    ) -> impl Future<Output = Result<History, Rejection>> + Send;

    /// Commit delivery to report.journal and the matching receipt atomically.
    /// Deduplicate on the receipt key across claims. Preserve already_journaled.
    fn deliver_once(
        &mut self,
        selection: Selection<'_>,
        report: &Report<'_>,
        key: DeliveryReceipt,
    ) -> impl Future<Output = Result<(), DeliveryError>> + Send;

    /// Pin the report, append the immutable record and enqueue only the
    /// redacted JournalAlert for operators in a single durable transaction.
    fn persist_and_alert(
        &mut self,
        selection: Selection<'_>,
        report: &Report<'_>,
        letter: DeadLetter,
    ) -> impl Future<Output = Result<(), Rejection>> + Send;
}

/// Use live principals and the full directory snapshot on every attempt.
/// A rejection must block primary delivery and preserve any existing record.
pub async fn process(
    claim: &mut impl JournalClaim,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    selection: Selection<'_>,
    settings: Option<Settings<'_>>,
    message: TransportMessage<'_>,
) -> Result<Outcome, Rejection> {
    let prepared = prepare(selection, settings, message, |routes, input| {
        wrap::evaluate(user, admin, routes, input)
    })?;
    prepared.dispatch(claim).await
}

struct Prepared<'a> {
    selection: Selection<'a>,
    policy: JournalDeliveryPolicy,
    report: Report<'a>,
}

fn envelope_error(error: JournalError) -> Rejection {
    Rejection::Wrap(wrap::Denial::Envelope(error))
}

fn envelope(message: TransportMessage<'_>) -> Result<JournalEnvelope<'_>, Rejection> {
    let count = message.deliveries.len();
    if !(1..=MAX_RECIPIENTS).contains(&count) {
        return Err(envelope_error(JournalError::RecipientCount));
    }
    let mut recipients = Vec::with_capacity(count);
    let mut expanded = Vec::new();
    for delivery in message.deliveries {
        recipients.push(delivery.recipient);
        if let Some(list) = delivery.expanded_from {
            if expanded.len() >= MAX_RECIPIENTS - count {
                return Err(envelope_error(JournalError::RecipientCount));
            }
            let (Recipient::To(member) | Recipient::Cc(member) | Recipient::Bcc(member)) =
                delivery.recipient;
            expanded.push(Expansion { list, member });
        }
    }
    Ok(JournalEnvelope {
        sender: message.mail_from,
        message_id: message.internet_message_id,
        recipients,
        expanded,
        on_behalf_of: message.on_behalf_of,
        timestamp_unix: u64::try_from(message.timestamp_unix)
            .map_err(|_| envelope_error(JournalError::InvalidField))?,
    })
}

fn prepare<'a>(
    selection: Selection<'a>,
    settings: Option<Settings<'a>>,
    message: TransportMessage<'_>,
    evaluate: impl FnOnce(Policy<'a>, Message<'_>) -> Result<Report<'a>, wrap::Denial>,
) -> Result<Prepared<'a>, Rejection> {
    let Settings {
        delivery: policy,
        routes,
    } = settings.ok_or(Rejection::MissingPolicy)?;
    let tenant = selection.tenant_id;
    if tenant <= 0
        || tenant != policy.tenant_id
        || tenant != message.tenant_id
        || tenant != routes.journal.tenant_id
        || tenant != routes.alternate_ndr.tenant_id
    {
        return Err(Rejection::Policy(Denial::TenantMismatch));
    }
    if selection.rule_id <= 0 || selection.rule_id != policy.rule_id {
        return Err(Rejection::Policy(Denial::InvalidRule));
    }
    if selection.copy.message_id.trim().is_empty()
        || selection.copy.message_id != message.transport_id
        || selection.copy.journal_mailbox_id != policy.journal_mailbox_id
        || selection.copy.journal_mailbox_id != routes.journal.mailbox_id
    {
        return Err(Rejection::SelectionMismatch);
    }
    if !(1..=MAX_ORIGINAL_BYTES).contains(&message.original.len()) {
        return Err(envelope_error(JournalError::MessageSize));
    }
    let envelope = envelope(message)?;
    if CtOutput::<Sha256>::new(selection.original_sha256.into())
        != CtOutput::new(Sha256::digest(message.original))
    {
        return Err(Rejection::OriginalMismatch);
    }
    let report = evaluate(
        routes,
        Message {
            tenant_id: tenant,
            already_journaled: message.already_journaled,
            envelope: &envelope,
            original: message.original,
            attachments: message.attachments,
        },
    )
    .map_err(Rejection::Wrap)?;
    Ok(Prepared {
        selection,
        policy,
        report,
    })
}

impl Prepared<'_> {
    async fn dispatch(self, claim: &mut impl JournalClaim) -> Result<Outcome, Rejection> {
        let key = DeliveryReceipt {
            tenant_id: self.policy.tenant_id,
            journal_mailbox_id: self.policy.journal_mailbox_id,
            transport_id: self.selection.copy.message_id.to_owned(),
            report_sha256: Sha256::digest(&self.report.bytes).into(),
        };
        let History { latest, receipt } = claim.history(self.selection, &key).await?;
        let receipt = receipt.and_then(|saved| saved.for_transport(&key.transport_id));
        let retry = if let Some(record) = &latest {
            if record.rule_id() != self.policy.rule_id {
                return Err(Rejection::Policy(Denial::InvalidRule));
            }
            match plan_replay(
                record,
                key.tenant_id,
                &self.report,
                receipt,
                claim.now_unix(),
            )
            .map_err(Rejection::Policy)?
            {
                ReplayPlan::AlreadyDelivered => return Ok(Outcome::AlreadyDelivered),
                // A stricter live policy cannot acknowledge an earlier failure
                // or consume its retry budget. Keep the pinned record intact.
                _ if self.policy.mode == JournalFailureMode::FailClosedReject => {
                    return Err(Rejection::Policy(Denial::DeliveryFailed(
                        record.failure_code(),
                    )));
                }
                ReplayPlan::AlreadyQuarantined => return Ok(Outcome::Quarantined),
                ReplayPlan::NotDue => return Ok(Outcome::NotDue),
                ReplayPlan::Quarantine(letter) => return self.persist(claim, letter).await,
                ReplayPlan::Replay(attempt) => Some(attempt),
            }
        } else {
            if receipt.is_some_and(|saved| {
                saved.tenant_id == key.tenant_id
                    && saved.journal_mailbox_id == key.journal_mailbox_id
                    && CtOutput::<Sha256>::new(saved.report_sha256.into())
                        == CtOutput::new(key.report_sha256.into())
            }) {
                return Ok(Outcome::AlreadyDelivered);
            }
            None
        };

        let code = match claim.deliver_once(self.selection, &self.report, key).await {
            Ok(()) => return Ok(Outcome::Delivered),
            Err(DeliveryError::Unconfirmed) => return Err(Rejection::Unconfirmed),
            Err(DeliveryError::Failed(code)) => code,
        };
        let now = claim.now_unix();
        let letter = match retry {
            Some(attempt) => attempt.failed(code, now),
            None => match self.policy.plan_failure(Some(&self.report), code, now) {
                FailurePlan::RejectPrimary(reason) => return Err(Rejection::Policy(reason)),
                FailurePlan::PersistAndAlert(letter) => letter,
            },
        };
        self.persist(claim, letter).await
    }

    async fn persist(
        &self,
        claim: &mut impl JournalClaim,
        letter: DeadLetter,
    ) -> Result<Outcome, Rejection> {
        let quarantined = letter.record.next_retry_after_unix().is_none();
        claim
            .persist_and_alert(self.selection, &self.report, letter)
            .await?;
        Ok(if quarantined {
            Outcome::Quarantined
        } else {
            Outcome::DeadLettered
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_compliance::{
        journal_delivery_policy::{Severity, MAX_RETENTION_SECONDS},
        journal_wrap_envelope::{build_journal_envelope, parse_journal_envelope},
        journal_wrap_policy::Mailbox,
    };

    const RAW: &[u8] = b"From: author@example.test\r\nSubject: private\r\n\r\nbinary\xff";
    const BLIND: Delivery<'static> = Delivery {
        recipient: Recipient::Bcc("Blind@example.test"),
        expanded_from: Some("Team"),
    };
    const DIRECT: Delivery<'static> = Delivery {
        recipient: Recipient::To("to@example.test"),
        expanded_from: None,
    };
    const MESSAGE: TransportMessage<'static> = TransportMessage {
        tenant_id: 7,
        transport_id: "transport-42",
        mail_from: "bounce@example.test",
        internet_message_id: "<msg@example.test>",
        deliveries: &[
            DIRECT,
            Delivery {
                recipient: Recipient::Cc("copy@example.test"),
                expanded_from: Some("Team"),
            },
            BLIND,
            BLIND,
        ],
        on_behalf_of: Some("delegate@example.test"),
        timestamp_unix: 0,
        already_journaled: false,
        original: RAW,
        attachments: &[],
    };

    fn selection() -> Selection<'static> {
        Selection {
            tenant_id: 7,
            rule_id: 31,
            copy: JournalCopy {
                message_id: "transport-42",
                journal_mailbox_id: 11,
            },
            original_sha256: Sha256::digest(RAW).into(),
        }
    }

    fn settings() -> Settings<'static> {
        Settings::new(
            7,
            31,
            Policy {
                journal: Mailbox {
                    tenant_id: 7,
                    mailbox_id: 11,
                    address: "archive@example.test",
                },
                alternate_ndr: Mailbox {
                    tenant_id: 7,
                    mailbox_id: 12,
                    address: "failures@example.test",
                },
                alternate_journaled: Some(false),
            },
        )
    }

    // Live principals require the database. Use the canonical writer with
    // fixture routes and exercise the real failure and replay policies.
    fn fixture_wrap<'a>(
        routes: Policy<'a>,
        input: Message<'_>,
    ) -> Result<Report<'a>, wrap::Denial> {
        Ok(Report {
            journal: routes.journal,
            alternate_ndr: routes.alternate_ndr,
            already_journaled: true,
            bytes: build_journal_envelope(input.envelope, input.original, input.already_journaled)
                .map_err(wrap::Denial::Envelope)?,
        })
    }

    fn prepared() -> Result<Prepared<'static>, Rejection> {
        prepared_for(MESSAGE.transport_id)
    }

    fn prepared_for(transport_id: &'static str) -> Result<Prepared<'static>, Rejection> {
        let mut selected = selection();
        selected.copy.message_id = transport_id;
        let message = TransportMessage {
            transport_id,
            ..MESSAGE
        };
        prepare(selected, Some(settings()), message, fixture_wrap)
    }

    #[derive(Default)]
    struct Claim {
        now: u64,
        calls: usize,
        fail_next: Option<DeliveryError>,
        refuse_commit: bool,
        pinned: Vec<u8>,
        letters: Vec<DeadLetter>,
        receipts: Vec<DeliveryReceipt>,
    }

    impl JournalClaim for Claim {
        fn now_unix(&self) -> u64 {
            self.now
        }

        async fn history(
            &mut self,
            selection: Selection<'_>,
            key: &DeliveryReceipt,
        ) -> Result<History, Rejection> {
            assert_eq!(key.transport_id, selection.copy.message_id);
            Ok(History {
                latest: self.letters.last().map(|letter| letter.record.clone()),
                // Also exercise the worker's handling of an unrelated receipt.
                receipt: self
                    .receipts
                    .iter()
                    .find(|saved| *saved == key)
                    .or_else(|| self.receipts.last())
                    .cloned(),
            })
        }

        async fn deliver_once(
            &mut self,
            selection: Selection<'_>,
            report: &Report<'_>,
            key: DeliveryReceipt,
        ) -> Result<(), DeliveryError> {
            self.calls += 1;
            assert!(report.already_journaled);
            assert_eq!(key.tenant_id, report.journal.tenant_id);
            assert_eq!(key.journal_mailbox_id, report.journal.mailbox_id);
            assert_eq!(key.transport_id, selection.copy.message_id);
            assert_eq!(
                key.report_sha256,
                <[u8; 32]>::from(Sha256::digest(&report.bytes))
            );
            if let Some(error) = self.fail_next.take() {
                return Err(error);
            }
            self.receipts.push(key);
            Ok(())
        }

        async fn persist_and_alert(
            &mut self,
            _: Selection<'_>,
            report: &Report<'_>,
            letter: DeadLetter,
        ) -> Result<(), Rejection> {
            if self.refuse_commit {
                return Err(Rejection::Unconfirmed);
            }
            self.pinned.clone_from(&report.bytes);
            self.letters.push(letter);
            Ok(())
        }
    }

    #[test]
    fn blind_members_and_duplicates_stay_in_the_confidential_part() -> Result<(), Rejection> {
        let report = prepared()?.report;
        let (parsed, raw) = parse_journal_envelope(&report.bytes).map_err(envelope_error)?;
        assert_eq!(raw, RAW);
        assert_eq!(parsed.sender, "bounce@example.test");
        assert_eq!(parsed.message_id, MESSAGE.internet_message_id);
        assert_eq!(parsed.on_behalf_of, MESSAGE.on_behalf_of);
        assert!(parsed
            .recipients
            .iter()
            .copied()
            .eq(MESSAGE.deliveries.iter().map(|d| d.recipient)));
        assert!(
            parsed.expanded
                == [
                    Expansion {
                        list: "Team",
                        member: "copy@example.test"
                    },
                    Expansion {
                        list: "Team",
                        member: "Blind@example.test"
                    },
                    Expansion {
                        list: "Team",
                        member: "Blind@example.test"
                    },
                ]
        );
        let headers = report
            .bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .and_then(|end| report.bytes.get(..end))
            .and_then(|head| std::str::from_utf8(head).ok())
            .ok_or(envelope_error(JournalError::InvalidHeaders))?;
        assert!(headers.contains("\r\nX-MS-Journal-Report:\r\n"));
        assert!(headers.contains("Subject: Journal Report\r\n"));
        assert!(!headers.contains("Bcc") && !headers.contains("example.test"));
        Ok(())
    }

    #[tokio::test]
    async fn terminal_failure_emits_one_redacted_critical_alert() -> Result<(), Rejection> {
        let mut claim = Claim {
            fail_next: Some(DeliveryError::Failed(FailureCode::Terminal)),
            ..Claim::default()
        };
        for _ in 0..2 {
            assert_eq!(
                prepared()?.dispatch(&mut claim).await?,
                Outcome::Quarantined
            );
        }
        assert_eq!(claim.calls, 1);
        assert_eq!(claim.letters.len(), 1);
        let alert = claim.letters.first().ok_or(Rejection::Unconfirmed)?.alert;
        assert_eq!(alert.severity, Severity::Critical);
        assert_eq!(alert.failure_code, FailureCode::Terminal);
        let emitted = serde_json::to_value(alert).map_err(|_| Rejection::Unconfirmed)?;
        assert_eq!(
            emitted,
            serde_json::json!({
                "incident_id": alert.incident_id,
                "severity": "Critical",
                "failure_code": "Terminal",
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_a_scoped_receipt_suppresses_delivery() -> Result<(), Rejection> {
        let mut claim = Claim::default();
        assert_eq!(prepared()?.dispatch(&mut claim).await?, Outcome::Delivered);
        assert_eq!(
            prepared()?.dispatch(&mut claim).await?,
            Outcome::AlreadyDelivered
        );
        let key = claim.receipts.pop().ok_or(Rejection::Unconfirmed)?;
        for other in [
            DeliveryReceipt {
                tenant_id: 8,
                ..key.clone()
            },
            DeliveryReceipt {
                journal_mailbox_id: 12,
                ..key.clone()
            },
            DeliveryReceipt {
                report_sha256: [0; 32],
                ..key
            },
        ] {
            claim.receipts = vec![other];
            assert_eq!(prepared()?.dispatch(&mut claim).await?, Outcome::Delivered);
        }
        assert_eq!(claim.calls, 4);
        Ok(())
    }

    #[tokio::test]
    async fn identical_reports_are_delivered_once_per_transport() -> Result<(), Rejection> {
        let mut claim = Claim::default();
        for expected in [Outcome::Delivered, Outcome::AlreadyDelivered] {
            for id in [MESSAGE.transport_id, "transport-43"] {
                assert_eq!(prepared_for(id)?.dispatch(&mut claim).await?, expected);
            }
        }
        let [first, second] = claim.receipts.as_slice() else {
            return Err(Rejection::Unconfirmed);
        };
        assert_eq!(first.transport_id, MESSAGE.transport_id);
        assert_eq!(second.transport_id, "transport-43");
        assert_eq!(first.report_sha256, second.report_sha256);
        assert!(first != second);
        assert_eq!(claim.calls, 2);
        Ok(())
    }

    #[tokio::test]
    async fn receipt_for_another_transport_cannot_suppress_replay() -> Result<(), Rejection> {
        let mut claim = Claim::default();
        assert_eq!(prepared()?.dispatch(&mut claim).await?, Outcome::Delivered);
        claim.fail_next = Some(DeliveryError::Failed(FailureCode::Transient));
        let retry = || prepared_for("transport-43");
        assert_eq!(retry()?.dispatch(&mut claim).await?, Outcome::DeadLettered);
        assert_eq!(retry()?.dispatch(&mut claim).await?, Outcome::NotDue);
        claim.now = 60;
        assert_eq!(retry()?.dispatch(&mut claim).await?, Outcome::Delivered);
        assert_eq!(
            retry()?.dispatch(&mut claim).await?,
            Outcome::AlreadyDelivered
        );
        assert_eq!(claim.calls, 3);
        Ok(())
    }

    #[tokio::test]
    async fn default_pins_alerts_and_replays_once() -> Result<(), Rejection> {
        let mut claim = Claim {
            fail_next: Some(DeliveryError::Failed(FailureCode::Transient)),
            ..Claim::default()
        };
        let first = prepared()?;
        let digest: [u8; 32] = Sha256::digest(&first.report.bytes).into();
        assert_eq!(first.dispatch(&mut claim).await?, Outcome::DeadLettered);
        assert_eq!(claim.pinned, prepared()?.report.bytes);
        let letter = claim.letters.first().ok_or(Rejection::Unconfirmed)?;
        assert_eq!(letter.record.report_sha256(), digest);
        assert_eq!(
            letter.record.original_message_id(),
            MESSAGE.internet_message_id
        );
        assert_eq!(letter.alert.severity, Severity::Warning);
        assert_eq!(letter.alert.failure_code, FailureCode::Transient);
        assert_eq!(letter.record.next_retry_after_unix(), Some(60));

        claim.now = 59;
        assert_eq!(prepared()?.dispatch(&mut claim).await?, Outcome::NotDue);
        claim.now = 60;
        assert_eq!(prepared()?.dispatch(&mut claim).await?, Outcome::Delivered);
        assert_eq!(
            prepared()?.dispatch(&mut claim).await?,
            Outcome::AlreadyDelivered
        );
        assert_eq!(claim.calls, 2);
        assert_eq!(claim.letters.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn strict_policy_rejects_without_dead_letter_or_alert() -> Result<(), Rejection> {
        let mut strict = settings();
        strict.delivery.mode = JournalFailureMode::FailClosedReject;
        for code in [FailureCode::Transient, FailureCode::Terminal] {
            let mut claim = Claim {
                fail_next: Some(DeliveryError::Failed(code)),
                ..Claim::default()
            };
            let job = prepare(selection(), Some(strict), MESSAGE, fixture_wrap)?;
            assert_eq!(
                job.dispatch(&mut claim).await,
                Err(Rejection::Policy(Denial::DeliveryFailed(code)))
            );
            assert_eq!(claim.calls, 1);
            assert!(claim.letters.is_empty() && claim.pinned.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn strict_mode_does_not_acknowledge_or_replace_an_existing_failure(
    ) -> Result<(), Rejection> {
        let mut claim = Claim {
            fail_next: Some(DeliveryError::Failed(FailureCode::Transient)),
            ..Claim::default()
        };
        assert_eq!(
            prepared()?.dispatch(&mut claim).await?,
            Outcome::DeadLettered
        );
        let mut strict = settings();
        strict.delivery.mode = JournalFailureMode::FailClosedReject;
        for now in [1, 60] {
            claim.now = now;
            let job = prepare(selection(), Some(strict), MESSAGE, fixture_wrap)?;
            assert_eq!(
                job.dispatch(&mut claim).await,
                Err(Rejection::Policy(Denial::DeliveryFailed(
                    FailureCode::Transient
                )))
            );
        }
        assert_eq!(claim.calls, 1);
        assert_eq!(claim.letters.len(), 1);
        assert_eq!(prepared()?.dispatch(&mut claim).await?, Outcome::Delivered);
        let verified = prepare(selection(), Some(strict), MESSAGE, fixture_wrap)?;
        assert_eq!(
            verified.dispatch(&mut claim).await?,
            Outcome::AlreadyDelivered
        );
        Ok(())
    }

    #[tokio::test]
    async fn uncertain_delivery_or_alert_commit_blocks_acknowledgement() -> Result<(), Rejection> {
        for error in [
            DeliveryError::Unconfirmed,
            DeliveryError::Failed(FailureCode::Transient),
        ] {
            let mut claim = Claim {
                fail_next: Some(error),
                refuse_commit: true,
                ..Claim::default()
            };
            assert_eq!(
                prepared()?.dispatch(&mut claim).await,
                Err(Rejection::Unconfirmed)
            );
            assert!(claim.letters.is_empty() && claim.receipts.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn retry_keeps_deadline_and_quarantines_once() -> Result<(), Rejection> {
        let mut claim = Claim::default();
        for now in [0, 60] {
            claim.now = now;
            claim.fail_next = Some(DeliveryError::Failed(FailureCode::Transient));
            assert_eq!(
                prepared()?.dispatch(&mut claim).await?,
                Outcome::DeadLettered
            );
        }
        let retry = claim.letters.last().ok_or(Rejection::Unconfirmed)?;
        assert_eq!(retry.record.attempt_count(), 2);
        assert_eq!(retry.record.next_retry_after_unix(), Some(180));
        assert_eq!(retry.record.retention_until_unix(), MAX_RETENTION_SECONDS);
        claim.now = MAX_RETENTION_SECONDS;
        for _ in 0..2 {
            assert_eq!(
                prepared()?.dispatch(&mut claim).await?,
                Outcome::Quarantined
            );
        }
        assert_eq!(claim.calls, 2);
        assert_eq!(claim.letters.len(), 3);
        let held = claim.letters.last().ok_or(Rejection::Unconfirmed)?;
        assert_eq!(held.alert.severity, Severity::Critical);
        assert_eq!(held.record.next_retry_after_unix(), None);
        Ok(())
    }

    #[tokio::test]
    async fn changed_report_is_denied_even_with_a_receipt() -> Result<(), Rejection> {
        let mut claim = Claim {
            fail_next: Some(DeliveryError::Failed(FailureCode::Transient)),
            ..Claim::default()
        };
        assert_eq!(
            prepared()?.dispatch(&mut claim).await?,
            Outcome::DeadLettered
        );
        claim.now = 60;
        assert_eq!(prepared()?.dispatch(&mut claim).await?, Outcome::Delivered);
        let changed = TransportMessage {
            mail_from: "other@example.test",
            ..MESSAGE
        };
        let job = prepare(selection(), Some(settings()), changed, fixture_wrap)?;
        assert_eq!(
            job.dispatch(&mut claim).await,
            Err(Rejection::Policy(Denial::ReportMismatch))
        );
        let mut corrupt = prepared()?;
        corrupt.report.bytes.clear();
        assert_eq!(
            corrupt.dispatch(&mut claim).await,
            Err(Rejection::Policy(Denial::InvalidReport))
        );
        assert_eq!(claim.calls, 2);
        assert_eq!(claim.letters.len(), 1);
        Ok(())
    }

    #[test]
    fn sender_marker_cannot_bypass_journaling() {
        let original = b"X-MS-Journal-Report:\r\n\r\nbody";
        let mut selected = selection();
        selected.original_sha256 = Sha256::digest(original).into();
        let message = TransportMessage {
            original,
            ..MESSAGE
        };
        assert_eq!(
            prepare(selected, Some(settings()), message, fixture_wrap).err(),
            Some(envelope_error(JournalError::UnexpectedJournalHeader))
        );
    }

    #[test]
    fn blank_transports_never_identify_a_delivery() {
        for id in ["", " ", " \t\r\n"] {
            let receipt = DeliveryReceipt {
                tenant_id: 1,
                journal_mailbox_id: 2,
                transport_id: id.to_owned(),
                report_sha256: [3; 32],
            };
            assert!(receipt.for_transport(id).is_none());
            assert!(matches!(
                prepared_for(id),
                Err(Rejection::SelectionMismatch)
            ));
        }
    }

    #[test]
    fn missing_policy_wrong_tenant_identity_and_original_fail_closed() {
        let check = |settings, message| prepare(selection(), settings, message, fixture_wrap).err();
        assert_eq!(check(None, MESSAGE), Some(Rejection::MissingPolicy));
        let mut foreign = settings();
        foreign.routes.alternate_ndr.tenant_id = 8;
        assert_eq!(
            check(Some(foreign), MESSAGE),
            Some(Rejection::Policy(Denial::TenantMismatch))
        );
        for (message, reason) in [
            (
                TransportMessage {
                    tenant_id: 8,
                    ..MESSAGE
                },
                Rejection::Policy(Denial::TenantMismatch),
            ),
            (
                TransportMessage {
                    transport_id: "other",
                    ..MESSAGE
                },
                Rejection::SelectionMismatch,
            ),
            (
                TransportMessage {
                    original: b"Subject: changed\r\n\r\nbody",
                    ..MESSAGE
                },
                Rejection::OriginalMismatch,
            ),
            (
                TransportMessage {
                    already_journaled: true,
                    ..MESSAGE
                },
                envelope_error(JournalError::AlreadyJournaled),
            ),
            (
                TransportMessage {
                    original: &[],
                    ..MESSAGE
                },
                envelope_error(JournalError::MessageSize),
            ),
            (
                TransportMessage {
                    timestamp_unix: -1,
                    ..MESSAGE
                },
                envelope_error(JournalError::InvalidField),
            ),
        ] {
            assert_eq!(check(Some(settings()), message), Some(reason));
        }
    }

    #[test]
    fn combined_recipient_limit_counts_every_expansion() -> Result<(), Rejection> {
        let mut deliveries = vec![BLIND; MAX_RECIPIENTS / 2];
        let at_limit = envelope(TransportMessage {
            deliveries: &deliveries,
            ..MESSAGE
        })?;
        assert_eq!(
            at_limit.recipients.len() + at_limit.expanded.len(),
            MAX_RECIPIENTS
        );
        deliveries.push(DIRECT);
        for recipients in [&deliveries[..], &[]] {
            assert_eq!(
                envelope(TransportMessage {
                    deliveries: recipients,
                    ..MESSAGE
                })
                .err(),
                Some(envelope_error(JournalError::RecipientCount))
            );
        }
        Ok(())
    }
}
