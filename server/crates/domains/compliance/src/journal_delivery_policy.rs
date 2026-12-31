//! Failure decisions for a rule-selected copy (#1567). Use the authenticated
//! tenant's policy and the trusted Report from journal_wrap_policy::evaluate.
//! Missing evidence must stop primary delivery. Never generate a sender DSN.
//!
//! Stage A has no I/O. Before acknowledging primary delivery, durably pin the
//! exact report bytes, append the record and enqueue the operator alert in one
//! transaction. Reject or defer the primary on any uncertain commit. Preserve
//! previous versions and the transport's already_journaled flag across retries.
#![forbid(unsafe_code)]

use crate::journal_wrap_envelope::parse_journal_envelope;
use crate::journal_wrap_policy::{check_participants, valid_mailbox, Denial as WrapDenial, Report};
use serde::Serialize;
use sha2::{digest::CtOutput, Digest, Sha256};

/// Includes the initial failed delivery.
pub const MAX_ATTEMPTS: u8 = 10;
pub const MAX_BACKOFF_SECONDS: u64 = 3_600;
/// Exclusive limit on active retries from the first failure. Never a purge TTL.
pub const MAX_RETENTION_SECONDS: u64 = 7 * 86_400;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JournalFailureMode {
    #[default]
    DeadLetterWithAlert,
    FailClosedReject,
}

/// Bind the tenant setting to the rule and destination selected by journal_rule.
#[derive(Clone, Copy)]
pub struct JournalDeliveryPolicy {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub journal_mailbox_id: i64,
    pub mode: JournalFailureMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum FailureCode {
    Transient,
    Terminal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    DeliveryFailed(FailureCode),
    MissingRoute,
    UnverifiedRoute,
    TenantMismatch,
    InvalidRule,
    InvalidReport,
    AlternateIsJournal,
    AlternateIsSender,
    JournalIsSender,
    RoutingLoop,
    ReportMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Severity {
    Warning,
    Critical,
}

/// The only operator-facing payload. The opaque reference correlates attempts
/// without publishing the tenant, rule, full digest or Internet message ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct JournalAlert {
    pub incident_id: [u8; 12],
    pub failure_code: FailureCode,
    pub severity: Severity,
}

/// Confidential, append-only snapshot. The canonical parser bounds the sole
/// variable-length field (Message-Id) to 512 bytes. Never log this record.
#[derive(Clone)]
pub struct DeadLetterRecord {
    tenant_id: i64,
    rule_id: i64,
    journal_mailbox_id: i64,
    report_sha256: [u8; 32],
    original_message_id: Box<str>,
    failure_code: FailureCode,
    attempt_count: u8,
    next_retry_after_unix: Option<u64>,
    retention_until_unix: u64,
}

#[must_use = "persist the record and enqueue its alert together"]
pub struct DeadLetter {
    pub record: DeadLetterRecord,
    pub alert: JournalAlert,
}

#[must_use = "reject primary delivery unless the dead letter and alert commit"]
pub enum FailurePlan {
    RejectPrimary(Denial),
    PersistAndAlert(DeadLetter),
}

/// Recheck addresses and participants on every attempt. Directory expansion
/// and positive alternate exclusion evidence still come from the wrapper.
fn check_report<'a>(
    tenant_id: i64,
    journal_mailbox_id: i64,
    report: &'a Report<'_>,
) -> Result<&'a str, Denial> {
    let journal = report.journal;
    let alternate = report.alternate_ndr;
    if tenant_id <= 0 || journal.tenant_id != tenant_id || alternate.tenant_id != tenant_id {
        return Err(Denial::TenantMismatch);
    }
    if !report.already_journaled
        || journal_mailbox_id <= 0
        || journal.mailbox_id != journal_mailbox_id
        || alternate.mailbox_id <= 0
        || !valid_mailbox(journal.address)
        || !valid_mailbox(alternate.address)
    {
        return Err(Denial::UnverifiedRoute);
    }
    if journal.mailbox_id == alternate.mailbox_id
        || journal.address.eq_ignore_ascii_case(alternate.address)
    {
        return Err(Denial::AlternateIsJournal);
    }
    let (envelope, _) = parse_journal_envelope(&report.bytes).map_err(|_| Denial::InvalidReport)?;
    check_participants(&envelope, journal.address, alternate.address).map_err(
        |reason| match reason {
            WrapDenial::RoutingLoop if alternate.address.eq_ignore_ascii_case(envelope.sender) => {
                Denial::AlternateIsSender
            }
            WrapDenial::RoutingLoop if journal.address.eq_ignore_ascii_case(envelope.sender) => {
                Denial::JournalIsSender
            }
            WrapDenial::RoutingLoop => Denial::RoutingLoop,
            _ => Denial::InvalidReport,
        },
    )?;
    Ok(envelope.message_id)
}

impl JournalDeliveryPolicy {
    /// Supply None for a missing route or a denial by journal_wrap_policy.
    /// Use this for the first failure only. Subsequent failures go through
    /// ReplayAttempt::failed so neither the count nor the deadline restarts.
    pub fn plan_failure(
        self,
        report: Option<&Report<'_>>,
        failure_code: FailureCode,
        now_unix: u64,
    ) -> FailurePlan {
        let Some(report) = report else {
            return FailurePlan::RejectPrimary(Denial::MissingRoute);
        };
        if self.rule_id <= 0 {
            return FailurePlan::RejectPrimary(Denial::InvalidRule);
        }
        let message_id = match check_report(self.tenant_id, self.journal_mailbox_id, report) {
            Ok(id) => id,
            Err(reason) => return FailurePlan::RejectPrimary(reason),
        };
        if self.mode == JournalFailureMode::FailClosedReject {
            return FailurePlan::RejectPrimary(Denial::DeliveryFailed(failure_code));
        }
        let record = DeadLetterRecord {
            tenant_id: self.tenant_id,
            rule_id: self.rule_id,
            journal_mailbox_id: self.journal_mailbox_id,
            report_sha256: Sha256::digest(&report.bytes).into(),
            original_message_id: message_id.into(),
            failure_code,
            attempt_count: 1,
            next_retry_after_unix: None,
            retention_until_unix: now_unix.saturating_add(MAX_RETENTION_SECONDS),
        };
        FailurePlan::PersistAndAlert(record.schedule(now_unix))
    }
}

impl DeadLetterRecord {
    pub fn tenant_id(&self) -> i64 {
        self.tenant_id
    }

    pub fn rule_id(&self) -> i64 {
        self.rule_id
    }

    pub fn journal_mailbox_id(&self) -> i64 {
        self.journal_mailbox_id
    }

    pub fn report_sha256(&self) -> [u8; 32] {
        self.report_sha256
    }

    pub fn original_message_id(&self) -> &str {
        &self.original_message_id
    }

    pub fn failure_code(&self) -> FailureCode {
        self.failure_code
    }

    pub fn attempt_count(&self) -> u8 {
        self.attempt_count
    }

    /// None means quarantine. Keep the record and pinned report for review.
    pub fn next_retry_after_unix(&self) -> Option<u64> {
        self.next_retry_after_unix
    }

    pub fn retention_until_unix(&self) -> u64 {
        self.retention_until_unix
    }

    fn schedule(mut self, now: u64) -> DeadLetter {
        self.next_retry_after_unix = match self.failure_code {
            FailureCode::Transient if self.attempt_count < MAX_ATTEMPTS => {
                // Count starts at one and is strictly below MAX_ATTEMPTS here.
                let delay = (60_u64 << (self.attempt_count - 1)).min(MAX_BACKOFF_SECONDS);
                now.checked_add(delay)
                    .filter(|&next| next < self.retention_until_unix)
            }
            FailureCode::Transient | FailureCode::Terminal => None,
        };
        self.with_alert()
    }

    fn with_alert(self) -> DeadLetter {
        let hash = Sha256::new()
            .chain_update(b"setjoin-journal-alert-v1\0")
            .chain_update(self.tenant_id.to_be_bytes())
            .chain_update(self.rule_id.to_be_bytes())
            .chain_update(self.report_sha256)
            .finalize();
        let mut incident_id = [0; 12];
        incident_id.copy_from_slice(&hash[..12]);
        let alert = JournalAlert {
            incident_id,
            failure_code: self.failure_code,
            severity: if self.next_retry_after_unix.is_some() {
                Severity::Warning
            } else {
                Severity::Critical
            },
        };
        DeadLetter {
            record: self,
            alert,
        }
    }
}

#[must_use = "only Replay permits a journal delivery"]
pub enum ReplayPlan<'a> {
    AlreadyDelivered,
    NotDue,
    AlreadyQuarantined,
    /// The deadline elapsed while queued. Persist and alert once.
    Quarantine(DeadLetter),
    Replay(ReplayAttempt<'a>),
}

/// A single due attempt against the latest immutable snapshot.
pub struct ReplayAttempt<'a> {
    record: &'a DeadLetterRecord,
    started_unix: u64,
}

impl ReplayAttempt<'_> {
    /// Append a new snapshot even if the clock regressed during the attempt.
    pub fn failed(self, failure_code: FailureCode, now_unix: u64) -> DeadLetter {
        let mut next = self.record.clone();
        next.attempt_count += 1;
        next.failure_code = failure_code;
        next.schedule(now_unix.max(self.started_unix))
    }
}

/// Policy fields of a receipt already matched to the selected transport.
#[derive(Clone, Copy)]
pub struct DeliveryReceipt {
    pub tenant_id: i64,
    pub journal_mailbox_id: i64,
    pub report_sha256: [u8; 32],
}

/// Under the exclusive claim, read the latest record for the selected copy.
/// Look up the receipt by tenant, mailbox, transport ID and report digest.
/// Pass None for a different transport even if the bytes match. Publish only
/// the checked bytes to the pinned mailbox. On denial, retain the record and stop.
pub fn plan_replay<'a>(
    record: &'a DeadLetterRecord,
    tenant_id: i64,
    report: &Report<'_>,
    receipt: Option<DeliveryReceipt>,
    now_unix: u64,
) -> Result<ReplayPlan<'a>, Denial> {
    if tenant_id != record.tenant_id {
        return Err(Denial::TenantMismatch);
    }
    check_report(tenant_id, record.journal_mailbox_id, report)?;
    let pin = CtOutput::<Sha256>::new(record.report_sha256.into());
    if pin != CtOutput::new(Sha256::digest(&report.bytes)) {
        return Err(Denial::ReportMismatch);
    }
    if receipt.is_some_and(|receipt| {
        receipt.tenant_id == record.tenant_id
            && receipt.journal_mailbox_id == record.journal_mailbox_id
            && pin == CtOutput::new(receipt.report_sha256.into())
    }) {
        return Ok(ReplayPlan::AlreadyDelivered);
    }
    match record.next_retry_after_unix {
        None => Ok(ReplayPlan::AlreadyQuarantined),
        Some(due) if now_unix < due => Ok(ReplayPlan::NotDue),
        Some(_) if now_unix < record.retention_until_unix => {
            Ok(ReplayPlan::Replay(ReplayAttempt {
                record,
                started_unix: now_unix,
            }))
        }
        Some(_) => {
            let mut held = record.clone();
            held.next_retry_after_unix = None;
            Ok(ReplayPlan::Quarantine(held.with_alert()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal_wrap_envelope::{
        build_journal_envelope, Expansion, JournalEnvelope, Recipient,
    };
    use crate::journal_wrap_policy::Mailbox;

    const NOW: u64 = 1_700_000_000;
    const ORIGINAL: &[u8] = b"Subject: confidential\r\n\r\nprivate body";
    const MESSAGE_ID: &str = "<secret-id@example.test>";

    fn policy() -> JournalDeliveryPolicy {
        JournalDeliveryPolicy {
            tenant_id: 73,
            rule_id: 25,
            journal_mailbox_id: 11,
            mode: JournalFailureMode::default(),
        }
    }

    fn envelope() -> JournalEnvelope<'static> {
        JournalEnvelope {
            sender: "sender@example.test",
            message_id: MESSAGE_ID,
            recipients: vec![
                Recipient::To("to@example.test"),
                Recipient::Cc("copy@example.test"),
                Recipient::Bcc("blind@example.test"),
            ],
            expanded: vec![Expansion {
                list: "Team",
                member: "member@example.test",
            }],
            on_behalf_of: Some("delegate@example.test"),
            timestamp_unix: NOW,
        }
    }

    fn report(original: &[u8]) -> Report<'static> {
        Report {
            journal: Mailbox {
                tenant_id: 73,
                mailbox_id: 11,
                address: "archive@example.test",
            },
            alternate_ndr: Mailbox {
                tenant_id: 73,
                mailbox_id: 12,
                address: "failures@example.test",
            },
            already_journaled: true,
            bytes: build_journal_envelope(&envelope(), original, false).unwrap(),
        }
    }

    fn receipt(record: &DeadLetterRecord) -> DeliveryReceipt {
        DeliveryReceipt {
            tenant_id: record.tenant_id(),
            journal_mailbox_id: record.journal_mailbox_id(),
            report_sha256: record.report_sha256(),
        }
    }

    fn first(report: &Report<'_>, code: FailureCode, now: u64) -> DeadLetter {
        match policy().plan_failure(Some(report), code, now) {
            FailurePlan::PersistAndAlert(letter) => letter,
            FailurePlan::RejectPrimary(reason) => panic!("unexpected rejection {reason:?}"),
        }
    }

    fn rejection(report: &Report<'_>) -> Denial {
        match policy().plan_failure(Some(report), FailureCode::Transient, NOW) {
            FailurePlan::RejectPrimary(reason) => reason,
            FailurePlan::PersistAndAlert(_) => panic!("accepted invalid evidence"),
        }
    }

    #[test]
    fn default_pins_the_exact_report_and_only_alerts_with_redacted_fields() {
        assert_eq!(policy().mode, JournalFailureMode::DeadLetterWithAlert);
        let report = report(ORIGINAL);
        let DeadLetter { record, alert } = first(&report, FailureCode::Transient, NOW);
        let digest: [u8; 32] = Sha256::digest(&report.bytes).into();
        assert_eq!(record.tenant_id(), 73);
        assert_eq!(record.rule_id(), 25);
        assert_eq!(record.journal_mailbox_id(), 11);
        assert_eq!(record.report_sha256(), digest);
        assert_eq!(record.original_message_id(), MESSAGE_ID);
        assert_eq!(record.failure_code(), FailureCode::Transient);
        assert_eq!(record.attempt_count(), 1);
        assert_eq!(record.next_retry_after_unix(), Some(NOW + 60));
        assert_eq!(record.retention_until_unix(), NOW + MAX_RETENTION_SECONDS);
        assert_eq!(alert.severity, Severity::Warning);
        assert_eq!(
            serde_json::to_value(alert).unwrap(),
            serde_json::json!({
                "incident_id": alert.incident_id,
                "failure_code": "Transient",
                "severity": "Warning"
            })
        );
        let text = format!("{alert:?} {}", serde_json::to_string(&alert).unwrap());
        for private in [
            "@",
            "Bcc",
            "blind",
            "sender",
            "archive",
            "failures",
            "secret-id",
            "confidential",
            "private body",
            "tenant_id",
            "rule_id",
            "report_sha256",
        ] {
            assert!(!text.contains(private));
        }
    }

    #[test]
    fn fail_closed_blocks_both_failure_classes_and_absent_or_unverified_routes() {
        let mut report = report(ORIGINAL);
        report.already_journaled = false;
        for mode in [
            JournalFailureMode::DeadLetterWithAlert,
            JournalFailureMode::FailClosedReject,
        ] {
            let policy = JournalDeliveryPolicy { mode, ..policy() };
            assert!(matches!(
                policy.plan_failure(None, FailureCode::Transient, NOW),
                FailurePlan::RejectPrimary(Denial::MissingRoute)
            ));
            assert!(matches!(
                policy.plan_failure(Some(&report), FailureCode::Transient, NOW),
                FailurePlan::RejectPrimary(Denial::UnverifiedRoute)
            ));
        }
        let policy = JournalDeliveryPolicy {
            mode: JournalFailureMode::FailClosedReject,
            ..policy()
        };
        report.already_journaled = true;
        for code in [FailureCode::Transient, FailureCode::Terminal] {
            assert!(matches!(
                policy.plan_failure(Some(&report), code, NOW),
                FailurePlan::RejectPrimary(Denial::DeliveryFailed(actual)) if actual == code
            ));
        }
    }

    #[test]
    fn alternate_ndr_cannot_bounce_to_sender_or_loop_to_archive() {
        let mut report = report(ORIGINAL);
        report.alternate_ndr.address = "Sender@EXAMPLE.TEST";
        assert_eq!(rejection(&report), Denial::AlternateIsSender);
        report.alternate_ndr.address = "ARCHIVE@example.test";
        assert_eq!(rejection(&report), Denial::AlternateIsJournal);
        report.alternate_ndr.address = "alias@example.test";
        report.alternate_ndr.mailbox_id = report.journal.mailbox_id;
        assert_eq!(rejection(&report), Denial::AlternateIsJournal);
        report.alternate_ndr.tenant_id = 74;
        assert_eq!(rejection(&report), Denial::TenantMismatch);
    }

    #[test]
    fn invalid_report_and_wrong_journal_cannot_create_a_dead_letter() {
        let mut report = report(ORIGINAL);
        for invalid in [
            JournalDeliveryPolicy {
                rule_id: 0,
                ..policy()
            },
            JournalDeliveryPolicy {
                tenant_id: 74,
                ..policy()
            },
        ] {
            assert!(matches!(
                invalid.plan_failure(Some(&report), FailureCode::Transient, NOW),
                FailurePlan::RejectPrimary(_)
            ));
        }
        report.journal.mailbox_id += 1;
        assert_eq!(rejection(&report), Denial::UnverifiedRoute);
        report.journal.mailbox_id -= 1;
        report.bytes.push(0);
        assert_eq!(rejection(&report), Denial::InvalidReport);
    }

    #[test]
    fn matching_bytes_do_not_authorize_a_redirect_on_replay() {
        let mut report = report(ORIGINAL);
        let record = first(&report, FailureCode::Transient, NOW).record;
        let replay_denial =
            |report: &Report<'_>| plan_replay(&record, 73, report, None, NOW + 60).err();
        report.journal.mailbox_id += 1;
        assert_eq!(replay_denial(&report), Some(Denial::UnverifiedRoute));
        report.journal.mailbox_id -= 1;
        report.journal.address = "SENDER@example.test";
        assert_eq!(replay_denial(&report), Some(Denial::JournalIsSender));
        report.alternate_ndr.address = "Sender@example.test";
        report.journal.address = "archive@example.test";
        assert_eq!(replay_denial(&report), Some(Denial::AlternateIsSender));
    }

    #[test]
    fn both_routes_must_be_bare_dns_mailboxes_disjoint_from_all_participants() {
        let record = first(&report(ORIGINAL), FailureCode::Transient, NOW).record;
        for (address, expected) in [
            ("a..b@example.test", Denial::UnverifiedRoute),
            ("\"archive\"@example.test", Denial::UnverifiedRoute),
            ("archive@localhost", Denial::UnverifiedRoute),
            (
                "a@example.test\r\nBcc: x@example.test",
                Denial::UnverifiedRoute,
            ),
            ("DELEGATE@example.test", Denial::RoutingLoop),
            ("TO@example.test", Denial::RoutingLoop),
            ("COPY@example.test", Denial::RoutingLoop),
            ("BLIND@example.test", Denial::RoutingLoop),
            ("MEMBER@example.test", Denial::RoutingLoop),
        ] {
            for alternate in [false, true] {
                let mut report = report(ORIGINAL);
                if alternate {
                    report.alternate_ndr.address = address;
                } else {
                    report.journal.address = address;
                }
                assert_eq!(rejection(&report), expected);
                for delivered in [None, Some(receipt(&record))] {
                    assert_eq!(
                        plan_replay(&record, 73, &report, delivered, NOW + 60).err(),
                        Some(expected)
                    );
                }
            }
        }
    }

    #[test]
    fn replay_rejects_wire_valid_senders_outside_the_wrapper_policy() {
        let mut report = report(ORIGINAL);
        let mut record = first(&report, FailureCode::Transient, NOW).record;
        for sender in [
            "\"sender\"@example.test",
            "sender@localhost",
            "sender@8.8.8.8",
        ] {
            let input = JournalEnvelope {
                sender,
                ..envelope()
            };
            report.bytes = build_journal_envelope(&input, ORIGINAL, false).unwrap();
            assert!(parse_journal_envelope(&report.bytes).is_ok());
            // Model a previously accepted record with a matching digest.
            record.report_sha256 = Sha256::digest(&report.bytes).into();
            assert_eq!(rejection(&report), Denial::InvalidReport);
            assert_eq!(
                plan_replay(&record, 73, &report, None, NOW + 60).err(),
                Some(Denial::InvalidReport)
            );
        }
    }

    #[test]
    fn verify_tenant_and_exact_bytes_before_honoring_a_delivery_receipt() -> Result<(), Denial> {
        let original = report(ORIGINAL);
        let changed = report(b"Subject: confidential\r\n\r\nchanged");
        let record = first(&original, FailureCode::Transient, NOW).record;
        for delivered in [None, Some(receipt(&record))] {
            assert_eq!(
                plan_replay(&record, 74, &original, delivered, NOW + 60).err(),
                Some(Denial::TenantMismatch)
            );
            assert_eq!(
                plan_replay(&record, 73, &changed, delivered, NOW + 60).err(),
                Some(Denial::ReportMismatch)
            );
        }
        for now in [NOW, NOW + 60, u64::MAX] {
            assert!(matches!(
                plan_replay(&record, 73, &original, Some(receipt(&record)), now)?,
                ReplayPlan::AlreadyDelivered
            ));
        }
        Ok(())
    }

    #[test]
    fn replay_receipts_are_scoped_to_tenant_mailbox_and_report() -> Result<(), Denial> {
        let a = report(ORIGINAL);
        let record_a = first(&a, FailureCode::Transient, NOW).record;
        let mut b = report(ORIGINAL);
        b.journal.mailbox_id = 13;
        b.journal.address = "second-archive@example.test";
        let second_rule = JournalDeliveryPolicy {
            rule_id: 26,
            journal_mailbox_id: b.journal.mailbox_id,
            ..policy()
        };
        let FailurePlan::PersistAndAlert(letter) =
            second_rule.plan_failure(Some(&b), FailureCode::Transient, NOW)
        else {
            panic!("second journal rejected");
        };
        let record_b = &letter.record;
        assert_eq!(record_a.report_sha256(), record_b.report_sha256());
        let matching = receipt(record_b);
        let mut different_report = matching;
        different_report.report_sha256[31] ^= 1;
        for unrelated in [
            receipt(&record_a),
            DeliveryReceipt {
                tenant_id: 74,
                ..matching
            },
            different_report,
        ] {
            assert!(matches!(
                plan_replay(record_b, 73, &b, Some(unrelated), NOW + 60)?,
                ReplayPlan::Replay(_)
            ));
        }
        assert!(matches!(
            plan_replay(record_b, 73, &b, Some(matching), NOW + 60)?,
            ReplayPlan::AlreadyDelivered
        ));
        Ok(())
    }

    #[test]
    fn exponential_backoff_caps_and_exhaustion_preserves_the_report() -> Result<(), Denial> {
        let report = report(ORIGINAL);
        let mut letter = first(&report, FailureCode::Transient, NOW);
        let mut now = NOW;
        for delay in [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600] {
            let previous = &letter.record;
            now += delay;
            assert_eq!(previous.next_retry_after_unix(), Some(now));
            assert!(matches!(
                plan_replay(previous, 73, &report, None, now - 1)?,
                ReplayPlan::NotDue
            ));
            let ReplayPlan::Replay(attempt) = plan_replay(previous, 73, &report, None, now)? else {
                panic!("due retry blocked");
            };
            let next = attempt.failed(FailureCode::Transient, now);
            assert_eq!(next.record.attempt_count(), previous.attempt_count() + 1);
            assert_eq!(next.record.report_sha256(), previous.report_sha256());
            assert_eq!(
                next.record.retention_until_unix(),
                NOW + MAX_RETENTION_SECONDS
            );
            assert_eq!(next.alert.incident_id, letter.alert.incident_id);
            letter = next;
        }
        assert_eq!(letter.record.attempt_count(), MAX_ATTEMPTS);
        assert_eq!(letter.record.next_retry_after_unix(), None);
        assert_eq!(letter.alert.severity, Severity::Critical);
        assert!(matches!(
            plan_replay(&letter.record, 73, &report, None, now)?,
            ReplayPlan::AlreadyQuarantined
        ));
        Ok(())
    }

    #[test]
    fn terminal_replay_failure_quarantines_immediately() -> Result<(), Denial> {
        let report = report(ORIGINAL);
        let record = first(&report, FailureCode::Transient, NOW).record;
        let ReplayPlan::Replay(attempt) = plan_replay(&record, 73, &report, None, NOW + 60)? else {
            panic!("due retry blocked");
        };
        let held = attempt.failed(FailureCode::Terminal, NOW + 61);
        assert_eq!(held.record.attempt_count(), 2);
        assert_eq!(held.record.failure_code(), FailureCode::Terminal);
        assert_eq!(held.record.next_retry_after_unix(), None);
        assert_eq!(held.alert.failure_code, FailureCode::Terminal);
        assert_eq!(held.alert.severity, Severity::Critical);
        assert!(matches!(
            plan_replay(&held.record, 73, &report, None, NOW + 61)?,
            ReplayPlan::AlreadyQuarantined
        ));
        Ok(())
    }

    #[test]
    fn terminal_failure_and_clock_overflow_quarantine_immediately() {
        let report = report(ORIGINAL);
        for (code, now) in [
            (FailureCode::Terminal, NOW),
            (FailureCode::Transient, u64::MAX),
        ] {
            let letter = first(&report, code, now);
            assert_eq!(letter.record.original_message_id(), MESSAGE_ID);
            assert_eq!(letter.record.next_retry_after_unix(), None);
            assert_eq!(letter.alert.failure_code, code);
            assert_eq!(letter.alert.severity, Severity::Critical);
        }
    }

    #[test]
    fn deadline_is_exclusive_even_when_attempts_remain() -> Result<(), Denial> {
        let report = report(ORIGINAL);
        let record = first(&report, FailureCode::Transient, NOW).record;
        let end = record.retention_until_unix();
        let ReplayPlan::Replay(attempt) = plan_replay(&record, 73, &report, None, end - 120)?
        else {
            panic!("late retry blocked");
        };
        let last = attempt.failed(FailureCode::Transient, end - 120);
        assert_eq!(last.record.next_retry_after_unix(), None);
        assert_eq!(last.alert.severity, Severity::Critical);
        for now in [end, u64::MAX] {
            let ReplayPlan::Quarantine(held) = plan_replay(&record, 73, &report, None, now)? else {
                panic!("expired record escaped quarantine");
            };
            assert_eq!(held.alert.severity, Severity::Critical);
            assert_eq!(held.record.report_sha256(), record.report_sha256());
            assert_eq!(held.record.attempt_count(), 1);
            assert_eq!(held.record.next_retry_after_unix(), None);
            assert!(matches!(
                plan_replay(&held.record, 73, &report, None, now)?,
                ReplayPlan::AlreadyQuarantined
            ));
        }
        Ok(())
    }
}
