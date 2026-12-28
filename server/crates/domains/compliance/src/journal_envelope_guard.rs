//! Worker-side guard for one rule-selected transport delivery (#1567, EX13-19).
//! The caller owns authorization, MIME inspection, directory expansion and the
//! exclusive queue claim. Read live evidence independently of the queued copy.
//! Every error blocks primary delivery. Never generate a failure to the sender.

pub use crate::compliance_journal_ndr_pin_guard::State;
use crate::journal_delivery_policy::{DeadLetter, FailurePlan, JournalDeliveryPolicy};
pub use crate::journal_delivery_policy::{FailureCode, JournalFailureMode};
use crate::journal_wrap_envelope::{build_journal_envelope, JournalEnvelope, Recipient};
use crate::journal_wrap_policy::{check_participants, valid_mailbox, Mailbox, Report};
use setjoin_contracts::ids::OperationId;

/// V028 limits the entire persisted MIME report, including framing.
pub const MAX_REPORT_BYTES: usize = 100 << 20;

/// Freeze the selected rule and source with the transport item. Never refresh
/// these fields from a replacement rule when processing a failed delivery.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub company_id: i64,
    pub source_mailbox_id: i64,
    pub rule_id: i64,
    pub rule_revision: i64,
    pub journal_mailbox_id: i64,
    pub alternate_mailbox_id: i64,
    pub mode: JournalFailureMode,
}

/// Canonical directory entry after alias resolution.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub mailbox: Mailbox<'a>,
    pub company_id: i64,
    pub state: State,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    /// Active only while the source, grant and rule are all live.
    pub state: State,
    pub journal: Target<'a>,
    pub alternate: Target<'a>,
    /// Effective coverage across all rules. Unknown coverage blocks delivery.
    pub alternate_journaled: Option<bool>,
}

#[derive(Clone, Copy)]
pub struct Request<'a, 'body> {
    pub binding: Binding,
    pub transport_id: OperationId,
    /// Trusted transport flag, independent of the original's MIME headers.
    pub already_journaled: bool,
    /// Complete P1 data, including blind copies and expanded members.
    pub envelope: &'a JournalEnvelope<'a>,
    pub original: &'body [u8],
}

/// Only fixed reasons are suitable for diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidRoute,
    InvalidEnvelope,
    ReportTooLarge,
    RejectPrimary,
    UnconfirmedCommit,
}

impl Target<'_> {
    fn matches(self, binding: Binding, mailbox_id: i64) -> bool {
        self.state == State::Active
            && self.company_id == binding.company_id
            && self.mailbox.tenant_id == binding.tenant_id
            && self.mailbox.mailbox_id == mailbox_id
    }
}

impl Snapshot<'_> {
    fn check(self, binding: Binding) -> Result<(), Denial> {
        let source = binding.source_mailbox_id;
        let journal = binding.journal_mailbox_id;
        let alternate = binding.alternate_mailbox_id;
        if self.binding != binding
            || binding.tenant_id <= 0
            || binding.company_id <= 0
            || binding.rule_id <= 0
            || binding.rule_revision <= 0
            || source <= 0
            || journal <= 0
            || alternate <= 0
            || self.state != State::Active
            || !self.journal.matches(binding, journal)
            || !self.alternate.matches(binding, alternate)
        {
            return Err(Denial::Forbidden);
        }

        let archive = self.journal.mailbox.address;
        let fallback = self.alternate.mailbox.address;
        if source == journal
            || source == alternate
            || journal == alternate
            || self.alternate_journaled != Some(false)
            || !valid_mailbox(archive)
            || !valid_mailbox(fallback)
            || archive.eq_ignore_ascii_case(fallback)
        {
            return Err(Denial::InvalidRoute);
        }
        Ok(())
    }
}

/// Confidential. Keep the exact report and the evidence used to construct it together.
#[must_use]
pub struct Envelope<'a> {
    binding: Binding,
    transport_id: OperationId,
    metadata: &'a JournalEnvelope<'a>,
    report: Report<'a>,
}

/// Build only from a complete live snapshot. Never treat a recursive copy or
/// a sender-supplied journal marker as successful archival.
pub fn build<'a>(live: Snapshot<'a>, request: Request<'a, '_>) -> Result<Envelope<'a>, Denial> {
    build_bounded(live, request, MAX_REPORT_BYTES)
}

fn build_bounded<'a>(
    live: Snapshot<'a>,
    request: Request<'a, '_>,
    limit: usize,
) -> Result<Envelope<'a>, Denial> {
    live.check(request.binding)?;
    if request.transport_id.0 == [0; 16] || request.already_journaled {
        return Err(Denial::InvalidEnvelope);
    }
    if request.original.len() > limit {
        return Err(Denial::ReportTooLarge);
    }
    let journal = live.journal.mailbox;
    let alternate_ndr = live.alternate.mailbox;
    check_participants(request.envelope, journal.address, alternate_ndr.address)
        .map_err(|_| Denial::InvalidEnvelope)?;
    let bytes = build_journal_envelope(
        request.envelope,
        request.original,
        request.already_journaled,
    )
    .map_err(|_| Denial::InvalidEnvelope)?;
    if bytes.len() > limit {
        return Err(Denial::ReportTooLarge);
    }
    Ok(Envelope {
        binding: request.binding,
        transport_id: request.transport_id,
        metadata: request.envelope,
        report: Report {
            journal,
            alternate_ndr,
            already_journaled: true,
            bytes,
        },
    })
}

impl<'a> Envelope<'a> {
    pub fn binding(&self) -> Binding {
        self.binding
    }

    pub fn transport_id(&self) -> OperationId {
        self.transport_id
    }

    pub fn report(&self) -> &Report<'a> {
        &self.report
    }

    /// Complete participant list for the failure reducer, without deduplication.
    pub fn participants(&self) -> impl Iterator<Item = &'a str> + '_ {
        let p1 = self.metadata;
        std::iter::once(p1.sender)
            .chain(p1.on_behalf_of)
            .chain(p1.recipients.iter().map(|&recipient| match recipient {
                Recipient::To(a) | Recipient::Cc(a) | Recipient::Bcc(a) => a,
            }))
            .chain(p1.expanded.iter().map(|entry| entry.member))
    }

    /// Recheck live evidence under the publication lock before dispatch.
    pub fn revalidate(&self, live: Snapshot<'_>) -> Result<(), Denial> {
        live.check(self.binding)?;
        let journal = self.report.journal.address;
        let alternate = self.report.alternate_ndr.address;
        if !journal.eq_ignore_ascii_case(live.journal.mailbox.address)
            || !alternate.eq_ignore_ascii_case(live.alternate.mailbox.address)
        {
            return Err(Denial::InvalidRoute);
        }
        Ok(())
    }

    /// First failed attempt only. Use journal_delivery_policy::plan_replay
    /// with the latest durable record for retries, never restart the schedule.
    pub fn plan_failure(
        self,
        live: Snapshot<'_>,
        code: FailureCode,
        now_unix: u64,
    ) -> Result<PendingDeadLetter<'a>, Denial> {
        self.revalidate(live)?;
        let policy = JournalDeliveryPolicy {
            tenant_id: self.binding.tenant_id,
            rule_id: self.binding.rule_id,
            journal_mailbox_id: self.binding.journal_mailbox_id,
            mode: self.binding.mode,
        };
        match policy.plan_failure(Some(&self.report), code, now_unix) {
            FailurePlan::RejectPrimary(_) => Err(Denial::RejectPrimary),
            FailurePlan::PersistAndAlert(letter) => Ok(PendingDeadLetter {
                envelope: self,
                letter,
            }),
        }
    }
}

/// Supply only from a verified atomic commit of the immutable report, first
/// failure record and operator alert. Use None for partial or uncertain outcomes.
#[derive(Clone, Copy)]
pub struct CommitReceipt {
    pub binding: Binding,
    pub transport_id: OperationId,
    pub report_sha256: [u8; 32],
    pub failure_code: FailureCode,
}

#[must_use = "block primary delivery until the dead letter and alert commit together"]
pub struct PendingDeadLetter<'a> {
    envelope: Envelope<'a>,
    letter: DeadLetter,
}

impl<'a> PendingDeadLetter<'a> {
    pub fn envelope(&self) -> &Envelope<'a> {
        &self.envelope
    }

    pub fn letter(&self) -> &DeadLetter {
        &self.letter
    }

    /// Only success permits acknowledging the primary after a journal failure.
    pub fn confirm_commit(
        &self,
        live: Snapshot<'_>,
        receipt: Option<CommitReceipt>,
    ) -> Result<(), Denial> {
        self.envelope.revalidate(live)?;
        let receipt = receipt.ok_or(Denial::UnconfirmedCommit)?;
        if receipt.binding != self.envelope.binding
            || receipt.transport_id != self.envelope.transport_id
            || receipt.report_sha256 != self.letter.record.report_sha256()
            || receipt.failure_code != self.letter.record.failure_code()
        {
            return Err(Denial::UnconfirmedCommit);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal_delivery_policy::{Severity, MAX_RETENTION_SECONDS};
    use crate::journal_wrap_envelope::{parse_journal_envelope, Expansion, MAX_RECIPIENTS};
    use sha2::{Digest, Sha256};

    const NOW: u64 = 1_700_000_000;
    const ORIGINAL: &[u8] = b"Subject: sample\r\n\r\nX-MS-Journal-Report:\r\n\x00\xff";
    const BINDING: Binding = Binding {
        tenant_id: 1,
        company_id: 2,
        source_mailbox_id: 3,
        rule_id: 4,
        rule_revision: 5,
        journal_mailbox_id: 6,
        alternate_mailbox_id: 7,
        mode: JournalFailureMode::DeadLetterWithAlert,
    };

    fn target(mailbox_id: i64, address: &str) -> Target<'_> {
        Target {
            mailbox: Mailbox {
                tenant_id: BINDING.tenant_id,
                mailbox_id,
                address,
            },
            company_id: BINDING.company_id,
            state: State::Active,
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: BINDING,
            state: State::Active,
            journal: target(6, "archive@example.test"),
            alternate: target(7, "failures@example.test"),
            alternate_journaled: Some(false),
        }
    }

    fn metadata() -> JournalEnvelope<'static> {
        JournalEnvelope {
            sender: "sender@example.test",
            message_id: "<sample@example.test>",
            recipients: vec![
                Recipient::To("team@example.test"),
                Recipient::Cc("copy@example.test"),
                Recipient::Bcc("blind@example.test"),
            ],
            expanded: vec![Expansion {
                list: "Team",
                member: "blind@example.test",
            }],
            on_behalf_of: Some("delegate@example.test"),
            timestamp_unix: NOW,
        }
    }

    fn request<'a>(envelope: &'a JournalEnvelope<'a>) -> Request<'a, 'static> {
        Request {
            binding: BINDING,
            transport_id: OperationId([1; 16]),
            already_journaled: false,
            envelope,
            original: ORIGINAL,
        }
    }

    #[test]
    fn canonical_report_preserves_binary_content_and_blind_copies() -> Result<(), Denial> {
        let p1 = metadata();
        let first = build(live(), request(&p1))?;
        let second = build(live(), request(&p1))?;
        assert!(first.binding() == BINDING);
        assert_eq!(first.transport_id(), OperationId([1; 16]));
        let report = first.report();
        assert_eq!(report.bytes, second.report().bytes);
        assert!(report.already_journaled);
        assert_eq!(report.journal.mailbox_id, 6);
        assert_eq!(report.alternate_ndr.mailbox_id, 7);
        let (parsed, original) =
            parse_journal_envelope(&report.bytes).map_err(|_| Denial::InvalidEnvelope)?;
        assert!(parsed == p1);
        assert_eq!(original, ORIGINAL);
        let wire = String::from_utf8_lossy(&report.bytes);
        let (headers, _) = wire.split_once("\r\n\r\n").ok_or(Denial::InvalidEnvelope)?;
        assert!(headers.contains("X-MS-Journal-Report:"));
        assert!(!headers.contains("example.test"));
        assert_eq!(
            first.participants().collect::<Vec<_>>(),
            [
                "sender@example.test",
                "delegate@example.test",
                "team@example.test",
                "copy@example.test",
                "blind@example.test",
                "blind@example.test",
            ]
        );
        Ok(())
    }

    #[test]
    fn stale_selection_and_foreign_identifiers_have_one_opaque_denial() {
        let p1 = metadata();
        for binding in [
            Binding {
                tenant_id: 90,
                ..BINDING
            },
            Binding {
                company_id: 91,
                ..BINDING
            },
            Binding {
                source_mailbox_id: 92,
                ..BINDING
            },
            Binding {
                rule_id: 93,
                ..BINDING
            },
            Binding {
                rule_revision: 4,
                ..BINDING
            },
            Binding {
                journal_mailbox_id: 94,
                ..BINDING
            },
            Binding {
                alternate_mailbox_id: 95,
                ..BINDING
            },
            Binding {
                mode: JournalFailureMode::FailClosedReject,
                ..BINDING
            },
        ] {
            let input = Request {
                binding,
                ..request(&p1)
            };
            assert_eq!(build(live(), input).err(), Some(Denial::Forbidden));
        }
        for journal in [true, false] {
            for field in 0..3 {
                let mut snapshot = live();
                let route = if journal {
                    &mut snapshot.journal
                } else {
                    &mut snapshot.alternate
                };
                match field {
                    0 => route.mailbox.tenant_id += 1,
                    1 => route.company_id += 1,
                    _ => route.mailbox.mailbox_id += 10,
                }
                assert_eq!(build(snapshot, request(&p1)).err(), Some(Denial::Forbidden));
            }
        }
    }

    #[test]
    fn nonpositive_identity_and_self_routing_fail_even_when_snapshots_agree() {
        let p1 = metadata();
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                company_id: -1,
                ..BINDING
            },
            Binding {
                source_mailbox_id: 0,
                ..BINDING
            },
            Binding {
                rule_id: 0,
                ..BINDING
            },
            Binding {
                rule_revision: -1,
                ..BINDING
            },
            Binding {
                journal_mailbox_id: 0,
                ..BINDING
            },
            Binding {
                alternate_mailbox_id: -1,
                ..BINDING
            },
            Binding {
                source_mailbox_id: 6,
                ..BINDING
            },
            Binding {
                source_mailbox_id: 7,
                ..BINDING
            },
            Binding {
                alternate_mailbox_id: 6,
                ..BINDING
            },
        ] {
            let mut snapshot = live();
            snapshot.binding = binding;
            for route in [&mut snapshot.journal, &mut snapshot.alternate] {
                route.mailbox.tenant_id = binding.tenant_id;
                route.company_id = binding.company_id;
            }
            snapshot.journal.mailbox.mailbox_id = binding.journal_mailbox_id;
            snapshot.alternate.mailbox.mailbox_id = binding.alternate_mailbox_id;
            assert!(build(
                snapshot,
                Request {
                    binding,
                    ..request(&p1)
                }
            )
            .is_err());
        }
    }

    #[test]
    fn incomplete_coverage_invalid_routes_and_participant_loops_fail_closed() {
        let p1 = metadata();
        for coverage in [None, Some(true)] {
            let snapshot = Snapshot {
                alternate_journaled: coverage,
                ..live()
            };
            assert_eq!(
                build(snapshot, request(&p1)).err(),
                Some(Denial::InvalidRoute)
            );
        }
        for address in [
            "",
            "a@invalid",
            "bad\r\n@example.test",
            "ARCHIVE@example.test",
        ] {
            let snapshot = Snapshot {
                alternate: target(7, address),
                ..live()
            };
            assert_eq!(
                build(snapshot, request(&p1)).err(),
                Some(Denial::InvalidRoute)
            );
        }
        let mut p1 = p1;
        p1.expanded[0].member = "member@example.test";
        for participant in [
            p1.sender,
            "DELEGATE@example.test",
            "team@example.test",
            "copy@example.test",
            "BLIND@example.test",
            "member@example.test",
        ] {
            for snapshot in [
                Snapshot {
                    journal: target(6, participant),
                    ..live()
                },
                Snapshot {
                    alternate: target(7, participant),
                    ..live()
                },
            ] {
                assert_eq!(
                    build(snapshot, request(&p1)).err(),
                    Some(Denial::InvalidEnvelope)
                );
            }
        }
    }

    #[test]
    fn rejects_missing_identity_recursion_injection_and_invalid_metadata() {
        let p1 = metadata();
        let input = request(&p1);
        for invalid in [
            Request {
                transport_id: OperationId([0; 16]),
                ..input
            },
            Request {
                already_journaled: true,
                ..input
            },
            Request {
                original: b"x-ms-journal-report:\r\n\r\nbody",
                ..input
            },
            Request {
                original: b"Subject: no separator\r\n",
                ..input
            },
            Request {
                original: b"",
                ..input
            },
        ] {
            assert_eq!(build(live(), invalid).err(), Some(Denial::InvalidEnvelope));
        }
        for invalid in [
            JournalEnvelope {
                sender: "x\r\nBcc: y@example.test",
                ..metadata()
            },
            JournalEnvelope {
                message_id: "<x@example.test>\r\n",
                ..metadata()
            },
            JournalEnvelope {
                timestamp_unix: u64::MAX,
                ..metadata()
            },
            JournalEnvelope {
                recipients: vec![],
                ..metadata()
            },
            JournalEnvelope {
                recipients: vec![Recipient::To("to@example.test"); MAX_RECIPIENTS],
                ..metadata()
            },
        ] {
            assert_eq!(
                build(live(), request(&invalid)).err(),
                Some(Denial::InvalidEnvelope)
            );
        }
    }

    #[test]
    fn persistence_limit_includes_mime_framing() -> Result<(), Denial> {
        assert_eq!(MAX_REPORT_BYTES, 104_857_600);
        let p1 = metadata();
        let input = request(&p1);
        let size = build(live(), input)?.report().bytes.len();
        assert!(build_bounded(live(), input, size).is_ok());
        for limit in [size - 1, ORIGINAL.len() - 1] {
            assert_eq!(
                build_bounded(live(), input, limit).err(),
                Some(Denial::ReportTooLarge)
            );
        }
        Ok(())
    }

    #[test]
    fn fail_closed_rule_never_offers_deferred_acknowledgement() -> Result<(), Denial> {
        let p1 = metadata();
        let binding = Binding {
            mode: JournalFailureMode::FailClosedReject,
            ..BINDING
        };
        let snapshot = Snapshot { binding, ..live() };
        for code in [FailureCode::Transient, FailureCode::Terminal] {
            let copy = build(
                snapshot,
                Request {
                    binding,
                    ..request(&p1)
                },
            )?;
            assert_eq!(
                copy.plan_failure(snapshot, code, NOW).err(),
                Some(Denial::RejectPrimary)
            );
        }
        Ok(())
    }

    #[test]
    fn deferred_failure_pins_exact_bytes_and_schedules_or_quarantines() -> Result<(), Denial> {
        let p1 = metadata();
        for (code, due, severity) in [
            (FailureCode::Transient, Some(NOW + 60), Severity::Warning),
            (FailureCode::Terminal, None, Severity::Critical),
        ] {
            let copy = build(live(), request(&p1))?;
            let digest: [u8; 32] = Sha256::digest(&copy.report().bytes).into();
            let pending = copy.plan_failure(live(), code, NOW)?;
            let DeadLetter { record, alert } = pending.letter();
            assert_eq!(record.tenant_id(), BINDING.tenant_id);
            assert_eq!(record.rule_id(), BINDING.rule_id);
            assert_eq!(record.journal_mailbox_id(), BINDING.journal_mailbox_id);
            assert_eq!(record.original_message_id(), p1.message_id);
            assert_eq!(record.report_sha256(), digest);
            assert_eq!(record.attempt_count(), 1);
            assert_eq!(record.next_retry_after_unix(), due);
            assert_eq!(record.retention_until_unix(), NOW + MAX_RETENTION_SECONDS);
            assert_eq!(alert.severity, severity);
            assert_eq!(alert.failure_code, code);
            assert!(pending.envelope().report().already_journaled);
        }
        Ok(())
    }

    fn receipt(pending: &PendingDeadLetter<'_>) -> CommitReceipt {
        CommitReceipt {
            binding: BINDING,
            transport_id: OperationId([1; 16]),
            report_sha256: pending.letter().record.report_sha256(),
            failure_code: FailureCode::Transient,
        }
    }

    #[test]
    fn only_a_matching_durable_commit_can_release_the_primary() -> Result<(), Denial> {
        let p1 = metadata();
        let pending =
            build(live(), request(&p1))?.plan_failure(live(), FailureCode::Transient, NOW)?;
        let proof = receipt(&pending);
        for wrong in [
            None,
            Some(CommitReceipt {
                transport_id: OperationId([2; 16]),
                ..proof
            }),
            Some(CommitReceipt {
                report_sha256: [0; 32],
                ..proof
            }),
            Some(CommitReceipt {
                failure_code: FailureCode::Terminal,
                ..proof
            }),
            Some(CommitReceipt {
                binding: Binding {
                    company_id: 99,
                    ..BINDING
                },
                ..proof
            }),
            Some(CommitReceipt {
                binding: Binding {
                    journal_mailbox_id: 99,
                    ..BINDING
                },
                ..proof
            }),
        ] {
            assert_eq!(
                pending.confirm_commit(live(), wrong),
                Err(Denial::UnconfirmedCommit)
            );
        }
        assert_eq!(pending.confirm_commit(live(), Some(proof)), Ok(()));
        Ok(())
    }

    #[test]
    fn revocation_blocks_build_failure_and_commit() -> Result<(), Denial> {
        let p1 = metadata();
        let input = request(&p1);
        let pending = build(live(), input)?.plan_failure(live(), FailureCode::Transient, NOW)?;
        for state in [
            State::Revoked,
            State::Disabled,
            State::Compromised,
            State::Quarantined,
        ] {
            for snapshot in [
                Snapshot { state, ..live() },
                Snapshot {
                    journal: Target {
                        state,
                        ..live().journal
                    },
                    ..live()
                },
                Snapshot {
                    alternate: Target {
                        state,
                        ..live().alternate
                    },
                    ..live()
                },
            ] {
                assert_eq!(build(snapshot, input).err(), Some(Denial::Forbidden));
                let copy = build(live(), input)?;
                assert_eq!(
                    copy.plan_failure(snapshot, FailureCode::Transient, NOW)
                        .err(),
                    Some(Denial::Forbidden)
                );
                assert_eq!(
                    pending.confirm_commit(snapshot, Some(receipt(&pending))),
                    Err(Denial::Forbidden)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn pinned_routes_and_rule_cannot_be_replaced_mid_delivery() -> Result<(), Denial> {
        let p1 = metadata();
        let copy = build(live(), request(&p1))?;
        for snapshot in [
            Snapshot {
                journal: target(6, "replacement@example.test"),
                ..live()
            },
            Snapshot {
                alternate: target(7, "replacement@example.test"),
                ..live()
            },
            Snapshot {
                alternate_journaled: None,
                ..live()
            },
            Snapshot {
                binding: Binding {
                    rule_revision: 6,
                    ..BINDING
                },
                ..live()
            },
        ] {
            assert!(copy.revalidate(snapshot).is_err());
        }
        let same = Snapshot {
            journal: target(6, "ARCHIVE@example.test"),
            ..live()
        };
        assert_eq!(copy.revalidate(same), Ok(()));
        Ok(())
    }
}
