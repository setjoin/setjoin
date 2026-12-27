//! G03 Stage 0 (#1122). In-memory acceptance evidence, never rollout authority.
//! The host supplies verified receipt digests, authenticated actors, the complete
//! pilot checklist and live configuration, and nondecreasing Unix seconds.
//! Keep raw artifacts, authorization, durable history and audit with the host.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest};

pub const MAX_RECORDS: usize = 4_096;
pub const MAX_REQUIREMENTS: usize = 256;
pub const MAX_LABEL_BYTES: usize = 128;
pub const MAX_TTL_SECS: i64 = 365 * 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PilotTarget {
    pub tenant_id: i64,
    pub build_version: String,
    /// Canonical flag snapshot including its value, e.g. "feature.chat=on".
    pub feature_flag: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Requirement {
    pub scenario: String,
    pub role: String,
}

fn valid_label(value: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&value.len())
        && value.trim() == value
        && !value.contains(char::is_control)
}

impl PilotTarget {
    fn valid(&self) -> bool {
        self.tenant_id > 0 && valid_label(&self.build_version) && valid_label(&self.feature_flag)
    }
}

impl Requirement {
    fn valid(&self) -> bool {
        valid_label(&self.scenario) && valid_label(&self.role)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Pass,
    Fail,
    Exception,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Submission {
    /// Stable reference to the original receipt, unique across the ledger.
    pub receipt: Digest,
    pub target: PilotTarget,
    pub requirement: Requirement,
    pub outcome: Outcome,
    pub submitter: ActorId,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Approve,
    Reject,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review {
    pub reviewer: ActorId,
    pub decision: Decision,
    pub reviewed_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Closure {
    Withdrawn { actor: ActorId, at: i64 },
    Expired,
    NeedsReverification { since: i64 },
}

/// A closure is terminal and preserves both the original outcome and review.
#[derive(Debug, Eq, PartialEq)]
pub struct Record {
    pub submission: Submission,
    pub submitted_at: i64,
    pub review: Option<Review>,
    pub closure: Option<Closure>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerError {
    InvalidScope,
    InvalidReceipt,
    DuplicateReceipt,
    LedgerFull,
    TooManyRequirements,
    InvalidTime,
    NotFound,
    SelfReview,
    AlreadyReviewed,
    Closed(Closure),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Check<'a> {
    target: &'a PilotTarget,
    pub requirement: &'a Requirement,
    /// None means this tenant has no evidence for the scenario and role.
    pub record: Option<&'a Record>,
}

impl Check<'_> {
    pub fn passed(&self) -> bool {
        self.record.is_some_and(|record| {
            &record.submission.target == self.target
                && &record.submission.requirement == self.requirement
                && record.closure.is_none()
                && record.submission.outcome == Outcome::Pass
                && record.review.is_some_and(|r| {
                    r.decision == Decision::Approve && r.reviewer != record.submission.submitter
                })
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Readiness<'a> {
    checks: Vec<Check<'a>>,
}

impl<'a> Readiness<'a> {
    pub fn checks(&self) -> &[Check<'a>] {
        &self.checks
    }

    pub fn can_promote(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(Check::passed)
    }
}

/// Submission order breaks timestamp ties. Retain closed receipts to prevent
/// rebinding them to another tenant, requirement, configuration or outcome.
#[derive(Default)]
pub struct EvidenceLedger {
    records: Vec<Record>,
    now: i64,
}

impl EvidenceLedger {
    pub fn record(&self, tenant_id: i64, receipt: Digest) -> Option<&Record> {
        self.records
            .iter()
            .find(|r| r.submission.target.tenant_id == tenant_id && r.submission.receipt == receipt)
    }

    /// Close due receipts at the exclusive deadline, even without a sweep
    /// by the host. Every transition and readiness check advances this clock.
    pub fn expire(&mut self, now: i64) -> Result<(), LedgerError> {
        if !(self.now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(LedgerError::InvalidTime);
        }
        self.now = now;
        for record in &mut self.records {
            if record.closure.is_none() && now >= record.submission.expires_at {
                record.closure = Some(Closure::Expired);
            }
        }
        Ok(())
    }

    pub fn submit(&mut self, submission: Submission, now: i64) -> Result<(), LedgerError> {
        if !submission.target.valid() || !submission.requirement.valid() {
            return Err(LedgerError::InvalidScope);
        }
        if submission.receipt.0 == [0; 32] {
            return Err(LedgerError::InvalidReceipt);
        }
        if submission.expires_at <= now
            || submission.expires_at > MAX_UNIX_SECONDS
            || submission
                .expires_at
                .checked_sub(now)
                .is_none_or(|ttl| ttl > MAX_TTL_SECS)
        {
            return Err(LedgerError::InvalidTime);
        }
        if self.records.len() >= MAX_RECORDS {
            return Err(LedgerError::LedgerFull);
        }
        if self
            .records
            .iter()
            .any(|r| r.submission.receipt == submission.receipt)
        {
            return Err(LedgerError::DuplicateReceipt);
        }
        self.expire(now)?;
        self.records.push(Record {
            submission,
            submitted_at: now,
            review: None,
            closure: None,
        });
        Ok(())
    }

    fn open_record(
        &mut self,
        tenant_id: i64,
        receipt: Digest,
        now: i64,
    ) -> Result<&mut Record, LedgerError> {
        if tenant_id <= 0 {
            return Err(LedgerError::InvalidScope);
        }
        let index = self
            .records
            .iter()
            .position(|r| {
                r.submission.target.tenant_id == tenant_id && r.submission.receipt == receipt
            })
            .ok_or(LedgerError::NotFound)?;
        self.expire(now)?;
        let record = self.records.get_mut(index).ok_or(LedgerError::NotFound)?;
        if let Some(closure) = record.closure {
            return Err(LedgerError::Closed(closure));
        }
        Ok(record)
    }

    pub fn review(
        &mut self,
        tenant_id: i64,
        receipt: Digest,
        reviewer: ActorId,
        decision: Decision,
        now: i64,
    ) -> Result<(), LedgerError> {
        let record = self.open_record(tenant_id, receipt, now)?;
        if reviewer == record.submission.submitter {
            return Err(LedgerError::SelfReview);
        }
        if record.review.is_some() {
            return Err(LedgerError::AlreadyReviewed);
        }
        record.review = Some(Review {
            reviewer,
            decision,
            reviewed_at: now,
        });
        Ok(())
    }

    pub fn withdraw(
        &mut self,
        tenant_id: i64,
        receipt: Digest,
        actor: ActorId,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.open_record(tenant_id, receipt, now)?.closure =
            Some(Closure::Withdrawn { actor, at: now });
        Ok(())
    }

    /// Supply the live target, never a hypothetical preview. A configuration
    /// change invalidates all open receipts for this tenant, even for items
    /// omitted from this checklist. Rolling back cannot restore approval.
    pub fn pilot_readiness<'a>(
        &'a mut self,
        target: &'a PilotTarget,
        required: &'a [Requirement],
        now: i64,
    ) -> Result<Readiness<'a>, LedgerError> {
        if required.len() > MAX_REQUIREMENTS {
            return Err(LedgerError::TooManyRequirements);
        }
        if !target.valid() || required.iter().any(|item| !item.valid()) {
            return Err(LedgerError::InvalidScope);
        }
        self.expire(now)?;
        for record in &mut self.records {
            let original = &record.submission.target;
            if original.tenant_id == target.tenant_id
                && original != target
                && record.closure.is_none()
            {
                record.closure = Some(Closure::NeedsReverification { since: now });
            }
        }

        // Never fall back to an older pass after a newer failure or withdrawal.
        let checks = required
            .iter()
            .map(|requirement| Check {
                target,
                requirement,
                record: self.records.iter().rev().find(|r| {
                    r.submission.target.tenant_id == target.tenant_id
                        && &r.submission.requirement == requirement
                }),
            })
            .collect();
        Ok(Readiness { checks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn evidence(id: u8) -> Submission {
        Submission {
            receipt: Digest([id; 32]),
            target: PilotTarget {
                tenant_id: 1,
                build_version: "build-42".into(),
                feature_flag: "feature.chat=on".into(),
            },
            requirement: Requirement {
                scenario: "C-03".into(),
                role: "member".into(),
            },
            outcome: Outcome::Pass,
            submitter: actor(10),
            expires_at: 100,
        }
    }

    fn approve(ledger: &mut EvidenceLedger, item: &Submission, now: i64) {
        ledger.submit(item.clone(), now).unwrap();
        ledger
            .review(
                item.target.tenant_id,
                item.receipt,
                actor(20),
                Decision::Approve,
                now,
            )
            .unwrap();
    }

    fn ready(ledger: &mut EvidenceLedger, item: &Submission, now: i64) -> bool {
        ledger
            .pilot_readiness(&item.target, std::slice::from_ref(&item.requirement), now)
            .unwrap()
            .can_promote()
    }

    #[test]
    fn needs_one_independent_review_and_retains_the_trace() {
        let mut ledger = EvidenceLedger::default();
        let item = evidence(1);
        ledger.submit(item.clone(), 10).unwrap();
        assert!(!ready(&mut ledger, &item, 10));
        assert_eq!(
            ledger.review(1, item.receipt, item.submitter, Decision::Approve, 11),
            Err(LedgerError::SelfReview)
        );
        assert!(!ready(&mut ledger, &item, 11));
        ledger
            .review(1, item.receipt, actor(20), Decision::Approve, 12)
            .unwrap();
        assert_eq!(
            ledger.review(1, item.receipt, actor(30), Decision::Reject, 13),
            Err(LedgerError::AlreadyReviewed)
        );
        assert!(ready(&mut ledger, &item, 13));
        assert_eq!(
            ledger.record(1, item.receipt),
            Some(&Record {
                submission: item,
                submitted_at: 10,
                review: Some(Review {
                    reviewer: actor(20),
                    decision: Decision::Approve,
                    reviewed_at: 12,
                }),
                closure: None,
            })
        );
    }

    #[test]
    fn missing_items_and_empty_checklists_block_the_whole_pilot() {
        let mut ledger = EvidenceLedger::default();
        let first = evidence(1);
        let mut second = evidence(2);
        second.requirement.role = "owner".into();
        let mut third = evidence(3);
        third.requirement.scenario = "C-04".into();
        let required = [
            first.requirement.clone(),
            second.requirement.clone(),
            third.requirement.clone(),
        ];
        approve(&mut ledger, &first, 10);
        assert!(!ledger
            .pilot_readiness(&first.target, &[], 10)
            .unwrap()
            .can_promote());
        let report = ledger
            .pilot_readiness(&first.target, &required, 10)
            .unwrap();
        assert!(!report.can_promote());
        assert_eq!(report.checks().len(), 3);
        assert!(report.checks()[0].passed());
        assert_eq!(report.checks()[1].record, None);
        assert_eq!(report.checks()[2].record, None);
        approve(&mut ledger, &second, 11);
        approve(&mut ledger, &third, 12);
        assert!(ledger
            .pilot_readiness(&first.target, &required, 12)
            .unwrap()
            .can_promote());
    }

    #[test]
    fn other_tenants_cannot_read_review_withdraw_or_count_a_receipt() {
        let mut ledger = EvidenceLedger::default();
        let item = evidence(1);
        ledger.submit(item.clone(), 1).unwrap();
        assert_eq!(ledger.record(2, item.receipt), None);
        assert_eq!(
            ledger.review(2, item.receipt, actor(20), Decision::Approve, 2),
            Err(LedgerError::NotFound)
        );
        assert_eq!(
            ledger.withdraw(2, item.receipt, actor(20), 2),
            Err(LedgerError::NotFound)
        );
        ledger
            .review(1, item.receipt, actor(20), Decision::Approve, 3)
            .unwrap();
        let mut other = item.clone();
        other.target.tenant_id = 2;
        assert!(!ready(&mut ledger, &other, 4));
        other.target.build_version = "other".into();
        assert!(!ready(&mut ledger, &other, 5));
        assert!(ready(&mut ledger, &item, 5));
    }

    #[test]
    fn a_receipt_cannot_be_rebound_even_after_withdrawal() {
        let mut ledger = EvidenceLedger::default();
        let mut item = evidence(1);
        item.outcome = Outcome::Exception;
        approve(&mut ledger, &item, 1);
        ledger.withdraw(1, item.receipt, actor(10), 2).unwrap();
        for change in 0..6 {
            let mut replay = item.clone();
            match change {
                0 => replay.target.tenant_id = 2,
                1 => replay.requirement.scenario = "C-04".into(),
                2 => replay.requirement.role = "owner".into(),
                3 => replay.target.build_version = "build-43".into(),
                4 => replay.target.feature_flag = "feature.chat=off".into(),
                _ => replay.outcome = Outcome::Pass,
            }
            assert_eq!(ledger.submit(replay, 3), Err(LedgerError::DuplicateReceipt));
        }
        assert_eq!(ledger.record(1, item.receipt).unwrap().submission, item);
    }

    #[test]
    fn reviewed_failures_exceptions_and_rejected_passes_never_promote() {
        let mut ledger = EvidenceLedger::default();
        for (id, outcome) in [(1, Outcome::Exception), (2, Outcome::Fail)] {
            let mut item = evidence(id);
            item.outcome = outcome;
            approve(&mut ledger, &item, 10);
            assert!(!ready(&mut ledger, &item, 10));
        }
        let pass = evidence(3);
        ledger.submit(pass.clone(), 10).unwrap();
        ledger
            .review(1, pass.receipt, actor(20), Decision::Reject, 10)
            .unwrap();
        assert!(!ready(&mut ledger, &pass, 10));
    }

    #[test]
    fn withdrawal_preserves_review_and_never_restores_an_older_pass() {
        let mut ledger = EvidenceLedger::default();
        let item = evidence(2);
        approve(&mut ledger, &evidence(1), 1);
        approve(&mut ledger, &item, 1);
        ledger.withdraw(1, item.receipt, actor(30), 2).unwrap();
        let closure = Closure::Withdrawn {
            actor: actor(30),
            at: 2,
        };
        assert!(!ready(&mut ledger, &item, 3));
        let record = ledger.record(1, item.receipt).unwrap();
        assert_eq!(record.closure, Some(closure));
        assert_eq!(record.review.unwrap().reviewer, actor(20));
        assert_eq!(
            ledger.withdraw(1, item.receipt, actor(10), 4),
            Err(LedgerError::Closed(closure))
        );
        assert_eq!(
            ledger.review(1, item.receipt, actor(20), Decision::Approve, 4),
            Err(LedgerError::Closed(closure))
        );
        ledger.expire(100).unwrap();
        assert_eq!(
            ledger.record(1, item.receipt).unwrap().closure,
            Some(closure)
        );
    }

    #[test]
    fn deadline_is_exclusive_even_without_an_explicit_sweep() {
        let mut ledger = EvidenceLedger::default();
        let item = evidence(1);
        approve(&mut ledger, &item, 1);
        assert!(ready(&mut ledger, &item, 99));
        assert!(!ready(&mut ledger, &item, 100));
        assert_eq!(
            ledger.record(1, item.receipt).unwrap().closure,
            Some(Closure::Expired)
        );
        assert_eq!(ledger.expire(99), Err(LedgerError::InvalidTime));
        assert_eq!(
            ledger.withdraw(1, item.receipt, actor(10), 101),
            Err(LedgerError::Closed(Closure::Expired))
        );
    }

    #[test]
    fn late_review_cannot_rescue_pending_evidence() {
        let mut ledger = EvidenceLedger::default();
        let item = evidence(1);
        ledger.submit(item.clone(), 1).unwrap();
        assert_eq!(
            ledger.review(1, item.receipt, actor(20), Decision::Approve, 100),
            Err(LedgerError::Closed(Closure::Expired))
        );
        assert!(!ready(&mut ledger, &item, 100));
        assert_eq!(ledger.record(1, item.receipt).unwrap().review, None);
    }

    #[test]
    fn build_or_flag_changes_require_a_new_receipt_and_review_even_after_rollback() {
        for change_build in [true, false] {
            let mut ledger = EvidenceLedger::default();
            let item = evidence(1);
            approve(&mut ledger, &item, 1);
            let mut next = evidence(2);
            if change_build {
                next.target.build_version = "build-43".into();
            } else {
                next.target.feature_flag = "feature.chat=off".into();
            }
            assert!(!ready(&mut ledger, &next, 2));
            assert!(!ready(&mut ledger, &item, 3));
            assert_eq!(
                ledger.record(1, item.receipt).unwrap().closure,
                Some(Closure::NeedsReverification { since: 2 })
            );
            ledger.submit(next.clone(), 4).unwrap();
            assert!(!ready(&mut ledger, &next, 4));
            ledger
                .review(1, next.receipt, actor(20), Decision::Approve, 5)
                .unwrap();
            assert!(ready(&mut ledger, &next, 5));
        }
    }

    #[test]
    fn full_ledger_retains_closed_receipts_and_rejects_new_ones() {
        let mut ledger = EvidenceLedger::default();
        for id in 1..=MAX_RECORDS {
            let mut item = evidence(1);
            let bytes = id.to_le_bytes();
            item.receipt.0[..bytes.len()].copy_from_slice(&bytes);
            ledger.submit(item, 1).unwrap();
        }
        ledger.expire(100).unwrap();
        let mut extra = evidence(2);
        extra.expires_at = 200;
        assert_eq!(ledger.submit(extra, 101), Err(LedgerError::LedgerFull));
        assert_eq!(ledger.records.len(), MAX_RECORDS);
        assert_eq!(ledger.now, 100);
    }

    #[test]
    fn oversized_checklist_is_rejected_before_validation_or_expiry() {
        let mut ledger = EvidenceLedger::default();
        let item = evidence(1);
        approve(&mut ledger, &item, 1);
        let mut required = vec![item.requirement.clone(); MAX_REQUIREMENTS];
        let report = ledger.pilot_readiness(&item.target, &required, 2).unwrap();
        assert_eq!(report.checks().len(), MAX_REQUIREMENTS);
        required.push(item.requirement.clone());
        required[0].role.clear();
        assert_eq!(
            ledger.pilot_readiness(&item.target, &required, 100),
            Err(LedgerError::TooManyRequirements)
        );
        assert!(ready(&mut ledger, &item, 3));
    }

    #[test]
    fn all_labels_are_bounded_in_utf8_bytes() {
        let limit = "é".repeat(MAX_LABEL_BYTES / 2);
        assert!(valid_label(&limit));
        for field in 0..4 {
            let mut item = evidence(1);
            let label = match field {
                0 => &mut item.target.build_version,
                1 => &mut item.target.feature_flag,
                2 => &mut item.requirement.scenario,
                _ => &mut item.requirement.role,
            };
            *label = format!("{limit}x");
            assert_eq!(
                EvidenceLedger::default().submit(item, 1),
                Err(LedgerError::InvalidScope)
            );
        }
    }

    #[test]
    fn expiry_and_clock_respect_lifetime_and_unix_bounds() {
        let mut ledger = EvidenceLedger::default();
        let mut item = evidence(1);
        let start = MAX_UNIX_SECONDS - MAX_TTL_SECS;
        for (now, end) in [
            (start - 1, MAX_UNIX_SECONDS),
            (1, i64::MAX),
            (i64::MIN, 1),
            (MAX_UNIX_SECONDS, MAX_UNIX_SECONDS + 1),
        ] {
            item.expires_at = end;
            assert_eq!(
                ledger.submit(item.clone(), now),
                Err(LedgerError::InvalidTime)
            );
        }
        item.expires_at = MAX_UNIX_SECONDS;
        ledger.submit(item.clone(), start).unwrap();
        assert_eq!(
            ledger.expire(MAX_UNIX_SECONDS + 1),
            Err(LedgerError::InvalidTime)
        );
        assert_eq!(ledger.record(1, item.receipt).unwrap().closure, None);
        ledger.expire(MAX_UNIX_SECONDS).unwrap();
        assert_eq!(
            ledger.record(1, item.receipt).unwrap().closure,
            Some(Closure::Expired)
        );
    }

    #[test]
    fn invalid_scope_and_missing_receipts_cannot_advance_the_clock() {
        let mut ledger = EvidenceLedger::default();
        let item = evidence(1);
        ledger.submit(item.clone(), 1).unwrap();
        for tenant in [0, -1] {
            assert_eq!(
                ledger.withdraw(tenant, item.receipt, actor(10), 100),
                Err(LedgerError::InvalidScope)
            );
        }
        assert_eq!(
            ledger.review(2, item.receipt, actor(20), Decision::Approve, 100),
            Err(LedgerError::NotFound)
        );
        assert_eq!(
            ledger.withdraw(1, evidence(2).receipt, actor(10), 100),
            Err(LedgerError::NotFound)
        );
        ledger
            .review(1, item.receipt, actor(20), Decision::Approve, 2)
            .unwrap();
        assert!(ready(&mut ledger, &item, 2));
    }

    #[test]
    fn invalid_inputs_are_rejected_before_they_can_change_readiness() {
        let mut ledger = EvidenceLedger::default();
        assert_eq!(
            ledger.submit(evidence(0), 1),
            Err(LedgerError::InvalidReceipt)
        );
        assert_eq!(
            ledger.submit(evidence(1), 100),
            Err(LedgerError::InvalidTime)
        );
        let item = evidence(1);
        approve(&mut ledger, &item, 1);
        let mut invalid = evidence(2);
        invalid.requirement.role = " ".into();
        assert_eq!(ledger.submit(invalid, 2), Err(LedgerError::InvalidScope));
        let mut target = item.target.clone();
        target.feature_flag.clear();
        assert_eq!(
            ledger.pilot_readiness(&target, &[], 2),
            Err(LedgerError::InvalidScope)
        );
        assert!(ready(&mut ledger, &item, 2));
    }
}
