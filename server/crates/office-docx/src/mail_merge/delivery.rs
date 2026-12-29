//! B12 (#1172). Single-writer delivery simulator. Only the private in-memory
//! sink can consume a submission. No payload bytes or transport integration.

use std::collections::BTreeMap;

use super::{
    generate::push_lp_str, sha256_hex, ApprovalContext, ApprovalDecision, ApprovalError,
    ApprovalSnapshot, BatchApproval, BatchOutputLimits, MailMergeBatchResult,
};

pub const MAX_WAVE: usize = 64;
pub const MAX_OUTSTANDING: usize = 64;
pub const MAX_ATTEMPTS: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryError {
    Approval(ApprovalError),
    SnapshotMismatch,
    Expired,
    InvalidTransition,
    LimitExceeded,
    InvalidReceipt,
}

impl From<ApprovalError> for DeliveryError {
    fn from(value: ApprovalError) -> Self {
        Self::Approval(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    Unconfirmed,
    Running,
    Paused,
    Stopped,
    Cancelled,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientState {
    Pending,
    InFlight,
    Unknown,
    Succeeded,
    Failed,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryCounts {
    pub pending: usize,
    pub in_flight: usize,
    pub unknown: usize,
    pub succeeded: usize,
    pub failed: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecipientReport {
    pub row_index: usize,
    pub recipient: String,
    pub content_sha256: String,
    pub key: String,
    pub attempts: u8,
    pub state: RecipientState,
}

/// Synthetic events, including the difference between an unseen acceptance
/// and a timeout before acceptance. The dispatcher sees both as Unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntheticOutcome {
    Accepted,
    Rejected,
    ReceiptLost,
    Timeout,
    Disconnected,
    InFlight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    Pause,
    Stop,
    Cancel,
}

/// Sample trusted live inputs immediately before each new submission.
pub enum Dispatch<'a> {
    Submit {
        context: &'a ApprovalContext,
        now: u64,
        outcome: SyntheticOutcome,
    },
    Halt(Halt),
    Revoke {
        actor_id: u128,
        context: &'a ApprovalContext,
    },
}

#[derive(Debug)]
struct Receipt {
    attempt: u8,
    outcome: SyntheticOutcome,
    // A duplicate request must recover the last verified result even if
    // the original reply was lost. Late evidence stays hidden until lookup.
    state: RecipientState,
}

impl SyntheticOutcome {
    fn observed(self) -> RecipientState {
        match self {
            Self::Accepted => RecipientState::Succeeded,
            Self::Rejected => RecipientState::Failed,
            Self::InFlight => RecipientState::InFlight,
            _ => RecipientState::Unknown,
        }
    }
}

impl Receipt {
    fn verify(&mut self) -> RecipientState {
        self.state = match self.outcome {
            SyntheticOutcome::ReceiptLost => RecipientState::Succeeded,
            SyntheticOutcome::Timeout if self.attempt < MAX_ATTEMPTS => RecipientState::Pending,
            SyntheticOutcome::Timeout => RecipientState::Failed,
            _ => self.outcome.observed(),
        };
        self.state
    }
}

/// One non-evicting ledger per batch. Keep it across duplicate requests.
/// The snapshot pins the namespace only. It cannot authorize a submission.
pub struct SyntheticSink {
    snapshot: String,
    expires_at: u64,
    closed: bool,
    capacity: usize,
    ledger: BTreeMap<String, Receipt>,
}

impl SyntheticSink {
    /// The trusted caller supplies the original approval deadline in the
    /// same time units as `now`. Never renew it when retrying a request.
    pub fn new(
        snapshot: &ApprovalSnapshot,
        expires_at: u64,
        capacity: usize,
    ) -> Result<Self, DeliveryError> {
        if capacity == 0 || capacity > BatchOutputLimits::default().max_rows {
            return Err(DeliveryError::LimitExceeded);
        }
        if snapshot.sha256.len() != 64 {
            return Err(DeliveryError::SnapshotMismatch);
        }
        Ok(Self {
            snapshot: snapshot.sha256.clone(),
            expires_at,
            closed: false,
            capacity,
            ledger: BTreeMap::new(),
        })
    }

    /// Actual accepted keys, including acceptances whose receipt was lost.
    pub fn delivered(&self) -> impl Iterator<Item = &str> {
        self.ledger.iter().filter_map(|(key, receipt)| {
            matches!(
                receipt.outcome,
                SyntheticOutcome::Accepted | SyntheticOutcome::ReceiptLost
            )
            .then_some(key.as_str())
        })
    }

    pub fn submissions(&self) -> usize {
        self.ledger.values().map(|r| usize::from(r.attempt)).sum()
    }
}

// Deliberately closed to external transport implementations.
trait IsolatedSink {
    fn submit(
        &mut self,
        row: &RecipientReport,
        outcome: SyntheticOutcome,
    ) -> Result<RecipientState, DeliveryError>;
    fn lookup(&mut self, row: &RecipientReport) -> Result<RecipientState, DeliveryError>;
}

impl IsolatedSink for SyntheticSink {
    fn submit(
        &mut self,
        row: &RecipientReport,
        outcome: SyntheticOutcome,
    ) -> Result<RecipientState, DeliveryError> {
        if row.attempts >= MAX_ATTEMPTS {
            return Err(DeliveryError::LimitExceeded);
        }
        if let Some(previous) = self.ledger.get(&row.key) {
            // A duplicate cannot replace an acceptance or outstanding attempt.
            if previous.attempt != row.attempts || previous.state != RecipientState::Pending {
                return Err(DeliveryError::InvalidReceipt);
            }
        } else if self.ledger.len() >= self.capacity || row.attempts != 0 {
            return Err(DeliveryError::LimitExceeded);
        }
        let state = outcome.observed();
        let receipt = Receipt {
            attempt: row.attempts + 1,
            outcome,
            state,
        };
        self.ledger.insert(row.key.clone(), receipt);
        Ok(state)
    }

    fn lookup(&mut self, row: &RecipientReport) -> Result<RecipientState, DeliveryError> {
        self.ledger
            .get_mut(&row.key)
            .filter(|r| r.attempt == row.attempts)
            .map(Receipt::verify)
            .ok_or(DeliveryError::InvalidReceipt)
    }
}

pub struct BatchDelivery<'a> {
    approval: BatchApproval,
    sink: &'a mut SyntheticSink,
    status: DeliveryStatus,
    rows: Vec<RecipientReport>,
}

impl<'a> BatchDelivery<'a> {
    pub fn new(
        approval: BatchApproval,
        sink: &'a mut SyntheticSink,
    ) -> Result<Self, DeliveryError> {
        if approval.snapshot().sha256 != sink.snapshot {
            return Err(DeliveryError::SnapshotMismatch);
        }
        if sink.closed {
            return Err(DeliveryError::InvalidTransition);
        }
        Ok(Self {
            approval,
            sink,
            status: DeliveryStatus::Unconfirmed,
            rows: Vec::new(),
        })
    }

    pub fn status(&self) -> DeliveryStatus {
        self.status
    }

    pub fn recipients(&self) -> &[RecipientReport] {
        &self.rows
    }

    pub fn sink(&self) -> &SyntheticSink {
        self.sink
    }

    pub fn counts(&self) -> DeliveryCounts {
        let mut counts = DeliveryCounts::default();
        for row in &self.rows {
            match row.state {
                RecipientState::Pending => counts.pending += 1,
                RecipientState::InFlight => counts.in_flight += 1,
                RecipientState::Unknown => counts.unknown += 1,
                RecipientState::Succeeded => counts.succeeded += 1,
                RecipientState::Failed => counts.failed += 1,
            }
        }
        counts
    }

    fn block(&mut self) {
        self.sink.closed = true;
        self.status = DeliveryStatus::Blocked;
    }

    fn authorize(
        &mut self,
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
        now: u64,
    ) -> Result<(), DeliveryError> {
        if now >= self.sink.expires_at {
            self.block();
            return Err(DeliveryError::Expired);
        }
        self.check_release(context, batch)
    }

    fn check_release(
        &mut self,
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
    ) -> Result<(), DeliveryError> {
        if let Err(error) = self.approval.check_release(context, batch) {
            self.block();
            return Err(error.into());
        }
        Ok(())
    }

    /// Separate human action after B11. The operator must return the exact
    /// digest displayed for the reviewed batch, including any draft edits.
    pub fn confirm(
        &mut self,
        actor_id: u128,
        displayed_sha256: &str,
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
        now: u64,
    ) -> Result<(), DeliveryError> {
        if self.status != DeliveryStatus::Unconfirmed {
            return Err(DeliveryError::InvalidTransition);
        }
        self.authorize(context, batch, now)?;
        if actor_id != context.initiator_id {
            return Err(ApprovalError::WrongActor.into());
        }
        if displayed_sha256 != self.sink.snapshot {
            return Err(DeliveryError::SnapshotMismatch);
        }
        if batch.rows.len() > self.sink.capacity {
            return Err(DeliveryError::LimitExceeded);
        }

        self.rows = batch
            .rows
            .iter()
            .map(|row| {
                let item = row.item.as_ref().ok_or(ApprovalError::InvalidBatch)?;
                let mut bytes = b"setjoin/mail-merge/delivery/v1\0".to_vec();
                push_lp_str(&mut bytes, displayed_sha256);
                push_lp_str(&mut bytes, &item.recipient_email.to_ascii_lowercase());
                push_lp_str(&mut bytes, &item.draft.content_sha256);
                let key = sha256_hex(&bytes);
                let previous = self.sink.ledger.get(&key);
                Ok(RecipientReport {
                    row_index: row.row_index,
                    recipient: item.recipient_email.clone(),
                    content_sha256: item.draft.content_sha256.clone(),
                    key,
                    attempts: previous.map_or(0, |r| r.attempt),
                    state: previous.map_or(RecipientState::Pending, |r| r.state),
                })
            })
            .collect::<Result<_, ApprovalError>>()?;
        self.status = DeliveryStatus::Running;
        Ok(())
    }

    pub fn halt(&mut self, halt: Halt) -> Result<(), DeliveryError> {
        use DeliveryStatus::*;
        self.status = match (self.status, halt) {
            (Running, Halt::Pause) => Paused,
            (Running | Paused, Halt::Stop) => Stopped,
            (Unconfirmed | Running | Paused | Stopped, Halt::Cancel) => {
                self.sink.closed = true;
                Cancelled
            }
            _ => return Err(DeliveryError::InvalidTransition),
        };
        Ok(())
    }

    pub fn resume(
        &mut self,
        actor_id: u128,
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
        now: u64,
    ) -> Result<(), DeliveryError> {
        if !matches!(
            self.status,
            DeliveryStatus::Paused | DeliveryStatus::Stopped
        ) {
            return Err(DeliveryError::InvalidTransition);
        }
        self.authorize(context, batch, now)?;
        if actor_id != context.initiator_id {
            return Err(ApprovalError::WrongActor.into());
        }
        self.status = DeliveryStatus::Running;
        Ok(())
    }

    pub fn revoke(
        &mut self,
        actor_id: u128,
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
    ) -> Result<(), DeliveryError> {
        if self.sink.closed {
            return Err(DeliveryError::InvalidTransition);
        }
        let result = self
            .approval
            .decide(actor_id, ApprovalDecision::Revoke, context, batch);
        if result != Err(ApprovalError::WrongActor) {
            self.block();
        }
        result.map_err(Into::into)
    }

    /// Returns new submissions in this wave. A later error never rolls back
    /// earlier submissions. Inspect recipients() even after an interrupted wave.
    pub fn dispatch<'c>(
        &mut self,
        batch: &MailMergeBatchResult,
        limit: usize,
        mut next: impl FnMut(usize) -> Dispatch<'c>,
    ) -> Result<usize, DeliveryError> {
        if self.status != DeliveryStatus::Running {
            return Err(DeliveryError::InvalidTransition);
        }
        if limit == 0 || limit > MAX_WAVE {
            return Err(DeliveryError::LimitExceeded);
        }
        // Observe edits even when a pause or outstanding receipts prevent
        // the first submission. The batch is immutable for the whole wave.
        let approved = self.approval.snapshot().context.clone();
        self.check_release(&approved, batch)?;
        let counts = self.counts();
        let mut outstanding = counts.in_flight + counts.unknown;
        let mut submitted = 0;
        for index in 0..self.rows.len() {
            if submitted == limit || outstanding >= MAX_OUTSTANDING {
                break;
            }
            let row = &self.rows[index];
            if row.state != RecipientState::Pending {
                continue;
            }
            let (context, now, outcome) = match next(row.row_index) {
                Dispatch::Submit {
                    context,
                    now,
                    outcome,
                } => (context, now, outcome),
                Dispatch::Halt(halt) => {
                    self.halt(halt)?;
                    break;
                }
                Dispatch::Revoke { actor_id, context } => {
                    self.revoke(actor_id, context, batch)?;
                    break;
                }
            };
            // Compare live authority and expiry before every submission.
            if context != &approved || now >= self.sink.expires_at {
                self.authorize(context, batch, now)?;
            }
            let row = &mut self.rows[index];
            row.state = self.sink.submit(row, outcome)?;
            row.attempts += 1;
            if matches!(
                row.state,
                RecipientState::InFlight | RecipientState::Unknown
            ) {
                outstanding += 1;
            }
            submitted += 1;
        }
        Ok(submitted)
    }

    /// Simulate late sink evidence. False means definitive non-acceptance,
    /// never a missing reply. A matching query is still required before
    /// the local result can advance.
    pub fn settle(&mut self, key: &str, attempt: u8, accepted: bool) -> Result<(), DeliveryError> {
        let receipt = self
            .sink
            .ledger
            .get_mut(key)
            .filter(|r| {
                r.attempt == attempt
                    && matches!(
                        r.outcome,
                        SyntheticOutcome::InFlight | SyntheticOutcome::Disconnected
                    )
            })
            .ok_or(DeliveryError::InvalidReceipt)?;
        receipt.outcome = if accepted {
            SyntheticOutcome::Accepted
        } else {
            SyntheticOutcome::Timeout
        };
        Ok(())
    }

    /// Available after any halt. Definitive absence alone can reopen a row.
    pub fn reconcile(&mut self, row_index: usize) -> Result<RecipientState, DeliveryError> {
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.row_index == row_index)
            .ok_or(DeliveryError::InvalidReceipt)?;
        if matches!(
            row.state,
            RecipientState::Unknown | RecipientState::InFlight
        ) {
            row.state = self.sink.lookup(row)?;
        }
        Ok(row.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sink_rejects_duplicate_attempts_and_never_evicts_an_acceptance() {
        let mut sink = SyntheticSink {
            snapshot: sha256_hex(b"snapshot"),
            expires_at: 10,
            closed: false,
            capacity: 1,
            ledger: BTreeMap::new(),
        };
        let mut row = RecipientReport {
            row_index: 2,
            recipient: "user@example.test".into(),
            content_sha256: sha256_hex(b"content"),
            key: sha256_hex(b"first"),
            attempts: 0,
            state: RecipientState::Pending,
        };
        let accepted = SyntheticOutcome::Accepted;
        assert_eq!(
            sink.submit(&row, SyntheticOutcome::ReceiptLost),
            Ok(RecipientState::Unknown)
        );
        assert_eq!(sink.lookup(&row), Err(DeliveryError::InvalidReceipt));
        row.attempts = 1;
        assert_eq!(
            sink.submit(&row, accepted),
            Err(DeliveryError::InvalidReceipt)
        );
        assert_eq!(sink.lookup(&row), Ok(RecipientState::Succeeded));
        assert_eq!(
            sink.submit(&row, accepted),
            Err(DeliveryError::InvalidReceipt)
        );
        row.attempts = u8::MAX;
        assert_eq!(
            sink.submit(&row, accepted),
            Err(DeliveryError::LimitExceeded)
        );
        row.attempts = 0;
        row.key = sha256_hex(b"second");
        assert_eq!(
            sink.submit(&row, accepted),
            Err(DeliveryError::LimitExceeded)
        );
        assert_eq!(sink.submissions(), 1);
        assert_eq!(sink.delivered().collect::<Vec<_>>(), [sha256_hex(b"first")]);
    }
}
