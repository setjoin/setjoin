//! B12 Stage A. Keep one in-memory dispatcher per verified B11 snapshot.
//! The caller supplies authenticated actors, approved rows and trusted time.
//! No transport or durable storage lives here. After loss of the dispatcher,
//! reconcile submissions before any replay.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeSet, VecDeque};

pub const MAX_BATCH_SIZE: usize = 1_000;
pub const MAX_PER_MINUTE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchState {
    Draft,
    Confirmed,
    Running,
    Paused,
    Completed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchError {
    InvalidSize,
    InvalidRate,
    InvalidSnapshot,
    InvalidRecipient,
    DuplicateRecipient,
    InvalidTransition,
    WrongOperator,
    DigestMismatch,
    RecipientsLocked,
    AwaitingReceipt,
    InvalidReceipt,
    ClockReversed,
    RateLimited,
}

/// One resolved mailbox and its personalized draft from the approved snapshot.
#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub address: &'a str,
    pub content_sha256: &'a str,
}

#[must_use]
pub struct Dispatch<'a> {
    pub recipient: Recipient<'a>,
    pub idempotency_key: Digest,
}

/// Only the first unacknowledged row can be in flight. A copy is for
/// inspection only, so stale checkpoints cannot rewind the live batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub delivered: usize,
    pub in_flight: Option<Digest>,
}

pub struct MailMergeBatch<'a> {
    operator: ActorId,
    snapshot_sha256: &'a str,
    recipients: &'a [Recipient<'a>],
    per_minute: usize,
    recent: VecDeque<u64>,
    state: BatchState,
    checkpoint: Checkpoint,
}

fn hash_field(hash: &mut Sha256, value: &str) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value.as_bytes());
}

fn valid_digest(value: &str) -> bool {
    Digest::from_hex(value).is_ok_and(|digest| digest.0 != [0; 32])
}

// Keep the ASCII mailbox subset used by the B11 snapshot validator.
fn valid_address(address: &str) -> bool {
    address.len() <= 254
        && address.split_once('@').is_some_and(|(local, domain)| {
            local.len() <= 64
                && local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
                        })
                })
                && domain.rsplit_once('.').is_some_and(|(_, tld)| {
                    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
                })
                && domain.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        })
}

impl<'a> MailMergeBatch<'a> {
    pub fn draft(
        operator: ActorId,
        snapshot_sha256: &'a str,
        recipients: &'a [Recipient<'a>],
        per_minute: usize,
    ) -> Result<Self, BatchError> {
        if !(1..=MAX_BATCH_SIZE).contains(&recipients.len()) {
            return Err(BatchError::InvalidSize);
        }
        if !(1..=MAX_PER_MINUTE).contains(&per_minute) {
            return Err(BatchError::InvalidRate);
        }
        if !valid_digest(snapshot_sha256) {
            return Err(BatchError::InvalidSnapshot);
        }
        let mut seen = BTreeSet::new();
        for row in recipients {
            if !valid_address(row.address) || !valid_digest(row.content_sha256) {
                return Err(BatchError::InvalidRecipient);
            }
            if !seen.insert(row.address.to_ascii_lowercase()) {
                return Err(BatchError::DuplicateRecipient);
            }
        }
        Ok(Self {
            operator,
            snapshot_sha256,
            recipients,
            per_minute,
            recent: VecDeque::with_capacity(per_minute),
            state: BatchState::Draft,
            checkpoint: Checkpoint {
                delivered: 0,
                in_flight: None,
            },
        })
    }

    pub fn state(&self) -> BatchState {
        self.state
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    pub fn replace_recipients(
        &mut self,
        snapshot_sha256: &'a str,
        recipients: &'a [Recipient<'a>],
    ) -> Result<(), BatchError> {
        if self.state != BatchState::Draft {
            return Err(BatchError::RecipientsLocked);
        }
        *self = Self::draft(self.operator, snapshot_sha256, recipients, self.per_minute)?;
        Ok(())
    }

    /// Bind the operator's final dispatch action to the displayed plan.
    /// The upstream B11 approval must be verified separately.
    pub fn confirmation_digest(&self) -> Digest {
        let mut hash = Sha256::new();
        hash.update(b"setjoin/mail-merge/dispatch/v1\0");
        hash.update(self.operator.get().to_be_bytes());
        hash_field(&mut hash, self.snapshot_sha256);
        hash.update((self.per_minute as u64).to_be_bytes());
        hash.update((self.recipients.len() as u64).to_be_bytes());
        for row in self.recipients {
            hash_field(&mut hash, row.address);
            hash_field(&mut hash, row.content_sha256);
        }
        Digest(hash.finalize().into())
    }

    pub fn confirm(&mut self, actor: ActorId, displayed: Digest) -> Result<(), BatchError> {
        self.require(BatchState::Draft)?;
        if actor != self.operator {
            return Err(BatchError::WrongOperator);
        }
        if displayed != self.confirmation_digest() {
            return Err(BatchError::DigestMismatch);
        }
        self.state = BatchState::Confirmed;
        Ok(())
    }

    fn require(&self, expected: BatchState) -> Result<(), BatchError> {
        if self.state != expected {
            return Err(BatchError::InvalidTransition);
        }
        Ok(())
    }

    pub fn start(&mut self) -> Result<(), BatchError> {
        self.require(BatchState::Confirmed)?;
        self.state = BatchState::Running;
        Ok(())
    }

    pub fn pause(&mut self) -> Result<(), BatchError> {
        self.require(BatchState::Running)?;
        self.state = BatchState::Paused;
        Ok(())
    }

    pub fn resume(&mut self) -> Result<(), BatchError> {
        self.require(BatchState::Paused)?;
        self.state = BatchState::Running;
        Ok(())
    }

    pub fn cancel(&mut self) -> Result<(), BatchError> {
        if matches!(self.state, BatchState::Completed | BatchState::Cancelled) {
            return Err(BatchError::InvalidTransition);
        }
        self.state = BatchState::Cancelled;
        Ok(())
    }

    /// Reserve one attempt at a monotonic second. An ambiguous submission
    /// stays in flight across pauses until the caller reconciles its key.
    pub fn dispatch_next(&mut self, now: u64) -> Result<Dispatch<'a>, BatchError> {
        self.require(BatchState::Running)?;
        if self.checkpoint.in_flight.is_some() {
            return Err(BatchError::AwaitingReceipt);
        }
        if self.recent.back().is_some_and(|last| now < *last) {
            return Err(BatchError::ClockReversed);
        }
        while self.recent.front().is_some_and(|at| now - *at >= 60) {
            self.recent.pop_front();
        }
        if self.recent.len() >= self.per_minute {
            return Err(BatchError::RateLimited);
        }
        let &recipient = self
            .recipients
            .get(self.checkpoint.delivered)
            .ok_or(BatchError::InvalidTransition)?;

        // Match office-docx B12's v1 delivery key, independent of scheduling.
        let mut hash = Sha256::new();
        hash.update(b"setjoin/mail-merge/delivery/v1\0");
        hash_field(&mut hash, self.snapshot_sha256);
        hash_field(&mut hash, &recipient.address.to_ascii_lowercase());
        hash_field(&mut hash, recipient.content_sha256);
        let idempotency_key = Digest(hash.finalize().into());
        self.recent.push_back(now);
        self.checkpoint.in_flight = Some(idempotency_key);
        Ok(Dispatch {
            recipient,
            idempotency_key,
        })
    }

    /// Record verified acceptance, including a late receipt after pause or
    /// cancellation. A terminal cancellation can never reopen or complete.
    pub fn acknowledge(&mut self, key: Digest) -> Result<(), BatchError> {
        if self.checkpoint.in_flight != Some(key) {
            return Err(BatchError::InvalidReceipt);
        }
        self.checkpoint.in_flight = None;
        self.checkpoint.delivered += 1;
        if self.checkpoint.delivered == self.recipients.len() && self.state != BatchState::Cancelled
        {
            self.state = BatchState::Completed;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BatchError::*;

    const SNAPSHOT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CONTENT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ROWS: &[Recipient<'static>] = &[
        row("First@Example.test"),
        row("second@example.test"),
        row("third@example.test"),
    ];

    const fn row(address: &str) -> Recipient<'_> {
        Recipient {
            address,
            content_sha256: CONTENT,
        }
    }

    fn operator() -> ActorId {
        ActorId::new(11).expect("positive fixture actor")
    }

    fn running(rate: usize) -> Result<MailMergeBatch<'static>, BatchError> {
        let mut batch = MailMergeBatch::draft(operator(), SNAPSHOT, ROWS, rate)?;
        batch.confirm(operator(), batch.confirmation_digest())?;
        batch.start()?;
        Ok(batch)
    }

    #[test]
    fn only_the_operator_can_confirm_the_exact_current_plan() -> Result<(), BatchError> {
        let mut batch = MailMergeBatch::draft(operator(), SNAPSHOT, ROWS, 3)?;
        let stale = batch.confirmation_digest();
        assert_eq!(batch.start(), Err(InvalidTransition));
        assert_eq!(batch.resume(), Err(InvalidTransition));
        assert_eq!(batch.dispatch_next(0).err(), Some(InvalidTransition));
        let other = ActorId::new(22).expect("positive fixture actor");
        assert_eq!(batch.confirm(other, stale), Err(WrongOperator));
        batch.replace_recipients(SNAPSHOT, &ROWS[1..])?;
        assert_eq!(batch.confirm(operator(), stale), Err(DigestMismatch));
        assert_eq!(
            batch.confirm(operator(), Digest([0; 32])),
            Err(DigestMismatch)
        );
        assert_eq!(batch.state(), BatchState::Draft);
        assert_eq!(batch.start(), Err(InvalidTransition));
        batch.confirm(operator(), batch.confirmation_digest())?;
        assert_eq!(batch.state(), BatchState::Confirmed);
        assert_eq!(batch.dispatch_next(0).err(), Some(InvalidTransition));
        batch.start()?;
        assert_eq!(batch.dispatch_next(0)?.recipient.address, ROWS[1].address);
        Ok(())
    }

    #[test]
    fn confirmation_freezes_recipients_through_pause() -> Result<(), BatchError> {
        let mut batch = MailMergeBatch::draft(operator(), SNAPSHOT, ROWS, 3)?;
        let digest = batch.confirmation_digest();
        batch.confirm(operator(), digest)?;
        assert_eq!(
            batch.replace_recipients(CONTENT, &ROWS[1..]),
            Err(RecipientsLocked)
        );
        batch.start()?;
        assert_eq!(
            batch.replace_recipients(CONTENT, &ROWS[1..]),
            Err(RecipientsLocked)
        );
        batch.pause()?;
        assert_eq!(
            batch.replace_recipients(CONTENT, &ROWS[1..]),
            Err(RecipientsLocked)
        );
        assert_eq!(batch.confirmation_digest(), digest);
        batch.resume()?;
        assert_eq!(batch.dispatch_next(0)?.recipient.address, ROWS[0].address);
        Ok(())
    }

    #[test]
    fn resume_never_reissues_an_accepted_or_unresolved_recipient() -> Result<(), BatchError> {
        let mut batch = running(3)?;
        let mut sent = Vec::new();
        for row in ROWS {
            let item = batch.dispatch_next(10)?;
            assert_eq!(item.recipient.address, row.address);
            sent.push(item.recipient.address);
            let key = item.idempotency_key;
            let checkpoint = batch.checkpoint();
            assert_eq!(checkpoint.in_flight, Some(key));
            batch.pause()?;
            assert_eq!(batch.dispatch_next(10).err(), Some(InvalidTransition));
            batch.resume()?;
            assert_eq!(batch.checkpoint(), checkpoint);
            assert_eq!(batch.dispatch_next(10).err(), Some(AwaitingReceipt));
            assert_eq!(batch.acknowledge(Digest([0; 32])), Err(InvalidReceipt));
            batch.acknowledge(key)?;
            assert_eq!(batch.acknowledge(key), Err(InvalidReceipt));
            assert_eq!(batch.checkpoint().delivered, sent.len());
            if sent.len() < ROWS.len() {
                batch.pause()?;
                batch.resume()?;
            }
        }
        assert_eq!(sent.len(), 3);
        assert_eq!(batch.state(), BatchState::Completed);
        assert_eq!(batch.resume(), Err(InvalidTransition));
        assert_eq!(batch.cancel(), Err(InvalidTransition));
        assert_eq!(batch.dispatch_next(100).err(), Some(InvalidTransition));
        Ok(())
    }

    #[test]
    fn delivery_keys_match_b12_and_stale_receipts_cannot_skip_a_row() -> Result<(), BatchError> {
        let mut batch = running(3)?;
        let first = batch.dispatch_next(0)?.idempotency_key;
        // Independently encoded B12 v1 vector for the mixed-case first row.
        assert_eq!(
            Digest::from_hex("52ed10e41ab2108c722dab31b5ed39578c76394f8d1a257a2531581d81882fc0"),
            Ok(first)
        );
        batch.pause()?;
        batch.acknowledge(first)?;
        assert_eq!(batch.state(), BatchState::Paused);
        batch.resume()?;
        let second = batch.dispatch_next(1)?.idempotency_key;
        assert_ne!(first, second);
        assert_eq!(batch.acknowledge(first), Err(InvalidReceipt));
        assert_eq!(batch.checkpoint().in_flight, Some(second));
        Ok(())
    }

    #[test]
    fn cancellation_blocks_dispatch_even_after_a_late_receipt() -> Result<(), BatchError> {
        for rows in [ROWS, &ROWS[..1]] {
            let mut batch = MailMergeBatch::draft(operator(), SNAPSHOT, rows, 3)?;
            batch.confirm(operator(), batch.confirmation_digest())?;
            batch.start()?;
            let first = batch.dispatch_next(0)?;
            if rows.len() > 1 {
                batch.pause()?;
            }
            batch.cancel()?;
            batch.acknowledge(first.idempotency_key)?;
            assert_eq!(batch.state(), BatchState::Cancelled);
            assert_eq!(batch.start(), Err(InvalidTransition));
            assert_eq!(batch.resume(), Err(InvalidTransition));
            assert_eq!(batch.dispatch_next(60).err(), Some(InvalidTransition));
            assert_eq!(batch.checkpoint().delivered, 1);
        }
        Ok(())
    }

    #[test]
    fn reject_duplicate_or_invalid_recipients_before_dispatch() {
        let duplicate = [ROWS[0], row("first@example.test")];
        assert_eq!(
            MailMergeBatch::draft(operator(), SNAPSHOT, &duplicate, 1).err(),
            Some(DuplicateRecipient)
        );
        let invalid = [row("a@example.test\nBcc:b@example.test")];
        assert_eq!(
            MailMergeBatch::draft(operator(), SNAPSHOT, &invalid, 1).err(),
            Some(InvalidRecipient)
        );
        assert_eq!(
            MailMergeBatch::draft(operator(), "", ROWS, 1).err(),
            Some(InvalidSnapshot)
        );
    }

    #[test]
    fn size_and_rate_bounds_are_inclusive() {
        let addresses: Vec<_> = (0..=MAX_BATCH_SIZE)
            .map(|i| format!("r{i}@example.test"))
            .collect();
        let rows: Vec<_> = addresses.iter().map(|address| row(address)).collect();
        assert_eq!(
            MailMergeBatch::draft(operator(), SNAPSHOT, &[], 1).err(),
            Some(InvalidSize)
        );
        assert_eq!(
            MailMergeBatch::draft(operator(), SNAPSHOT, &rows, 1).err(),
            Some(InvalidSize)
        );
        assert!(MailMergeBatch::draft(
            operator(),
            SNAPSHOT,
            &rows[..MAX_BATCH_SIZE],
            MAX_PER_MINUTE
        )
        .is_ok());
        for rate in [0, MAX_PER_MINUTE + 1] {
            assert_eq!(
                MailMergeBatch::draft(operator(), SNAPSHOT, ROWS, rate).err(),
                Some(InvalidRate)
            );
        }
    }

    #[test]
    fn rolling_minute_survives_pause_and_clock_rollback() -> Result<(), BatchError> {
        let mut batch = running(2)?;
        for now in [10, 59] {
            let item = batch.dispatch_next(now)?;
            batch.acknowledge(item.idempotency_key)?;
        }
        batch.pause()?;
        batch.resume()?;
        let checkpoint = batch.checkpoint();
        assert_eq!(batch.dispatch_next(58).err(), Some(ClockReversed));
        assert_eq!(batch.dispatch_next(69).err(), Some(RateLimited));
        assert_eq!(batch.checkpoint(), checkpoint);
        let last = batch.dispatch_next(70)?;
        assert_eq!(last.recipient.address, ROWS[2].address);
        batch.acknowledge(last.idempotency_key)?;
        assert_eq!(batch.state(), BatchState::Completed);
        Ok(())
    }
}
