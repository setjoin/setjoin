//! Tenant-scoped, in-memory chain over mailbox audit metadata.
//!
//! Retain checkpoints separately from the ledger, including the checkpoint
//! immediately before a retained range. Only a trusted end checkpoint can
//! distinguish a complete range from a valid prefix or a rehashed fork.
//! The caller supplies the authorized tenant and protects checkpoint freshness.
#![forbid(unsafe_code)]

use crate::mailbox_audit_log::{AuditEvent, LogonType};
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};

pub const MAX_ENTRIES: usize = 65_536;
pub const MAX_SKEW_US: i64 = 300_000_000;
const GENESIS: Digest = Digest([0; 32]);

/// Stored metadata and links deliberately omit Debug to keep identifiers out
/// of diagnostics. The first entry has sequence one and an all-zero parent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub sequence: i64,
    pub event: AuditEvent,
    pub parent_digest: Digest,
    pub digest: Digest,
}

/// Persist all fields together in trusted storage. The high-water mark carries
/// the clock constraint across retention and verification boundaries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub tenant_id: i64,
    pub sequence: i64,
    pub digest: Digest,
    pub high_water_us: i64,
}

impl Checkpoint {
    fn validate(self, tenant_id: i64) -> Result<(), Error> {
        if tenant_id <= 0 || self.tenant_id != tenant_id {
            return Err(Error::InvalidTenant);
        }
        if self.sequence < 0
            || self.high_water_us < 0
            || (self.sequence == 0) != (self.digest == GENESIS)
            || (self.sequence == 0 && self.high_water_us != 0)
        {
            return Err(Error::InvalidCheckpoint);
        }
        Ok(())
    }
}

/// Only aggregate counts leave verification. Errors carry no input values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerificationSummary {
    pub checked: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidTenant,
    InvalidCheckpoint,
    InvalidSkew,
    InvalidEvent,
    SequenceOverflow,
    TimestampRegression,
    TooManyEntries,
    EmptyRange,
    NonMonotonicSequence,
    Gap,
    ParentMismatch,
    DigestMismatch,
    Truncated,
    UnexpectedTail,
    Fork,
}

/// Streaming builder. Only the latest checkpoint is held in memory.
#[derive(Clone)]
pub struct AuditChain {
    head: Checkpoint,
    max_skew_us: i64,
}

impl AuditChain {
    /// Use zero skew for non-decreasing event times. A positive tolerance
    /// permits late events relative to the greatest time seen, up to five minutes.
    pub fn new(tenant_id: i64, max_skew_us: i64) -> Result<Self, Error> {
        let genesis = Checkpoint {
            tenant_id,
            sequence: 0,
            digest: GENESIS,
            high_water_us: 0,
        };
        Self::resume(tenant_id, genesis, max_skew_us)
    }

    /// Resume from an independently trusted checkpoint for this tenant.
    pub fn resume(tenant_id: i64, head: Checkpoint, max_skew_us: i64) -> Result<Self, Error> {
        head.validate(tenant_id)?;
        if !(0..=MAX_SKEW_US).contains(&max_skew_us) {
            return Err(Error::InvalidSkew);
        }
        Ok(Self { head, max_skew_us })
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.head
    }

    /// Assign the next contiguous sequence. Failure leaves the head unchanged.
    pub fn append(&mut self, event: AuditEvent) -> Result<Entry, Error> {
        if event.tenant_id != self.head.tenant_id {
            return Err(Error::InvalidTenant);
        }
        let sequence = self
            .head
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceOverflow)?;
        // Reuse the mailbox projector's validation of all public event fields.
        event.into_row(sequence).map_err(|_| Error::InvalidEvent)?;
        let lag = self
            .head
            .high_water_us
            .checked_sub(event.occurred_at_us)
            .ok_or(Error::InvalidEvent)?;
        if lag > self.max_skew_us {
            return Err(Error::TimestampRegression);
        }
        let parent_digest = self.head.digest;
        let digest = entry_digest(parent_digest, sequence, event);
        self.head = Checkpoint {
            tenant_id: event.tenant_id,
            sequence,
            digest,
            high_water_us: self.head.high_water_us.max(event.occurred_at_us),
        };
        Ok(Entry {
            sequence,
            event,
            parent_digest,
            digest,
        })
    }

    /// Replay a nonempty range after the current checkpoint, in supplied order,
    /// through an independently pinned inclusive end. Never advance the builder
    /// or expose a partial result. Verify longer ledgers in checkpointed ranges.
    pub fn verify(
        &self,
        entries: &[Entry],
        expected_head: Checkpoint,
    ) -> Result<VerificationSummary, Error> {
        if entries.len() > MAX_ENTRIES {
            return Err(Error::TooManyEntries);
        }
        expected_head.validate(self.head.tenant_id)?;
        if expected_head.sequence == self.head.sequence && expected_head != self.head {
            return Err(Error::Fork);
        }
        if expected_head.sequence <= self.head.sequence {
            return Err(Error::EmptyRange);
        }
        let mut replay = self.clone();
        for entry in entries {
            if replay.head.sequence == expected_head.sequence {
                return Err(Error::UnexpectedTail);
            }
            // A replay may also be older than the allowed clock window.
            // Identify reuse of a sequence before applying the clock policy.
            if entry.sequence <= replay.head.sequence {
                if entry.sequence > 0
                    && entry.sequence == replay.head.sequence
                    && entry.digest != replay.head.digest
                {
                    return Err(Error::Fork);
                }
                return Err(Error::NonMonotonicSequence);
            }
            let expected = replay.append(entry.event)?;
            if entry.sequence != expected.sequence {
                return Err(Error::Gap);
            }
            if entry.parent_digest != expected.parent_digest {
                return Err(Error::ParentMismatch);
            }
            if entry.digest != expected.digest {
                return Err(Error::DigestMismatch);
            }
        }
        if replay.head.sequence < expected_head.sequence {
            return Err(Error::Truncated);
        }
        if replay.head != expected_head {
            return Err(Error::Fork);
        }
        Ok(VerificationSummary {
            checked: entries.len(),
        })
    }
}

// v1 uses fixed-width big-endian integers, one logon byte and a final
// canonical action code. Zero is reserved for an absent positive message ID.
fn entry_digest(parent: Digest, sequence: i64, event: AuditEvent) -> Digest {
    let logon = match event.logon_type {
        LogonType::Owner => 1,
        LogonType::Delegate => 2,
        LogonType::Admin => 3,
    };
    let hash = Sha256::new()
        .chain_update(b"setjoin/compliance/mailbox-audit/v1")
        .chain_update(parent.0)
        .chain_update(sequence.to_be_bytes())
        .chain_update(event.tenant_id.to_be_bytes())
        .chain_update(event.mailbox_id.to_be_bytes())
        .chain_update(event.actor_user_id.to_be_bytes())
        .chain_update(event.occurred_at_us.to_be_bytes())
        .chain_update([logon])
        .chain_update(event.message_id.unwrap_or(0).to_be_bytes())
        .chain_update(event.action.as_str().as_bytes())
        .finalize();
    Digest(hash.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox_audit_log::Action;

    const EVENT: AuditEvent = AuditEvent {
        tenant_id: 7,
        mailbox_id: 31,
        actor_user_id: 93,
        logon_type: LogonType::Delegate,
        action: Action::SendAs,
        message_id: Some(88),
        occurred_at_us: 15,
    };
    const SECOND: AuditEvent = AuditEvent {
        logon_type: LogonType::Admin,
        action: Action::Copy,
        message_id: None,
        ..EVENT
    };

    fn fresh() -> AuditChain {
        AuditChain::new(EVENT.tenant_id, 0).unwrap()
    }

    #[test]
    fn canonical_vectors_and_count_only_summary() {
        let mut chain = fresh();
        let first = chain.append(EVENT).unwrap();
        let second = chain.append(SECOND).unwrap();
        assert_eq!((first.sequence, second.sequence), (1, 2));
        assert_eq!(first.parent_digest, Digest([0; 32]));
        assert_eq!(second.parent_digest, first.digest);
        assert_eq!(
            first.digest,
            Digest::from_hex("df5b2f6783877773253b4d3549bab9e966022f59ab6a1d2692913e07df43c35e")
                .unwrap()
        );
        assert_eq!(
            second.digest,
            Digest::from_hex("6d6ef9a9e48d7973233f35991de34dd3b61d63a5e6fdf35af30bf0a999108b5d")
                .unwrap()
        );
        let summary = fresh()
            .verify(&[first, second], chain.checkpoint())
            .unwrap();
        let VerificationSummary { checked } = summary;
        assert_eq!(checked, 2);
        assert_eq!(format!("{summary:?}"), "VerificationSummary { checked: 2 }");
    }

    #[test]
    fn changes_to_each_metadata_field_or_link_fail_closed() {
        let mut chain = fresh();
        let first = chain.append(EVENT).unwrap();
        let pin = chain.checkpoint();
        for event in [
            AuditEvent {
                mailbox_id: 99,
                ..EVENT
            },
            AuditEvent {
                actor_user_id: 21,
                ..EVENT
            },
            AuditEvent {
                logon_type: LogonType::Owner,
                ..EVENT
            },
            AuditEvent {
                action: Action::Send,
                ..EVENT
            },
            AuditEvent {
                message_id: None,
                ..EVENT
            },
            AuditEvent {
                message_id: Some(89),
                ..EVENT
            },
            AuditEvent {
                occurred_at_us: 16,
                ..EVENT
            },
        ] {
            assert_eq!(
                fresh().verify(&[Entry { event, ..first }], pin),
                Err(Error::DigestMismatch)
            );
        }
        let changed = Entry {
            digest: Digest([1; 32]),
            ..first
        };
        assert_eq!(fresh().verify(&[changed], pin), Err(Error::DigestMismatch));
        let wrong_root = Entry {
            parent_digest: first.digest,
            ..first
        };
        assert_eq!(
            fresh().verify(&[wrong_root], pin),
            Err(Error::ParentMismatch)
        );
    }

    #[test]
    fn tenant_must_match_the_grant_events_and_both_checkpoints() {
        assert!(matches!(AuditChain::new(0, 0), Err(Error::InvalidTenant)));
        let mut chain = fresh();
        let local = chain.append(EVENT).unwrap();
        let mut other = AuditChain::new(8, 0).unwrap();
        let foreign = other
            .append(AuditEvent {
                tenant_id: 8,
                ..EVENT
            })
            .unwrap();
        assert_ne!(local.digest, foreign.digest);
        assert!(matches!(
            chain.append(foreign.event),
            Err(Error::InvalidTenant)
        ));
        assert!(matches!(
            AuditChain::resume(7, other.checkpoint(), 0),
            Err(Error::InvalidTenant)
        ));
        assert_eq!(
            fresh().verify(&[foreign], chain.checkpoint()),
            Err(Error::InvalidTenant)
        );
        assert_eq!(
            fresh().verify(&[local], other.checkpoint()),
            Err(Error::InvalidTenant)
        );
    }

    #[test]
    fn gaps_replays_truncation_and_extra_entries_are_distinct() {
        let mut chain = fresh();
        let first = chain
            .append(AuditEvent {
                occurred_at_us: 0,
                ..EVENT
            })
            .unwrap();
        let first_pin = chain.checkpoint();
        let second = chain.append(SECOND).unwrap();
        let third = chain.append(EVENT).unwrap();
        let end = chain.checkpoint();
        let reader = fresh();
        for sequence in [i64::MIN, 0] {
            assert_eq!(
                reader.verify(&[Entry { sequence, ..first }], end),
                Err(Error::NonMonotonicSequence)
            );
        }
        assert_eq!(reader.verify(&[second, third], end), Err(Error::Gap));
        assert_eq!(reader.verify(&[first, third], end), Err(Error::Gap));
        assert_eq!(
            reader.verify(&[first, first], end),
            Err(Error::NonMonotonicSequence)
        );
        assert_eq!(
            reader.verify(&[first, second, first], end),
            Err(Error::NonMonotonicSequence)
        );
        assert_eq!(reader.verify(&[first, second], end), Err(Error::Truncated));
        assert_eq!(reader.verify(&[], end), Err(Error::Truncated));
        assert_eq!(
            reader.verify(&[], reader.checkpoint()),
            Err(Error::EmptyRange)
        );
        assert_eq!(
            reader.verify(&[first, second], first_pin),
            Err(Error::UnexpectedTail)
        );
        assert_eq!(
            reader.verify(&[first, second, third], end),
            Ok(VerificationSummary { checked: 3 })
        );
    }

    #[test]
    fn same_sequence_requires_an_identical_checkpoint_for_an_empty_range() {
        let mut chain = fresh();
        chain.append(EVENT).unwrap();
        let head = chain.checkpoint();
        let mut other = fresh();
        other.append(SECOND).unwrap();
        let later = Checkpoint {
            high_water_us: 16,
            ..head
        };
        assert_eq!(chain.verify(&[], other.checkpoint()), Err(Error::Fork));
        assert_eq!(chain.verify(&[], later), Err(Error::Fork));
        assert_eq!(chain.verify(&[], head), Err(Error::EmptyRange));
        assert_eq!(
            chain.verify(&[], fresh().checkpoint()),
            Err(Error::EmptyRange)
        );
    }

    #[test]
    fn retained_range_rejects_spliced_and_internally_consistent_forks() {
        let mut chain = fresh();
        chain.append(EVENT).unwrap();
        let start = chain.checkpoint();
        let reader = AuditChain::resume(7, start, 0).unwrap();
        let mut fork = reader.clone();
        let second = chain.append(SECOND).unwrap();
        let third = chain.append(EVENT).unwrap();
        let end = chain.checkpoint();
        let alternative = fork.append(EVENT).unwrap();
        let rewritten = fork.append(EVENT).unwrap();
        assert_eq!(
            reader.verify(&[second, third], end),
            Ok(VerificationSummary { checked: 2 })
        );
        assert_eq!(reader.verify(&[second, alternative], end), Err(Error::Fork));
        assert_eq!(
            reader.verify(&[alternative, third], end),
            Err(Error::ParentMismatch)
        );
        assert_eq!(
            reader.verify(&[alternative, rewritten], end),
            Err(Error::Fork)
        );
        assert!(reader.checkpoint() == start);
    }

    #[test]
    fn clock_tolerance_cannot_accumulate_across_restarts() {
        for skew in [-1, MAX_SKEW_US + 1] {
            assert!(matches!(AuditChain::new(7, skew), Err(Error::InvalidSkew)));
        }
        let at = |occurred_at_us| AuditEvent {
            occurred_at_us,
            ..EVENT
        };
        let mut chain = AuditChain::new(7, MAX_SKEW_US).unwrap();
        let high = chain.append(at(i64::MAX)).unwrap();
        let late = chain.append(at(i64::MAX - MAX_SKEW_US)).unwrap();
        let pin = chain.checkpoint();
        assert_eq!(pin.high_water_us, i64::MAX);
        assert_eq!(
            fresh().verify(&[high, late], pin),
            Err(Error::TimestampRegression)
        );
        let mut resumed = AuditChain::resume(7, pin, MAX_SKEW_US).unwrap();
        assert!(matches!(
            resumed.append(at(i64::MAX - MAX_SKEW_US - 1)),
            Err(Error::TimestampRegression)
        ));
        assert!(resumed.checkpoint() == pin);
        let reader = AuditChain::new(7, MAX_SKEW_US).unwrap();
        assert_eq!(
            reader.verify(&[high, late], pin),
            Ok(VerificationSummary { checked: 2 })
        );
        let lowered = Checkpoint {
            high_water_us: late.event.occurred_at_us,
            ..pin
        };
        assert_eq!(reader.verify(&[high, late], lowered), Err(Error::Fork));
    }

    #[test]
    fn invalid_events_do_not_consume_a_sequence() {
        let mut chain = fresh();
        for event in [
            AuditEvent {
                mailbox_id: 0,
                ..EVENT
            },
            AuditEvent {
                actor_user_id: -1,
                ..EVENT
            },
            AuditEvent {
                message_id: Some(0),
                ..EVENT
            },
            AuditEvent {
                occurred_at_us: i64::MIN,
                ..EVENT
            },
        ] {
            assert!(matches!(chain.append(event), Err(Error::InvalidEvent)));
        }
        let first = chain.append(SECOND).unwrap();
        assert_eq!(first.sequence, 1);
        // Zero must never alias the absent message ID in the canonical encoding.
        let event = AuditEvent {
            message_id: Some(0),
            ..SECOND
        };
        assert_eq!(
            fresh().verify(&[Entry { event, ..first }], chain.checkpoint()),
            Err(Error::InvalidEvent)
        );
    }

    #[test]
    fn checkpoint_shape_sequence_exhaustion_and_work_limit() {
        let mut chain = fresh();
        let root = chain.checkpoint();
        let entry = chain.append(EVENT).unwrap();
        for invalid in [
            Checkpoint {
                sequence: -1,
                ..root
            },
            Checkpoint {
                sequence: 1,
                ..root
            },
            Checkpoint {
                digest: entry.digest,
                ..root
            },
            Checkpoint {
                high_water_us: 1,
                ..root
            },
            Checkpoint {
                high_water_us: -1,
                ..chain.checkpoint()
            },
        ] {
            assert!(matches!(
                AuditChain::resume(7, invalid, 0),
                Err(Error::InvalidCheckpoint)
            ));
            assert_eq!(
                fresh().verify(&[entry], invalid),
                Err(Error::InvalidCheckpoint)
            );
        }
        let last = Checkpoint {
            sequence: i64::MAX,
            ..chain.checkpoint()
        };
        let mut full = AuditChain::resume(7, last, 0).unwrap();
        assert!(matches!(full.append(EVENT), Err(Error::SequenceOverflow)));
        assert!(full.checkpoint() == last);
        let oversized = vec![entry; MAX_ENTRIES + 1];
        assert_eq!(fresh().verify(&oversized, last), Err(Error::TooManyEntries));
    }
}
