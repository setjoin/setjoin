//! In-memory audit evidence for hold placement and release in one case.
//! Supply the authorized scope and authenticated actor grants at append time.
//! The caller owns hold policy, approvals and atomic persistence. Keep fresh
//! checkpoints independently of the records. Unkeyed hashes alone cannot
//! detect a rewritten history or a missing suffix.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest};
use sha2::{Digest as _, Sha256};

pub const MAX_RECORDS: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const ZERO: Digest = Digest([0; 32]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub case_id: i64,
}

/// Snapshot from the verified principal for this case. Never accept grants
/// from the mutation request.
#[derive(Clone, Copy)]
pub struct Actor {
    pub scope: Scope,
    pub id: ActorId,
    pub can_place: bool,
    pub can_release: bool,
}

#[derive(Clone, Copy)]
pub enum Action {
    Place,
    Release,
}

#[derive(Clone, Copy)]
pub struct Mutation {
    pub scope: Scope,
    pub hold_id: i64,
    pub action: Action,
    /// UTC Unix seconds. Sequence orders mutations within the same second.
    pub occurred_at_unix_seconds: i64,
    /// SHA-256 of the caller's canonical mutation details, including approvals.
    pub evidence_digest: Digest,
}

/// Identifying fields and digests stay out of diagnostics.
#[derive(Clone, Copy)]
pub struct Record {
    pub sequence: i64,
    pub previous_digest: Digest,
    pub mutation: Mutation,
    pub actor: Actor,
    pub digest: Digest,
}

/// Persist all fields together to carry the clock constraint across ranges.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub scope: Scope,
    pub sequence: i64,
    pub occurred_at_unix_seconds: i64,
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidScope,
    InvalidHold,
    Unauthorized,
    InvalidTimestamp,
    TimestampRegression,
    ZeroDigest,
    SequenceOverflow,
    InvalidSequence,
    PreviousDigestMismatch,
    DigestMismatch,
    InvalidCount,
    InvalidCheckpoint,
    CheckpointMismatch,
}

pub struct HoldAuditChain {
    head: Checkpoint,
}

impl HoldAuditChain {
    /// Sequence one links to a nonzero, case-specific genesis digest.
    pub fn new(scope: Scope) -> Result<Self, Error> {
        if scope.tenant_id <= 0 || scope.case_id <= 0 {
            return Err(Error::InvalidScope);
        }
        let hash = Sha256::new()
            .chain_update(b"setjoin/compliance/hold-audit/genesis/v1\0")
            .chain_update(scope.tenant_id.to_be_bytes())
            .chain_update(scope.case_id.to_be_bytes())
            .finalize();
        let digest = Digest(hash.into());
        if digest == ZERO {
            return Err(Error::ZeroDigest);
        }
        Ok(Self {
            head: Checkpoint {
                scope,
                sequence: 0,
                occurred_at_unix_seconds: 0,
                digest,
            },
        })
    }

    /// Resume only from an independently authenticated starting checkpoint.
    pub fn resume(scope: Scope, head: Checkpoint) -> Result<Self, Error> {
        let genesis = Self::new(scope)?;
        if head.scope != scope {
            return Err(Error::InvalidScope);
        }
        if head.sequence < 0
            || head.digest == ZERO
            || !(0..=MAX_UNIX_SECONDS).contains(&head.occurred_at_unix_seconds)
            || (head.sequence == 0 && head != genesis.head)
            || (head.sequence > 0 && head.digest == genesis.head.digest)
        {
            return Err(Error::InvalidCheckpoint);
        }
        Ok(Self { head })
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.head
    }

    /// Assign the next contiguous sequence. No failure consumes a sequence.
    pub fn append(&mut self, mutation: Mutation, actor: Actor) -> Result<Record, Error> {
        if mutation.scope != self.head.scope || actor.scope != self.head.scope {
            return Err(Error::InvalidScope);
        }
        if mutation.hold_id <= 0 {
            return Err(Error::InvalidHold);
        }
        let action = match mutation.action {
            Action::Place if actor.can_place => 1_u8,
            Action::Release if actor.can_release => 2_u8,
            _ => return Err(Error::Unauthorized),
        };
        let at = mutation.occurred_at_unix_seconds;
        if !(0..=MAX_UNIX_SECONDS).contains(&at) {
            return Err(Error::InvalidTimestamp);
        }
        if at < self.head.occurred_at_unix_seconds {
            return Err(Error::TimestampRegression);
        }
        if mutation.evidence_digest == ZERO {
            return Err(Error::ZeroDigest);
        }
        let sequence = self
            .head
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceOverflow)?;
        let previous_digest = self.head.digest;
        let scope = self.head.scope;
        // V1 binds the common scope once. All integers are big-endian i64
        // except the one-byte action and the two one-byte capability flags.
        let hash = Sha256::new()
            .chain_update(b"setjoin/compliance/hold-audit/record/v1\0")
            .chain_update(previous_digest.0)
            .chain_update(sequence.to_be_bytes())
            .chain_update(scope.tenant_id.to_be_bytes())
            .chain_update(scope.case_id.to_be_bytes())
            .chain_update(mutation.hold_id.to_be_bytes())
            .chain_update(at.to_be_bytes())
            .chain_update(actor.id.get().to_be_bytes())
            .chain_update([
                action,
                u8::from(actor.can_place),
                u8::from(actor.can_release),
            ])
            .chain_update(mutation.evidence_digest.0)
            .finalize();
        let digest = Digest(hash.into());
        if digest == ZERO {
            return Err(Error::ZeroDigest);
        }
        self.head = Checkpoint {
            scope,
            sequence,
            occurred_at_unix_seconds: at,
            digest,
        };
        Ok(Record {
            sequence,
            previous_digest,
            mutation,
            actor,
            digest,
        })
    }

    /// Replay a bounded range in supplied order against a trusted inclusive
    /// end. Only return a count after all links and the end checkpoint match.
    pub fn verify(&self, records: &[Record], expected_head: Checkpoint) -> Result<usize, Error> {
        if !(1..=MAX_RECORDS).contains(&records.len()) {
            return Err(Error::InvalidCount);
        }
        let mut replay = Self { head: self.head };
        for record in records {
            let expected = replay.append(record.mutation, record.actor)?;
            if record.sequence != expected.sequence {
                return Err(Error::InvalidSequence);
            }
            if record.previous_digest != expected.previous_digest {
                return Err(Error::PreviousDigestMismatch);
            }
            if record.digest != expected.digest {
                return Err(Error::DigestMismatch);
            }
        }
        if replay.head != expected_head {
            return Err(Error::CheckpointMismatch);
        }
        Ok(records.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        case_id: 11,
    };
    const PLACE: Mutation = Mutation {
        scope: SCOPE,
        hold_id: 31,
        action: Action::Place,
        occurred_at_unix_seconds: 100,
        evidence_digest: Digest([3; 32]),
    };
    const RELEASE: Mutation = Mutation {
        action: Action::Release,
        evidence_digest: Digest([4; 32]),
        ..PLACE
    };

    fn placer() -> Actor {
        Actor {
            scope: SCOPE,
            id: ActorId::new(101).unwrap(),
            can_place: true,
            can_release: false,
        }
    }

    fn releaser() -> Actor {
        Actor {
            scope: SCOPE,
            id: ActorId::new(202).unwrap(),
            can_place: false,
            can_release: true,
        }
    }

    #[test]
    fn canonical_links_and_same_second_replay() -> Result<(), Error> {
        let mut writer = HoldAuditChain::new(SCOPE)?;
        let first = writer.append(PLACE, placer())?;
        let start = writer.checkpoint();
        let second = writer.append(RELEASE, releaser())?;
        let end = writer.checkpoint();
        assert_eq!((first.sequence, second.sequence), (1, 2));
        assert_eq!(
            first.previous_digest,
            Digest::from_hex("698a9ef55455714034b52ea85f9f986ea19d1eec43542f9e57dd148dc3ed88b4")
                .unwrap()
        );
        assert_eq!(
            first.digest,
            Digest::from_hex("7d5e0ed65bf8611932edbe0c5147324f79559ecca4098598387935a5c91ff147")
                .unwrap()
        );
        assert_eq!(second.previous_digest, first.digest);
        assert_eq!(
            second.digest,
            Digest::from_hex("422eea21f39a722d281ca3eab1ad247264ea443434c0e37a53d36cd5018efd1d")
                .unwrap()
        );
        let reader = HoldAuditChain::new(SCOPE)?;
        assert_eq!(reader.verify(&[first, second], end), Ok(2));
        let retained = HoldAuditChain::resume(SCOPE, start)?;
        assert_eq!(retained.verify(&[second], end), Ok(1));
        assert!(retained.checkpoint() == start);
        Ok(())
    }

    #[test]
    fn scope_binds_the_chain_actor_mutation_and_checkpoints() -> Result<(), Error> {
        let mut chain = HoldAuditChain::new(SCOPE)?;
        let root = chain.checkpoint();
        for (tenant_id, case_id) in [(0, 11), (7, -1), (8, 11), (7, 12)] {
            let scope = Scope { tenant_id, case_id };
            if tenant_id <= 0 || case_id <= 0 {
                assert_eq!(HoldAuditChain::new(scope).err(), Some(Error::InvalidScope));
            } else {
                assert_ne!(HoldAuditChain::new(scope)?.checkpoint().digest, root.digest);
            }
            let actor = Actor { scope, ..placer() };
            let mutation = Mutation { scope, ..PLACE };
            assert_eq!(chain.append(PLACE, actor).err(), Some(Error::InvalidScope));
            assert_eq!(
                chain.append(mutation, placer()).err(),
                Some(Error::InvalidScope)
            );
            assert_eq!(
                chain.append(mutation, actor).err(),
                Some(Error::InvalidScope)
            );
            assert_eq!(
                HoldAuditChain::resume(scope, root).err(),
                Some(Error::InvalidScope)
            );
        }
        assert!(chain.checkpoint() == root);
        let record = chain.append(PLACE, placer())?;
        let mut foreign = chain.checkpoint();
        foreign.scope.case_id = 12;
        assert_eq!(
            HoldAuditChain::new(SCOPE)?.verify(&[record], foreign),
            Err(Error::CheckpointMismatch)
        );
        Ok(())
    }

    #[test]
    fn capability_checks_apply_to_append_and_replay() -> Result<(), Error> {
        let mut chain = HoldAuditChain::new(SCOPE)?;
        let root = chain.checkpoint();
        let nobody = Actor {
            can_place: false,
            ..placer()
        };
        for (mutation, actor) in [
            (PLACE, releaser()),
            (RELEASE, placer()),
            (PLACE, nobody),
            (RELEASE, nobody),
        ] {
            assert_eq!(
                chain.append(mutation, actor).err(),
                Some(Error::Unauthorized)
            );
        }
        assert!(chain.checkpoint() == root);
        let mut record = chain.append(PLACE, placer())?;
        record.actor = nobody;
        let result = HoldAuditChain::new(SCOPE)?.verify(&[record], chain.checkpoint());
        assert_eq!(result, Err(Error::Unauthorized));
        assert_eq!(format!("{result:?}"), "Err(Unauthorized)");
        Ok(())
    }

    #[test]
    fn reject_tampered_evidence_actor_clock_action_and_links() -> Result<(), Error> {
        let reader = HoldAuditChain::new(SCOPE)?;
        let mut writer = HoldAuditChain::new(SCOPE)?;
        let actor = Actor {
            can_release: true,
            ..placer()
        };
        let first = writer.append(PLACE, actor)?;
        let end = writer.checkpoint();
        let edits: &[fn(&mut Record)] = &[
            |r| r.mutation.hold_id = 32,
            |r| r.mutation.action = Action::Release,
            |r| r.mutation.occurred_at_unix_seconds = 101,
            |r| r.mutation.evidence_digest = Digest([5; 32]),
            |r| r.actor.id = releaser().id,
            |r| r.actor.can_release = false,
            |r| r.digest = ZERO,
            |r| r.digest = Digest([8; 32]),
        ];
        for edit in edits {
            let mut changed = first;
            edit(&mut changed);
            assert_eq!(reader.verify(&[changed], end), Err(Error::DigestMismatch));
        }
        let second = writer.append(RELEASE, releaser())?;
        for previous_digest in [ZERO, Digest([9; 32])] {
            let bad_root = Record {
                previous_digest,
                ..first
            };
            let splice = Record {
                previous_digest,
                ..second
            };
            assert_eq!(
                reader.verify(&[bad_root], end),
                Err(Error::PreviousDigestMismatch)
            );
            assert_eq!(
                reader.verify(&[first, splice], writer.checkpoint()),
                Err(Error::PreviousDigestMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn reject_gaps_replays_prefixes_extra_records_and_rehashed_forks() -> Result<(), Error> {
        let reader = HoldAuditChain::new(SCOPE)?;
        let mut writer = HoldAuditChain::new(SCOPE)?;
        let first = writer.append(PLACE, placer())?;
        let middle = writer.checkpoint();
        let second = writer.append(RELEASE, releaser())?;
        let end = writer.checkpoint();
        for sequence in [i64::MIN, 0, 1, 3, i64::MAX] {
            let bad = Record { sequence, ..second };
            assert_eq!(
                reader.verify(&[first, bad], end),
                Err(Error::InvalidSequence)
            );
        }
        assert_eq!(
            reader.verify(&[second, first], end),
            Err(Error::InvalidSequence)
        );
        assert_eq!(reader.verify(&[first], end), Err(Error::CheckpointMismatch));
        assert_eq!(
            reader.verify(&[first, second], middle),
            Err(Error::CheckpointMismatch)
        );
        let mut fork = HoldAuditChain::resume(SCOPE, middle)?;
        let alternative = fork.append(
            Mutation {
                hold_id: 32,
                ..PLACE
            },
            placer(),
        )?;
        assert_eq!(
            reader.verify(&[first, alternative], end),
            Err(Error::CheckpointMismatch)
        );
        assert_eq!(reader.checkpoint().sequence, 0);
        Ok(())
    }

    #[test]
    fn invalid_mutations_do_not_advance_the_clock_or_sequence() -> Result<(), Error> {
        let mut writer = HoldAuditChain::new(SCOPE)?;
        writer.append(PLACE, placer())?;
        let start = writer.checkpoint();
        let mut resumed = HoldAuditChain::resume(SCOPE, start)?;
        let at = |occurred_at_unix_seconds| Mutation {
            occurred_at_unix_seconds,
            ..RELEASE
        };
        for (mutation, error) in [
            (
                Mutation {
                    hold_id: 0,
                    ..RELEASE
                },
                Error::InvalidHold,
            ),
            (
                Mutation {
                    evidence_digest: ZERO,
                    ..RELEASE
                },
                Error::ZeroDigest,
            ),
            (at(-1), Error::InvalidTimestamp),
            (at(MAX_UNIX_SECONDS + 1), Error::InvalidTimestamp),
            (at(99), Error::TimestampRegression),
        ] {
            assert_eq!(resumed.append(mutation, releaser()).err(), Some(error));
            assert!(resumed.checkpoint() == start);
        }
        let mut record = resumed.append(at(MAX_UNIX_SECONDS), releaser())?;
        assert_eq!(record.sequence, 2);
        record.mutation = at(99);
        assert_eq!(
            writer.verify(&[record], resumed.checkpoint()),
            Err(Error::TimestampRegression)
        );
        Ok(())
    }

    #[test]
    fn verify_a_full_range_and_resume_at_its_boundary() -> Result<(), Error> {
        let reader = HoldAuditChain::new(SCOPE)?;
        let mut writer = HoldAuditChain::new(SCOPE)?;
        let mut records = Vec::with_capacity(MAX_RECORDS);
        assert_eq!(
            reader.verify(&records, writer.checkpoint()),
            Err(Error::InvalidCount)
        );
        for id in 1..=i64::try_from(MAX_RECORDS).unwrap() {
            let mutation = Mutation {
                hold_id: id,
                occurred_at_unix_seconds: id,
                ..PLACE
            };
            records.push(writer.append(mutation, placer())?);
        }
        let start = writer.checkpoint();
        assert_eq!(reader.verify(&records, start), Ok(MAX_RECORDS));
        let next = writer.append(
            Mutation {
                occurred_at_unix_seconds: MAX_UNIX_SECONDS,
                ..RELEASE
            },
            releaser(),
        )?;
        records.push(next);
        assert_eq!(
            reader.verify(&records, writer.checkpoint()),
            Err(Error::InvalidCount)
        );
        let resumed = HoldAuditChain::resume(SCOPE, start)?;
        assert_eq!(resumed.verify(&[next], writer.checkpoint()), Ok(1));
        Ok(())
    }

    #[test]
    fn reject_malformed_checkpoints_and_sequence_overflow() -> Result<(), Error> {
        let mut writer = HoldAuditChain::new(SCOPE)?;
        let root = writer.checkpoint();
        writer.append(PLACE, placer())?;
        let end = writer.checkpoint();
        for invalid in [
            Checkpoint {
                sequence: -1,
                ..end
            },
            Checkpoint {
                sequence: 1,
                ..root
            },
            Checkpoint {
                digest: ZERO,
                ..end
            },
            Checkpoint {
                digest: end.digest,
                ..root
            },
            Checkpoint {
                occurred_at_unix_seconds: 1,
                ..root
            },
            Checkpoint {
                occurred_at_unix_seconds: -1,
                ..end
            },
        ] {
            assert_eq!(
                HoldAuditChain::resume(SCOPE, invalid).err(),
                Some(Error::InvalidCheckpoint)
            );
        }
        let last = Checkpoint {
            sequence: i64::MAX,
            ..end
        };
        let mut full = HoldAuditChain::resume(SCOPE, last)?;
        assert_eq!(
            full.append(RELEASE, releaser()).err(),
            Some(Error::SequenceOverflow)
        );
        assert!(full.checkpoint() == last);
        Ok(())
    }
}
