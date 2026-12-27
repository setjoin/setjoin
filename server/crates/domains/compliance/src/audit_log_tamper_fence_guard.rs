//! In-memory append preflight for one authenticated audit stream. Serialize
//! under the stream lock. Persist the records, checkpoint and terminal evidence
//! together and reconcile uncertain commits before reusing the guard. Persist
//! terminal evidence even on refused writes. A SHA-256 chain needs independent,
//! fresh, authenticated checkpoints to detect truncation or a rehashed fork.
//!
//! Times are UTC Unix seconds. Only fieldless denials are safe for logging.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

pub use crate::audit_hash_chain_guard::{
    MAX_ENTRIES as MAX_BATCH_COUNT, MAX_EXPORT_BYTES as MAX_BATCH_BYTES,
    MAX_PAYLOAD_BYTES as MAX_ENTRY_BYTES,
};
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const ZERO: Digest = Digest([0; 32]);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub stream_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_entry_bytes: usize,
    pub max_batch_count: usize,
    /// Absolute deadline for every entry in this batch.
    pub retention_until: i64,
}

#[derive(Clone, Copy, Default)]
pub struct Fences {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    /// Includes durable revocation after a confirmed credential replay or clone.
    pub revoked: bool,
}

/// Server-owned evidence, independent of the submitted batch.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub fences: Fences,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Checkpoint {
    pub binding: Binding,
    pub sequence: i64,
    pub hash: Digest,
    pub held_floor: i64,
    pub last_now: i64,
    pub fences: Fences,
}

/// Canonical event bytes. Never interpret or normalize the payload.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub sequence: i64,
    pub payload: &'a [u8],
}

/// Pin both ends. The guard derives every intermediate link itself.
#[derive(Clone, Copy)]
pub struct Batch<'a> {
    pub prev_hash: Digest,
    pub entries: &'a [Entry<'a>],
    /// Obtain from the trusted producer independently of the bytes under review.
    pub tail_hash: Digest,
}

/// Verified links in input order for persistence alongside the original events.
#[must_use]
pub struct Link {
    pub sequence: i64,
    pub prev_hash: Digest,
    pub hash: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    InvalidCheckpoint,
    InvalidTime,
    InvalidPolicy,
    RetentionRegression,
    InvalidCount,
    InvalidSize,
    SequenceOverflow,
    SequenceMismatch,
    ZeroDigest,
    PreviousHashMismatch,
    TailMismatch,
    AllocationFailed,
}

fn same_hash(a: Digest, b: Digest) -> bool {
    CtOutput::<Sha256>::new(a.0.into()) == CtOutput::new(b.0.into())
}

fn nonzero(hash: Digest) -> Result<Digest, Denial> {
    if same_hash(hash, ZERO) {
        return Err(Denial::ZeroDigest);
    }
    Ok(hash)
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0 || self.stream_id <= 0 || self.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn prefix(self, domain: &[u8]) -> Sha256 {
        Sha256::new()
            .chain_update(domain)
            .chain_update(self.tenant_id.to_be_bytes())
            .chain_update(self.stream_id.to_be_bytes())
            .chain_update(self.actor_id.get().to_be_bytes())
            .chain_update(self.generation.0.to_be_bytes())
    }

    fn genesis(self) -> Result<Digest, Denial> {
        self.validate()?;
        let hash = self
            .prefix(b"setjoin/compliance/audit-fence/genesis/v1\0")
            .finalize();
        nonzero(Digest(hash.into()))
    }
}

impl Entry<'_> {
    /// Derive the producer's next digest. This grants no append authority.
    /// V1 commits to the binding, raw predecessor, sequence, retention deadline,
    /// byte length and exact event bytes. All integers are 64-bit big-endian.
    pub fn hash(self, binding: Binding, prev: Digest, until: i64) -> Result<Digest, Denial> {
        binding.validate()?;
        nonzero(prev)?;
        if self.sequence <= 0 {
            return Err(Denial::SequenceMismatch);
        }
        if !(1..=MAX_UNIX_SECONDS).contains(&until) {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=MAX_ENTRY_BYTES).contains(&self.payload.len()) {
            return Err(Denial::InvalidSize);
        }
        let len = u64::try_from(self.payload.len()).map_err(|_| Denial::InvalidSize)?;
        let hash = binding
            .prefix(b"setjoin/compliance/audit-fence/entry/v1\0")
            .chain_update(prev.0)
            .chain_update(self.sequence.to_be_bytes())
            .chain_update(until.to_be_bytes())
            .chain_update(len.to_be_bytes())
            .chain_update(self.payload)
            .finalize();
        nonzero(Digest(hash.into()))
    }
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        if self.user != (binding.actor_id, binding.generation)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        binding: Binding,
        has_permission: impl FnOnce(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        // Exact audit console write pair from admin-identity PERM_CLASSES.
        // Audit grants are global-only. Even a matching domain restriction
        // cannot be widened by an unrelated unrestricted assignment.
        let (permission, expected) = ("audit.export", "audit");
        if self.admin_scope.is_some()
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || has_permission("users.impersonate")
            || !global_any(&[permission])
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct AuditLogTamperFenceGuard {
    head: Checkpoint,
}

impl AuditLogTamperFenceGuard {
    /// Only for a verified new stream. Never fall back to genesis on load failure.
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        Ok(Self {
            head: Checkpoint {
                binding,
                sequence: 0,
                hash: binding.genesis()?,
                held_floor: 0,
                last_now: 0,
                fences: Fences::default(),
            },
        })
    }

    /// Restore an independently authenticated checkpoint including all fences.
    pub fn resume(binding: Binding, head: Checkpoint) -> Result<Self, Denial> {
        if head.binding != binding {
            return Err(Denial::Forbidden);
        }
        let genesis = binding.genesis()?;
        nonzero(head.hash)?;
        if head.sequence < 0
            || (head.sequence == 0) != same_hash(head.hash, genesis)
            || !(0..=MAX_UNIX_SECONDS).contains(&head.held_floor)
            || !(0..=head.held_floor).contains(&head.last_now)
            || (head.sequence == 0 && head.held_floor != 0)
            || (head.sequence > 0 && head.last_now == head.held_floor)
        {
            return Err(Denial::InvalidCheckpoint);
        }
        Ok(Self { head })
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.head
    }

    /// Record matching terminal evidence even on error. Stronger protection
    /// supersedes a weaker latch. This path never reads policy or the clock.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.head.binding {
            return Err(Denial::Forbidden);
        }
        let fences = &mut self.head.fences;
        fences.legal_hold |= live.fences.legal_hold;
        fences.immutable |= live.fences.immutable;
        fences.locked |= live.fences.locked;
        fences.revoked |= live.fences.revoked;
        if fences.legal_hold {
            return Err(Denial::LegalHold);
        }
        if fences.immutable {
            return Err(Denial::Immutable);
        }
        if fences.locked {
            return Err(Denial::Locked);
        }
        if fences.revoked {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Resolve both sealed principals afresh for every append.
    pub fn append(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Vec<Link>, Denial> {
        self.check(live, batch, now, || {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .authorize(
                live.binding,
                |p| admin.has_permission(p),
                |wanted| admin.global_any(wanted),
            )
        })
    }

    fn check(
        &mut self,
        live: Live,
        batch: Batch<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Vec<Link>, Denial> {
        self.observe(live)?;
        if !(self.head.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let count = batch.entries.len();
        let delta = i64::try_from(count).map_err(|_| Denial::SequenceOverflow)?;
        let end = self
            .head
            .sequence
            .checked_add(delta)
            .ok_or(Denial::SequenceOverflow)?;
        let policy = live.policy;
        if policy.tenant_id != self.head.binding.tenant_id {
            return Err(Denial::Forbidden);
        }
        authorize()?;
        if !(1..=MAX_ENTRY_BYTES).contains(&policy.max_entry_bytes)
            || !(1..=MAX_BATCH_COUNT).contains(&policy.max_batch_count)
            || policy.retention_until <= now
            || policy.retention_until > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidPolicy);
        }
        if policy.retention_until < self.head.held_floor {
            return Err(Denial::RetentionRegression);
        }
        if !(1..=policy.max_batch_count).contains(&count) {
            return Err(Denial::InvalidCount);
        }
        if !same_hash(nonzero(batch.prev_hash)?, self.head.hash) {
            return Err(Denial::PreviousHashMismatch);
        }
        nonzero(batch.tail_hash)?;

        let mut links = Vec::new();
        links
            .try_reserve(count)
            .map_err(|_| Denial::AllocationFailed)?;
        let mut remaining = MAX_BATCH_BYTES;
        let mut prev_hash = self.head.hash;
        let mut sequence = self.head.sequence;
        for entry in batch.entries {
            sequence = sequence.checked_add(1).ok_or(Denial::SequenceOverflow)?;
            if entry.sequence != sequence {
                return Err(Denial::SequenceMismatch);
            }
            if !(1..=policy.max_entry_bytes).contains(&entry.payload.len()) {
                return Err(Denial::InvalidSize);
            }
            remaining = remaining
                .checked_sub(entry.payload.len())
                .ok_or(Denial::InvalidSize)?;
            let hash = entry.hash(live.binding, prev_hash, policy.retention_until)?;
            links.push(Link {
                sequence,
                prev_hash,
                hash,
            });
            prev_hash = hash;
        }
        if !same_hash(prev_hash, batch.tail_hash) {
            return Err(Denial::TailMismatch);
        }
        self.head = Checkpoint {
            sequence: end,
            hash: prev_hash,
            held_floor: policy.retention_until,
            last_now: now,
            ..self.head
        };
        Ok(links)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type Guard = AuditLogTamperFenceGuard;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            stream_id: 11,
            actor_id: ActorId::new(13).unwrap(),
            generation: Generation(17),
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            fences: Fences::default(),
            policy: Policy {
                tenant_id: 7,
                max_entry_bytes: 5,
                max_batch_count: 2,
                retention_until: 200,
            },
        }
    }

    // Independent SHA-256 vectors for the binding above, deadline 200.
    const ROOT: &str = "d2f82dfe9c05d69b53e61889f11cb3a297c626863a0e6574210f7f4ead60147e";
    const ONE: &str = "48681dff10fa73368e094ee2019dd3cb5def9eacdecfd214ebd08ed283da592b";
    const TWO: &str = "e88067c8dc46e6a354926dc6daf47dae405236d1be88c363c862c160fadc51c8";
    const THREE: &str = "ee1986a5aa2425fa0ea12fdc2e62a47e07217b2877e47109ebd2073a96773f75";
    const A: Entry<'static> = Entry {
        sequence: 1,
        payload: b"alpha",
    };
    const B: Entry<'static> = Entry {
        sequence: 2,
        payload: b"beta",
    };
    const C: Entry<'static> = Entry {
        sequence: 3,
        payload: b"gamma",
    };

    fn batch() -> Batch<'static> {
        Batch {
            prev_hash: Digest::from_hex(ROOT).unwrap(),
            entries: &[A, B],
            tail_hash: Digest::from_hex(TWO).unwrap(),
        }
    }

    fn attempt(
        guard: &mut Guard,
        evidence: Live,
        input: Batch<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        guard.check(evidence, input, now, || Ok(())).map(drop)
    }

    #[test]
    fn producer_hash_commits_to_binding_and_deadline_and_rejects_invalid_fields() {
        let b = binding();
        let prev = batch().prev_hash;
        let first = A.hash(b, prev, 200).unwrap();
        assert_eq!(first, Digest::from_hex(ONE).unwrap());
        assert_ne!(A.hash(b, prev, 201).unwrap(), first);
        let other = Binding {
            generation: Generation(18),
            ..b
        };
        assert_ne!(A.hash(other, prev, 200).unwrap(), first);
        assert_eq!(A.hash(b, ZERO, 200), Err(Denial::ZeroDigest));
        assert_eq!(A.hash(b, prev, i64::MAX), Err(Denial::InvalidPolicy));
        let invalid = Entry { sequence: 0, ..A };
        assert_eq!(invalid.hash(b, prev, 200), Err(Denial::SequenceMismatch));
        let large = Entry {
            payload: &vec![0; MAX_ENTRY_BYTES + 1],
            ..A
        };
        assert_eq!(large.hash(b, prev, 200), Err(Denial::InvalidSize));
    }

    #[test]
    fn links_exact_bytes_and_resumes_across_batches() {
        let mut guard = Guard::new(binding()).unwrap();
        let links = guard.check(live(), batch(), 100, || Ok(())).unwrap();
        let [a, b] = links.as_slice() else {
            panic!("expected two links")
        };
        assert_eq!((a.sequence, b.sequence), (1, 2));
        assert_eq!(a.prev_hash, batch().prev_hash);
        assert_eq!(a.hash, Digest::from_hex(ONE).unwrap());
        assert_eq!(b.prev_hash, a.hash);
        assert_eq!(b.hash, batch().tail_hash);
        let head = guard.checkpoint();
        assert_eq!(head.hash, b.hash);
        assert_eq!(
            (head.sequence, head.held_floor, head.last_now),
            (2, 200, 100)
        );
        let mut resumed = Guard::resume(binding(), head).unwrap();
        let next = Batch {
            prev_hash: b.hash,
            entries: &[C],
            tail_hash: Digest::from_hex(THREE).unwrap(),
        };
        assert_eq!(
            attempt(&mut resumed, live(), batch(), 100),
            Err(Denial::PreviousHashMismatch)
        );
        assert_eq!(attempt(&mut resumed, live(), next, 100), Ok(()));
        assert_eq!(resumed.checkpoint().hash, next.tail_hash);
    }

    #[test]
    fn no_partial_append_on_tampering_gaps_or_replay() {
        let mut guard = Guard::new(binding()).unwrap();
        let base = batch();
        for (prev_hash, tail_hash, error) in [
            (ZERO, base.tail_hash, Denial::ZeroDigest),
            (base.prev_hash, ZERO, Denial::ZeroDigest),
            (base.tail_hash, base.tail_hash, Denial::PreviousHashMismatch),
            (base.prev_hash, base.prev_hash, Denial::TailMismatch),
        ] {
            let input = Batch {
                prev_hash,
                tail_hash,
                ..base
            };
            assert_eq!(attempt(&mut guard, live(), input, 155), Err(error));
        }
        for entries in [[B, A], [A, A], [A, C]] {
            let input = Batch {
                entries: &entries,
                ..base
            };
            assert_eq!(
                attempt(&mut guard, live(), input, 155),
                Err(Denial::SequenceMismatch)
            );
        }
        let truncated = Batch {
            entries: &[A],
            ..base
        };
        assert_eq!(
            attempt(&mut guard, live(), truncated, 155),
            Err(Denial::TailMismatch)
        );
        let entries = [
            A,
            Entry {
                payload: b"PII@x",
                ..B
            },
        ];
        let error = attempt(
            &mut guard,
            live(),
            Batch {
                entries: &entries,
                ..base
            },
            155,
        )
        .unwrap_err();
        assert_eq!(format!("{error:?}"), "TailMismatch");
        assert_eq!(attempt(&mut guard, live(), base, 100), Ok(()));
    }

    #[test]
    fn rejects_sequence_overflow_before_lookup_and_accepts_last_position() {
        let mut head = Guard::new(binding()).unwrap().checkpoint();
        head.sequence = i64::MAX - 1;
        head.hash = batch().tail_hash;
        head.held_floor = 200;
        let mut guard = Guard::resume(binding(), head).unwrap();
        let last = Entry {
            sequence: i64::MAX,
            ..A
        };
        let input = Batch {
            entries: &[last],
            prev_hash: head.hash,
            tail_hash: last.hash(binding(), head.hash, 200).unwrap(),
        };
        let overflow = Batch {
            entries: &[last, A],
            ..input
        };
        assert_eq!(
            guard.check(live(), overflow, 10, || unreachable!()).err(),
            Some(Denial::SequenceOverflow)
        );
        assert_eq!(attempt(&mut guard, live(), input, 10), Ok(()));
        assert_eq!(
            attempt(&mut guard, live(), input, 10),
            Err(Denial::SequenceOverflow)
        );
    }

    #[test]
    fn invalid_policy_clock_or_grant_cannot_move_the_floor_or_head() {
        let mut guard = Guard::new(binding()).unwrap();
        let mut evidence = live();
        let p = evidence.policy;
        for (max_entry_bytes, max_batch_count, retention_until) in [
            (0, 2, 200),
            (MAX_ENTRY_BYTES + 1, 2, 200),
            (5, 0, 200),
            (5, MAX_BATCH_COUNT + 1, 200),
            (5, 2, -1),
            (5, 2, 150),
            (5, 2, MAX_UNIX_SECONDS + 1),
            (5, 2, i64::MAX),
        ] {
            evidence.policy = Policy {
                max_entry_bytes,
                max_batch_count,
                retention_until,
                ..p
            };
            assert_eq!(
                attempt(&mut guard, evidence, batch(), 150),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!((guard.head.held_floor, guard.head.last_now), (0, 0));
        }
        evidence.policy = Policy { tenant_id: 8, ..p };
        assert_eq!(
            attempt(&mut guard, evidence, batch(), 150),
            Err(Denial::Forbidden)
        );
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.check(live(), batch(), now, || unreachable!()).err(),
                Some(Denial::InvalidTime)
            );
        }
        assert_eq!(
            guard
                .check(live(), batch(), 150, || Err(Denial::Forbidden))
                .err(),
            Some(Denial::Forbidden)
        );
        assert_eq!(attempt(&mut guard, live(), batch(), 100), Ok(()));
        evidence = live();
        evidence.policy.retention_until = 250;
        let prev_hash = guard.head.hash;
        let next = Batch {
            entries: &[C],
            prev_hash,
            tail_hash: C.hash(binding(), prev_hash, 250).unwrap(),
        };
        assert_eq!(
            attempt(&mut guard, evidence, next, 99),
            Err(Denial::InvalidTime)
        );
        assert_eq!(attempt(&mut guard, evidence, next, 110), Ok(()));
        assert_eq!(
            attempt(&mut guard, live(), next, 120),
            Err(Denial::RetentionRegression)
        );
        assert_eq!((guard.head.held_floor, guard.head.last_now), (250, 110));
    }

    #[test]
    fn enforces_exact_entry_batch_and_aggregate_limits() {
        let mut guard = Guard::new(binding()).unwrap();
        let mut evidence = live();
        for entries in [&[][..], &[A, B, C]] {
            assert_eq!(
                attempt(&mut guard, evidence, Batch { entries, ..batch() }, 0),
                Err(Denial::InvalidCount)
            );
        }
        for payload in [b"".as_slice(), b"123456"] {
            let entries = [A, Entry { payload, ..B }];
            assert_eq!(
                attempt(
                    &mut guard,
                    evidence,
                    Batch {
                        entries: &entries,
                        ..batch()
                    },
                    0
                ),
                Err(Denial::InvalidSize)
            );
        }
        evidence.policy.max_entry_bytes = MAX_ENTRY_BYTES;
        evidence.policy.max_batch_count = MAX_BATCH_COUNT;
        let bytes = vec![7; MAX_ENTRY_BYTES];
        let entries: Vec<_> = (1..=(MAX_BATCH_BYTES / MAX_ENTRY_BYTES + 1))
            .map(|i| Entry {
                sequence: i64::try_from(i).unwrap(),
                payload: &bytes,
            })
            .collect();
        assert_eq!(
            attempt(
                &mut guard,
                evidence,
                Batch {
                    entries: &entries,
                    ..batch()
                },
                0
            ),
            Err(Denial::InvalidSize)
        );
        assert_eq!(attempt(&mut guard, live(), batch(), 0), Ok(()));
    }

    #[test]
    fn binding_precedes_both_observation_and_disclosure() {
        let b = binding();
        let mut guard = Guard::new(b).unwrap();
        let head = guard.checkpoint();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { stream_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(bad).err(), Some(Denial::Forbidden));
        }
        let mut held = live();
        held.fences.legal_hold = true;
        let other = [
            Binding { tenant_id: 8, ..b },
            Binding { stream_id: 12, ..b },
            Binding {
                actor_id: ActorId::new(14).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(18),
                ..b
            },
        ];
        for binding in other {
            assert_ne!(binding.genesis().unwrap(), head.hash);
            assert_eq!(Guard::resume(binding, head).err(), Some(Denial::Forbidden));
            assert_eq!(
                guard.observe(Live { binding, ..held }),
                Err(Denial::Forbidden)
            );
            assert_eq!(guard.observe(live()), Ok(()));
        }
        assert_eq!(guard.observe(held), Err(Denial::LegalHold));
        for binding in other {
            assert_eq!(
                guard.observe(Live { binding, ..held }),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn rejects_malformed_or_poisoned_checkpoints() {
        let b = binding();
        let root = Guard::new(b).unwrap().checkpoint();
        assert_eq!(
            Guard::resume(b, Checkpoint { hash: ZERO, ..root }).err(),
            Some(Denial::ZeroDigest)
        );
        for bad in [
            Checkpoint {
                sequence: -1,
                ..root
            },
            Checkpoint {
                hash: batch().tail_hash,
                ..root
            },
            Checkpoint {
                sequence: 1,
                held_floor: 200,
                ..root
            },
            Checkpoint {
                held_floor: 1,
                ..root
            },
            Checkpoint {
                last_now: -1,
                ..root
            },
            Checkpoint {
                sequence: 2,
                hash: batch().tail_hash,
                held_floor: i64::MAX,
                ..root
            },
            Checkpoint {
                sequence: 2,
                hash: batch().tail_hash,
                held_floor: 10,
                last_now: 10,
                ..root
            },
        ] {
            assert_eq!(Guard::resume(b, bad).err(), Some(Denial::InvalidCheckpoint));
        }
    }

    #[test]
    fn terminal_priority_is_clockless_sticky_and_survives_resume() {
        let mut guard = Guard::new(binding()).unwrap();
        for reason in [
            Denial::Revoked,
            Denial::Locked,
            Denial::Immutable,
            Denial::LegalHold,
        ] {
            let mut snapshot = live();
            snapshot.fences = Fences {
                revoked: reason == Denial::Revoked,
                locked: reason == Denial::Locked,
                immutable: reason == Denial::Immutable,
                legal_hold: reason == Denial::LegalHold,
            };
            snapshot.policy.max_batch_count = 0;
            snapshot.policy.retention_until = i64::MAX;
            assert_eq!(
                guard.check(snapshot, batch(), -1, || unreachable!()).err(),
                Some(reason)
            );
            assert_eq!((guard.head.held_floor, guard.head.last_now), (0, 0));
            guard = Guard::resume(binding(), guard.checkpoint()).unwrap();
            assert_eq!(guard.observe(live()), Err(reason));
            assert_eq!(attempt(&mut guard, live(), batch(), i64::MAX), Err(reason));
        }
        let mut fresh = Guard::new(binding()).unwrap();
        let all = guard.checkpoint().fences;
        assert!(all.legal_hold && all.immutable && all.locked && all.revoked);
        assert_eq!(
            fresh.observe(Live {
                fences: all,
                ..live()
            }),
            Err(Denial::LegalHold)
        );
        assert_eq!(
            attempt(&mut fresh, live(), batch(), 10),
            Err(Denial::LegalHold)
        );
    }

    #[test]
    fn only_the_bound_direct_user_with_enforced_audit_class_can_write() {
        let b = binding();
        let actor = (b.actor_id, b.generation);
        let audit = BTreeSet::from(["audit".to_owned()]);
        let writer = Writer {
            user: actor,
            admin: actor,
            domain: Some(b.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: None,
            roles: 1,
            unconfined: true,
            classes: Some(&audit),
        };
        let grant = |w: &Writer<'_>, permissions: &[&str]| {
            w.authorize(
                b,
                |p| permissions.contains(&p),
                |wanted| wanted.iter().any(|p| permissions.contains(p)),
            )
        };
        assert_eq!(grant(&writer, &["audit.export"]), Ok(()));
        for p in [
            "audit.read",
            "audit.export.more",
            "Audit.export",
            "compliance.write",
            "users.impersonate",
        ] {
            assert_eq!(grant(&writer, &[p]), Err(Denial::Forbidden));
        }
        assert_eq!(
            grant(&writer, &["users.impersonate", "audit.export"]),
            Err(Denial::Forbidden)
        );
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit.extra".into()]),
            BTreeSet::from(["security".into()]),
            BTreeSet::from(["audit".into(), "security".into()]),
        ] {
            assert_eq!(
                grant(
                    &Writer {
                        classes: Some(&classes),
                        ..writer
                    },
                    &["audit.export"]
                ),
                Err(Denial::Forbidden)
            );
        }
        let wrong = (ActorId::new(14).unwrap(), b.generation);
        let stale = (b.actor_id, Generation(0));
        for denied in [
            Writer {
                user: wrong,
                admin: wrong,
                ..writer
            },
            Writer {
                admin: wrong,
                ..writer
            },
            Writer {
                user: stale,
                admin: stale,
                ..writer
            },
            Writer {
                admin: (b.actor_id, Generation(18)),
                ..writer
            },
            Writer {
                guest: true,
                ..writer
            },
            Writer {
                impersonated: true,
                ..writer
            },
            Writer {
                agent: true,
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer {
                admin_scope: Some(7),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
        ] {
            assert_eq!(
                denied.authorize(b, |_| unreachable!(), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        let multi = Writer { roles: 2, ..writer };
        assert_eq!(
            multi.authorize(b, |p| p == "audit.export", |_| false),
            Err(Denial::Forbidden)
        );
        assert_eq!(grant(&multi, &["audit.export"]), Ok(()));
    }
}
