//! Tenant-scoped verification of one audit stream generation, in writer order.
//! Serialize under the stream lock. Load the predecessor, policy and complete
//! batch seal from fresh authenticated storage independent of the records.
//! SHA-256 alone cannot establish which history is authoritative.
//!
//! Persist terminal evidence and valid policy/clock advances even on denial.
//! Advance the durable predecessor only after complete success. Restore all
//! fences before reuse. Never restart from genesis on a failed checkpoint read.
//! Times are UTC Unix seconds. Only fieldless decisions are safe to log.
#![forbid(unsafe_code)]

use crate::audit_log_tamper_fence_guard as writer;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const READ: &str = "compliance.read";

// Audit column of admin-identity's private roles::PERM_CLASSES. The global
// audit console grants alone never authorize this scoped compliance check.
const AUDIT: &[&str] = &[
    "users.read",
    READ,
    "audit.read",
    "audit.export",
    "mam.read",
    "exchange.assessment.read",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub stream_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum AllowedSeals {
    Chain,
    Merkle,
    Either,
}

/// The retention deadline is the batch-wide value committed by the writer.
/// It may only advance. Count and seal restrictions may only tighten.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub retention_until: i64,
    pub max_batch_count: usize,
    pub allowed_seals: AllowedSeals,
}

/// Trusted predecessor. Sequence zero requires the writer's nonzero genesis.
#[derive(Clone, Copy)]
pub struct Checkpoint {
    pub binding: Binding,
    pub sequence: i64,
    pub hash: Digest,
    pub held_floor: Policy,
    pub last_now: i64,
}

/// Both modes check every chain link. Merkle uses the RFC 6962 tree shape
/// over the ordered raw 32-byte link hashes, with leaf/node tags 0 and 1.
#[derive(Clone, Copy)]
pub enum Seal {
    Chain(Digest),
    Merkle(Digest),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

/// Server evidence. Supply matching terminal facts even if policy or seal
/// resolution failed. A rejected batch by itself is not evidence of compromise.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
    pub seal: Option<Seal>,
}

/// Original writer identity and exact UTF-8 event, never normalized.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    pub actor_id: ActorId,
    pub sequence: i64,
    pub payload: &'a str,
    pub prev_hash: Digest,
    pub hash: Digest,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub records: &'a [Record<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidCheckpoint,
    InvalidPolicy,
    InvalidTime,
    InvalidCount,
    InvalidRecord,
    SequenceOverflow,
    Gap,
    Replay,
    ZeroDigest,
    PreviousHashMismatch,
    HashMismatch,
    InvalidSeal,
    AllocationFailed,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.user.1 != binding.generation
            || self.domain != Some(binding.tenant_id)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let tenant = binding.tenant_id;
        // A second role could supply the unrestricted assignment while the
        // actual permission came from a different OU. No global fallback.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("audit"))
            || self.permissions.len() > AUDIT.len()
            || self.permissions.contains("users.impersonate")
            || !self.permissions.contains(READ)
            || self
                .permissions
                .iter()
                .any(|p| !AUDIT.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding
            || !(1..=MAX_UNIX_SECONDS).contains(&self.retention_until)
            || !(1..=writer::MAX_BATCH_COUNT).contains(&self.max_batch_count)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self, now: i64) -> Result<Self, Denial> {
        live.validate(self.binding)?;
        if live.retention_until < self.retention_until || live.retention_until <= now {
            return Err(Denial::InvalidPolicy);
        }
        use AllowedSeals::*;
        let allowed_seals = match (self.allowed_seals, live.allowed_seals) {
            (Chain, Merkle) | (Merkle, Chain) => return Err(Denial::InvalidPolicy),
            (Either, allowed) | (allowed, _) => allowed,
        };
        Ok(Self {
            allowed_seals,
            max_batch_count: self.max_batch_count.min(live.max_batch_count),
            ..live
        })
    }
}

pub struct ComplianceAuditTamperSealGuard {
    binding: Binding,
    sequence: i64,
    hash: Digest,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
}

impl ComplianceAuditTamperSealGuard {
    pub fn new(binding: Binding, checkpoint: Checkpoint) -> Result<Self, Denial> {
        if binding != checkpoint.binding
            || binding.tenant_id <= 0
            || binding.stream_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        checkpoint.held_floor.validate(binding)?;
        if checkpoint.sequence < 0
            || !(0..checkpoint.held_floor.retention_until).contains(&checkpoint.last_now)
        {
            return Err(Denial::InvalidCheckpoint);
        }
        nonzero(checkpoint.hash)?;
        Ok(Self {
            binding,
            sequence: checkpoint.sequence,
            hash: checkpoint.hash,
            held_floor: checkpoint.held_floor,
            last_now: checkpoint.last_now,
            terminal: None,
        })
    }

    /// Clockless observation grants no access. Only stronger terminal evidence
    /// can replace a latch. Transient quarantine is checked after authorization.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Compromised, Denial::Compromised),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Resolve both sealed principals afresh for each verification.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |binding| {
            Authority {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(binding)
        })
    }

    fn check(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if !(self.last_now..MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.tighten(policy, now)?;
        // Trusted tightening survives rejected records. Never advance the
        // replay cursor until the entire authenticated range has verified.
        self.held_floor = floor;
        self.last_now = now;
        let seal = live.seal.ok_or(Denial::InvalidSeal)?;
        let (sequence, hash) = self.verify_batch(request.records, seal)?;
        self.sequence = sequence;
        self.hash = hash;
        Ok(())
    }

    fn verify_batch(&self, records: &[Record<'_>], seal: Seal) -> Result<(i64, Digest), Denial> {
        if !(1..=self.held_floor.max_batch_count).contains(&records.len()) {
            return Err(Denial::InvalidCount);
        }
        // Check the whole byte budget before allocating or hashing any prefix.
        records
            .iter()
            .try_fold(writer::MAX_BATCH_BYTES, |remaining, record| {
                remaining.checked_sub(record.payload.len())
            })
            .ok_or(Denial::InvalidRecord)?;
        let mut leaves = Vec::new();
        let expected = match (self.held_floor.allowed_seals, seal) {
            (AllowedSeals::Chain, Seal::Merkle(_)) | (AllowedSeals::Merkle, Seal::Chain(_)) => {
                return Err(Denial::InvalidSeal);
            }
            (_, Seal::Chain(tail)) => nonzero(tail)?,
            (_, Seal::Merkle(root)) => {
                nonzero(root)?;
                leaves
                    .try_reserve(records.len())
                    .map_err(|_| Denial::AllocationFailed)?;
                root
            }
        };
        let mut sequence = self.sequence;
        let mut hash = self.hash;
        for record in records {
            sequence = sequence.checked_add(1).ok_or(Denial::SequenceOverflow)?;
            if record.sequence < sequence {
                return Err(Denial::Replay);
            }
            if record.sequence > sequence {
                return Err(Denial::Gap);
            }
            hash = record.verify(self.held_floor, hash)?;
            if matches!(seal, Seal::Merkle(_)) {
                leaves.push(hash);
            }
        }
        let actual = match seal {
            Seal::Chain(_) => hash,
            Seal::Merkle(_) => merkle_root(&leaves)?,
        };
        if !same_hash(actual, expected) {
            return Err(Denial::InvalidSeal);
        }
        Ok((sequence, hash))
    }
}

fn same_hash(a: Digest, b: Digest) -> bool {
    CtOutput::<Sha256>::new(a.0.into()) == CtOutput::new(b.0.into())
}

fn nonzero(hash: Digest) -> Result<Digest, Denial> {
    if same_hash(hash, Digest([0; 32])) {
        return Err(Denial::ZeroDigest);
    }
    Ok(hash)
}

// Split at the largest power of two strictly below the leaf count. Depth
// is bounded by MAX_BATCH_COUNT (at most 16 splits), with no node allocation.
fn merkle_root(leaves: &[Digest]) -> Result<Digest, Denial> {
    let hash = match leaves {
        [] => return Err(Denial::InvalidCount),
        [leaf] => Sha256::new().chain_update([0]).chain_update(leaf.0),
        _ => {
            let width = leaves
                .len()
                .checked_next_power_of_two()
                .ok_or(Denial::InvalidCount)?;
            let (left, right) = leaves
                .split_at_checked(width / 2)
                .ok_or(Denial::InvalidCount)?;
            Sha256::new()
                .chain_update([1])
                .chain_update(merkle_root(left)?.0)
                .chain_update(merkle_root(right)?.0)
        }
    };
    nonzero(Digest(hash.finalize().into()))
}

impl Record<'_> {
    fn verify(&self, policy: Policy, previous: Digest) -> Result<Digest, Denial> {
        if !same_hash(nonzero(self.prev_hash)?, previous) {
            return Err(Denial::PreviousHashMismatch);
        }
        nonzero(self.hash)?;
        if !(1..=writer::MAX_ENTRY_BYTES).contains(&self.payload.len())
            || self.payload.trim().is_empty()
            || self.payload.chars().any(forbidden_char)
        {
            return Err(Denial::InvalidRecord);
        }
        let binding = writer::Binding {
            tenant_id: policy.binding.tenant_id,
            stream_id: policy.binding.stream_id,
            generation: policy.binding.generation,
            actor_id: self.actor_id,
        };
        if self.sequence == 1 {
            let genesis = writer::AuditLogTamperFenceGuard::new(binding)
                .map_err(|_| Denial::InvalidCheckpoint)?
                .checkpoint();
            if !same_hash(previous, genesis.hash) {
                return Err(Denial::InvalidCheckpoint);
            }
        }
        let entry = writer::Entry {
            sequence: self.sequence,
            payload: self.payload.as_bytes(),
        };
        let computed = entry
            .hash(binding, previous, policy.retention_until)
            .map_err(|_| Denial::InvalidRecord)?;
        if !same_hash(computed, self.hash) {
            return Err(Denial::HashMismatch);
        }
        Ok(computed)
    }
}

fn forbidden_char(c: char) -> bool {
    // Preserve the audit writer's multiline text, including tabs.
    (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        || (!c.is_ascii() && c.is_whitespace())
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
                | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
                | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
                | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    type Guard = ComplianceAuditTamperSealGuard;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        stream_id: 11,
        generation: Generation(17),
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        retention_until: 200,
        max_batch_count: 3,
        allowed_seals: AllowedSeals::Either,
    };
    const ZERO: Digest = Digest([0; 32]);

    // Independent SHA-256 vectors for the writer V1 format and an uneven
    // three-leaf tree. Actor 13 wrote all three records with deadline 200.
    fn digest(hex: &str) -> Digest {
        Digest::from_hex(hex).unwrap()
    }

    fn checkpoint() -> Checkpoint {
        Checkpoint {
            binding: BINDING,
            sequence: 0,
            hash: digest("d2f82dfe9c05d69b53e61889f11cb3a297c626863a0e6574210f7f4ead60147e"),
            held_floor: POLICY,
            last_now: 0,
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, checkpoint()).unwrap()
    }

    fn records() -> [Record<'static>; 3] {
        let a = Record {
            actor_id: ActorId::new(13).unwrap(),
            sequence: 1,
            payload: "alpha",
            prev_hash: checkpoint().hash,
            hash: digest("48681dff10fa73368e094ee2019dd3cb5def9eacdecfd214ebd08ed283da592b"),
        };
        let b = Record {
            sequence: 2,
            payload: "beta",
            prev_hash: a.hash,
            hash: digest("e88067c8dc46e6a354926dc6daf47dae405236d1be88c363c862c160fadc51c8"),
            ..a
        };
        let c = Record {
            sequence: 3,
            payload: "gamma",
            prev_hash: b.hash,
            hash: digest("ee1986a5aa2425fa0ea12fdc2e62a47e07217b2877e47109ebd2073a96773f75"),
            ..a
        };
        [a, b, c]
    }

    fn live() -> Live {
        Live {
            binding: BINDING,
            legal_hold: false,
            immutable: false,
            locked: false,
            state: State::Active,
            policy: Some(POLICY),
            seal: Some(Seal::Merkle(digest(
                "52ebf394257312343d1bb8a734842f0b9115424d15479cae989b441d3a660395",
            ))),
        }
    }

    fn request<'a>(records: &'a [Record<'a>]) -> Request<'a> {
        Request {
            binding: BINDING,
            records,
        }
    }

    fn run(g: &mut Guard, live: Live, rows: &[Record<'_>], now: i64) -> Result<(), Denial> {
        g.check(live, request(rows), now, |_| Ok(()))
    }

    #[test]
    fn independent_merkle_and_chain_seals_agree_across_batch_boundaries() {
        let [a, b, c] = records();
        let mut first = guard();
        assert_eq!(run(&mut first, live(), &[a, b, c], 0), Ok(()));
        assert_eq!(run(&mut first, live(), &[a, b, c], 0), Err(Replay));

        let mut other = guard();
        let chain = Live {
            seal: Some(Seal::Chain(b.hash)),
            ..live()
        };
        assert_eq!(run(&mut other, chain, &[a], 1), Err(InvalidSeal));
        assert_eq!(run(&mut other, chain, &[a, b], 1), Ok(()));
        assert_eq!(run(&mut other, chain, &[b], 1), Err(Replay));
        let tail = Live {
            seal: Some(Seal::Chain(c.hash)),
            ..live()
        };
        assert_eq!(run(&mut other, tail, &[c], 2), Ok(()));
        assert!(same_hash(other.hash, first.hash));
    }

    #[test]
    fn retained_predecessor_cannot_be_spliced_into_a_different_stream() {
        let [a, b, c] = records();
        let head = Checkpoint {
            sequence: a.sequence,
            hash: a.hash,
            last_now: 10,
            ..checkpoint()
        };
        let seal = Some(Seal::Chain(c.hash));
        let mut original = Guard::new(BINDING, head).unwrap();
        let binding = Binding {
            stream_id: 12,
            ..BINDING
        };
        let policy = Policy { binding, ..POLICY };
        let mut foreign = Guard::new(
            binding,
            Checkpoint {
                binding,
                held_floor: policy,
                ..head
            },
        )
        .unwrap();
        let evidence = Live {
            binding,
            policy: Some(policy),
            seal,
            ..live()
        };
        let batch = Request {
            binding,
            records: &[b, c],
        };
        assert_eq!(
            foreign.check(evidence, batch, 11, |_| Ok(())),
            Err(HashMismatch)
        );
        assert_eq!(foreign.sequence, 1);
        assert_eq!(
            run(&mut original, Live { seal, ..live() }, &[b, c], 11),
            Ok(())
        );
        assert_eq!(original.sequence, 3);
    }

    #[test]
    fn aggregate_byte_limit_is_checked_before_hashing() {
        let [a, ..] = records();
        let payload = "x".repeat(writer::MAX_ENTRY_BYTES);
        let row = Record {
            payload: &payload,
            ..a
        };
        let count = writer::MAX_BATCH_BYTES / writer::MAX_ENTRY_BYTES;
        let policy = Policy {
            max_batch_count: count + 1,
            ..POLICY
        };
        let mut g = Guard::new(
            BINDING,
            Checkpoint {
                held_floor: policy,
                ..checkpoint()
            },
        )
        .unwrap();
        let evidence = Live {
            policy: Some(policy),
            ..live()
        };
        let mut batch = vec![row; count];
        assert_eq!(run(&mut g, evidence, &batch, 1), Err(HashMismatch));
        batch.push(Record { payload: "x", ..a });
        assert_eq!(run(&mut g, evidence, &batch, 1), Err(InvalidRecord));
        assert_eq!(g.sequence, 0);
    }

    #[test]
    fn tampering_gaps_and_replays_never_commit_a_prefix() {
        let [a, b, c] = records();
        let mut g = guard();
        for (middle, expected) in [
            (a, Replay),
            (c, Gap),
            (
                Record {
                    prev_hash: ZERO,
                    ..b
                },
                ZeroDigest,
            ),
            (Record { hash: ZERO, ..b }, ZeroDigest),
            (
                Record {
                    prev_hash: c.hash,
                    ..b
                },
                PreviousHashMismatch,
            ),
            (Record { hash: c.hash, ..b }, HashMismatch),
            (
                Record {
                    actor_id: ActorId::new(19).unwrap(),
                    ..b
                },
                HashMismatch,
            ),
            (
                Record {
                    payload: "changed",
                    ..b
                },
                HashMismatch,
            ),
        ] {
            assert_eq!(run(&mut g, live(), &[a, middle, c], 42), Err(expected));
        }
        for (seal, error) in [
            (None, InvalidSeal),
            (Some(Seal::Merkle(ZERO)), ZeroDigest),
            (Some(Seal::Chain(ZERO)), ZeroDigest),
            (Some(Seal::Merkle(c.hash)), InvalidSeal),
            (Some(Seal::Chain(a.hash)), InvalidSeal),
        ] {
            assert_eq!(
                run(&mut g, Live { seal, ..live() }, &records(), 42),
                Err(error)
            );
        }
        assert_eq!(run(&mut g, live(), &[a, b], 42), Err(InvalidSeal));
        assert_eq!(run(&mut g, live(), &records(), 42), Ok(()));
    }

    #[test]
    fn foreign_bindings_cannot_observe_or_set_latches() {
        let mut g = guard();
        let held = Live {
            legal_hold: true,
            ..live()
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                stream_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(18),
                ..BINDING
            },
        ] {
            let foreign = Request {
                binding,
                records: &[],
            };
            assert_eq!(
                g.check(held, foreign, -1, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(Live { binding, ..held }), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Ok(()));
            let quarantined = Live {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(
                g.check(quarantined, foreign, -1, |_| unreachable!()),
                Err(BindingMismatch)
            );
        }
        assert_eq!(g.observe(held), Err(LegalHold));
        let mut foreign = request(&[]);
        foreign.binding.stream_id = 99;
        assert_eq!(
            g.check(live(), foreign, 0, |_| unreachable!()),
            Err(BindingMismatch)
        );
        assert_eq!(
            g.observe(Live {
                binding: foreign.binding,
                ..live()
            }),
            Err(BindingMismatch)
        );
    }

    #[test]
    fn clockless_terminal_priority_survives_missing_policy_and_denied_sessions() {
        let mut g = guard();
        let evidence = Live {
            policy: None,
            seal: None,
            ..live()
        };
        for (event, denial) in [
            (
                Live {
                    state: State::Disabled,
                    ..evidence
                },
                Disabled,
            ),
            (
                Live {
                    state: State::Revoked,
                    ..evidence
                },
                Revoked,
            ),
            (
                Live {
                    state: State::Compromised,
                    ..evidence
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..evidence
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..evidence
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..evidence
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(event, request(&[]), i64::MAX, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(g.observe(live()), Err(denial));
            assert_eq!(
                g.observe(Live {
                    state: State::Disabled,
                    ..live()
                }),
                Err(denial)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_seal_and_inventory() {
        let mut g = guard();
        let quarantined = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(g.observe(quarantined), Ok(()));
        for (evidence, now) in [
            (quarantined, 2),
            (
                Live {
                    policy: None,
                    ..live()
                },
                2,
            ),
            (
                Live {
                    seal: None,
                    ..live()
                },
                2,
            ),
            (live(), i64::MAX),
            (live(), 2),
        ] {
            assert_eq!(
                g.check(evidence, request(&[]), now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(run(&mut g, quarantined, &[], 2), Err(Quarantined));
        assert_eq!(run(&mut g, live(), &records(), 0), Ok(()));
    }

    #[test]
    fn disjoint_seal_policies_preserve_floor_clock_and_replay_cursor() {
        let [a, b, c] = records();
        for (held, incoming) in [
            (AllowedSeals::Chain, AllowedSeals::Merkle),
            (AllowedSeals::Merkle, AllowedSeals::Chain),
        ] {
            let mut g = guard();
            let pinned = Policy {
                allowed_seals: held,
                ..POLICY
            };
            let opposite = Policy {
                allowed_seals: incoming,
                max_batch_count: 1,
                retention_until: 300,
                ..POLICY
            };
            let pin = Live {
                policy: Some(pinned),
                ..live()
            };
            assert_eq!(run(&mut g, pin, &[], 4), Err(InvalidCount));
            let conflict = Live {
                policy: Some(opposite),
                ..live()
            };
            assert_eq!(run(&mut g, conflict, &[a], 99), Err(InvalidPolicy));
            assert!(g.held_floor == pinned);
            assert_eq!((g.last_now, g.sequence), (4, 0));
            let chain = Live {
                seal: Some(Seal::Chain(c.hash)),
                ..live()
            };
            let (accepted, denied) = if held == AllowedSeals::Chain {
                (chain, live())
            } else {
                (live(), chain)
            };
            assert_eq!(run(&mut g, denied, &[a, b, c], 5), Err(InvalidSeal));
            assert_eq!(run(&mut g, accepted, &[a, b, c], 5), Ok(()));
        }
    }

    #[test]
    fn only_valid_monotone_clock_and_policy_updates_survive_refusal() {
        let mut g = guard();
        let tightened = Policy {
            retention_until: 300,
            max_batch_count: 2,
            ..POLICY
        };
        let trusted = Live {
            policy: Some(tightened),
            ..live()
        };
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(run(&mut g, trusted, &[], now), Err(InvalidTime));
        }
        for policy in [
            None,
            Some(Policy {
                max_batch_count: 0,
                ..tightened
            }),
            Some(Policy {
                max_batch_count: usize::MAX,
                ..tightened
            }),
            Some(Policy {
                retention_until: i64::MAX,
                ..tightened
            }),
            Some(Policy {
                retention_until: 0,
                ..tightened
            }),
            Some(Policy {
                binding: Binding {
                    tenant_id: 9,
                    ..BINDING
                },
                ..tightened
            }),
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..live() }, &[], 99),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(run(&mut g, trusted, &[], 300), Err(InvalidPolicy));
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 0);
        assert_eq!(run(&mut g, trusted, &records(), 10), Err(InvalidCount));
        assert!(g.held_floor == tightened);
        assert_eq!(run(&mut g, trusted, &[], 9), Err(InvalidTime));
        assert_eq!(run(&mut g, live(), &records(), 10), Err(InvalidPolicy));
        let relaxed = Policy {
            max_batch_count: 3,
            ..tightened
        };
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: Some(relaxed),
                    ..live()
                },
                &records(),
                10
            ),
            Err(InvalidCount)
        );
        assert!(g.held_floor == tightened);
    }

    #[test]
    fn malformed_checkpoints_and_sequence_exhaustion_fail_closed() {
        for binding in [
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                stream_id: -1,
                ..BINDING
            },
        ] {
            let head = Checkpoint {
                binding,
                held_floor: Policy { binding, ..POLICY },
                ..checkpoint()
            };
            assert!(matches!(Guard::new(binding, head), Err(BindingMismatch)));
            assert!(matches!(Guard::new(BINDING, head), Err(BindingMismatch)));
        }
        for head in [
            Checkpoint {
                sequence: -1,
                ..checkpoint()
            },
            Checkpoint {
                last_now: i64::MAX,
                ..checkpoint()
            },
            Checkpoint {
                last_now: -1,
                ..checkpoint()
            },
        ] {
            assert!(matches!(Guard::new(BINDING, head), Err(InvalidCheckpoint)));
        }
        let zero = Checkpoint {
            hash: ZERO,
            ..checkpoint()
        };
        assert!(matches!(Guard::new(BINDING, zero), Err(ZeroDigest)));
        let exhausted = Checkpoint {
            sequence: i64::MAX,
            ..checkpoint()
        };
        let mut g = Guard::new(BINDING, exhausted).unwrap();
        assert_eq!(run(&mut g, live(), &records(), 1), Err(SequenceOverflow));
        let [a, b, _] = records();
        let mut g = guard();
        g.hash = b.hash;
        assert_eq!(
            run(
                &mut g,
                live(),
                &[Record {
                    prev_hash: b.hash,
                    ..a
                }],
                0
            ),
            Err(InvalidCheckpoint)
        );
    }

    #[test]
    fn rejects_invisible_and_oversized_events_without_echo() {
        let [a, ..] = records();
        let mut g = guard();
        let oversized = "x".repeat(writer::MAX_ENTRY_BYTES + 1);
        for payload in ["", "  ", &oversized] {
            assert_eq!(
                run(&mut g, live(), &[Record { payload, ..a }], 1),
                Err(InvalidRecord)
            );
        }
        for ch in [
            '\u{c}', '\u{a0}', '\u{2007}', '\u{3000}', '\u{034f}', '\u{115f}', '\u{1160}',
            '\u{3164}', '\u{ffa0}',
        ]
        .into_iter()
        .chain('\u{fe00}'..='\u{fe0f}')
        .chain('\u{e0100}'..='\u{e01ef}')
        {
            let payload = format!("private{ch}event");
            let denial = run(
                &mut g,
                live(),
                &[Record {
                    payload: &payload,
                    ..a
                }],
                1,
            )
            .unwrap_err();
            assert_eq!(format!("{denial:?}"), "InvalidRecord");
        }
    }

    #[test]
    fn audit_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let audit: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|part| part == "audit"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(audit, AUDIT.iter().copied().collect());
    }

    #[test]
    fn requires_matching_direct_principals_and_one_scoped_audit_role() {
        let actor = ActorId::new(23).unwrap();
        let user = (actor, BINDING.generation);
        let classes = BTreeSet::from(["audit".to_owned()]);
        let permissions = BTreeSet::from([READ.to_owned()]);
        let valid = Authority {
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(valid.authorize(BINDING), Ok(()));
        for bad in [
            Authority {
                direct: false,
                ..valid
            },
            Authority {
                user: (actor, Generation(0)),
                ..valid
            },
            Authority {
                admin: (actor, Generation(18)),
                ..valid
            },
            Authority {
                admin: (ActorId::new(24).unwrap(), user.1),
                ..valid
            },
            Authority {
                domain: None,
                ..valid
            },
            Authority {
                domain: Some(8),
                ..valid
            },
            Authority {
                admin_scope: None,
                ..valid
            },
            Authority {
                admin_scope: Some(8),
                ..valid
            },
            Authority { roles: 0, ..valid },
            Authority { roles: 2, ..valid },
            Authority {
                unconfined: false,
                ..valid
            },
            Authority {
                classes: None,
                ..valid
            },
            Authority {
                classes: Some(&BTreeSet::from(["security".into()])),
                ..valid
            },
            Authority {
                classes: Some(&BTreeSet::from(["audit".into(), "security".into()])),
                ..valid
            },
            Authority {
                permissions: &BTreeSet::from(["audit.read".into()]),
                ..valid
            },
        ] {
            assert_eq!(bad.authorize(BINDING), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "compliance.write",
            "audit.read.extra",
            "audit.read\u{fe0f}",
            "*",
        ] {
            let mixed = BTreeSet::from([READ.to_owned(), extra.to_owned()]);
            assert_eq!(
                Authority {
                    permissions: &mixed,
                    ..valid
                }
                .authorize(BINDING),
                Err(Forbidden)
            );
        }
        let all = AUDIT.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            Authority {
                permissions: &all,
                ..valid
            }
            .authorize(BINDING),
            Ok(())
        );
    }
}
