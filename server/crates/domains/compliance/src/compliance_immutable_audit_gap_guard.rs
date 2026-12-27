//! Verify one immutable audit stream in writer order under its stream lock.
//! The caller supplies a fresh authenticated checkpoint and an independent
//! expected tail for exactly this batch. A hash chain alone cannot exclude
//! truncation or a rewritten history. Never reset to genesis on a read error.
//!
//! Only feed records from the bound store. Continuity alarms quarantine this
//! generation until independently reconciled. Persist alarms, terminal facts
//! and accepted clock/policy changes even on denial. Advance the durable head
//! only on complete success. Only fieldless decisions may be logged.
//!
//! This stream format commits the source and event time in each link.
//! Its hashes are distinct from the retention-based audit fence format.
#![forbid(unsafe_code)]

use crate::audit_log_tamper_fence_guard::{MAX_BATCH_BYTES, MAX_BATCH_COUNT, MAX_ENTRY_BYTES};
pub use crate::compliance_audit_tamper_seal_guard::{Binding, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799;
const MAX_SKEW: i64 = 86_400;
const READ: &str = "compliance.read";

// Audit column of admin-identity's private roles::PERM_CLASSES. This is
// scoped compliance verification, not access to the global audit console.
const PERM_CLASSES: &[&str] = &[
    "users.read",
    READ,
    "audit.read",
    "audit.export",
    "mam.read",
    "exchange.assessment.read",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
];

/// Stable single-bit source codes for both the wire format and policy mask.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Source {
    Admin = 1,
    Mail = 2,
    Worker = 4,
}

pub const ALL_SOURCES: u8 = Source::Admin as u8 | Source::Mail as u8 | Source::Worker as u8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub allowed_sources: u8,
    pub max_batch_count: usize,
    pub max_batch_bytes: usize,
    pub max_entry_bytes: usize,
    /// Maximum regression from the greatest timestamp ever verified, up to one day.
    pub max_skew_secs: i64,
    /// When allowed, future timestamps are still bounded by max_skew_secs.
    pub allow_future: bool,
}

#[derive(Clone, Copy)]
pub struct Checkpoint {
    pub binding: Binding,
    pub sequence: i64,
    pub hash: Digest,
    pub high_timestamp: i64,
    pub held_floor: Policy,
    pub last_now: i64,
}

#[derive(Clone, Copy)]
pub struct Tail {
    pub sequence: i64,
    pub hash: Digest,
}

/// Server evidence independent of the request. Missing policy or tail never
/// prevents observation of a terminal event.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
    pub tail: Option<Tail>,
}

/// Writer identity is independent of the verifying administrator.
/// Times are Unix seconds. Payload is exact UTF-8, never normalized.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub sequence: i64,
    pub timestamp: i64,
    pub source: Source,
    pub actor_id: ActorId,
    pub payload: &'a str,
    pub prev_hash: Digest,
    pub hash: Digest,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub entries: &'a [Entry<'a>],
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
    InvalidTail,
    InvalidCount,
    InvalidSize,
    InvalidPayload,
    SourceDenied,
    SequenceOverflow,
    Gap,
    Rewind,
    Fork,
    ZeroDigest,
    TimestampRegression,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        // Session generations agree with each other, independently of stream age.
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("audit"))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(READ)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !PERM_CLASSES.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    Authority {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding
            || self.allowed_sources == 0
            || self.allowed_sources & !ALL_SOURCES != 0
            || !(1..=MAX_BATCH_COUNT).contains(&self.max_batch_count)
            || !(1..=MAX_BATCH_BYTES).contains(&self.max_batch_bytes)
            || !(1..=MAX_ENTRY_BYTES).contains(&self.max_entry_bytes)
            || !(0..=MAX_SKEW).contains(&self.max_skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.binding)?;
        let allowed_sources = self.allowed_sources & live.allowed_sources;
        if allowed_sources == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding: self.binding,
            allowed_sources,
            max_batch_count: self.max_batch_count.min(live.max_batch_count),
            max_batch_bytes: self.max_batch_bytes.min(live.max_batch_bytes),
            max_entry_bytes: self.max_entry_bytes.min(live.max_entry_bytes),
            max_skew_secs: self.max_skew_secs.min(live.max_skew_secs),
            allow_future: self.allow_future && live.allow_future,
        })
    }
}

#[derive(Clone, Copy)]
struct Head {
    sequence: i64,
    hash: Digest,
    high_timestamp: i64,
}

pub struct ComplianceImmutableAuditGapGuard {
    binding: Binding,
    head: Head,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    quarantined: bool,
}

impl ComplianceImmutableAuditGapGuard {
    pub fn new(binding: Binding, checkpoint: Checkpoint) -> Result<Self, Denial> {
        if binding != checkpoint.binding
            || binding.tenant_id <= 0
            || binding.stream_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        checkpoint.held_floor.validate(binding)?;
        nonzero(checkpoint.hash)?;
        let genesis = prefix(b"setjoin/compliance/immutable-audit/genesis/v1\0", binding);
        let genesis = Digest(genesis.finalize().into());
        if checkpoint.sequence < 0
            || (checkpoint.sequence == 0) != same_hash(checkpoint.hash, genesis)
            || (checkpoint.sequence == 0 && checkpoint.high_timestamp != 0)
            || !(0..=MAX_TIME).contains(&checkpoint.last_now)
            || !(0..=MAX_TIME).contains(&checkpoint.high_timestamp)
            || exceeds_skew(checkpoint.high_timestamp, checkpoint.last_now, MAX_SKEW)
        {
            return Err(Denial::InvalidCheckpoint);
        }
        Ok(Self {
            binding,
            head: Head {
                sequence: checkpoint.sequence,
                hash: checkpoint.hash,
                high_timestamp: checkpoint.high_timestamp,
            },
            held_floor: checkpoint.held_floor,
            last_now: checkpoint.last_now,
            terminal: None,
            quarantined: false,
        })
    }

    /// Clockless and policy-independent. Stronger terminal evidence wins.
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

    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if self.quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }

        // Trusted limits survive rejected batches. Only commit the local copy
        // of the replay cursor after every link and the expected tail agree.
        self.held_floor = floor;
        self.last_now = now;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let tail = live.tail.ok_or(Denial::InvalidTail)?;
        match self.verify_batch(request.entries, tail) {
            Ok(head) => {
                self.head = head;
                Ok(())
            }
            Err(reason) => {
                self.quarantined = matches!(
                    reason,
                    Denial::Gap
                        | Denial::Rewind
                        | Denial::Fork
                        | Denial::ZeroDigest
                        | Denial::TimestampRegression
                        | Denial::SequenceOverflow
                );
                Err(reason)
            }
        }
    }

    fn verify_batch(&self, entries: &[Entry<'_>], tail: Tail) -> Result<Head, Denial> {
        let floor = self.held_floor;
        let future_skew = if floor.allow_future {
            floor.max_skew_secs
        } else {
            0
        };
        if entries.len() > floor.max_batch_count {
            return Err(Denial::InvalidCount);
        }
        nonzero(tail.hash)?;
        let mut remaining = floor.max_batch_bytes;
        let mut head = self.head;
        for entry in entries {
            let next = head
                .sequence
                .checked_add(1)
                .ok_or(Denial::SequenceOverflow)?;
            if entry.sequence < next {
                return Err(Denial::Rewind);
            }
            if entry.sequence > next {
                return Err(Denial::Gap);
            }
            nonzero(entry.prev_hash)?;
            nonzero(entry.hash)?;
            if !same_hash(entry.prev_hash, head.hash) {
                return Err(Denial::Fork);
            }
            if floor.allowed_sources & entry.source as u8 == 0 {
                return Err(Denial::SourceDenied);
            }
            let size = entry.payload.len();
            if !(1..=floor.max_entry_bytes).contains(&size) {
                return Err(Denial::InvalidSize);
            }
            remaining = remaining.checked_sub(size).ok_or(Denial::InvalidSize)?;
            if entry.payload.trim().is_empty() || entry.payload.chars().any(forbidden_char) {
                return Err(Denial::InvalidPayload);
            }
            if !(0..=MAX_TIME).contains(&entry.timestamp)
                || exceeds_skew(entry.timestamp, self.last_now, future_skew)
            {
                return Err(Denial::InvalidTime);
            }
            if exceeds_skew(head.high_timestamp, entry.timestamp, floor.max_skew_secs) {
                return Err(Denial::TimestampRegression);
            }
            if !same_hash(entry.compute_hash(self.binding)?, entry.hash) {
                return Err(Denial::Fork);
            }
            head = Head {
                sequence: next,
                hash: entry.hash,
                high_timestamp: head.high_timestamp.max(entry.timestamp),
            };
        }
        if head.sequence < tail.sequence {
            return Err(Denial::Gap);
        }
        if head.sequence > tail.sequence || entries.is_empty() {
            return Err(Denial::Rewind);
        }
        if !same_hash(head.hash, tail.hash) {
            return Err(Denial::Fork);
        }
        Ok(head)
    }
}

fn exceeds_skew(timestamp: i64, reference: i64, limit: i64) -> bool {
    timestamp
        .checked_sub(reference)
        .is_none_or(|delta| delta > limit)
}

fn same_hash(left: Digest, right: Digest) -> bool {
    CtOutput::<Sha256>::new(left.0.into()) == CtOutput::new(right.0.into())
}

fn nonzero(hash: Digest) -> Result<(), Denial> {
    if same_hash(hash, Digest([0; 32])) {
        return Err(Denial::ZeroDigest);
    }
    Ok(())
}

// V1 commits the domain tag and binding, then (for entries) the previous
// hash, sequence, timestamp, source byte, actor, byte length and payload.
// All integers except source are eight-byte big-endian.
fn prefix(tag: &[u8], binding: Binding) -> Sha256 {
    Sha256::new()
        .chain_update(tag)
        .chain_update(binding.tenant_id.to_be_bytes())
        .chain_update(binding.stream_id.to_be_bytes())
        .chain_update(binding.generation.0.to_be_bytes())
}

impl Entry<'_> {
    fn compute_hash(&self, binding: Binding) -> Result<Digest, Denial> {
        let len = u64::try_from(self.payload.len()).map_err(|_| Denial::InvalidSize)?;
        let hash = prefix(b"setjoin/compliance/immutable-audit/entry/v1\0", binding)
            .chain_update(self.prev_hash.0)
            .chain_update(self.sequence.to_be_bytes())
            .chain_update(self.timestamp.to_be_bytes())
            .chain_update([self.source as u8])
            .chain_update(self.actor_id.get().to_be_bytes())
            .chain_update(len.to_be_bytes())
            .chain_update(self.payload.as_bytes())
            .finalize();
        Ok(Digest(hash.into()))
    }
}

fn forbidden_char(c: char) -> bool {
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

    type Guard = ComplianceImmutableAuditGapGuard;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        stream_id: 11,
        generation: Generation(17),
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        allowed_sources: ALL_SOURCES,
        max_batch_count: 3,
        max_batch_bytes: 32,
        max_entry_bytes: 16,
        max_skew_secs: 3,
        allow_future: true,
    };
    const ZERO: Digest = Digest([0; 32]);

    fn checkpoint() -> Checkpoint {
        Checkpoint {
            binding: BINDING,
            sequence: 0,
            hash: Digest::from_hex(
                "25856e88f87ce186c7ba624d7283dab18953131fd4fae569fe6e6479eeff648a",
            )
            .unwrap(),
            high_timestamp: 0,
            held_floor: POLICY,
            last_now: 0,
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, checkpoint()).unwrap()
    }

    // Independent V1 vectors. Different writers, timestamps and sources.
    fn entries() -> [Entry<'static>; 3] {
        let a = Entry {
            sequence: 1,
            timestamp: 100,
            source: Source::Admin,
            actor_id: ActorId::new(13).unwrap(),
            payload: "alpha",
            prev_hash: checkpoint().hash,
            hash: Digest::from_hex(
                "eaff55b3dbd17dcdf11d159d87fc05679e608f3cf614448a76120dcfa98f2c59",
            )
            .unwrap(),
        };
        let b = Entry {
            sequence: 2,
            timestamp: 98,
            source: Source::Mail,
            actor_id: ActorId::new(19).unwrap(),
            payload: "beta",
            prev_hash: a.hash,
            hash: Digest::from_hex(
                "4624ea5bc2f88c7fdaff142934fae75ca984fee72ca8a141c580aa794b5badb3",
            )
            .unwrap(),
        };
        let c = Entry {
            sequence: 3,
            timestamp: 97,
            source: Source::Worker,
            actor_id: ActorId::new(23).unwrap(),
            payload: "gamma",
            prev_hash: b.hash,
            hash: Digest::from_hex(
                "27d61f04bd6df0215dafc1388403182a21862d74f7b6e1faf0f4f90ba13f6b0b",
            )
            .unwrap(),
        };
        [a, b, c]
    }

    fn live(last: Entry<'_>) -> Live {
        Live {
            binding: BINDING,
            legal_hold: false,
            immutable: false,
            locked: false,
            state: State::Active,
            policy: Some(POLICY),
            tail: Some(Tail {
                sequence: last.sequence,
                hash: last.hash,
            }),
        }
    }

    fn request<'a>(entries: &'a [Entry<'a>]) -> Request<'a> {
        Request {
            binding: BINDING,
            entries,
        }
    }

    fn run(g: &mut Guard, evidence: Live, rows: &[Entry<'_>], now: i64) -> Result<(), Denial> {
        g.check(evidence, request(rows), now, |_| Ok(()))
    }

    #[test]
    fn verifies_contiguous_ranges_once_per_stream_and_only_commits_complete_batches() {
        let [a, b, c] = entries();
        let mut first = guard();
        assert_eq!(run(&mut first, live(a), &[a], 97), Ok(()));
        assert_eq!(run(&mut first, live(c), &[b, c], 100), Ok(()));
        assert_eq!(first.head.sequence, 3);
        assert_eq!(first.head.high_timestamp, 100);
        assert!(same_hash(first.head.hash, c.hash));
        assert_eq!(run(&mut first, live(c), &[c], 100), Err(Rewind));
        let mut second = guard();
        assert_eq!(run(&mut second, live(c), &[a, b, c], 100), Ok(()));

        for (batch, evidence, reason) in [
            ([a, c], live(c), Gap),
            ([a, a], live(a), Rewind),
            ([a, b], live(c), Gap),
            ([a, b], live(a), Rewind),
            ([a, b], live(Entry { hash: a.hash, ..b }), Fork),
            ([a, b], live(Entry { hash: ZERO, ..b }), ZeroDigest),
            (
                [
                    a,
                    Entry {
                        prev_hash: c.hash,
                        ..b
                    },
                ],
                live(b),
                Fork,
            ),
            (
                [
                    a,
                    Entry {
                        prev_hash: ZERO,
                        ..b
                    },
                ],
                live(b),
                ZeroDigest,
            ),
            ([a, Entry { hash: ZERO, ..b }], live(b), ZeroDigest),
        ] {
            let mut g = guard();
            assert_eq!(run(&mut g, evidence, &batch, 100), Err(reason));
            assert_eq!(g.head.sequence, 0);
            assert_eq!(g.head.high_timestamp, 0);
            assert!(same_hash(g.head.hash, a.prev_hash));
            assert_eq!(run(&mut g, live(a), &[a], 100), Err(Quarantined));
        }
        assert_eq!(run(&mut guard(), live(a), &[], 0), Err(Gap));
    }

    #[test]
    fn hashes_commit_every_field_and_the_independent_tail_rejects_rehashed_forks() {
        let [a, b, ..] = entries();
        for mut forged in [
            Entry {
                source: b.source,
                ..a
            },
            Entry {
                actor_id: b.actor_id,
                ..a
            },
            Entry { timestamp: 99, ..a },
            Entry {
                payload: "private-event",
                ..a
            },
        ] {
            assert_eq!(run(&mut guard(), live(a), &[forged], 100), Err(Fork));
            forged.hash = forged.compute_hash(BINDING).unwrap();
            let reason = run(&mut guard(), live(a), &[forged], 100).unwrap_err();
            assert_eq!(format!("{reason:?}"), "Fork");
        }
        let foreign = Binding {
            stream_id: 12,
            ..BINDING
        };
        let mut g = Guard::new(
            foreign,
            Checkpoint {
                binding: foreign,
                sequence: 1,
                hash: a.hash,
                high_timestamp: 100,
                last_now: 100,
                held_floor: Policy {
                    binding: foreign,
                    ..POLICY
                },
            },
        )
        .unwrap();
        let evidence = Live {
            binding: foreign,
            policy: Some(g.held_floor),
            ..live(b)
        };
        assert_eq!(
            g.check(
                evidence,
                Request {
                    binding: foreign,
                    entries: &[b]
                },
                100,
                |_| Ok(())
            ),
            Err(Fork)
        );
    }

    #[test]
    fn cumulative_regression_cannot_walk_back_the_high_timestamp() {
        let [a, b, c] = entries();
        let policy = Policy {
            max_skew_secs: 2,
            ..POLICY
        };
        let mut g = guard();
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: Some(policy),
                    ..live(b)
                },
                &[a, b],
                100
            ),
            Ok(())
        );
        assert_eq!(run(&mut g, live(c), &[c], 101), Err(TimestampRegression));
        assert_eq!(g.head.sequence, 2);
        assert_eq!(run(&mut g, live(c), &[c], 101), Err(Quarantined));
        for timestamp in [-1, 104, i64::MAX] {
            assert_eq!(
                run(&mut guard(), live(a), &[Entry { timestamp, ..a }], 100),
                Err(InvalidTime)
            );
        }
    }

    #[test]
    fn stale_policy_cannot_undo_any_limit_even_after_denial() {
        let [a, b, c] = entries();
        let strict = Policy {
            allowed_sources: Source::Admin as u8 | Source::Mail as u8,
            max_batch_count: 2,
            max_entry_bytes: 5,
            max_batch_bytes: 8,
            max_skew_secs: 1,
            allow_future: false,
            ..POLICY
        };
        let mut g = guard();
        let tightened = Live {
            policy: Some(strict),
            ..live(c)
        };
        assert_eq!(run(&mut g, tightened, &[a, b, c], 99), Err(InvalidCount));
        assert_eq!(run(&mut g, live(a), &[a], 99), Err(InvalidTime));
        assert_eq!(run(&mut g, live(c), &[a, b, c], 100), Err(InvalidCount));
        assert_eq!(run(&mut g, live(b), &[a, b], 100), Err(InvalidSize));
        assert_eq!(
            run(
                &mut g,
                live(a),
                &[Entry {
                    payload: "abcdef",
                    ..a
                }],
                100
            ),
            Err(InvalidSize)
        );
        assert_eq!(
            run(
                &mut g,
                live(a),
                &[Entry {
                    source: c.source,
                    ..a
                }],
                100
            ),
            Err(SourceDenied)
        );
        assert_eq!(run(&mut g, live(a), &[a], 100), Ok(()));
        assert_eq!(run(&mut g, live(b), &[b], 100), Err(TimestampRegression));
        assert!(g.held_floor == strict);
    }

    #[test]
    fn disjoint_invalid_and_bad_clock_updates_leave_all_state_unchanged() {
        let [a, b, ..] = entries();
        let mut g = guard();
        let held = Policy {
            allowed_sources: 3,
            ..POLICY
        };
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: Some(held),
                    ..live(a)
                },
                &[a],
                100
            ),
            Ok(())
        );
        let tighter = Policy {
            max_entry_bytes: 1,
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                allowed_sources: Source::Worker as u8,
                ..tighter
            }),
            Some(Policy {
                allowed_sources: 0,
                ..tighter
            }),
            Some(Policy {
                allowed_sources: 9,
                ..tighter
            }),
            Some(Policy {
                max_batch_count: 0,
                ..tighter
            }),
            Some(Policy {
                max_entry_bytes: usize::MAX,
                ..tighter
            }),
            Some(Policy {
                max_batch_bytes: usize::MAX,
                ..tighter
            }),
            Some(Policy {
                max_skew_secs: -1,
                ..tighter
            }),
            Some(Policy {
                max_skew_secs: i64::MAX,
                ..tighter
            }),
            Some(Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                ..tighter
            }),
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..live(b) }, &[b], 200),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 99, i64::MAX] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        policy: Some(tighter),
                        ..live(b)
                    },
                    &[b],
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.last_now, 100);
        assert!(g.held_floor == held);
        assert_eq!(g.head.sequence, 1);
        assert_eq!(run(&mut g, live(b), &[b], 100), Ok(()));
    }

    #[test]
    fn binding_precedes_every_latch_and_terminal_evidence_precedes_authority() {
        let [a, ..] = entries();
        let evidence = Live {
            policy: None,
            tail: None,
            ..live(a)
        };
        let hold = Live {
            legal_hold: true,
            ..evidence
        };
        let mut g = guard();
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
                generation: Generation(18),
                ..BINDING
            },
        ] {
            assert_eq!(g.observe(Live { binding, ..hold }), Err(BindingMismatch));
            assert_eq!(
                g.check(
                    hold,
                    Request {
                        binding,
                        entries: &[]
                    },
                    -1,
                    |_| Err(Forbidden)
                ),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(evidence), Ok(()));
        }
        for (event, reason) in [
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
            (hold, LegalHold),
        ] {
            assert_eq!(
                g.check(event, request(&[]), i64::MAX, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(evidence), Err(reason));
            let foreign = Binding {
                tenant_id: 1,
                ..BINDING
            };
            assert_eq!(
                g.observe(Live {
                    binding: foreign,
                    ..event
                }),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.check(
                    event,
                    Request {
                        binding: foreign,
                        entries: &[]
                    },
                    0,
                    |_| Ok(())
                ),
                Err(BindingMismatch)
            );
        }
        assert_eq!(
            g.observe(Live {
                state: State::Revoked,
                ..evidence
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn transient_quarantine_preserves_tightening_without_consuming_the_batch() {
        let [a, ..] = entries();
        let mut g = guard();
        let quarantine = Live {
            policy: Some(Policy {
                allow_future: false,
                ..POLICY
            }),
            state: State::Quarantined,
            tail: None,
            ..live(a)
        };
        assert_eq!(run(&mut g, quarantine, &[a], 99), Err(Quarantined));
        assert_eq!(run(&mut g, live(a), &[a], 99), Err(InvalidTime));
        assert_eq!(run(&mut g, live(a), &[a], 100), Ok(()));
    }

    #[test]
    fn unauthorized_callers_cannot_probe_or_modify_inventory_policy_clock_or_quarantine() {
        let [a, ..] = entries();
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..live(a)
        };
        for event in [
            Live {
                policy: None,
                ..live(a)
            },
            Live {
                tail: None,
                ..live(a)
            },
            quarantine,
            live(a),
        ] {
            assert_eq!(
                g.check(event, request(&[]), -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(event, request(&[]), 101, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(run(&mut g, quarantine, &[a], 100), Err(Quarantined));
        assert_eq!(
            run(
                &mut g,
                Live {
                    tail: None,
                    ..live(a)
                },
                &[a],
                100
            ),
            Err(InvalidTail)
        );
        assert_eq!(run(&mut g, live(a), &[a], 100), Ok(()));
        assert_eq!(run(&mut g, live(a), &[a], 100), Err(Rewind));
        assert_eq!(
            g.check(live(a), request(&[]), 0, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        let foreign = Binding {
            stream_id: 12,
            ..BINDING
        };
        assert_eq!(
            g.check(
                live(a),
                Request {
                    binding: foreign,
                    entries: &[]
                },
                0,
                |_| Ok(())
            ),
            Err(BindingMismatch)
        );
        assert_eq!(
            g.observe(Live {
                immutable: true,
                ..live(a)
            }),
            Err(Immutable)
        );
    }

    #[test]
    fn invalid_anchors_and_checked_sequence_exhaustion_fail_closed() {
        let [a, ..] = entries();
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                stream_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(
                    binding,
                    Checkpoint {
                        binding,
                        ..checkpoint()
                    }
                ),
                Err(BindingMismatch)
            ));
        }
        for bad in [
            Checkpoint {
                hash: ZERO,
                ..checkpoint()
            },
            Checkpoint {
                hash: a.hash,
                ..checkpoint()
            },
            Checkpoint {
                sequence: -1,
                ..checkpoint()
            },
            Checkpoint {
                high_timestamp: 1,
                ..checkpoint()
            },
            Checkpoint {
                last_now: -1,
                ..checkpoint()
            },
            Checkpoint {
                last_now: i64::MAX,
                ..checkpoint()
            },
        ] {
            assert!(Guard::new(BINDING, bad).is_err());
        }
        let mut g = Guard::new(
            BINDING,
            Checkpoint {
                sequence: i64::MAX,
                hash: a.hash,
                ..checkpoint()
            },
        )
        .unwrap();
        assert_eq!(run(&mut g, live(a), &[a], 0), Err(SequenceOverflow));
    }

    #[test]
    fn rejects_hidden_characters_inside_otherwise_visible_text() {
        let [a, ..] = entries();
        for ch in [
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{2003}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let payload = format!("a{ch}b");
            assert_eq!(
                run(
                    &mut guard(),
                    live(a),
                    &[Entry {
                        payload: &payload,
                        ..a
                    }],
                    100
                ),
                Err(InvalidPayload)
            );
        }
    }

    #[test]
    fn catalog_matches_exact_audit_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let audit: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "audit"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(audit.len(), PERM_CLASSES.len());
        assert_eq!(audit, PERM_CLASSES.iter().copied().collect());
    }

    #[test]
    fn requires_one_unconfined_tenant_audit_role_and_a_matching_nonzero_session() {
        let actor = ActorId::new(31).unwrap();
        let session = (actor, Generation(99));
        let classes = BTreeSet::from(["audit".to_owned()]);
        let permissions = BTreeSet::from([READ.to_owned()]);
        let valid = Authority {
            user: session,
            admin: session,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(valid.require_direct_user(7), Ok(()));
        let all = PERM_CLASSES.iter().copied().map(str::to_owned).collect();
        assert_eq!(
            Authority {
                permissions: &all,
                ..valid
            }
            .require_direct_user(7),
            Ok(())
        );
        let zero = (actor, Generation(0));
        for bad in [
            Authority {
                direct: false,
                ..valid
            },
            Authority {
                user: zero,
                admin: zero,
                ..valid
            },
            Authority {
                admin: (actor, Generation(98)),
                ..valid
            },
            Authority {
                admin: (ActorId::new(32).unwrap(), session.1),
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
                global: true,
                ..valid
            },
            Authority {
                unconfined: false,
                ..valid
            },
            Authority {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for names in [vec![], vec!["security"], vec!["audit", "security"]] {
            let classes = names.into_iter().map(str::to_owned).collect();
            assert_eq!(
                Authority {
                    classes: Some(&classes),
                    ..valid
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
        for names in [
            vec!["audit.read"],
            vec![READ, "users.impersonate"],
            vec![READ, "compliance.write"],
            vec![READ, "unknown"],
        ] {
            let permissions = names.into_iter().map(str::to_owned).collect();
            assert_eq!(
                Authority {
                    permissions: &permissions,
                    ..valid
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }
}
