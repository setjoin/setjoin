//! Process-local admission for reviewed memory and RAG rows. No runtime wiring.
//! Serialize observations and storage operations through one roster per tenant.
//! Supply server-owned bindings, authority, reviews and Unix seconds. Scope every
//! storage operation by the entire binding, including candidate retrieval.
//!
//! Store only authorized rows and enforce exclusive expiry and legal holds in
//! durable storage too. Expiry here frees accounting slots, never orders deletion.
//! Restore accounting and fences after state loss or retire the generation.
//! Never expose records, embeddings, reviews or internal denials to an agent.
#![forbid(unsafe_code)]

pub use crate::agent_memory_tenant_fence_guard::{
    Binding, Policy, MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_TENANT_BINDINGS, MAX_TOTAL_BYTES,
    MAX_TTL_SECONDS,
};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};

const HARD_LIMITS: Policy = Policy {
    max_entries: MAX_ENTRIES,
    max_entry_bytes: MAX_ENTRY_BYTES,
    max_total_bytes: MAX_TOTAL_BYTES,
    max_ttl_seconds: MAX_TTL_SECONDS,
};

/// Fresh authority for the specific operation. Deliver stops independently
/// through observe even when no direct principal can be issued.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub eligible: bool,
    pub kill_switch: bool,
    pub legal_hold: bool,
    pub revoked: bool,
    pub policy: Policy,
}

/// Immutable storage candidate. An empty vector denotes text-only memory.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    pub binding: Binding<'a>,
    pub entry_id: u64,
    pub text: &'a str,
    pub embedding: &'a [f32],
}

/// Trusted redaction review of the exact row, including the derived vector.
/// SHA-256 input is the big-endian u64 text byte count, UTF-8 text, then
/// each binary32 coordinate in big-endian order. Retention starts at review.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub binding: Binding<'a>,
    pub entry_id: u64,
    pub record_sha256: [u8; 32],
    pub approved_at: i64,
    pub ttl_seconds: i64,
}

/// Internal only. Use a uniform external refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    KillSwitch,
    LegalHold,
    Revoked,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidRecord,
    RedactionRequired,
    EntryTooLarge,
    EntryLimit,
    TotalLimit,
    Duplicate,
    Unavailable,
    Capacity,
}

fn validate_policy(policy: Policy, ceiling: Policy) -> Result<(), Denial> {
    if !(1..=ceiling.max_entries).contains(&policy.max_entries)
        || !(1..=ceiling.max_entry_bytes).contains(&policy.max_entry_bytes)
        || !(1..=ceiling.max_total_bytes).contains(&policy.max_total_bytes)
        || policy.max_entry_bytes > policy.max_total_bytes
        || !(1..=ceiling.max_ttl_seconds).contains(&policy.max_ttl_seconds)
    {
        return Err(Denial::InvalidPolicy);
    }
    Ok(())
}

fn validate_binding(key: Binding<'_>, tenant: i64) -> Result<(), Denial> {
    if key.tenant_id != tenant
        || key.generation == Generation(0)
        || !(1..=512).contains(&key.agent_id.len())
        || !key
            .agent_id
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'*')
    {
        return Err(Denial::WrongBinding);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Caller {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent_backed: bool,
}

impl From<&UserPrincipal> for Caller {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent_backed: user.agent_grant_id().is_some(),
        }
    }
}

impl Caller {
    fn require_direct_user(self, key: Binding<'_>) -> Result<(), Denial> {
        if self.domain_id != Some(key.tenant_id)
            || self.user_id != key.user_id
            || self.generation == Generation(0)
            || self.generation != key.generation
            || self.guest
            || self.impersonated
            || self.agent_backed
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Fingerprint = CtOutput<Sha256>;

impl Record<'_> {
    fn inspect(self, limit: u64) -> Result<(u64, Fingerprint), Denial> {
        let text_bytes = u64::try_from(self.text.len()).map_err(|_| Denial::EntryTooLarge)?;
        let bytes = u64::try_from(self.embedding.len())
            .ok()
            .and_then(|n| n.checked_mul(4))
            .and_then(|n| n.checked_add(text_bytes))
            .filter(|&n| n <= limit)
            .ok_or(Denial::EntryTooLarge)?;
        if self.entry_id == 0 || self.text.trim().is_empty() || self.text.chars().any(forbidden) {
            return Err(Denial::InvalidRecord);
        }
        let mut hash = Sha256::new();
        hash.update(text_bytes.to_be_bytes());
        hash.update(self.text.as_bytes());
        for &coordinate in self.embedding {
            if !coordinate.is_finite() || coordinate.to_bits() == (-0.0_f32).to_bits() {
                return Err(Denial::InvalidRecord);
            }
            hash.update(coordinate.to_be_bytes());
        }
        let digest = Fingerprint::new(hash.finalize());
        if digest == Fingerprint::new([0; 32].into()) {
            return Err(Denial::InvalidRecord);
        }
        Ok((bytes, digest))
    }
}

struct Entry {
    id: u64,
    digest: Fingerprint,
    bytes: u64,
    approved_at: i64,
    expires_at: i64,
}

struct Bucket<'a> {
    binding: Binding<'a>,
    killed: bool,
    held: bool,
    revoked: bool,
    held_floor: Policy,
    last_now: i64,
    purged_through: Option<i64>,
    entries: Vec<Entry>,
}

impl Bucket<'_> {
    fn check_terminal(&self) -> Result<(), Denial> {
        if self.killed {
            Err(Denial::KillSwitch)
        } else if self.held {
            Err(Denial::LegalHold)
        } else if self.revoked {
            Err(Denial::Revoked)
        } else {
            Ok(())
        }
    }

    // An authorized observation of a valid clock and policy survives a miss
    // or a refused candidate. Only intersect after checking every live limit.
    fn advance(
        &mut self,
        policy: Policy,
        ceiling: Policy,
        now: i64,
        operation: Operation<'_>,
    ) -> Result<(), Denial> {
        validate_policy(policy, ceiling)?;
        if now < 0
            || now < self.last_now
            || now
                .checked_add(ceiling.max_ttl_seconds)
                .is_none_or(|end| end == i64::MAX)
        {
            return Err(Denial::InvalidTime);
        }
        // Bound both operands by the horizon checked above before committing
        // any clock progress, even for a malformed review.
        if let Operation::Write(_, approval) = operation {
            if !(0..=now).contains(&approval.approved_at) {
                return Err(Denial::InvalidTime);
            }
            if !(1..=ceiling.max_ttl_seconds).contains(&approval.ttl_seconds) {
                return Err(Denial::InvalidTtl);
            }
        }
        let held = &mut self.held_floor;
        held.max_entries = held.max_entries.min(policy.max_entries);
        held.max_entry_bytes = held.max_entry_bytes.min(policy.max_entry_bytes);
        held.max_total_bytes = held.max_total_bytes.min(policy.max_total_bytes);
        held.max_ttl_seconds = held.max_ttl_seconds.min(policy.max_ttl_seconds);
        self.last_now = now;
        // Approval time is never later than now. A spent review stays expired
        // under the held TTL even after its slot has been reused.
        self.entries.retain_mut(|entry| {
            let Some(end) = entry.approved_at.checked_add(held.max_ttl_seconds) else {
                return false;
            };
            entry.expires_at = entry.expires_at.min(end);
            now < entry.expires_at
        });
        Ok(())
    }

    fn check_quota(&self, additional: u64) -> Result<(), Denial> {
        let count = self.entries.len().checked_add(usize::from(additional > 0));
        if count.is_none_or(|n| n > self.held_floor.max_entries) {
            return Err(Denial::EntryLimit);
        }
        let total = self
            .entries
            .iter()
            .try_fold(additional, |sum, e| sum.checked_add(e.bytes));
        if total.is_none_or(|n| n > self.held_floor.max_total_bytes) {
            return Err(Denial::TotalLimit);
        }
        Ok(())
    }

    fn read(&self, row: Record<'_>) -> Result<i64, Denial> {
        let (_, digest) = row.inspect(self.held_floor.max_entry_bytes)?;
        self.check_quota(0)?;
        self.entries
            .iter()
            .find(|entry| entry.id == row.entry_id && entry.digest == digest)
            .map(|entry| entry.expires_at)
            .ok_or(Denial::Unavailable)
    }

    fn write(&mut self, row: Record<'_>, approval: Approval<'_>) -> Result<i64, Denial> {
        if approval.ttl_seconds > self.held_floor.max_ttl_seconds {
            return Err(Denial::InvalidTtl);
        }
        if self
            .purged_through
            .is_some_and(|t| approval.approved_at <= t)
        {
            return Err(Denial::InvalidTime);
        }
        let expires_at = approval
            .approved_at
            .checked_add(approval.ttl_seconds)
            .filter(|&end| self.last_now < end && end < i64::MAX)
            .ok_or(Denial::InvalidTime)?;
        let (bytes, digest) = row.inspect(self.held_floor.max_entry_bytes)?;
        let reviewed = Fingerprint::new(approval.record_sha256.into());
        if (reviewed == Fingerprint::new([0; 32].into())) | (reviewed != digest) {
            return Err(Denial::RedactionRequired);
        }
        if self.entries.iter().any(|entry| entry.id == row.entry_id) {
            return Err(Denial::Duplicate);
        }
        self.check_quota(bytes)?;
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.entries.push(Entry {
            id: row.entry_id,
            digest,
            bytes,
            approved_at: approval.approved_at,
            expires_at,
        });
        Ok(expires_at)
    }
}

pub struct AgentMemoryTenantPinGuard<'a> {
    tenant_id: i64,
    ceiling: Policy,
    buckets: Vec<Bucket<'a>>,
}

#[derive(Clone, Copy)]
enum Operation<'a> {
    Read(Record<'a>),
    Write(Record<'a>, Approval<'a>),
    Purge(Binding<'a>),
}

impl Operation<'_> {
    fn matches(self, key: Binding<'_>) -> bool {
        match self {
            Self::Read(row) => row.binding == key,
            Self::Write(row, approval) => {
                row.binding == key && approval.binding == key && approval.entry_id == row.entry_id
            }
            Self::Purge(target) => target == key,
        }
    }
}

impl<'a> AgentMemoryTenantPinGuard<'a> {
    /// Register one generation per agent and owner. No traffic can create
    /// another bucket or spend another binding's quota.
    pub fn new(tenant_id: i64, roster: &[Binding<'a>], ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_BINDINGS {
            return Err(Denial::Capacity);
        }
        validate_policy(ceiling, HARD_LIMITS)?;
        let mut buckets: Vec<Bucket<'a>> = Vec::new();
        buckets
            .try_reserve_exact(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in roster {
            validate_binding(binding, tenant_id)?;
            if buckets.iter().any(|b| {
                b.binding.agent_id == binding.agent_id && b.binding.user_id == binding.user_id
            }) {
                return Err(Denial::WrongBinding);
            }
            buckets.push(Bucket {
                binding,
                killed: false,
                held: false,
                revoked: false,
                held_floor: ceiling,
                last_now: 0,
                purged_through: None,
                entries: Vec::new(),
            });
        }
        Ok(Self {
            tenant_id,
            ceiling,
            buckets,
        })
    }

    /// Clockless, allocation-free and independent of eligibility. Success
    /// confers no access. A stop never destroys held accounting evidence.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_binding(live, None).map(|_| ())
    }

    fn observe_binding(
        &mut self,
        live: Live<'_>,
        operation: Option<Operation<'_>>,
    ) -> Result<&mut Bucket<'a>, Denial> {
        validate_binding(live.binding, self.tenant_id)?;
        let bucket = self
            .buckets
            .iter_mut()
            .find(|b| b.binding == live.binding)
            .ok_or(Denial::WrongBinding)?;
        // Always deliver matching live evidence, even for a misdirected row.
        // Check the storage and review bindings before revealing any latch.
        if live.kill_switch {
            bucket.killed = true;
        }
        if live.legal_hold {
            bucket.held = true;
        }
        if live.revoked {
            bucket.revoked = true;
        }
        if operation.is_some_and(|op| !op.matches(bucket.binding)) {
            return Err(Denial::WrongBinding);
        }
        bucket.check_terminal()?;
        Ok(bucket)
    }

    fn apply(
        &mut self,
        caller: impl Into<Caller>,
        live: Live<'_>,
        now: i64,
        operation: Operation<'_>,
    ) -> Result<i64, Denial> {
        let ceiling = self.ceiling;
        let bucket = self.observe_binding(live, Some(operation))?;
        caller.into().require_direct_user(bucket.binding)?;
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        bucket.advance(live.policy, ceiling, now, operation)?;
        match operation {
            Operation::Read(row) => bucket.read(row),
            Operation::Write(row, approval) => bucket.write(row, approval),
            Operation::Purge(_) => {
                bucket.entries.clear();
                bucket.purged_through = Some(now);
                Ok(now)
            }
        }
    }

    /// Verify a candidate before disclosure. Return its exclusive expiry only.
    pub fn read(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
        row: Record<'_>,
    ) -> Result<i64, Denial> {
        self.apply(user, live, now, Operation::Read(row))
    }

    /// Reserve the exact reviewed row. A retry cannot renew its expiry.
    pub fn write(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
        row: Record<'_>,
        approval: Approval<'_>,
    ) -> Result<i64, Denial> {
        self.apply(user, live, now, Operation::Write(row, approval))
    }

    /// Admit a purge of precisely this binding. Require a new review strictly
    /// after this second before accepting another write, even for a reused ID.
    pub fn purge(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
        target: Binding<'_>,
    ) -> Result<i64, Denial> {
        self.apply(user, live, now, Operation::Purge(target))
    }
}

// Keep the same single-line exclusions as the memory fence. Never normalize
// the bytes covered by a review.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
            | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Operation::*;

    type Guard = AgentMemoryTenantPinGuard<'static>;
    const LIMITS: Policy = Policy {
        max_entries: 2,
        max_entry_bytes: 8,
        max_total_bytes: 10,
        max_ttl_seconds: 10,
    };

    fn owner() -> Binding<'static> {
        Binding {
            tenant_id: 7,
            agent_id: "assistant",
            user_id: ActorId::new(11).unwrap(),
            generation: Generation(3),
        }
    }

    fn other() -> Binding<'static> {
        Binding {
            user_id: ActorId::new(12).unwrap(),
            ..owner()
        }
    }

    fn peer() -> Binding<'static> {
        Binding {
            agent_id: "second",
            ..owner()
        }
    }

    fn guard() -> Guard {
        Guard::new(7, &[owner(), other(), peer()], LIMITS).unwrap()
    }

    fn caller(key: Binding<'_>) -> Caller {
        Caller {
            domain_id: Some(key.tenant_id),
            user_id: key.user_id,
            generation: key.generation,
            guest: false,
            impersonated: false,
            agent_backed: false,
        }
    }

    fn live(binding: Binding<'_>) -> Live<'_> {
        Live {
            binding,
            eligible: true,
            kill_switch: false,
            legal_hold: false,
            revoked: false,
            policy: LIMITS,
        }
    }

    fn row(binding: Binding<'_>) -> Record<'_> {
        Record {
            binding,
            entry_id: 1,
            text: "blue",
            embedding: &[0.25],
        }
    }

    fn review(record: Record<'_>, approved_at: i64, ttl_seconds: i64) -> Approval<'_> {
        let mut hash = Sha256::new();
        hash.update((record.text.len() as u64).to_be_bytes());
        hash.update(record.text);
        for coordinate in record.embedding {
            hash.update(coordinate.to_be_bytes());
        }
        Approval {
            binding: record.binding,
            entry_id: record.entry_id,
            record_sha256: hash.finalize().into(),
            approved_at,
            ttl_seconds,
        }
    }

    fn put(record: Record<'_>, now: i64, ttl: i64) -> Operation<'_> {
        Write(record, review(record, now, ttl))
    }

    fn run(g: &mut Guard, now: i64, op: Operation<'_>) -> Result<i64, Denial> {
        g.apply(caller(owner()), live(owner()), now, op)
    }

    #[test]
    fn bounded_roster_pins_one_generation_per_pair() {
        for key in [
            Binding {
                tenant_id: 8,
                ..owner()
            },
            Binding {
                generation: Generation(0),
                ..owner()
            },
            Binding {
                agent_id: "",
                ..owner()
            },
            Binding {
                agent_id: "a*",
                ..owner()
            },
            Binding {
                agent_id: "a b",
                ..owner()
            },
            Binding {
                agent_id: "a\u{3164}",
                ..owner()
            },
            Binding {
                agent_id: &"a".repeat(513),
                ..owner()
            },
        ] {
            assert!(matches!(
                AgentMemoryTenantPinGuard::new(7, &[key], LIMITS),
                Err(WrongBinding)
            ));
            assert_eq!(guard().observe(live(key)), Err(WrongBinding));
        }
        for key in [
            owner(),
            Binding {
                generation: Generation(4),
                ..owner()
            },
        ] {
            assert!(matches!(
                Guard::new(7, &[owner(), key], LIMITS),
                Err(WrongBinding)
            ));
        }
        assert!(matches!(
            Guard::new(0, &[owner()], LIMITS),
            Err(WrongBinding)
        ));
        assert!(matches!(Guard::new(7, &[], LIMITS), Err(WrongBinding)));
        assert!(matches!(
            Guard::new(7, &[owner(); MAX_TENANT_BINDINGS + 1], LIMITS),
            Err(Capacity)
        ));
    }

    #[test]
    fn target_and_review_must_match_before_access_or_disclosure_of_stops() {
        let mut g = guard();
        let first = row(owner());
        assert_eq!(run(&mut g, 0, put(first, 0, 10)), Ok(10));
        for foreign in [
            other(),
            peer(),
            Binding {
                tenant_id: 8,
                ..owner()
            },
            Binding {
                generation: Generation(0),
                ..owner()
            },
            Binding {
                generation: Generation(4),
                ..owner()
            },
            Binding {
                agent_id: "Assistant",
                ..owner()
            },
        ] {
            let candidate = row(foreign);
            for op in [
                Read(candidate),
                put(candidate, 1, 2),
                Purge(foreign),
                Write(first, review(candidate, 1, 2)),
            ] {
                assert_eq!(run(&mut g, 100, op), Err(WrongBinding));
            }
            for op in [Read(first), put(first, 1, 2), Purge(owner())] {
                assert_eq!(
                    g.apply(caller(foreign), live(foreign), 100, op),
                    Err(WrongBinding)
                );
            }
        }
        let wrong_id = Approval {
            entry_id: 2,
            ..review(first, 1, 2)
        };
        assert_eq!(run(&mut g, 100, Write(first, wrong_id)), Err(WrongBinding));
        assert_eq!(run(&mut g, 1, Read(first)), Ok(10));

        let stop = Live {
            legal_hold: true,
            ..live(owner())
        };
        assert_eq!(
            g.apply(caller(other()), stop, -1, Purge(other())),
            Err(WrongBinding)
        );
        assert_eq!(run(&mut g, -1, Read(row(peer()))), Err(WrongBinding));
        assert_eq!(g.observe(live(owner())), Err(LegalHold));
        assert_eq!(g.observe(live(other())), Ok(()));
    }

    #[test]
    fn only_eligible_direct_owners_can_move_time_or_tighten_limits() {
        let mut g = guard();
        let user = caller(owner());
        let strict = Live {
            policy: Policy {
                max_ttl_seconds: 1,
                ..LIMITS
            },
            ..live(owner())
        };
        let first = row(owner());
        for op in [Read(first), put(first, 100, 1), Purge(owner())] {
            for bad in [
                caller(other()),
                Caller {
                    domain_id: None,
                    ..user
                },
                Caller {
                    domain_id: Some(8),
                    ..user
                },
                Caller {
                    generation: Generation(0),
                    ..user
                },
                Caller {
                    generation: Generation(4),
                    ..user
                },
                Caller {
                    guest: true,
                    ..user
                },
                Caller {
                    impersonated: true,
                    ..user
                },
                Caller {
                    agent_backed: true,
                    ..user
                },
            ] {
                assert_eq!(g.apply(bad, strict, 100, op), Err(Forbidden));
            }
            assert_eq!(
                g.apply(
                    user,
                    Live {
                        eligible: false,
                        ..strict
                    },
                    100,
                    op
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(run(&mut g, 0, put(first, 0, 10)), Ok(10));
    }

    #[test]
    fn clockless_stops_upgrade_and_never_clear_or_reclaim_held_rows() {
        let first = row(owner());
        let revoked = Live {
            eligible: false,
            revoked: true,
            policy: Policy {
                max_entries: 0,
                ..LIMITS
            },
            ..live(owner())
        };
        let held = Live {
            legal_hold: true,
            ..revoked
        };
        let killed = Live {
            kill_switch: true,
            ..held
        };
        for (event, reason) in [(revoked, Revoked), (held, LegalHold), (killed, KillSwitch)] {
            for op in [Read(first), put(first, 0, 0), Purge(owner())] {
                let mut g = guard();
                assert_eq!(run(&mut g, 0, put(first, 0, 2)), Ok(2));
                assert_eq!(g.apply(caller(other()), event, -1, op), Err(reason));
                assert_eq!(g.observe(live(owner())), Err(reason));
                assert_eq!(run(&mut g, i64::MAX, op), Err(reason));
                assert_eq!(run(&mut g, 10, Purge(owner())), Err(reason));
                assert_eq!(g.buckets[0].entries.len(), 1);
                assert_eq!(g.buckets[0].last_now, 0);
                assert_eq!(g.observe(live(peer())), Ok(()));
            }
        }
        let mut g = guard();
        let stale = Live {
            binding: Binding {
                generation: Generation(0),
                ..owner()
            },
            ..killed
        };
        assert_eq!(g.observe(stale), Err(WrongBinding));
        assert_eq!(g.observe(revoked), Err(Revoked));
        assert_eq!(g.observe(held), Err(LegalHold));
        assert_eq!(g.observe(revoked), Err(LegalHold));
        assert_eq!(g.observe(killed), Err(KillSwitch));
        assert_eq!(g.observe(held), Err(KillSwitch));
        assert_eq!(g.observe(stale), Err(WrongBinding));
        assert!(g.buckets[0].held);
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_any_held_limit_or_expire_entries() {
        for policy in [
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..HARD_LIMITS
            },
            Policy {
                max_entry_bytes: MAX_ENTRY_BYTES + 1,
                ..HARD_LIMITS
            },
            Policy {
                max_total_bytes: MAX_TOTAL_BYTES + 1,
                ..HARD_LIMITS
            },
            Policy {
                max_ttl_seconds: MAX_TTL_SECONDS + 1,
                ..HARD_LIMITS
            },
        ] {
            assert!(matches!(
                Guard::new(7, &[owner()], policy),
                Err(InvalidPolicy)
            ));
        }
        let mut g = guard();
        let first = row(owner());
        let strict = Policy {
            max_entries: 1,
            max_entry_bytes: 1,
            max_total_bytes: 1,
            max_ttl_seconds: 1,
        };
        assert_eq!(run(&mut g, 2, put(first, 2, 10)), Ok(12));
        for op in [Read(first), put(first, 0, 1), Purge(owner())] {
            for policy in [
                Policy {
                    max_entries: 0,
                    ..strict
                },
                Policy {
                    max_entries: 3,
                    ..strict
                },
                Policy {
                    max_entry_bytes: 0,
                    ..strict
                },
                Policy {
                    max_entry_bytes: 9,
                    max_total_bytes: 9,
                    ..strict
                },
                Policy {
                    max_total_bytes: 0,
                    ..strict
                },
                Policy {
                    max_total_bytes: 11,
                    ..strict
                },
                Policy {
                    max_entry_bytes: 2,
                    ..strict
                },
                Policy {
                    max_ttl_seconds: 0,
                    ..strict
                },
                Policy {
                    max_ttl_seconds: -1,
                    ..strict
                },
                Policy {
                    max_ttl_seconds: 11,
                    ..strict
                },
            ] {
                assert_eq!(
                    g.apply(
                        caller(owner()),
                        Live {
                            policy,
                            ..live(owner())
                        },
                        100,
                        op
                    ),
                    Err(InvalidPolicy)
                );
            }
            for now in [-1, 1, i64::MAX - 10, i64::MAX - 1, i64::MAX] {
                assert_eq!(
                    g.apply(
                        caller(owner()),
                        Live {
                            policy: strict,
                            ..live(owner())
                        },
                        now,
                        op
                    ),
                    Err(InvalidTime)
                );
            }
        }
        let authority = Live {
            policy: strict,
            ..live(owner())
        };
        for (op, error) in [
            (put(first, i64::MAX, 1), InvalidTime),
            (put(first, 100, i64::MAX), InvalidTtl),
        ] {
            assert_eq!(g.apply(caller(owner()), authority, 100, op), Err(error));
        }
        assert_eq!(run(&mut g, 2, Read(first)), Ok(12));
        let next = Record {
            entry_id: 2,
            text: "ok",
            embedding: &[],
            ..first
        };
        assert_eq!(run(&mut g, 2, put(next, 2, 10)), Ok(12));
    }

    #[test]
    fn over_quota_reads_fail_until_expiry_reclaims_the_excess() {
        let first = row(owner());
        let second = Record {
            entry_id: 2,
            text: "ok",
            embedding: &[],
            ..first
        };
        for (policy, reason) in [
            (
                Policy {
                    max_entries: 1,
                    ..LIMITS
                },
                EntryLimit,
            ),
            (
                Policy {
                    max_total_bytes: 9,
                    ..LIMITS
                },
                TotalLimit,
            ),
        ] {
            let mut g = guard();
            assert_eq!(run(&mut g, 0, put(first, 0, 10)), Ok(10));
            assert_eq!(run(&mut g, 0, put(second, 0, 3)), Ok(3));
            let authority = Live {
                policy,
                ..live(owner())
            };
            assert_eq!(
                g.apply(caller(owner()), authority, 1, Read(first)),
                Err(reason)
            );
            assert_eq!(run(&mut g, 2, Read(first)), Err(reason));
            assert_eq!(run(&mut g, 3, Read(first)), Ok(10));
        }
    }

    #[test]
    fn tightening_survives_misses_relaxation_and_reclamation_without_renewal() {
        let mut g = guard();
        let first = row(owner());
        let second = Record {
            entry_id: 2,
            text: "ok",
            embedding: &[],
            ..first
        };
        assert_eq!(run(&mut g, 1, put(first, 1, 10)), Ok(11));
        let user = caller(owner());
        let tight = Live {
            policy: Policy {
                max_ttl_seconds: 4,
                max_total_bytes: 9,
                ..LIMITS
            },
            ..live(owner())
        };
        assert_eq!(g.apply(user, tight, 2, Read(second)), Err(Unavailable));
        assert_eq!(run(&mut g, 3, Read(first)), Ok(5));
        assert_eq!(run(&mut g, 3, put(second, 3, 2)), Err(TotalLimit));
        let tighter = Live {
            policy: Policy {
                max_entries: 1,
                max_entry_bytes: 4,
                ..LIMITS
            },
            ..live(owner())
        };
        assert_eq!(g.apply(user, tighter, 4, Read(first)), Err(EntryTooLarge));
        assert_eq!(run(&mut g, 4, put(second, 4, 1)), Err(EntryLimit));
        assert_eq!(run(&mut g, 5, put(second, 5, 5)), Err(InvalidTtl));
        assert_eq!(run(&mut g, 5, put(first, 5, 1)), Err(EntryTooLarge));
        assert_eq!(run(&mut g, 5, put(second, 5, 4)), Ok(9));
        assert_eq!(
            run(
                &mut g,
                5,
                put(
                    Record {
                        entry_id: 3,
                        ..second
                    },
                    5,
                    1
                )
            ),
            Err(EntryLimit)
        );
        assert_eq!(run(&mut g, 9, Read(second)), Err(Unavailable));
        assert_eq!(run(&mut g, 8, Read(second)), Err(InvalidTime));
        assert_eq!(run(&mut g, 9, put(second, 5, 4)), Err(InvalidTime));
        assert_eq!(run(&mut g, 9, put(second, 9, 4)), Ok(13));
        assert_eq!(
            g.apply(caller(peer()), live(peer()), 0, put(row(peer()), 0, 10)),
            Ok(10)
        );
    }

    #[test]
    fn byte_and_count_limits_charge_vectors_and_utf8_and_release_exactly_at_expiry() {
        let mut g = guard();
        let first = Record {
            text: "界!",
            ..row(owner())
        };
        let second = Record {
            entry_id: 2,
            text: "ok",
            embedding: &[],
            ..first
        };
        let third = Record {
            entry_id: 3,
            text: "x",
            ..second
        };
        assert_eq!(
            run(
                &mut g,
                0,
                put(
                    Record {
                        text: "界!!",
                        ..first
                    },
                    0,
                    1
                )
            ),
            Err(EntryTooLarge)
        );
        assert_eq!(run(&mut g, 0, put(first, 0, 4)), Ok(4));
        assert_eq!(
            run(
                &mut g,
                0,
                put(
                    Record {
                        text: "界",
                        ..second
                    },
                    0,
                    1
                )
            ),
            Err(TotalLimit)
        );
        assert_eq!(run(&mut g, 0, put(second, 0, 2)), Ok(2));
        assert_eq!(run(&mut g, 1, put(third, 1, 1)), Err(EntryLimit));
        assert_eq!(run(&mut g, 1, put(first, 1, 10)), Err(Duplicate));
        for key in [other(), peer()] {
            let same = Record {
                binding: key,
                ..first
            };
            assert_eq!(
                g.apply(caller(key), live(key), 0, Read(same)),
                Err(Unavailable)
            );
            assert_eq!(g.apply(caller(key), live(key), 0, put(same, 0, 10)), Ok(10));
        }
        assert_eq!(run(&mut g, 2, put(third, 1, 3)), Ok(4));
        assert_eq!(run(&mut g, 2, Read(second)), Err(Unavailable));
        assert_eq!(run(&mut g, 3, Read(first)), Ok(4));
        assert_eq!(run(&mut g, 4, Read(first)), Err(Unavailable));
        assert_eq!(run(&mut g, 3, Read(first)), Err(InvalidTime));
        assert_eq!(run(&mut g, 4, put(first, 0, 4)), Err(InvalidTime));
        assert_eq!(run(&mut g, 4, put(first, 4, 4)), Ok(8));
    }

    #[test]
    fn purge_is_scoped_and_old_reviews_cannot_restore_purged_rows() {
        let mut g = guard();
        let first = row(owner());
        for key in [owner(), other()] {
            assert_eq!(
                g.apply(caller(key), live(key), 0, put(row(key), 0, 10)),
                Ok(10)
            );
        }
        assert_eq!(run(&mut g, 2, Purge(owner())), Ok(2));
        assert_eq!(run(&mut g, 2, Read(first)), Err(Unavailable));
        assert_eq!(run(&mut g, 1, Purge(owner())), Err(InvalidTime));
        for issued in [0, 1, 2] {
            assert_eq!(run(&mut g, 3, put(first, issued, 10)), Err(InvalidTime));
        }
        assert_eq!(run(&mut g, 3, put(first, 3, 10)), Ok(13));
        assert_eq!(
            g.apply(caller(other()), live(other()), 1, Read(row(other()))),
            Ok(10)
        );
    }

    #[test]
    fn exact_nonzero_review_binds_both_payloads_and_retention() {
        let mut g = guard();
        let first = row(owner());
        for ttl in [i64::MIN, -1, 0, 11, i64::MAX] {
            assert_eq!(run(&mut g, 2, put(first, 2, ttl)), Err(InvalidTtl));
        }
        for at in [-1, 3, i64::MAX] {
            assert_eq!(run(&mut g, 2, put(first, at, 1)), Err(InvalidTime));
        }
        let valid = review(first, 1, 5);
        let zero = Approval {
            record_sha256: [0; 32],
            ..valid
        };
        assert_eq!(run(&mut g, 2, Write(first, zero)), Err(RedactionRequired));
        let changed = [
            Record {
                text: "BLUE",
                ..first
            },
            Record {
                embedding: &[0.5],
                ..first
            },
            Record {
                embedding: &[],
                ..first
            },
        ];
        for bad in changed {
            let result = run(&mut g, 2, Write(bad, valid));
            assert_eq!(result, Err(RedactionRequired));
            assert_eq!(format!("{result:?}"), "Err(RedactionRequired)");
        }
        assert_eq!(run(&mut g, 2, Write(first, valid)), Ok(6));
        for bad in changed {
            assert_eq!(run(&mut g, 2, Read(bad)), Err(Unavailable));
        }
        assert_eq!(run(&mut g, 5, Read(first)), Ok(6));
        assert_eq!(run(&mut g, 6, Read(first)), Err(Unavailable));
    }

    #[test]
    fn invalid_text_and_vectors_are_never_normalized_or_accepted() {
        let mut g = guard();
        let first = Record {
            embedding: &[],
            ..row(owner())
        };
        let mut reject = |bad: Record<'_>| {
            assert_eq!(run(&mut g, 0, put(bad, 0, 1)), Err(InvalidRecord));
            assert_eq!(run(&mut g, 0, Read(bad)), Err(InvalidRecord));
        };
        reject(Record {
            entry_id: 0,
            ..first
        });
        for value in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.0] {
            reject(Record {
                embedding: &[value],
                ..first
            });
        }
        for text in ["", "   "] {
            reject(Record { text, ..first });
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{200b}',
                '\u{200f}',
                '\u{2028}',
                '\u{202e}',
                '\u{2066}',
                '\u{2069}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ])
        {
            reject(Record {
                text: &format!("a{c}b"),
                ..first
            });
        }
        let good = Record {
            text: "a b",
            embedding: &[0.0],
            ..first
        };
        assert_eq!(run(&mut g, 0, put(good, 0, 1)), Ok(1));
    }
}
