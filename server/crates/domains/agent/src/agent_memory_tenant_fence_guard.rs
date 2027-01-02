//! Process-local admission for persistent agent memory. Serialize one guard per
//! tenant across sessions. Pin the trusted roster and policy at issuance. On
//! state loss retire the generation or restore its accounting and fences.
//!
//! Only the server supplies live authority, Unix seconds, storage keys and
//! redaction evidence. Keep the storage operation under the same lock. Persist
//! and enforce exclusive expiry in storage, including deletion on idle tenants.
//! The guard retains no text. Only denial codes are safe for diagnostics.
#![forbid(unsafe_code)]

pub use crate::agent_oauth_consent_guard::Binding;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};

pub const MAX_TENANT_BINDINGS: usize = 256;
pub const MAX_ENTRIES: usize = 256;
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 1024 * 1024;
pub const MAX_TTL_SECONDS: i64 = 90 * 86_400;

/// Limits apply independently to each registered agent and user pair.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_ttl_seconds: i64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_entries).contains(&self.max_entries)
            || !(1..=ceiling.max_entry_bytes).contains(&self.max_entry_bytes)
            || !(1..=ceiling.max_total_bytes).contains(&self.max_total_bytes)
            || self.max_entry_bytes > self.max_total_bytes
            || !(1..=ceiling.max_ttl_seconds).contains(&self.max_ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub policy: Policy,
    /// Current eligibility for the requested memory operation.
    pub eligible: bool,
    pub kill_switch: bool,
    pub revoked: bool,
}

/// Immutable row from the trusted storage boundary. Always scope the storage
/// key by the full binding, even when entry IDs happen to be globally unique.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    pub binding: Binding<'a>,
    pub entry_id: u64,
    pub text: &'a str,
}

/// Issued by the trusted PII reviewer for this write. The digest covers the
/// exact UTF-8 output approved for retention. Never take it from the agent.
/// Retention starts at review, including any delay before the write. Refresh
/// a pending review if another entry for the same binding expires meanwhile.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub binding: Binding<'a>,
    pub entry_id: u64,
    pub redacted_sha256: [u8; 32],
    pub approved_at: i64,
    pub ttl_seconds: i64,
}

/// Internal only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    KillSwitch,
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
    fn require_direct_user(self, binding: Binding<'_>) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || self.generation == Generation(0)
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

impl Approval<'_> {
    fn verify(self, digest: &Fingerprint, policy: Policy, now: i64) -> Result<i64, Denial> {
        if !(1..=policy.max_ttl_seconds).contains(&self.ttl_seconds) {
            return Err(Denial::InvalidTtl);
        }
        if !(0..=now).contains(&self.approved_at) {
            return Err(Denial::InvalidTime);
        }
        let expires_at = self
            .approved_at
            .checked_add(self.ttl_seconds)
            .filter(|&end| now < end && end < i64::MAX)
            .ok_or(Denial::InvalidTime)?;
        let reviewed = Fingerprint::new(self.redacted_sha256.into());
        if (reviewed == Fingerprint::new([0; 32].into())) | (&reviewed != digest) {
            return Err(Denial::RedactionRequired);
        }
        Ok(expires_at)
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
    terminal: Option<Denial>,
    last_now: i64,
    review_floor: i64,
    entries: Vec<Entry>,
}

impl Bucket<'_> {
    fn check_terminal(&self) -> Result<(), Denial> {
        self.terminal.map_or(Ok(()), Err)
    }

    // A shorter live TTL runs from review. A later relaxation cannot revive
    // a removed entry or extend an already shortened deadline.
    fn tighten_expiry(&mut self, policy: Policy) -> Result<(), Denial> {
        for entry in &mut self.entries {
            let end = entry
                .approved_at
                .checked_add(policy.max_ttl_seconds)
                .ok_or(Denial::InvalidTime)?;
            entry.expires_at = entry.expires_at.min(end);
        }
        Ok(())
    }

    fn expire(&mut self, now: i64) {
        self.entries.retain(|entry| {
            if now >= entry.expires_at {
                // Reclaim the slot without retaining a tombstone per ID. Even
                // after a policy relaxation, pre-expiry reviews stay spent.
                self.review_floor = self.review_floor.max(entry.expires_at);
                return false;
            }
            true
        });
    }

    fn check_quota(&self, policy: Policy, additional: u64) -> Result<(), Denial> {
        let count = self.entries.len().checked_add(usize::from(additional > 0));
        if count.is_none_or(|n| n > policy.max_entries) {
            return Err(Denial::EntryLimit);
        }
        let total = self
            .entries
            .iter()
            .try_fold(additional, |sum, entry| u64::checked_add(sum, entry.bytes));
        if total.is_none_or(|n| n > policy.max_total_bytes) {
            return Err(Denial::TotalLimit);
        }
        Ok(())
    }
}

pub struct AgentMemoryTenantFenceGuard<'a> {
    tenant_id: i64,
    ceiling: Policy,
    buckets: Vec<Bucket<'a>>,
}

impl<'a> AgentMemoryTenantFenceGuard<'a> {
    /// Register one generation per pair. Traffic cannot allocate a bucket,
    /// evict another user's entries or consume space needed for a stop.
    pub fn new(tenant_id: i64, roster: &[Binding<'a>], ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_BINDINGS {
            return Err(Denial::Capacity);
        }
        ceiling.validate(Policy {
            max_entries: MAX_ENTRIES,
            max_entry_bytes: MAX_ENTRY_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            max_ttl_seconds: MAX_TTL_SECONDS,
        })?;
        let mut buckets: Vec<Bucket<'a>> = Vec::new();
        buckets
            .try_reserve_exact(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in roster {
            if binding.tenant_id != tenant_id
                || binding.generation == Generation(0)
                || !(1..=512).contains(&binding.agent_id.len())
                || !binding
                    .agent_id
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'*')
                || buckets.iter().any(|b| {
                    b.binding.agent_id == binding.agent_id && b.binding.user_id == binding.user_id
                })
            {
                return Err(Denial::WrongBinding);
            }
            buckets.push(Bucket {
                binding,
                terminal: None,
                last_now: 0,
                review_floor: 0,
                entries: Vec::new(),
            });
        }
        Ok(Self {
            tenant_id,
            ceiling,
            buckets,
        })
    }

    /// Deliver matching terminal events even when principal issuance fails.
    /// A successful observation alone grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_binding(live)?.check_terminal()
    }

    fn observe_binding(&mut self, live: Live<'_>) -> Result<&mut Bucket<'a>, Denial> {
        let key = live.binding;
        if key.tenant_id != self.tenant_id
            || key.generation == Generation(0)
            || !(1..=512).contains(&key.agent_id.len())
        {
            return Err(Denial::WrongBinding);
        }
        let bucket = self
            .buckets
            .iter_mut()
            .find(|b| b.binding == key)
            .ok_or(Denial::WrongBinding)?;
        // Record the live stop even on a misdirected request. A foreign row
        // must never learn the terminal state of this binding.
        if live.kill_switch {
            bucket.terminal = Some(Denial::KillSwitch);
        } else if live.revoked {
            bucket.terminal.get_or_insert(Denial::Revoked);
        }
        if live.kill_switch || live.revoked {
            bucket.entries.clear();
        }
        Ok(bucket)
    }

    /// Reserve the exact reviewed row and return its exclusive expiry.
    /// A retry cannot replace a live entry or restart its TTL.
    pub fn write(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
        record: Record<'_>,
        approval: Approval<'_>,
    ) -> Result<i64, Denial> {
        self.access(user.into(), live, now, record, Some(approval))
    }

    /// Verify the exact stored row before disclosure. Never log or use a
    /// rejected row. Reading cannot renew retention.
    pub fn read(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
        record: Record<'_>,
    ) -> Result<i64, Denial> {
        self.access(user.into(), live, now, record, None)
    }

    fn access(
        &mut self,
        caller: Caller,
        live: Live<'_>,
        now: i64,
        record: Record<'_>,
        write: Option<Approval<'_>>,
    ) -> Result<i64, Denial> {
        let ceiling = self.ceiling;
        let bucket = self.observe_binding(live)?;
        if bucket.binding != record.binding
            || write.is_some_and(|a| a.binding != bucket.binding || a.entry_id != record.entry_id)
        {
            return Err(Denial::WrongBinding);
        }
        bucket.check_terminal()?;
        caller.require_direct_user(bucket.binding)?;
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        let policy = live.policy;
        policy.validate(ceiling)?;
        if now < 0 || now < bucket.last_now || now.checked_add(policy.max_ttl_seconds).is_none() {
            return Err(Denial::InvalidTime);
        }
        // A rejected write still tightens retention, but cannot advance the clock.
        bucket.tighten_expiry(policy)?;
        if write.is_none() {
            bucket.last_now = now;
            bucket.expire(now);
        }
        let bytes = u64::try_from(record.text.len()).map_err(|_| Denial::EntryTooLarge)?;
        if bytes > policy.max_entry_bytes {
            return Err(Denial::EntryTooLarge);
        }
        if record.entry_id == 0
            || record.text.trim().is_empty()
            || record.text.chars().any(forbidden)
        {
            return Err(Denial::InvalidRecord);
        }
        let digest = Fingerprint::new(Sha256::digest(record.text.as_bytes()));
        if let Some(approval) = write {
            let expires_at = approval.verify(&digest, policy, now)?;
            bucket.expire(now);
            if approval.approved_at < bucket.review_floor {
                return Err(Denial::InvalidTime);
            }
            if bucket.entries.iter().any(|e| e.id == record.entry_id) {
                return Err(Denial::Duplicate);
            }
            bucket.check_quota(policy, bytes)?;
            bucket
                .entries
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
            bucket.entries.push(Entry {
                id: record.entry_id,
                digest,
                bytes,
                approved_at: approval.approved_at,
                expires_at,
            });
            bucket.last_now = now;
            Ok(expires_at)
        } else {
            bucket.check_quota(policy, 0)?;
            bucket
                .entries
                .iter()
                .find(|e| e.id == record.entry_id && e.digest == digest)
                .map(|e| e.expires_at)
                .ok_or(Denial::Unavailable)
        }
    }
}

// Match the agent prompt boundary's single-line exclusions. Reject rather
// than strip so the approved bytes remain identical through storage.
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

    type Guard = AgentMemoryTenantFenceGuard<'static>;

    const POLICY: Policy = Policy {
        max_entries: 2,
        max_entry_bytes: 6,
        max_total_bytes: 8,
        max_ttl_seconds: 10,
    };

    fn owner() -> Binding<'static> {
        Binding {
            tenant_id: 7,
            user_id: ActorId::new(11).unwrap(),
            agent_id: "assistant",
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
        Guard::new(7, &[owner(), other(), peer()], POLICY).unwrap()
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
            policy: POLICY,
            eligible: true,
            kill_switch: false,
            revoked: false,
        }
    }

    fn row<'a>(binding: Binding<'a>, entry_id: u64, text: &'a str) -> Record<'a> {
        Record {
            binding,
            entry_id,
            text,
        }
    }

    fn approval(record: Record<'_>, approved_at: i64, ttl_seconds: i64) -> Approval<'_> {
        Approval {
            binding: record.binding,
            entry_id: record.entry_id,
            redacted_sha256: Sha256::digest(record.text).into(),
            approved_at,
            ttl_seconds,
        }
    }

    fn put(guard: &mut Guard, record: Record<'_>, now: i64, ttl: i64) -> Result<i64, Denial> {
        guard.access(
            caller(record.binding),
            live(record.binding),
            now,
            record,
            Some(approval(record, now, ttl)),
        )
    }

    fn get(guard: &mut Guard, record: Record<'_>, now: i64) -> Result<i64, Denial> {
        guard.access(
            caller(record.binding),
            live(record.binding),
            now,
            record,
            None,
        )
    }

    #[test]
    fn roster_pins_one_generation_per_tenant_agent_and_user() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..owner()
            },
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
                agent_id: &"a".repeat(513),
                ..owner()
            },
            Binding {
                agent_id: "a\u{115f}",
                ..owner()
            },
        ] {
            assert!(matches!(
                AgentMemoryTenantFenceGuard::new(7, &[bad], POLICY),
                Err(WrongBinding)
            ));
        }
        let later = Binding {
            generation: Generation(4),
            ..owner()
        };
        for duplicate in [owner(), later] {
            assert!(matches!(
                Guard::new(7, &[owner(), duplicate], POLICY),
                Err(WrongBinding)
            ));
        }
        assert!(matches!(
            Guard::new(0, &[owner()], POLICY),
            Err(WrongBinding)
        ));
        assert!(matches!(Guard::new(7, &[], POLICY), Err(WrongBinding)));
        assert!(matches!(
            Guard::new(7, &[owner(); MAX_TENANT_BINDINGS + 1], POLICY),
            Err(Capacity)
        ));
    }

    #[test]
    fn both_operations_require_the_exact_live_and_storage_binding() {
        let mut guard = guard();
        let record = row(owner(), 1, "blue");
        assert_eq!(put(&mut guard, record, 0, 10), Ok(10));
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
            for op in [None, Some(approval(record, 2, 10))] {
                assert_eq!(
                    guard.access(caller(foreign), live(foreign), 2, record, op),
                    Err(WrongBinding)
                );
                assert_eq!(
                    guard.access(
                        caller(owner()),
                        live(owner()),
                        2,
                        Record {
                            binding: foreign,
                            ..record
                        },
                        op
                    ),
                    Err(WrongBinding)
                );
            }
        }
        assert_eq!(get(&mut guard, record, 1), Ok(10));
    }

    #[test]
    fn only_eligible_direct_owners_can_read_or_write_or_move_time() {
        let mut guard = guard();
        let direct = caller(owner());
        let record = row(owner(), 1, "blue");
        assert_eq!(put(&mut guard, record, 0, 10), Ok(10));
        for op in [None, Some(approval(record, 100, 5))] {
            for bad in [
                caller(other()),
                Caller {
                    domain_id: None,
                    ..direct
                },
                Caller {
                    domain_id: Some(8),
                    ..direct
                },
                Caller {
                    generation: Generation(0),
                    ..direct
                },
                Caller {
                    generation: Generation(4),
                    ..direct
                },
                Caller {
                    guest: true,
                    ..direct
                },
                Caller {
                    impersonated: true,
                    ..direct
                },
                Caller {
                    agent_backed: true,
                    ..direct
                },
            ] {
                assert_eq!(
                    guard.access(bad, live(owner()), 100, record, op),
                    Err(Forbidden)
                );
            }
            let disabled = Live {
                eligible: false,
                ..live(owner())
            };
            assert_eq!(
                guard.access(direct, disabled, 100, record, op),
                Err(Forbidden)
            );
        }
        assert_eq!(get(&mut guard, record, 1), Ok(10));
    }

    #[test]
    fn matching_stops_precede_authorization_policy_time_and_record_checks() {
        let mut guard = guard();
        let stop = Live {
            revoked: true,
            eligible: false,
            policy: Policy {
                max_entries: 0,
                ..POLICY
            },
            ..live(owner())
        };
        let bad = row(owner(), 0, "");
        assert_eq!(
            guard.access(caller(other()), stop, -1, bad, None),
            Err(Revoked)
        );
        assert_eq!(guard.observe(live(owner())), Err(Revoked));
        let both = Live {
            kill_switch: true,
            ..stop
        };
        assert_eq!(
            guard.access(
                caller(other()),
                both,
                i64::MAX,
                bad,
                Some(approval(bad, 0, 0))
            ),
            Err(KillSwitch)
        );
        assert_eq!(guard.observe(stop), Err(KillSwitch));
        assert_eq!(get(&mut guard, bad, -1), Err(KillSwitch));
        assert_eq!(put(&mut guard, bad, -1, 0), Err(KillSwitch));
        assert_eq!(guard.observe(live(other())), Ok(()));
        assert_eq!(guard.observe(live(peer())), Ok(()));
    }

    #[test]
    fn clockless_observation_is_binding_first_and_kill_wins_immediately() {
        let mut guard = guard();
        let both = Live {
            kill_switch: true,
            revoked: true,
            ..live(owner())
        };
        let stale = Live {
            binding: Binding {
                generation: Generation(0),
                ..owner()
            },
            ..both
        };
        assert_eq!(guard.observe(stale), Err(WrongBinding));
        assert_eq!(guard.observe(live(owner())), Ok(()));
        assert_eq!(guard.observe(both), Err(KillSwitch));
        assert_eq!(guard.observe(stale), Err(WrongBinding));
        let record = row(other(), 1, "green");
        let revoke = Live {
            revoked: true,
            ..live(peer())
        };
        for authority in [live(owner()), revoke] {
            assert_eq!(
                guard.access(caller(other()), authority, 0, record, None),
                Err(WrongBinding)
            );
        }
        assert_eq!(guard.observe(live(peer())), Err(Revoked));
        assert_eq!(put(&mut guard, record, 0, 1), Ok(1));
    }

    #[test]
    fn invalid_limits_are_never_clamped_or_allowed_to_advance_time() {
        let mut guard = guard();
        let record = row(owner(), 1, "red");
        assert_eq!(put(&mut guard, record, 0, 10), Ok(10));
        for policy in [
            Policy {
                max_entries: 0,
                ..POLICY
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..POLICY
            },
            Policy {
                max_entry_bytes: 0,
                ..POLICY
            },
            Policy {
                max_entry_bytes: MAX_ENTRY_BYTES + 1,
                max_total_bytes: MAX_TOTAL_BYTES,
                ..POLICY
            },
            Policy {
                max_total_bytes: 0,
                ..POLICY
            },
            Policy {
                max_total_bytes: MAX_TOTAL_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_total_bytes: 5,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: 0,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: -1,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: MAX_TTL_SECONDS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                Guard::new(7, &[owner()], policy),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            Policy {
                max_entries: 3,
                ..POLICY
            },
            Policy {
                max_entry_bytes: 7,
                ..POLICY
            },
            Policy {
                max_total_bytes: 9,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: 11,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: 0,
                ..POLICY
            },
        ] {
            for op in [None, Some(approval(record, 100, 1))] {
                assert_eq!(
                    guard.access(
                        caller(owner()),
                        Live {
                            policy,
                            ..live(owner())
                        },
                        100,
                        record,
                        op
                    ),
                    Err(InvalidPolicy)
                );
            }
        }
        assert_eq!(get(&mut guard, record, 1), Ok(10));
    }

    #[test]
    fn quotas_count_utf8_bytes_and_expiry_reclaims_only_the_owners_entries() {
        let mut guard = guard();
        let first = row(owner(), 1, "界面");
        let second = row(owner(), 2, "ok");
        let third = row(owner(), 3, "a");
        assert_eq!(
            put(&mut guard, row(owner(), 1, "界面!"), 0, 5),
            Err(EntryTooLarge)
        );
        assert_eq!(put(&mut guard, first, 0, 5), Ok(5));
        assert_eq!(
            put(&mut guard, row(owner(), 2, "abc"), 1, 1),
            Err(TotalLimit)
        );
        assert_eq!(put(&mut guard, second, 1, 1), Ok(2));
        assert_eq!(get(&mut guard, first, 1), Ok(5));
        assert_eq!(put(&mut guard, third, 1, 1), Err(EntryLimit));
        for binding in [other(), peer()] {
            let independent = row(binding, 1, "界面");
            assert_eq!(get(&mut guard, independent, 0), Err(Unavailable));
            assert_eq!(put(&mut guard, independent, 0, 10), Ok(10));
            assert_eq!(get(&mut guard, independent, 9), Ok(10));
        }
        assert_eq!(put(&mut guard, third, 2, 6), Ok(8));
        assert_eq!(get(&mut guard, second, 2), Err(Unavailable));
        assert_eq!(get(&mut guard, first, 2), Ok(5));
        assert_eq!(put(&mut guard, row(owner(), 4, "longer"), 5, 5), Ok(10));
        assert_eq!(get(&mut guard, first, 5), Err(Unavailable));
    }

    #[test]
    fn expiry_is_mandatory_exclusive_and_cannot_be_rolled_back() {
        let mut guard = guard();
        let record = row(owner(), 1, "abc");
        for ttl in [-1, 0, 11, i64::MAX] {
            assert_eq!(put(&mut guard, record, 100, ttl), Err(InvalidTtl));
        }
        for now in [-1, i64::MAX] {
            assert_eq!(put(&mut guard, record, now, 1), Err(InvalidTime));
            assert_eq!(get(&mut guard, record, now), Err(InvalidTime));
        }
        assert_eq!(put(&mut guard, record, i64::MAX - 1, 2), Err(InvalidTime));
        assert_eq!(put(&mut guard, record, i64::MAX - 1, 1), Err(InvalidTime));
        assert_eq!(put(&mut guard, record, 1, 10), Ok(11));
        assert_eq!(put(&mut guard, record, 2, 10), Err(Duplicate));
        assert_eq!(get(&mut guard, record, 10), Ok(11));
        assert_eq!(get(&mut guard, record, 11), Err(Unavailable));
        assert_eq!(get(&mut guard, record, 10), Err(InvalidTime));
        assert_eq!(put(&mut guard, record, 10, 1), Err(InvalidTime));
    }

    #[test]
    fn oversized_read_preserves_shorter_expiry_for_only_its_owner() {
        let mut guard = guard();
        let record = row(owner(), 1, "blue");
        let independent = row(other(), 1, "blue");
        assert_eq!(put(&mut guard, record, 1, 10), Ok(11));
        assert_eq!(put(&mut guard, independent, 1, 10), Ok(11));
        let strict = Live {
            policy: Policy {
                max_entry_bytes: 3,
                max_ttl_seconds: 3,
                ..POLICY
            },
            ..live(owner())
        };
        assert_eq!(
            guard.access(caller(owner()), strict, 4, record, None),
            Err(EntryTooLarge)
        );
        assert_eq!(get(&mut guard, record, 3), Err(InvalidTime));
        assert_eq!(get(&mut guard, record, 5), Err(Unavailable));
        assert_eq!(get(&mut guard, independent, 5), Ok(11));
    }

    #[test]
    fn rejected_writes_shorten_only_the_owners_expiry_without_advancing_time() {
        let record = row(owner(), 1, "blue");
        let independent = row(other(), 1, "blue");
        let strict = Live {
            policy: Policy {
                max_ttl_seconds: 3,
                ..POLICY
            },
            ..live(owner())
        };
        for (candidate, ttl, reason) in [
            (row(owner(), 2, "toolong"), 3, EntryTooLarge),
            (row(owner(), 2, " "), 3, InvalidRecord),
            (row(owner(), 2, "ok"), 4, InvalidTtl),
            (record, 3, Duplicate),
            (row(owner(), 2, "green"), 3, TotalLimit),
        ] {
            let mut guard = guard();
            assert_eq!(put(&mut guard, record, 1, 10), Ok(11));
            assert_eq!(put(&mut guard, independent, 1, 10), Ok(11));
            let review = approval(candidate, 3, ttl);
            assert_eq!(
                guard.access(caller(owner()), strict, 3, candidate, Some(review)),
                Err(reason)
            );
            assert_eq!(get(&mut guard, record, 2), Ok(4));
            assert_eq!(get(&mut guard, record, 4), Err(Unavailable));
            assert_eq!(get(&mut guard, independent, 4), Ok(11));
        }
    }

    #[test]
    fn policy_tightening_rechecks_quotas_and_never_restarts_the_ttl() {
        let mut guard = guard();
        let first = row(owner(), 1, "test");
        let second = row(owner(), 2, "next");
        assert_eq!(put(&mut guard, first, 1, 10), Ok(11));
        assert_eq!(put(&mut guard, second, 2, 4), Ok(6));
        for (policy, reason) in [
            (
                Policy {
                    max_entries: 1,
                    ..POLICY
                },
                EntryLimit,
            ),
            (
                Policy {
                    max_total_bytes: 7,
                    ..POLICY
                },
                TotalLimit,
            ),
            (
                Policy {
                    max_entry_bytes: 3,
                    ..POLICY
                },
                EntryTooLarge,
            ),
        ] {
            assert_eq!(
                guard.access(
                    caller(owner()),
                    Live {
                        policy,
                        ..live(owner())
                    },
                    3,
                    first,
                    None
                ),
                Err(reason)
            );
        }
        let strict = Live {
            policy: Policy {
                max_ttl_seconds: 3,
                ..POLICY
            },
            ..live(owner())
        };
        assert_eq!(guard.access(caller(owner()), strict, 3, first, None), Ok(4));
        assert_eq!(get(&mut guard, first, 4), Err(Unavailable));
        assert_eq!(
            guard.access(
                caller(owner()),
                live(owner()),
                4,
                first,
                Some(approval(first, 1, 10))
            ),
            Err(InvalidTime)
        );
        assert_eq!(get(&mut guard, second, 4), Ok(5));
        assert_eq!(get(&mut guard, second, 5), Err(Unavailable));
    }

    #[test]
    fn reviews_cannot_move_between_keys_or_renew_expired_entries() {
        let mut guard = guard();
        let record = row(owner(), 1, "hello");
        let reviewed = approval(record, 3, 5);
        let mut submit = |now, evidence| {
            guard.access(caller(owner()), live(owner()), now, record, Some(evidence))
        };
        for binding in [
            other(),
            peer(),
            Binding {
                tenant_id: 8,
                ..owner()
            },
            Binding {
                generation: Generation(4),
                ..owner()
            },
        ] {
            assert_eq!(
                submit(
                    4,
                    Approval {
                        binding,
                        ..reviewed
                    }
                ),
                Err(WrongBinding)
            );
        }
        assert_eq!(
            submit(
                4,
                Approval {
                    entry_id: 2,
                    ..reviewed
                }
            ),
            Err(WrongBinding)
        );
        assert_eq!(
            submit(
                4,
                Approval {
                    approved_at: -1,
                    ..reviewed
                }
            ),
            Err(InvalidTime)
        );
        assert_eq!(submit(2, reviewed), Err(InvalidTime));
        assert_eq!(submit(4, reviewed), Ok(8));
        assert_eq!(submit(7, reviewed), Err(Duplicate));
        assert_eq!(get(&mut guard, record, 8), Err(Unavailable));
        assert_eq!(
            guard.access(caller(owner()), live(owner()), 8, record, Some(reviewed)),
            Err(InvalidTime)
        );
    }

    #[test]
    fn exact_review_is_required_and_denials_are_content_free() {
        let mut guard = guard();
        let record = row(owner(), 1, "hello");
        let valid = approval(record, 100, 5);
        for evidence in [
            Approval {
                redacted_sha256: [0; 32],
                ..valid
            },
            approval(row(owner(), 1, "HELLO"), 100, 5),
        ] {
            let result = guard.access(caller(owner()), live(owner()), 100, record, Some(evidence));
            assert_eq!(result, Err(RedactionRequired));
            assert_eq!(format!("{result:?}"), "Err(RedactionRequired)");
        }
        assert_eq!(put(&mut guard, record, 0, 5), Ok(5));
        assert_eq!(
            get(&mut guard, row(owner(), 1, "HELLO"), 1),
            Err(Unavailable)
        );
        assert_eq!(
            get(&mut guard, row(owner(), 2, "hello"), 1),
            Err(Unavailable)
        );
        assert_eq!(get(&mut guard, record, 1), Ok(5));
    }

    #[test]
    fn invalid_ids_blank_lines_controls_and_invisible_characters_are_rejected() {
        let mut guard = guard();
        assert_eq!(
            put(&mut guard, row(owner(), 0, "x"), 0, 1),
            Err(InvalidRecord)
        );
        for text in ["", " ", "   "] {
            assert_eq!(
                put(&mut guard, row(owner(), 1, text), 0, 1),
                Err(InvalidRecord)
            );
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
            let text = format!("a{c}b");
            let record = row(owner(), 1, &text);
            assert_eq!(put(&mut guard, record, 0, 1), Err(InvalidRecord));
            assert_eq!(get(&mut guard, record, 0), Err(InvalidRecord));
        }
        assert_eq!(put(&mut guard, row(owner(), 1, "a b"), 0, 1), Ok(1));
    }
}
