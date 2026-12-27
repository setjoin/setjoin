//! Serialize issuance, rotation and revocation through one guard per tenant.
//! Resolve bindings from issuer records, including for spent credentials.
//! Supply SHA-256 of the complete credential, never a client-supplied digest.
//! Only publish a successor after committing the transition. Persist terminal
//! observations even on denial and propagate them to the session denylist.
//! After state loss, restore authoritative history or require fresh sign-in.
//! The issuer must never recycle family IDs or token values.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
pub use crate::session_step_up_guard::SessionStatus;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

pub const MAX_TOKEN_SECS: i64 = 30 * 86_400;
pub const MAX_FAMILY_SECS: i64 = 90 * 86_400;
pub const MAX_USERS_PER_TENANT: usize = 1024;
pub const MAX_FAMILIES_PER_USER: usize = 16;
pub const MAX_HISTORY_PER_USER: usize = 1024;
pub const MAX_HISTORY_PER_TENANT: usize = 65_536;

/// Internal classifications only. Return a uniform failure on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidClock,
    InvalidToken,
    Capacity,
    Expired,
    Revoked,
    FamilyCompromised,
}

/// The decoded family UUID and sealed user generation stay fixed across rotations.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    family_id: [u8; 16],
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        family_id: [u8; 16],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) || family_id == [0; 16] {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            family_id,
            generation,
        })
    }

    fn require_direct_user(self, user: &UserPrincipal) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user() != self.user_id
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub token_secs: i64,
    pub family_secs: i64,
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.tenant_id != binding.tenant_id {
            return Err(Denial::WrongBinding);
        }
        if !(1..=MAX_TOKEN_SECS).contains(&self.token_secs)
            || !(1..=MAX_FAMILY_SECS).contains(&self.family_secs)
            || self.token_secs > self.family_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: SessionStatus,
    pub policy: Policy,
}

type Token = CtOutput<Sha256>;

fn digest(bytes: [u8; 32]) -> Result<Token, Denial> {
    let token = Token::new(bytes.into());
    if token == Token::new([0; 32].into()) || token == Token::new(Sha256::digest([])) {
        return Err(Denial::InvalidToken);
    }
    Ok(token)
}

fn deadline(start: i64, seconds: i64) -> Result<i64, Denial> {
    start.checked_add(seconds).ok_or(Denial::InvalidClock)
}

fn validate_clock(now: i64) -> Result<(), Denial> {
    if now < 0 || now.checked_add(MAX_FAMILY_SECS).is_none() {
        return Err(Denial::InvalidClock);
    }
    Ok(())
}

struct Family {
    binding: Binding,
    current: Token,
    issued_at: i64,
    rotated_at: i64,
    policy: Policy,
    // Retain evidence to the original horizon even after policy tightening.
    retain_until: i64,
    terminal: Option<Denial>,
}

struct Spent {
    binding: Binding,
    token: Token,
    until: i64,
}

struct Bucket {
    user_id: ActorId,
    families: Vec<Family>,
    history: History,
}

struct History {
    entries: Vec<Spent>,
    limit: usize,
    sealed_until: Option<i64>,
    last_now: i64,
}

impl Bucket {
    fn family(&mut self, binding: Binding) -> Result<(&mut Family, &mut History), Denial> {
        let family = self
            .families
            .iter_mut()
            .find(|f| f.binding == binding)
            .ok_or(Denial::WrongBinding)?;
        Ok((family, &mut self.history))
    }

    fn known(&self, token: &Token) -> bool {
        let found = self
            .families
            .iter()
            .map(|f| &f.current)
            .chain(self.history.entries.iter().map(|e| &e.token))
            .fold(Choice::from(0), |found, stored| found | stored.ct_eq(token));
        bool::from(found)
    }
}

impl History {
    // Scan every slot. A digest from a different family cannot install a latch.
    fn replay(&self, binding: Binding, token: &Token) -> bool {
        let found = self.entries.iter().fold(Choice::from(0), |found, entry| {
            found | (Choice::from(u8::from(entry.binding == binding)) & entry.token.ct_eq(token))
        });
        bool::from(found)
    }

    fn advance(&mut self, now: i64) -> Result<(), Denial> {
        if now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        self.last_now = now;
        self.entries.retain(|entry| now < entry.until);
        if self.sealed_until.is_some_and(|end| now >= end) {
            self.sealed_until = None;
        }
        Ok(())
    }

    fn reserve_rotation(&mut self) -> Result<(), Denial> {
        if self.sealed_until.is_some() {
            return Err(Denial::Capacity);
        }
        if self.entries.len() >= self.limit {
            self.sealed_until = self.entries.iter().map(|entry| entry.until).min();
            return Err(Denial::Capacity);
        }
        Ok(())
    }
}

/// Only the trusted roster can allocate buckets. A full history blocks one
/// user's rotations until the first family expires. No live record is evicted.
pub struct SessionRefreshReuseGuard {
    tenant_id: i64,
    buckets: Vec<Bucket>,
}

impl SessionRefreshReuseGuard {
    pub fn new(tenant_id: i64, users: &[ActorId], history_per_user: usize) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_USERS_PER_TENANT).contains(&users.len()) {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_HISTORY_PER_USER).contains(&history_per_user)
            || users
                .len()
                .checked_mul(history_per_user)
                .ok_or(Denial::Capacity)?
                > MAX_HISTORY_PER_TENANT
        {
            return Err(Denial::Capacity);
        }
        let mut buckets = Vec::<Bucket>::new();
        buckets
            .try_reserve_exact(users.len())
            .map_err(|_| Denial::Capacity)?;
        for &user_id in users {
            if buckets.iter().any(|b| b.user_id == user_id) {
                return Err(Denial::InvalidBinding);
            }
            let mut entries = Vec::new();
            entries
                .try_reserve_exact(history_per_user)
                .map_err(|_| Denial::Capacity)?;
            buckets.push(Bucket {
                user_id,
                families: Vec::new(),
                history: History {
                    entries,
                    limit: history_per_user,
                    sealed_until: None,
                    last_now: 0,
                },
            });
        }
        Ok(Self { tenant_id, buckets })
    }

    fn bucket(&mut self, binding: Binding) -> Result<&mut Bucket, Denial> {
        if self.tenant_id != binding.tenant_id {
            return Err(Denial::WrongBinding);
        }
        self.buckets
            .iter_mut()
            .find(|b| b.user_id == binding.user_id)
            .ok_or(Denial::WrongBinding)
    }

    /// Register a fresh grant once after authentication. Times are trusted
    /// Unix seconds. Success returns the token's exclusive expiry.
    pub fn issue(
        &mut self,
        binding: Binding,
        user: &UserPrincipal,
        policy: Policy,
        initial_sha256: [u8; 32],
        now: i64,
    ) -> Result<i64, Denial> {
        binding.require_direct_user(user)?;
        policy.validate(binding)?;
        validate_clock(now)?;
        let current = digest(initial_sha256)?;
        let retain_until = deadline(now, policy.family_secs)?;
        let expires = deadline(now, policy.token_secs)?;
        let bucket = self.bucket(binding)?;
        if bucket.families.iter().any(|f| f.binding == binding) {
            return Err(Denial::InvalidBinding);
        }
        if bucket.known(&current) {
            return Err(Denial::InvalidToken);
        }
        bucket.history.advance(now)?;
        bucket.families.retain(|f| now < f.retain_until);
        if bucket.families.len() >= MAX_FAMILIES_PER_USER {
            return Err(Denial::Capacity);
        }
        bucket
            .families
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        bucket.families.push(Family {
            binding,
            current,
            issued_at: now,
            rotated_at: now,
            policy,
            retain_until,
            terminal: None,
        });
        Ok(expires)
    }

    /// Apply trusted evidence without a principal or clock. Compromise can
    /// upgrade a revocation. No later observation can reopen a family.
    pub fn observe(&mut self, binding: Binding, status: SessionStatus) -> Result<(), Denial> {
        let (family, _) = self.bucket(binding)?.family(binding)?;
        let reason = match (family.terminal, status) {
            (_, SessionStatus::Compromised) => Denial::FamilyCompromised,
            (Some(Denial::FamilyCompromised), _) => return Err(Denial::FamilyCompromised),
            (_, SessionStatus::Revoked) => Denial::Revoked,
            (Some(reason), _) => return Err(reason),
            (None, SessionStatus::Ineligible) => return Err(Denial::Ineligible),
            (None, SessionStatus::ActiveDirectUser) => return Ok(()),
        };
        family.terminal = Some(reason);
        Err(reason)
    }

    /// Consume exactly the current token and install a fresh issuer-generated
    /// successor. The returned expiry never extends the original family lease.
    pub fn rotate(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        presented_sha256: [u8; 32],
        successor_sha256: [u8; 32],
        now: i64,
    ) -> Result<i64, Denial> {
        let Live {
            binding,
            status,
            policy,
        } = live;
        // Spent credentials are terminal evidence even on an otherwise invalid
        // request. A malformed credential must still carry a matching revocation.
        let presented = Token::new(presented_sha256.into());
        let replay = self.bucket(binding)?.history.replay(binding, &presented);
        self.observe(
            binding,
            if replay {
                SessionStatus::Compromised
            } else {
                status
            },
        )?;
        binding.require_direct_user(user)?;
        policy.validate(binding)?;
        validate_clock(now)?;
        let successor = digest(successor_sha256)?;
        let bucket = self.bucket(binding)?;
        let collision = bucket.known(&successor);
        let (family, history) = bucket.family(binding)?;
        if policy.token_secs > family.policy.token_secs
            || policy.family_secs > family.policy.family_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        // Only validated, nonzero digests can ever become current.
        if presented != family.current || collision {
            return Err(Denial::InvalidToken);
        }
        let end = deadline(family.issued_at, policy.family_secs)?;
        let expires = deadline(family.rotated_at, policy.token_secs)?.min(end);
        let successor_expires = deadline(now, policy.token_secs)?.min(end);
        history.advance(now)?;
        family.policy = policy;
        if now >= expires {
            family.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        history.reserve_rotation()?;
        let until = family.retain_until;
        let token = std::mem::replace(&mut family.current, successor);
        family.rotated_at = now;
        history.entries.push(Spent {
            binding,
            token,
            until,
        });
        Ok(successor_expires)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;
    use SessionStatus::ActiveDirectUser as Active;

    const GEN: Generation = Generation(4);
    const POLICY: Policy = Policy {
        tenant_id: 7,
        token_secs: 10,
        family_secs: 25,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(7, actor(2), [1; 16], GEN).unwrap()
    }

    fn principal(
        id: i64,
        domain: Option<i64>,
        generation: Generation,
        guest: bool,
        impersonator: Option<ActorId>,
    ) -> UserPrincipal {
        UserPrincipal::new(
            actor(id),
            guest,
            domain,
            Default::default(),
            Default::default(),
            generation,
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    fn user(id: i64) -> UserPrincipal {
        principal(id, Some(7), GEN, false, None)
    }

    fn live(binding: Binding) -> Live {
        Live {
            binding,
            status: Active,
            policy: POLICY,
        }
    }

    fn issued(limit: usize) -> SessionRefreshReuseGuard {
        let mut guard = SessionRefreshReuseGuard::new(7, &[actor(2), actor(3)], limit).unwrap();
        assert_eq!(
            guard.issue(binding(), &user(2), POLICY, [1; 32], 100),
            Ok(110)
        );
        guard
    }

    fn rotate(
        guard: &mut SessionRefreshReuseGuard,
        current: u8,
        next: u8,
        now: i64,
    ) -> Result<i64, Denial> {
        guard.rotate(live(binding()), &user(2), [current; 32], [next; 32], now)
    }

    #[test]
    fn any_ancestor_replay_closes_the_family_even_after_token_expiry() {
        for ancestor in [1, 2, 3] {
            let mut guard = issued(3);
            assert_eq!(rotate(&mut guard, 1, 2, 101), Ok(111));
            assert_eq!(rotate(&mut guard, 2, 3, 109), Ok(119));
            assert_eq!(rotate(&mut guard, 3, 4, 118), Ok(125));
            assert_eq!(rotate(&mut guard, ancestor, 5, 119), Err(FamilyCompromised));
            assert_eq!(rotate(&mut guard, 4, 5, 120), Err(FamilyCompromised));
            assert_eq!(
                guard.observe(binding(), SessionStatus::Revoked),
                Err(FamilyCompromised)
            );
            assert_eq!(
                guard.issue(binding(), &user(2), POLICY, [6; 32], 121),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn replay_precedes_revocation_ineligibility_policy_clock_and_successor_checks() {
        for status in [Active, SessionStatus::Revoked, SessionStatus::Ineligible] {
            let mut guard = issued(1);
            assert_eq!(rotate(&mut guard, 1, 2, 101), Ok(111));
            let bad = Live {
                status,
                policy: Policy {
                    token_secs: 0,
                    ..POLICY
                },
                ..live(binding())
            };
            assert_eq!(
                guard.rotate(bad, &user(3), [1; 32], [0; 32], i64::MAX),
                Err(FamilyCompromised)
            );
            assert_eq!(rotate(&mut guard, 2, 3, -1), Err(FamilyCompromised));
        }
    }

    #[test]
    fn terminal_evidence_is_clockless_and_only_upgrades() {
        let mut guard = issued(2);
        assert_eq!(
            guard.observe(binding(), SessionStatus::Ineligible),
            Err(Ineligible)
        );
        assert_eq!(rotate(&mut guard, 1, 2, 100), Ok(110));
        let revoked = Live {
            status: SessionStatus::Revoked,
            policy: Policy {
                tenant_id: 0,
                ..POLICY
            },
            ..live(binding())
        };
        assert_eq!(
            guard.rotate(revoked, &user(3), [0; 32], [0; 32], -1),
            Err(Revoked)
        );
        assert_eq!(
            guard.observe(binding(), SessionStatus::Ineligible),
            Err(Revoked)
        );
        assert_eq!(rotate(&mut guard, 2, 3, i64::MAX), Err(Revoked));
        assert_eq!(rotate(&mut guard, 1, 3, -1), Err(FamilyCompromised));
        assert_eq!(guard.observe(binding(), Active), Err(FamilyCompromised));

        let mut guard = issued(1);
        assert_eq!(
            guard.observe(binding(), SessionStatus::Compromised),
            Err(FamilyCompromised)
        );
        assert_eq!(
            guard.observe(binding(), SessionStatus::Revoked),
            Err(FamilyCompromised)
        );
    }

    #[test]
    fn binding_is_checked_before_latch_reads_and_writes() {
        let mut guard = issued(3);
        let b = binding();
        let others = [
            Binding { tenant_id: 8, ..b },
            Binding {
                user_id: actor(3),
                ..b
            },
            Binding {
                family_id: [2; 16],
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ];
        assert_eq!(rotate(&mut guard, 1, 2, 100), Ok(110));
        for other in others {
            assert_eq!(
                guard.observe(other, SessionStatus::Revoked),
                Err(WrongBinding)
            );
            assert_eq!(
                guard.rotate(live(other), &user(2), [1; 32], [3; 32], -1),
                Err(WrongBinding)
            );
        }
        assert_eq!(guard.observe(b, Active), Ok(()));
        assert_eq!(guard.observe(b, SessionStatus::Revoked), Err(Revoked));
        for other in others {
            assert_eq!(guard.observe(other, Active), Err(WrongBinding));
        }
        let sibling = Binding {
            family_id: [2; 16],
            ..b
        };
        assert_eq!(
            guard.issue(sibling, &user(2), POLICY, [3; 32], 100),
            Ok(110)
        );
        assert_eq!(
            guard.rotate(live(sibling), &user(2), [1; 32], [4; 32], 100),
            Err(InvalidToken)
        );
        assert_eq!(
            guard.rotate(live(sibling), &user(2), [3; 32], [4; 32], 100),
            Ok(110)
        );
        assert_eq!(guard.observe(b, Active), Err(Revoked));
    }

    #[test]
    fn sealed_direct_user_is_required_for_issue_and_rotation() {
        let mut guard = issued(3);
        for invalid in [
            principal(2, None, GEN, false, None),
            principal(2, Some(8), GEN, false, None),
            user(3),
            principal(2, Some(7), Generation(0), false, None),
            principal(2, Some(7), Generation(3), false, None),
            principal(2, Some(7), GEN, true, None),
            principal(2, Some(7), GEN, false, Some(actor(3))),
            user(2).with_agent_grant_id(Some(String::new())),
        ] {
            assert_eq!(
                guard.issue(binding(), &invalid, POLICY, [3; 32], 109),
                Err(Ineligible)
            );
            assert_eq!(
                guard.rotate(live(binding()), &invalid, [1; 32], [2; 32], 109),
                Err(Ineligible)
            );
        }
        assert_eq!(rotate(&mut guard, 1, 2, 100), Ok(110));
    }

    #[test]
    fn invalid_tokens_and_successor_collisions_do_not_consume() {
        let mut guard = issued(3);
        let other = Binding {
            family_id: [2; 16],
            ..binding()
        };
        for invalid in [[0; 32], Sha256::digest([]).into()] {
            assert_eq!(
                guard.issue(other, &user(2), POLICY, invalid, 109),
                Err(InvalidToken)
            );
            assert_eq!(
                guard.rotate(live(binding()), &user(2), invalid, [2; 32], 109),
                Err(InvalidToken)
            );
            assert_eq!(
                guard.rotate(live(binding()), &user(2), [1; 32], invalid, 109),
                Err(InvalidToken)
            );
        }
        assert_eq!(
            guard.issue(other, &user(2), POLICY, [1; 32], 100),
            Err(InvalidToken)
        );
        assert_eq!(guard.issue(other, &user(2), POLICY, [9; 32], 100), Ok(110));
        assert_eq!(rotate(&mut guard, 8, 2, 109), Err(InvalidToken));
        assert_eq!(rotate(&mut guard, 1, 2, 100), Ok(110));
        for duplicate in [1, 2, 9] {
            assert_eq!(rotate(&mut guard, 2, duplicate, 109), Err(InvalidToken));
        }
        assert_eq!(rotate(&mut guard, 2, 3, 100), Ok(110));
    }

    #[test]
    fn incomplete_bindings_and_excessive_quotas_are_refused() {
        let id = actor(2);
        for invalid in [
            Binding::new(0, id, [1; 16], GEN),
            Binding::new(-1, id, [1; 16], GEN),
            Binding::new(7, id, [0; 16], GEN),
            Binding::new(7, id, [1; 16], Generation(0)),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        for invalid in [
            SessionRefreshReuseGuard::new(0, &[id], 1),
            SessionRefreshReuseGuard::new(7, &[], 1),
            SessionRefreshReuseGuard::new(7, &[id, id], 1),
            SessionRefreshReuseGuard::new(7, &[id; MAX_USERS_PER_TENANT + 1], 1),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        for invalid in [
            SessionRefreshReuseGuard::new(7, &[id], 0),
            SessionRefreshReuseGuard::new(7, &[id], usize::MAX),
            SessionRefreshReuseGuard::new(7, &[id; MAX_USERS_PER_TENANT], MAX_HISTORY_PER_USER),
        ] {
            assert!(matches!(invalid, Err(Capacity)));
        }
        let mut guard = issued(2);
        let unregistered = Binding {
            user_id: actor(4),
            ..binding()
        };
        assert_eq!(
            guard.issue(unregistered, &user(4), POLICY, [2; 32], 100),
            Err(WrongBinding)
        );
    }

    #[test]
    fn bad_policy_or_clock_cannot_expire_consume_or_advance() {
        let mut guard = issued(2);
        let other = Binding {
            family_id: [2; 16],
            ..binding()
        };
        for (token_secs, family_secs) in [
            (0, 25),
            (-1, 25),
            (1, 0),
            (2, 1),
            (MAX_TOKEN_SECS + 1, MAX_FAMILY_SECS),
            (1, MAX_FAMILY_SECS + 1),
            (1, i64::MAX),
        ] {
            let policy = Policy {
                token_secs,
                family_secs,
                ..POLICY
            };
            assert_eq!(
                guard.issue(other, &user(2), policy, [2; 32], 140),
                Err(InvalidPolicy)
            );
            let invalid = Live {
                policy,
                ..live(binding())
            };
            assert_eq!(
                guard.rotate(invalid, &user(2), [1; 32], [2; 32], 140),
                Err(InvalidPolicy)
            );
        }
        let foreign = Live {
            policy: Policy {
                tenant_id: 8,
                ..POLICY
            },
            ..live(binding())
        };
        assert_eq!(
            guard.rotate(foreign, &user(2), [1; 32], [2; 32], 140),
            Err(WrongBinding)
        );
        for now in [i64::MIN, -1, 99, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                guard.issue(other, &user(2), POLICY, [2; 32], now),
                Err(InvalidClock)
            );
            assert_eq!(rotate(&mut guard, 1, 2, now), Err(InvalidClock));
        }
        assert_eq!(rotate(&mut guard, 1, 2, 100), Ok(110));
        assert_eq!(rotate(&mut guard, 2, 3, 109), Ok(119));
        assert_eq!(rotate(&mut guard, 3, 4, 108), Err(InvalidClock));
    }

    #[test]
    fn deadlines_are_exclusive_and_tightening_uses_original_anchors() {
        let mut guard = issued(3);
        assert_eq!(rotate(&mut guard, 1, 2, 110), Err(Expired));
        assert_eq!(rotate(&mut guard, 1, 2, 109), Err(Expired));

        let mut guard = issued(3);
        let strict = Live {
            policy: Policy {
                token_secs: 6,
                family_secs: 12,
                ..POLICY
            },
            ..live(binding())
        };
        assert_eq!(
            guard.rotate(strict, &user(2), [1; 32], [2; 32], 105),
            Ok(111)
        );
        for (token_secs, family_secs) in [(7, 12), (6, 13)] {
            let invalid = Live {
                policy: Policy {
                    token_secs,
                    family_secs,
                    ..POLICY
                },
                ..strict
            };
            assert_eq!(
                guard.rotate(invalid, &user(2), [2; 32], [3; 32], 120),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.rotate(strict, &user(2), [2; 32], [3; 32], 110),
            Ok(112)
        );
        assert_eq!(
            guard.rotate(strict, &user(2), [3; 32], [4; 32], 112),
            Err(Expired)
        );
        assert_eq!(rotate(&mut guard, 1, 4, 112), Err(FamilyCompromised));
    }

    #[test]
    fn full_history_seals_one_user_until_earliest_expiry_without_eviction() {
        let mut guard = issued(2);
        let b = binding();
        let short = Live {
            binding: Binding {
                family_id: [2; 16],
                ..b
            },
            policy: Policy {
                token_secs: 4,
                family_secs: 4,
                ..POLICY
            },
            status: Active,
        };
        assert_eq!(rotate(&mut guard, 1, 2, 100), Ok(110));
        assert_eq!(
            guard.issue(short.binding, &user(2), short.policy, [3; 32], 101),
            Ok(105)
        );
        assert_eq!(
            guard.rotate(short, &user(2), [3; 32], [4; 32], 101),
            Ok(105)
        );
        for now in [102, 104] {
            assert_eq!(rotate(&mut guard, 2, 5, now), Err(Capacity));
            assert_eq!(guard.bucket(b).unwrap().history.sealed_until, Some(105));
        }
        assert_eq!(
            guard.rotate(short, &user(2), [3; 32], [5; 32], 104),
            Err(FamilyCompromised)
        );
        let independent = Binding {
            user_id: actor(3),
            ..b
        };
        assert_eq!(
            guard.issue(independent, &user(3), POLICY, [6; 32], 0),
            Ok(10)
        );
        assert_eq!(
            guard.rotate(live(independent), &user(3), [6; 32], [7; 32], 0),
            Ok(10)
        );
        assert_eq!(rotate(&mut guard, 2, 5, 105), Ok(115));
        assert_eq!(guard.bucket(b).unwrap().history.sealed_until, None);
        assert_eq!(rotate(&mut guard, 5, 6, 104), Err(InvalidClock));
        assert_eq!(rotate(&mut guard, 1, 6, 105), Err(FamilyCompromised));
        assert_eq!(guard.observe(independent, Active), Ok(()));
    }

    #[test]
    fn expired_family_slots_are_reclaimed_on_fresh_issue() {
        let mut guard = issued(1);
        for n in 2..=MAX_FAMILIES_PER_USER {
            let tag = u8::try_from(n).unwrap();
            let next = Binding {
                family_id: [tag; 16],
                ..binding()
            };
            assert_eq!(guard.issue(next, &user(2), POLICY, [tag; 32], 100), Ok(110));
        }
        let fresh = Binding {
            family_id: [99; 16],
            ..binding()
        };
        assert_eq!(
            guard.issue(fresh, &user(2), POLICY, [99; 32], 124),
            Err(Capacity)
        );
        assert_eq!(guard.issue(fresh, &user(2), POLICY, [99; 32], 125), Ok(135));
        assert_eq!(guard.observe(binding(), Active), Err(WrongBinding));
        assert_eq!(
            guard.rotate(live(fresh), &user(2), [99; 32], [100; 32], 125),
            Ok(135)
        );
    }
}
