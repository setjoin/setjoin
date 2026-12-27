//! Serialize one guard per owner under the identity fence. The issuer verifies
//! fresh MFA before rotation and supplies independent uniform random codes.
//! Only the presentation is untrusted. Never accept client-supplied inventory.
//!
//! SHA-256 verifiers are process-local. Durable bcrypt claims, generation
//! changes and proof consumption stay with the existing transaction owner.
//! Preserve burns, failure history, policy and terminal evidence on denial.
//! Withhold credentials on uncertain commits and reconcile before resuming.
//! Never reseed this guard from a stale batch or on retry.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use subtle::{Choice, ConstantTimeEq};

const MAX_CODES: usize = 10;
const MAX_FAILURES: usize = 5;
const MAX_WINDOW_SECS: i64 = 86_400;
const MAX_ISSUED: usize = 4096;
type Pin = CtOutput<Sha256>;

/// Internal only. Give clients a uniform refusal, including for spent codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    LegalHold,
    Immutable,
    Compromised,
    Locked,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidBatch,
    InvalidCode,
    GenerationExhausted,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, user_id: ActorId, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    user: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Security column of admin-identity's private roles::PERM_CLASSES.
const WRITE: &str = "identity.write";
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy)]
struct Writer<'a> {
    id: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn authorize(self, actor: Actor, tenant: i64) -> Result<(), Denial> {
        actor.require_direct_user(Binding {
            tenant_id: tenant,
            user_id: self.id,
            generation: self.generation,
        })?;
        // A union of roles cannot prove the write itself has tenant-wide reach.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || !self
                .permissions
                .iter()
                .all(|p| SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Allowed batch sizes form an inclusive interval within 1..=10.
/// Count at most five failures per rolling window of 1..=86400 seconds.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PolicySpec {
    pub tenant_id: i64,
    pub min_entropy_bits: u16,
    pub min_codes: usize,
    pub max_codes: usize,
    pub max_failures: usize,
    pub window_secs: i64,
}

impl PolicySpec {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || !(64..=256).contains(&self.min_entropy_bits)
            || !(1..=MAX_CODES).contains(&self.max_codes)
            || !(1..=self.max_codes).contains(&self.min_codes)
            || !(1..=MAX_FAILURES).contains(&self.max_failures)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        if live.tenant_id != self.tenant_id {
            return Err(Denial::InvalidPolicy);
        }
        let floor = Self {
            tenant_id: self.tenant_id,
            min_entropy_bits: self.min_entropy_bits.max(live.min_entropy_bits),
            min_codes: self.min_codes.max(live.min_codes),
            max_codes: self.max_codes.min(live.max_codes),
            max_failures: self.max_failures.min(live.max_failures),
            window_secs: self.window_secs.max(live.window_secs),
        };
        // Two valid policies can have disjoint batch size intervals.
        floor.validate()?;
        Ok(floor)
    }
}

/// Sealed policy snapshot. The policy writer gains no access to owner codes.
#[derive(Clone, Copy)]
pub struct Policy(PolicySpec);

impl Policy {
    pub fn authorize(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        spec: PolicySpec,
    ) -> Result<Self, Denial> {
        Writer {
            id: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: admin.global_any(SECURITY_PERMISSIONS),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(user.into(), spec.tenant_id)?;
        spec.validate()?;
        Ok(Self(spec))
    }
}

/// Increasing severity. Only active and quarantined are transient.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Status {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Locked,
    Compromised,
    Immutable,
    LegalHold,
}

/// Fresh server authority. Use None for missing or malformed policy.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Option<Policy>,
}

/// Trusted issuance only. Hash the exact lowercase hex encoding of each
/// independently generated 8..=32 byte CSPRNG sample, including leading zeros.
#[derive(Clone, Copy)]
pub struct Batch<'a> {
    pub binding: Binding,
    pub random_bytes_per_code: u8,
    pub digests: &'a [[u8; 32]],
}

pub struct Guard {
    binding: Binding,
    terminal: Status,
    held_floor: PolicySpec,
    last_now: i64,
    failures: Vec<i64>,
    // Only the current suffix authenticates. Keep the prefix to prevent
    // reissuing any prior code, including an unused superseded one.
    issued: Vec<Pin>,
    current_start: usize,
    random_bytes_per_code: u8,
    spent: [Choice; MAX_CODES],
}

impl Guard {
    /// Initial issuance under the owner fence.
    pub fn new(binding: Binding, policy: Policy, batch: Batch<'_>) -> Result<Self, Denial> {
        policy.0.validate()?;
        if policy.0.tenant_id != binding.tenant_id {
            return Err(Denial::InvalidPolicy);
        }
        let mut guard = Self {
            binding,
            terminal: Status::Active,
            held_floor: policy.0,
            last_now: 0,
            failures: Vec::new(),
            issued: Vec::new(),
            current_start: 0,
            random_bytes_per_code: 0,
            spent: [Choice::from(0); MAX_CODES],
        };
        guard.install(batch, binding)?;
        Ok(guard)
    }

    /// Clockless terminal evidence grants no authority. An external lock
    /// survives time and stale snapshots, unlike the local failure window.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(live.status);
        let reason = match strongest {
            Status::Active | Status::Quarantined => return Ok(()),
            Status::Disabled => Denial::Disabled,
            Status::Revoked => Denial::Revoked,
            Status::Locked => Denial::Locked,
            Status::Compromised => Denial::Compromised,
            Status::Immutable => Denial::Immutable,
            Status::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        self.issued = Vec::new();
        Err(reason)
    }

    fn authorize(
        &mut self,
        actor: Actor,
        live: Live,
        binding: Binding,
        now: i64,
    ) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        actor.require_direct_user(binding)?;
        if live.status == Status::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?.0)?;
        if now < 0 || now < self.last_now || now.checked_add(MAX_WINDOW_SECS).is_none() {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(floor.window_secs)
            .ok_or(Denial::InvalidClock)?;

        // Valid restrictions persist even for a denied guess or replacement.
        self.held_floor = floor;
        self.last_now = now;
        self.failures.retain(|&at| at > cutoff);
        if self.failures.len() >= floor.max_failures {
            return Err(Denial::Locked);
        }
        Ok(())
    }

    fn check_inventory(&self, count: usize, width: u8) -> Result<(), Denial> {
        let bits = u16::from(width)
            .checked_mul(8)
            .ok_or(Denial::InvalidBatch)?;
        if !(self.held_floor.min_codes..=self.held_floor.max_codes).contains(&count)
            || !(self.held_floor.min_entropy_bits..=256).contains(&bits)
        {
            return Err(Denial::InvalidBatch);
        }
        Ok(())
    }

    fn install(&mut self, batch: Batch<'_>, expected: Binding) -> Result<(), Denial> {
        if batch.binding != expected {
            return Err(Denial::InvalidBatch);
        }
        let count = batch.digests.len();
        self.check_inventory(count, batch.random_bytes_per_code)?;
        let start = self.issued.len();
        if start.checked_add(count).ok_or(Denial::Capacity)? > MAX_ISSUED {
            return Err(Denial::Capacity);
        }
        let zero = Pin::new([0; 32].into());
        let mut invalid = Choice::from(0);
        for (i, bytes) in batch.digests.iter().enumerate() {
            let pin = Pin::new((*bytes).into());
            invalid |= pin.ct_eq(&zero);
            for previous in &self.issued {
                invalid |= pin.ct_eq(previous);
            }
            for prior in batch.digests.iter().take(i) {
                invalid |= pin.ct_eq(&Pin::new((*prior).into()));
            }
        }
        if bool::from(invalid) {
            return Err(Denial::InvalidBatch);
        }

        self.issued
            .try_reserve(count)
            .map_err(|_| Denial::Capacity)?;
        self.issued
            .extend(batch.digests.iter().map(|d| Pin::new((*d).into())));
        self.current_start = start;
        self.random_bytes_per_code = batch.random_bytes_per_code;
        self.spent = [Choice::from(0); MAX_CODES];
        self.binding = expected;
        Ok(())
    }

    /// Supply the current request binding and the issuer's next generation.
    /// Rotation preserves failure history and policy across the advance.
    pub fn rotate(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        binding: Binding,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Generation, Denial> {
        self.rotate_for(user.into(), live, binding, batch, now)
    }

    fn rotate_for(
        &mut self,
        actor: Actor,
        live: Live,
        binding: Binding,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Generation, Denial> {
        self.authorize(actor, live, binding, now)?;
        let next = binding
            .generation
            .0
            .checked_add(1)
            .ok_or(Denial::GenerationExhausted)?;
        self.install(
            batch,
            Binding {
                generation: Generation(next),
                ..binding
            },
        )?;
        Ok(self.binding.generation)
    }

    /// Burn on first success. All misses, malformed codes and replays cost
    /// one failure. Neither success nor a locked retry refreshes the window.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        binding: Binding,
        code: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.verify_for(user.into(), live, binding, code, now)
    }

    fn verify_for(
        &mut self,
        actor: Actor,
        live: Live,
        binding: Binding,
        code: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.authorize(actor, live, binding, now)?;
        let current = self
            .issued
            .get(self.current_start..)
            .ok_or(Denial::InvalidBatch)?;
        self.check_inventory(current.len(), self.random_bytes_per_code)?;
        self.failures.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let len = usize::from(self.random_bytes_per_code)
            .checked_mul(2)
            .ok_or(Denial::InvalidBatch)?;
        let zero = Pin::new([0; 32].into());
        let bytes = if code.len() == len {
            code.as_bytes()
        } else {
            &[]
        };
        let candidate = Pin::new(Sha256::digest(bytes));
        let mut valid = Choice::from(u8::from(bytes.len() == len)) & !candidate.ct_eq(&zero);
        for &byte in bytes {
            valid &= Choice::from(u8::from(matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
        }

        // Scan every slot, including spent ones. Reject ambiguous matches.
        // Burn without indexing or branching on the matching position.
        let mut found = Choice::from(0);
        let mut hits = [Choice::from(0); MAX_CODES];
        for ((pin, spent), hit) in current.iter().zip(self.spent).zip(&mut hits) {
            *hit = pin.ct_eq(&candidate);
            valid &= !pin.ct_eq(&zero) & !(*hit & (spent | found));
            found |= *hit;
        }
        let accepted = valid & found;
        for (spent, hit) in self.spent.iter_mut().zip(hits) {
            *spent |= hit & accepted;
        }
        if bool::from(accepted) {
            return Ok(());
        }
        self.failures.push(now);
        Err(Denial::InvalidCode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const A: &str = "032da98c0d65b41f";
    const B: &str = "bef252758a91c7dc";
    const C: &str = "8a67cd59f4b2a9e7";
    const LONG: &str = "611ecd257efa8b2c086d58fe29b744a0";
    const POLICY: PolicySpec = PolicySpec {
        tenant_id: 7,
        min_entropy_bits: 64,
        min_codes: 1,
        max_codes: 10,
        max_failures: 3,
        window_secs: 10,
    };

    fn live() -> Live {
        Live {
            binding: Binding::new(7, ActorId::new(11).unwrap(), Generation(1)).unwrap(),
            policy: Some(Policy(POLICY)),
            status: Status::Active,
        }
    }

    fn owner(l: Live) -> Actor {
        Actor {
            domain: Some(l.binding.tenant_id),
            user: l.binding.user_id,
            generation: l.binding.generation,
            direct: true,
        }
    }

    fn hash(code: &str) -> [u8; 32] {
        Sha256::digest(code.as_bytes()).into()
    }

    fn batch(generation: u64, digests: &[[u8; 32]]) -> Batch<'_> {
        Batch {
            binding: Binding {
                generation: Generation(generation),
                ..live().binding
            },
            random_bytes_per_code: 8,
            digests,
        }
    }

    fn guard(l: Live) -> Guard {
        Guard::new(
            l.binding,
            l.policy.unwrap(),
            Batch {
                binding: l.binding,
                random_bytes_per_code: 8,
                digests: &[hash(A), hash(B)],
            },
        )
        .unwrap()
    }

    fn verify(g: &mut Guard, l: Live, code: &str, now: i64) -> Result<(), Denial> {
        g.verify_for(owner(l), l, l.binding, code, now)
    }

    fn rotate(g: &mut Guard, l: Live, next: Batch<'_>, now: i64) -> Result<Generation, Denial> {
        g.rotate_for(owner(l), l, l.binding, next, now)
    }

    #[test]
    fn binding_precedes_latching_and_disclosure_on_both_paths() {
        let l = live();
        let b = l.binding;
        assert!(matches!(
            Binding::new(0, b.user_id, b.generation),
            Err(InvalidBinding)
        ));
        assert!(matches!(
            Binding::new(7, b.user_id, Generation(0)),
            Err(InvalidBinding)
        ));
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                user_id: ActorId::new(12).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(2),
                ..b
            },
        ] {
            let mut g = guard(l);
            let compromised = Live {
                status: Status::Compromised,
                ..l
            };
            let other = Live {
                binding: foreign,
                ..compromised
            };
            assert_eq!(g.observe(other), Err(InvalidBinding));
            assert_eq!(g.verify_for(owner(l), other, b, A, 0), Err(InvalidBinding));
            for status in [Status::Quarantined, Status::Compromised] {
                let event = Live { status, ..l };
                assert_eq!(
                    g.verify_for(owner(l), event, foreign, A, 0),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    g.rotate_for(owner(l), event, foreign, batch(2, &[]), 0),
                    Err(InvalidBinding)
                );
            }
            assert_eq!(verify(&mut g, l, A, 0), Ok(()));
            assert_eq!(g.observe(compromised), Err(Compromised));
            assert_eq!(g.observe(other), Err(InvalidBinding));
            assert_eq!(
                g.verify_for(owner(l), l, foreign, B, 1),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.rotate_for(owner(l), l, foreign, batch(2, &[]), 1),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn matching_terminal_evidence_only_upgrades_even_without_authority_or_clock() {
        let l = live();
        let mut g = guard(l);
        let actor = Actor {
            direct: false,
            ..owner(l)
        };
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Locked, Locked),
            (Status::Compromised, Compromised),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let event = Live {
                status,
                policy: None,
                ..l
            };
            assert_eq!(
                g.verify_for(actor, event, l.binding, "", i64::MAX),
                Err(reason)
            );
            assert_eq!(
                g.observe(Live {
                    status: Status::Disabled,
                    ..l
                }),
                Err(reason)
            );
            assert_eq!(rotate(&mut g, l, batch(2, &[]), -1), Err(reason));
            assert_eq!(verify(&mut g, l, A, 100), Err(reason));
            assert!(g.issued.is_empty());
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn direct_owner_before_quarantine_policy_clock_and_inventory() {
        let l = live();
        let mut g = guard(l);
        let a = owner(l);
        let missing = Live { policy: None, ..l };
        let quarantined = Live {
            status: Status::Quarantined,
            ..missing
        };
        assert_eq!(g.observe(quarantined), Ok(()));
        for actor in [
            Actor { domain: None, ..a },
            Actor {
                domain: Some(8),
                ..a
            },
            Actor {
                user: ActorId::new(12).unwrap(),
                ..a
            },
            Actor {
                generation: Generation(0),
                ..a
            },
            Actor {
                generation: Generation(2),
                ..a
            },
            Actor { direct: false, ..a },
        ] {
            for event in [l, missing, quarantined] {
                assert_eq!(g.verify_for(actor, event, l.binding, A, -1), Err(Forbidden));
                assert_eq!(
                    g.rotate_for(actor, event, l.binding, batch(0, &[]), -1),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(verify(&mut g, quarantined, A, -1), Err(Quarantined));
        assert_eq!(verify(&mut g, missing, A, 100), Err(InvalidPolicy));
        assert_eq!(verify(&mut g, l, A, 0), Ok(()));
    }

    #[test]
    fn burns_are_per_code_and_failures_expire_individually_without_extending_lock() {
        let l = live();
        let mut g = guard(l);
        let other = Live {
            binding: Binding {
                tenant_id: 8,
                ..l.binding
            },
            policy: Some(Policy(PolicySpec {
                tenant_id: 8,
                ..POLICY
            })),
            ..l
        };
        let mut independent = guard(other);
        assert_eq!(verify(&mut g, l, B, 0), Ok(()));
        assert_eq!(verify(&mut g, l, B, 1), Err(InvalidCode));
        assert_eq!(verify(&mut g, l, C, 3), Err(InvalidCode));
        assert_eq!(verify(&mut g, l, "", 5), Err(InvalidCode));
        assert_eq!(verify(&mut g, l, A, 10), Err(Locked));
        assert_eq!(rotate(&mut g, l, batch(2, &[hash(C)]), 10), Err(Locked));
        assert_eq!(verify(&mut independent, other, B, 0), Ok(()));
        assert_eq!(verify(&mut g, l, A, 11), Ok(()));
        assert_eq!(g.failures, [3, 5]);
        assert_eq!(verify(&mut g, l, A, 15), Err(InvalidCode));
        assert_eq!(g.failures, [15]);
        assert_eq!(verify(&mut g, l, B, 15), Err(InvalidCode));
    }

    #[test]
    fn issuer_cannot_swap_owners_with_equal_generations() {
        let l = live();
        let mut g = guard(l);
        for foreign in [
            Binding {
                tenant_id: 8,
                ..l.binding
            },
            Binding {
                user_id: ActorId::new(12).unwrap(),
                ..l.binding
            },
        ] {
            let digests = [hash(C)];
            let initial = Batch {
                binding: foreign,
                ..batch(1, &digests)
            };
            assert!(matches!(
                Guard::new(l.binding, Policy(POLICY), initial),
                Err(InvalidBatch)
            ));
            let replacement = Batch {
                binding: Binding {
                    generation: Generation(2),
                    ..foreign
                },
                ..initial
            };
            assert_eq!(rotate(&mut g, l, replacement, 1), Err(InvalidBatch));
        }
        assert_eq!(verify(&mut g, l, A, 1), Ok(()));
    }

    #[test]
    fn rotation_is_atomic_and_never_restores_old_generations_or_digests() {
        let l = live();
        let mut g = guard(l);
        assert_eq!(verify(&mut g, l, A, 1), Ok(()));
        assert_eq!(verify(&mut g, l, A, 2), Err(InvalidCode));
        for generation in [0, 1, 3, u64::MAX] {
            assert_eq!(
                rotate(&mut g, l, batch(generation, &[hash(C)]), 2),
                Err(InvalidBatch)
            );
        }
        for invalid in [
            batch(2, &[]),
            batch(2, &[[0; 32]]),
            batch(2, &[hash(C), hash(C)]),
            batch(2, &[hash(C), hash(A)]),
            batch(2, &[hash(B)]),
            batch(2, &[[1; 32]; MAX_CODES + 1]),
            Batch {
                random_bytes_per_code: 7,
                ..batch(2, &[hash(C)])
            },
            Batch {
                random_bytes_per_code: 33,
                ..batch(2, &[hash(C)])
            },
        ] {
            assert_eq!(rotate(&mut g, l, invalid, 2), Err(InvalidBatch));
        }
        assert_eq!(verify(&mut g, l, B, 2), Ok(()));
        assert_eq!(
            rotate(&mut g, l, batch(2, &[hash(C)]), 3),
            Ok(Generation(2))
        );
        assert_eq!(verify(&mut g, l, C, 3), Err(InvalidBinding));
        let next = Live {
            binding: Binding {
                generation: Generation(2),
                ..l.binding
            },
            ..l
        };
        assert_eq!(
            g.verify_for(owner(l), next, next.binding, C, 3),
            Err(Forbidden)
        );
        assert_eq!(verify(&mut g, next, A, 3), Err(InvalidCode));
        assert_eq!(verify(&mut g, next, C, 3), Ok(()));
        assert_eq!(g.failures, [2, 3]);
        assert_eq!(
            rotate(&mut g, next, batch(3, &[hash(A)]), 3),
            Err(InvalidBatch)
        );
        assert_eq!(verify(&mut g, next, C, 3), Err(InvalidCode));
        assert_eq!(verify(&mut g, next, B, 3), Err(Locked));
    }

    #[test]
    fn stale_policy_cannot_relax_any_floor_even_after_rotation() {
        let l = live();
        let mut g = guard(l);
        let strict = PolicySpec {
            min_entropy_bits: 128,
            min_codes: 2,
            max_codes: 2,
            max_failures: 1,
            window_secs: 30,
            ..POLICY
        };
        let tighter = Live {
            policy: Some(Policy(strict)),
            ..l
        };
        assert_eq!(verify(&mut g, l, C, 1), Err(InvalidCode));
        assert_eq!(verify(&mut g, tighter, A, 2), Err(Locked));
        assert_eq!(verify(&mut g, l, A, 30), Err(Locked));
        assert_eq!(verify(&mut g, l, A, 31), Err(InvalidBatch));
        assert_eq!(
            rotate(&mut g, l, batch(2, &[hash(C), hash(LONG)]), 31),
            Err(InvalidBatch)
        );
        let fresh = [hash(LONG), hash(&B.repeat(2)), hash(&C.repeat(2))];
        let replacement = |digests| Batch {
            random_bytes_per_code: 16,
            ..batch(2, digests)
        };
        assert_eq!(
            rotate(&mut g, l, replacement(&fresh[..1]), 31),
            Err(InvalidBatch)
        );
        assert_eq!(
            rotate(&mut g, l, replacement(&fresh), 31),
            Err(InvalidBatch)
        );
        assert_eq!(
            rotate(&mut g, l, replacement(&fresh[..2]), 31),
            Ok(Generation(2))
        );
        let next = Live {
            binding: g.binding,
            ..l
        };
        assert_eq!(verify(&mut g, next, LONG, 31), Ok(()));
        assert_eq!(verify(&mut g, next, LONG, 31), Err(InvalidCode));
        assert_eq!(verify(&mut g, next, &B.repeat(2), 32), Err(Locked));
        assert!(g.held_floor == strict);
    }

    #[test]
    fn disjoint_valid_policies_leave_floor_clock_burns_and_attempts_untouched() {
        let l = live();
        let mut g = guard(l);
        let held = PolicySpec {
            max_codes: 2,
            ..POLICY
        };
        let other = PolicySpec {
            min_codes: 3,
            min_entropy_bits: 256,
            max_failures: 1,
            ..POLICY
        };
        assert_eq!(other.validate(), Ok(()));
        assert_eq!(
            verify(
                &mut g,
                Live {
                    policy: Some(Policy(held)),
                    ..l
                },
                A,
                1
            ),
            Ok(())
        );
        assert_eq!(verify(&mut g, l, C, 2), Err(InvalidCode));
        let disjoint = Live {
            policy: Some(Policy(other)),
            ..l
        };
        assert_eq!(verify(&mut g, disjoint, B, 100), Err(InvalidPolicy));
        assert_eq!(
            rotate(&mut g, disjoint, batch(2, &[]), 100),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 2);
        assert_eq!(g.failures, [2]);
        assert_eq!(verify(&mut g, l, A, 3), Err(InvalidCode));
        assert_eq!(verify(&mut g, l, B, 3), Ok(()));
    }

    #[test]
    fn bad_inputs_cannot_advance_clock_tighten_policy_or_reclaim_failures() {
        let l = live();
        let mut g = guard(l);
        assert_eq!(verify(&mut g, l, C, 1), Err(InvalidCode));
        let strict = PolicySpec {
            max_failures: 1,
            ..POLICY
        };
        for bad in [
            PolicySpec {
                tenant_id: 8,
                ..strict
            },
            PolicySpec {
                min_entropy_bits: 63,
                ..strict
            },
            PolicySpec {
                min_entropy_bits: 257,
                ..strict
            },
            PolicySpec {
                min_codes: 0,
                ..strict
            },
            PolicySpec {
                max_codes: MAX_CODES + 1,
                ..strict
            },
            PolicySpec {
                max_failures: 0,
                ..strict
            },
            PolicySpec {
                max_failures: MAX_FAILURES + 1,
                ..strict
            },
            PolicySpec {
                window_secs: 0,
                ..strict
            },
            PolicySpec {
                window_secs: i64::MAX,
                ..strict
            },
        ] {
            assert_eq!(
                verify(
                    &mut g,
                    Live {
                        policy: Some(Policy(bad)),
                        ..l
                    },
                    A,
                    100
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX - 1, i64::MAX] {
            let event = Live {
                policy: Some(Policy(strict)),
                ..l
            };
            assert_eq!(verify(&mut g, event, A, now), Err(InvalidClock));
            assert_eq!(
                rotate(&mut g, event, batch(2, &[hash(C)]), now),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.failures, [1]);
        assert_eq!(verify(&mut g, l, A, 1), Ok(()));
    }

    #[test]
    fn malformed_presentations_never_authenticate_even_with_matching_digest() {
        let l = live();
        for marker in [
            "G",
            "A",
            " ",
            "\x0c",
            "\u{a0}",
            "\u{034f}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
        ] {
            let code = format!("{}{marker}", "a".repeat(16 - marker.len()));
            let mut g = Guard::new(l.binding, Policy(POLICY), batch(1, &[hash(&code)])).unwrap();
            assert_eq!(verify(&mut g, l, &code, 0), Err(InvalidCode));
            assert_eq!(g.failures, [0]);
        }
        let mut g = guard(l);
        assert_eq!(verify(&mut g, l, &"a".repeat(4096), 0), Err(InvalidCode));
        assert_eq!(verify(&mut g, l, "-0.0", 0), Err(InvalidCode));
    }

    #[test]
    fn exhausted_generation_or_history_cannot_displace_current_codes() {
        let mut l = live();
        l.binding.generation = Generation(u64::MAX);
        let mut g = guard(l);
        assert_eq!(
            rotate(&mut g, l, batch(0, &[hash(C)]), 0),
            Err(GenerationExhausted)
        );
        assert_eq!(verify(&mut g, l, B, 0), Ok(()));
        let l = live();
        let mut g = guard(l);
        g.issued.resize(MAX_ISSUED, Pin::new(hash(B).into()));
        g.current_start = MAX_ISSUED - 1;
        assert_eq!(rotate(&mut g, l, batch(2, &[hash(C)]), 0), Err(Capacity));
        assert_eq!(verify(&mut g, l, B, 0), Ok(()));
    }

    #[test]
    fn policy_writer_requires_one_unconfined_tenant_security_role() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            canonical,
            SECURITY_PERMISSIONS
                .iter()
                .copied()
                .map(String::from)
                .collect()
        );
        let actor = owner(live());
        let security = BTreeSet::from(["security".to_owned()]);
        let writer = Writer {
            id: actor.user,
            generation: actor.generation,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &canonical,
        };
        assert_eq!(writer.authorize(actor, 7), Ok(()));
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        for bad in [
            Writer {
                id: ActorId::new(12).unwrap(),
                ..writer
            },
            Writer {
                generation: Generation(2),
                ..writer
            },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer { roles: 2, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                global: true,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&mixed),
                ..writer
            },
        ] {
            assert_eq!(bad.authorize(actor, 7), Err(Forbidden));
        }
        for perms in [
            BTreeSet::from(["users.read".to_owned()]),
            BTreeSet::from([WRITE.to_owned(), "users.impersonate".to_owned()]),
            BTreeSet::from([WRITE.to_owned(), "users.create".to_owned()]),
            BTreeSet::from([WRITE.to_owned(), "unknown".to_owned()]),
        ] {
            assert_eq!(
                Writer {
                    permissions: &perms,
                    ..writer
                }
                .authorize(actor, 7),
                Err(Forbidden)
            );
        }
        assert_eq!(
            writer.authorize(
                Actor {
                    domain: None,
                    ..actor
                },
                7
            ),
            Err(Forbidden)
        );
    }
}
