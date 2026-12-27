//! Keep one guard per enrollment binding and one complete registry per tenant.
//! Serialize registration with the authoritative inventory, persist terminal
//! observations even on denial, and invalidate outstanding challenges on state
//! loss. Use trusted Unix seconds. Multiple writers need shared atomic storage.
//!
//! The caller verifies the attestation chain, signature and proof of possession,
//! including the exact binding, nonce and public key. Derive key metadata from
//! that same validated SPKI. Never take expected pins or status from the client.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};

pub const MAX_DEVICES_PER_USER: usize = 64;
pub const MAX_TENANT_DEVICES: usize = 4096;
pub const MAX_TTL_SECS: i64 = 300;
pub const MAX_NONCES_PER_BINDING: usize = 32;

type Pin = CtOutput<Sha256>;

/// Internal decisions only. Return a uniform refusal to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    Forbidden,
    InvalidAttestation,
    WeakKey,
    Expired,
    Replay,
    AtCapacity,
    Unavailable,
    AlreadyRegistered,
    DeviceLimit,
    WipeFenced,
    Retired,
    Revoked,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    device_id: i64,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        device_id: i64,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || device_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            device_id,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
struct Actor {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_devices_per_user: usize,
}

/// Complete active inventory across generations. Refresh under the same
/// tenant lock after removals. Never seed from a filtered or partial page.
pub struct Registry {
    tenant_id: i64,
    devices: Vec<(ActorId, i64)>,
}

impl Registry {
    pub fn new(tenant_id: i64, devices: &[(ActorId, i64)]) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        if devices.len() > MAX_TENANT_DEVICES {
            return Err(Denial::AtCapacity);
        }
        let mut inventory = Vec::new();
        inventory
            .try_reserve(devices.len())
            .map_err(|_| Denial::Unavailable)?;
        inventory.extend_from_slice(devices);
        inventory.sort_unstable_by_key(|&(_, device)| device);
        if inventory.first().is_some_and(|&(_, device)| device <= 0) {
            return Err(Denial::InvalidBinding);
        }
        if inventory
            .chunk_by(|a, b| a.1 == b.1)
            .any(|group| group.len() > 1)
        {
            return Err(Denial::AlreadyRegistered);
        }
        Ok(Self {
            tenant_id,
            devices: inventory,
        })
    }

    fn insert(&mut self, binding: Binding, limit: usize) -> Result<(), Denial> {
        let Binding {
            user_id: user,
            device_id: device,
            ..
        } = binding;
        if self.devices.iter().any(|&(_, id)| id == device) {
            return Err(Denial::AlreadyRegistered);
        }
        if self
            .devices
            .iter()
            .filter(|(owner, _)| *owner == user)
            .count()
            >= limit
        {
            return Err(Denial::DeviceLimit);
        }
        if self.devices.len() >= MAX_TENANT_DEVICES {
            return Err(Denial::AtCapacity);
        }
        self.devices
            .try_reserve(1)
            .map_err(|_| Denial::Unavailable)?;
        self.devices.push((user, device));
        Ok(())
    }
}

/// Immutable issuance record. Use a fresh random nonce for every binding and
/// attempt. Hash the decoded nonce bytes and canonical DER SPKI independently.
pub struct Challenge {
    binding: Binding,
    nonce: Pin,
    spki: Pin,
    issued_at: i64,
    expires_at: i64,
}

impl Challenge {
    pub fn new(
        binding: Binding,
        nonce_sha256: [u8; 32],
        spki_sha256: [u8; 32],
        issued_at: i64,
        ttl_secs: i64,
    ) -> Result<Self, Denial> {
        if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        let expires_at = issued_at
            .checked_add(ttl_secs)
            .ok_or(Denial::InvalidClock)?;
        if issued_at < 0 || expires_at.checked_add(MAX_TTL_SECS).is_none() {
            return Err(Denial::InvalidClock);
        }
        let nonce = Pin::new(nonce_sha256.into());
        let spki = Pin::new(spki_sha256.into());
        let zero = Pin::new([0; 32].into());
        if (nonce == zero) | (spki == zero) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            nonce,
            spki,
            issued_at,
            expires_at,
        })
    }

    fn verify(&self, proof: Attestation) -> Result<(), Denial> {
        // Both expected pins are nonzero. Evaluate both comparisons even
        // when the first fails, and disclose neither mismatch.
        let nonce = Pin::new(proof.nonce_sha256.into());
        let spki = Pin::new(proof.spki_sha256.into());
        if !((nonce == self.nonce) & (spki == self.spki)) {
            return Err(Denial::InvalidAttestation);
        }
        match proof.key {
            Key::EcdsaP256 | Key::EcdsaP384 | Key::EcdsaP521 | Key::Ed25519 => Ok(()),
            Key::Rsa { bits } if bits >= 2048 => Ok(()),
            Key::Rsa { .. } | Key::Unsupported => Err(Denial::WeakKey),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Key {
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Ed25519,
    Rsa { bits: u32 },
    Unsupported,
}

/// Server-computed digests from the same signature-verified statement.
#[derive(Clone, Copy)]
pub struct Attestation {
    pub binding: Binding,
    pub nonce_sha256: [u8; 32],
    pub spki_sha256: [u8; 32],
    pub key: Key,
}

#[derive(Clone, Copy)]
pub struct Registration<'a> {
    pub challenge: &'a Challenge,
    pub proof: Attestation,
}

/// Fresh authoritative evidence. Replay notices refer to the original
/// immutable issuance record, independent of the current presentation.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub wipe_fenced: bool,
    pub retired: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub replayed: Option<&'a Challenge>,
}

struct Spent {
    nonce: Pin,
    until: i64,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    sealed_until: Option<i64>,
    spent: Vec<Spent>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        let mut spent = Vec::new();
        spent
            .try_reserve_exact(MAX_NONCES_PER_BINDING)
            .map_err(|_| Denial::Unavailable)?;
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
            sealed_until: None,
            spent,
        })
    }

    fn spent_entry(&mut self, nonce: &Pin) -> Option<&mut Spent> {
        let mut found = None;
        for entry in &mut self.spent {
            if entry.nonce == *nonce {
                found = Some(entry);
            }
        }
        found
    }

    fn record_replay(&mut self, challenge: &Challenge) {
        let until = challenge.expires_at;
        if until <= self.last_now {
            return;
        }
        if let Some(entry) = self.spent_entry(&challenge.nonce) {
            entry.until = entry.until.max(until);
        } else if self.spent.len() < MAX_NONCES_PER_BINDING {
            self.spent.push(Spent {
                nonce: challenge.nonce.clone(),
                until,
            });
        } else {
            // Never evict live evidence. Cover untracked observations only
            // on this binding, until the latest missing deadline.
            self.sealed_until = Some(self.sealed_until.map_or(until, |end| end.max(until)));
        }
    }

    /// Observe even on denied requests. No actor, policy or clock is required.
    /// Higher-priority evidence can strengthen an existing terminal fence.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if live.wipe_fenced {
            self.terminal = Some(Denial::WipeFenced);
        } else if live.retired && self.terminal != Some(Denial::WipeFenced) {
            self.terminal = Some(Denial::Retired);
        } else if live.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if let Some(challenge) = live.replayed {
            if challenge.binding != self.binding {
                return Err(Denial::InvalidBinding);
            }
            self.record_replay(challenge);
            return Err(Denial::Replay);
        }
        if live.quarantined {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Success consumes the nonce and reserves the device slot together.
    pub fn register(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        policy: Policy,
        registry: &mut Registry,
        registration: Registration<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.register_for(user.into(), live, policy, registry, registration, now)
    }

    fn register_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        policy: Policy,
        registry: &mut Registry,
        registration: Registration<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        actor.require_direct_user(self.binding)?;
        let Registration { challenge, proof } = registration;
        if registry.tenant_id != self.binding.tenant_id
            || challenge.binding != self.binding
            || proof.binding != self.binding
        {
            return Err(Denial::InvalidBinding);
        }
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_DEVICES_PER_USER).contains(&policy.max_devices_per_user)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0
            || now < self.last_now
            || now.checked_add(MAX_TTL_SECS).is_none()
            || now < challenge.issued_at
        {
            return Err(Denial::InvalidClock);
        }
        challenge.verify(proof)?;

        // Commit the rollback fence before reclaiming any replay evidence,
        // including when this challenge itself has just expired.
        self.last_now = now;
        self.spent.retain(|entry| entry.until > now);
        if self.sealed_until.is_some_and(|end| end <= now) {
            self.sealed_until = None;
        }
        if now >= challenge.expires_at {
            return Err(Denial::Expired);
        }
        if self.spent_entry(&challenge.nonce).is_some() {
            return Err(Denial::Replay);
        }
        if self.sealed_until.is_some() || self.spent.len() >= MAX_NONCES_PER_BINDING {
            return Err(Denial::AtCapacity);
        }
        registry.insert(self.binding, policy.max_devices_per_user)?;
        self.spent.push(Spent {
            nonce: challenge.nonce.clone(),
            until: challenge.expires_at,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_devices_per_user: 2,
    };

    fn owner(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(7, owner(1), 9, Generation(3)).unwrap()
    }

    fn actor(b: Binding) -> Actor {
        Actor {
            tenant_id: Some(b.tenant_id),
            user_id: b.user_id,
            generation: b.generation,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live(binding: Binding) -> Live<'static> {
        Live {
            binding,
            wipe_fenced: false,
            retired: false,
            revoked: false,
            quarantined: false,
            replayed: None,
        }
    }

    fn challenge(b: Binding, nonce: u8, ttl: i64) -> Challenge {
        Challenge::new(b, [nonce; 32], [42; 32], 10, ttl).unwrap()
    }

    fn registration(c: &Challenge) -> Registration<'_> {
        Registration {
            challenge: c,
            proof: Attestation {
                binding: c.binding,
                nonce_sha256: c.nonce.clone().into_bytes().into(),
                spki_sha256: [42; 32],
                key: Key::Ed25519,
            },
        }
    }

    fn register(g: &mut Guard, r: &mut Registry, c: &Challenge, now: i64) -> Result<(), Denial> {
        g.register_for(
            actor(c.binding),
            live(c.binding),
            POLICY,
            r,
            registration(c),
            now,
        )
    }

    #[test]
    fn rejects_invalid_bindings_pins_and_deadlines() {
        for (tenant, device, generation) in
            [(0, 1, 1), (-1, 1, 1), (7, 0, 1), (7, -1, 1), (7, 1, 0)]
        {
            assert_eq!(
                Binding::new(tenant, owner(1), device, Generation(generation)).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let new = |nonce, spki, issued, ttl| {
            Challenge::new(binding(), [nonce; 32], [spki; 32], issued, ttl).err()
        };
        assert_eq!(new(0, 2, 0, 1), Some(Denial::InvalidBinding));
        assert_eq!(new(1, 0, 0, 1), Some(Denial::InvalidBinding));
        assert_eq!(new(1, 2, -1, 1), Some(Denial::InvalidClock));
        assert_eq!(new(1, 2, i64::MAX, 1), Some(Denial::InvalidClock));
        assert_eq!(new(1, 2, 0, MAX_TTL_SECS), None);
        for ttl in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(new(1, 2, 0, ttl), Some(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn only_the_current_direct_owner_can_consume() {
        let b = binding();
        let a = actor(b);
        let mut g = Guard::new(b).unwrap();
        let mut r = Registry::new(7, &[]).unwrap();
        let c = challenge(b, 1, 10);
        for invalid in [
            Actor {
                tenant_id: None,
                ..a
            },
            Actor {
                tenant_id: Some(8),
                ..a
            },
            Actor {
                user_id: owner(2),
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
            Actor { guest: true, ..a },
            Actor {
                impersonated: true,
                ..a
            },
            Actor { agent: true, ..a },
        ] {
            assert_eq!(
                g.register_for(invalid, live(b), POLICY, &mut r, registration(&c), 15),
                Err(Denial::Forbidden)
            );
        }
        assert!(g.spent.is_empty() && r.devices.is_empty());
        assert_eq!(g.last_now, 0);
        assert_eq!(register(&mut g, &mut r, &c, 10), Ok(()));
        assert_eq!(register(&mut g, &mut r, &c, 11), Err(Denial::Replay));
    }

    #[test]
    fn signed_tuple_and_issuance_record_must_each_match_the_guard() {
        let b = binding();
        let mut g = Guard::new(b).unwrap();
        let mut r = Registry::new(7, &[]).unwrap();
        let c = challenge(b, 1, 10);
        for other in [
            Binding { tenant_id: 8, ..b },
            Binding {
                user_id: owner(2),
                ..b
            },
            Binding { device_id: 10, ..b },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let foreign = challenge(other, 1, 10);
            let mut request = registration(&c);
            request.proof.binding = other;
            for bad in [
                request,
                Registration {
                    challenge: &foreign,
                    ..registration(&c)
                },
            ] {
                assert_eq!(
                    g.register_for(actor(b), live(b), POLICY, &mut r, bad, 10),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(
                g.observe(Live {
                    wipe_fenced: true,
                    ..live(other)
                }),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                g.observe(Live {
                    replayed: Some(&foreign),
                    ..live(b)
                }),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            register(&mut g, &mut Registry::new(8, &[]).unwrap(), &c, 10),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(register(&mut g, &mut r, &c, 10), Ok(()));
    }

    #[test]
    fn mismatched_pins_and_weak_keys_never_reserve_a_slot_or_spend_a_nonce() {
        let b = binding();
        let c = challenge(b, 1, 10);
        let mut g = Guard::new(b).unwrap();
        let mut r = Registry::new(7, &[]).unwrap();
        let mut attempt = |proof| {
            g.register_for(
                actor(b),
                live(b),
                POLICY,
                &mut r,
                Registration {
                    challenge: &c,
                    proof,
                },
                10,
            )
        };
        let good = registration(&c).proof;
        for (nonce, spki) in [(0, 42), (2, 42), (1, 0), (1, 43)] {
            assert_eq!(
                attempt(Attestation {
                    nonce_sha256: [nonce; 32],
                    spki_sha256: [spki; 32],
                    ..good
                }),
                Err(Denial::InvalidAttestation)
            );
        }
        for key in [
            Key::Unsupported,
            Key::Rsa { bits: 0 },
            Key::Rsa { bits: 2047 },
        ] {
            assert_eq!(attempt(Attestation { key, ..good }), Err(Denial::WeakKey));
        }
        for key in [
            Key::EcdsaP256,
            Key::EcdsaP384,
            Key::EcdsaP521,
            Key::Ed25519,
            Key::Rsa { bits: 2048 },
            Key::Rsa { bits: 4096 },
        ] {
            assert_eq!(c.verify(Attestation { key, ..good }), Ok(()));
        }
        assert_eq!(attempt(good), Ok(()));
    }

    #[test]
    fn fences_upgrade_before_auth_clock_and_policy_without_latching_quarantine() {
        let b = binding();
        let c = challenge(b, 1, 10);
        let mut g = Guard::new(b).unwrap();
        let mut r = Registry::new(7, &[]).unwrap();
        let quarantined = Live {
            quarantined: true,
            ..live(b)
        };
        assert_eq!(g.observe(quarantined), Err(Denial::Forbidden));
        assert_eq!(g.observe(live(b)), Ok(()));
        let revoked = Live {
            revoked: true,
            ..quarantined
        };
        let retired = Live {
            retired: true,
            ..revoked
        };
        let wiped = Live {
            wipe_fenced: true,
            ..retired
        };
        for (evidence, reason) in [
            (revoked, Denial::Revoked),
            (retired, Denial::Retired),
            (wiped, Denial::WipeFenced),
        ] {
            let guest = Actor {
                guest: true,
                ..actor(b)
            };
            let bad = Policy {
                max_devices_per_user: 0,
                ..POLICY
            };
            assert_eq!(
                g.register_for(guest, evidence, bad, &mut r, registration(&c), -1),
                Err(reason)
            );
            assert_eq!(register(&mut g, &mut r, &c, i64::MAX), Err(reason));
            assert_eq!(g.observe(quarantined), Err(reason));
            assert_eq!(
                g.observe(live(Binding { device_id: 8, ..b })),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(g.observe(revoked), Err(Denial::WipeFenced));
        assert_eq!(g.last_now, 0);
        assert!(r.devices.is_empty());
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_time_or_restore_expired_challenges() {
        let b = binding();
        let mut g = Guard::new(b).unwrap();
        let mut r = Registry::new(7, &[]).unwrap();
        let c = challenge(b, 1, 10);
        for max in [0, MAX_DEVICES_PER_USER + 1, usize::MAX] {
            let policy = Policy {
                max_devices_per_user: max,
                ..POLICY
            };
            assert_eq!(
                g.register_for(actor(b), live(b), policy, &mut r, registration(&c), 100),
                Err(Denial::InvalidPolicy)
            );
        }
        let foreign = Policy {
            tenant_id: 8,
            ..POLICY
        };
        assert_eq!(
            g.register_for(actor(b), live(b), foreign, &mut r, registration(&c), 100),
            Err(Denial::InvalidPolicy)
        );
        for now in [-1, 9, i64::MAX] {
            assert_eq!(register(&mut g, &mut r, &c, now), Err(Denial::InvalidClock));
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(register(&mut g, &mut r, &c, 20), Err(Denial::Expired));
        assert_eq!(register(&mut g, &mut r, &c, 19), Err(Denial::InvalidClock));
        assert_eq!(register(&mut g, &mut r, &challenge(b, 2, 11), 20), Ok(()));
    }

    #[test]
    fn inventory_counts_all_generations_per_user_and_rejects_duplicates() {
        let b = binding();
        let mut r = Registry::new(7, &[(owner(1), 1), (owner(2), 2)]).unwrap();
        let mut g = Guard::new(b).unwrap();
        assert_eq!(register(&mut g, &mut r, &challenge(b, 1, 10), 10), Ok(()));
        assert_eq!(
            register(&mut g, &mut r, &challenge(b, 2, 10), 10),
            Err(Denial::AlreadyRegistered)
        );
        let next = Binding {
            device_id: 10,
            generation: Generation(4),
            ..b
        };
        let mut g = Guard::new(next).unwrap();
        assert_eq!(
            register(&mut g, &mut r, &challenge(next, 3, 10), 10),
            Err(Denial::DeviceLimit)
        );
        assert!(g.spent.is_empty());
        let other = Binding {
            user_id: owner(2),
            device_id: 11,
            ..b
        };
        assert_eq!(
            register(
                &mut Guard::new(other).unwrap(),
                &mut r,
                &challenge(other, 4, 10),
                10
            ),
            Ok(())
        );
        assert_eq!(r.devices.len(), 4);
        assert_eq!(
            Registry::new(7, &[(owner(1), 0)]).err(),
            Some(Denial::InvalidBinding)
        );
        assert_eq!(
            Registry::new(7, &[(owner(1), 1), (owner(2), 1)]).err(),
            Some(Denial::AlreadyRegistered)
        );
    }

    #[test]
    fn tenant_bound_is_independent_of_the_user_limit() {
        let mut devices: Vec<_> = (1..=MAX_TENANT_DEVICES)
            .map(|i| {
                let id = i64::try_from(i).unwrap();
                (owner(id), id)
            })
            .collect();
        let b = Binding {
            device_id: i64::MAX,
            ..binding()
        };
        let mut g = Guard::new(b).unwrap();
        let mut full = Registry::new(7, &devices).unwrap();
        assert_eq!(
            register(&mut g, &mut full, &challenge(b, 1, 10), 10),
            Err(Denial::AtCapacity)
        );
        assert!(g.spent.is_empty());
        devices.push((owner(1), i64::MAX));
        assert_eq!(Registry::new(7, &devices).err(), Some(Denial::AtCapacity));
    }

    #[test]
    fn replay_evidence_survives_bad_actor_and_clock_but_only_burns_one_nonce() {
        let b = binding();
        let mut g = Guard::new(b).unwrap();
        let mut r = Registry::new(7, &[]).unwrap();
        let spent = challenge(b, 1, 10);
        let evidence = Live {
            replayed: Some(&spent),
            ..live(b)
        };
        let guest = Actor {
            guest: true,
            ..actor(b)
        };
        assert_eq!(
            g.register_for(
                guest,
                evidence,
                POLICY,
                &mut r,
                registration(&spent),
                i64::MAX
            ),
            Err(Denial::Replay)
        );
        assert_eq!(g.last_now, 0);
        assert_eq!(register(&mut g, &mut r, &spent, 10), Err(Denial::Replay));
        assert_eq!(register(&mut g, &mut r, &challenge(b, 2, 10), 10), Ok(()));
    }

    #[test]
    fn overflow_seal_is_local_expires_and_does_not_evict_live_evidence() {
        let b = binding();
        let mut g = Guard::new(b).unwrap();
        let mut r = Registry::new(7, &[]).unwrap();
        for i in 1..=MAX_NONCES_PER_BINDING {
            let c = challenge(b, u8::try_from(i).unwrap(), 5);
            assert_eq!(
                g.observe(Live {
                    replayed: Some(&c),
                    ..live(b)
                }),
                Err(Denial::Replay)
            );
        }
        let fresh = challenge(b, 100, 30);
        assert_eq!(
            register(&mut g, &mut r, &fresh, 10),
            Err(Denial::AtCapacity)
        );
        assert_eq!(g.sealed_until, None);
        for (nonce, ttl) in [(1, 25), (80, 7), (81, 10), (82, 6)] {
            let c = challenge(b, nonce, ttl);
            assert_eq!(
                g.observe(Live {
                    replayed: Some(&c),
                    ..live(b)
                }),
                Err(Denial::Replay)
            );
        }
        assert_eq!(g.sealed_until, Some(20));
        let other = Binding { device_id: 8, ..b };
        assert_eq!(
            register(
                &mut Guard::new(other).unwrap(),
                &mut r,
                &challenge(other, 100, 30),
                11
            ),
            Ok(())
        );
        assert_eq!(
            register(&mut g, &mut r, &fresh, 19),
            Err(Denial::AtCapacity)
        );
        assert_eq!(g.spent.len(), 1);
        assert_eq!(
            register(&mut g, &mut r, &challenge(b, 1, 25), 20),
            Err(Denial::Replay)
        );
        assert_eq!(g.sealed_until, None);
        assert_eq!(
            register(&mut g, &mut r, &fresh, 19),
            Err(Denial::InvalidClock)
        );
        assert_eq!(register(&mut g, &mut r, &fresh, 20), Ok(()));
    }
}
