//! Serialize enrollment under the identity fence through one guard per tenant.
//! Supply fresh CSPRNG-generated seeds, immutable enrollment records and the
//! session's verified step-up for this operation. Never accept these from the
//! request. Only the confirmation code is user input.
//!
//! Keep the latest enrollment per user, including terminal records. Issue IDs
//! in increasing order within a generation. Persist terminal observations even
//! on denial. On state loss invalidate outstanding enrollments before use.
//! The durable reducer still owns cross-process claims and factor activation.
#![forbid(unsafe_code)]

use ring::hmac;
use setjoin_authz::step_up_amr_floor_guard::{
    Binding as Operation, Proof, Sensitivity, SessionStatus, StepUpAmrFloorGuard, MAX_AGE_SECS,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

pub const MAX_USERS_PER_TENANT: usize = 4096;
pub const MAX_TTL_SECS: i64 = 900;
const MAX_FAILURES: u8 = 5;
const PERIOD_SECS: u16 = 30;

/// Uniform refusal. Never log the proof, binding, seed or presentation.
#[derive(Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
    enroll_id: i64,
    seed_digest: CtOutput<Sha256>,
}

impl Binding {
    /// The digest is SHA-256 of the decoded seed from the server record.
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        generation: Generation,
        enroll_id: i64,
        seed_digest: [u8; 32],
    ) -> Result<Self, Denied> {
        if tenant_id <= 0 || generation == Generation(0) || enroll_id <= 0 {
            return Err(Denied);
        }
        let first = *seed_digest.first().ok_or(Denied)?;
        let seed_digest = CtOutput::new(seed_digest.into());
        // This rejects every uniform placeholder, including all zeroes.
        if seed_digest == CtOutput::new([first; 32].into()) {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
            enroll_id,
            seed_digest,
        })
    }

    /// Canonical operation for the step-up issuer. Both phases of this one
    /// enrollment share the operation. All fields have fixed widths.
    pub fn operation_digest(&self, profile: Profile) -> [u8; 32] {
        let algorithm = match profile.algorithm {
            Algorithm::Sha1 => 1,
            Algorithm::Sha256 => 2,
            Algorithm::Sha512 => 3,
        };
        Sha256::new()
            .chain_update(b"setjoin/identity/totp-enrollment/v1\0")
            .chain_update(self.tenant_id.to_be_bytes())
            .chain_update(self.user_id.get().to_be_bytes())
            .chain_update(self.generation.0.to_be_bytes())
            .chain_update(self.enroll_id.to_be_bytes())
            .chain_update(self.seed_digest.clone().into_bytes())
            .chain_update([algorithm, profile.digits])
            .chain_update(profile.period_secs.to_be_bytes())
            .finalize()
            .into()
    }

    fn check_seed(&self, seed: &[u8]) -> Result<(), Denied> {
        // Check decoded length, never an encoded length or a claimed bit count.
        if !(20..=64).contains(&seed.len()) {
            return Err(Denied);
        }
        let first = *seed.first().ok_or(Denied)?;
        let variation = seed.iter().fold(0u8, |acc, byte| acc | (byte ^ first));
        if bool::from(variation.ct_eq(&0))
            | (CtOutput::new(Sha256::digest(seed)) != self.seed_digest)
        {
            return Err(Denied);
        }
        Ok(())
    }
}

/// Ordered from the legacy compatibility floor to the strongest profile.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Profile {
    pub algorithm: Algorithm,
    pub digits: u8,
    pub period_secs: u16,
}

impl Profile {
    fn validate(self, floor: Algorithm) -> Result<(), Denied> {
        if self.algorithm < floor
            || !matches!(self.digits, 6 | 8)
            || self.period_secs != PERIOD_SECS
        {
            return Err(Denied);
        }
        Ok(())
    }

    /// Strict current step for enrollment. Compare the exact ASCII width,
    /// including leading zeros, without parsing or allocating a code string.
    fn matches(self, seed: &[u8], code: &[u8], now: i64) -> Result<bool, Denied> {
        let width = usize::from(self.digits);
        if code.len() != width {
            return Ok(false);
        }
        let algorithm = match self.algorithm {
            Algorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Algorithm::Sha256 => hmac::HMAC_SHA256,
            Algorithm::Sha512 => hmac::HMAC_SHA512,
        };
        let step = u64::try_from(now).map_err(|_| Denied)? / u64::from(PERIOD_SECS);
        let tag = hmac::sign(&hmac::Key::new(algorithm, seed), &step.to_be_bytes());
        let mac = tag.as_ref();
        let offset = usize::from(mac.last().ok_or(Denied)? & 0x0f);
        let bytes = mac
            .get(offset..)
            .and_then(|s| s.first_chunk::<4>())
            .ok_or(Denied)?;
        let mut value = u32::from_be_bytes(*bytes) & 0x7fff_ffff;
        let mut buffer = [0u8; 8];
        let expected = buffer.get_mut(..width).ok_or(Denied)?;
        for digit in expected.iter_mut().rev() {
            let remainder = u8::try_from(value % 10).map_err(|_| Denied)?;
            *digit = b'0'.checked_add(remainder).ok_or(Denied)?;
            value /= 10;
        }
        Ok(bool::from(code.ct_eq(expected)))
    }
}

/// Fixed for this tenant. All deadlines are exclusive, in Unix seconds.
#[derive(Clone, Copy)]
pub struct Policy {
    pub capacity: usize,
    pub ttl_secs: i64,
    pub max_step_up_secs: i64,
    pub min_algorithm: Algorithm,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    Pending,
    Confirmed,
    Superseded,
    Expired,
    Revoked,
}

/// Independent authoritative evidence. Report suspension as Revoked.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub enabled: bool,
    pub profile: Profile,
}

/// Use the existing session guard and the live operation binding from the
/// issuer's ceremony record. See [Binding::operation_digest].
pub struct StepUp<'a> {
    pub guard: &'a mut StepUpAmrFloorGuard,
    pub operation: &'a Operation,
    pub status: SessionStatus,
    pub proof: Proof<'a>,
}

impl StepUp<'_> {
    fn require_direct_user(
        self,
        binding: &Binding,
        profile: Profile,
        max_age: i64,
        now: i64,
    ) -> Result<(), Denied> {
        let user = self.proof.user;
        if user.domain_id() != Some(binding.tenant_id)
            || user.user() != binding.user_id
            || user.generation() != binding.generation
            || user.generation() == Generation(0)
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || !bool::from(
                self.proof
                    .operation_digest
                    .ct_eq(&binding.operation_digest(profile)),
            )
        {
            return Err(Denied);
        }
        // The shared guard checks the signed auth_time, issuance chronology,
        // AAL, verified factor, AMR and the exact session and operation.
        self.guard
            .check(
                self.operation,
                self.status,
                self.proof,
                Sensitivity::Sensitive,
                max_age,
                now,
            )
            .map_err(|_| Denied)
    }
}

struct Slot {
    binding: Binding,
    profile: Profile,
    expires_at: i64,
    last_now: i64,
    failures: u8,
    status: Status,
}

pub struct TotpSeedProvisionGuard {
    tenant_id: i64,
    policy: Policy,
    slots: HashMap<ActorId, Slot>,
    last_now: i64,
}

impl TotpSeedProvisionGuard {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !(1..=MAX_USERS_PER_TENANT).contains(&policy.capacity)
            || !(1..=MAX_TTL_SECS).contains(&policy.ttl_secs)
            || !(1..=MAX_AGE_SECS).contains(&policy.max_step_up_secs)
        {
            return Err(Denied);
        }
        let mut slots = HashMap::new();
        slots.try_reserve(policy.capacity).map_err(|_| Denied)?;
        Ok(Self {
            tenant_id,
            policy,
            slots,
            last_now: 0,
        })
    }

    fn tombstone_expiry(&self) -> i64 {
        if self.last_now > 0 {
            self.last_now.saturating_add(self.policy.ttl_secs)
        } else {
            i64::MAX
        }
    }

    /// Observe independently of a request. Only an exact binding can close a
    /// slot. The first terminal state wins, even when this returns a denial.
    /// For Pending, return whether the exact slot already exists. Neither
    /// result grants access or creates state.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<bool, Denied> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denied);
        }
        if let Some(slot) = self.slots.get_mut(&binding.user_id) {
            if slot.binding == *binding {
                if slot.status != Status::Pending {
                    return Err(Denied);
                }
                if status != Status::Pending {
                    slot.status = status;
                    return Err(Denied);
                }
                return Ok(true);
            }
            if status == Status::Pending {
                return Ok(false);
            }
            // Never overwrite an active Pending slot with a foreign binding;
            // only advance a closed slot's high-water mark when newer.
            if slot.status != Status::Pending
                && (binding.generation, binding.enroll_id)
                    > (slot.binding.generation, slot.binding.enroll_id)
            {
                let expiry = self.tombstone_expiry();
                if let Some(slot) = self.slots.get_mut(&binding.user_id) {
                    slot.binding = binding.clone();
                    slot.status = status;
                    slot.expires_at = expiry;
                }
            }
            return Err(Denied);
        }
        if status == Status::Pending {
            return Ok(false);
        }
        // Record unseen terminal tombstone so a stale Pending provision fails.
        if self.slots.len() >= self.policy.capacity {
            let floor = self.last_now;
            self.slots.retain(|_, s| floor < s.expires_at);
        }
        if self.slots.len() < self.policy.capacity {
            let expiry = self.tombstone_expiry();
            self.slots.insert(
                binding.user_id,
                Slot {
                    binding: binding.clone(),
                    profile: Profile {
                        algorithm: self.policy.min_algorithm,
                        digits: 6,
                        period_secs: 30,
                    },
                    expires_at: expiry,
                    last_now: 0,
                    failures: 0,
                    status,
                },
            );
        }
        Err(Denied)
    }

    /// Admit a fresh server-generated seed before releasing provisioning data.
    /// Repeated issuance never extends the deadline or resets the failure count.
    pub fn provision(
        &mut self,
        step_up: StepUp<'_>,
        live: Live<'_>,
        seed: &[u8],
        now: i64,
    ) -> Result<(), Denied> {
        self.apply(live, seed, None, now, |binding, age| {
            step_up.require_direct_user(binding, live.profile, age, now)
        })
    }

    /// Re-read the staged seed under the owner lock. A successful claim stays
    /// spent even if durable activation later has an uncertain outcome.
    pub fn confirm(
        &mut self,
        step_up: StepUp<'_>,
        live: Live<'_>,
        seed: &[u8],
        code: &[u8],
        now: i64,
    ) -> Result<(), Denied> {
        self.apply(live, seed, Some(code), now, |binding, age| {
            step_up.require_direct_user(binding, live.profile, age, now)
        })
    }

    fn apply(
        &mut self,
        live: Live<'_>,
        seed: &[u8],
        code: Option<&[u8]>,
        now: i64,
        authorize: impl FnOnce(&Binding, i64) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        let binding = live.binding;
        let existing = self.observe(binding, live.status)?;
        if now < 0 {
            return Err(Denied);
        }
        let deadline = now.checked_add(self.policy.ttl_secs).ok_or(Denied)?;
        now.checked_add(self.policy.max_step_up_secs)
            .ok_or(Denied)?;
        let confirm_code = if existing {
            let slot = self.slots.get_mut(&binding.user_id).ok_or(Denied)?;
            if now < slot.last_now {
                return Err(Denied);
            }
            if now >= slot.expires_at {
                slot.status = Status::Expired;
                return Err(Denied);
            }
            if live.profile != slot.profile {
                return Err(Denied);
            }
            Some(code.ok_or(Denied)?)
        } else if code.is_some() {
            return Err(Denied);
        } else {
            None
        };
        if !live.enabled {
            return Err(Denied);
        }
        live.profile.validate(self.policy.min_algorithm)?;
        binding.check_seed(seed)?;
        if !existing {
            if let Some(old) = self.slots.get(&binding.user_id) {
                // This per-user high-water mark permanently supersedes every
                // older enrollment, without retaining an unbounded list of IDs.
                if (binding.generation, binding.enroll_id)
                    <= (old.binding.generation, old.binding.enroll_id)
                    || binding.seed_digest == old.binding.seed_digest
                    || now < old.last_now
                {
                    return Err(Denied);
                }
            } else if self.slots.values().filter(|s| now < s.expires_at).count()
                >= self.policy.capacity
            {
                // Read-only pre-authz capacity check; do not evict before authorize().
                return Err(Denied);
            }
        }
        authorize(binding, self.policy.max_step_up_secs)?;
        // Anchor any startup tombstones once an authorized clock arrives.
        let anchored = now.saturating_add(self.policy.ttl_secs);
        for slot in self.slots.values_mut() {
            if slot.expires_at == i64::MAX {
                slot.expires_at = anchored;
            }
        }
        self.last_now = self.last_now.max(now);

        if let Some(code) = confirm_code {
            let slot = self.slots.get_mut(&binding.user_id).ok_or(Denied)?;
            if slot.profile.matches(seed, code, now)? {
                slot.last_now = now;
                slot.status = Status::Confirmed;
                return Ok(());
            }
            slot.failures = slot.failures.checked_add(1).ok_or(Denied)?;
            slot.last_now = now;
            if slot.failures >= MAX_FAILURES {
                slot.status = Status::Revoked;
            }
            return Err(Denied);
        }

        if !existing
            && !self.slots.contains_key(&binding.user_id)
            && self.slots.len() >= self.policy.capacity
        {
            // Reclaim expired slots (closed or abandoned Pending) after authorize().
            self.slots.retain(|_, s| now < s.expires_at);
            if self.slots.len() >= self.policy.capacity {
                return Err(Denied);
            }
        }
        self.slots.insert(
            binding.user_id,
            Slot {
                binding: binding.clone(),
                profile: live.profile,
                expires_at: deadline,
                last_now: now,
                failures: 0,
                status: Status::Pending,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B, raw keys and exact current-step presentations.
    const SHA1: &[u8] = b"12345678901234567890";
    const SHA256: &[u8] = b"12345678901234567890123456789012";
    const SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";
    const POLICY: Policy = Policy {
        capacity: 2,
        ttl_secs: 60,
        max_step_up_secs: 30,
        min_algorithm: Algorithm::Sha1,
    };
    const PROFILE: Profile = Profile {
        algorithm: Algorithm::Sha1,
        digits: 8,
        period_secs: 30,
    };

    fn binding(user: i64, id: i64, seed: &[u8]) -> Binding {
        Binding::new(
            1,
            ActorId::new(user).unwrap(),
            Generation(3),
            id,
            Sha256::digest(seed).into(),
        )
        .unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Pending,
            enabled: true,
            profile: PROFILE,
        }
    }

    fn guard() -> TotpSeedProvisionGuard {
        TotpSeedProvisionGuard::new(1, POLICY).unwrap()
    }

    // Only the private state machine accepts a test authorizer. Both public
    // paths require the sealed step-up proof checked by setjoin-authz.
    fn admitted(binding: &Binding, age: i64) -> Result<(), Denied> {
        if binding.tenant_id != 1 || age != POLICY.max_step_up_secs {
            return Err(Denied);
        }
        Ok(())
    }

    fn staged(b: &Binding) -> TotpSeedProvisionGuard {
        let mut g = guard();
        g.apply(live(b), SHA1, None, 30, admitted).unwrap();
        g
    }

    #[test]
    fn rfc_vectors_confirm_once_with_exact_profile_and_width() {
        for (algorithm, seed, digits, now, code) in [
            (Algorithm::Sha1, SHA1, 6, 59, b"287082".as_slice()),
            (Algorithm::Sha1, SHA1, 8, 1_111_111_109, b"07081804"),
            (Algorithm::Sha256, SHA256, 8, 59, b"46119246"),
            (Algorithm::Sha512, SHA512, 8, 59, b"90693936"),
        ] {
            let mut g = guard();
            let b = binding(2, 4, seed);
            let record = Live {
                profile: Profile {
                    algorithm,
                    digits,
                    ..PROFILE
                },
                ..live(&b)
            };
            assert_eq!(
                g.apply(record, seed, Some(code), now, admitted),
                Err(Denied)
            );
            assert_eq!(g.apply(record, seed, None, now, admitted), Ok(()));
            assert_eq!(g.apply(record, seed, Some(code), now, admitted), Ok(()));
            assert_eq!(
                g.apply(record, seed, Some(code), now, admitted),
                Err(Denied)
            );
            assert_eq!(g.apply(record, seed, None, now, admitted), Err(Denied));
            assert_eq!(g.observe(&b, Status::Revoked), Err(Denied));
            assert!(g.slots.get(&b.user_id).unwrap().status == Status::Confirmed);
        }
    }

    #[test]
    fn identifiers_digest_and_decoded_seed_are_checked_independently() {
        let user = ActorId::new(2).unwrap();
        let digest = Sha256::digest(SHA1).into();
        for (tenant, generation, id) in [(0, 3, 4), (-1, 3, 4), (1, 0, 4), (1, 3, 0), (1, 3, -1)] {
            assert!(Binding::new(tenant, user, Generation(generation), id, digest).is_err());
        }
        for repeated in [0, 1, 0x55, 0xff] {
            assert!(Binding::new(1, user, Generation(3), 4, [repeated; 32]).is_err());
        }
        let mut g = guard();
        for seed in [
            b"1234567890123456789".as_slice(),
            &[],
            &[0; 20],
            &[7; 64],
            &[1; 65],
        ] {
            let b = binding(2, 4, seed);
            assert_eq!(g.apply(live(&b), seed, None, 1, admitted), Err(Denied));
        }
        let b = binding(2, 4, SHA1);
        assert_eq!(g.apply(live(&b), SHA256, None, 1, admitted), Err(Denied));
        assert!(g.slots.is_empty());
    }

    #[test]
    fn policy_bounds_and_algorithm_floors_never_fall_back() {
        assert!(TotpSeedProvisionGuard::new(0, POLICY).is_err());
        for policy in [
            Policy {
                capacity: 0,
                ..POLICY
            },
            Policy {
                capacity: MAX_USERS_PER_TENANT + 1,
                ..POLICY
            },
            Policy {
                ttl_secs: 0,
                ..POLICY
            },
            Policy {
                ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            },
            Policy {
                max_step_up_secs: 0,
                ..POLICY
            },
            Policy {
                max_step_up_secs: MAX_AGE_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(TotpSeedProvisionGuard::new(1, policy).is_err());
        }
        let b = binding(2, 4, SHA1);
        for profile in [
            Profile {
                digits: 5,
                ..PROFILE
            },
            Profile {
                digits: 7,
                ..PROFILE
            },
            Profile {
                digits: 9,
                ..PROFILE
            },
            Profile {
                period_secs: 0,
                ..PROFILE
            },
            Profile {
                period_secs: 60,
                ..PROFILE
            },
        ] {
            let record = Live {
                profile,
                ..live(&b)
            };
            assert_eq!(guard().apply(record, SHA1, None, 0, admitted), Err(Denied));
        }
        use Algorithm::{Sha1, Sha256, Sha512};
        for (min_algorithm, accepted) in [
            (Sha1, [true, true, true]),
            (Sha256, [false, true, true]),
            (Sha512, [false, false, true]),
        ] {
            for (algorithm, ok) in [Sha1, Sha256, Sha512].into_iter().zip(accepted) {
                let policy = Policy {
                    min_algorithm,
                    ..POLICY
                };
                let mut g = TotpSeedProvisionGuard::new(1, policy).unwrap();
                let record = Live {
                    profile: Profile {
                        algorithm,
                        ..PROFILE
                    },
                    ..live(&b)
                };
                assert_eq!(g.apply(record, SHA1, None, 0, admitted).is_ok(), ok);
            }
        }
    }

    #[test]
    fn every_terminal_notice_wins_before_any_other_gate_and_cannot_change() {
        let b = binding(2, 4, SHA1);
        for status in [
            Status::Confirmed,
            Status::Superseded,
            Status::Expired,
            Status::Revoked,
        ] {
            for code in [None, Some(b"94287082".as_slice())] {
                for now in [-1, 29, 59, i64::MAX] {
                    let mut g = staged(&b);
                    let terminal = Live {
                        status,
                        enabled: false,
                        profile: Profile {
                            digits: 0,
                            ..PROFILE
                        },
                        ..live(&b)
                    };
                    assert_eq!(
                        g.apply(terminal, &[], code, now, |_, _| panic!()),
                        Err(Denied)
                    );
                    assert_eq!(g.observe(&b, Status::Revoked), Err(Denied));
                    assert_eq!(g.observe(&b, Status::Confirmed), Err(Denied));
                    assert_eq!(
                        g.apply(live(&b), SHA1, Some(b"94287082"), 59, |_, _| panic!()),
                        Err(Denied)
                    );
                    assert!(g.slots.get(&b.user_id).unwrap().status == status);
                }
            }
        }
    }

    #[test]
    fn foreign_or_substituted_evidence_never_closes_the_real_slot() {
        let b = binding(2, 4, SHA1);
        let mut g = staged(&b);
        let operation = b.operation_digest(PROFILE);
        for foreign in [
            Binding {
                tenant_id: 9,
                ..b.clone()
            },
            Binding {
                generation: Generation(4),
                ..b.clone()
            },
            binding(8, 4, SHA1),
            binding(2, 5, SHA1),
            binding(2, 4, SHA256),
        ] {
            assert!(foreign.operation_digest(PROFILE) != operation);
            assert_eq!(g.observe(&foreign, Status::Revoked), Err(Denied));
            assert_eq!(
                g.apply(live(&foreign), SHA1, Some(b"94287082"), 59, admitted),
                Err(Denied)
            );
        }
        for profile in [
            Profile {
                digits: 6,
                ..PROFILE
            },
            Profile {
                algorithm: Algorithm::Sha256,
                ..PROFILE
            },
        ] {
            assert!(b.operation_digest(profile) != operation);
            let record = Live {
                profile,
                ..live(&b)
            };
            assert_eq!(
                g.apply(record, SHA1, Some(b"287082"), 59, admitted),
                Err(Denied)
            );
        }
        assert_eq!(
            g.apply(live(&b), SHA256, Some(b"94287082"), 59, admitted),
            Err(Denied)
        );
        assert_eq!(
            g.apply(live(&b), SHA1, Some(b"94287082"), 59, admitted),
            Ok(())
        );
    }

    #[test]
    fn step_up_is_required_on_both_paths_and_denials_do_not_spend() {
        let b = binding(2, 4, SHA1);
        let mut g = guard();
        let denied = |target: &Binding, age| {
            assert!(target == &b);
            assert_eq!(age, POLICY.max_step_up_secs);
            Err(Denied)
        };
        let disabled = Live {
            enabled: false,
            ..live(&b)
        };
        assert_eq!(g.apply(live(&b), SHA1, None, 30, denied), Err(Denied));
        assert_eq!(g.apply(disabled, SHA1, None, 30, admitted), Err(Denied));
        assert!(g.slots.is_empty());
        g.apply(live(&b), SHA1, None, 30, admitted).unwrap();
        let code = Some(b"94287082".as_slice());
        assert_eq!(g.apply(live(&b), SHA1, code, 59, denied), Err(Denied));
        assert_eq!(g.apply(disabled, SHA1, code, 59, admitted), Err(Denied));
        assert_eq!(g.apply(live(&b), SHA1, code, 59, admitted), Ok(()));
    }

    #[test]
    fn invalid_time_cannot_poison_state_and_expiry_is_final_at_deadline() {
        let b = binding(2, 4, SHA1);
        let mut g = guard();
        for now in [-1, i64::MAX - 59, i64::MAX] {
            assert_eq!(g.apply(live(&b), SHA1, None, now, admitted), Err(Denied));
        }
        g.apply(live(&b), SHA1, None, 30, admitted).unwrap();
        let code = Some(b"94287082".as_slice());
        for now in [-1, 29, i64::MAX] {
            assert_eq!(g.apply(live(&b), SHA1, code, now, admitted), Err(Denied));
        }
        assert_eq!(g.apply(live(&b), SHA1, code, 59, admitted), Ok(()));
        let mut g = staged(&b);
        assert_eq!(g.apply(live(&b), SHA1, None, 89, admitted), Err(Denied));
        assert_eq!(
            g.apply(live(&b), &[], code, 90, |_, _| panic!()),
            Err(Denied)
        );
        assert!(g.slots.get(&b.user_id).unwrap().status == Status::Expired);
        assert_eq!(g.apply(live(&b), SHA1, code, 59, admitted), Err(Denied));
    }

    #[test]
    fn failed_attempts_pin_the_clock_and_resubmission_cannot_reset_the_budget() {
        let b = binding(2, 4, SHA1);
        let mut g = staged(&b);
        let previous = Some(b"94287082".as_slice());
        assert_eq!(g.apply(live(&b), SHA1, previous, 60, admitted), Err(Denied));
        assert_eq!(g.apply(live(&b), SHA1, previous, 59, admitted), Err(Denied));
        assert_eq!(g.apply(live(&b), SHA1, None, 61, admitted), Err(Denied));
        let next = binding(2, 5, SHA1);
        assert_eq!(g.apply(live(&next), SHA1, None, 61, admitted), Err(Denied));
        assert_eq!(g.slots.get(&b.user_id).unwrap().failures, 1);
        assert_eq!(
            g.apply(live(&b), SHA1, Some(b"37359152"), 61, admitted),
            Ok(())
        );
    }

    #[test]
    fn replacement_is_atomic_and_replay_and_lockout_stay_local() {
        let b = binding(2, 4, SHA1);
        let other = binding(8, 4, SHA1);
        let mut g = staged(&b);
        g.apply(live(&other), SHA1, None, 30, admitted).unwrap();
        let extra = binding(9, 1, SHA1);
        assert_eq!(g.apply(live(&extra), SHA1, None, 30, admitted), Err(Denied));
        let replacement = binding(2, 5, SHA256);
        assert_eq!(
            g.apply(live(&replacement), SHA1, None, 31, admitted),
            Err(Denied)
        );
        assert_eq!(g.observe(&b, Status::Pending), Ok(true));
        g.apply(live(&replacement), SHA256, None, 31, admitted)
            .unwrap();
        assert_eq!(g.apply(live(&b), SHA1, None, 32, admitted), Err(Denied));
        assert_eq!(g.observe(&b, Status::Revoked), Err(Denied));
        for bad in [
            b"".as_slice(),
            b"287082",
            b"9428708\n",
            b"942870820",
            b"00000000",
        ] {
            assert_eq!(
                g.apply(live(&replacement), SHA256, Some(bad), 60, admitted),
                Err(Denied)
            );
        }
        assert!(g.slots.get(&b.user_id).unwrap().status == Status::Revoked);
        assert_eq!(
            g.apply(live(&other), SHA1, Some(b"94287082"), 59, admitted),
            Ok(())
        );
        assert_eq!(g.slots.len(), 2);
    }

    #[test]
    fn abandoned_expired_pending_slots_are_reclaimed_only_after_authorize() {
        let u1 = binding(2, 1, SHA1);
        let u2 = binding(8, 1, SHA1);
        let u3 = binding(9, 1, SHA1);
        let mut g = guard();
        g.apply(live(&u1), SHA1, None, 10, admitted).unwrap();
        g.apply(live(&u2), SHA1, None, 10, admitted).unwrap();
        // Unauthorized attempt past expiry must not evict other users' slots.
        assert_eq!(
            g.apply(live(&u3), SHA1, None, 100, |_, _| Err(Denied)),
            Err(Denied)
        );
        assert_eq!(g.slots.len(), 2);
        // Invalid profile/seed past expiry must not invoke authorize() or evict.
        let bad_profile = Live {
            profile: Profile {
                digits: 0,
                ..PROFILE
            },
            ..live(&u3)
        };
        assert_eq!(
            g.apply(bad_profile, SHA1, None, 100, |_, _| panic!()),
            Err(Denied)
        );
        assert_eq!(
            g.apply(live(&u3), SHA256, None, 100, |_, _| panic!()),
            Err(Denied)
        );
        assert_eq!(g.slots.len(), 2);
        // Authorized attempt past expires_at (70) reclaims abandoned Pending slots.
        assert_eq!(g.apply(live(&u3), SHA1, None, 100, admitted), Ok(()));
        assert!(g.slots.contains_key(&u3.user_id));
        assert_eq!(g.slots.len(), 1);
    }

    #[test]
    fn unseen_terminal_tombstone_survives_at_capacity_and_blocks_stale_pending() {
        let u1 = binding(2, 1, SHA1);
        let u2 = binding(8, 1, SHA1);
        let u3 = binding(9, 1, SHA1);
        let mut g = guard();
        // Startup tombstone (last_now == 0) is unanchored until first authorized apply.
        assert_eq!(g.observe(&u1, Status::Revoked), Err(Denied));
        assert_eq!(g.slots.get(&u1.user_id).unwrap().expires_at, i64::MAX);
        // Anchors at 10 + ttl_secs (70), still rejects stale Pending for u1.
        assert_eq!(g.apply(live(&u2), SHA1, None, 10, admitted), Ok(()));
        assert_eq!(g.apply(live(&u1), SHA1, None, 20, admitted), Err(Denied));
        // Full table of live slots still blocks u3; u1's live tombstone survives.
        assert_eq!(
            g.apply(live(&u3), SHA1, None, 30, |_, _| panic!()),
            Err(Denied)
        );
        assert_eq!(g.observe(&u3, Status::Revoked), Err(Denied));
        assert_eq!(g.apply(live(&u1), SHA1, None, 30, admitted), Err(Denied));
        // Closed slot can be reclaimed once expired to admit an unseen revocation.
        let mut g2 = guard();
        g2.apply(live(&u1), SHA1, None, 10, admitted).unwrap();
        g2.apply(live(&u2), SHA1, None, 10, admitted).unwrap();
        assert_eq!(g2.observe(&u1, Status::Revoked), Err(Denied));
        g2.last_now = 100;
        assert_eq!(g2.observe(&u3, Status::Revoked), Err(Denied));
        assert!(g2.slots.contains_key(&u3.user_id));
        assert_eq!(g2.apply(live(&u3), SHA1, None, 105, admitted), Err(Denied));
    }
}
