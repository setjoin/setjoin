//! Resident credential enrollment under the identity fence. Serialize all RPs
//! for the owner and seed each new binding with the entire committed inventory.
//! Persist terminal evidence even on denial. Restore it before accepting work.
//! The caller verifies the ceremony, challenge, origin and attestation, and
//! commits the credential and generation change atomically. After an uncertain
//! commit, keep enrollment closed until reconciled with durable state.
#![forbid(unsafe_code)]

use crate::passkey_aaguid_allow_guard::{Attestation, MAX_AAGUIDS_PER_LIST};
use crate::webauthn_sign_count_guard::MAX_CREDENTIAL_BYTES;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

pub const MAX_PASSKEYS_PER_USER: usize = 64;
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

/// Internal reasons only. Return one uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    Revoked,
    Compromised,
    InvalidClock,
    InvalidPolicy,
    InvalidFlags,
    UserVerificationRequired,
    NotDiscoverable,
    BackupDenied,
    ModelDenied,
    InvalidCredential,
    DuplicateCredential,
    AtCapacity,
    Unavailable,
}

type Pin = CtOutput<Sha256>;

fn nonzero(pin: Pin) -> Option<Pin> {
    (pin != Pin::new([0; 32].into())).then_some(pin)
}

// Scan the entire bounded list regardless of the position of a match.
fn contains(pins: &[Pin], candidate: &Pin) -> bool {
    let mut found = Choice::from(0);
    for pin in pins {
        found |= pin.ct_eq(candidate);
    }
    found.into()
}

fn credential_pin(id: &[u8]) -> Result<Pin, Denial> {
    if !(1..=MAX_CREDENTIAL_BYTES).contains(&id.len()) {
        return Err(Denial::InvalidCredential);
    }
    nonzero(Pin::new(Sha256::digest(id))).ok_or(Denial::InvalidCredential)
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    rp_id_hash: Pin,
    generation: Generation,
}

impl Binding {
    /// Pin the server-approved RP ID hash independently of authenticator data.
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        rp_id_hash: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            rp_id_hash: nonzero(Pin::new(rp_id_hash.into())).ok_or(Denial::InvalidBinding)?,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
pub enum BackupPolicy {
    /// Reject even an eligible key that has yet to be backed up.
    DeviceBoundOnly,
    /// Allow BE but require BS clear at enrollment.
    NotBackedUp,
    AllowBackup,
}

/// Validated, immutable tenant and RP policy.
pub struct Policy {
    tenant_id: i64,
    rp_id_hash: Pin,
    max_passkeys: usize,
    allowed: Vec<Pin>,
    backup: BackupPolicy,
}

impl Policy {
    /// Each pin is SHA-256 of a raw 16-byte AAGUID in WebAuthn byte order.
    pub fn new(
        tenant_id: i64,
        rp_id_hash: [u8; 32],
        max_passkeys: usize,
        aaguid_sha256: &[[u8; 32]],
        backup: BackupPolicy,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_PASSKEYS_PER_USER).contains(&max_passkeys)
            || !(1..=MAX_AAGUIDS_PER_LIST).contains(&aaguid_sha256.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let rp_id_hash = nonzero(Pin::new(rp_id_hash.into())).ok_or(Denial::InvalidPolicy)?;
        let mut allowed = Vec::new();
        allowed
            .try_reserve(aaguid_sha256.len())
            .map_err(|_| Denial::Unavailable)?;
        let anonymous = Pin::new(Sha256::digest([0; 16]));
        for &bytes in aaguid_sha256 {
            let pin = nonzero(Pin::new(bytes.into())).ok_or(Denial::InvalidPolicy)?;
            if pin == anonymous || contains(&allowed, &pin) {
                return Err(Denial::InvalidPolicy);
            }
            allowed.push(pin);
        }
        Ok(Self {
            tenant_id,
            rp_id_hash,
            max_passkeys,
            allowed,
            backup,
        })
    }

    fn admit(&self, proof: Registration<'_>) -> Result<(), Denial> {
        if !proof.discoverable {
            return Err(Denial::NotDiscoverable);
        }
        let flags = proof.flags;
        let be = flags & BE != 0;
        let bs = flags & BS != 0;
        if flags & !(UP | UV | BE | BS | AT | ED) != 0
            || flags & (UP | AT) != (UP | AT)
            || (bs && !be)
        {
            return Err(Denial::InvalidFlags);
        }
        if flags & UV == 0 {
            return Err(Denial::UserVerificationRequired);
        }
        let denied = match self.backup {
            BackupPolicy::DeviceBoundOnly => be,
            BackupPolicy::NotBackedUp => bs,
            BackupPolicy::AllowBackup => false,
        };
        if denied {
            return Err(Denial::BackupDenied);
        }
        let model = nonzero(Pin::new(Sha256::digest(proof.aaguid))).ok_or(Denial::ModelDenied)?;
        if proof.attestation < Attestation::Trusted || !contains(&self.allowed, &model) {
            return Err(Denial::ModelDenied);
        }
        Ok(())
    }
}

/// Authoritative account evidence, independent of the presenting actor.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub enabled: bool,
    pub revoked: bool,
    pub compromised: bool,
}

/// Facts from the same verified creation ceremony. Require positive evidence
/// of discoverability. A requested resident-key preference alone is insufficient.
#[derive(Clone, Copy)]
pub struct Registration<'a> {
    pub binding: &'a Binding,
    pub rp_id_hash: [u8; 32],
    pub credential_id: &'a [u8],
    pub aaguid: [u8; 16],
    pub attestation: Attestation,
    pub flags: u8,
    pub discoverable: bool,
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
    fn require_direct_user(self, binding: &Binding) -> Result<(), Denial> {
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

pub struct Guard {
    binding: Binding,
    credentials: Vec<Pin>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl Guard {
    /// Supply all active resident IDs for this tenant and owner, including
    /// earlier generations. Never substitute an empty list for a failed read.
    pub fn new(binding: Binding, existing: &[&[u8]]) -> Result<Self, Denial> {
        if existing.len() > MAX_PASSKEYS_PER_USER {
            return Err(Denial::AtCapacity);
        }
        let mut credentials = Vec::new();
        credentials
            .try_reserve(existing.len())
            .map_err(|_| Denial::Unavailable)?;
        for id in existing {
            let pin = credential_pin(id)?;
            if contains(&credentials, &pin) {
                return Err(Denial::DuplicateCredential);
            }
            credentials.push(pin);
        }
        Ok(Self {
            binding,
            credentials,
            terminal: None,
            last_now: 0,
        })
    }

    /// Observe even when policy or time is unavailable. Compromise can
    /// strengthen a prior revocation. A transient disable never clears either.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != &self.binding {
            return Err(Denial::InvalidBinding);
        }
        if live.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if live.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !live.enabled {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Use trusted Unix seconds and fresh policy. Pass None for unavailable
    /// or invalid policy so terminal evidence is still observed.
    pub fn enroll(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        policy: Option<&Policy>,
        proof: Registration<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.enroll_for(user.into(), live, policy, proof, now)
    }

    fn enroll_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        policy: Option<&Policy>,
        proof: Registration<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        actor.require_direct_user(&self.binding)?;
        if now < 0 || now < self.last_now || now.checked_add(1).is_none() {
            return Err(Denial::InvalidClock);
        }
        let policy = policy
            .filter(|p| {
                p.tenant_id == self.binding.tenant_id && p.rp_id_hash == self.binding.rp_id_hash
            })
            .ok_or(Denial::InvalidPolicy)?;
        if proof.binding != &self.binding
            || nonzero(Pin::new(proof.rp_id_hash.into())).ok_or(Denial::InvalidBinding)?
                != self.binding.rp_id_hash
        {
            return Err(Denial::InvalidBinding);
        }
        policy.admit(proof)?;
        let pin = credential_pin(proof.credential_id)?;
        if self.credentials.len() >= policy.max_passkeys {
            return Err(Denial::AtCapacity);
        }
        if contains(&self.credentials, &pin) {
            return Err(Denial::DuplicateCredential);
        }
        self.credentials
            .try_reserve(1)
            .map_err(|_| Denial::Unavailable)?;
        self.credentials.push(pin);
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BackupPolicy::{AllowBackup, DeviceBoundOnly, NotBackedUp};

    const RP: [u8; 32] = [7; 32];
    const MODEL: [u8; 16] = [1; 16];

    fn actor() -> Actor {
        Actor {
            tenant_id: Some(1),
            user_id: ActorId::new(2).unwrap(),
            generation: Generation(3),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn binding() -> Binding {
        Binding::new(1, actor().user_id, RP, Generation(3)).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            enabled: true,
            revoked: false,
            compromised: false,
        }
    }

    fn proof(binding: &Binding) -> Registration<'_> {
        Registration {
            binding,
            rp_id_hash: RP,
            credential_id: b"\x00\xff",
            aaguid: MODEL,
            attestation: Attestation::Trusted,
            flags: UP | UV | AT,
            discoverable: true,
        }
    }

    fn model_hash(model: [u8; 16]) -> [u8; 32] {
        Sha256::digest(model).into()
    }

    fn policy(cap: usize) -> Policy {
        Policy::new(
            1,
            RP,
            cap,
            &[model_hash([2; 16]), model_hash(MODEL)],
            DeviceBoundOnly,
        )
        .unwrap()
    }

    #[test]
    fn reject_invalid_binding_and_policy_without_clamping() {
        let owner = actor().user_id;
        for tenant in [-1, 0] {
            assert!(Binding::new(tenant, owner, RP, Generation(3)).is_err());
        }
        assert!(Binding::new(1, owner, RP, Generation(0)).is_err());
        assert!(Binding::new(1, owner, [0; 32], Generation(3)).is_err());

        let pin = model_hash(MODEL);
        let invalid = |tenant, rp, cap, pins: &[[u8; 32]]| {
            assert_eq!(
                Policy::new(tenant, rp, cap, pins, AllowBackup).err(),
                Some(Denial::InvalidPolicy)
            );
        };
        invalid(0, RP, 1, &[pin]);
        invalid(1, [0; 32], 1, &[pin]);
        for cap in [0, MAX_PASSKEYS_PER_USER + 1, usize::MAX] {
            invalid(1, RP, cap, &[pin]);
        }
        invalid(1, RP, 1, &[]);
        invalid(1, RP, 1, &[pin, [0; 32]]);
        invalid(1, RP, 1, &[pin, model_hash([0; 16])]);
        invalid(1, RP, 1, &[pin, model_hash([2; 16]), pin]);
        let mut pins: Vec<_> = (1..=MAX_AAGUIDS_PER_LIST + 1)
            .map(|n| model_hash((n as u128).to_be_bytes()))
            .collect();
        invalid(1, RP, 1, &pins);
        pins.pop();
        assert!(Policy::new(1, RP, MAX_PASSKEYS_PER_USER, &pins, AllowBackup).is_ok());
    }

    #[test]
    fn registration_flag_matrix_requires_presence_uv_attested_data_and_valid_backup_state() {
        let key = binding();
        for backup in [DeviceBoundOnly, NotBackedUp, AllowBackup] {
            let p = Policy::new(1, RP, 1, &[model_hash(MODEL)], backup).unwrap();
            for flags in 0..=u8::MAX {
                // ED may accompany each valid combination.
                let expected = match flags & 0x7f {
                    0x45 => true,
                    0x4d => matches!(backup, NotBackedUp | AllowBackup),
                    0x5d => matches!(backup, AllowBackup),
                    _ => false,
                };
                let mut g = Guard::new(binding(), &[]).unwrap();
                let registration = Registration {
                    flags,
                    ..proof(&key)
                };
                let result = g.enroll_for(actor(), live(&key), Some(&p), registration, 1);
                assert_eq!(result.is_ok(), expected, "flags={flags:#04x}");
                assert_eq!(g.credentials.len(), usize::from(expected));
                assert_eq!(g.last_now, i64::from(expected));
            }
        }
    }

    #[test]
    fn require_discoverability_trusted_model_and_the_attested_rp() {
        let key = binding();
        let mut g = Guard::new(binding(), &[]).unwrap();
        let p = policy(1);
        let good = proof(&key);
        let mut deny = |bad: Registration<'_>, reason| {
            assert_eq!(
                g.enroll_for(actor(), live(&key), Some(&p), bad, 99),
                Err(reason)
            );
        };
        deny(
            Registration {
                discoverable: false,
                ..good
            },
            Denial::NotDiscoverable,
        );
        for rp_id_hash in [[0; 32], [8; 32]] {
            deny(Registration { rp_id_hash, ..good }, Denial::InvalidBinding);
        }
        for aaguid in [[0; 16], [3; 16]] {
            deny(Registration { aaguid, ..good }, Denial::ModelDenied);
        }
        for attestation in [Attestation::None, Attestation::SelfAttested] {
            deny(
                Registration {
                    attestation,
                    ..good
                },
                Denial::ModelDenied,
            );
        }
        for credential_id in [b"".as_slice(), &[1; MAX_CREDENTIAL_BYTES + 1]] {
            deny(
                Registration {
                    credential_id,
                    ..good
                },
                Denial::InvalidCredential,
            );
        }
        assert_eq!(g.enroll_for(actor(), live(&key), Some(&p), good, 0), Ok(()));
    }

    #[test]
    fn count_existing_and_new_credentials_once_per_owner_across_policy_changes() {
        assert!(Guard::new(binding(), &[&[]]).is_err());
        assert!(Guard::new(binding(), &[&[1; MAX_CREDENTIAL_BYTES + 1]]).is_err());
        assert!(Guard::new(binding(), &[b"x", b"x"]).is_err());
        let excessive = [b"x".as_slice(); MAX_PASSKEYS_PER_USER + 1];
        assert_eq!(
            Guard::new(binding(), &excessive).err(),
            Some(Denial::AtCapacity)
        );
        let key = binding();
        let mut g = Guard::new(binding(), &[b"x"]).unwrap();
        let mut enroll = |id: &[u8], cap, now| {
            let registration = Registration {
                credential_id: id,
                ..proof(&key)
            };
            g.enroll_for(actor(), live(&key), Some(&policy(cap)), registration, now)
        };
        assert_eq!(enroll(b"x", 2, 90), Err(Denial::DuplicateCredential));
        assert_eq!(enroll(b"y", 1, 90), Err(Denial::AtCapacity));
        assert_eq!(enroll(b"y", 2, 1), Ok(()));
        assert_eq!(enroll(b"y", 3, 90), Err(Denial::DuplicateCredential));
        for cap in [1, 2] {
            assert_eq!(enroll(b"z", cap, 90), Err(Denial::AtCapacity));
        }
        assert_eq!(enroll(&[1; MAX_CREDENTIAL_BYTES], 3, 1), Ok(()));
        assert_eq!(g.credentials.len(), 3);
    }

    #[test]
    fn only_current_direct_owner_can_enroll() {
        let key = binding();
        let mut g = Guard::new(binding(), &[]).unwrap();
        let p = policy(1);
        for other in [
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(2),
                ..actor()
            },
            Actor {
                user_id: ActorId::new(4).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(2),
                ..actor()
            },
            Actor {
                guest: true,
                ..actor()
            },
            Actor {
                impersonated: true,
                ..actor()
            },
            Actor {
                agent: true,
                ..actor()
            },
        ] {
            assert_eq!(
                g.enroll_for(other, live(&key), Some(&p), proof(&key), 99),
                Err(Denial::Forbidden)
            );
        }
        let disabled = Live {
            enabled: false,
            ..live(&key)
        };
        assert_eq!(g.observe(disabled), Err(Denial::Forbidden));
        assert_eq!(
            g.enroll_for(actor(), live(&key), Some(&p), proof(&key), 0),
            Ok(())
        );
    }

    #[test]
    fn clockless_terminal_evidence_precedes_actor_policy_time_and_disabled_state() {
        let key = binding();
        let guest = Actor {
            guest: true,
            ..actor()
        };
        for (revoked, compromised, reason) in [
            (true, false, Denial::Revoked),
            (false, true, Denial::Compromised),
            (true, true, Denial::Compromised),
        ] {
            let mut g = Guard::new(binding(), &[]).unwrap();
            let alert = Live {
                revoked,
                compromised,
                enabled: false,
                ..live(&key)
            };
            assert_eq!(
                g.enroll_for(guest, alert, None, proof(&key), -1),
                Err(reason)
            );
            let disabled = Live {
                enabled: false,
                ..live(&key)
            };
            assert_eq!(g.observe(disabled), Err(reason));
            assert_eq!(
                g.enroll_for(actor(), live(&key), None, proof(&key), i64::MAX),
                Err(reason)
            );
            assert_eq!(
                g.observe(Live {
                    compromised: true,
                    ..live(&key)
                }),
                Err(Denial::Compromised)
            );
            assert_eq!(
                g.observe(Live {
                    revoked: true,
                    ..live(&key)
                }),
                Err(Denial::Compromised)
            );
            assert_eq!(
                g.enroll_for(actor(), live(&key), Some(&policy(1)), proof(&key), 0),
                Err(Denial::Compromised)
            );
            assert!(g.credentials.is_empty());
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn foreign_binding_cannot_latch_probe_or_supply_registration() {
        let key = binding();
        for other in [
            Binding::new(2, actor().user_id, RP, Generation(3)).unwrap(),
            Binding::new(1, ActorId::new(9).unwrap(), RP, Generation(3)).unwrap(),
            Binding::new(1, actor().user_id, [8; 32], Generation(3)).unwrap(),
            Binding::new(1, actor().user_id, RP, Generation(4)).unwrap(),
        ] {
            let mut g = Guard::new(binding(), &[]).unwrap();
            let foreign = Live {
                compromised: true,
                ..live(&other)
            };
            assert_eq!(g.observe(foreign), Err(Denial::InvalidBinding));
            assert_eq!(
                g.enroll_for(actor(), live(&key), Some(&policy(1)), proof(&other), 1),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(g.observe(live(&key)), Ok(()));
            assert_eq!(
                g.observe(Live {
                    revoked: true,
                    ..live(&key)
                }),
                Err(Denial::Revoked)
            );
            assert_eq!(g.observe(foreign), Err(Denial::InvalidBinding));
            assert_eq!(g.observe(live(&key)), Err(Denial::Revoked));
        }
    }

    #[test]
    fn bad_clock_or_policy_never_spends_capacity_or_advances_time() {
        let key = binding();
        let mut g = Guard::new(binding(), &[]).unwrap();
        let p = policy(2);
        let mut enroll = |id: &[u8], policy: Option<&Policy>, now| {
            let registration = Registration {
                credential_id: id,
                ..proof(&key)
            };
            g.enroll_for(actor(), live(&key), policy, registration, now)
        };
        assert_eq!(enroll(b"x", Some(&p), 10), Ok(()));
        for now in [-1, 9, i64::MAX] {
            assert_eq!(enroll(b"y", Some(&p), now), Err(Denial::InvalidClock));
        }
        for (tenant, rp, cap) in [
            (2, RP, 2),
            (1, [8; 32], 2),
            (1, RP, MAX_PASSKEYS_PER_USER + 1),
        ] {
            let bad = Policy::new(tenant, rp, cap, &[model_hash(MODEL)], AllowBackup);
            assert_eq!(
                enroll(b"y", bad.ok().as_ref(), 90),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(enroll(b"y", Some(&p), 10), Ok(()));
    }
}
