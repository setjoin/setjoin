//! Additional policy for one passkey under the identity fence. Pin the verified
//! registration facts once. Assertions carry no new AAGUID or attestation.
//! The caller verifies the RP, origin, signature, challenge and counter, and
//! supplies live server evidence independently of the requesting principal.
//! Persist terminal observations even on denial and restore them before use.
//! Never reuse a credential ID or recreate the guard to retry a failed check.
#![forbid(unsafe_code)]

use crate::webauthn_sign_count_guard::MAX_CREDENTIAL_BYTES;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_AAGUIDS_PER_LIST: usize = 256;
const DAY_MS: i64 = 86_400_000;
const UP: u8 = 0x01;
const UV: u8 = 0x04;

/// Internal reasons only. Expose a uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidAaguid,
    InvalidPolicy,
    Unavailable,
    Forbidden,
    InvalidClock,
    Revoked,
    CloneAlert,
    Blocked,
    NotAllowed,
    InsufficientAttestation,
    UserVerificationRequired,
}

/// Verified assurance, independent of the requested conveyance preference or
/// the attestation format name. TrustedHardware additionally requires verified
/// hardware protection of the key. Self-attestation cannot prove a model.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Attestation {
    None,
    SelfAttested,
    Trusted,
    TrustedHardware,
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct Aaguid([u8; 16]);

impl Aaguid {
    fn parse(bytes: &[u8]) -> Result<Self, Denial> {
        let value = <[u8; 16]>::try_from(bytes).map_err(|_| Denial::InvalidAaguid)?;
        if value == [0; 16] {
            return Err(Denial::InvalidAaguid);
        }
        Ok(Self(value))
    }
}

/// Immutable tenant snapshot. An empty allowlist denies every model.
pub struct Policy {
    tenant_id: i64,
    allow: Vec<Aaguid>,
    block: Vec<Aaguid>,
    floor: Attestation,
}

impl Policy {
    /// Supply raw 16-byte AAGUIDs in WebAuthn byte order. Reject a malformed
    /// snapshot as a whole, including duplicates within either list.
    pub fn new(
        tenant_id: i64,
        allow: &[&[u8]],
        block: &[&[u8]],
        floor: Attestation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || floor < Attestation::Trusted
            || allow.len() > MAX_AAGUIDS_PER_LIST
            || block.len() > MAX_AAGUIDS_PER_LIST
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            allow: Self::list(allow)?,
            block: Self::list(block)?,
            floor,
        })
    }

    fn list(entries: &[&[u8]]) -> Result<Vec<Aaguid>, Denial> {
        let mut list = Vec::new();
        list.try_reserve(entries.len())
            .map_err(|_| Denial::Unavailable)?;
        for bytes in entries {
            list.push(Aaguid::parse(bytes)?);
        }
        list.sort_unstable();
        if !list.is_sorted_by(|a, b| a < b) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(list)
    }

    fn admit(&self, model: Aaguid, attestation: Attestation) -> Result<(), Denial> {
        if self.block.binary_search(&model).is_ok() {
            return Err(Denial::Blocked);
        }
        if self.allow.binary_search(&model).is_err() {
            return Err(Denial::NotAllowed);
        }
        if attestation < self.floor {
            return Err(Denial::InsufficientAttestation);
        }
        Ok(())
    }
}

/// The credential identity survives changes to the user's authority generation.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    owner: ActorId,
    credential: CtOutput<Sha256>,
}

impl Binding {
    pub fn new(tenant_id: i64, owner: ActorId, credential_id: &[u8]) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_CREDENTIAL_BYTES).contains(&credential_id.len()) {
            return Err(Denial::InvalidBinding);
        }
        let credential = CtOutput::<Sha256>::new(Sha256::digest(credential_id));
        if credential == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            owner,
            credential,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    Active,
    Disabled,
    Revoked,
    Cloned,
}

/// Fresh authoritative state for the credential used in this ceremony.
/// Include clone alerts from the signed counter check even on failed attempts.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub generation: Generation,
    pub status: Status,
}

struct Actor {
    domain_id: Option<i64>,
    user: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Actor {
    fn require_direct_user(&self, live: Live<'_>) -> Result<(), Denial> {
        if self.domain_id != Some(live.binding.tenant_id)
            || self.user != live.binding.owner
            || self.generation == Generation(0)
            || self.generation != live.generation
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
    model: Aaguid,
    attestation: Attestation,
    terminal: Option<Denial>,
    last_seen_ms: i64,
}

impl Guard {
    /// Initialize from verified registration data only. Construction grants
    /// nothing. Run `check` before accepting registration and every assertion.
    pub fn new(binding: Binding, aaguid: &[u8], attestation: Attestation) -> Result<Self, Denial> {
        Ok(Self {
            binding,
            model: Aaguid::parse(aaguid)?,
            attestation,
            terminal: None,
            last_seen_ms: 0,
        })
    }

    /// Observe server state outside a ceremony as well. Success here grants
    /// no access. Keep the first terminal reason across all later observations.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != &self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.status {
            Status::Revoked => Denial::Revoked,
            Status::Cloned => Denial::CloneAlert,
            Status::Active if live.generation != Generation(0) => return Ok(()),
            Status::Active | Status::Disabled => return Err(Denial::Forbidden),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use the signed authenticator flags and trusted Unix milliseconds.
    /// Pass None for unavailable or invalid policy, never a fallback snapshot.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        policy: Option<&Policy>,
        flags: u8,
        now_ms: i64,
    ) -> Result<(), Denial> {
        let actor = Actor {
            domain_id: user.domain_id(),
            user: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        };
        self.check_actor(actor, live, policy, flags, now_ms)
    }

    fn check_actor(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        policy: Option<&Policy>,
        flags: u8,
        now_ms: i64,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        actor.require_direct_user(live)?;
        // The watermark starts at zero. Keep a full day of arithmetic headroom.
        if now_ms < self.last_seen_ms || now_ms.checked_add(DAY_MS).is_none() {
            return Err(Denial::InvalidClock);
        }
        let policy = policy
            .filter(|p| p.tenant_id == self.binding.tenant_id)
            .ok_or(Denial::InvalidPolicy)?;
        if flags & UP == 0 || flags & UV == 0 {
            return Err(Denial::UserVerificationRequired);
        }
        policy.admit(self.model, self.attestation)?;
        self.last_seen_ms = now_ms;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Attestation::{SelfAttested, Trusted, TrustedHardware};

    const MODEL: &[u8] = &[1; 16];
    const OTHER: &[u8] = &[2; 16];
    const FLAGS: u8 = UP | UV;

    fn actor() -> Actor {
        Actor {
            domain_id: Some(7),
            user: ActorId::new(3).unwrap(),
            generation: Generation(4),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn binding() -> Binding {
        Binding::new(7, actor().user, b"\x00\xff\x01").unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            generation: Generation(4),
            status: Status::Active,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), MODEL, Trusted).unwrap()
    }

    fn policy() -> Policy {
        Policy::new(7, &[MODEL], &[], Trusted).unwrap()
    }

    #[test]
    fn credential_and_model_accept_only_bounded_binary_inputs() {
        let owner = actor().user;
        assert!(Binding::new(0, owner, &[1]).is_err());
        assert!(Binding::new(7, owner, &[]).is_err());
        assert!(Binding::new(7, owner, &[1; MAX_CREDENTIAL_BYTES]).is_ok());
        assert!(Binding::new(7, owner, &[1; MAX_CREDENTIAL_BYTES + 1]).is_err());
        for invalid in [
            &[][..],
            &[0; 16],
            &[1; 15],
            &[1; 17],
            b"00000000-0000-0000-0000-000000000001",
        ] {
            assert_eq!(
                Guard::new(binding(), invalid, Trusted).err(),
                Some(Denial::InvalidAaguid)
            );
            assert!(Policy::new(7, &[MODEL, invalid], &[], Trusted).is_err());
            assert!(Policy::new(7, &[MODEL], &[invalid], Trusted).is_err());
        }
        assert!(Guard::new(binding(), &1_u128.to_be_bytes(), Trusted).is_ok());
    }

    #[test]
    fn policy_validates_both_lists_before_accepting_a_snapshot() {
        assert!(Policy::new(-1, &[MODEL], &[], Trusted).is_err());
        for floor in [Attestation::None, SelfAttested] {
            assert!(Policy::new(7, &[MODEL], &[], floor).is_err());
        }
        let values: Vec<_> = (1..=MAX_AAGUIDS_PER_LIST + 1)
            .map(|i| (i as u128).to_be_bytes())
            .collect();
        let mut entries: Vec<_> = values.iter().map(|v| v.as_slice()).collect();
        assert!(Policy::new(7, &entries, &[], Trusted).is_err());
        assert!(Policy::new(7, &[MODEL], &entries, Trusted).is_err());
        entries.pop();
        assert!(Policy::new(7, &entries, &entries, Trusted).is_ok());
        let duplicates = [MODEL, OTHER, MODEL];
        assert!(Policy::new(7, &duplicates, &[], Trusted).is_err());
        assert!(Policy::new(7, &[MODEL], &duplicates, Trusted).is_err());
    }

    #[test]
    fn explicit_block_wins_and_missing_allow_never_opens_access() {
        let mut g = guard();
        let key = binding();
        let check =
            |g: &mut Guard, p: &Policy| g.check_actor(actor(), live(&key), Some(p), FLAGS, 5);
        let blocked = Policy::new(7, &[OTHER, MODEL], &[MODEL], Trusted).unwrap();
        assert_eq!(check(&mut g, &blocked), Err(Denial::Blocked));
        for allow in [&[][..], &[OTHER]] {
            let p = Policy::new(7, allow, &[], Trusted).unwrap();
            assert_eq!(check(&mut g, &p), Err(Denial::NotAllowed));
        }
        let foreign = Policy::new(8, &[MODEL], &[], Trusted).unwrap();
        assert_eq!(check(&mut g, &foreign), Err(Denial::InvalidPolicy));
        assert_eq!(
            g.check_actor(actor(), live(&key), None, FLAGS, 5),
            Err(Denial::InvalidPolicy)
        );
        let allowed = Policy::new(7, &[OTHER, MODEL], &[OTHER], Trusted).unwrap();
        assert_eq!(check(&mut g, &allowed), Ok(()));
        assert_eq!(check(&mut g, &blocked), Err(Denial::Blocked));
    }

    #[test]
    fn every_ceremony_requires_presence_verification_and_the_full_floor() {
        let key = binding();
        let p = policy();
        let strict = Policy::new(7, &[MODEL], &[], TrustedHardware).unwrap();
        for (evidence, floor) in [
            (Attestation::None, &p),
            (SelfAttested, &p),
            (Trusted, &strict),
        ] {
            let mut g = Guard::new(binding(), MODEL, evidence).unwrap();
            assert_eq!(
                g.check_actor(actor(), live(&key), Some(floor), FLAGS, 1),
                Err(Denial::InsufficientAttestation)
            );
        }
        let mut g = Guard::new(binding(), MODEL, TrustedHardware).unwrap();
        for floor in [&p, &strict] {
            assert_eq!(
                g.check_actor(actor(), live(&key), Some(floor), FLAGS, 1),
                Ok(())
            );
            for flags in [0, UP, UV, UP | 0x40] {
                assert_eq!(
                    g.check_actor(actor(), live(&key), Some(floor), flags, 2),
                    Err(Denial::UserVerificationRequired)
                );
            }
        }
    }

    #[test]
    fn only_direct_current_tenant_owner_can_advance_time() {
        let mut g = guard();
        let key = binding();
        let p = policy();
        for denied in [
            Actor {
                domain_id: None,
                ..actor()
            },
            Actor {
                domain_id: Some(8),
                ..actor()
            },
            Actor {
                user: ActorId::new(9).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(3),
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
                g.check_actor(denied, live(&key), Some(&p), FLAGS, 99),
                Err(Denial::Forbidden)
            );
        }
        let zero = Live {
            generation: Generation(0),
            ..live(&key)
        };
        assert_eq!(g.observe(zero), Err(Denial::Forbidden));
        let missing = Actor {
            generation: Generation(0),
            ..actor()
        };
        assert_eq!(
            g.check_actor(missing, zero, Some(&p), FLAGS, 99),
            Err(Denial::Forbidden)
        );
        let disabled = Live {
            status: Status::Disabled,
            ..live(&key)
        };
        assert_eq!(
            g.check_actor(actor(), disabled, Some(&p), FLAGS, 99),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.check_actor(actor(), live(&key), Some(&p), FLAGS, 0),
            Ok(())
        );
    }

    #[test]
    fn terminal_evidence_precedes_actor_clock_policy_and_later_status() {
        let key = binding();
        let p = policy();
        for (status, reason) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Cloned, Denial::CloneAlert),
        ] {
            for now in [-1, 9, 10, i64::MAX] {
                let mut g = guard();
                assert_eq!(
                    g.check_actor(actor(), live(&key), Some(&p), FLAGS, 10),
                    Ok(())
                );
                let terminal = Live {
                    status,
                    generation: Generation(0),
                    ..live(&key)
                };
                let guest = Actor {
                    guest: true,
                    ..actor()
                };
                assert_eq!(g.check_actor(guest, terminal, None, 0, now), Err(reason));
                for later in [
                    Status::Disabled,
                    Status::Revoked,
                    Status::Cloned,
                    Status::Active,
                ] {
                    let retry = Live {
                        status: later,
                        ..live(&key)
                    };
                    assert_eq!(
                        g.check_actor(actor(), retry, Some(&p), FLAGS, -1),
                        Err(reason)
                    );
                    assert_eq!(
                        g.check_actor(actor(), retry, Some(&p), FLAGS, 11),
                        Err(reason)
                    );
                }
            }
        }
    }

    #[test]
    fn out_of_band_alerts_require_the_exact_credential() {
        let mut g = guard();
        let key = binding();
        for foreign in [
            Binding::new(8, actor().user, b"\x00\xff\x01").unwrap(),
            Binding::new(7, ActorId::new(9).unwrap(), b"\x00\xff\x01").unwrap(),
            Binding::new(7, actor().user, b"\x00\xff\x02").unwrap(),
        ] {
            for status in [Status::Revoked, Status::Cloned] {
                assert_eq!(
                    g.observe(Live {
                        status,
                        ..live(&foreign)
                    }),
                    Err(Denial::InvalidBinding)
                );
            }
        }
        assert_eq!(
            g.check_actor(actor(), live(&key), Some(&policy()), FLAGS, 1),
            Ok(())
        );
        assert_eq!(
            g.observe(Live {
                status: Status::Cloned,
                ..live(&key)
            }),
            Err(Denial::CloneAlert)
        );
        assert_eq!(g.observe(live(&key)), Err(Denial::CloneAlert));
    }

    #[test]
    fn rollback_and_overflow_do_not_poison_the_watermark() {
        let key = binding();
        let mut g = guard();
        let mut check = |now| g.check_actor(actor(), live(&key), Some(&policy()), FLAGS, now);
        assert_eq!(check(10), Ok(()));
        for now in [-1, 9, i64::MAX - DAY_MS + 1, i64::MAX] {
            assert_eq!(check(now), Err(Denial::InvalidClock));
        }
        assert_eq!(check(11), Ok(()));
        assert_eq!(check(i64::MAX - DAY_MS), Ok(()));
    }
}
