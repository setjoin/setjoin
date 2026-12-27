//! Assertion policy for one credential generation. Serialize checks and status
//! changes under the identity fence. Persist terminal evidence even on denial
//! and restore it before use. Never recreate a guard to retry a fenced key.
//!
//! The caller verifies the ceremony, origin, signature, challenge, counter and
//! extension framing. Supply live state independently of the signed assertion.
#![forbid(unsafe_code)]

use crate::webauthn_sign_count_guard::MAX_CREDENTIAL_BYTES;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const ED: u8 = 0x80;

/// Internal outcomes only. Return a uniform failure to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    Revoked,
    Compromised,
    InvalidPolicy,
    InvalidClock,
    InvalidFlags,
    UserVerificationRequired,
    SyncedPasskeyDenied,
}

type Hash = CtOutput<Sha256>;

fn nonzero(hash: Hash) -> Result<Hash, Denial> {
    if hash == Hash::new([0; 32].into()) {
        return Err(Denial::InvalidBinding);
    }
    Ok(hash)
}

/// Server-resolved owner and generation, with only a fingerprint of the
/// opaque credential ID. Use the decoded bytes, never a client-supplied hash.
#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    credential: Hash,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        credential_id: &[u8],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || generation == Generation(0)
            || !(1..=MAX_CREDENTIAL_BYTES).contains(&credential_id.len())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            credential: nonzero(Hash::new(Sha256::digest(credential_id)))?,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub require_phishing_resistant_mfa: bool,
    pub allow_synced_passkeys: bool,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Disabled,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
}

/// Bind the key that verified the signature to the RP hash and flags from
/// that same signed authenticator data.
#[derive(Clone, Copy)]
pub struct SignedAssertion<'a> {
    pub binding: &'a Binding,
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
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
    rp_id_hash: Hash,
    backup_eligible: bool,
    terminal: Option<Denial>,
    last_now: i64,
}

impl Guard {
    /// Pin SHA-256 of the approved RP ID and the verified registration BE bit.
    /// Refuse missing registration evidence upstream.
    pub fn new(
        binding: Binding,
        rp_id_hash: [u8; 32],
        backup_eligible: bool,
    ) -> Result<Self, Denial> {
        Ok(Self {
            binding,
            rp_id_hash: nonzero(Hash::new(rp_id_hash.into()))?,
            backup_eligible,
            terminal: None,
            last_now: 0,
        })
    }

    /// Observe authoritative status even outside a ceremony. Success grants
    /// nothing. Preserve the first terminal reason for this exact binding.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != &self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.status {
            Status::Active => return Ok(()),
            Status::Disabled => return Err(Denial::Forbidden),
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply trusted Unix seconds and fresh tenant policy. Pass None for
    /// missing or malformed policy. Never fall back to a weaker snapshot.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        policy: Option<Policy>,
        assertion: SignedAssertion<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_actor(user.into(), live, policy, assertion, now)
    }

    fn check_actor(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        policy: Option<Policy>,
        assertion: SignedAssertion<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        actor.require_direct_user(&self.binding)?;
        let policy = policy
            .filter(|p| p.tenant_id == self.binding.tenant_id)
            .ok_or(Denial::InvalidPolicy)?;
        // The watermark starts at zero and must have a representable successor.
        if now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidClock);
        }
        if assertion.binding != &self.binding
            || nonzero(Hash::new(assertion.rp_id_hash.into()))? != self.rp_id_hash
        {
            return Err(Denial::InvalidBinding);
        }

        let flags = assertion.flags;
        let eligible = flags & BE != 0;
        // Assertions exclude attested credential data and reserved bits.
        // BS can change, but only for a key registered with BE set.
        if flags & !(UP | UV | BE | BS | ED) != 0
            || flags & UP == 0
            || (flags & BS != 0 && !eligible)
            || eligible != self.backup_eligible
        {
            return Err(Denial::InvalidFlags);
        }
        if policy.require_phishing_resistant_mfa && flags & UV == 0 {
            return Err(Denial::UserVerificationRequired);
        }
        if eligible && !policy.allow_synced_passkeys {
            return Err(Denial::SyncedPasskeyDenied);
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RP: [u8; 32] = [7; 32];
    const POLICY: Policy = Policy {
        tenant_id: 1,
        require_phishing_resistant_mfa: true,
        allow_synced_passkeys: false,
    };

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

    fn key() -> Binding {
        Binding::new(1, actor().user_id, b"\x00\xff", Generation(3)).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Active,
        }
    }

    fn signed(binding: &Binding) -> SignedAssertion<'_> {
        SignedAssertion {
            binding,
            rp_id_hash: RP,
            flags: UP | UV,
        }
    }

    #[test]
    fn registration_requires_bounded_opaque_id_generation_and_nonzero_pin() {
        let owner = actor().user_id;
        for tenant in [-1, 0] {
            assert!(Binding::new(tenant, owner, &[1], Generation(1)).is_err());
        }
        assert!(Binding::new(1, owner, &[1], Generation(0)).is_err());
        assert!(Binding::new(1, owner, &[], Generation(1)).is_err());
        assert!(Binding::new(1, owner, &[1; MAX_CREDENTIAL_BYTES + 1], Generation(1)).is_err());
        assert!(Binding::new(1, owner, &[1; MAX_CREDENTIAL_BYTES], Generation(1)).is_ok());
        assert_eq!(
            Guard::new(key(), [0; 32], false).err(),
            Some(Denial::InvalidBinding)
        );
    }

    #[test]
    fn assertion_flag_matrix_enforces_presence_uv_and_registered_eligibility() {
        let binding = key();
        for registered_be in [false, true] {
            let mut guard = Guard::new(key(), RP, registered_be).unwrap();
            for require_uv in [false, true] {
                for allow_sync in [false, true] {
                    let policy = Policy {
                        require_phishing_resistant_mfa: require_uv,
                        allow_synced_passkeys: allow_sync,
                        ..POLICY
                    };
                    for flags in 0..=u8::MAX {
                        // Enumerate valid assertion bytes independently of the masks.
                        // Extensions may accompany any allowed combination.
                        let expected = match flags & 0x7f {
                            0x01 => !registered_be && !require_uv,
                            0x05 => !registered_be,
                            0x09 | 0x19 => registered_be && allow_sync && !require_uv,
                            0x0d | 0x1d => registered_be && allow_sync,
                            _ => false,
                        };
                        let proof = SignedAssertion {
                            flags,
                            ..signed(&binding)
                        };
                        let result =
                            guard.check_actor(actor(), live(&binding), Some(policy), proof, 0);
                        assert_eq!(result.is_ok(), expected, "flags={flags:#04x}");
                    }
                }
            }
        }
    }

    #[test]
    fn foreign_live_or_signed_binding_cannot_advance_latch_or_probe() {
        let binding = key();
        let owner = actor().user_id;
        let others = [
            Binding::new(2, owner, b"\x00\xff", Generation(3)).unwrap(),
            Binding::new(1, ActorId::new(9).unwrap(), b"\x00\xff", Generation(3)).unwrap(),
            Binding::new(1, owner, b"\x00\xfe", Generation(3)).unwrap(),
            Binding::new(1, owner, b"\x00\xff", Generation(4)).unwrap(),
        ];
        let mut guard = Guard::new(key(), RP, false).unwrap();
        for other in &others {
            let foreign = Live {
                binding: other,
                status: Status::Compromised,
            };
            assert_eq!(guard.observe(foreign), Err(Denial::InvalidBinding));
            assert_eq!(
                guard.check_actor(actor(), live(&binding), Some(POLICY), signed(other), 99),
                Err(Denial::InvalidBinding)
            );
        }
        for rp_id_hash in [[0; 32], [8; 32]] {
            let proof = SignedAssertion {
                rp_id_hash,
                ..signed(&binding)
            };
            assert_eq!(
                guard.check_actor(actor(), live(&binding), Some(POLICY), proof, 99),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            guard.check_actor(actor(), live(&binding), Some(POLICY), signed(&binding), 1),
            Ok(())
        );
        assert_eq!(
            guard.observe(Live {
                status: Status::Revoked,
                ..live(&binding)
            }),
            Err(Denial::Revoked)
        );
        for other in &others {
            assert_eq!(guard.observe(live(other)), Err(Denial::InvalidBinding));
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_actor_clock_policy_and_proof() {
        let binding = key();
        let mut bad = signed(&binding);
        bad.flags = 0;
        bad.rp_id_hash = [0; 32];
        let guest = Actor {
            guest: true,
            ..actor()
        };
        for (status, reason) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Compromised, Denial::Compromised),
        ] {
            for now in [-1, 0, i64::MAX] {
                let mut guard = Guard::new(key(), RP, false).unwrap();
                let terminal = Live {
                    status,
                    ..live(&binding)
                };
                assert_eq!(
                    guard.check_actor(guest, terminal, None, bad, now),
                    Err(reason)
                );
                for status in [
                    Status::Active,
                    Status::Disabled,
                    Status::Revoked,
                    Status::Compromised,
                ] {
                    let retry = Live {
                        status,
                        ..live(&binding)
                    };
                    assert_eq!(guard.observe(retry), Err(reason));
                    assert_eq!(
                        guard.check_actor(actor(), retry, None, bad, -1),
                        Err(reason)
                    );
                }
                assert_eq!(
                    guard.check_actor(actor(), live(&binding), Some(POLICY), signed(&binding), 1),
                    Err(reason)
                );
                assert_eq!(guard.last_now, 0);
            }
        }
    }

    #[test]
    fn only_current_direct_owner_can_advance_and_disable_is_transient() {
        let binding = key();
        let mut guard = Guard::new(key(), RP, false).unwrap();
        let check = |g: &mut Guard, who, state, now| {
            g.check_actor(who, state, Some(POLICY), signed(&binding), now)
        };
        let owner = actor();
        for denied in [
            Actor {
                tenant_id: None,
                ..owner
            },
            Actor {
                tenant_id: Some(2),
                ..owner
            },
            Actor {
                user_id: ActorId::new(9).unwrap(),
                ..owner
            },
            Actor {
                generation: Generation(0),
                ..owner
            },
            Actor {
                generation: Generation(4),
                ..owner
            },
            Actor {
                guest: true,
                ..owner
            },
            Actor {
                impersonated: true,
                ..owner
            },
            Actor {
                agent: true,
                ..owner
            },
        ] {
            assert_eq!(
                check(&mut guard, denied, live(&binding), 50),
                Err(Denial::Forbidden)
            );
        }
        let disabled = Live {
            status: Status::Disabled,
            ..live(&binding)
        };
        assert_eq!(
            check(&mut guard, owner, disabled, 50),
            Err(Denial::Forbidden)
        );
        assert_eq!(check(&mut guard, owner, live(&binding), 0), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_or_reset_watermark() {
        let binding = key();
        let mut guard = Guard::new(key(), RP, false).unwrap();
        let mut check =
            |policy, now| guard.check_actor(actor(), live(&binding), policy, signed(&binding), now);
        assert_eq!(check(Some(POLICY), -1), Err(Denial::InvalidClock));
        assert_eq!(check(Some(POLICY), 5), Ok(()));
        for policy in [
            None,
            Some(Policy {
                tenant_id: 2,
                ..POLICY
            }),
        ] {
            assert_eq!(check(policy, 99), Err(Denial::InvalidPolicy));
        }
        for now in [i64::MAX, 4, i64::MIN] {
            assert_eq!(check(Some(POLICY), now), Err(Denial::InvalidClock));
        }
        assert_eq!(check(Some(POLICY), 5), Ok(()));
        assert_eq!(check(Some(POLICY), i64::MAX - 1), Ok(()));
    }
}
