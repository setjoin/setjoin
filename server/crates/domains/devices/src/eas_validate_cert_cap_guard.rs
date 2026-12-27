//! Final ActiveSync ValidateCert check for one provisioned owner mailbox.
//! Serialize with policy and device changes. Replay committed stops before
//! serving after recovery. The host bounds decoding and path building with
//! the same limits and supplies fresh PKIX and CRL evidence for this request.
//! Never take verification results or expected pins from the client.
#![forbid(unsafe_code)]

pub use crate::eas_cert_enroll_guard::PublicKey;
pub use crate::eas_folder_sync_cap_guard::{Binding, Device};
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_sync::RemoteWipe;
use sha2::{digest::CtOutput, Sha256};

pub const MAX_CERTIFICATES: usize = 100;
pub const MAX_CHAIN_DEPTH: usize = 16;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Inclusive limits. Count every certificate across all paths, including
/// repeated issuers. Depth counts the leaf as one.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_certificates: usize,
    pub max_chain_depth: usize,
    pub require_crl: bool,
}

pub struct Access {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct_owner: bool,
}

impl Access {
    /// Refresh both sealed principals on each attempt.
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox_id: mailbox.mailbox(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
        }
    }

    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain_id != Some(binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (binding.enrollment.owner, binding.generation)
            || self.mailbox_actor != self.user
            || self.mailbox_id != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum SignatureDigest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Other,
}

/// Good requires a complete signature-verified issuer CRL covering this
/// certificate. Report failed or inconclusive checks as Unknown.
#[derive(Clone, Copy)]
pub enum CrlStatus {
    NotChecked,
    Unknown,
    Revoked,
    Good { this_update: i64, next_update: i64 },
}

#[derive(Clone, Copy)]
pub struct Certificate {
    pub key: PublicKey,
    pub signature_digest: SignatureDigest,
    /// SHA-256 of the complete DER SubjectPublicKeyInfo.
    pub spki_sha256: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
    pub crl: CrlStatus,
}

/// One complete leaf-first path per requested certificate in wire order.
/// The server verifies signatures, purpose and trust against its configured
/// anchor and resolves the expected leaf pin independently for this binding.
#[derive(Clone, Copy)]
pub struct Chain<'a> {
    pub binding: Binding,
    pub certificates: &'a [Certificate],
    pub verified_path: bool,
    pub expected_leaf_spki_sha256: [u8; 32],
}

pub struct Request<'a> {
    pub chains: &'a [Chain<'a>],
    /// A client CheckCRL can strengthen the tenant requirement.
    pub check_crl: bool,
}

/// One result per requested leaf, released only for a fully admitted batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    CrlVerified,
    CrlSkipped,
}

/// Fixed audit codes. A revoked validation target denies this request only.
/// Only committed device evidence can permanently close a partnership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    Quarantined,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    EmptyRequest,
    TooManyCertificates,
    ChainTooDeep,
    InvalidChain,
    InvalidValidity,
    WeakKey,
    WeakSignature,
    InvalidDigest,
    PinMismatch,
    CertificateRevoked,
    RevocationUnknown,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            last_now: 0,
        })
    }

    /// Deliver committed events even without a request. A wipe supersedes
    /// revocation. Quarantine, missing state and blocks deny only this call.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if self.closed.is_none() && device.state == Some(State::Revoked) {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        match device.state {
            Some(State::Allowed) => Ok(()),
            Some(State::Quarantined) => Err(Denial::Quarantined),
            _ => Err(Denial::DeviceNotAllowed),
        }
    }

    /// Supply nondecreasing server Unix seconds. No partial results or
    /// clock changes escape a failed batch.
    pub fn admit(
        &mut self,
        device: Device,
        access: Access,
        policy: Policy,
        request: Request<'_>,
        now: i64,
    ) -> Result<Vec<Admission>, Denial> {
        self.observe(device)?;
        access.require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_CERTIFICATES).contains(&policy.max_certificates)
            || !(1..=MAX_CHAIN_DEPTH).contains(&policy.max_chain_depth)
        {
            return Err(Denial::InvalidPolicy);
        }
        if request.chains.is_empty() {
            return Err(Denial::EmptyRequest);
        }
        if request.chains.len() > policy.max_certificates {
            return Err(Denial::TooManyCertificates);
        }
        let mut remaining = policy.max_certificates;
        for chain in request.chains {
            if chain.binding != self.binding {
                return Err(Denial::BindingMismatch);
            }
            if chain.certificates.is_empty() || !chain.verified_path {
                return Err(Denial::InvalidChain);
            }
            if chain.certificates.len() > policy.max_chain_depth {
                return Err(Denial::ChainTooDeep);
            }
            remaining = remaining
                .checked_sub(chain.certificates.len())
                .ok_or(Denial::TooManyCertificates)?;
        }

        let mut results = Vec::new();
        results
            .try_reserve_exact(request.chains.len())
            .map_err(|_| Denial::Capacity)?;
        for chain in request.chains {
            results.push(chain.check(policy.require_crl || request.check_crl, now)?);
        }
        self.last_now = now;
        Ok(results)
    }
}

fn digest(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let value = CtOutput::<Sha256>::new(bytes.into());
    if value == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(value)
}

impl Chain<'_> {
    fn check(&self, require_crl: bool, now: i64) -> Result<Admission, Denial> {
        let pin = digest(self.expected_leaf_spki_sha256)?;
        let mut result = Admission::CrlVerified;
        for (depth, cert) in self.certificates.iter().enumerate() {
            let spki = digest(cert.spki_sha256)?;
            if depth == 0 && spki != pin {
                return Err(Denial::PinMismatch);
            }
            if !matches!(
                cert.key,
                PublicKey::Rsa { bits: 2048.. }
                    | PublicKey::P256
                    | PublicKey::P384
                    | PublicKey::Ed25519
            ) {
                return Err(Denial::WeakKey);
            }
            if !matches!(
                cert.signature_digest,
                SignatureDigest::Sha256 | SignatureDigest::Sha384 | SignatureDigest::Sha512
            ) {
                return Err(Denial::WeakSignature);
            }
            if cert.not_before < 0
                || cert.not_after <= cert.not_before
                || !(cert.not_before..=cert.not_after).contains(&now)
            {
                return Err(Denial::InvalidValidity);
            }
            match cert.crl {
                CrlStatus::Good {
                    this_update,
                    next_update,
                } if this_update >= 0 && (this_update..next_update).contains(&now) => {}
                CrlStatus::NotChecked if !require_crl => result = Admission::CrlSkipped,
                CrlStatus::Revoked => return Err(Denial::CertificateRevoked),
                _ => return Err(Denial::RevocationUnknown),
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_certificates: 4,
        max_chain_depth: 2,
        require_crl: true,
    };
    const LEAF: Certificate = Certificate {
        key: PublicKey::Rsa { bits: 2048 },
        signature_digest: SignatureDigest::Sha256,
        spki_sha256: [7; 32],
        not_before: 0,
        not_after: 100,
        crl: CrlStatus::Good {
            this_update: 0,
            next_update: 101,
        },
    };
    const ISSUER: Certificate = Certificate {
        key: PublicKey::P384,
        signature_digest: SignatureDigest::Sha384,
        spki_sha256: [8; 32],
        ..LEAF
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            mailbox_id: MailboxId::new(5).unwrap(),
            generation: Generation(6),
        }
    }

    fn device() -> Device {
        Device {
            binding: binding(),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn access() -> Access {
        let b = binding();
        let owner = (b.enrollment.owner, b.generation);
        Access {
            domain_id: Some(b.tenant_id),
            user: owner,
            mailbox_actor: owner,
            mailbox_id: b.mailbox_id,
            direct_owner: true,
        }
    }

    fn chain(certificates: &[Certificate]) -> Chain<'_> {
        Chain {
            binding: binding(),
            certificates,
            verified_path: true,
            expected_leaf_spki_sha256: LEAF.spki_sha256,
        }
    }

    fn request<'a>(chains: &'a [Chain<'a>]) -> Request<'a> {
        Request {
            chains,
            check_crl: false,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding()).unwrap()
    }

    fn batch(chains: &[Chain<'_>]) -> Result<Vec<Admission>, Denial> {
        guard().admit(device(), access(), POLICY, request(chains), 10)
    }

    fn one(g: &mut Guard, now: i64) -> Result<Vec<Admission>, Denial> {
        g.admit(device(), access(), POLICY, request(&[chain(&[LEAF])]), now)
    }

    #[test]
    fn foreign_evidence_can_neither_set_nor_read_a_fence() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(Denial::BindingMismatch)));
        }
        for foreign in [
            Binding { tenant_id: 9, ..b },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(ActorId::new(9).unwrap(), 3, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 9, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 3, 9).unwrap(),
                ..b
            },
        ] {
            let mut g = guard();
            let wipe = Device {
                binding: foreign,
                remote_wipe: RemoteWipe::Pending,
                ..device()
            };
            assert_eq!(g.observe(wipe), Err(Denial::BindingMismatch));
            assert!(one(&mut g, 0).is_ok());
            assert_eq!(
                batch(&[Chain {
                    binding: foreign,
                    ..chain(&[LEAF])
                }]),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                g.observe(Device {
                    state: Some(State::Revoked),
                    ..device()
                }),
                Err(Denial::Revoked)
            );
            assert_eq!(g.observe(wipe), Err(Denial::BindingMismatch));
            assert_eq!(one(&mut g, 0), Err(Denial::Revoked));
        }
    }

    #[test]
    fn only_direct_matching_owners_are_eligible() {
        let other = (ActorId::new(9).unwrap(), binding().generation);
        let zero = (binding().enrollment.owner, Generation(0));
        let stale = (binding().enrollment.owner, Generation(5));
        for denied in [
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(9),
                ..access()
            },
            Access {
                direct_owner: false,
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..access()
            },
            Access {
                user: other,
                mailbox_actor: other,
                ..access()
            },
            Access {
                user: zero,
                mailbox_actor: zero,
                ..access()
            },
            Access {
                user: stale,
                mailbox_actor: stale,
                ..access()
            },
            Access {
                mailbox_actor: other,
                ..access()
            },
            Access {
                mailbox_actor: stale,
                ..access()
            },
        ] {
            let mut g = guard();
            assert_eq!(
                g.admit(device(), denied, POLICY, request(&[chain(&[LEAF])]), 20),
                Err(Denial::Forbidden)
            );
            assert!(one(&mut g, 0).is_ok());
        }
    }

    #[test]
    fn stops_precede_authorization_clock_policy_and_transient_state() {
        let mut g = guard();
        let revoked = Device {
            state: Some(State::Revoked),
            ..device()
        };
        let quarantined = Device {
            state: Some(State::Quarantined),
            ..device()
        };
        let bad = Policy {
            max_certificates: 0,
            ..POLICY
        };
        let denied = || Access {
            direct_owner: false,
            ..access()
        };
        assert_eq!(g.observe(quarantined), Err(Denial::Quarantined));
        for state in [None, Some(State::Blocked)] {
            assert_eq!(
                g.observe(Device { state, ..device() }),
                Err(Denial::DeviceNotAllowed)
            );
        }
        assert!(one(&mut g, 1).is_ok());
        assert_eq!(
            g.admit(revoked, denied(), bad, request(&[]), -1),
            Err(Denial::Revoked)
        );
        assert_eq!(g.observe(quarantined), Err(Denial::Revoked));
        assert_eq!(one(&mut g, -1), Err(Denial::Revoked));
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..revoked
        };
        assert_eq!(
            g.admit(wipe, denied(), bad, request(&[]), i64::MAX),
            Err(Denial::WipeFenced)
        );
        assert_eq!(g.observe(revoked), Err(Denial::WipeFenced));
        assert_eq!(one(&mut g, 1), Err(Denial::WipeFenced));
    }

    #[test]
    fn all_wipe_phases_permanently_override_revocation() {
        for remote_wipe in [RemoteWipe::Pending, RemoteWipe::Acked, RemoteWipe::Wiped] {
            let mut g = guard();
            let live = Device {
                remote_wipe,
                state: Some(State::Revoked),
                ..device()
            };
            assert_eq!(g.observe(live), Err(Denial::WipeFenced));
            assert_eq!(g.observe(device()), Err(Denial::WipeFenced));
        }
        for state in [
            State::WipeRequested(None),
            State::WipeAcknowledged(WipeLevel::Account),
            State::WipeExecuted(WipeLevel::Device),
        ] {
            let mut g = guard();
            assert_eq!(
                g.observe(Device {
                    state: Some(state),
                    ..device()
                }),
                Err(Denial::WipeFenced)
            );
            assert_eq!(one(&mut g, 0), Err(Denial::WipeFenced));
        }
    }

    #[test]
    fn invalid_policy_and_clock_cannot_advance_the_floor() {
        let mut g = guard();
        for policy in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                max_certificates: 0,
                ..POLICY
            },
            Policy {
                max_certificates: MAX_CERTIFICATES + 1,
                ..POLICY
            },
            Policy {
                max_chain_depth: 0,
                ..POLICY
            },
            Policy {
                max_chain_depth: MAX_CHAIN_DEPTH + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(device(), access(), policy, request(&[chain(&[LEAF])]), 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(one(&mut g, now), Err(Denial::InvalidClock));
        }
        assert!(one(&mut g, 0).is_ok());
        assert!(one(&mut g, 10).is_ok());
        assert!(one(&mut g, 10).is_ok());
        assert_eq!(one(&mut g, 9), Err(Denial::InvalidClock));
    }

    #[test]
    fn limits_count_actual_paths_and_repeats_before_validation() {
        let pair = chain(&[LEAF, ISSUER]);
        assert_eq!(batch(&[]), Err(Denial::EmptyRequest));
        assert_eq!(batch(&[chain(&[])]), Err(Denial::InvalidChain));
        assert_eq!(
            batch(&[Chain {
                verified_path: false,
                ..pair
            }]),
            Err(Denial::InvalidChain)
        );
        assert_eq!(batch(&[pair; 2]), Ok(vec![Admission::CrlVerified; 2]));
        assert_eq!(batch(&[pair; 3]), Err(Denial::TooManyCertificates));
        assert_eq!(
            batch(&[chain(&[LEAF]); 5]),
            Err(Denial::TooManyCertificates)
        );
        assert_eq!(
            batch(&[chain(&[LEAF, ISSUER, ISSUER])]),
            Err(Denial::ChainTooDeep)
        );
        let max = Policy {
            max_certificates: MAX_CERTIFICATES,
            max_chain_depth: MAX_CHAIN_DEPTH,
            ..POLICY
        };
        for chains in [
            &[chain(&[LEAF]); MAX_CERTIFICATES][..],
            &[chain(&[LEAF; MAX_CHAIN_DEPTH])][..],
        ] {
            assert_eq!(
                guard().admit(device(), access(), max, request(chains), 0),
                Ok(vec![Admission::CrlVerified; chains.len()])
            );
        }
    }

    #[test]
    fn weak_leaf_or_issuer_denies_the_whole_batch() {
        for signature_digest in [
            SignatureDigest::Md5,
            SignatureDigest::Sha1,
            SignatureDigest::Other,
        ] {
            let weak = Certificate {
                signature_digest,
                ..LEAF
            };
            assert_eq!(batch(&[chain(&[weak])]), Err(Denial::WeakSignature));
            assert_eq!(batch(&[chain(&[LEAF, weak])]), Err(Denial::WeakSignature));
        }
        for key in [
            PublicKey::Rsa { bits: 0 },
            PublicKey::Rsa { bits: 2047 },
            PublicKey::Other,
        ] {
            let weak = Certificate { key, ..LEAF };
            assert_eq!(batch(&[chain(&[weak])]), Err(Denial::WeakKey));
            assert_eq!(
                batch(&[chain(&[LEAF]), chain(&[LEAF, weak])]),
                Err(Denial::WeakKey)
            );
        }
    }

    #[test]
    fn only_the_leaf_can_match_the_independent_nonzero_pin() {
        let pair = chain(&[LEAF, ISSUER]);
        assert_eq!(
            batch(&[Chain {
                expected_leaf_spki_sha256: ISSUER.spki_sha256,
                ..pair
            }]),
            Err(Denial::PinMismatch)
        );
        assert_eq!(
            batch(&[Chain {
                expected_leaf_spki_sha256: [0; 32],
                ..pair
            }]),
            Err(Denial::InvalidDigest)
        );
        let zero = Certificate {
            spki_sha256: [0; 32],
            ..LEAF
        };
        assert_eq!(batch(&[chain(&[zero])]), Err(Denial::InvalidDigest));
        assert_eq!(batch(&[chain(&[LEAF, zero])]), Err(Denial::InvalidDigest));
    }

    #[test]
    fn both_crl_requirements_apply_to_every_certificate() {
        let optional = Policy {
            require_crl: false,
            ..POLICY
        };
        let unchecked = Certificate {
            crl: CrlStatus::NotChecked,
            ..ISSUER
        };
        let path = [LEAF, unchecked];
        let chains = [chain(&[LEAF]), chain(&path)];
        assert_eq!(batch(&chains), Err(Denial::RevocationUnknown));
        let mut g = guard();
        assert_eq!(
            g.admit(
                device(),
                access(),
                optional,
                Request {
                    check_crl: true,
                    chains: &chains
                },
                10
            ),
            Err(Denial::RevocationUnknown)
        );
        assert_eq!(
            g.admit(device(), access(), optional, request(&chains), 0),
            Ok(vec![Admission::CrlVerified, Admission::CrlSkipped])
        );
        for crl in [
            CrlStatus::Unknown,
            CrlStatus::Good {
                this_update: -1,
                next_update: 20,
            },
            CrlStatus::Good {
                this_update: 11,
                next_update: 20,
            },
            CrlStatus::Good {
                this_update: 0,
                next_update: 10,
            },
        ] {
            assert_eq!(
                batch(&[chain(&[Certificate { crl, ..LEAF }])]),
                Err(Denial::RevocationUnknown)
            );
        }
        let revoked = Certificate {
            crl: CrlStatus::Revoked,
            ..LEAF
        };
        assert_eq!(
            g.admit(
                device(),
                access(),
                optional,
                request(&[chain(&[revoked])]),
                10
            ),
            Err(Denial::CertificateRevoked)
        );
        assert!(one(&mut g, 1).is_ok());
    }

    #[test]
    fn validity_is_inclusive_and_checked_on_issuers_too() {
        assert!(one(&mut guard(), 100).is_ok());
        for (not_before, not_after) in [(-1, 20), (10, 10), (11, 20), (0, 9)] {
            let invalid = Certificate {
                not_before,
                not_after,
                ..ISSUER
            };
            assert_eq!(
                batch(&[chain(&[LEAF, invalid])]),
                Err(Denial::InvalidValidity)
            );
        }
    }
}
