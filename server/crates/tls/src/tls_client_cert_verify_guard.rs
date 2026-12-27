//! Additional admission after rustls verifies the client path and CertificateVerify.
//! Serialize all attempts and authoritative status events for a listener generation
//! through one guard. Restore its floor and terminal history before reuse after
//! state loss. Never treat failed verification or missing evidence on resumption
//! as an empty Certificate message.
//!
//! Resolve the listener and principal locally. Use the same handshake for both
//! verifier proofs, the selected path, leaf SPKI and actual signature scheme.
//! Report terminal events even if extraction fails. Only dispatch after Finished.
#![forbid(unsafe_code)]

pub use crate::tls_client_cert_eku_guard::{Certificate, ExtendedKeyUsage, MAX_CHAIN_DEPTH};
use crate::tls_session_ticket_key_guard::Checks;
pub use crate::tls_session_ticket_rot_guard::{Binding, Generation};
use rustls::{
    client::danger::HandshakeSignatureValid, server::danger::ClientCertVerified, ProtocolVersion,
    SignatureScheme,
};

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub mandatory: bool,
    /// Leaf plus intermediates, excluding the local anchor.
    pub max_chain_depth: usize,
}

#[derive(Clone, Copy, Default)]
pub enum State {
    Active,
    Quarantined,
    #[default]
    Unknown,
}

/// Independent authoritative signals for the listener generation.
#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
}

/// Trusted registration for the intended principal. Supply the sealed user's
/// domain_id() and SHA-256 of the registered DER SubjectPublicKeyInfo.
#[derive(Clone, Copy)]
pub struct MappedPrincipal {
    pub binding: Binding,
    pub principal_id: i64,
    pub domain_id: Option<i64>,
    pub spki_sha256: [u8; 32],
}

/// Complete leaf-first path and proof of possession from the verifier.
/// Reject malformed or duplicate extensions before constructing these facts.
#[derive(Clone, Copy)]
pub struct VerifiedChain<'a> {
    pub binding: Binding,
    pub path: &'a [Certificate],
    pub path_verified: &'a ClientCertVerified,
    pub signature_verified: &'a HandshakeSignatureValid,
    pub version: ProtocolVersion,
    /// CertificateVerify scheme, independent of the certificate issuer's signature.
    pub scheme: SignatureScheme,
    pub leaf_spki_sha256: [u8; 32],
    pub principal: MappedPrincipal,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// No client identity or principal privileges.
    Anonymous,
    /// Valid only for the supplied mapped principal.
    Authenticated,
}

/// Internal diagnostics only. Return a uniform refusal to peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    Compromised,
    Revoked,
    Unavailable,
    InvalidClock,
    InvalidPolicy,
    MissingCertificate,
    InvalidDepth,
    InvalidValidity,
    InvalidPath,
    ClientAuthRequired,
    SignatureRejected,
    InvalidPrincipal,
    PinMismatch,
}

fn allowed(version: ProtocolVersion, scheme: SignatureScheme) -> bool {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    use SignatureScheme::*;

    // Exact provider schemes only. RFC 8446 excludes PKCS#1 v1.5 from
    // CertificateVerify even when permitted for a certificate signature.
    match scheme {
        RSA_PSS_SHA256
        | RSA_PSS_SHA384
        | RSA_PSS_SHA512
        | ECDSA_NISTP256_SHA256
        | ECDSA_NISTP384_SHA384
        | ECDSA_NISTP521_SHA512
        | ED25519 => {
            matches!(version, TLSv1_2 | TLSv1_3)
        }
        RSA_PKCS1_SHA256 | RSA_PKCS1_SHA384 | RSA_PKCS1_SHA512 => version == TLSv1_2,
        _ => false,
    }
}

pub struct Guard<C> {
    held_floor: Policy,
    checks: C,
    terminal: Option<Error>,
    last_now: i64,
}

impl<C: Checks> Guard<C> {
    /// Use [`crate::tls_session_ticket_key_checks!`] in the host for full-width
    /// RustCrypto `CtOutput<Sha256>` comparisons, including both zero checks.
    pub fn new(initial: Policy, checks: C) -> Result<Self, Error> {
        let binding = initial.binding;
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Error::InvalidBinding);
        }
        if !(1..=MAX_CHAIN_DEPTH).contains(&initial.max_chain_depth) {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            held_floor: initial,
            checks,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless status update. Compromise outranks revocation in either
    /// delivery order. Success alone never grants access.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Error> {
        if binding != self.held_floor.binding {
            return Err(Error::BindingMismatch);
        }
        if evidence.compromised {
            self.terminal = Some(Error::Compromised);
        } else if evidence.revoked {
            self.terminal.get_or_insert(Error::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !matches!(evidence.state, State::Active) {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    /// Supply nondecreasing UTC Unix seconds. Only an explicit absence of
    /// client certificates may be passed as `None` on an optional listener.
    pub fn authorize(
        &mut self,
        binding: Binding,
        evidence: Evidence,
        policy: Policy,
        chain: Option<&VerifiedChain<'_>>,
        now: i64,
    ) -> Result<Decision, Error> {
        self.observe(binding, evidence)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        if policy.binding != binding || !(1..=MAX_CHAIN_DEPTH).contains(&policy.max_chain_depth) {
            return Err(Error::InvalidPolicy);
        }
        if let Some(chain) = chain {
            let principal = &chain.principal;
            if chain.binding != binding || principal.binding != binding {
                return Err(Error::BindingMismatch);
            }
            if principal.principal_id <= 0 || principal.domain_id != Some(binding.tenant_id) {
                return Err(Error::InvalidPrincipal);
            }
        }

        // A failed presentation must not undo a valid tightening or allow
        // clock rollback to revive an expired path.
        self.held_floor.mandatory |= policy.mandatory;
        self.held_floor.max_chain_depth =
            self.held_floor.max_chain_depth.min(policy.max_chain_depth);
        self.last_now = now;

        match chain {
            Some(chain) => self.verify(chain, now),
            None if self.held_floor.mandatory => Err(Error::MissingCertificate),
            None => Ok(Decision::Anonymous),
        }
    }

    fn verify(&self, chain: &VerifiedChain<'_>, now: i64) -> Result<Decision, Error> {
        if chain.path.len() > self.held_floor.max_chain_depth {
            return Err(Error::InvalidDepth);
        }
        let (leaf, intermediates) = chain.path.split_first().ok_or(Error::MissingCertificate)?;
        if !allowed(chain.version, chain.scheme) {
            return Err(Error::SignatureRejected);
        }
        if leaf.is_ca || !leaf.digital_signature || intermediates.iter().any(|cert| !cert.is_ca) {
            return Err(Error::InvalidPath);
        }
        if !matches!(leaf.eku, ExtendedKeyUsage::ClientAuth) {
            return Err(Error::ClientAuthRequired);
        }
        for cert in chain.path {
            if cert.not_before < 0 || !(cert.not_before..=cert.not_after).contains(&now) {
                return Err(Error::InvalidValidity);
            }
        }
        let pin = &chain.principal.spki_sha256;
        let presented = &chain.leaf_spki_sha256;
        if self.checks.same_digest(pin, &[0; 32])
            | self.checks.same_digest(presented, &[0; 32])
            | !self.checks.same_digest(pin, presented)
        {
            return Err(Error::PinMismatch);
        }
        Ok(Decision::Authenticated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::ProtocolVersion::{TLSv1_2, TLSv1_3};
    use rustls::SignatureScheme::*;
    use std::cell::Cell;

    const LOCAL: Binding = Binding {
        tenant_id: 7,
        listener_id: 123456789,
        generation: Generation(2),
    };
    const OPTIONAL: Policy = Policy {
        binding: LOCAL,
        mandatory: false,
        max_chain_depth: MAX_CHAIN_DEPTH,
    };
    const REQUIRED: Policy = Policy {
        mandatory: true,
        ..OPTIONAL
    };
    const ACTIVE: Evidence = Evidence {
        state: State::Active,
        compromised: false,
        revoked: false,
    };
    const LEAF: Certificate = Certificate {
        is_ca: false,
        eku: ExtendedKeyUsage::ClientAuth,
        digital_signature: true,
        not_before: 10,
        not_after: 20,
    };
    const CA: Certificate = Certificate {
        is_ca: true,
        eku: ExtendedKeyUsage::Absent,
        ..LEAF
    };
    const PIN: [u8; 32] = [0xa5; 32];

    #[derive(Default)]
    struct TestChecks(Cell<usize>);

    impl Checks for TestChecks {
        fn same_digest(&self, a: &[u8; 32], b: &[u8; 32]) -> bool {
            self.0.set(self.0.get() + 1);
            a == b
        }

        fn sha256(&self, _: &[u8]) -> [u8; 32] {
            panic!("expected only precomputed hashes")
        }
    }

    fn guard() -> Guard<TestChecks> {
        Guard::new(OPTIONAL, TestChecks::default()).unwrap()
    }

    struct Proofs(ClientCertVerified, HandshakeSignatureValid);

    impl Proofs {
        fn fixture() -> Self {
            Self(
                ClientCertVerified::assertion(),
                HandshakeSignatureValid::assertion(),
            )
        }

        fn chain(&self) -> VerifiedChain<'_> {
            VerifiedChain {
                binding: LOCAL,
                path: &[LEAF],
                path_verified: &self.0,
                signature_verified: &self.1,
                version: TLSv1_3,
                scheme: RSA_PSS_SHA256,
                leaf_spki_sha256: PIN,
                principal: MappedPrincipal {
                    binding: LOCAL,
                    principal_id: 31,
                    domain_id: Some(LOCAL.tenant_id),
                    spki_sha256: PIN,
                },
            }
        }
    }

    fn check(chain: &VerifiedChain<'_>) -> Result<Decision, Error> {
        guard().authorize(LOCAL, ACTIVE, OPTIONAL, Some(chain), 10)
    }

    #[test]
    fn certificate_verify_uses_exact_modern_schemes_for_the_negotiated_version() {
        let proofs = Proofs::fixture();
        let mut chain = proofs.chain();
        for version in [TLSv1_2, TLSv1_3] {
            chain.version = version;
            for scheme in [
                RSA_PSS_SHA256,
                RSA_PSS_SHA384,
                RSA_PSS_SHA512,
                ECDSA_NISTP256_SHA256,
                ECDSA_NISTP384_SHA384,
                ECDSA_NISTP521_SHA512,
                ED25519,
            ] {
                chain.scheme = scheme;
                assert_eq!(check(&chain), Ok(Decision::Authenticated));
            }
            for scheme in [RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512] {
                chain.scheme = scheme;
                let expected = if version == TLSv1_2 {
                    Ok(Decision::Authenticated)
                } else {
                    Err(Error::SignatureRejected)
                };
                assert_eq!(check(&chain), expected);
            }
            // MD5, RSA-SHA1 (RSA-PKCS1-SHA1), ECDSA-SHA1, every legacy
            // DSA pair, SHA-224, reserved and unrecognized schemes.
            for code in [
                0x0101, 0x0102, 0x0103, 0x0201, 0x0202, 0x0203, 0x0301, 0x0302, 0x0303, 0x0402,
                0x0502, 0x0602, 0, 0xffff,
            ] {
                chain.scheme = SignatureScheme::from(code);
                assert_eq!(check(&chain), Err(Error::SignatureRejected));
            }
        }
        chain.scheme = ED25519;
        chain.version = ProtocolVersion::TLSv1_1;
        assert_eq!(check(&chain), Err(Error::SignatureRejected));
    }

    #[test]
    fn only_an_explicit_absence_can_be_anonymous_and_tightening_survives_refusal() {
        let proofs = Proofs::fixture();
        let mut chain = proofs.chain();
        chain.path = &[];
        assert_eq!(check(&chain), Err(Error::MissingCertificate));
        let mut g = guard();
        assert_eq!(
            g.authorize(LOCAL, ACTIVE, OPTIONAL, None, 0),
            Ok(Decision::Anonymous)
        );
        let strict = Policy {
            max_chain_depth: 1,
            ..REQUIRED
        };
        for policy in [strict, OPTIONAL] {
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, policy, None, 10),
                Err(Error::MissingCertificate)
            );
        }
        chain.path = &[LEAF, CA];
        assert_eq!(
            g.authorize(LOCAL, ACTIVE, OPTIONAL, Some(&chain), 10),
            Err(Error::InvalidDepth)
        );
        assert_eq!(
            g.authorize(LOCAL, ACTIVE, OPTIONAL, Some(&proofs.chain()), 10),
            Ok(Decision::Authenticated)
        );
        let mut required = Guard::new(REQUIRED, TestChecks::default()).unwrap();
        assert_eq!(
            required.authorize(LOCAL, ACTIVE, OPTIONAL, None, 0),
            Err(Error::MissingCertificate)
        );
    }

    #[test]
    fn invalid_policy_and_clock_cannot_change_either_watermark() {
        let mut g = guard();
        assert_eq!(
            g.authorize(LOCAL, ACTIVE, OPTIONAL, None, 5),
            Ok(Decision::Anonymous)
        );
        for max_chain_depth in [0, MAX_CHAIN_DEPTH + 1, usize::MAX] {
            let policy = Policy {
                max_chain_depth,
                ..REQUIRED
            };
            assert!(matches!(
                Guard::new(policy, TestChecks::default()),
                Err(Error::InvalidPolicy)
            ));
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, policy, None, 40),
                Err(Error::InvalidPolicy)
            );
        }
        let strict = Policy {
            max_chain_depth: 1,
            ..REQUIRED
        };
        for now in [i64::MIN, -1, 4, i64::MAX] {
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, strict, None, now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!(g.last_now, 5);
        assert_eq!(g.held_floor.max_chain_depth, MAX_CHAIN_DEPTH);
        assert_eq!(
            g.authorize(LOCAL, ACTIVE, OPTIONAL, None, 5),
            Ok(Decision::Anonymous)
        );
    }

    #[test]
    fn inclusive_validity_on_every_member_and_no_rollback_after_expiry() {
        let proofs = Proofs::fixture();
        let mut chain = proofs.chain();
        for path in [[LEAF].as_slice(), [LEAF, CA].as_slice()] {
            chain.path = path;
            let mut g = guard();
            for now in [9, 10, 20, 21] {
                let expected = if matches!(now, 10 | 20) {
                    Ok(Decision::Authenticated)
                } else {
                    Err(Error::InvalidValidity)
                };
                assert_eq!(
                    g.authorize(LOCAL, ACTIVE, REQUIRED, Some(&chain), now),
                    expected
                );
            }
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, REQUIRED, Some(&chain), 20),
                Err(Error::InvalidClock)
            );
        }
        for (not_before, not_after) in [(-1, 10), (11, 10), (11, 20), (0, 9)] {
            let path = [
                LEAF,
                Certificate {
                    not_before,
                    not_after,
                    ..CA
                },
            ];
            assert_eq!(
                check(&VerifiedChain {
                    path: &path,
                    ..proofs.chain()
                }),
                Err(Error::InvalidValidity)
            );
        }
        let instant = [Certificate {
            not_after: 10,
            ..LEAF
        }];
        assert_eq!(
            check(&VerifiedChain {
                path: &instant,
                ..proofs.chain()
            }),
            Ok(Decision::Authenticated)
        );
    }

    #[test]
    fn requires_explicit_leaf_client_auth_and_a_bounded_signing_path() {
        let proofs = Proofs::fixture();
        for eku in [
            ExtendedKeyUsage::Absent,
            ExtendedKeyUsage::Empty,
            ExtendedKeyUsage::ServerAuthOnly,
            ExtendedKeyUsage::Other,
        ] {
            let path = [Certificate { eku, ..LEAF }];
            assert_eq!(
                check(&VerifiedChain {
                    path: &path,
                    ..proofs.chain()
                }),
                Err(Error::ClientAuthRequired)
            );
        }
        let unsigned = Certificate {
            digital_signature: false,
            ..LEAF
        };
        for path in [
            [CA].as_slice(),
            [unsigned].as_slice(),
            [LEAF, LEAF].as_slice(),
        ] {
            assert_eq!(
                check(&VerifiedChain {
                    path,
                    ..proofs.chain()
                }),
                Err(Error::InvalidPath)
            );
        }
        let mut chain = proofs.chain();
        chain.path = &[LEAF, CA, CA, CA, CA];
        assert_eq!(check(&chain), Ok(Decision::Authenticated));
        chain.path = &[LEAF; MAX_CHAIN_DEPTH + 1];
        assert_eq!(check(&chain), Err(Error::InvalidDepth));
    }

    #[test]
    fn rejects_invalid_or_unscoped_principals_before_changing_policy_or_time() {
        let proofs = Proofs::fixture();
        let mut chain = proofs.chain();
        let mut g = guard();
        for (id, domain) in [(0, Some(7)), (-1, Some(7)), (31, None), (31, Some(8))] {
            chain.principal.principal_id = id;
            chain.principal.domain_id = domain;
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, REQUIRED, Some(&chain), 20),
                Err(Error::InvalidPrincipal)
            );
        }
        assert_eq!(g.checks.0.get(), 0);
        assert_eq!(
            g.authorize(LOCAL, ACTIVE, OPTIONAL, None, 0),
            Ok(Decision::Anonymous)
        );
    }

    #[test]
    fn compares_all_pin_bytes_and_both_zero_sentinels_through_host_checks() {
        let proofs = Proofs::fixture();
        let mut chain = proofs.chain();
        for (index, _) in PIN.iter().enumerate() {
            let mut wrong = PIN;
            wrong[index] ^= 1;
            chain.leaf_spki_sha256 = wrong;
            assert_eq!(check(&chain), Err(Error::PinMismatch));
        }
        let zero = [0; 32];
        for (presented, registered) in [(PIN, zero), (zero, PIN), (zero, zero), (PIN, PIN)] {
            chain.leaf_spki_sha256 = presented;
            chain.principal.spki_sha256 = registered;
            let mut g = guard();
            let result = g.authorize(LOCAL, ACTIVE, REQUIRED, Some(&chain), 10);
            assert_eq!(g.checks.0.get(), 3);
            if presented == PIN && registered == PIN {
                assert_eq!(result, Ok(Decision::Authenticated));
            } else {
                assert_eq!(format!("{result:?}"), "Err(PinMismatch)");
            }
        }
    }

    const REVOKED: Evidence = Evidence {
        revoked: true,
        ..ACTIVE
    };
    const COMPROMISED: Evidence = Evidence {
        compromised: true,
        ..ACTIVE
    };

    #[test]
    fn validates_binding_before_admission_and_before_setting_or_reading_latches() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..LOCAL
            },
            Binding {
                tenant_id: 0,
                ..LOCAL
            },
            Binding {
                listener_id: 0,
                ..LOCAL
            },
            Binding {
                generation: Generation(0),
                ..LOCAL
            },
        ] {
            let policy = Policy {
                binding,
                ..REQUIRED
            };
            assert!(matches!(
                Guard::new(policy, TestChecks::default()),
                Err(Error::InvalidBinding)
            ));
        }
        let proofs = Proofs::fixture();
        for other in [
            Binding {
                tenant_id: 8,
                ..LOCAL
            },
            Binding {
                listener_id: 1,
                ..LOCAL
            },
            Binding {
                generation: Generation(1),
                ..LOCAL
            },
        ] {
            let mut g = guard();
            assert_eq!(
                g.authorize(other, COMPROMISED, REQUIRED, None, -1),
                Err(Error::BindingMismatch)
            );
            let policy = Policy {
                binding: other,
                ..REQUIRED
            };
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, policy, None, 20),
                Err(Error::InvalidPolicy)
            );
            let mut chain = proofs.chain();
            chain.binding = other;
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, REQUIRED, Some(&chain), 20),
                Err(Error::BindingMismatch)
            );
            chain.binding = LOCAL;
            chain.principal.binding = other;
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, REQUIRED, Some(&chain), 20),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, OPTIONAL, None, 0),
                Ok(Decision::Anonymous)
            );
            assert_eq!(g.observe(LOCAL, REVOKED), Err(Error::Revoked));
            assert_eq!(g.observe(other, COMPROMISED), Err(Error::BindingMismatch));
            assert_eq!(g.observe(LOCAL, ACTIVE), Err(Error::Revoked));
        }
    }

    #[test]
    fn terminal_evidence_beats_bad_clock_policy_and_status_and_can_only_escalate() {
        let invalid = Policy {
            max_chain_depth: 0,
            ..REQUIRED
        };
        let both = Evidence {
            compromised: true,
            state: State::Quarantined,
            ..REVOKED
        };
        for (evidence, reason) in [
            (REVOKED, Error::Revoked),
            (COMPROMISED, Error::Compromised),
            (both, Error::Compromised),
        ] {
            for now in [-1, 0, i64::MAX] {
                let mut g = guard();
                assert_eq!(
                    g.authorize(LOCAL, evidence, invalid, None, now),
                    Err(reason)
                );
                assert_eq!(
                    g.authorize(LOCAL, Evidence::default(), invalid, None, -1),
                    Err(reason)
                );
                assert_eq!(g.authorize(LOCAL, ACTIVE, OPTIONAL, None, 0), Err(reason));
                assert_eq!(g.observe(LOCAL, COMPROMISED), Err(Error::Compromised));
                assert_eq!(g.observe(LOCAL, REVOKED), Err(Error::Compromised));
                assert_eq!(g.observe(LOCAL, ACTIVE), Err(Error::Compromised));
                assert_eq!(g.last_now, 0);
                assert!(!g.held_floor.mandatory);
            }
        }
    }

    #[test]
    fn quarantine_and_unknown_deny_only_while_present() {
        let mut g = guard();
        for state in [State::Quarantined, State::Unknown] {
            let evidence = Evidence { state, ..ACTIVE };
            assert_eq!(
                g.authorize(LOCAL, evidence, OPTIONAL, None, 0),
                Err(Error::Unavailable)
            );
            assert_eq!(
                g.authorize(LOCAL, ACTIVE, OPTIONAL, None, 0),
                Ok(Decision::Anonymous)
            );
        }
    }
}
