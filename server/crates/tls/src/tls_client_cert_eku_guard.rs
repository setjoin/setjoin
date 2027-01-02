//! Additional mTLS policy after path validation and proof of possession.
//! Use one guard per local connection generation, including on resumption.
//! Serialize admission and terminal events with dispatch. Close on state loss.
//!
//! The verifier supplies the actual selected path and local trust anchor.
//! Reject malformed or duplicate extensions during extraction. Deliver
//! authenticated revocations and aborts to [`Guard::observe`] even when path
//! extraction fails. Resolve the tenant independently of the peer and require
//! sealed `user.domain_id() == Some(tenant_id)` for user-bound requests.
#![forbid(unsafe_code)]

pub use crate::sni_host_allow_pin_guard::{Binding, Generation};
use crate::tls_session_ticket_key_guard::Checks;

/// Leaf plus intermediates, excluding the local trust anchor.
pub const MAX_CHAIN_DEPTH: usize = 5;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Relaxed mode permits an absent EKU extension. A present extension
    /// must always contain clientAuth.
    pub strict_eku: bool,
    pub max_chain_depth: usize,
    /// SHA-256 of the configured anchor's complete DER SubjectPublicKeyInfo.
    pub trust_anchor_spki_sha256: [u8; 32],
}

/// Classification of the complete EKU extension by the trusted verifier.
#[derive(Clone, Copy)]
pub enum ExtendedKeyUsage {
    Absent,
    Empty,
    /// Explicit id-kp-clientAuth (1.3.6.1.5.5.7.3.2), alone or with other uses.
    ClientAuth,
    /// Only id-kp-serverAuth (1.3.6.1.5.5.7.3.1).
    ServerAuthOnly,
    /// All other lists lacking clientAuth, including anyExtendedKeyUsage alone.
    Other,
}

#[derive(Clone, Copy)]
pub struct Certificate {
    pub is_ca: bool,
    pub eku: ExtendedKeyUsage,
    /// Explicit KeyUsage digitalSignature bit. Missing KeyUsage is false.
    pub digital_signature: bool,
    pub not_before: i64,
    pub not_after: i64,
}

/// Minimal snapshot for repeated checks after the verifier releases the DER.
pub struct VerifiedChain {
    binding: Binding,
    certificates: Vec<Certificate>,
    trust_anchor_spki_sha256: [u8; 32],
}

impl VerifiedChain {
    /// Supply the complete leaf-first verified path and the selected local
    /// anchor's SPKI hash. Never infer the anchor from the last peer certificate.
    pub fn new(
        binding: Binding,
        path: &[Certificate],
        trust_anchor_spki_sha256: [u8; 32],
    ) -> Result<Self, Error> {
        validate_binding(binding)?;
        if !(1..=MAX_CHAIN_DEPTH).contains(&path.len()) {
            return Err(Error::InvalidDepth);
        }
        let mut certificates = Vec::new();
        certificates
            .try_reserve_exact(path.len())
            .map_err(|_| Error::Unavailable)?;
        certificates.extend_from_slice(path);
        Ok(Self {
            binding,
            certificates,
            trust_anchor_spki_sha256,
        })
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Good,
    Unknown,
    Revoked,
    Aborted,
}

/// Internal diagnostics only. Give peers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    InvalidPolicy,
    InvalidClock,
    Revoked,
    Aborted,
    UnknownStatus,
    MissingCertificate,
    InvalidDepth,
    UntrustedAnchor,
    InvalidValidity,
    CaLeaf,
    InvalidIntermediate,
    ClientAuthRequired,
    DigitalSignatureRequired,
    Unavailable,
}

fn validate_binding(binding: Binding) -> Result<(), Error> {
    if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
        return Err(Error::InvalidBinding);
    }
    Ok(())
}

pub struct Guard<C> {
    binding: Binding,
    checks: C,
    terminal: Option<Error>,
    last_now: i64,
}

impl<C: Checks> Guard<C> {
    /// Use [`crate::tls_session_ticket_key_checks!`] in the host for full-width
    /// RustCrypto `CtOutput<Sha256>` comparisons, including zero checks.
    pub fn new(binding: Binding, checks: C) -> Result<Self, Error> {
        validate_binding(binding)?;
        Ok(Self {
            binding,
            checks,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record the first terminal reason without a policy, path or clock.
    /// Success here alone never authorizes a connection.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Revoked => Error::Revoked,
            State::Aborted => Error::Aborted,
            State::Unknown => return Err(Error::UnknownStatus),
            State::Good => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Recheck the current tenant policy and path at nondecreasing UTC Unix
    /// seconds. Each certificate must cover now in [not_before, not_after).
    pub fn authorize(
        &mut self,
        binding: Binding,
        state: State,
        policy: Policy,
        chain: Option<&VerifiedChain>,
        now: i64,
    ) -> Result<(), Error> {
        self.observe(binding, state)?;
        if policy.tenant_id != binding.tenant_id
            || !(1..=MAX_CHAIN_DEPTH).contains(&policy.max_chain_depth)
            || self
                .checks
                .same_digest(&policy.trust_anchor_spki_sha256, &[0; 32])
        {
            return Err(Error::InvalidPolicy);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        let chain = chain.ok_or(Error::MissingCertificate)?;
        if chain.binding != binding {
            return Err(Error::BindingMismatch);
        }
        let anchor = &chain.trust_anchor_spki_sha256;
        if self.checks.same_digest(anchor, &[0; 32])
            | !self
                .checks
                .same_digest(anchor, &policy.trust_anchor_spki_sha256)
        {
            return Err(Error::UntrustedAnchor);
        }
        // Remember expiry even on refusal so rollback cannot revive the path.
        self.last_now = now;
        if chain.certificates.len() > policy.max_chain_depth {
            return Err(Error::InvalidDepth);
        }
        let (leaf, intermediates) = chain
            .certificates
            .split_first()
            .ok_or(Error::MissingCertificate)?;
        for cert in &chain.certificates {
            if cert.not_before < 0 || !(cert.not_before..cert.not_after).contains(&now) {
                return Err(Error::InvalidValidity);
            }
        }
        if intermediates.iter().any(|cert| !cert.is_ca) {
            return Err(Error::InvalidIntermediate);
        }
        if leaf.is_ca {
            return Err(Error::CaLeaf);
        }
        match leaf.eku {
            ExtendedKeyUsage::ClientAuth => {}
            ExtendedKeyUsage::Absent if !policy.strict_eku => {}
            _ => return Err(Error::ClientAuthRequired),
        }
        if !leaf.digital_signature {
            return Err(Error::DigitalSignatureRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const LOCAL: Binding = Binding {
        tenant_id: 7,
        conn_id: 123456789,
        generation: Generation(2),
    };
    const PIN: [u8; 32] = [0xa5; 32];
    const POLICY: Policy = Policy {
        tenant_id: LOCAL.tenant_id,
        strict_eku: true,
        max_chain_depth: MAX_CHAIN_DEPTH,
        trust_anchor_spki_sha256: PIN,
    };
    const LEAF: Certificate = Certificate {
        is_ca: false,
        eku: ExtendedKeyUsage::ClientAuth,
        digital_signature: true,
        not_before: 0,
        not_after: 20,
    };
    const CA: Certificate = Certificate {
        is_ca: true,
        eku: ExtendedKeyUsage::Absent,
        digital_signature: false,
        ..LEAF
    };

    // Test-only adapter for fixed fixtures. Count full digest comparisons.
    #[derive(Default)]
    struct TestChecks(Cell<usize>);

    impl Checks for TestChecks {
        fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            self.0.set(self.0.get() + 1);
            left == right
        }

        fn sha256(&self, _: &[u8]) -> [u8; 32] {
            panic!("only precomputed SPKI hashes should reach the guard")
        }
    }

    fn guard() -> Guard<TestChecks> {
        Guard::new(LOCAL, TestChecks::default()).unwrap()
    }

    fn chain(path: &[Certificate]) -> VerifiedChain {
        VerifiedChain::new(LOCAL, path, PIN).unwrap()
    }

    fn check(path: &[Certificate], policy: Policy) -> Result<(), Error> {
        guard().authorize(LOCAL, State::Good, policy, Some(&chain(path)), 0)
    }

    #[test]
    fn only_absence_can_be_relaxed() {
        for strict_eku in [true, false] {
            let policy = Policy {
                strict_eku,
                ..POLICY
            };
            assert_eq!(check(&[LEAF], policy), Ok(()));
            for eku in [
                ExtendedKeyUsage::Empty,
                ExtendedKeyUsage::ServerAuthOnly,
                ExtendedKeyUsage::Other,
            ] {
                assert_eq!(
                    check(&[Certificate { eku, ..LEAF }], policy),
                    Err(Error::ClientAuthRequired)
                );
            }
            let absent = Certificate {
                eku: ExtendedKeyUsage::Absent,
                ..LEAF
            };
            assert_eq!(
                check(&[absent], policy),
                if strict_eku {
                    Err(Error::ClientAuthRequired)
                } else {
                    Ok(())
                }
            );
        }
    }

    #[test]
    fn requires_a_signing_end_entity_even_in_relaxed_mode() {
        let policy = Policy {
            strict_eku: false,
            ..POLICY
        };
        assert_eq!(
            guard().authorize(LOCAL, State::Good, policy, None, 0),
            Err(Error::MissingCertificate)
        );
        assert_eq!(
            check(
                &[Certificate {
                    is_ca: true,
                    ..LEAF
                }],
                policy
            ),
            Err(Error::CaLeaf)
        );
        assert_eq!(
            check(
                &[Certificate {
                    digital_signature: false,
                    ..LEAF
                }],
                policy
            ),
            Err(Error::DigitalSignatureRequired)
        );
        assert_eq!(
            check(&[LEAF, LEAF], policy),
            Err(Error::InvalidIntermediate)
        );
    }

    #[test]
    fn bounds_snapshot_and_rechecks_tighter_depth() {
        for path in [[].as_slice(), [LEAF; MAX_CHAIN_DEPTH + 1].as_slice()] {
            assert!(matches!(
                VerifiedChain::new(LOCAL, path, PIN),
                Err(Error::InvalidDepth)
            ));
        }
        let mut guard = guard();
        let path = chain(&[LEAF, CA, CA, CA, CA]);
        assert_eq!(
            guard.authorize(LOCAL, State::Good, POLICY, Some(&path), 0),
            Ok(())
        );
        let tighter = Policy {
            max_chain_depth: 4,
            ..POLICY
        };
        assert_eq!(
            guard.authorize(LOCAL, State::Good, tighter, Some(&path), 1),
            Err(Error::InvalidDepth)
        );
        assert_eq!(
            check(
                &[LEAF],
                Policy {
                    max_chain_depth: 1,
                    ..POLICY
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn depth_refusal_at_expiry_prevents_clock_rollback() {
        let mut guard = guard();
        let path = chain(&[LEAF, CA]);
        let tighter = Policy {
            max_chain_depth: 1,
            ..POLICY
        };
        assert_eq!(
            guard.authorize(LOCAL, State::Good, POLICY, Some(&path), 19),
            Ok(())
        );
        assert_eq!(
            guard.authorize(LOCAL, State::Good, tighter, Some(&path), 20),
            Err(Error::InvalidDepth)
        );
        assert_eq!(
            guard.authorize(LOCAL, State::Good, POLICY, Some(&path), 19),
            Err(Error::InvalidClock)
        );
        assert_eq!(
            guard.authorize(LOCAL, State::Good, POLICY, Some(&path), 20),
            Err(Error::InvalidValidity)
        );
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_time() {
        let mut guard = guard();
        let path = chain(&[LEAF]);
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_chain_depth: 0,
                ..POLICY
            },
            Policy {
                max_chain_depth: 6,
                ..POLICY
            },
            Policy {
                max_chain_depth: usize::MAX,
                ..POLICY
            },
            Policy {
                trust_anchor_spki_sha256: [0; 32],
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.authorize(LOCAL, State::Good, policy, Some(&path), 19),
                Err(Error::InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                guard.authorize(LOCAL, State::Good, POLICY, Some(&path), now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!(
            guard.authorize(LOCAL, State::Good, POLICY, Some(&path), 0),
            Ok(())
        );
    }

    #[test]
    fn checks_zero_and_every_pin_byte_using_the_host_adapter() {
        let mismatches = (0..PIN.len()).map(|index| {
            let mut wrong = PIN;
            wrong[index] ^= 1;
            wrong
        });
        for anchor in mismatches.chain([[0; 32], PIN]) {
            let path = VerifiedChain::new(LOCAL, &[LEAF], anchor).unwrap();
            let mut guard = guard();
            let result = guard.authorize(LOCAL, State::Good, POLICY, Some(&path), 0);
            assert_eq!(guard.checks.0.get(), 3);
            if anchor == PIN {
                assert_eq!(result, Ok(()));
            } else {
                assert_eq!(format!("{result:?}"), "Err(UntrustedAnchor)");
            }
        }
    }

    #[test]
    fn invalid_handles_cannot_create_guards_or_paths() {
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
                conn_id: 0,
                ..LOCAL
            },
            Binding {
                generation: Generation(0),
                ..LOCAL
            },
        ] {
            assert!(matches!(
                Guard::new(binding, TestChecks::default()),
                Err(Error::InvalidBinding)
            ));
            assert!(matches!(
                VerifiedChain::new(binding, &[LEAF], PIN),
                Err(Error::InvalidBinding)
            ));
        }
    }

    #[test]
    fn foreign_events_cannot_set_or_disclose_latches_and_paths_cannot_cross_bindings() {
        for other in [
            Binding {
                tenant_id: 8,
                ..LOCAL
            },
            Binding {
                conn_id: 1,
                ..LOCAL
            },
            Binding {
                generation: Generation(1),
                ..LOCAL
            },
        ] {
            let mut guard = guard();
            let foreign = VerifiedChain::new(other, &[LEAF], PIN).unwrap();
            assert_eq!(
                guard.authorize(other, State::Revoked, POLICY, None, -1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                guard.authorize(LOCAL, State::Good, POLICY, Some(&foreign), 19),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                guard.authorize(LOCAL, State::Good, POLICY, Some(&chain(&[LEAF])), 0),
                Ok(())
            );
            assert_eq!(guard.observe(LOCAL, State::Aborted), Err(Error::Aborted));
            assert_eq!(
                guard.observe(other, State::Good),
                Err(Error::BindingMismatch)
            );
        }
    }

    #[test]
    fn first_terminal_evidence_precedes_clock_policy_and_missing_path() {
        let invalid = Policy {
            max_chain_depth: 0,
            ..POLICY
        };
        for (state, reason, later) in [
            (State::Revoked, Error::Revoked, State::Aborted),
            (State::Aborted, Error::Aborted, State::Revoked),
        ] {
            for now in [-1, 0, i64::MAX] {
                let mut guard = guard();
                assert_eq!(
                    guard.authorize(LOCAL, state, invalid, None, now),
                    Err(reason)
                );
                assert_eq!(guard.observe(LOCAL, later), Err(reason));
                assert_eq!(
                    guard.authorize(LOCAL, State::Unknown, POLICY, None, -1),
                    Err(reason)
                );
                assert_eq!(
                    guard.authorize(LOCAL, State::Good, POLICY, Some(&chain(&[LEAF])), 0),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn unknown_is_transient_but_clockless_revocation_is_final() {
        let mut guard = guard();
        let path = chain(&[LEAF]);
        assert_eq!(
            guard.authorize(LOCAL, State::Unknown, POLICY, Some(&path), 19),
            Err(Error::UnknownStatus)
        );
        assert_eq!(
            guard.authorize(LOCAL, State::Good, POLICY, Some(&path), 0),
            Ok(())
        );
        assert_eq!(guard.observe(LOCAL, State::Revoked), Err(Error::Revoked));
        assert_eq!(
            guard.authorize(LOCAL, State::Good, POLICY, Some(&path), 1),
            Err(Error::Revoked)
        );
    }

    #[test]
    fn expiry_of_any_path_member_survives_rollback() {
        for (not_before, not_after) in [(-1, 1), (0, 0), (10, 9), (1, 2)] {
            assert_eq!(
                check(
                    &[Certificate {
                        not_before,
                        not_after,
                        ..LEAF
                    }],
                    POLICY
                ),
                Err(Error::InvalidValidity)
            );
        }
        for path in [
            chain(&[LEAF]),
            chain(&[
                LEAF,
                Certificate {
                    not_after: 10,
                    ..CA
                },
            ]),
        ] {
            let mut guard = guard();
            let expiry = path.certificates.last().unwrap().not_after;
            assert_eq!(
                guard.authorize(LOCAL, State::Good, POLICY, Some(&path), expiry - 1),
                Ok(())
            );
            assert_eq!(
                guard.authorize(LOCAL, State::Good, POLICY, Some(&path), expiry),
                Err(Error::InvalidValidity)
            );
            assert_eq!(
                guard.authorize(LOCAL, State::Good, POLICY, Some(&path), expiry - 1),
                Err(Error::InvalidClock)
            );
        }
    }
}
