//! Additional client-certificate policy after mTLS chain and possession checks.
//! Resolve the tenant from trusted server context and the expected certificate
//! from its registration. For a user-bound request the host must also require
//! the sealed `user.domain_id() == Some(tenant_id)`. Never trust peer claims.
//!
//! Serialize checks, including resumed sessions, through one guard per binding.
//! Restore terminal observations from durable authority before serving after
//! restart. A suspended certificate stays closed for this guard's lifetime.
#![forbid(unsafe_code)]

/// SHA-256 over the issuing CA's DER SubjectPublicKeyInfo and the leaf's
/// positive serial in minimal unsigned big-endian form, respectively.
#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub issuer_hash: [u8; 32],
    pub serial_hash: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Revocation {
    Good,
    Unknown,
    Revoked,
    Suspended,
}

/// Facts from the same verified leaf, path and authoritative status source.
/// Reject malformed or duplicate extensions during extraction. Deliver any
/// authenticated terminal status to [`Guard::observe`] even if extraction fails.
pub struct VerifiedLeaf {
    pub binding: Binding,
    pub revocation: Revocation,
    pub is_ca: bool,
    /// Explicit id-kp-clientAuth (1.3.6.1.5.5.7.3.2). Missing EKU,
    /// serverAuth alone and anyExtendedKeyUsage alone all map to false.
    pub client_auth_eku: bool,
    /// Explicit digitalSignature bit in KeyUsage. Missing KeyUsage is false.
    pub digital_signature: bool,
    /// True only after the path verifier checked all applicable name
    /// constraints. Unsupported or unchecked constraints must fail closed.
    pub name_constraints_valid: bool,
    pub not_before: i64,
    pub not_after: i64,
}

/// Fixed internal diagnostics. Give the peer a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    MissingCertificate,
    Revoked,
    Suspended,
    UnknownStatus,
    InvalidClock,
    InvalidValidity,
    CaCertificate,
    ClientAuthRequired,
    DigitalSignatureRequired,
    NameConstraints,
}

/// Construct a [`Guard`] in the host with RustCrypto sha2 and digest's
/// `mac` feature enabled. The transport has no direct sha2 dependency.
/// Use `setjoin_tls::tls_client_auth_eku_guard!(expected)`.
#[macro_export]
macro_rules! tls_client_auth_eku_guard {
    ($expected:expr) => {{
        $crate::tls_client_auth_eku_guard::Guard::new($expected, |left, right| {
            use ::sha2::{digest::CtOutput, Sha256};
            CtOutput::<Sha256>::new((*left).into()) == CtOutput::new((*right).into())
        })
    }};
}

/// Fixed storage for a single registered certificate. No eviction or reset.
/// Construct with [`setjoin_tls::tls_client_auth_eku_guard!(expected)`](crate::tls_client_auth_eku_guard!).
pub struct Guard {
    expected: Binding,
    same_hash: fn(&[u8; 32], &[u8; 32]) -> bool,
    closed: Option<Error>,
    last_now: i64,
}

impl Guard {
    /// Implementation hook for the host macro's constant-time digest comparison.
    #[doc(hidden)]
    pub fn new(
        expected: Binding,
        same_hash: fn(&[u8; 32], &[u8; 32]) -> bool,
    ) -> Result<Self, Error> {
        if expected.tenant_id <= 0
            || (same_hash(&expected.issuer_hash, &[0; 32])
                | same_hash(&expected.serial_hash, &[0; 32]))
        {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            expected,
            same_hash,
            closed: None,
            last_now: 0,
        })
    }

    /// Apply a trusted status update without a clock, handshake or policy.
    /// The first terminal reason persists even though observation returns Err.
    /// A successful observation alone never authorizes a peer.
    pub fn observe(&mut self, live: &Binding, status: Revocation) -> Result<(), Error> {
        // Equality to the validated binding also excludes zero digests.
        let matches = (self.expected.tenant_id == live.tenant_id)
            & (self.same_hash)(&self.expected.issuer_hash, &live.issuer_hash)
            & (self.same_hash)(&self.expected.serial_hash, &live.serial_hash);
        if !matches {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        let reason = match status {
            Revocation::Good => return Ok(()),
            Revocation::Unknown => return Err(Error::UnknownStatus),
            Revocation::Revoked => Error::Revoked,
            Revocation::Suspended => Error::Suspended,
        };
        self.closed = Some(reason);
        Err(reason)
    }

    /// Use trusted UTC Unix seconds. As in the mTLS SAN guard, the admission
    /// interval includes not_before and excludes not_after.
    pub fn authorize(&mut self, leaf: Option<&VerifiedLeaf>, now: i64) -> Result<(), Error> {
        let leaf = leaf.ok_or(Error::MissingCertificate)?;
        self.observe(&leaf.binding, leaf.revocation)?;

        // No exclusive deadline can cover i64::MAX. The initial watermark
        // rejects negative time. Remember expiry so rollback cannot undo it.
        if now < self.last_now || now == i64::MAX {
            return Err(Error::InvalidClock);
        }
        self.last_now = now;
        if leaf.not_before < 0 || !(leaf.not_before..leaf.not_after).contains(&now) {
            return Err(Error::InvalidValidity);
        }
        if leaf.is_ca {
            return Err(Error::CaCertificate);
        }
        if !leaf.client_auth_eku {
            return Err(Error::ClientAuthRequired);
        }
        if !leaf.digital_signature {
            return Err(Error::DigitalSignatureRequired);
        }
        if !leaf.name_constraints_valid {
            return Err(Error::NameConstraints);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED: Binding = Binding {
        tenant_id: 7,
        issuer_hash: [1; 32],
        serial_hash: [2; 32],
    };

    // The host provides RustCrypto. Exercise guard logic with fixed test data.
    fn guard() -> Guard {
        Guard::new(EXPECTED, <[u8; 32]>::eq).unwrap()
    }

    fn leaf() -> VerifiedLeaf {
        VerifiedLeaf {
            binding: EXPECTED,
            revocation: Revocation::Good,
            is_ca: false,
            client_auth_eku: true,
            digital_signature: true,
            name_constraints_valid: true,
            not_before: 10,
            not_after: 20,
        }
    }

    #[test]
    fn requires_a_verified_end_entity_with_both_usages_and_checked_names() {
        let mut guard = guard();
        assert_eq!(guard.authorize(None, 10), Err(Error::MissingCertificate));
        for (cert, reason) in [
            (
                VerifiedLeaf {
                    is_ca: true,
                    ..leaf()
                },
                Error::CaCertificate,
            ),
            // serverAuth alone cannot substitute for id-kp-clientAuth.
            (
                VerifiedLeaf {
                    client_auth_eku: false,
                    ..leaf()
                },
                Error::ClientAuthRequired,
            ),
            (
                VerifiedLeaf {
                    digital_signature: false,
                    ..leaf()
                },
                Error::DigitalSignatureRequired,
            ),
            (
                VerifiedLeaf {
                    name_constraints_valid: false,
                    ..leaf()
                },
                Error::NameConstraints,
            ),
            (
                VerifiedLeaf {
                    revocation: Revocation::Unknown,
                    ..leaf()
                },
                Error::UnknownStatus,
            ),
        ] {
            assert_eq!(guard.authorize(Some(&cert), 10), Err(reason));
        }
        assert_eq!(guard.authorize(Some(&leaf()), 10), Ok(()));
    }

    #[test]
    fn zero_digests_and_nonpositive_tenants_can_neither_bind_nor_revoke() {
        let mut guard = guard();
        for binding in [
            Binding {
                tenant_id: 0,
                ..EXPECTED
            },
            Binding {
                tenant_id: -1,
                ..EXPECTED
            },
            Binding {
                issuer_hash: [0; 32],
                ..EXPECTED
            },
            Binding {
                serial_hash: [0; 32],
                ..EXPECTED
            },
        ] {
            assert!(matches!(
                Guard::new(binding, <[u8; 32]>::eq),
                Err(Error::InvalidBinding)
            ));
            assert_eq!(
                guard.observe(&binding, Revocation::Revoked),
                Err(Error::BindingMismatch)
            );
        }
        assert_eq!(guard.authorize(Some(&leaf()), 10), Ok(()));
    }

    #[test]
    fn full_binding_precedes_clock_mutation_and_latch_access() {
        let mut issuer = EXPECTED;
        issuer.issuer_hash[31] ^= 1;
        let mut serial = EXPECTED;
        serial.serial_hash[31] ^= 1;
        for binding in [
            Binding {
                tenant_id: 8,
                ..EXPECTED
            },
            issuer,
            serial,
        ] {
            let mut guard = guard();
            let cert = VerifiedLeaf { binding, ..leaf() };
            assert_eq!(
                guard.authorize(Some(&cert), 19),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                guard.observe(&binding, Revocation::Suspended),
                Err(Error::BindingMismatch)
            );
            assert_eq!(guard.authorize(Some(&leaf()), 10), Ok(()));
            assert_eq!(
                guard.observe(&EXPECTED, Revocation::Revoked),
                Err(Error::Revoked)
            );
            assert_eq!(
                guard.authorize(Some(&cert), -1),
                Err(Error::BindingMismatch)
            );
        }
    }

    #[test]
    fn first_terminal_observation_wins_even_with_invalid_time_and_policy() {
        for (status, reason, later) in [
            (Revocation::Suspended, Error::Suspended, Revocation::Revoked),
            (Revocation::Revoked, Error::Revoked, Revocation::Suspended),
        ] {
            for now in [-1, 9, 10, 20, i64::MAX] {
                let mut guard = guard();
                assert_eq!(guard.authorize(Some(&leaf()), 10), Ok(()));
                let cert = VerifiedLeaf {
                    revocation: status,
                    is_ca: true,
                    client_auth_eku: false,
                    digital_signature: false,
                    name_constraints_valid: false,
                    not_before: i64::MAX,
                    not_after: i64::MIN,
                    ..leaf()
                };
                assert_eq!(guard.authorize(Some(&cert), now), Err(reason));
                assert_eq!(guard.observe(&EXPECTED, later), Err(reason));
                assert_eq!(guard.observe(&EXPECTED, Revocation::Unknown), Err(reason));
                assert_eq!(guard.authorize(Some(&leaf()), -1), Err(reason));
                assert_eq!(guard.authorize(Some(&leaf()), 11), Err(reason));
            }
        }
    }

    #[test]
    fn restore_suspension_without_a_handshake_or_clock() {
        let mut guard = guard();
        let result = guard.observe(&EXPECTED, Revocation::Suspended);
        assert_eq!(format!("{result:?}"), "Err(Suspended)");
        assert_eq!(guard.authorize(Some(&leaf()), 10), Err(Error::Suspended));
    }

    #[test]
    fn half_open_validity_and_rollback_after_expiry() {
        let mut guard = guard();
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                guard.authorize(Some(&leaf()), now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!(
            guard.authorize(Some(&leaf()), 9),
            Err(Error::InvalidValidity)
        );
        assert_eq!(guard.authorize(Some(&leaf()), 10), Ok(()));
        assert_eq!(guard.authorize(Some(&leaf()), 19), Ok(()));
        assert_eq!(
            guard.authorize(Some(&leaf()), 20),
            Err(Error::InvalidValidity)
        );
        assert_eq!(guard.authorize(Some(&leaf()), 19), Err(Error::InvalidClock));
    }

    #[test]
    fn reject_negative_empty_inverted_and_overflowing_intervals() {
        for (not_before, not_after) in [(-1, 1), (0, 0), (1, 0), (i64::MIN, i64::MAX)] {
            let cert = VerifiedLeaf {
                not_before,
                not_after,
                ..leaf()
            };
            assert_eq!(
                guard().authorize(Some(&cert), 0),
                Err(Error::InvalidValidity)
            );
        }
        let cert = VerifiedLeaf {
            not_before: 0,
            not_after: 1,
            ..leaf()
        };
        assert_eq!(guard().authorize(Some(&cert), 0), Ok(()));
    }
}
