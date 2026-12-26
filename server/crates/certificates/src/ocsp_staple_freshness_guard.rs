//! Freshness of authenticated OCSP evidence for one configured tenant and leaf.
//! The caller verifies the chain, responder authorization, signature and CertID,
//! and associates the response with the exact leaf DER and issuer SPKI. Never
//! populate evidence from unverified peer claims. All times are Unix seconds.
#![forbid(unsafe_code)]

use sha2::{digest::CtOutput, Sha256};
use std::fmt;

pub const MAX_SKEW_SECS: i64 = 300;
pub const MAX_AGE_SECS: i64 = 10 * 86_400;

type Digest = CtOutput<Sha256>;

/// Independently derive the expected binding from trusted tenant and chain data.
#[derive(Clone)]
pub struct Binding {
    cert: Digest,
    issuer: Digest,
    tenant_and_serial: Digest,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

impl Binding {
    /// Supply the positive serial's minimal unsigned big-endian magnitude
    /// (1 to 20 bytes, without a DER sign octet). Both hashes cover complete DER.
    pub fn new(
        tenant_id: i64,
        cert_sha256: [u8; 32],
        issuer_spki_sha256: [u8; 32],
        serial: &[u8],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=20).contains(&serial.len()) || serial.first() == Some(&0) {
            return Err(Denial::InvalidBinding);
        }
        let cert = Digest::new(cert_sha256.into());
        let issuer = Digest::new(issuer_spki_sha256.into());
        let zero = Digest::new([0; 32].into());
        if (cert == zero) | (issuer == zero) {
            return Err(Denial::InvalidBinding);
        }

        // Pack 8 + 1 + at most 20 bytes for fixed-width, lossless comparison.
        // The length distinguishes serials that differ only by trailing zeros.
        let len = u8::try_from(serial.len()).map_err(|_| Denial::InvalidBinding)?;
        let bytes = tenant_id
            .to_be_bytes()
            .into_iter()
            .chain([len])
            .chain(serial.iter().copied());
        let mut packed = [0; 32];
        for (dest, byte) in packed.iter_mut().zip(bytes) {
            *dest = byte;
        }
        Ok(Self {
            cert,
            issuer,
            tenant_and_serial: Digest::new(packed.into()),
        })
    }

    fn matches(&self, other: &Self) -> bool {
        // CtOutput compares all bytes. Always evaluate all three comparisons.
        (self.cert == other.cert)
            & (self.issuer == other.issuer)
            & (self.tenant_and_serial == other.tenant_and_serial)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Good,
    Unknown,
    Revoked,
}

#[derive(Debug)]
pub struct VerifiedStaple {
    pub binding: Binding,
    pub status: Status,
    pub this_update: i64,
    pub next_update: Option<i64>,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Include the leaf's TLS Feature requirement even if local policy is optional.
    pub must_staple: bool,
    /// Future thisUpdate tolerance only, from zero through MAX_SKEW_SECS.
    pub skew_secs: i64,
    /// Maximum signed interval in seconds, from one through MAX_AGE_SECS.
    pub max_age_secs: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Decision {
    Staple,
    /// No positive status. Omit the staple and apply independent fallback checks.
    Omit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    InvalidClock,
    InvalidPolicy,
    Missing,
    Unknown,
    InvalidWindow,
    LifetimeExceeded,
    FutureThisUpdate,
    Expired,
}

/// Retain one guard per configured binding across refreshes and policy changes.
/// Its single revocation flag never expires. The caller owns durable revocation
/// across restarts and must serialize all decisions for the same binding here.
#[derive(Debug)]
pub struct OcspStapleFreshnessGuard {
    expected: Binding,
    revoked: bool,
}

impl OcspStapleFreshnessGuard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            revoked: false,
        }
    }

    /// Recheck before every use. Only a current, matching Good may be stapled.
    pub fn check(
        &mut self,
        staple: Option<&VerifiedStaple>,
        policy: Policy,
        now: i64,
    ) -> Result<Decision, Denial> {
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if let Some(response) = staple {
            if !self.expected.matches(&response.binding) {
                return Err(Denial::BindingMismatch);
            }
            // Even expired evidence, an invalid clock or a broken policy must
            // fence off any later replay of an otherwise acceptable Good.
            if response.status == Status::Revoked {
                self.revoked = true;
                return Err(Denial::Revoked);
            }
        }

        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if !(0..=MAX_SKEW_SECS).contains(&policy.skew_secs)
            || !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        let latest = now
            .checked_add(policy.skew_secs)
            .ok_or(Denial::InvalidClock)?;
        let Some(response) = staple else {
            return if policy.must_staple {
                Err(Denial::Missing)
            } else {
                Ok(Decision::Omit)
            };
        };
        if response.status != Status::Good {
            return if policy.must_staple {
                Err(Denial::Unknown)
            } else {
                Ok(Decision::Omit)
            };
        }

        let next = response.next_update.ok_or(Denial::InvalidWindow)?;
        let this = response.this_update;
        if this < 0 || next <= this {
            return Err(Denial::InvalidWindow);
        }
        // Bounding the entire interval also bounds age since now must precede next.
        if next.checked_sub(this).ok_or(Denial::InvalidWindow)? > policy.max_age_secs {
            return Err(Denial::LifetimeExceeded);
        }
        if this > latest {
            return Err(Denial::FutureThisUpdate);
        }
        if now >= next {
            return Err(Denial::Expired);
        }
        Ok(Decision::Staple)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        must_staple: true,
        skew_secs: 5,
        max_age_secs: 60,
    };
    const OPTIONAL: Policy = Policy {
        must_staple: false,
        ..POLICY
    };
    const CERT: [u8; 32] = [1; 32];
    const ISSUER: [u8; 32] = [2; 32];
    const SERIAL: &[u8] = &[0x81, 3];

    fn binding() -> Binding {
        Binding::new(7, CERT, ISSUER, SERIAL).unwrap()
    }

    fn guard() -> OcspStapleFreshnessGuard {
        OcspStapleFreshnessGuard::new(binding())
    }

    fn good() -> VerifiedStaple {
        VerifiedStaple {
            binding: binding(),
            status: Status::Good,
            this_update: 100,
            next_update: Some(160),
        }
    }

    #[test]
    fn skew_only_extends_the_start_and_expiry_is_exclusive() {
        let mut guard = guard();
        let staple = good();
        for now in [95, 100, 159] {
            assert_eq!(
                guard.check(Some(&staple), POLICY, now),
                Ok(Decision::Staple)
            );
        }
        for (now, reason) in [
            (94, Denial::FutureThisUpdate),
            (160, Denial::Expired),
            (161, Denial::Expired),
        ] {
            assert_eq!(guard.check(Some(&staple), OPTIONAL, now), Err(reason));
        }
    }

    #[test]
    fn require_a_bounded_ordered_window_even_for_newly_issued_good() {
        let mut guard = guard();
        for (this_update, next_update) in [
            (-1, Some(1)),
            (i64::MIN, Some(i64::MAX)),
            (0, None),
            (0, Some(0)),
            (1, Some(0)),
        ] {
            let staple = VerifiedStaple {
                this_update,
                next_update,
                ..good()
            };
            assert_eq!(
                guard.check(Some(&staple), POLICY, 0),
                Err(Denial::InvalidWindow)
            );
        }
        let staple = VerifiedStaple {
            next_update: Some(161),
            ..good()
        };
        assert_eq!(
            guard.check(Some(&staple), POLICY, 100),
            Err(Denial::LifetimeExceeded)
        );
    }

    #[test]
    fn reject_bad_policy_and_clock_without_clamping_or_wrapping() {
        let mut guard = guard();
        let limits = Policy {
            skew_secs: MAX_SKEW_SECS,
            max_age_secs: MAX_AGE_SECS,
            ..POLICY
        };
        let staple = VerifiedStaple {
            this_update: MAX_SKEW_SECS,
            next_update: Some(MAX_SKEW_SECS + MAX_AGE_SECS),
            ..good()
        };
        assert_eq!(guard.check(Some(&staple), limits, 0), Ok(Decision::Staple));
        for (skew_secs, max_age_secs) in [
            (-1, 60),
            (MAX_SKEW_SECS + 1, 60),
            (0, -1),
            (0, 0),
            (0, MAX_AGE_SECS + 1),
        ] {
            let policy = Policy {
                skew_secs,
                max_age_secs,
                ..OPTIONAL
            };
            assert_eq!(
                guard.check(Some(&good()), policy, 100),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(guard.check(None, policy, 100), Err(Denial::InvalidPolicy));
        }
        for now in [-1, i64::MAX] {
            assert_eq!(guard.check(None, OPTIONAL, now), Err(Denial::InvalidClock));
        }
        let near_max = VerifiedStaple {
            this_update: i64::MAX - 1,
            next_update: Some(i64::MAX),
            ..good()
        };
        let strict = Policy {
            skew_secs: 0,
            max_age_secs: 1,
            ..POLICY
        };
        assert_eq!(
            guard.check(Some(&near_max), strict, i64::MAX - 1),
            Ok(Decision::Staple)
        );
    }

    #[test]
    fn missing_and_unknown_never_authorize_stapling() {
        let mut guard = guard();
        let unknown = VerifiedStaple {
            status: Status::Unknown,
            ..good()
        };
        for (staple, reason) in [(None, Denial::Missing), (Some(&unknown), Denial::Unknown)] {
            assert_eq!(guard.check(staple, POLICY, 100), Err(reason));
            assert_eq!(guard.check(staple, OPTIONAL, 100), Ok(Decision::Omit));
        }
        assert_eq!(
            guard.check(Some(&good()), POLICY, 100),
            Ok(Decision::Staple)
        );
    }

    #[test]
    fn matching_revocation_is_terminal_regardless_of_time_or_policy() {
        let invalid = Policy {
            max_age_secs: 0,
            ..OPTIONAL
        };
        for (now, policy, this_update, next_update) in [
            (100, POLICY, 100, Some(160)),
            (-1, POLICY, 100, Some(160)),
            (i64::MAX, OPTIONAL, 100, Some(160)),
            (100, invalid, 100, Some(160)),
            (100, OPTIONAL, 0, Some(1)),
            (100, POLICY, 200, Some(201)),
            (100, POLICY, 100, Some(i64::MAX)),
            (100, POLICY, i64::MIN, None),
        ] {
            let mut guard = guard();
            let revoked = VerifiedStaple {
                status: Status::Revoked,
                this_update,
                next_update,
                ..good()
            };
            let replay = good();
            assert_eq!(
                guard.check(Some(&replay), POLICY, 100),
                Ok(Decision::Staple)
            );
            assert_eq!(
                guard.check(Some(&revoked), policy, now),
                Err(Denial::Revoked)
            );
            assert_eq!(guard.check(None, invalid, -1), Err(Denial::Revoked));
            let fresh = VerifiedStaple {
                this_update: 101,
                next_update: Some(161),
                ..good()
            };
            assert_eq!(guard.check(Some(&fresh), POLICY, 101), Err(Denial::Revoked));
            assert_eq!(
                guard.check(Some(&replay), OPTIONAL, 101),
                Err(Denial::Revoked)
            );
            assert_eq!(guard.check(None, OPTIONAL, 102), Err(Denial::Revoked));
        }
    }

    #[test]
    fn mismatches_neither_authorize_nor_poison_the_expected_binding() {
        let mut guard = guard();
        let mut other_cert = CERT;
        other_cert[31] ^= 1;
        for other in [
            Binding::new(8, CERT, ISSUER, SERIAL),
            Binding::new(7, other_cert, ISSUER, SERIAL),
            Binding::new(7, CERT, CERT, SERIAL),
            Binding::new(7, CERT, ISSUER, &[0x81, 4]),
            Binding::new(7, CERT, ISSUER, &[0x81, 3, 0]),
        ] {
            let mut staple = VerifiedStaple {
                binding: other.unwrap(),
                ..good()
            };
            for status in [Status::Good, Status::Unknown, Status::Revoked] {
                staple.status = status;
                assert_eq!(
                    guard.check(Some(&staple), OPTIONAL, 100),
                    Err(Denial::BindingMismatch)
                );
            }
            assert_eq!(
                guard.check(Some(&good()), POLICY, 100),
                Ok(Decision::Staple)
            );
        }
    }

    #[test]
    fn binding_rejects_placeholders_and_noncanonical_serials() {
        for bad in [
            Binding::new(0, CERT, ISSUER, SERIAL),
            Binding::new(-1, CERT, ISSUER, SERIAL),
            Binding::new(7, [0; 32], ISSUER, SERIAL),
            Binding::new(7, CERT, [0; 32], SERIAL),
            Binding::new(7, CERT, ISSUER, &[]),
            Binding::new(7, CERT, ISSUER, &[0]),
            Binding::new(7, CERT, ISSUER, &[0, 1]),
            Binding::new(7, CERT, ISSUER, &[1; 21]),
        ] {
            assert!(matches!(bad, Err(Denial::InvalidBinding)));
        }
        let longest = Binding::new(i64::MAX, CERT, ISSUER, &[1; 20]).unwrap();
        let mut changed = [1; 20];
        changed[19] = 2;
        assert!(!longest.matches(&Binding::new(i64::MAX, CERT, ISSUER, &changed).unwrap()));
    }

    #[test]
    fn diagnostics_redact_the_entire_binding() {
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        assert_eq!(
            format!("{:?}", guard()),
            "OcspStapleFreshnessGuard { expected: Binding([redacted]), revoked: false }"
        );
        assert_eq!(
            format!("{:?}", good()),
            "VerifiedStaple { binding: Binding([redacted]), status: Good, this_update: 100, next_update: Some(160) }"
        );
    }
}
