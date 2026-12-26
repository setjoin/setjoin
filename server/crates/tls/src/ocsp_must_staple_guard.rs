//! RFC 7633 admission for one tenant, issuer and leaf serial. Check the exact
//! staple to be sent before every handshake and abort on any error. Keep the
//! same guard across response refreshes and policy changes. Serialize checks
//! for that binding and restore revocations before serving after a restart.
//!
//! The host validates the chain, extracts the leaf's TLS Feature extension,
//! and authenticates the OCSP signature, responder authority and CertID.
//! Never project unverified peer claims into this API. Times are Unix seconds.
#![forbid(unsafe_code)]

use std::fmt;

/// Match the certificate service's skew and signed lifetime ceilings.
pub const MAX_SKEW_SECS: i64 = 300;
pub const MAX_WINDOW_SECS: i64 = 10 * 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    UnsupportedTlsFeature,
    Revoked,
    InvalidClock,
    InvalidSkew,
    Missing,
    Unknown,
    InvalidWindow,
    FutureThisUpdate,
    Expired,
}

/// Build a binding in the host, which already has sha2 0.10 and digest's
/// `mac` feature via hmac. Use the trusted tenant ID, SHA-256 of issuer SPKI
/// DER and minimal unsigned big-endian serial with any DER sign octet removed.
/// Derive the leaf and response bindings independently.
#[macro_export]
macro_rules! ocsp_binding {
    ($tenant:expr, $issuer:expr, $serial:expr $(,)?) => {{
        use ::sha2::{digest::CtOutput, Sha256};
        $crate::ocsp_must_staple_guard::Binding::from_parts($tenant, $issuer, $serial, |bytes| {
            CtOutput::<Sha256>::new(bytes.into())
        })
    }};
}

/// Fixed-size identity produced by [`crate::ocsp_binding!`].
pub struct Binding<D> {
    issuer: D,
    tenant_and_serial: D,
}

impl<D> fmt::Debug for Binding<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

impl<D: Eq> Binding<D> {
    // Macro support. The TLS crate has no direct RustCrypto dependency.
    #[doc(hidden)]
    pub fn from_parts(
        tenant_id: i64,
        issuer_spki_sha256: [u8; 32],
        serial: &[u8],
        ct_output: impl Fn([u8; 32]) -> D,
    ) -> Result<Self, Error> {
        if tenant_id <= 0 || !(1..=20).contains(&serial.len()) || serial.first() == Some(&0) {
            return Err(Error::InvalidBinding);
        }
        let issuer = ct_output(issuer_spki_sha256);
        if issuer == ct_output([0; 32]) {
            return Err(Error::InvalidBinding);
        }

        // 8 + 1 + at most 20 bytes. Include length to distinguish trailing zeros.
        let len = u8::try_from(serial.len()).map_err(|_| Error::InvalidBinding)?;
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
            issuer,
            tenant_and_serial: ct_output(packed),
        })
    }

    fn matches(&self, other: &Self) -> bool {
        // Evaluate both full-width CtOutput comparisons on every match attempt.
        (self.issuer == other.issuer) & (self.tenant_and_serial == other.tenant_and_serial)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Good,
    Unknown,
    Revoked,
}

/// Authenticated SingleResponse. Preserve missing or invalid times so they
/// cannot suppress otherwise authenticated revocation evidence.
pub struct VerifiedStaple<D> {
    pub binding: Binding<D>,
    pub status: Status,
    pub this_update: i64,
    pub next_update: Option<i64>,
}

pub struct Guard<D> {
    expected: Binding<D>,
    must_staple: bool,
    revoked: bool,
}

impl<D: Eq> Guard<D> {
    /// Supply the inner DER of the leaf's TLS Feature extnValue
    /// (1.3.6.1.5.5.7.1.24). Only a genuinely absent extension is `None`.
    /// This listener supports only the canonical SEQUENCE { INTEGER 5 }
    /// (status_request). Reject malformed or unsupported lists in full.
    pub fn new(expected: Binding<D>, tls_feature_der: Option<&[u8]>) -> Result<Self, Error> {
        let must_staple = match tls_feature_der {
            None => false,
            Some([0x30, 0x03, 0x02, 0x01, 0x05]) => true,
            Some(_) => return Err(Error::UnsupportedTlsFeature),
        };
        Ok(Self {
            expected,
            must_staple,
            revoked: false,
        })
    }

    /// Only absence can pass without a fresh Good, and only for an optional
    /// leaf. Skew tolerates a future thisUpdate but never extends nextUpdate.
    pub fn check(
        &mut self,
        staple: Option<&VerifiedStaple<D>>,
        now: i64,
        skew_secs: i64,
    ) -> Result<(), Error> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        if let Some(response) = staple {
            if !self.expected.matches(&response.binding) {
                return Err(Error::BindingMismatch);
            }
            // A matching revocation survives bad clocks, policy and windows.
            if response.status == Status::Revoked {
                self.revoked = true;
                return Err(Error::Revoked);
            }
        }

        if now < 0 {
            return Err(Error::InvalidClock);
        }
        if !(0..=MAX_SKEW_SECS).contains(&skew_secs) {
            return Err(Error::InvalidSkew);
        }
        let latest = now.checked_add(skew_secs).ok_or(Error::InvalidClock)?;
        let Some(response) = staple else {
            return if self.must_staple {
                Err(Error::Missing)
            } else {
                Ok(())
            };
        };
        if response.status != Status::Good {
            return Err(Error::Unknown);
        }
        let this = response.this_update;
        let next = response.next_update.ok_or(Error::InvalidWindow)?;
        let window = next.checked_sub(this).ok_or(Error::InvalidWindow)?;
        if this < 0 || !(1..=MAX_WINDOW_SECS).contains(&window) {
            return Err(Error::InvalidWindow);
        }
        if this > latest {
            return Err(Error::FutureThisUpdate);
        }
        if now > next {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: Option<&[u8]> = Some(&[0x30, 3, 2, 1, 5]);
    const ISSUER: [u8; 32] = [9; 32];
    const SERIAL: &[u8] = &[0x80, 3];

    // Exercise the packing and policy without adding a TLS dev-dependency.
    type TestOutput = [u8; 32];

    fn binding(tenant: i64, issuer: [u8; 32], serial: &[u8]) -> Result<Binding<TestOutput>, Error> {
        Binding::from_parts(tenant, issuer, serial, std::convert::identity)
    }

    fn guard(feature: Option<&[u8]>) -> Guard<TestOutput> {
        Guard::new(binding(7, ISSUER, SERIAL).unwrap(), feature).unwrap()
    }

    fn response(status: Status) -> VerifiedStaple<TestOutput> {
        VerifiedStaple {
            binding: binding(7, ISSUER, SERIAL).unwrap(),
            status,
            this_update: 500,
            next_update: Some(600),
        }
    }

    #[test]
    fn status_request_is_pinned_and_only_optional_absence_can_pass() {
        let mut required = guard(REQUIRED);
        let mut optional = guard(None);
        assert_eq!(required.check(None, 500, 0), Err(Error::Missing));
        assert_eq!(optional.check(None, 500, 0), Ok(()));
        for guard in [&mut required, &mut optional] {
            let good = response(Status::Good);
            let unknown = response(Status::Unknown);
            assert_eq!(guard.check(Some(&unknown), 500, 0), Err(Error::Unknown));
            assert_eq!(guard.check(Some(&good), 601, 5), Err(Error::Expired));
            assert_eq!(guard.check(Some(&good), 500, 0), Ok(()));
        }
        assert_eq!(required.check(None, 500, 5), Err(Error::Missing));
    }

    #[test]
    fn malformed_or_unsupported_feature_never_becomes_optional() {
        for der in [
            &[][..],
            &[0x30, 0],
            &[0x30, 3, 2, 1],
            &[0x30, 3, 2, 1, 17],
            &[0x30, 4, 2, 2, 0, 5],
            &[0x30, 3, 2, 1, 5, 0],
            &[0x30, 6, 2, 1, 5, 2, 1, 5],
        ] {
            assert_eq!(
                Guard::new(binding(7, ISSUER, SERIAL).unwrap(), Some(der)).err(),
                Some(Error::UnsupportedTlsFeature)
            );
        }
    }

    #[test]
    fn inclusive_window_and_skew_ceiling_never_extend_expiration() {
        let mut guard = guard(REQUIRED);
        let good = response(Status::Good);
        for now in [500, 550, 600] {
            assert_eq!(guard.check(Some(&good), now, 0), Ok(()));
        }
        assert_eq!(
            guard.check(Some(&good), 499, 0),
            Err(Error::FutureThisUpdate)
        );
        assert_eq!(guard.check(Some(&good), 200, MAX_SKEW_SECS), Ok(()));
        assert_eq!(
            guard.check(Some(&good), 199, MAX_SKEW_SECS),
            Err(Error::FutureThisUpdate)
        );
        assert_eq!(
            guard.check(Some(&good), 601, MAX_SKEW_SECS),
            Err(Error::Expired)
        );
    }

    #[test]
    fn invalid_clocks_and_skew_fail_even_without_a_required_staple() {
        let mut guard = guard(None);
        let good = response(Status::Good);
        for staple in [None, Some(&good)] {
            for skew in [i64::MIN, -1, MAX_SKEW_SECS + 1, i64::MAX] {
                assert_eq!(guard.check(staple, 500, skew), Err(Error::InvalidSkew));
            }
            for now in [i64::MIN, -1, i64::MAX] {
                assert_eq!(guard.check(staple, now, 1), Err(Error::InvalidClock));
            }
        }
        let last = VerifiedStaple {
            this_update: i64::MAX - 1,
            next_update: Some(i64::MAX),
            ..good
        };
        assert_eq!(guard.check(Some(&last), i64::MAX, 0), Ok(()));
        assert_eq!(guard.check(None, 0, 0), Ok(()));
    }

    #[test]
    fn good_requires_a_bounded_ordered_signed_interval() {
        let mut guard = guard(REQUIRED);
        let mut good = response(Status::Good);
        for (this, next) in [
            (-1, Some(1)),
            (0, None),
            (0, Some(-1)),
            (1, Some(0)),
            (0, Some(0)),
            (i64::MIN, Some(i64::MAX)),
            (i64::MAX, Some(i64::MIN)),
            (0, Some(MAX_WINDOW_SECS + 1)),
        ] {
            good.this_update = this;
            good.next_update = next;
            assert_eq!(guard.check(Some(&good), 0, 0), Err(Error::InvalidWindow));
        }
        good.this_update = 0;
        good.next_update = Some(MAX_WINDOW_SECS);
        assert_eq!(guard.check(Some(&good), 0, 0), Ok(()));
    }

    #[test]
    fn matched_revocation_precedes_clock_policy_window_and_all_later_evidence() {
        for feature in [None, REQUIRED] {
            for (now, skew, this_update, next_update) in [
                (500, 0, 500, Some(600)),
                (-1, 0, 500, Some(600)),
                (i64::MAX, 1, 500, Some(600)),
                (500, -1, 500, Some(600)),
                (500, MAX_SKEW_SECS + 1, 500, Some(600)),
                (500, 0, 0, Some(1)),
                (500, 0, 501, Some(600)),
                (500, 0, i64::MIN, None),
            ] {
                let mut guard = guard(feature);
                let good = response(Status::Good);
                let revoked = VerifiedStaple {
                    this_update,
                    next_update,
                    ..response(Status::Revoked)
                };
                assert_eq!(guard.check(Some(&good), 500, 0), Ok(()));
                assert_eq!(guard.check(Some(&revoked), now, skew), Err(Error::Revoked));
                assert_eq!(guard.check(None, -1, -1), Err(Error::Revoked));
                assert_eq!(guard.check(Some(&good), 500, 0), Err(Error::Revoked));
                let mut later = response(Status::Unknown);
                later.this_update = 501;
                assert_eq!(guard.check(Some(&later), 501, 0), Err(Error::Revoked));
                later.status = Status::Good;
                assert_eq!(guard.check(Some(&later), 501, 0), Err(Error::Revoked));
                later.binding = binding(8, ISSUER, SERIAL).unwrap();
                assert_eq!(guard.check(Some(&later), 501, 0), Err(Error::Revoked));
                assert_eq!(guard.check(None, 501, 0), Err(Error::Revoked));
            }
        }
    }

    #[test]
    fn wrong_tenant_issuer_or_serial_cannot_authorize_or_latch() {
        let mut guard = guard(REQUIRED);
        let mut other_issuer = ISSUER;
        other_issuer[31] ^= 1;
        for other in [
            binding(8, ISSUER, SERIAL),
            binding(7, other_issuer, SERIAL),
            binding(7, ISSUER, &[0x80, 4]),
            binding(7, ISSUER, &[0x80, 3, 0]),
        ] {
            let mut staple = response(Status::Good);
            staple.binding = other.unwrap();
            for status in [Status::Good, Status::Unknown, Status::Revoked] {
                staple.status = status;
                assert_eq!(
                    guard.check(Some(&staple), 500, 0),
                    Err(Error::BindingMismatch)
                );
            }
            assert_eq!(guard.check(Some(&response(Status::Good)), 500, 0), Ok(()));
        }
    }

    #[test]
    fn reject_placeholder_and_ambiguous_identities_and_redact_diagnostics() {
        for invalid in [
            binding(0, ISSUER, SERIAL),
            binding(-1, ISSUER, SERIAL),
            binding(7, [0; 32], SERIAL),
            binding(7, ISSUER, &[]),
            binding(7, ISSUER, &[0]),
            binding(7, ISSUER, &[0, 1]),
            binding(7, ISSUER, &[1; 21]),
        ] {
            assert_eq!(invalid.err(), Some(Error::InvalidBinding));
        }
        let longest = binding(i64::MAX, ISSUER, &[1; 20]).unwrap();
        let mut other = [1; 20];
        other[19] = 2;
        assert!(!longest.matches(&binding(i64::MAX, ISSUER, &other).unwrap()));
        assert_eq!(format!("{longest:?}"), "Binding([redacted])");
        assert_eq!(format!("{:?}", Error::BindingMismatch), "BindingMismatch");
    }
}
