//! RFC 6960 freshness and RFC 8954 nonce checks for one OCSP binding.
//! The caller authenticates the tenant and generation, verifies the issuer,
//! CertID, signature and responder authorization, and rejects duplicate
//! extensions. Generate a fresh, unpredictable nonce per request and supply
//! it independently of the response. Pass decoded nonce octets and Unix seconds.
//!
//! Serialize all observations and checks for a binding on one guard. Restore
//! durable revocations before serving checks after a restart. Success clears
//! only this OCSP check and grants no application permissions.
#![forbid(unsafe_code)]

use sha2::{digest::CtOutput, Sha256};
use std::fmt;

pub use crate::ocsp_staple_freshness_guard::{MAX_AGE_SECS, MAX_SKEW_SECS};

pub const MAX_NONCE_BYTES: usize = 32;
// Last whole second representable by a four-digit GeneralizedTime year.
const MAX_UNIX_SECS: i64 = 253_402_300_799;

type Digest = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    Unknown,
    TryLater,
    InvalidPolicy,
    InvalidClock,
    InvalidNonce,
    NonceMismatch,
    InvalidWindow,
    Future,
    Expired,
    LifetimeExceeded,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    cert_serial_sha256: Digest,
    responder_id_sha256: Digest,
    generation: Generation,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

impl Binding {
    /// Resolve the expected binding from trusted configuration independently
    /// of the response. A serial is unique only within its verified issuer.
    pub fn new(
        tenant_id: i64,
        cert_serial_sha256: [u8; 32],
        responder_id_sha256: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        let cert_serial_sha256 = Digest::new(cert_serial_sha256.into());
        let responder_id_sha256 = Digest::new(responder_id_sha256.into());
        let zero = Digest::new([0; 32].into());
        if (cert_serial_sha256 == zero) | (responder_id_sha256 == zero) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            cert_serial_sha256,
            responder_id_sha256,
            generation,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.generation == other.generation)
            & (self.cert_serial_sha256 == other.cert_serial_sha256)
            & (self.responder_id_sha256 == other.responder_id_sha256)
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Future tolerance for thisUpdate and producedAt, 0..=MAX_SKEW_SECS.
    pub skew_secs: i64,
    /// Maximum interval from thisUpdate to nextUpdate, 1..=MAX_AGE_SECS.
    pub max_age_secs: i64,
}

/// A positive answer requires an echoed nonce and an exclusive nextUpdate.
#[derive(Clone, Copy)]
pub struct GoodResponse<'a> {
    pub nonce: Option<&'a [u8]>,
    pub this_update: i64,
    pub next_update: Option<i64>,
    pub produced_at: i64,
}

/// The unsigned tryLater error is associated with the request and can only deny use.
#[derive(Clone, Copy)]
pub enum Status<'a> {
    Good(GoodResponse<'a>),
    Revoked,
    Unknown,
    TryLater,
}

#[derive(Clone, Copy)]
pub struct Response<'a> {
    pub binding: &'a Binding,
    pub status: Status<'a>,
}

impl fmt::Debug for Response<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Response([redacted])")
    }
}

fn padded_nonce(bytes: &[u8]) -> Result<Digest, Denial> {
    if !(1..=MAX_NONCE_BYTES).contains(&bytes.len()) {
        return Err(Denial::InvalidNonce);
    }
    let mut padded = [0; MAX_NONCE_BYTES];
    for (dest, byte) in padded.iter_mut().zip(bytes) {
        *dest = *byte;
    }
    Ok(Digest::new(padded.into()))
}

fn check_nonce(request: &[u8], echo: Option<&[u8]>) -> Result<(), Denial> {
    let echo = echo.ok_or(Denial::InvalidNonce)?;
    // Compare every octet even for unequal public lengths. Check lengths too
    // so that trailing zero octets cannot alias the padding.
    let equal = padded_nonce(request)? == padded_nonce(echo)?;
    if equal & (request.len() == echo.len()) {
        Ok(())
    } else {
        Err(Denial::NonceMismatch)
    }
}

pub struct Guard {
    expected: Binding,
    revoked: bool,
    last_now: i64,
}

impl fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Guard([redacted])")
    }
}

impl Guard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            revoked: false,
            last_now: 0,
        }
    }

    /// Feed every authenticated revocation here even if authorization, clock,
    /// nonce or policy checks cannot run. Observation never admits a response.
    pub fn observe(&mut self, response: Response<'_>) -> Result<(), Denial> {
        if !self.expected.matches(response.binding) {
            return Err(Denial::BindingMismatch);
        }
        if self.revoked || matches!(response.status, Status::Revoked) {
            self.revoked = true;
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    fn clock(&mut self, policy: Policy, now: i64) -> Result<i64, Denial> {
        if !(0..=MAX_SKEW_SECS).contains(&policy.skew_secs)
            || !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let latest = now
            .checked_add(policy.skew_secs)
            .ok_or(Denial::InvalidClock)?;
        // A later rollback must never revive an expired Good.
        self.last_now = now;
        Ok(latest)
    }

    /// Check each response against the nonce of the current request.
    pub fn check(
        &mut self,
        response: Response<'_>,
        request_nonce: &[u8],
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(response)?;
        let latest = self.clock(policy, now)?;
        let good = match response.status {
            Status::Revoked => return Err(Denial::Revoked),
            Status::Unknown => return Err(Denial::Unknown),
            Status::TryLater => return Err(Denial::TryLater),
            Status::Good(good) => good,
        };
        check_nonce(request_nonce, good.nonce)?;
        let next = good.next_update.ok_or(Denial::InvalidWindow)?;
        let this = good.this_update;
        if this < 0 || good.produced_at < this || good.produced_at >= next || next > MAX_UNIX_SECS {
            return Err(Denial::InvalidWindow);
        }
        if this > latest || good.produced_at > latest {
            return Err(Denial::Future);
        }
        if now >= next {
            return Err(Denial::Expired);
        }
        // With both timestamps inside the signed interval this also bounds
        // the age of each, even for a freshly signed response about old data.
        if next.checked_sub(this).ok_or(Denial::InvalidWindow)? > policy.max_age_secs {
            return Err(Denial::LifetimeExceeded);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SERIAL: [u8; 32] = [1; 32];
    const RESPONDER: [u8; 32] = [2; 32];
    const GEN: Generation = Generation(3);
    const NONCE: &[u8] = &[0x80, 0, 0xff];
    const POLICY: Policy = Policy {
        skew_secs: 5,
        max_age_secs: 60,
    };
    const GOOD: GoodResponse<'_> = GoodResponse {
        nonce: Some(NONCE),
        this_update: 100,
        produced_at: 102,
        next_update: Some(160),
    };

    fn binding() -> Binding {
        Binding::new(7, SERIAL, RESPONDER, GEN).unwrap()
    }

    fn good(binding: &Binding) -> Response<'_> {
        Response {
            binding,
            status: Status::Good(GOOD),
        }
    }

    #[test]
    fn reject_placeholder_bindings() {
        for result in [
            Binding::new(-1, SERIAL, RESPONDER, GEN),
            Binding::new(0, SERIAL, RESPONDER, GEN),
            Binding::new(7, [0; 32], RESPONDER, GEN),
            Binding::new(7, SERIAL, [0; 32], GEN),
            Binding::new(7, SERIAL, RESPONDER, Generation(0)),
        ] {
            assert!(matches!(result, Err(InvalidBinding)));
        }
    }

    #[test]
    fn check_every_binding_field_before_reading_or_setting_the_latch() {
        let expected = binding();
        let mut changed_serial = SERIAL;
        changed_serial[31] ^= 1;
        let mut changed_responder = RESPONDER;
        changed_responder[31] ^= 1;
        for other in [
            Binding::new(8, SERIAL, RESPONDER, GEN),
            Binding::new(7, changed_serial, RESPONDER, GEN),
            Binding::new(7, SERIAL, changed_responder, GEN),
            Binding::new(7, SERIAL, RESPONDER, Generation(4)),
        ] {
            let other = other.unwrap();
            let mut guard = Guard::new(expected.clone());
            let foreign = Response {
                binding: &other,
                status: Status::Revoked,
            };
            assert_eq!(guard.observe(foreign), Err(BindingMismatch));
            assert_eq!(
                guard.check(good(&other), NONCE, POLICY, 150),
                Err(BindingMismatch)
            );
            assert_eq!(guard.check(good(&expected), NONCE, POLICY, 100), Ok(()));
            let revoked = Response {
                binding: &expected,
                status: Status::Revoked,
            };
            assert_eq!(guard.observe(revoked), Err(Revoked));
            assert_eq!(guard.check(foreign, &[], POLICY, -1), Err(BindingMismatch));
            assert_eq!(guard.observe(good(&other)), Err(BindingMismatch));
            assert_eq!(
                guard.check(good(&expected), NONCE, POLICY, 100),
                Err(Revoked)
            );
        }
    }

    #[test]
    fn transient_denials_recover_but_matching_revocation_is_terminal() {
        let binding = binding();
        let mut guard = Guard::new(binding.clone());
        let unknown = Response {
            binding: &binding,
            status: Status::Unknown,
        };
        let retry = Response {
            binding: &binding,
            status: Status::TryLater,
        };
        let revoked = Response {
            binding: &binding,
            status: Status::Revoked,
        };
        assert_eq!(guard.check(unknown, NONCE, POLICY, 100), Err(Unknown));
        assert_eq!(guard.check(retry, NONCE, POLICY, 100), Err(TryLater));
        assert_eq!(guard.check(good(&binding), NONCE, POLICY, 100), Ok(()));

        let bad = Policy {
            max_age_secs: 0,
            ..POLICY
        };
        for (policy, now) in [(bad, 100), (POLICY, -1), (POLICY, i64::MAX), (POLICY, 99)] {
            let mut guard = Guard::new(binding.clone());
            assert_eq!(guard.check(good(&binding), NONCE, POLICY, 100), Ok(()));
            assert_eq!(guard.check(revoked, &[], policy, now), Err(Revoked));
            for response in [unknown, retry, good(&binding), revoked] {
                assert_eq!(guard.observe(response), Err(Revoked));
                assert_eq!(guard.check(response, &[], bad, -1), Err(Revoked));
                assert_eq!(guard.check(response, NONCE, POLICY, 101), Err(Revoked));
            }
        }
    }

    #[test]
    fn nonce_is_mandatory_bounded_and_byte_exact() {
        let binding = binding();
        let mut guard = Guard::new(binding.clone());
        let mut check = |request: &[u8], nonce: Option<&[u8]>| {
            let response = Response {
                binding: &binding,
                status: Status::Good(GoodResponse { nonce, ..GOOD }),
            };
            guard.check(response, request, POLICY, 100)
        };
        assert_eq!(check(NONCE, None), Err(InvalidNonce));
        for invalid in [&[][..], &[7; 33], &[7; 1024]] {
            assert_eq!(check(invalid, Some(NONCE)), Err(InvalidNonce));
            assert_eq!(check(NONCE, Some(invalid)), Err(InvalidNonce));
            assert_eq!(check(invalid, Some(invalid)), Err(InvalidNonce));
        }
        for len in 1..=32 {
            let bytes = &[7; 32][..len];
            assert_eq!(check(bytes, Some(bytes)), Ok(()));
        }
        for index in 0..32 {
            let mut changed = [7; 32];
            changed[index] ^= 1;
            assert_eq!(check(&[7; 32], Some(&changed)), Err(NonceMismatch));
        }
        assert_eq!(check(&[1], Some(&[1, 0])), Err(NonceMismatch));
        assert_eq!(check(&[1, 0], Some(&[1])), Err(NonceMismatch));
        assert_eq!(check(NONCE, Some(NONCE)), Ok(()));
    }

    #[test]
    fn skew_only_relaxes_future_timestamps_and_never_revives_expired_evidence() {
        let binding = binding();
        let mut guard = Guard::new(binding.clone());
        let response = good(&binding);
        // At 96 thisUpdate is in tolerance but producedAt is not.
        for now in [94, 96] {
            assert_eq!(guard.check(response, NONCE, POLICY, now), Err(Future));
        }
        for now in [97, 102, 159] {
            assert_eq!(guard.check(response, NONCE, POLICY, now), Ok(()));
        }
        assert_eq!(guard.check(response, NONCE, POLICY, 160), Err(Expired));
        assert_eq!(guard.check(response, NONCE, POLICY, 159), Err(InvalidClock));
        assert_eq!(guard.check(response, NONCE, POLICY, 161), Err(Expired));
    }

    #[test]
    fn require_a_complete_ordered_bounded_signed_interval() {
        let binding = binding();
        let mut guard = Guard::new(binding.clone());
        for (this_update, produced_at, next_update, denial) in [
            (100, 102, None, InvalidWindow),
            (-1, 0, Some(1), InvalidWindow),
            (0, -1, Some(1), InvalidWindow),
            (100, 99, Some(160), InvalidWindow),
            (100, 100, Some(100), InvalidWindow),
            (100, 102, Some(101), InvalidWindow),
            (100, 160, Some(160), InvalidWindow),
            (100, 102, Some(i64::MAX), InvalidWindow),
            (i64::MIN, i64::MAX, Some(160), InvalidWindow),
            (100, 102, Some(161), LifetimeExceeded),
            (1, 100, Some(110), LifetimeExceeded),
        ] {
            let response = Response {
                binding: &binding,
                status: Status::Good(GoodResponse {
                    this_update,
                    produced_at,
                    next_update,
                    ..GOOD
                }),
            };
            assert_eq!(guard.check(response, NONCE, POLICY, 100), Err(denial));
        }
    }

    #[test]
    fn policy_and_clock_errors_never_advance_or_reset_time() {
        let binding = binding();
        let mut guard = Guard::new(binding.clone());
        let response = good(&binding);
        assert_eq!(guard.check(response, NONCE, POLICY, 100), Ok(()));
        for (skew_secs, max_age_secs) in [
            (-1, 60),
            (MAX_SKEW_SECS + 1, 60),
            (0, -1),
            (0, 0),
            (0, MAX_AGE_SECS + 1),
            (i64::MAX, i64::MAX),
        ] {
            let policy = Policy {
                skew_secs,
                max_age_secs,
            };
            assert_eq!(
                guard.check(response, NONCE, policy, 150),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, MAX_UNIX_SECS + 1, i64::MAX] {
            let strict = Policy {
                skew_secs: 0,
                ..POLICY
            };
            assert_eq!(guard.check(response, NONCE, strict, now), Err(InvalidClock));
        }
        assert_eq!(guard.check(response, NONCE, POLICY, 99), Err(InvalidClock));
        assert_eq!(guard.check(response, NONCE, POLICY, 100), Ok(()));
    }

    #[test]
    fn accept_exact_policy_limits_at_epoch() {
        let binding = binding();
        let mut guard = Guard::new(binding.clone());
        let policy = Policy {
            skew_secs: MAX_SKEW_SECS,
            max_age_secs: MAX_AGE_SECS,
        };
        let response = Response {
            binding: &binding,
            status: Status::Good(GoodResponse {
                this_update: MAX_SKEW_SECS,
                produced_at: MAX_SKEW_SECS,
                next_update: Some(MAX_SKEW_SECS + MAX_AGE_SECS),
                ..GOOD
            }),
        };
        assert_eq!(guard.check(response, NONCE, policy, 0), Ok(()));
    }

    #[test]
    fn zero_skew_and_minimum_lifetime_at_both_ends_of_the_clock() {
        let binding = binding();
        let mut guard = Guard::new(binding.clone());
        let strict = Policy {
            skew_secs: 0,
            max_age_secs: 1,
        };
        for start in [0, MAX_UNIX_SECS - 1] {
            let response = Response {
                binding: &binding,
                status: Status::Good(GoodResponse {
                    this_update: start,
                    produced_at: start,
                    next_update: Some(start + 1),
                    ..GOOD
                }),
            };
            let denial = if start == 0 { InvalidClock } else { Future };
            assert_eq!(guard.check(response, NONCE, strict, start - 1), Err(denial));
            assert_eq!(guard.check(response, NONCE, strict, start), Ok(()));
            assert_eq!(
                guard.check(response, NONCE, strict, start + 1),
                Err(Expired)
            );
        }
    }

    #[test]
    fn diagnostics_omit_binding_and_nonce_material() {
        let binding = binding();
        assert_eq!(format!("{binding:?}"), "Binding([redacted])");
        assert_eq!(format!("{:?}", good(&binding)), "Response([redacted])");
        assert_eq!(format!("{:?}", Guard::new(binding)), "Guard([redacted])");
    }
}
