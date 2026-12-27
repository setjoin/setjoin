//! RFC 6960 checks on authenticated evidence for one certificate generation.
//! The verifier must authenticate the response signature, ResponderID, signer
//! path and exact CertID (including serial), and supply the actual signer's
//! evidence. Never project unverified peer fields into an observation.
//! Serialize checks on one guard across refreshes. Restore durable revocations
//! before use after restart. All times are trusted Unix seconds.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, ObjectIdentifier},
    Decode, Reader,
};
use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Sha256};

pub use crate::ocsp_staple_freshness_guard::{Status, MAX_AGE_SECS, MAX_SKEW_SECS};

type Pin = CtOutput<Sha256>;
const MAX_EKU_BYTES: usize = 1024;
const MAX_NONCE_BYTES: usize = 32;

/// Certificate issuance generation, independent of the user's session.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

/// Sensitive inputs and state deliberately have no Debug implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    Ineligible,
    InvalidClock,
    InvalidPolicy,
    Unknown,
    InvalidResponder,
    InvalidNonce,
    InvalidWindow,
    FutureThisUpdate,
    Expired,
    Stale,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    cert: Pin,
    issuer: Pin,
    generation: Generation,
}

impl Binding {
    /// Both hashes cover complete DER SubjectPublicKeyInfo values. Change
    /// generation on reissue, including when the certificate key is reused.
    pub fn new(
        tenant_id: i64,
        cert_spki_sha256: [u8; 32],
        issuer_spki_sha256: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        let cert = Pin::new(cert_spki_sha256.into());
        let issuer = Pin::new(issuer_spki_sha256.into());
        let zero = Pin::new([0; 32].into());
        if tenant_id <= 0 || generation == Generation(0) || (cert == zero) | (issuer == zero) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            cert,
            issuer,
            generation,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.generation == other.generation)
            & (self.cert == other.cert)
            & (self.issuer == other.issuer)
    }
}

/// Supply the signing key and, for a delegate, the key that directly
/// certified it and the entire inner DER of its ExtendedKeyUsage extension.
#[derive(Clone, Copy)]
pub enum Responder<'a> {
    Issuer {
        spki_sha256: [u8; 32],
    },
    Delegated {
        spki_sha256: [u8; 32],
        issuer_spki_sha256: [u8; 32],
        eku_der: Option<&'a [u8]>,
    },
}

pub struct VerifiedResponse<'a> {
    pub binding: Binding,
    pub status: Status,
    pub responder: Responder<'a>,
    /// Decoded nonce octets, without either DER wrapper.
    pub nonce: Option<&'a [u8]>,
    pub this_update: i64,
    pub next_update: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive age since thisUpdate, from 1 through MAX_AGE_SECS.
    pub max_age_secs: i64,
    /// Future thisUpdate tolerance only, from 0 through MAX_SKEW_SECS.
    pub skew_secs: i64,
}

fn has_ocsp_signing(eku: &[u8]) -> bool {
    if eku.len() > MAX_EKU_BYTES {
        return false;
    }
    // RFC 6960 section 4.2.2.2 requires explicit id-kp-OCSPSigning.
    // Consume the entire sequence so a valid prefix cannot hide bad DER.
    AnyRef::from_der(eku)
        .and_then(|seq| {
            seq.sequence(|reader| {
                let mut found = false;
                while !reader.is_finished() {
                    let oid: ObjectIdentifier = ObjectIdentifier::decode(reader)?;
                    found |= oid.as_bytes() == x509_parser::asn1_rs::oid!(raw 1.3.6.1.5.5.7.3.9);
                }
                Ok(found)
            })
        })
        .is_ok_and(|found| found)
}

fn check_nonce(requested: Option<&[u8]>, received: Option<&[u8]>) -> Result<(), Denial> {
    // RFC 8954 profile. Length equality distinguishes trailing zero octets.
    fn padded(bytes: &[u8]) -> Result<Pin, Denial> {
        if !(1..=MAX_NONCE_BYTES).contains(&bytes.len()) {
            return Err(Denial::InvalidNonce);
        }
        let mut buf = [0; MAX_NONCE_BYTES];
        for (out, byte) in buf.iter_mut().zip(bytes) {
            *out = *byte;
        }
        Ok(Pin::new(buf.into()))
    }

    match (requested, received) {
        (None, None) => Ok(()),
        (Some(a), Some(b)) if a.len() == b.len() && padded(a)? == padded(b)? => Ok(()),
        _ => Err(Denial::InvalidNonce),
    }
}

fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant_id)
        || user.generation().0 == 0
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

/// Fixed-size state for one independently provisioned binding and responder.
pub struct OcspResponderPinGuard {
    expected: Binding,
    pin: Pin,
    revoked: bool,
    last_now: i64,
}

impl OcspResponderPinGuard {
    pub fn new(expected: Binding, responder_spki_sha256: [u8; 32]) -> Result<Self, Denial> {
        let pin = Pin::new(responder_spki_sha256.into());
        if pin == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidResponder);
        }
        Ok(Self {
            expected,
            pin,
            revoked: false,
            last_now: 0,
        })
    }

    /// Record authenticated status even without a user, policy or usable
    /// clock. Only [`Self::check`] can admit a response for use.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        match status {
            Status::Good => Ok(()),
            Status::Unknown => Err(Denial::Unknown),
            Status::Revoked => {
                self.revoked = true;
                Err(Denial::Revoked)
            }
        }
    }

    /// Check before each use, passing the original request nonce independently.
    /// Require matching 1–32 octet nonces or absence on both sides. The signed
    /// interval is limited to MAX_AGE_SECS and nextUpdate is exclusive.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        response: &VerifiedResponse<'_>,
        requested_nonce: Option<&[u8]>,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(response, requested_nonce, policy, now, |tenant| {
            require_direct_user(user, tenant)
        })
    }

    fn evaluate(
        &mut self,
        response: &VerifiedResponse<'_>,
        requested_nonce: Option<&[u8]>,
        policy: Policy,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(&response.binding, response.status)?;
        authorize(self.expected.tenant_id)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        if !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
            || !(0..=MAX_SKEW_SECS).contains(&policy.skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        let latest = now
            .checked_add(policy.skew_secs)
            .ok_or(Denial::InvalidClock)?;
        self.check_responder(response.responder)?;
        check_nonce(requested_nonce, response.nonce)?;

        let this = response.this_update;
        let next = response.next_update.ok_or(Denial::InvalidWindow)?;
        let window = next.checked_sub(this).ok_or(Denial::InvalidWindow)?;
        if this < 0 || !(1..=MAX_AGE_SECS).contains(&window) {
            return Err(Denial::InvalidWindow);
        }
        let age = now.checked_sub(this).ok_or(Denial::InvalidClock)?;
        // Remember expiry even on denial. An invalid clock or policy must
        // never move this watermark.
        self.last_now = now;
        if this > latest {
            return Err(Denial::FutureThisUpdate);
        }
        if now >= next {
            return Err(Denial::Expired);
        }
        if age > policy.max_age_secs {
            return Err(Denial::Stale);
        }
        Ok(())
    }

    fn check_responder(&self, responder: Responder<'_>) -> Result<(), Denial> {
        let (signer, issuer) = match responder {
            Responder::Issuer { spki_sha256 } => (spki_sha256, spki_sha256),
            Responder::Delegated {
                spki_sha256,
                issuer_spki_sha256,
                eku_der,
            } => {
                if !eku_der.is_some_and(has_ocsp_signing) {
                    return Err(Denial::InvalidResponder);
                }
                (spki_sha256, issuer_spki_sha256)
            }
        };
        // Both expected pins are nonzero, so a placeholder can never match.
        if (Pin::new(signer.into()) != self.pin) | (Pin::new(issuer.into()) != self.expected.issuer)
        {
            return Err(Denial::InvalidResponder);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const CERT: [u8; 32] = [1; 32];
    const ISSUER: [u8; 32] = [2; 32];
    const SIGNER: [u8; 32] = [3; 32];
    const GEN: Generation = Generation(4);
    const EKU: &[u8] = b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x09";
    const POLICY: Policy = Policy {
        max_age_secs: 60,
        skew_secs: 5,
    };

    fn binding() -> Binding {
        Binding::new(7, CERT, ISSUER, GEN).unwrap()
    }

    fn guard() -> OcspResponderPinGuard {
        OcspResponderPinGuard::new(binding(), SIGNER).unwrap()
    }

    fn good() -> VerifiedResponse<'static> {
        VerifiedResponse {
            binding: binding(),
            status: Status::Good,
            responder: Responder::Delegated {
                spki_sha256: SIGNER,
                issuer_spki_sha256: ISSUER,
                eku_der: Some(EKU),
            },
            nonce: None,
            this_update: 100,
            next_update: Some(200),
        }
    }

    fn admit(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    #[test]
    fn reject_placeholder_bindings_and_pins() {
        for result in [
            Binding::new(-1, CERT, ISSUER, GEN),
            Binding::new(0, CERT, ISSUER, GEN),
            Binding::new(7, [0; 32], ISSUER, GEN),
            Binding::new(7, CERT, [0; 32], GEN),
            Binding::new(7, CERT, ISSUER, Generation(0)),
        ] {
            assert!(matches!(result, Err(InvalidBinding)));
        }
        assert!(matches!(
            OcspResponderPinGuard::new(binding(), [0; 32]),
            Err(InvalidResponder)
        ));
    }

    #[test]
    fn every_binding_field_precedes_both_latch_writes_and_reads() {
        for other in [
            Binding::new(8, CERT, ISSUER, GEN),
            Binding::new(7, SIGNER, ISSUER, GEN),
            Binding::new(7, CERT, SIGNER, GEN),
            Binding::new(7, CERT, ISSUER, Generation(5)),
        ] {
            let mut guard = guard();
            let mut response = VerifiedResponse {
                binding: other.unwrap(),
                status: Status::Revoked,
                ..good()
            };
            assert_eq!(
                guard.evaluate(&response, None, POLICY, -1, admit),
                Err(BindingMismatch)
            );
            assert_eq!(guard.evaluate(&good(), None, POLICY, 100, admit), Ok(()));
            assert_eq!(guard.observe(&binding(), Status::Revoked), Err(Revoked));
            for status in [Status::Good, Status::Unknown, Status::Revoked] {
                response.status = status;
                assert_eq!(
                    guard.evaluate(&response, None, POLICY, 100, admit),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(
                guard.evaluate(&good(), None, POLICY, 100, admit),
                Err(Revoked)
            );
        }
    }

    #[test]
    fn matching_revocation_survives_all_errors_and_replays() {
        let invalid = Policy {
            max_age_secs: 0,
            ..POLICY
        };
        let mut guard = guard();
        let mut response = good();
        assert_eq!(guard.evaluate(&response, None, POLICY, 100, admit), Ok(()));
        response.status = Status::Revoked;
        response.responder = Responder::Issuer {
            spki_sha256: [0; 32],
        };
        response.next_update = None;
        let deny = |_| Err(Ineligible);
        assert_eq!(
            guard.evaluate(&response, Some(&[]), invalid, -1, deny),
            Err(Revoked)
        );
        for status in [Status::Good, Status::Revoked, Status::Unknown] {
            let fresh = VerifiedResponse { status, ..good() };
            assert_eq!(guard.observe(&fresh.binding, status), Err(Revoked));
            assert_eq!(
                guard.evaluate(&fresh, None, POLICY, 101, admit),
                Err(Revoked)
            );
            assert_eq!(
                guard.evaluate(&fresh, None, invalid, -1, deny),
                Err(Revoked)
            );
        }
    }

    #[test]
    fn unknown_and_ineligible_never_admit_or_change_state() {
        let mut guard = guard();
        let unknown = VerifiedResponse {
            status: Status::Unknown,
            ..good()
        };
        assert_eq!(
            guard.observe(&unknown.binding, unknown.status),
            Err(Unknown)
        );
        assert_eq!(
            guard.evaluate(&unknown, None, POLICY, 150, admit),
            Err(Unknown)
        );
        assert_eq!(
            guard.evaluate(&good(), None, POLICY, 150, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        assert_eq!(guard.evaluate(&good(), None, POLICY, 100, admit), Ok(()));
    }

    #[test]
    fn direct_and_delegated_signers_require_both_pins() {
        let mut direct = OcspResponderPinGuard::new(binding(), ISSUER).unwrap();
        let issued = VerifiedResponse {
            responder: Responder::Issuer {
                spki_sha256: ISSUER,
            },
            ..good()
        };
        assert_eq!(direct.evaluate(&issued, None, POLICY, 100, admit), Ok(()));
        assert_eq!(
            direct.evaluate(&good(), None, POLICY, 100, admit),
            Err(InvalidResponder)
        );
        let mut guard = guard();
        for responder in [
            issued.responder,
            Responder::Issuer {
                spki_sha256: SIGNER,
            },
            Responder::Delegated {
                spki_sha256: [0; 32],
                issuer_spki_sha256: ISSUER,
                eku_der: Some(EKU),
            },
            Responder::Delegated {
                spki_sha256: SIGNER,
                issuer_spki_sha256: CERT,
                eku_der: Some(EKU),
            },
            Responder::Delegated {
                spki_sha256: CERT,
                issuer_spki_sha256: ISSUER,
                eku_der: Some(EKU),
            },
        ] {
            let response = VerifiedResponse {
                responder,
                ..good()
            };
            assert_eq!(
                guard.evaluate(&response, None, POLICY, 100, admit),
                Err(InvalidResponder)
            );
        }
        assert_eq!(guard.evaluate(&good(), None, POLICY, 100, admit), Ok(()));
    }

    #[test]
    fn delegate_requires_explicit_ocsp_signing_and_complete_der() {
        let tls = b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01";
        let any = b"\x30\x06\x06\x04\x55\x1d\x25\x00";
        let trailing = [EKU, &[0]].concat();
        let malformed = b"\x30\x0b\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x09\x06";
        let mut response = good();
        for eku_der in [
            None,
            Some(&[][..]),
            Some(tls),
            Some(any),
            Some(&trailing),
            Some(malformed),
            Some(&[0; MAX_EKU_BYTES + 1]),
        ] {
            response.responder = Responder::Delegated {
                spki_sha256: SIGNER,
                issuer_spki_sha256: ISSUER,
                eku_der,
            };
            assert_eq!(
                guard().evaluate(&response, None, POLICY, 100, admit),
                Err(InvalidResponder)
            );
        }
    }

    #[test]
    fn exact_bounded_nonce_including_length_and_last_octet() {
        let full = [7; MAX_NONCE_BYTES];
        let mut changed = full;
        changed[MAX_NONCE_BYTES - 1] ^= 1;
        let long = [7; MAX_NONCE_BYTES + 1];
        let mut response = good();
        for nonce in [None, Some(&[1][..]), Some(&full)] {
            response.nonce = nonce;
            assert_eq!(
                guard().evaluate(&response, nonce, POLICY, 100, admit),
                Ok(())
            );
        }
        for (request, reply) in [
            (None, Some(&full[..])),
            (Some(&full[..]), None),
            (Some(&[]), Some(&[])),
            (Some(&[1]), Some(&[1, 0])),
            (Some(&full), Some(&changed)),
            (Some(&long), Some(&long)),
        ] {
            response.nonce = reply;
            assert_eq!(
                guard().evaluate(&response, request, POLICY, 100, admit),
                Err(InvalidNonce)
            );
        }
    }

    #[test]
    fn signed_window_age_and_skew_are_independent() {
        for (this_update, next_update, now, result) in [
            (100, Some(200), 94, Err(FutureThisUpdate)),
            (100, Some(200), 95, Ok(())),
            (100, Some(200), 160, Ok(())),
            (100, Some(200), 161, Err(Stale)),
            (100, Some(101), 100, Ok(())),
            (100, Some(101), 101, Err(Expired)),
            (0, Some(MAX_AGE_SECS), 0, Ok(())),
            (0, Some(MAX_AGE_SECS + 1), 0, Err(InvalidWindow)),
            (0, None, 0, Err(InvalidWindow)),
            (0, Some(0), 0, Err(InvalidWindow)),
            (1, Some(0), 0, Err(InvalidWindow)),
            (-1, Some(1), 0, Err(InvalidWindow)),
            (i64::MIN, Some(i64::MAX), 0, Err(InvalidWindow)),
        ] {
            let response = VerifiedResponse {
                this_update,
                next_update,
                ..good()
            };
            assert_eq!(
                guard().evaluate(&response, None, POLICY, now, admit),
                result
            );
        }
    }

    #[test]
    fn invalid_policy_and_overflow_never_advance_the_clock() {
        let mut guard = guard();
        for (skew_secs, max_age_secs) in [
            (-1, 60),
            (MAX_SKEW_SECS + 1, 60),
            (0, 0),
            (0, -1),
            (0, MAX_AGE_SECS + 1),
        ] {
            let policy = Policy {
                skew_secs,
                max_age_secs,
            };
            assert_eq!(
                guard.evaluate(&good(), None, policy, 150, admit),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.evaluate(&good(), None, POLICY, now, admit),
                Err(InvalidClock)
            );
        }
        let limits = Policy {
            skew_secs: MAX_SKEW_SECS,
            max_age_secs: MAX_AGE_SECS,
        };
        assert_eq!(guard.evaluate(&good(), None, limits, 100, admit), Ok(()));
        assert_eq!(
            guard.evaluate(&good(), None, POLICY, 200, admit),
            Err(Expired)
        );
        assert_eq!(
            guard.evaluate(&good(), None, POLICY, 100, admit),
            Err(InvalidClock)
        );
        let end = VerifiedResponse {
            this_update: i64::MAX - 1,
            next_update: Some(i64::MAX),
            ..good()
        };
        let strict = Policy {
            skew_secs: 0,
            max_age_secs: 1,
        };
        assert_eq!(
            guard.evaluate(&end, None, strict, i64::MAX - 1, admit),
            Ok(())
        );
    }
}
