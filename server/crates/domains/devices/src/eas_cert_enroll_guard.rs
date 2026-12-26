//! One in-memory EAS certificate guard per tenant and enrollment. Serialize
//! checks and rotations against the latest committed pin. Restore the latest
//! generation and terminal device state on restart. Never learn pins from TLS.
//!
//! Use the same configured issuing CA for the enrollment, leaf and verified CRL.
//! Refresh live evidence on every dispatch, including resumed sessions and
//! long-poll delivery. Feed revocation and wipe notifications to `refresh`
//! immediately. The caller owns durable state and eviction of live sessions.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_sync::RemoteWipe;

/// Approved by MDM independently of the presented certificate. The certificate
/// generation is separate from the owner's device enrollment generation.
#[derive(Clone, Copy)]
pub struct Pin<'a> {
    pub binding: Binding,
    pub generation: u64,
    /// Minimal unsigned big-endian magnitude, without DER sign padding.
    pub serial: &'a [u8],
    /// SHA-256 of the complete DER SubjectPublicKeyInfo.
    pub spki_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum PublicKey {
    Rsa { bits: u32 },
    P256,
    P384,
    Ed25519,
    Other,
}

#[derive(Clone, Copy)]
pub enum SignatureDigest {
    Sha256,
    Sha384,
    Sha512,
    Other,
}

/// Facts from one TLS leaf. Verification includes the configured chain,
/// client-auth EKU, identity and proof of possession. Never use client headers.
#[derive(Clone, Copy)]
pub struct Certificate<'a> {
    pub serial: &'a [u8],
    pub spki_sha256: [u8; 32],
    pub verified_client_auth: bool,
    pub self_signed: bool,
    pub key: PublicKey,
    pub signature_digest: SignatureDigest,
    pub not_before: i64,
    pub not_after: i64,
}

/// Complete, signature-verified issuer list. Never truncate it. Use None in
/// Live for missing, unverifiable or incomplete evidence.
#[derive(Clone, Copy)]
pub struct Crl<'a> {
    pub number: u64,
    pub this_update: i64,
    pub next_update: i64,
    pub revoked_serials: &'a [&'a [u8]],
}

/// Resolve the authenticated tenant, owner, device and enrollment generation
/// independently of the stored pin. All timestamps are trusted Unix seconds.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub remote_wipe: RemoteWipe,
    pub crl: Option<Crl<'a>>,
    pub now: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Valid,
    /// Renewal warning only. Grace never extends certificate validity.
    RenewalDue,
}

/// Fixed audit codes omit identities, serials and key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Wipe,
    Revoked,
    AccessDenied,
    InvalidClock,
    RevocationUnknown,
    InvalidPin,
    PinMismatch,
    InvalidCertificate,
    WeakCertificate,
    NotYetValid,
    Expired,
    InvalidRotation,
}

fn valid_serial(serial: &[u8]) -> bool {
    (1..=20).contains(&serial.len()) && serial.first() != Some(&0)
}

impl Pin<'_> {
    fn validate(&self) -> Result<(), Denial> {
        if self.binding.tenant_id <= 0
            || self.generation == 0
            || !valid_serial(self.serial)
            || self.spki_sha256 == [0; 32]
        {
            return Err(Denial::InvalidPin);
        }
        Ok(())
    }

    fn check(&self, cert: &Certificate<'_>, now: i64, grace: u32) -> Result<Admission, Denial> {
        if !cert.verified_client_auth
            || cert.self_signed
            || !valid_serial(cert.serial)
            || cert.spki_sha256 == [0; 32]
            || cert.not_before < 0
            || cert.not_after <= cert.not_before
        {
            return Err(Denial::InvalidCertificate);
        }
        if !matches!(
            cert.key,
            PublicKey::Rsa { bits: 2048.. }
                | PublicKey::P256
                | PublicKey::P384
                | PublicKey::Ed25519
        ) || !matches!(
            cert.signature_digest,
            SignatureDigest::Sha256 | SignatureDigest::Sha384 | SignatureDigest::Sha512
        ) {
            return Err(Denial::WeakCertificate);
        }
        if self.serial != cert.serial || self.spki_sha256 != cert.spki_sha256 {
            return Err(Denial::PinMismatch);
        }
        if now < cert.not_before {
            return Err(Denial::NotYetValid);
        }
        if now > cert.not_after {
            return Err(Denial::Expired);
        }
        let remaining = cert
            .not_after
            .checked_sub(now)
            .ok_or(Denial::InvalidClock)?;
        if grace != 0 && remaining <= i64::from(grace) {
            Ok(Admission::RenewalDue)
        } else {
            Ok(Admission::Valid)
        }
    }
}

pub struct Guard<'a> {
    pin: Pin<'a>,
    not_before: i64,
    expiry_grace_secs: u32,
    last_seen: i64,
    crl_number: u64,
    closed: Option<Denial>,
}

impl<'a> Guard<'a> {
    /// Install an independently approved pin only after checking the leaf.
    /// Zero grace disables renewal warnings.
    pub fn enroll(
        pin: Pin<'a>,
        cert: &Certificate<'_>,
        live: Live<'_>,
        expiry_grace_secs: u32,
    ) -> Result<Self, Denial> {
        pin.validate()?;
        let mut guard = Self {
            pin,
            not_before: cert.not_before,
            expiry_grace_secs,
            last_seen: 0,
            crl_number: 0,
            closed: None,
        };
        guard.admit(live, cert)?;
        Ok(guard)
    }

    /// Apply live stops even when no leaf is being presented. Success here
    /// alone never authorizes traffic.
    pub fn refresh(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.pin.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        if live.remote_wipe != RemoteWipe::None
            || matches!(
                live.state,
                State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)
            )
        {
            self.closed = Some(Denial::Wipe);
            return Err(Denial::Wipe);
        }
        if live.state == State::Revoked {
            self.closed = Some(Denial::Revoked);
            return Err(Denial::Revoked);
        }
        // Remember trusted time and signed list numbers even on denial. A
        // newer list that exceeds the scan bound must not enable fallback.
        self.last_seen = self.last_seen.max(live.now);
        let crl = live.crl.ok_or(Denial::RevocationUnknown)?;
        self.crl_number = self.crl_number.max(crl.number);
        if crl.revoked_serials.len() > 256 {
            return Err(Denial::RevocationUnknown);
        }
        // A verified positive is terminal even if the clock regressed or
        // another entry is malformed. Only a fresh list can clear a check.
        if crl.revoked_serials.contains(&self.pin.serial) {
            self.closed = Some(Denial::Revoked);
            return Err(Denial::Revoked);
        }
        if live.now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        if crl.revoked_serials.iter().any(|s| !valid_serial(s))
            || crl.this_update < 0
            || crl.this_update > live.now
            || live.now >= crl.next_update
            || crl.number < self.crl_number
        {
            return Err(Denial::RevocationUnknown);
        }
        if live.state != State::Allowed {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }

    /// Only success permits this dispatch to proceed to the other access gates.
    pub fn admit(&mut self, live: Live<'_>, cert: &Certificate<'_>) -> Result<Admission, Denial> {
        self.refresh(live)?;
        self.pin.check(cert, live.now, self.expiry_grace_secs)
    }

    /// Cut over without overlap. Require a newer issuance as well as a higher
    /// MDM generation so an old leaf cannot return under a fresh generation.
    /// A rejected candidate leaves the current pin intact.
    pub fn rotate(
        &mut self,
        live: Live<'_>,
        next: Pin<'a>,
        cert: &Certificate<'_>,
    ) -> Result<Admission, Denial> {
        self.refresh(live)?;
        next.validate()?;
        if next.binding != self.pin.binding {
            return Err(Denial::WrongBinding);
        }
        if next.generation <= self.pin.generation
            || next.serial == self.pin.serial
            || next.spki_sha256 == self.pin.spki_sha256
            || cert.not_before <= self.not_before
        {
            return Err(Denial::InvalidRotation);
        }
        let crl = live.crl.ok_or(Denial::RevocationUnknown)?;
        if crl.revoked_serials.contains(&next.serial) {
            return Err(Denial::Revoked);
        }
        let admission = next.check(cert, live.now, self.expiry_grace_secs)?;
        self.pin = next;
        self.not_before = cert.not_before;
        Ok(admission)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;

    const LEAF: Certificate<'static> = Certificate {
        serial: &[1, 2],
        spki_sha256: [3; 32],
        verified_client_auth: true,
        self_signed: false,
        key: PublicKey::Rsa { bits: 2048 },
        signature_digest: SignatureDigest::Sha256,
        not_before: 10,
        not_after: 100,
    };
    const NEXT: Certificate<'static> = Certificate {
        serial: &[1, 3],
        spki_sha256: [4; 32],
        key: PublicKey::P256,
        not_before: 30,
        not_after: 150,
        ..LEAF
    };
    const GOOD: Crl<'static> = Crl {
        number: 7,
        this_update: 10,
        next_update: 200,
        revoked_serials: &[&[2], &[1, 2, 3]],
    };

    fn binding(tenant: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id: tenant,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn live(now: i64) -> Live<'static> {
        Live {
            binding: binding(1, 2, 3, 4),
            state: State::Allowed,
            remote_wipe: RemoteWipe::None,
            crl: Some(GOOD),
            now,
        }
    }

    fn pin(cert: Certificate<'static>, generation: u64) -> Pin<'static> {
        Pin {
            binding: binding(1, 2, 3, 4),
            generation,
            serial: cert.serial,
            spki_sha256: cert.spki_sha256,
        }
    }

    fn guard() -> Guard<'static> {
        Guard::enroll(pin(LEAF, 5), &LEAF, live(10), 10).unwrap()
    }

    #[test]
    fn foreign_evidence_cannot_admit_rotate_or_close_the_enrollment() {
        let mut guard = guard();
        for other in [
            binding(2, 2, 3, 4),
            binding(1, 3, 3, 4),
            binding(1, 2, 4, 4),
            binding(1, 2, 3, 5),
        ] {
            let mut foreign = live(50);
            foreign.binding = other;
            assert_eq!(guard.admit(foreign, &LEAF), Err(Denial::WrongBinding));
            foreign.state = State::Revoked;
            assert_eq!(guard.refresh(foreign), Err(Denial::WrongBinding));
            let next = Pin {
                binding: other,
                ..pin(NEXT, 6)
            };
            assert_eq!(
                guard.rotate(live(50), next, &NEXT),
                Err(Denial::WrongBinding)
            );
        }
        assert_eq!(guard.admit(live(50), &LEAF), Ok(Admission::Valid));
    }

    #[test]
    fn enrollment_and_dispatch_require_the_exact_serial_and_spki_pair() {
        let mut changed = LEAF.spki_sha256;
        changed[31] ^= 1;
        for cert in [
            Certificate {
                serial: &[1],
                ..LEAF
            },
            Certificate {
                serial: NEXT.serial,
                ..LEAF
            },
            Certificate {
                spki_sha256: changed,
                ..LEAF
            },
            NEXT,
        ] {
            assert_eq!(
                Guard::enroll(pin(LEAF, 5), &cert, live(50), 0).err(),
                Some(Denial::PinMismatch)
            );
            assert_eq!(guard().admit(live(50), &cert), Err(Denial::PinMismatch));
        }
    }

    #[test]
    fn invalid_pins_and_noncanonical_serials_are_never_learned() {
        for serial in [&[][..], &[0], &[0, 1], &[1; 21]] {
            let bad = Certificate { serial, ..LEAF };
            assert_eq!(
                Guard::enroll(pin(bad, 5), &bad, live(50), 0).err(),
                Some(Denial::InvalidPin)
            );
            assert_eq!(
                guard().admit(live(50), &bad),
                Err(Denial::InvalidCertificate)
            );
        }
        for invalid in [
            pin(LEAF, 0),
            Pin {
                binding: binding(0, 2, 3, 4),
                ..pin(LEAF, 5)
            },
            Pin {
                spki_sha256: [0; 32],
                ..pin(LEAF, 5)
            },
        ] {
            assert_eq!(
                Guard::enroll(invalid, &LEAF, live(50), 0).err(),
                Some(Denial::InvalidPin)
            );
        }
        let longest = Certificate {
            serial: &[1; 20],
            ..LEAF
        };
        assert!(Guard::enroll(pin(longest, 5), &longest, live(50), 0).is_ok());
    }

    #[test]
    fn trust_strength_and_validity_are_checked_even_with_matching_pins() {
        for bad in [
            Certificate {
                self_signed: true,
                ..LEAF
            },
            Certificate {
                verified_client_auth: false,
                ..LEAF
            },
            Certificate {
                spki_sha256: [0; 32],
                ..LEAF
            },
            Certificate {
                not_before: -1,
                ..LEAF
            },
            Certificate {
                not_after: 10,
                ..LEAF
            },
            Certificate {
                not_after: 9,
                ..LEAF
            },
        ] {
            assert_eq!(
                guard().admit(live(50), &bad),
                Err(Denial::InvalidCertificate)
            );
        }
        for weak in [
            Certificate {
                key: PublicKey::Rsa { bits: 2047 },
                ..LEAF
            },
            Certificate {
                key: PublicKey::Other,
                ..LEAF
            },
            Certificate {
                signature_digest: SignatureDigest::Other,
                ..LEAF
            },
        ] {
            assert_eq!(guard().admit(live(50), &weak), Err(Denial::WeakCertificate));
        }
        let future = Certificate {
            not_before: 51,
            ..LEAF
        };
        assert_eq!(guard().admit(live(50), &future), Err(Denial::NotYetValid));
    }

    #[test]
    fn grace_warns_through_the_last_valid_second_only() {
        let mut active = guard();
        for (now, decision) in [
            (10, Admission::Valid),
            (89, Admission::Valid),
            (90, Admission::RenewalDue),
            (100, Admission::RenewalDue),
        ] {
            assert_eq!(active.admit(live(now), &LEAF), Ok(decision));
        }
        assert_eq!(active.admit(live(101), &LEAF), Err(Denial::Expired));
        assert_eq!(active.admit(live(100), &LEAF), Err(Denial::InvalidClock));
        let mut disabled = Guard::enroll(pin(LEAF, 5), &LEAF, live(10), 0).unwrap();
        assert_eq!(disabled.admit(live(100), &LEAF), Ok(Admission::Valid));
        assert_eq!(
            Guard::enroll(pin(LEAF, 5), &LEAF, live(101), u32::MAX).err(),
            Some(Denial::Expired)
        );
        let far = Certificate {
            not_after: i64::MAX,
            ..LEAF
        };
        let late = Live {
            crl: Some(Crl {
                next_update: i64::MAX,
                ..GOOD
            }),
            ..live(i64::MAX - 1)
        };
        assert_eq!(guard().admit(late, &far), Ok(Admission::RenewalDue));
    }

    #[test]
    fn rotation_is_monotonic_and_retires_the_previous_pair_immediately() {
        let mut guard = guard();
        for bad in [
            pin(NEXT, 4),
            pin(NEXT, 5),
            Pin {
                serial: LEAF.serial,
                ..pin(NEXT, 6)
            },
            Pin {
                spki_sha256: LEAF.spki_sha256,
                ..pin(NEXT, 6)
            },
        ] {
            assert_eq!(
                guard.rotate(live(50), bad, &NEXT),
                Err(Denial::InvalidRotation)
            );
        }
        assert_eq!(guard.admit(live(50), &LEAF), Ok(Admission::Valid));
        assert_eq!(
            guard.rotate(live(50), pin(NEXT, 6), &NEXT),
            Ok(Admission::Valid)
        );
        assert_eq!(guard.admit(live(50), &LEAF), Err(Denial::PinMismatch));
        assert_eq!(
            guard.rotate(live(50), pin(LEAF, 7), &LEAF),
            Err(Denial::InvalidRotation)
        );
        assert_eq!(guard.admit(live(50), &NEXT), Ok(Admission::Valid));
    }

    #[test]
    fn rejected_replacement_never_displaces_the_current_pin() {
        let mut guard = guard();
        let revoked = Live {
            crl: Some(Crl {
                revoked_serials: &[NEXT.serial],
                ..GOOD
            }),
            ..live(50)
        };
        assert_eq!(
            guard.rotate(revoked, pin(NEXT, 6), &NEXT),
            Err(Denial::Revoked)
        );
        for (cert, reason) in [
            (
                Certificate {
                    self_signed: true,
                    ..NEXT
                },
                Denial::InvalidCertificate,
            ),
            (
                Certificate {
                    key: PublicKey::Other,
                    ..NEXT
                },
                Denial::WeakCertificate,
            ),
            (
                Certificate {
                    not_after: 49,
                    ..NEXT
                },
                Denial::Expired,
            ),
            (
                Certificate {
                    not_before: 51,
                    ..NEXT
                },
                Denial::NotYetValid,
            ),
            (
                Certificate {
                    serial: &[9],
                    ..NEXT
                },
                Denial::PinMismatch,
            ),
        ] {
            assert_eq!(guard.rotate(live(50), pin(NEXT, 6), &cert), Err(reason));
        }
        assert_eq!(guard.admit(live(50), &LEAF), Ok(Admission::Valid));
    }

    #[test]
    fn revocation_and_all_wipe_phases_preempt_grace_and_rotation() {
        let revoked = Live {
            crl: Some(Crl {
                number: 8,
                revoked_serials: &[LEAF.serial],
                ..GOOD
            }),
            ..live(90)
        };
        for (stop, reason) in [
            (revoked, Denial::Revoked),
            (
                Live {
                    state: State::Revoked,
                    crl: None,
                    ..live(90)
                },
                Denial::Revoked,
            ),
            (
                Live {
                    state: State::WipeRequested(None),
                    ..live(90)
                },
                Denial::Wipe,
            ),
            (
                Live {
                    state: State::WipeAcknowledged(WipeLevel::Account),
                    ..live(90)
                },
                Denial::Wipe,
            ),
            (
                Live {
                    state: State::WipeExecuted(WipeLevel::Device),
                    ..live(90)
                },
                Denial::Wipe,
            ),
            (
                Live {
                    remote_wipe: RemoteWipe::Pending,
                    ..live(90)
                },
                Denial::Wipe,
            ),
            (
                Live {
                    remote_wipe: RemoteWipe::Acked,
                    ..live(90)
                },
                Denial::Wipe,
            ),
            (
                Live {
                    remote_wipe: RemoteWipe::Wiped,
                    ..live(90)
                },
                Denial::Wipe,
            ),
        ] {
            let mut active = guard();
            assert_eq!(active.admit(live(90), &LEAF), Ok(Admission::RenewalDue));
            assert_eq!(active.admit(stop, &LEAF), Err(reason));
            assert_eq!(active.admit(live(91), &LEAF), Err(reason));
            assert_eq!(active.rotate(live(91), pin(NEXT, 6), &NEXT), Err(reason));
            assert_eq!(guard().rotate(stop, pin(NEXT, 6), &NEXT), Err(reason));
        }
    }

    #[test]
    fn oversized_update_cannot_fall_back_to_the_last_good_list() {
        let mut guard = guard();
        let oversized = Crl {
            number: 8,
            revoked_serials: &[NEXT.serial; 257],
            ..GOOD
        };
        let update = Live {
            crl: Some(oversized),
            ..live(50)
        };
        assert_eq!(guard.refresh(update), Err(Denial::RevocationUnknown));
        assert_eq!(guard.admit(live(51), &LEAF), Err(Denial::RevocationUnknown));
        let fresh = Live {
            crl: Some(Crl { number: 9, ..GOOD }),
            ..live(51)
        };
        assert_eq!(guard.admit(fresh, &LEAF), Ok(Admission::Valid));
    }

    #[test]
    fn no_dispatch_on_incomplete_stale_or_rolled_back_evidence() {
        let mut guard = guard();
        for crl in [
            None,
            Some(Crl { number: 6, ..GOOD }),
            Some(Crl {
                this_update: -1,
                ..GOOD
            }),
            Some(Crl {
                this_update: 51,
                ..GOOD
            }),
            Some(Crl {
                next_update: 50,
                ..GOOD
            }),
            Some(Crl {
                revoked_serials: &[&[0]],
                ..GOOD
            }),
            Some(Crl {
                revoked_serials: &[NEXT.serial; 257],
                ..GOOD
            }),
        ] {
            let uncertain = Live { crl, ..live(50) };
            assert_eq!(
                guard.admit(uncertain, &LEAF),
                Err(Denial::RevocationUnknown)
            );
            assert_eq!(
                guard.rotate(uncertain, pin(NEXT, 6), &NEXT),
                Err(Denial::RevocationUnknown)
            );
        }
        for state in [State::Quarantined, State::Blocked] {
            assert_eq!(
                guard.admit(Live { state, ..live(50) }, &LEAF),
                Err(Denial::AccessDenied)
            );
        }
        assert_eq!(guard.admit(live(50), &LEAF), Ok(Admission::Valid));
    }
}
