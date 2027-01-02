//! In-memory ActiveSync client certificate binding for one MDM enrollment.
//! Resolve the binding from authoritative state and refresh revocation on every
//! request, including resumed sessions. A match satisfies only the CBA check.
//! TLS must verify the chain, client-auth purpose and proof of possession.
//! Never source certificate facts from request fields or a client report.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::Enrollment;

/// Exact identity SANs from the enrollment profile. The TLS adapter must
/// extract one unambiguous value of each configured SAN type from the leaf
/// (for example, user UPN and device URI), with no subject CN fallback.
/// Each value is 1 to 512 visible ASCII bytes, without wildcards or spaces.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct IdentitySans<'a> {
    pub user: &'a str,
    pub device: &'a str,
}

impl IdentitySans<'_> {
    fn valid(self) -> bool {
        [self.user, self.device].into_iter().all(|value| {
            (1..=512).contains(&value.len())
                && value.bytes().all(|b| b.is_ascii_graphic() && b != b'*')
        })
    }
}

/// Evidence from the same TLS leaf. Hash the complete DER certificate and
/// the complete DER SubjectPublicKeyInfo respectively with SHA-256.
#[derive(Clone, Copy)]
pub struct ClientCertificate<'a> {
    pub sans: IdentitySans<'a>,
    pub leaf_sha256: [u8; 32],
    pub spki_sha256: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
}

/// At least one digest is required. A pair must match as a unit.
/// SPKI alone intentionally permits reissuance with the same key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Pins {
    pub leaf_sha256: Option<[u8; 32]>,
    pub spki_sha256: Option<[u8; 32]>,
}

impl Pins {
    fn valid(&self) -> bool {
        (self.leaf_sha256.is_some() || self.spki_sha256.is_some())
            && self.leaf_sha256 != Some([0; 32])
            && self.spki_sha256 != Some([0; 32])
    }

    fn matches(&self, cert: &ClientCertificate<'_>) -> bool {
        self.leaf_sha256.is_none_or(|d| d == cert.leaf_sha256)
            && self.spki_sha256.is_none_or(|d| d == cert.spki_sha256)
    }
}

/// Inclusive overlap in Unix seconds. Only the current pins apply before
/// the overlap and only the replacement applies after it.
#[derive(Clone, Copy)]
pub struct Rotation {
    pub replacement: Pins,
    pub not_before: i64,
    pub not_after: i64,
}

pub struct Binding<'a> {
    pub enrollment: Enrollment,
    pub sans: IdentitySans<'a>,
    pub current: Pins,
    pub rotation: Option<Rotation>,
    /// Renewal warning before expiry. Zero disables the warning.
    pub expiry_grace_secs: u32,
    pub revoked: bool,
}

/// Live certificate status and local revocations. Use Unknown for stale,
/// unavailable or incomplete evidence. Each list accepts up to 256 nonzero
/// SHA-256 digests. Never truncate a deny list.
#[derive(Clone, Copy)]
pub enum Revocation<'a> {
    Unknown,
    Revoked,
    Checked {
        revoked_leaves: &'a [[u8; 32]],
        revoked_keys: &'a [[u8; 32]],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchedPin {
    Current,
    Replacement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinMatch {
    pub pin: MatchedPin,
    pub renewal_due: bool,
}

/// Fixed denial codes keep identities and fingerprints out of diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Revoked,
    RevocationUnknown,
    EnrollmentMismatch,
    SanMismatch,
    InvalidPolicy,
    InvalidCertificate,
    InvalidClock,
    NotYetValid,
    Expired,
    PinMismatch,
}

impl Revocation<'_> {
    fn check(self, cert: &ClientCertificate<'_>) -> Result<(), Denial> {
        const MAX_PER_LIST: usize = 256;
        let (leaves, keys) = match self {
            Self::Unknown => return Err(Denial::RevocationUnknown),
            Self::Revoked => return Err(Denial::Revoked),
            Self::Checked {
                revoked_leaves,
                revoked_keys,
            } => (revoked_leaves, revoked_keys),
        };
        if leaves.len() > MAX_PER_LIST || keys.len() > MAX_PER_LIST {
            return Err(Denial::RevocationUnknown);
        }
        // Check both even when the allow policy pins only one of them.
        if leaves.contains(&cert.leaf_sha256) || keys.contains(&cert.spki_sha256) {
            return Err(Denial::Revoked);
        }
        if leaves.contains(&[0; 32]) || keys.contains(&[0; 32]) {
            return Err(Denial::RevocationUnknown);
        }
        Ok(())
    }
}

impl Binding<'_> {
    /// Compare the authenticated owner, canonical device and enrollment
    /// generation at trusted Unix second `now`. Only Ok admits the binding.
    pub fn evaluate(
        &self,
        enrollment: Enrollment,
        cert: &ClientCertificate<'_>,
        revocation: Revocation<'_>,
        now: i64,
    ) -> Result<PinMatch, Denial> {
        if self.revoked {
            return Err(Denial::Revoked);
        }
        revocation.check(cert)?;
        if self.enrollment != enrollment {
            return Err(Denial::EnrollmentMismatch);
        }
        if !self.sans.valid() || !self.current.valid() {
            return Err(Denial::InvalidPolicy);
        }
        if !cert.sans.valid() || self.sans != cert.sans {
            return Err(Denial::SanMismatch);
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if cert.leaf_sha256 == [0; 32]
            || cert.spki_sha256 == [0; 32]
            || cert.not_before < 0
            || cert.not_before >= cert.not_after
        {
            return Err(Denial::InvalidCertificate);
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
        Ok(PinMatch {
            pin: self.match_pin(cert, now)?,
            renewal_due: self.expiry_grace_secs != 0
                && remaining <= i64::from(self.expiry_grace_secs),
        })
    }

    fn match_pin(&self, cert: &ClientCertificate<'_>, now: i64) -> Result<MatchedPin, Denial> {
        if let Some(rotation) = self.rotation {
            if rotation.not_before < 0
                || rotation.not_before > rotation.not_after
                || !rotation.replacement.valid()
                || rotation.replacement == self.current
            {
                return Err(Denial::InvalidPolicy);
            }
            if now >= rotation.not_before && rotation.replacement.matches(cert) {
                return Ok(MatchedPin::Replacement);
            }
            if now > rotation.not_after {
                return Err(Denial::PinMismatch);
            }
        }
        if self.current.matches(cert) {
            Ok(MatchedPin::Current)
        } else {
            Err(Denial::PinMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::ActorId;

    const SANS: IdentitySans<'static> = IdentitySans {
        user: "alex@example.test",
        device: "urn:device:42",
    };
    const GOOD: Revocation<'static> = Revocation::Checked {
        revoked_leaves: &[],
        revoked_keys: &[],
    };
    const CURRENT: ClientCertificate<'static> = ClientCertificate {
        sans: SANS,
        leaf_sha256: [1; 32],
        spki_sha256: [2; 32],
        not_before: 10,
        not_after: 100,
    };
    const NEXT: ClientCertificate<'static> = ClientCertificate {
        leaf_sha256: [3; 32],
        spki_sha256: [4; 32],
        ..CURRENT
    };

    fn enrollment(user: i64, device: i64, generation: u64) -> Enrollment {
        Enrollment::new(ActorId::new(user).unwrap(), device, generation).unwrap()
    }

    fn pins(cert: ClientCertificate<'_>) -> Pins {
        Pins {
            leaf_sha256: Some(cert.leaf_sha256),
            spki_sha256: Some(cert.spki_sha256),
        }
    }

    fn binding() -> Binding<'static> {
        Binding {
            enrollment: enrollment(7, 42, 1),
            sans: SANS,
            current: pins(CURRENT),
            rotation: None,
            expiry_grace_secs: 10,
            revoked: false,
        }
    }

    fn rotation() -> Rotation {
        Rotation {
            replacement: pins(NEXT),
            not_before: 40,
            not_after: 60,
        }
    }

    fn check(
        policy: &Binding<'_>,
        cert: &ClientCertificate<'_>,
        now: i64,
    ) -> Result<PinMatch, Denial> {
        policy.evaluate(policy.enrollment, cert, GOOD, now)
    }

    #[test]
    fn enrollment_matches_owner_device_and_generation() {
        let policy = binding();
        for other in [
            enrollment(8, 42, 1),
            enrollment(7, 43, 1),
            enrollment(7, 42, 2),
        ] {
            assert_eq!(
                policy.evaluate(other, &CURRENT, GOOD, 50),
                Err(Denial::EnrollmentMismatch)
            );
        }
    }

    #[test]
    fn both_sans_are_literal_bounded_and_required() {
        let mut policy = binding();
        let long = "a".repeat(513);
        for value in ["", " ", "a\0b", "*", "a b", &long] {
            let mut cert = CURRENT;
            cert.sans.user = value;
            assert_eq!(check(&policy, &cert, 50), Err(Denial::SanMismatch));
            policy.sans.user = value;
            assert_eq!(check(&policy, &cert, 50), Err(Denial::InvalidPolicy));
            policy.sans = SANS;
        }
        for (user, device) in [
            ("Alex@example.test", SANS.device),
            ("alex@example.test.extra", SANS.device),
            (SANS.user, "urn:device:420"),
            (SANS.user, ""),
            (SANS.device, SANS.user),
        ] {
            let cert = ClientCertificate {
                sans: IdentitySans { user, device },
                ..CURRENT
            };
            assert_eq!(check(&policy, &cert, 50), Err(Denial::SanMismatch));
        }
    }

    #[test]
    fn leaf_and_spki_are_distinct_and_pairs_cannot_mix_across_slots() {
        let mut policy = binding();
        policy.rotation = Some(rotation());
        let mixed = ClientCertificate {
            spki_sha256: NEXT.spki_sha256,
            ..CURRENT
        };
        assert_eq!(check(&policy, &mixed, 50), Err(Denial::PinMismatch));

        policy.rotation = None;
        policy.current.spki_sha256 = None;
        assert!(check(&policy, &mixed, 50).is_ok());
        policy.current.leaf_sha256 = Some(CURRENT.spki_sha256);
        assert_eq!(check(&policy, &CURRENT, 50), Err(Denial::PinMismatch));

        policy.current = Pins {
            leaf_sha256: None,
            spki_sha256: Some(CURRENT.spki_sha256),
        };
        let mut reissued = ClientCertificate {
            leaf_sha256: NEXT.leaf_sha256,
            ..CURRENT
        };
        assert!(check(&policy, &reissued, 50).is_ok());
        reissued.spki_sha256[31] ^= 1;
        assert_eq!(check(&policy, &reissued, 50), Err(Denial::PinMismatch));
    }

    #[test]
    fn rotation_has_no_gap_and_retires_the_old_pin() {
        let mut policy = binding();
        policy.rotation = Some(rotation());
        for now in [39, 40, 50, 60, 61] {
            let current = check(&policy, &CURRENT, now).map(|m| m.pin);
            let next = check(&policy, &NEXT, now).map(|m| m.pin);
            assert_eq!(
                current,
                if now <= 60 {
                    Ok(MatchedPin::Current)
                } else {
                    Err(Denial::PinMismatch)
                }
            );
            assert_eq!(
                next,
                if now >= 40 {
                    Ok(MatchedPin::Replacement)
                } else {
                    Err(Denial::PinMismatch)
                }
            );
        }
    }

    #[test]
    fn invalid_pins_or_rotation_deny_even_with_an_eligible_match() {
        let mut policy = binding();
        for bad in [
            Pins {
                leaf_sha256: None,
                spki_sha256: None,
            },
            Pins {
                leaf_sha256: Some([0; 32]),
                ..pins(CURRENT)
            },
            Pins {
                spki_sha256: Some([0; 32]),
                ..pins(CURRENT)
            },
        ] {
            policy.current = bad;
            policy.rotation = Some(rotation());
            assert_eq!(check(&policy, &NEXT, 50), Err(Denial::InvalidPolicy));
            policy.current = pins(CURRENT);
            policy.rotation = Some(Rotation {
                replacement: bad,
                ..rotation()
            });
            assert_eq!(check(&policy, &CURRENT, 20), Err(Denial::InvalidPolicy));
        }
        for invalid in [
            Rotation {
                not_before: -1,
                ..rotation()
            },
            Rotation {
                not_after: 39,
                ..rotation()
            },
            Rotation {
                replacement: pins(CURRENT),
                ..rotation()
            },
        ] {
            policy.rotation = Some(invalid);
            assert_eq!(check(&policy, &CURRENT, 50), Err(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn expiry_grace_warns_but_never_extends_validity() {
        let mut policy = binding();
        policy.rotation = Some(Rotation {
            not_after: 120,
            ..rotation()
        });
        assert_eq!(check(&policy, &CURRENT, 9), Err(Denial::NotYetValid));
        for (now, due) in [(10, false), (89, false), (90, true), (100, true)] {
            assert_eq!(
                check(&policy, &CURRENT, now).map(|m| m.renewal_due),
                Ok(due)
            );
        }
        assert_eq!(check(&policy, &CURRENT, 101), Err(Denial::Expired));
        assert_eq!(check(&policy, &NEXT, 101), Err(Denial::Expired));
        policy.expiry_grace_secs = 0;
        assert_eq!(check(&policy, &NEXT, 100).map(|m| m.renewal_due), Ok(false));
        policy.expiry_grace_secs = u32::MAX;
        let cert = ClientCertificate {
            not_after: i64::MAX,
            ..NEXT
        };
        assert_eq!(
            check(&policy, &cert, i64::MAX).map(|m| m.renewal_due),
            Ok(true)
        );
    }

    #[test]
    fn invalid_time_or_incomplete_certificate_fails_closed() {
        let policy = binding();
        assert_eq!(check(&policy, &CURRENT, -1), Err(Denial::InvalidClock));
        for cert in [
            ClientCertificate {
                not_before: -1,
                ..CURRENT
            },
            ClientCertificate {
                not_after: 9,
                ..CURRENT
            },
            ClientCertificate {
                not_before: 50,
                not_after: 50,
                ..CURRENT
            },
            ClientCertificate {
                leaf_sha256: [0; 32],
                ..CURRENT
            },
            ClientCertificate {
                spki_sha256: [0; 32],
                ..CURRENT
            },
        ] {
            assert_eq!(check(&policy, &cert, 50), Err(Denial::InvalidCertificate));
        }
    }

    #[test]
    fn live_revocation_wins_during_overlap_even_for_an_unpinned_digest() {
        let mut policy = binding();
        policy.current.spki_sha256 = None;
        let mut overlap = rotation();
        overlap.replacement.leaf_sha256 = None;
        policy.rotation = Some(overlap);
        let revoked = Revocation::Checked {
            revoked_leaves: &[NEXT.leaf_sha256],
            revoked_keys: &[CURRENT.spki_sha256],
        };
        for cert in [CURRENT, NEXT] {
            assert!(check(&policy, &cert, 50).is_ok());
            for status in [revoked, Revocation::Revoked] {
                assert_eq!(
                    policy.evaluate(policy.enrollment, &cert, status, 50),
                    Err(Denial::Revoked)
                );
            }
        }
        policy.revoked = true;
        assert_eq!(check(&policy, &CURRENT, 50), Err(Denial::Revoked));
        assert_eq!(check(&policy, &NEXT, 100), Err(Denial::Revoked));
    }

    #[test]
    fn revoking_the_retiring_leaf_keeps_the_replacement_usable() {
        let mut policy = binding();
        policy.rotation = Some(rotation());
        let status = Revocation::Checked {
            revoked_leaves: &[CURRENT.leaf_sha256],
            revoked_keys: &[],
        };
        assert_eq!(
            policy.evaluate(policy.enrollment, &CURRENT, status, 40),
            Err(Denial::Revoked)
        );
        assert_eq!(
            policy.evaluate(policy.enrollment, &NEXT, status, 40),
            Ok(PinMatch {
                pin: MatchedPin::Replacement,
                renewal_due: false,
            })
        );
    }

    #[test]
    fn incomplete_or_oversized_revocation_data_cannot_allow() {
        let policy = binding();
        for status in [
            Revocation::Unknown,
            Revocation::Checked {
                revoked_leaves: &[[9; 32]; 257],
                revoked_keys: &[],
            },
            Revocation::Checked {
                revoked_leaves: &[],
                revoked_keys: &[[9; 32]; 257],
            },
            Revocation::Checked {
                revoked_leaves: &[],
                revoked_keys: &[[0; 32]],
            },
        ] {
            assert_eq!(
                policy.evaluate(policy.enrollment, &CURRENT, status, 50),
                Err(Denial::RevocationUnknown)
            );
        }
    }
}
