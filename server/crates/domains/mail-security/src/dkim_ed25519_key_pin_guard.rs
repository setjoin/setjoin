//! RFC 8463 admission for one independently provisioned DKIM selector. Assign
//! each pin a unique generation within its tenant and domain. Serialize checks
//! and trusted status changes through the same guard. Persist terminal status,
//! policy and clock floors across restarts. Never retry a denial with another key.
//!
//! Supply parsed, unambiguous tags and a provider-validated key for that DNS
//! owner. A match only admits the exact inputs to cryptographic verification.
//! The verifier still checks the message, body hash and signature (for RFC 8463,
//! pure Ed25519 over the SHA-256 header digest).
#![forbid(unsafe_code)]

pub use crate::dkim_key_length_floor_guard::VerificationKey;
use crate::dkim_key_length_floor_guard::{Owner, Scope};
pub use crate::dkim_key_rotation_plan::PublicKey;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256, Sha512};

const MIN_RSA_BITS: u16 = 2048;
const MAX_RSA_BITS: u16 = 8192;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub require_ed25519: bool,
    /// Only applies to a separately provisioned RSA selector.
    pub min_rsa_bits: u16,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            require_ed25519: true,
            min_rsa_bits: MIN_RSA_BITS,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&self.min_rsa_bits) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    KeyCompromised,
}

/// Fresh trusted configuration, independent of the message and its sender.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Pin<'a> {
    pub domain: &'a str,
    pub selector: &'a str,
    pub key: PublicKey<'a>,
    /// Exclusive deadline in UTC Unix seconds. DNS refreshes cannot extend it.
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Signature<'a> {
    pub domain: &'a str,
    pub selector: &'a str,
    pub algorithm: &'a str,
    /// Decoded public component from the same d= and s= as this signature.
    pub key: PublicKey<'a>,
    /// Decoded b= bytes.
    pub signature: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidScope,
    InvalidOwner,
    InvalidExpiry,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    Revoked,
    KeyCompromised,
    Quarantined,
    Expired,
    UnsupportedAlgorithm,
    Downgrade,
    WeakRsa,
    InvalidKey,
    PinMismatch,
    InvalidSignature,
}

#[derive(PartialEq)]
enum KeyPin {
    Ed25519(CtOutput<Sha256>),
    Rsa { bits: u16, digest: CtOutput<Sha256> },
}

impl KeyPin {
    fn new(key: PublicKey<'_>, policy: Policy) -> Result<Self, Denial> {
        match key {
            PublicKey::Ed25519(raw) => {
                let bytes: [u8; 32] = raw.try_into().map_err(|_| Denial::InvalidKey)?;
                let pin = CtOutput::<Sha256>::new(bytes.into());
                if pin == CtOutput::new([0; 32].into()) {
                    return Err(Denial::InvalidKey);
                }
                Ok(Self::Ed25519(pin))
            }
            PublicKey::RsaModulus(_) if policy.require_ed25519 => Err(Denial::Downgrade),
            PublicKey::RsaModulus(n) => {
                // PublicKey requires the provider to check the exponent. Never
                // infer modulus strength from DER padding or signature length.
                let [first, .., last] = n else {
                    return Err(Denial::InvalidKey);
                };
                if *first == 0 || last & 1 == 0 || n.len() > usize::from(MAX_RSA_BITS / 8) {
                    return Err(Denial::InvalidKey);
                }
                let bits = u16::try_from(n.len())
                    .ok()
                    .and_then(|len| len.checked_mul(8))
                    .and_then(|bits| bits.checked_sub(u16::try_from(first.leading_zeros()).ok()?))
                    .ok_or(Denial::InvalidKey)?;
                if bits < policy.min_rsa_bits {
                    return Err(Denial::WeakRsa);
                }
                let digest = CtOutput::<Sha256>::new(Sha256::digest(n));
                if digest == CtOutput::new([0; 32].into()) {
                    return Err(Denial::InvalidKey);
                }
                Ok(Self::Rsa { bits, digest })
            }
        }
    }

    fn admit(&self, bytes: &[u8]) -> Result<VerificationKey, Denial> {
        match self {
            Self::Ed25519(_) => {
                let raw: [u8; 64] = bytes.try_into().map_err(|_| Denial::InvalidSignature)?;
                if CtOutput::<Sha512>::new(raw.into()) == CtOutput::new([0; 64].into()) {
                    return Err(Denial::InvalidSignature);
                }
                Ok(VerificationKey::Ed25519)
            }
            Self::Rsa { bits, .. } => {
                let width = usize::from(bits.div_ceil(8));
                let zeros = [0u8; 1024];
                let zero = zeros.get(..width).ok_or(Denial::InvalidSignature)?;
                if bytes.len() != width
                    || CtOutput::<Sha256>::new(Sha256::digest(bytes))
                        == CtOutput::new(Sha256::digest(zero))
                {
                    return Err(Denial::InvalidSignature);
                }
                Ok(VerificationKey::Rsa {
                    modulus_bits: *bits,
                })
            }
        }
    }
}

pub struct Ed25519KeyPinGuard<'a> {
    binding: Binding,
    domain: &'a str,
    selector: &'a str,
    key: KeyPin,
    expires_at: i64,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
}

impl<'a> Ed25519KeyPinGuard<'a> {
    /// The provisioning authority must bind the DNS owner and key to this
    /// exact domain ID. Never derive the expected pin from a candidate.
    pub fn new(binding: Binding, pin: Pin<'a>, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate()?;
        if pin.expires_at <= 0 || jiff::Timestamp::from_second(pin.expires_at).is_err() {
            return Err(Denial::InvalidExpiry);
        }
        // Reuse the bounded LDH, A-label, URL host and full DNS owner checks.
        Owner::new(pin.domain, pin.selector).map_err(|_| Denial::InvalidOwner)?;
        Ok(Self {
            binding,
            domain: pin.domain,
            selector: pin.selector,
            key: KeyPin::new(pin.key, policy)?,
            expires_at: pin.expires_at,
            held_floor: policy,
            last_now: 0,
            terminal: None,
        })
    }

    /// Deliver authoritative events even without a request, policy or clock.
    /// Treat an authenticated empty DNS p= for this owner as Revoked.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        // Compromise and revocation remain reportable even after expiry.
        let reason = match (self.terminal, state) {
            (Some(Denial::KeyCompromised), _) | (_, State::KeyCompromised) => {
                Denial::KeyCompromised
            }
            (_, State::Revoked) => Denial::Revoked,
            (Some(reason), _) => return Err(reason),
            (None, State::Quarantined) => return Err(Denial::Quarantined),
            (None, State::Active) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use the sealed local principal and a trusted UTC Unix clock. The
    /// signing domain and key generation are independent of the user's domain
    /// and session generation.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        candidate: Signature<'_>,
        now: i64,
    ) -> Result<VerificationKey, Denial> {
        self.admit(live, candidate, now, |tenant| {
            Scope::require_direct_user(user, tenant).is_ok()
        })
    }

    fn admit(
        &mut self,
        live: Live,
        candidate: Signature<'_>,
        now: i64,
        require_direct_user: impl FnOnce(i64) -> bool,
    ) -> Result<VerificationKey, Denial> {
        self.observe(live.binding, live.state)?;
        if !require_direct_user(self.binding.tenant_id) {
            return Err(Denial::InvalidScope);
        }
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        // The immutable selector deadline remains authoritative even during
        // a policy outage. Never advance either floor on that path.
        if now >= self.expires_at {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        let policy = live.policy;
        policy.validate()?;
        // A malformed message cannot undo an authenticated policy tightening
        // or allow an earlier time to be replayed.
        self.last_now = now;
        self.held_floor.require_ed25519 |= policy.require_ed25519;
        self.held_floor.min_rsa_bits = self.held_floor.min_rsa_bits.max(policy.min_rsa_bits);
        // Exact case-insensitive equality to the validated ASCII owner also
        // bounds both inputs, without trimming or normalizing untrusted text.
        if !self.domain.eq_ignore_ascii_case(candidate.domain)
            || !self.selector.eq_ignore_ascii_case(candidate.selector)
        {
            return Err(Denial::InvalidOwner);
        }
        match (candidate.algorithm, candidate.key) {
            ("ed25519-sha256", PublicKey::Ed25519(_))
            | ("rsa-sha256", PublicKey::RsaModulus(_)) => {}
            _ => return Err(Denial::UnsupportedAlgorithm),
        }
        if KeyPin::new(candidate.key, self.held_floor)? != self.key {
            return Err(Denial::PinMismatch);
        }
        self.key.admit(candidate.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 5,
        domain_id: 9,
        generation: Generation(3),
    };
    const STRICT: Policy = Policy {
        require_ed25519: true,
        min_rsa_bits: 2048,
    };
    const COMPAT: Policy = Policy {
        require_ed25519: false,
        ..STRICT
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: STRICT,
    };
    const PIN: Pin<'static> = Pin {
        domain: "sender.test",
        selector: "mail.2026",
        key: PublicKey::Ed25519(&[7; 32]),
        expires_at: 100,
    };
    const ED: Signature<'static> = Signature {
        domain: "SENDER.test",
        selector: "Mail.2026",
        algorithm: "ed25519-sha256",
        key: PIN.key,
        signature: &[8; 64],
    };
    const RSA: Signature<'static> = Signature {
        algorithm: "rsa-sha256",
        key: PublicKey::RsaModulus(&[0xff; 256]),
        signature: &[9; 256],
        ..ED
    };

    fn authorized(tenant: i64) -> bool {
        tenant == BINDING.tenant_id
    }

    fn guard() -> Result<Ed25519KeyPinGuard<'static>, Denial> {
        Ed25519KeyPinGuard::new(BINDING, PIN, Policy::default())
    }

    #[test]
    fn exact_raw_lengths_and_nonzero_values_at_both_boundaries() -> Result<(), Denial> {
        let mut guard = guard()?;
        assert_eq!(
            guard.admit(LIVE, ED, 0, authorized),
            Ok(VerificationKey::Ed25519)
        );
        for bytes in [&[][..], &[1; 31], &[0; 32], &[1; 33], &[1; 64]] {
            let key = PublicKey::Ed25519(bytes);
            assert_eq!(
                Ed25519KeyPinGuard::new(BINDING, Pin { key, ..PIN }, STRICT).err(),
                Some(InvalidKey)
            );
            assert_eq!(
                guard.admit(LIVE, Signature { key, ..ED }, 0, authorized),
                Err(InvalidKey)
            );
        }
        for signature in [&[][..], &[1; 32], &[1; 63], &[0; 64], &[1; 65]] {
            assert_eq!(
                guard.admit(LIVE, Signature { signature, ..ED }, 0, authorized),
                Err(InvalidSignature)
            );
        }
        // A change at either end must fail the pin comparison.
        for index in [0, 31] {
            let mut bytes = [7; 32];
            bytes[index] ^= 1;
            let key = PublicKey::Ed25519(&bytes);
            assert_eq!(
                guard.admit(LIVE, Signature { key, ..ED }, 0, authorized),
                Err(PinMismatch)
            );
        }
        let mut last = [0; 64];
        last[63] = 1;
        guard.admit(
            LIVE,
            Signature {
                signature: &last,
                ..ED
            },
            0,
            authorized,
        )?;
        Ok(())
    }

    #[test]
    fn pins_only_canonical_dns_owners_and_compares_without_trimming() -> Result<(), Denial> {
        let mut guard = guard()?;
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            ' ',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let domain = &format!("sender{c}.test");
            let selector = &format!("mail.2026{c}");
            for pin in [Pin { domain, ..PIN }, Pin { selector, ..PIN }] {
                assert_eq!(
                    Ed25519KeyPinGuard::new(BINDING, pin, STRICT).err(),
                    Some(InvalidOwner)
                );
            }
            for candidate in [Signature { domain, ..ED }, Signature { selector, ..ED }] {
                assert_eq!(
                    guard.admit(LIVE, candidate, 0, authorized),
                    Err(InvalidOwner)
                );
            }
        }
        for domain in [
            "127.1",
            "0x7f.1",
            "192.0.2.1",
            "name@sender.test",
            "sender.test.",
            "xn--a.test",
        ] {
            assert_eq!(
                Ed25519KeyPinGuard::new(BINDING, Pin { domain, ..PIN }, STRICT).err(),
                Some(InvalidOwner)
            );
        }
        for selector in ["", "a..b", "-a", "a_", &"s".repeat(64), &"abc.".repeat(64)] {
            assert_eq!(
                Ed25519KeyPinGuard::new(BINDING, Pin { selector, ..PIN }, STRICT).err(),
                Some(InvalidOwner)
            );
        }
        for candidate in [
            Signature {
                domain: "sub.sender.test",
                ..ED
            },
            Signature {
                selector: "other",
                ..ED
            },
        ] {
            assert_eq!(
                guard.admit(LIVE, candidate, 0, authorized),
                Err(InvalidOwner)
            );
        }
        Ok(())
    }

    #[test]
    fn binding_is_checked_before_observing_or_disclosing_a_latch() -> Result<(), Denial> {
        let mut guard = guard()?;
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                Ed25519KeyPinGuard::new(invalid, PIN, STRICT).err(),
                Some(InvalidBinding)
            );
            assert_eq!(guard.observe(invalid, State::Revoked), Err(InvalidBinding));
        }
        let foreign = [
            Binding {
                tenant_id: 6,
                ..BINDING
            },
            Binding {
                domain_id: 10,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ];
        for binding in foreign {
            assert_eq!(
                guard.observe(binding, State::KeyCompromised),
                Err(InvalidBinding)
            );
        }
        guard.admit(LIVE, ED, 0, authorized)?;
        assert_eq!(guard.observe(BINDING, State::Revoked), Err(Revoked));
        for binding in foreign {
            assert_eq!(guard.observe(binding, State::Active), Err(InvalidBinding));
        }
        assert_eq!(guard.observe(BINDING, State::Quarantined), Err(Revoked));
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_auth_clock_and_policy_but_quarantine_clears() -> Result<(), Denial>
    {
        let invalid = Policy {
            min_rsa_bits: 0,
            ..STRICT
        };
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::KeyCompromised, KeyCompromised),
        ] {
            for now in [-1, 1, i64::MAX] {
                let mut guard = guard()?;
                assert_eq!(guard.observe(BINDING, State::Quarantined), Err(Quarantined));
                guard.admit(LIVE, ED, 2, authorized)?;
                let live = Live {
                    state,
                    policy: invalid,
                    ..LIVE
                };
                let mut called = false;
                assert_eq!(
                    guard.admit(live, RSA, now, |_| {
                        called = true;
                        false
                    }),
                    Err(reason)
                );
                assert!(!called);
                assert_eq!(guard.admit(LIVE, ED, -1, authorized), Err(reason));
                assert_eq!(guard.admit(LIVE, ED, 3, authorized), Err(reason));
                assert_eq!(guard.last_now, 2);
            }
        }
        Ok(())
    }

    #[test]
    fn expiry_is_exclusive_and_cannot_be_rolled_back() -> Result<(), Denial> {
        for expires_at in [-1, 0, i64::MAX] {
            assert_eq!(
                Ed25519KeyPinGuard::new(BINDING, Pin { expires_at, ..PIN }, STRICT).err(),
                Some(InvalidExpiry)
            );
        }
        let mut guard = guard()?;
        guard.admit(LIVE, ED, 99, authorized)?;
        assert_eq!(guard.admit(LIVE, ED, 98, authorized), Err(ClockRegression));
        assert_eq!(guard.admit(LIVE, ED, 100, authorized), Err(Expired));
        assert_eq!(guard.admit(LIVE, ED, 0, authorized), Err(Expired));
        assert_eq!(
            guard.observe(BINDING, State::KeyCompromised),
            Err(KeyCompromised)
        );
        assert_eq!(guard.observe(BINDING, State::Active), Err(KeyCompromised));
        Ok(())
    }

    #[test]
    fn valid_clock_fences_expiry_even_when_policy_is_unavailable() -> Result<(), Denial> {
        let mut guard = guard()?;
        let policy = Policy {
            min_rsa_bits: 0,
            ..STRICT
        };
        let invalid = Live { policy, ..LIVE };
        assert_eq!(guard.admit(invalid, ED, 101, authorized), Err(Expired));
        assert_eq!(guard.last_now, 0);
        assert_eq!(guard.admit(LIVE, ED, 99, authorized), Err(Expired));
        assert_eq!(guard.observe(BINDING, State::Revoked), Err(Revoked));
        assert_eq!(
            guard.observe(BINDING, State::KeyCompromised),
            Err(KeyCompromised)
        );
        assert_eq!(guard.observe(BINDING, State::Revoked), Err(KeyCompromised));
        Ok(())
    }

    #[test]
    fn no_algorithm_confusion_or_rsa_fallback() -> Result<(), Denial> {
        let mut guard = guard()?;
        let compat = Live {
            policy: COMPAT,
            ..LIVE
        };
        for algorithm in [
            "rsa-sha1",
            "ed25519-sha1",
            "ED25519-SHA256",
            "ed25519-sha256 ",
            "",
        ] {
            for sig in [ED, RSA] {
                assert_eq!(
                    guard.admit(compat, Signature { algorithm, ..sig }, 0, authorized),
                    Err(UnsupportedAlgorithm)
                );
            }
        }
        for sig in [
            Signature {
                algorithm: RSA.algorithm,
                ..ED
            },
            Signature {
                algorithm: ED.algorithm,
                ..RSA
            },
        ] {
            assert_eq!(
                guard.admit(LIVE, sig, 0, authorized),
                Err(UnsupportedAlgorithm)
            );
        }
        for key in [PublicKey::RsaModulus(&[0xff; 128]), RSA.key] {
            assert_eq!(
                guard.admit(compat, Signature { key, ..RSA }, 0, authorized),
                Err(Downgrade)
            );
        }
        guard.admit(LIVE, ED, 1, authorized)?;
        Ok(())
    }

    #[test]
    fn compatibility_requires_its_own_strong_pin_and_floors_only_tighten() -> Result<(), Denial> {
        let pin = Pin {
            key: RSA.key,
            ..PIN
        };
        let live = Live {
            policy: COMPAT,
            ..LIVE
        };
        assert_eq!(
            Ed25519KeyPinGuard::new(BINDING, pin, STRICT).err(),
            Some(Downgrade)
        );
        let mut guard = Ed25519KeyPinGuard::new(BINDING, pin, COMPAT)?;
        assert_eq!(
            guard.admit(live, RSA, 0, authorized),
            Ok(VerificationKey::Rsa { modulus_bits: 2048 })
        );
        for signature in [&[1; 255][..], &[0; 256], &[1; 257]] {
            assert_eq!(
                guard.admit(live, Signature { signature, ..RSA }, 0, authorized),
                Err(InvalidSignature)
            );
        }
        for (key, reason) in [
            (PublicKey::RsaModulus(&[0xff; 128]), WeakRsa),
            (PublicKey::RsaModulus(&[0x7f; 256]), WeakRsa),
            (PublicKey::RsaModulus(&[0xff; 1025]), InvalidKey),
            (PublicKey::RsaModulus(&[0xfd; 256]), PinMismatch),
        ] {
            assert_eq!(
                guard.admit(live, Signature { key, ..RSA }, 0, authorized),
                Err(reason)
            );
        }
        let stronger = Policy {
            min_rsa_bits: 3072,
            ..COMPAT
        };
        assert_eq!(
            guard.admit(
                Live {
                    policy: stronger,
                    ..live
                },
                RSA,
                1,
                authorized
            ),
            Err(WeakRsa)
        );
        assert_eq!(guard.admit(live, RSA, 2, authorized), Err(WeakRsa));
        assert_eq!(guard.admit(LIVE, RSA, 3, authorized), Err(Downgrade));
        assert_eq!(guard.admit(live, RSA, 4, authorized), Err(Downgrade));
        Ok(())
    }

    #[test]
    fn invalid_input_cannot_poison_the_clock_policy_or_expiry() -> Result<(), Denial> {
        let pin = Pin {
            key: RSA.key,
            ..PIN
        };
        let mut guard = Ed25519KeyPinGuard::new(BINDING, pin, COMPAT)?;
        for min_rsa_bits in [0, 2047, 8193, u16::MAX] {
            let policy = Policy {
                min_rsa_bits,
                ..STRICT
            };
            assert_eq!(
                Ed25519KeyPinGuard::new(BINDING, PIN, policy).err(),
                Some(InvalidPolicy)
            );
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, RSA, 99, authorized),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(guard.admit(LIVE, RSA, now, authorized), Err(InvalidClock));
        }
        assert_eq!(guard.admit(LIVE, RSA, 100, |_| false), Err(InvalidScope));
        assert_eq!(guard.last_now, 0);
        guard.admit(
            Live {
                policy: COMPAT,
                ..LIVE
            },
            RSA,
            1,
            authorized,
        )?;
        Ok(())
    }

    #[test]
    fn errors_only_expose_static_reasons() -> Result<(), Denial> {
        let candidate = Signature {
            domain: "private@sender.test",
            selector: "private-selector",
            key: PublicKey::Ed25519(b"private-key"),
            signature: b"private-signature",
            ..ED
        };
        let result = guard()?.admit(LIVE, candidate, 0, authorized);
        assert_eq!(format!("{result:?}"), "Err(InvalidOwner)");
        Ok(())
    }
}
