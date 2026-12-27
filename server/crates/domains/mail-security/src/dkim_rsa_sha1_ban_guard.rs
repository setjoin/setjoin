//! DKIM verification admission under RFC 8301 and RFC 8463. The local RSA
//! minimum is 2048 significant bits. Provision one DNS owner per binding and
//! serialize trusted status updates and checks through the same guard. The
//! caller preserves terminal decisions and clock and policy floors on restart.
//!
//! Check the query method before DNS. Supply unique, parsed tags and the
//! provider-validated public component for that exact owner. Admission still
//! requires cryptographic verification of the same message, signature and key.
#![forbid(unsafe_code)]

pub use crate::dkim_ed25519_key_pin_guard::{Binding, PublicKey, Signature, VerificationKey};
use crate::dkim_key_length_floor_guard::{Owner, Scope};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256, Sha512};

const MIN_RSA_BITS: u16 = 2048;
const MAX_RSA_BITS: u16 = 8192;

#[derive(Clone, Copy)]
pub struct Policy {
    pub min_rsa_bits: u16,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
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
    Disabled,
    Revoked,
    Compromised,
}

/// Fresh authority evidence, independent of the message and DNS lookup.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Supply complete tag values without splitting lists or discarding unknown
/// methods. Only an absent tag may be represented by None.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub signature: Signature<'a>,
    /// DKIM-Signature q=.
    pub query_methods: Option<&'a str>,
    /// DNS key record h=. The signature's h= lists signed header names.
    pub key_hashes: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidOwner,
    InvalidScope,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    UnsupportedQuery,
    UnsupportedAlgorithm,
    InvalidKey,
    WeakRsa,
    InvalidSignature,
}

/// RFC 6376 defaults an omitted q= to dns/txt. Reject fallback lists even
/// when they include that method. Call before dispatching any lookup.
pub fn check_query(query_methods: Option<&str>) -> Result<(), Denial> {
    match query_methods {
        None | Some("dns/txt") => Ok(()),
        Some(_) => Err(Denial::UnsupportedQuery),
    }
}

pub struct Guard<'a> {
    binding: Binding,
    domain: &'a str,
    selector: &'a str,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
}

impl<'a> Guard<'a> {
    /// Bind the authorized d= and s= independently of the incoming signature.
    pub fn new(
        binding: Binding,
        domain: &'a str,
        selector: &'a str,
        policy: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate()?;
        Owner::new(domain, selector).map_err(|_| Denial::InvalidOwner)?;
        Ok(Self {
            binding,
            domain,
            selector,
            held_floor: policy,
            last_now: 0,
            terminal: None,
        })
    }

    /// Deliver trusted events even without a principal, clock or policy.
    /// A stronger terminal reason supersedes a weaker one for this generation.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let reason = match (self.terminal, state) {
            (Some(Denial::Compromised), _) | (_, State::Compromised) => Denial::Compromised,
            (Some(Denial::Revoked), _) | (_, State::Revoked) => Denial::Revoked,
            (Some(reason), _) => return Err(reason),
            (None, State::Disabled) => Denial::Disabled,
            (None, State::Quarantined) => return Err(Denial::Quarantined),
            (None, State::Active) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use trusted UTC Unix seconds and a fresh sealed local principal.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        evidence: Evidence<'_>,
        now: i64,
    ) -> Result<VerificationKey, Denial> {
        self.admit(live, evidence, now, |tenant| {
            Scope::require_direct_user(user, tenant).is_ok()
        })
    }

    fn admit(
        &mut self,
        live: Live,
        evidence: Evidence<'_>,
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
        live.policy.validate()?;
        // A bad message cannot roll back valid authority evidence.
        self.last_now = now;
        self.held_floor.min_rsa_bits = self.held_floor.min_rsa_bits.max(live.policy.min_rsa_bits);

        let sig = evidence.signature;
        // Exact equality to the bounded ASCII DNS owner rejects invisible
        // characters and aliases without normalizing attacker-controlled text.
        if !self.domain.eq_ignore_ascii_case(sig.domain)
            || !self.selector.eq_ignore_ascii_case(sig.selector)
        {
            return Err(Denial::InvalidOwner);
        }
        check_query(evidence.query_methods)?;
        if !matches!(evidence.key_hashes, None | Some("sha256")) {
            return Err(Denial::UnsupportedAlgorithm);
        }
        match (sig.algorithm, sig.key) {
            ("rsa-sha256", PublicKey::RsaModulus(n)) => {
                admit_rsa(n, sig.signature, self.held_floor.min_rsa_bits)
            }
            ("ed25519-sha256", PublicKey::Ed25519(key)) => admit_ed25519(key, sig.signature),
            _ => Err(Denial::UnsupportedAlgorithm),
        }
    }
}

fn admit_rsa(n: &[u8], signature: &[u8], floor: u16) -> Result<VerificationKey, Denial> {
    // The provider supplies the unsigned big-endian magnitude, with any
    // required DER sign octet already removed, and validates the exponent.
    let [first, .., last] = n else {
        return Err(Denial::InvalidKey);
    };
    if *first == 0 || last & 1 == 0 || n.len() > usize::from(MAX_RSA_BITS / 8) {
        return Err(Denial::InvalidKey);
    }
    let modulus_bits = u16::try_from(n.len())
        .ok()
        .and_then(|len| len.checked_mul(8))
        .and_then(|bits| bits.checked_sub(u16::try_from(first.leading_zeros()).ok()?))
        .ok_or(Denial::InvalidKey)?;
    if modulus_bits < floor {
        return Err(Denial::WeakRsa);
    }
    if signature.len() != n.len() || signature.iter().all(|&b| b == 0) {
        return Err(Denial::InvalidSignature);
    }
    Ok(VerificationKey::Rsa { modulus_bits })
}

fn admit_ed25519(key: &[u8], signature: &[u8]) -> Result<VerificationKey, Denial> {
    let key: [u8; 32] = key.try_into().map_err(|_| Denial::InvalidKey)?;
    if CtOutput::<Sha256>::new(key.into()) == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidKey);
    }
    let signature: [u8; 64] = signature.try_into().map_err(|_| Denial::InvalidSignature)?;
    if CtOutput::<Sha512>::new(signature.into()) == CtOutput::new([0; 64].into()) {
        return Err(Denial::InvalidSignature);
    }
    Ok(VerificationKey::Ed25519)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        domain_id: 11,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Policy { min_rsa_bits: 2048 },
    };
    const RSA: Evidence<'static> = Evidence {
        signature: Signature {
            domain: "sender.test",
            selector: "mail.2026",
            algorithm: "rsa-sha256",
            key: PublicKey::RsaModulus(&[0xff; 256]),
            signature: &[3; 256],
        },
        query_methods: Some("dns/txt"),
        key_hashes: Some("sha256"),
    };
    const ED: Evidence<'static> = Evidence {
        signature: Signature {
            algorithm: "ed25519-sha256",
            key: PublicKey::Ed25519(&[7; 32]),
            signature: &[3; 64],
            ..RSA.signature
        },
        ..RSA
    };

    fn guard() -> Result<Guard<'static>, Denial> {
        Guard::new(BINDING, "SENDER.test", "Mail.2026", Policy::default())
    }

    fn authorized(tenant_id: i64) -> bool {
        tenant_id == BINDING.tenant_id
    }

    fn check(evidence: Evidence<'_>) -> Result<VerificationKey, Denial> {
        guard()?.admit(LIVE, evidence, 0, authorized)
    }

    #[test]
    fn only_sha256_with_the_matching_key_kind_is_admitted() {
        for (evidence, expected) in [
            (RSA, VerificationKey::Rsa { modulus_bits: 2048 }),
            (ED, VerificationKey::Ed25519),
        ] {
            assert_eq!(check(evidence), Ok(expected));
            assert_eq!(
                check(Evidence {
                    query_methods: None,
                    key_hashes: None,
                    ..evidence
                }),
                Ok(expected)
            );
            for algorithm in [
                "rsa-sha1",
                "RSA-SHA1",
                "ed25519-sha1",
                "rsa-sha512",
                "rsa-sha256\0",
                "ed25519-sha256 ",
                "",
                "unknown",
            ] {
                let mut bad = evidence;
                bad.signature.algorithm = algorithm;
                assert_eq!(check(bad), Err(UnsupportedAlgorithm));
            }
            for hashes in [
                "sha1",
                "SHA1",
                "sha256:sha1",
                "sha1:sha256",
                "sha256:unknown",
                "sha512",
                "",
                "sha256\t",
            ] {
                let bad = Evidence {
                    key_hashes: Some(hashes),
                    ..evidence
                };
                assert_eq!(check(bad), Err(UnsupportedAlgorithm));
            }
            let mut mismatch = evidence;
            mismatch.signature.algorithm = match evidence.signature.key {
                PublicKey::Ed25519(_) => RSA.signature.algorithm,
                PublicKey::RsaModulus(_) => ED.signature.algorithm,
            };
            assert_eq!(check(mismatch), Err(UnsupportedAlgorithm));
        }
    }

    #[test]
    fn query_is_checked_before_dns_and_again_at_admission() {
        assert_eq!(check_query(None), Ok(()));
        assert_eq!(check_query(Some("dns/txt")), Ok(()));
        for method in [
            "",
            "dns",
            "dns/mx",
            "DNS/TXT",
            "dns/txt:other",
            "other:dns/txt",
            "dns/txt:dns/txt",
            "dns/txt ",
            "dns/txt\r\n",
            "dns/txt\0",
        ] {
            let query_methods = Some(method);
            assert_eq!(check_query(query_methods), Err(UnsupportedQuery));
            for evidence in [RSA, ED] {
                assert_eq!(
                    check(Evidence {
                        query_methods,
                        ..evidence
                    }),
                    Err(UnsupportedQuery)
                );
            }
        }
    }

    #[test]
    fn rsa_counts_significant_bits_and_rejects_padding_and_even_moduli() {
        let mut padded = [0xff; 257];
        padded[0] = 0;
        let mut even = [0xff; 256];
        even[255] = 0xfe;
        for (n, reason) in [
            (&[][..], InvalidKey),
            (&[0xff; 128], WeakRsa),
            (&[0x7f; 256], WeakRsa),
            (&padded, InvalidKey),
            (&even, InvalidKey),
            (&[0xff; 1025], InvalidKey),
        ] {
            let mut bad = RSA;
            bad.signature.key = PublicKey::RsaModulus(n);
            assert_eq!(check(bad), Err(reason));
        }
        for (n, signature, modulus_bits) in [
            (&[1; 257][..], &[2; 257][..], 2049),
            (&[0xff; 1024], &[2; 1024], 8192),
        ] {
            let mut good = RSA;
            good.signature.key = PublicKey::RsaModulus(n);
            good.signature.signature = signature;
            assert_eq!(check(good), Ok(VerificationKey::Rsa { modulus_bits }));
        }
    }

    #[test]
    fn exact_nonzero_public_key_and_signature_widths() {
        for key in [&[1; 31][..], &[0; 32], &[1; 33]] {
            let mut bad = ED;
            bad.signature.key = PublicKey::Ed25519(key);
            assert_eq!(check(bad), Err(InvalidKey));
        }
        for (mut evidence, bytes) in [
            (ED, &[1; 63][..]),
            (ED, &[0; 64]),
            (ED, &[1; 65]),
            (RSA, &[1; 255]),
            (RSA, &[0; 256]),
            (RSA, &[1; 257]),
        ] {
            evidence.signature.signature = bytes;
            assert_eq!(check(evidence), Err(InvalidSignature));
        }
    }

    #[test]
    fn owner_must_be_bounded_canonical_and_match_provisioning() {
        let long = "x".repeat(64);
        for invalid in [
            "",
            "-bad",
            "bad-",
            "bad..name",
            &long,
            "x\0",
            "x\t",
            "x\n",
            "x\u{c}",
            "x\u{7f}",
            "x\u{85}",
            "x\u{a0}",
            "x\u{34f}",
            "x\u{115f}",
            "x\u{1160}",
            "x\u{3164}",
            "x\u{ffa0}",
            "x\u{200b}",
            "x\u{202e}",
            "x\u{2066}",
            "x\u{fe00}",
            "x\u{fe0f}",
            "x\u{e0100}",
            "x\u{e01ef}",
            "x\u{feff}",
        ] {
            let domain = format!("{invalid}.test");
            for (d, s) in [(domain.as_str(), "mail"), ("sender.test", invalid)] {
                assert_eq!(
                    Guard::new(BINDING, d, s, LIVE.policy).err(),
                    Some(InvalidOwner)
                );
            }
        }
        for d in ["127.1", "0177.0.0.1", "0x7f.1", "127.0.0.1", "sender.test."] {
            assert_eq!(
                Guard::new(BINDING, d, "mail", LIVE.policy).err(),
                Some(InvalidOwner)
            );
        }
        for (domain, selector) in [
            ("other.test", "mail.2026"),
            ("sender.test", "other"),
            ("sender.test\u{c}", "mail.2026"),
            ("sender.test", "mail.2026\u{fe0f}"),
        ] {
            let mut bad = RSA;
            bad.signature.domain = domain;
            bad.signature.selector = selector;
            assert_eq!(check(bad), Err(InvalidOwner));
        }
    }

    #[test]
    fn foreign_binding_cannot_set_upgrade_or_probe_a_latch() -> Result<(), Denial> {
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
                Guard::new(invalid, "sender.test", "mail", LIVE.policy).err(),
                Some(InvalidBinding)
            );
            assert_eq!(guard.observe(invalid, State::Revoked), Err(InvalidBinding));
        }
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                domain_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ];
        for binding in foreign {
            assert_eq!(guard.observe(binding, State::Disabled), Err(InvalidBinding));
        }
        guard.admit(LIVE, RSA, 0, authorized)?;
        assert_eq!(guard.observe(BINDING, State::Disabled), Err(Disabled));
        for binding in foreign {
            let live = Live {
                binding,
                state: State::Compromised,
                ..LIVE
            };
            assert_eq!(guard.admit(live, RSA, -1, authorized), Err(InvalidBinding));
        }
        assert_eq!(guard.observe(BINDING, State::Active), Err(Disabled));
        Ok(())
    }

    #[test]
    fn quarantine_clears_but_terminal_reasons_only_escalate() -> Result<(), Denial> {
        let mut guard = guard()?;
        assert_eq!(guard.observe(BINDING, State::Quarantined), Err(Quarantined));
        guard.admit(LIVE, ED, 0, authorized)?;
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Disabled, Revoked),
            (State::Compromised, Compromised),
            (State::Revoked, Compromised),
            (State::Disabled, Compromised),
        ] {
            assert_eq!(guard.observe(BINDING, state), Err(reason));
            assert_eq!(guard.observe(BINDING, State::Quarantined), Err(reason));
            assert_eq!(guard.observe(BINDING, State::Active), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_authorization_clock_and_policy() -> Result<(), Denial> {
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
        ] {
            for now in [-1, 0, 2, i64::MAX] {
                let mut guard = guard()?;
                guard.admit(LIVE, ED, 1, authorized)?;
                let live = Live {
                    state,
                    policy: Policy { min_rsa_bits: 0 },
                    ..LIVE
                };
                let mut called = false;
                assert_eq!(
                    guard.admit(live, ED, now, |_| {
                        called = true;
                        false
                    }),
                    Err(reason)
                );
                assert!(!called);
                assert_eq!(guard.admit(LIVE, RSA, -1, authorized), Err(reason));
                assert_eq!(guard.admit(LIVE, ED, 3, authorized), Err(reason));
                assert_eq!(guard.last_now, 1);
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_policy_clock_and_scope_cannot_poison_either_floor() -> Result<(), Denial> {
        let mut guard = guard()?;
        guard.admit(LIVE, RSA, 1, authorized)?;
        for min_rsa_bits in [0, 1024, 2047, 8193, u16::MAX] {
            let policy = Policy { min_rsa_bits };
            assert_eq!(
                Guard::new(BINDING, "sender.test", "mail", policy).err(),
                Some(InvalidPolicy)
            );
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, ED, 99, authorized),
                Err(InvalidPolicy)
            );
        }
        let strong = Live {
            policy: Policy { min_rsa_bits: 8192 },
            ..LIVE
        };
        for now in [-1, i64::MAX] {
            assert_eq!(guard.admit(strong, ED, now, authorized), Err(InvalidClock));
        }
        assert_eq!(guard.admit(strong, ED, 0, authorized), Err(ClockRegression));
        assert_eq!(guard.admit(strong, ED, 99, |_| false), Err(InvalidScope));
        guard.admit(LIVE, RSA, 1, authorized)?;
        assert_eq!(guard.admit(strong, RSA, 5, authorized), Err(WeakRsa));
        assert_eq!(guard.admit(LIVE, ED, 4, authorized), Err(ClockRegression));
        assert_eq!(guard.admit(LIVE, RSA, 5, authorized), Err(WeakRsa));
        guard.admit(LIVE, ED, 5, authorized)?;
        Ok(())
    }

    #[test]
    fn denials_expose_only_static_reasons() {
        let mut bad = ED;
        bad.signature.domain = "private.test";
        bad.signature.selector = "private-selector";
        bad.signature.key = PublicKey::Ed25519(b"private-key");
        bad.signature.signature = b"private-signature";
        assert_eq!(format!("{:?}", check(bad)), "Err(InvalidOwner)");
    }
}
