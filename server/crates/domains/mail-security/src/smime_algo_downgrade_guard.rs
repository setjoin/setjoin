//! RFC 8551 policy for one CMS signer or recipient at a time. Check every
//! layer and recipient, including retries, against the actual CMS algorithms.
//! Never infer them from capabilities or MIME headers. The trusted verifier
//! owns PKIX, identity and authenticated certificate status. It must reject
//! inconsistent signature and key transport parameters, including weak or
//! default SHA-1 PSS/OAEP mask digests, before reporting verified evidence.
//!
//! Serialize all attempts for a binding on one guard. Deliver terminal events
//! even on abandoned attempts, fan out compromises to every use of the key,
//! and restore durable fences and floors before use after restart.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
pub use x509_parser::extensions::KeyUsage;

type Pin = CtOutput<Sha256>;
const MIN_RSA_BITS: u16 = 2048;
const MAX_RSA_BITS: u16 = 8192;
// Last second of year 9999 in X.509 GeneralizedTime.
const MAX_UNIX_SECS: i64 = 253_402_300_799;

/// Closed outcomes. Inputs and guard state deliberately omit Debug and serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    Compromised,
    UnknownStatus,
    Ineligible,
    InvalidClock,
    ClockRegression,
    InvalidPolicy,
    InvalidCertificate,
    NotYetValid,
    Expired,
    WrongKeyUsage,
    WeakOrUnsupportedKey,
    WeakOrUnsupportedDigest,
    WeakOrUnsupportedCipher,
    AeadRequired,
}

/// Independently provision the expected SHA-256 pins over complete DER
/// SubjectPublicKeyInfo values. Change generation on every certificate
/// reissue, even when both keys are reused.
#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    actor: ActorId,
    generation: Generation,
    issuer: Pin,
    leaf: Pin,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        actor: ActorId,
        generation: Generation,
        issuer_spki_sha256: [u8; 32],
        leaf_spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let issuer = Pin::new(issuer_spki_sha256.into());
        let leaf = Pin::new(leaf_spki_sha256.into());
        let zero = Pin::new([0; 32].into());
        if tenant_id <= 0 || generation == Generation(0) || (issuer == zero) | (leaf == zero) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            actor,
            generation,
            issuer,
            leaf,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.actor == other.actor)
            & (self.generation == other.generation)
            & (self.issuer == other.issuer)
            & (self.leaf == other.leaf)
    }
}

#[derive(Clone, Copy)]
pub enum Status {
    Good,
    Unknown,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub enum Digest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Unknown,
}

#[derive(Clone, Copy)]
pub enum Cipher {
    Rc2,
    Des,
    TripleDes,
    Aes128Cbc,
    Aes256Cbc,
    Aes128Gcm,
    Aes256Gcm,
    Unknown,
}

#[derive(Clone, Copy)]
pub enum Cms {
    Sign { digest: Digest },
    Encrypt { cipher: Cipher },
}

#[derive(Clone, Copy)]
pub enum PublicKey {
    /// Significant modulus bits, excluding any DER sign octet.
    Rsa {
        bits: u32,
    },
    P256,
    P384,
    Unknown,
}

/// Trusted verifier projection of the exact leaf and its immediate issuer.
/// Supply None for missing KeyUsage. Unverified paths, CA leaves, invalid
/// extensions, wrong identity or missing emailProtection must set verified
/// to false. Times are Unix seconds with an exclusive expiry.
#[derive(Clone, Copy)]
pub struct Certificate<'a> {
    /// Derive both pins from this verified path independently of the guard.
    pub binding: &'a Binding,
    pub status: Status,
    pub verified: bool,
    pub not_before: i64,
    pub not_after: i64,
    pub key: PublicKey,
    pub key_usage: Option<KeyUsage>,
    pub signature_digest: Digest,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// 2048 through 8192 inclusive.
    pub min_rsa_bits: u16,
    /// 256, 384 or 512.
    pub min_digest_bits: u16,
    /// 128 or 256.
    pub min_aes_bits: u16,
    pub require_aead: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_rsa_bits: MIN_RSA_BITS,
            min_digest_bits: 256,
            min_aes_bits: 128,
            require_aead: true,
        }
    }
}

impl Policy {
    fn tighten(self, live: Self) -> Result<Self, Denial> {
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&live.min_rsa_bits)
            || !matches!(live.min_digest_bits, 256 | 384 | 512)
            || !matches!(live.min_aes_bits, 128 | 256)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            min_rsa_bits: self.min_rsa_bits.max(live.min_rsa_bits),
            min_digest_bits: self.min_digest_bits.max(live.min_digest_bits),
            min_aes_bits: self.min_aes_bits.max(live.min_aes_bits),
            require_aead: self.require_aead || live.require_aead,
        })
    }

    fn check_digest(self, digest: Digest) -> Result<(), Denial> {
        let bits = match digest {
            Digest::Sha256 => 256,
            Digest::Sha384 => 384,
            Digest::Sha512 => 512,
            Digest::Md5 | Digest::Sha1 | Digest::Unknown => {
                return Err(Denial::WeakOrUnsupportedDigest)
            }
        };
        if bits < self.min_digest_bits {
            return Err(Denial::WeakOrUnsupportedDigest);
        }
        Ok(())
    }

    fn check_cipher(self, cipher: Cipher) -> Result<(), Denial> {
        let (bits, aead) = match cipher {
            Cipher::Aes128Gcm => (128, true),
            Cipher::Aes256Gcm => (256, true),
            Cipher::Aes128Cbc => (128, false),
            Cipher::Aes256Cbc => (256, false),
            Cipher::Rc2 | Cipher::Des | Cipher::TripleDes | Cipher::Unknown => {
                return Err(Denial::WeakOrUnsupportedCipher)
            }
        };
        if self.require_aead && !aead {
            return Err(Denial::AeadRequired);
        }
        if bits < self.min_aes_bits {
            return Err(Denial::WeakOrUnsupportedCipher);
        }
        Ok(())
    }

    fn check(self, cert: Certificate<'_>, cms: Cms, now: i64) -> Result<(), Denial> {
        if !cert.verified
            || cert.not_before < 0
            || cert.not_before >= cert.not_after
            || cert.not_after > MAX_UNIX_SECS
        {
            return Err(Denial::InvalidCertificate);
        }
        if now < cert.not_before {
            return Err(Denial::NotYetValid);
        }
        if now >= cert.not_after {
            return Err(Denial::Expired);
        }
        self.check_digest(cert.signature_digest)?;
        let usage = cert.key_usage.ok_or(Denial::WrongKeyUsage)?;
        let incompatible = match cert.key {
            PublicKey::Rsa { bits }
                if (u32::from(self.min_rsa_bits)..=u32::from(MAX_RSA_BITS)).contains(&bits) =>
            {
                usage.key_agreement()
            }
            PublicKey::P256 | PublicKey::P384 if matches!(cms, Cms::Sign { .. }) => {
                usage.key_encipherment() || usage.data_encipherment()
            }
            _ => return Err(Denial::WeakOrUnsupportedKey),
        };
        // Only the nine RFC 5280 bits are defined. EncipherOnly and
        // DecipherOnly have meaning exclusively with keyAgreement.
        if incompatible
            || usage.flags & !0x01ff != 0
            || usage.key_cert_sign()
            || usage.crl_sign()
            || ((usage.encipher_only() || usage.decipher_only()) && !usage.key_agreement())
        {
            return Err(Denial::WrongKeyUsage);
        }
        match cms {
            Cms::Sign { digest } if usage.digital_signature() || usage.non_repudiation() => {
                self.check_digest(digest)
            }
            Cms::Encrypt { cipher } if usage.key_encipherment() => self.check_cipher(cipher),
            _ => Err(Denial::WrongKeyUsage),
        }
    }
}

fn require_direct_user(user: &UserPrincipal, binding: &Binding) -> Result<(), Denial> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user() != binding.actor
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

/// Fixed storage per binding. A new message cannot reset a terminal decision.
pub struct Guard {
    expected: Binding,
    terminal: Option<Denial>,
    held_floor: Option<Policy>,
    last_now: i64,
}

impl Guard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            held_floor: None,
            last_now: 0,
        }
    }

    /// Deliver authenticated status independently of CMS, user, clock and policy.
    /// Only check can approve a CMS operation.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Good => return Ok(()),
            Status::Unknown => return Err(Denial::UnknownStatus),
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use the current sealed principal and trusted tenant policy on each call.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        cert: Certificate<'_>,
        cms: Cms,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(cert, cms, policy, now, |binding| {
            require_direct_user(user, binding)
        })
    }

    fn evaluate(
        &mut self,
        cert: Certificate<'_>,
        cms: Cms,
        policy: Policy,
        now: i64,
        authorize: impl FnOnce(&Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(cert.binding, cert.status)?;
        authorize(&self.expected)?;
        if !(0..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        // Validate the whole policy before advancing either watermark. A
        // rejected algorithm or expired leaf cannot undo a valid tightening.
        let floor = self.held_floor.unwrap_or(policy).tighten(policy)?;
        self.held_floor = Some(floor);
        self.last_now = now;
        floor.check(cert, cms, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SIGN: Cms = Cms::Sign {
        digest: Digest::Sha256,
    };
    const ENCRYPT: Cms = Cms::Encrypt {
        cipher: Cipher::Aes128Gcm,
    };
    const COMPAT: Policy = Policy {
        min_rsa_bits: 2048,
        min_digest_bits: 256,
        min_aes_bits: 128,
        require_aead: false,
    };
    const STRICT: Policy = Policy {
        min_rsa_bits: 3072,
        min_digest_bits: 384,
        min_aes_bits: 256,
        require_aead: true,
    };

    fn binding() -> Binding {
        Binding::new(7, ActorId::new(9).unwrap(), Generation(2), [1; 32], [2; 32]).unwrap()
    }

    fn cert(binding: &Binding) -> Certificate<'_> {
        Certificate {
            binding,
            status: Status::Good,
            verified: true,
            not_before: 10,
            not_after: 100,
            key: PublicKey::Rsa { bits: 2048 },
            key_usage: Some(KeyUsage { flags: 5 }),
            signature_digest: Digest::Sha256,
        }
    }

    fn attempt(
        guard: &mut Guard,
        cert: Certificate<'_>,
        cms: Cms,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        guard.evaluate(cert, cms, policy, now, |_| Ok(()))
    }

    #[test]
    fn rejects_weak_or_unrecognized_digests_on_the_leaf_and_cms() {
        let b = binding();
        let leaf = cert(&b);
        for digest in [Digest::Md5, Digest::Sha1, Digest::Unknown] {
            let weak = Certificate {
                signature_digest: digest,
                ..leaf
            };
            for cms in [SIGN, ENCRYPT] {
                assert_eq!(COMPAT.check(weak, cms, 10), Err(WeakOrUnsupportedDigest));
            }
            assert_eq!(
                COMPAT.check(leaf, Cms::Sign { digest }, 10),
                Err(WeakOrUnsupportedDigest)
            );
        }
        for digest in [Digest::Sha256, Digest::Sha384, Digest::Sha512] {
            assert_eq!(COMPAT.check(leaf, Cms::Sign { digest }, 10), Ok(()));
        }
    }

    #[test]
    fn legacy_ciphers_never_pass_and_cbc_needs_explicit_compatibility() {
        let b = binding();
        let check = |policy: Policy, cipher| policy.check(cert(&b), Cms::Encrypt { cipher }, 10);
        for cipher in [Cipher::Rc2, Cipher::Des, Cipher::TripleDes, Cipher::Unknown] {
            assert_eq!(check(COMPAT, cipher), Err(WeakOrUnsupportedCipher));
        }
        for cipher in [Cipher::Aes128Cbc, Cipher::Aes256Cbc] {
            assert_eq!(check(COMPAT, cipher), Ok(()));
            assert_eq!(check(Policy::default(), cipher), Err(AeadRequired));
        }
        for cipher in [Cipher::Aes128Gcm, Cipher::Aes256Gcm] {
            assert_eq!(check(Policy::default(), cipher), Ok(()));
        }
    }

    #[test]
    fn significant_rsa_bits_are_bounded_and_ec_is_signing_only() {
        let b = binding();
        let check = |key, cms| COMPAT.check(Certificate { key, ..cert(&b) }, cms, 10);
        for cms in [SIGN, ENCRYPT] {
            for bits in [0, 1024, 2047, 8193, u32::MAX] {
                assert_eq!(
                    check(PublicKey::Rsa { bits }, cms),
                    Err(WeakOrUnsupportedKey)
                );
            }
            for bits in [2048, 8192] {
                assert_eq!(check(PublicKey::Rsa { bits }, cms), Ok(()));
            }
            assert_eq!(check(PublicKey::Unknown, cms), Err(WeakOrUnsupportedKey));
        }
        for key in [PublicKey::P256, PublicKey::P384] {
            let signer = Certificate {
                key,
                key_usage: Some(KeyUsage { flags: 1 }),
                ..cert(&b)
            };
            assert_eq!(COMPAT.check(signer, SIGN, 10), Ok(()));
            assert_eq!(check(key, SIGN), Err(WrongKeyUsage));
            assert_eq!(check(key, ENCRYPT), Err(WeakOrUnsupportedKey));
        }
    }

    #[test]
    fn requires_explicit_purpose_specific_leaf_usage() {
        let b = binding();
        let check = |flags: Option<u16>, cms| {
            let key_usage = flags.map(|flags| KeyUsage { flags });
            COMPAT.check(
                Certificate {
                    key_usage,
                    ..cert(&b)
                },
                cms,
                10,
            )
        };
        for flags in [1, 2, 3] {
            assert_eq!(check(Some(flags), SIGN), Ok(()));
            assert_eq!(check(Some(flags), ENCRYPT), Err(WrongKeyUsage));
        }
        assert_eq!(check(Some(4), SIGN), Err(WrongKeyUsage));
        assert_eq!(check(Some(4), ENCRYPT), Ok(()));
        for cms in [SIGN, ENCRYPT] {
            assert_eq!(check(None, cms), Err(WrongKeyUsage));
            for flags in [0, 8, 16, 0x15, 0x25, 0x45, 0x85, 0x105, 0x205] {
                assert_eq!(check(Some(flags), cms), Err(WrongKeyUsage));
            }
        }
    }

    #[test]
    fn validity_is_half_open_and_expiry_cannot_be_rolled_back() {
        let b = binding();
        let mut guard = Guard::new(binding());
        let mut leaf = cert(&b);
        for (start, end) in [(-1, 20), (10, 10), (11, 10), (10, i64::MAX)] {
            leaf.not_before = start;
            leaf.not_after = end;
            assert_eq!(COMPAT.check(leaf, SIGN, 10), Err(InvalidCertificate));
        }
        let leaf = cert(&b);
        assert_eq!(
            COMPAT.check(
                Certificate {
                    verified: false,
                    ..leaf
                },
                SIGN,
                10
            ),
            Err(InvalidCertificate)
        );
        for (now, result) in [
            (0, Err(NotYetValid)),
            (9, Err(NotYetValid)),
            (10, Ok(())),
            (99, Ok(())),
            (100, Err(Expired)),
            (99, Err(ClockRegression)),
        ] {
            assert_eq!(attempt(&mut guard, leaf, SIGN, COMPAT, now), result);
        }
    }

    #[test]
    fn bad_policy_or_clock_cannot_raise_either_watermark() {
        let b = binding();
        let mut guard = Guard::new(binding());
        let mut check = |policy, now| attempt(&mut guard, cert(&b), ENCRYPT, policy, now);
        assert_eq!(check(COMPAT, 10), Ok(()));
        for invalid in [
            Policy {
                min_rsa_bits: 2047,
                ..STRICT
            },
            Policy {
                min_rsa_bits: 8193,
                ..STRICT
            },
            Policy {
                min_aes_bits: 127,
                ..STRICT
            },
            Policy {
                min_aes_bits: 257,
                ..STRICT
            },
            Policy {
                min_digest_bits: 160,
                ..STRICT
            },
            Policy {
                min_digest_bits: 513,
                ..STRICT
            },
        ] {
            assert_eq!(check(invalid, 90), Err(InvalidPolicy));
        }
        for now in [-1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(check(STRICT, now), Err(InvalidClock));
        }
        assert_eq!(check(STRICT, 9), Err(ClockRegression));
        assert_eq!(check(COMPAT, 10), Ok(()));
    }

    #[test]
    fn denied_downgrade_still_preserves_each_valid_floor() {
        let b = binding();
        let mut guard = Guard::new(binding());
        let mut leaf = cert(&b);
        leaf.signature_digest = Digest::Sha384;
        assert_eq!(
            attempt(&mut guard, leaf, SIGN, STRICT, 10),
            Err(WeakOrUnsupportedKey)
        );
        assert_eq!(
            attempt(&mut guard, leaf, SIGN, COMPAT, 10),
            Err(WeakOrUnsupportedKey)
        );
        leaf.key = PublicKey::Rsa { bits: 3072 };
        let mut check = |cms| attempt(&mut guard, leaf, cms, COMPAT, 11);
        assert_eq!(check(SIGN), Err(WeakOrUnsupportedDigest));
        assert_eq!(
            check(Cms::Sign {
                digest: Digest::Sha384
            }),
            Ok(())
        );
        assert_eq!(check(ENCRYPT), Err(WeakOrUnsupportedCipher));
        assert_eq!(
            check(Cms::Encrypt {
                cipher: Cipher::Aes256Cbc
            }),
            Err(AeadRequired)
        );
        assert_eq!(
            check(Cms::Encrypt {
                cipher: Cipher::Aes256Gcm
            }),
            Ok(())
        );
    }

    #[test]
    fn invalid_bindings_and_foreign_events_neither_poison_nor_reveal_state() {
        let b = binding();
        let make = |tenant, generation, issuer, leaf| {
            Binding::new(tenant, b.actor, Generation(generation), issuer, leaf)
        };
        for invalid in [
            make(0, 2, [1; 32], [2; 32]),
            make(7, 0, [1; 32], [2; 32]),
            make(7, 2, [0; 32], [2; 32]),
            make(7, 2, [1; 32], [0; 32]),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        for foreign in [
            make(8, 2, [1; 32], [2; 32]).unwrap(),
            make(7, 3, [1; 32], [2; 32]).unwrap(),
            make(7, 2, [3; 32], [2; 32]).unwrap(),
            make(7, 2, [1; 32], [3; 32]).unwrap(),
            Binding {
                actor: ActorId::new(10).unwrap(),
                ..binding()
            },
        ] {
            let mut guard = Guard::new(binding());
            assert_eq!(
                guard.observe(&foreign, Status::Revoked),
                Err(BindingMismatch)
            );
            assert_eq!(attempt(&mut guard, cert(&b), SIGN, COMPAT, 10), Ok(()));
            assert_eq!(guard.observe(&b, Status::Compromised), Err(Compromised));
            assert_eq!(guard.observe(&foreign, Status::Good), Err(BindingMismatch));
        }
    }

    #[test]
    fn terminal_status_precedes_authorization_clock_policy_and_transient_state() {
        let b = binding();
        let bad = Policy {
            min_rsa_bits: 0,
            ..STRICT
        };
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let mut guard = Guard::new(binding());
            let leaf = Certificate {
                status,
                verified: false,
                ..cert(&b)
            };
            assert_eq!(
                guard.evaluate(leaf, SIGN, bad, -1, |_| panic!("unexpected authorization")),
                Err(reason)
            );
            assert_eq!(guard.observe(&b, Status::Unknown), Err(reason));
            assert_eq!(
                attempt(&mut guard, cert(&b), ENCRYPT, bad, i64::MAX),
                Err(reason)
            );
            assert_eq!(attempt(&mut guard, cert(&b), SIGN, COMPAT, 10), Err(reason));

            let mut independent = Guard::new(binding());
            assert_eq!(independent.observe(&b, status), Err(reason));
            assert_eq!(independent.observe(&b, Status::Good), Err(reason));
        }
    }

    #[test]
    fn unknown_status_and_ineligible_actor_fail_without_advancing_state() {
        let b = binding();
        let mut guard = Guard::new(binding());
        let unknown = Certificate {
            status: Status::Unknown,
            ..cert(&b)
        };
        assert_eq!(
            attempt(&mut guard, unknown, SIGN, STRICT, 90),
            Err(UnknownStatus)
        );
        assert_eq!(
            guard.evaluate(cert(&b), SIGN, STRICT, 90, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        assert_eq!(attempt(&mut guard, cert(&b), SIGN, COMPAT, 10), Ok(()));
        assert_eq!(format!("{BindingMismatch:?}"), "BindingMismatch");
    }
}
