//! Process-local RFC 8555 account key admission and confirmed key changes.
//! Keep one guard per authenticated tenant and account across all operations.
//! The caller authenticates account status and key changes, verifies possession,
//! and must preserve and replay trusted history across restarts. Never initialize
//! a fresh guard from a presented key. No private keys or URLs enter this module.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt;

const MAX_RSA_BYTES: usize = 2048;
/// Per tenant/account pair. Exhaustion bars further rotations without eviction.
pub const MAX_RETIRED_KEYS: usize = 128;
type Fingerprint = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    InvalidKey,
    InvalidClock,
    InvalidPolicy,
    Unknown,
    Expired,
    Deactivated,
    Compromised,
    RotatedOut,
    AtCapacity,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ACME account key denied")
    }
}

impl std::error::Error for Denial {}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    account: Fingerprint,
    thumbprint: Fingerprint,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

impl Binding {
    /// Use SHA-256 of the exact validated ACME account URL (kid) and the raw
    /// RFC 7638 SHA-256 thumbprint. Provision the pin independently of evidence.
    pub fn new(
        tenant_id: i64,
        account_url_sha256: [u8; 32],
        jwk_thumbprint: [u8; 32],
    ) -> Result<Self, Denial> {
        let account = Fingerprint::new(account_url_sha256.into());
        let thumbprint = Fingerprint::new(jwk_thumbprint.into());
        let zero = Fingerprint::new([0; 32].into());
        if tenant_id <= 0 || (account == zero) | (thumbprint == zero) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            account,
            thumbprint,
        })
    }

    fn same_account(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id) & (self.account == other.account)
    }
}

/// Decoded public JWK parameters and the actual JWS algorithm. RSA integers
/// are minimal unsigned big-endian magnitudes, with a 2048–16384 bit odd
/// modulus and an odd exponent from 3 through u64::MAX.
#[derive(Clone, Copy)]
pub enum PublicJwk<'a> {
    Ec {
        alg: &'a str,
        crv: &'a str,
        x: &'a [u8; 32],
        y: &'a [u8; 32],
    },
    Rsa {
        alg: &'a str,
        n: &'a [u8],
        e: &'a [u8],
    },
    Unsupported,
}

impl fmt::Debug for PublicJwk<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicJwk([redacted])")
    }
}

fn hash_parameter(hash: &mut Sha256, bytes: &[u8]) -> Result<(), Denial> {
    let mut buffer = [0; MAX_RSA_BYTES.div_ceil(3) * 4];
    let len = URL_SAFE_NO_PAD
        .encode_slice(bytes, &mut buffer)
        .map_err(|_| Denial::InvalidKey)?;
    hash.update(buffer.get(..len).ok_or(Denial::InvalidKey)?);
    Ok(())
}

impl PublicJwk<'_> {
    /// Hash only the required public members in RFC 7638 lexical order.
    fn verify(self, expected: &Fingerprint) -> Result<(), Denial> {
        let mut hash = Sha256::new();
        match self {
            Self::Ec {
                alg: "ES256",
                crv: "P-256",
                x,
                y,
            } => {
                let mut point = [0; 65];
                for (dest, byte) in point.iter_mut().zip([4].iter().chain(x).chain(y)) {
                    *dest = *byte;
                }
                p256::PublicKey::from_sec1_bytes(&point).map_err(|_| Denial::InvalidKey)?;
                hash.update(br#"{"crv":"P-256","kty":"EC","x":""#);
                hash_parameter(&mut hash, x)?;
                hash.update(br#"","y":""#);
                hash_parameter(&mut hash, y)?;
            }
            Self::Rsa {
                alg: "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512",
                n,
                e,
            } => {
                // A 256-byte modulus with a clear high bit is below 2048 bits.
                if !(256..=MAX_RSA_BYTES).contains(&n.len())
                    || n.first() == Some(&0)
                    || (n.len() == 256 && n.first().is_some_and(|b| b & 0x80 == 0))
                    || !n.last().is_some_and(|b| b & 1 == 1)
                    || !(1..=8).contains(&e.len())
                    || e.first() == Some(&0)
                    || e == [1]
                    || !e.last().is_some_and(|b| b & 1 == 1)
                {
                    return Err(Denial::InvalidKey);
                }
                hash.update(br#"{"e":""#);
                hash_parameter(&mut hash, e)?;
                hash.update(br#"","kty":"RSA","n":""#);
                hash_parameter(&mut hash, n)?;
            }
            _ => return Err(Denial::InvalidKey),
        }
        hash.update(br#""}"#);
        if Fingerprint::new(hash.finalize()) != *expected {
            return Err(Denial::BindingMismatch);
        }
        Ok(())
    }
}

/// Terminal observations need only the authenticated binding, even when the
/// public key is unavailable or no longer satisfies the algorithm policy.
#[derive(Clone, Copy, Debug)]
pub enum Status<'a> {
    Active(PublicJwk<'a>),
    Unknown,
    Deactivated,
    Compromised,
    RotatedOut,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Positive lifetime from activation, with an exclusive deadline.
    pub max_age_secs: i64,
}

impl Policy {
    fn deadline(self, activated_at: i64) -> Result<i64, Denial> {
        if self.max_age_secs <= 0 {
            return Err(Denial::InvalidPolicy);
        }
        activated_at
            .checked_add(self.max_age_secs)
            .ok_or(Denial::InvalidPolicy)
    }
}

pub struct AcmeAccountKeyGuard {
    current: Binding,
    activated_at: i64,
    last_seen: i64,
    terminal: Option<Denial>,
    retired: Vec<Fingerprint>,
}

impl fmt::Debug for AcmeAccountKeyGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AcmeAccountKeyGuard([redacted])")
    }
}

impl AcmeAccountKeyGuard {
    /// All timestamps are trusted Unix seconds. Check before every signing use.
    pub fn new(expected: Binding, activated_at: i64) -> Result<Self, Denial> {
        if activated_at < 0 {
            return Err(Denial::InvalidClock);
        }
        Ok(Self {
            current: expected,
            activated_at,
            last_seen: activated_at,
            terminal: None,
            retired: Vec::new(),
        })
    }

    fn is_retired(&self, thumbprint: &Fingerprint) -> bool {
        let mut retired = false;
        for old in &self.retired {
            retired |= old == thumbprint;
        }
        retired
    }

    fn require_current(&self, observed: &Binding) -> Result<(), Denial> {
        if !self.current.same_account(observed) {
            return Err(Denial::BindingMismatch);
        }
        if self.is_retired(&observed.thumbprint) {
            return Err(Denial::RotatedOut);
        }
        if self.current.thumbprint != observed.thumbprint {
            return Err(Denial::BindingMismatch);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Recheck before signing. Supply independently authenticated evidence for
    /// the observed binding. A matching terminal observation always takes
    /// effect, even if the clock, policy or previous evidence is stale.
    pub fn check(
        &mut self,
        observed: &Binding,
        status: Status<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.require_current(observed)?;
        match status {
            Status::Deactivated => return self.latch(Denial::Deactivated),
            Status::Compromised => return self.latch(Denial::Compromised),
            Status::RotatedOut => return self.latch(Denial::RotatedOut),
            Status::Unknown | Status::Active(_) => {}
        }
        if now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        if now >= policy.deadline(self.activated_at)? {
            return self.latch(Denial::Expired);
        }
        let Status::Active(key) = status else {
            return Err(Denial::Unknown);
        };
        key.verify(&self.current.thumbprint)?;
        self.last_seen = now;
        Ok(())
    }

    fn latch(&mut self, reason: Denial) -> Result<(), Denial> {
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Only after an authenticated RFC 8555 keyChange confirmation at `now`.
    /// Do not call this to preflight a proposed replacement. The old
    /// key is already retired even if successor admission fails. If there is
    /// no usable successor binding, report Status::RotatedOut via check.
    pub fn confirm_rotation(
        &mut self,
        old: &Binding,
        successor: Binding,
        key: PublicJwk<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.require_current(old)?;
        self.terminal = Some(Denial::RotatedOut);
        if !old.same_account(&successor) {
            return Err(Denial::BindingMismatch);
        }
        if (old.thumbprint == successor.thumbprint) | self.is_retired(&successor.thumbprint) {
            return Err(Denial::RotatedOut);
        }
        if now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        policy.deadline(now)?;
        key.verify(&successor.thumbprint)?;
        if self.retired.len() >= MAX_RETIRED_KEYS {
            return Err(Denial::AtCapacity);
        }
        self.retired
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        self.retired.push(self.current.thumbprint.clone());
        self.current = successor;
        self.activated_at = now;
        self.last_seen = now;
        self.terminal = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Status::Active;

    const POLICY: Policy = Policy { max_age_secs: 60 };
    const BAD: Policy = Policy { max_age_secs: 0 };
    const ACCOUNT: [u8; 32] = [9; 32];
    const RSA: PublicJwk<'static> = PublicJwk::Rsa {
        alg: "RS256",
        n: &[0xff; 256],
        e: &[1, 0, 1],
    };
    // Independent RFC 7638 hashes for synthetic RSA magnitudes and the
    // uncompressed P-256 generator coordinates.
    const RSA_PIN: &str = "TgI_FEPHjpfEzPiQWknvRgr0yc_PlZ63Ywuji9_BswY";
    const EC_PIN: &str = "xx0BcA-wMohw8atYDJOe6peGModklG2wRHBlXHMvl0M";
    const X: &str = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY";
    const Y: &str = "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";

    fn decode(value: &str) -> [u8; 32] {
        URL_SAFE_NO_PAD.decode(value).unwrap().try_into().unwrap()
    }

    fn binding(pin: &str) -> Binding {
        Binding::new(7, ACCOUNT, decode(pin)).unwrap()
    }

    fn guard() -> AcmeAccountKeyGuard {
        AcmeAccountKeyGuard::new(binding(RSA_PIN), 10).unwrap()
    }

    #[test]
    fn es256_requires_the_exact_curve_a_valid_point_and_the_pinned_jwk() {
        let (x, y) = (decode(X), decode(Y));
        let pin = binding(EC_PIN);
        let mut guard = AcmeAccountKeyGuard::new(pin.clone(), 0).unwrap();
        for (alg, crv) in [
            ("ES384", "P-256"),
            ("ES256", "P-224"),
            ("ES256", "P-384"),
            ("ES256", "secp256k1"),
            ("ES256", "P-256\u{115f}"),
            ("ES256", "unknown"),
            ("none", "P-256"),
        ] {
            let key = PublicJwk::Ec {
                alg,
                crv,
                x: &x,
                y: &y,
            };
            assert_eq!(
                guard.check(&pin, Active(key), POLICY, 0),
                Err(Denial::InvalidKey)
            );
        }
        let ec = |x| PublicJwk::Ec {
            alg: "ES256",
            crv: "P-256",
            x,
            y: &y,
        };
        for key in [ec(&[0; 32]), PublicJwk::Unsupported] {
            assert_eq!(
                guard.check(&pin, Active(key), POLICY, 0),
                Err(Denial::InvalidKey)
            );
        }
        assert_eq!(
            guard.check(&pin, Active(RSA), POLICY, 0),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(guard.check(&pin, Active(ec(&x)), POLICY, 0), Ok(()));
    }

    #[test]
    fn rsa_requires_significant_bits_minimal_integers_and_a_supported_algorithm() {
        let pin = binding(RSA_PIN);
        let mut short = [0xff; 256];
        short[0] = 0x7f;
        let mut padded = [0xff; 257];
        padded[0] = 0;
        let rsa = |alg, n, e| PublicJwk::Rsa { alg, n, e };
        let modulus = &[0xff; 256];
        let exponent = &[1, 0, 1];
        for n in [
            &[][..],
            &[0xff; 128],
            &short,
            &padded,
            &[0xfe; 256],
            &[0xff; MAX_RSA_BYTES + 1],
        ] {
            assert_eq!(
                rsa("RS256", n, exponent).verify(&pin.thumbprint),
                Err(Denial::InvalidKey)
            );
        }
        for e in [&[][..], &[0], &[1], &[2], &[0, 3], &[1; 9]] {
            assert_eq!(
                rsa("RS256", modulus, e).verify(&pin.thumbprint),
                Err(Denial::InvalidKey)
            );
        }
        for alg in ["none", "ES256", "HS256", "RS1", "RS256\n"] {
            assert_eq!(
                rsa(alg, modulus, exponent).verify(&pin.thumbprint),
                Err(Denial::InvalidKey)
            );
        }
        for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
            assert_eq!(rsa(alg, modulus, exponent).verify(&pin.thumbprint), Ok(()));
        }
        let larger = binding("RHuDt67SBltpukB-W-IRBOLUyNknRjR3qPv4iWZSYXo");
        assert_eq!(
            rsa("PS256", &[0x81; 384], exponent).verify(&larger.thumbprint),
            Ok(())
        );
    }

    #[test]
    fn invalid_or_foreign_bindings_cannot_authorize_or_poison_the_pin() {
        let digest = decode(RSA_PIN);
        for invalid in [
            Binding::new(0, ACCOUNT, digest),
            Binding::new(-1, ACCOUNT, digest),
            Binding::new(7, [0; 32], digest),
            Binding::new(7, ACCOUNT, [0; 32]),
        ] {
            assert!(matches!(invalid, Err(Denial::InvalidBinding)));
        }
        let mut changed = digest;
        changed[31] ^= 1;
        let mut guard = guard();
        let pin = binding(RSA_PIN);
        for other in [
            Binding::new(8, ACCOUNT, digest).unwrap(),
            Binding::new(7, [8; 32], digest).unwrap(),
            Binding::new(7, ACCOUNT, changed).unwrap(),
        ] {
            for status in [
                Active(RSA),
                Status::Deactivated,
                Status::Compromised,
                Status::RotatedOut,
            ] {
                assert_eq!(
                    guard.check(&other, status, POLICY, 10),
                    Err(Denial::BindingMismatch)
                );
            }
            assert_eq!(
                guard.confirm_rotation(&other, pin.clone(), RSA, BAD, -1),
                Err(Denial::BindingMismatch)
            );
        }
        assert_eq!(guard.check(&pin, Active(RSA), POLICY, 10), Ok(()));
    }

    #[test]
    fn only_the_current_binding_receives_the_terminal_reason() {
        let retired = binding(EC_PIN);
        let mut guard = AcmeAccountKeyGuard::new(retired.clone(), 9).unwrap();
        let pin = binding(RSA_PIN);
        assert_eq!(
            guard.confirm_rotation(&retired, pin.clone(), RSA, POLICY, 10),
            Ok(())
        );
        assert_eq!(
            guard.check(&pin, Status::Compromised, POLICY, 10),
            Err(Denial::Compromised)
        );
        assert_eq!(
            guard.check(&retired, Status::Unknown, POLICY, 11),
            Err(Denial::RotatedOut)
        );
        for other in [
            Binding::new(8, ACCOUNT, decode(RSA_PIN)).unwrap(),
            Binding::new(7, [8; 32], decode(RSA_PIN)).unwrap(),
            Binding::new(7, ACCOUNT, [1; 32]).unwrap(),
        ] {
            assert_eq!(
                guard.check(&other, Status::Unknown, POLICY, 11),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                guard.confirm_rotation(&other, pin.clone(), RSA, POLICY, 11),
                Err(Denial::BindingMismatch)
            );
        }
        assert_eq!(
            guard.check(&pin, Active(RSA), POLICY, 11),
            Err(Denial::Compromised)
        );
    }

    #[test]
    fn first_matching_terminal_evidence_wins_even_with_bad_time_or_policy() {
        let pin = binding(RSA_PIN);
        for (status, reason) in [
            (Status::Compromised, Denial::Compromised),
            (Status::Deactivated, Denial::Deactivated),
            (Status::RotatedOut, Denial::RotatedOut),
        ] {
            for (policy, now) in [(POLICY, -1), (BAD, 10), (POLICY, i64::MAX), (BAD, -1)] {
                let mut guard = guard();
                assert_eq!(guard.check(&pin, Active(RSA), POLICY, 11), Ok(()));
                assert_eq!(guard.check(&pin, status, policy, now), Err(reason));
                for replay in [
                    Status::Unknown,
                    Status::Compromised,
                    Active(PublicJwk::Unsupported),
                ] {
                    assert_eq!(guard.check(&pin, replay, BAD, -1), Err(reason));
                }
                assert_eq!(guard.check(&pin, Active(RSA), POLICY, 12), Err(reason));
                assert_eq!(
                    guard.confirm_rotation(&pin, pin.clone(), RSA, BAD, -1),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn invalid_policy_clock_and_unknown_fail_closed_and_expiry_cannot_be_undone() {
        let pin = binding(RSA_PIN);
        assert!(matches!(
            AcmeAccountKeyGuard::new(pin.clone(), -1),
            Err(Denial::InvalidClock)
        ));
        let mut guard = guard();
        for max_age_secs in [-1, 0, i64::MAX] {
            let policy = Policy { max_age_secs };
            assert_eq!(
                guard.check(&pin, Active(RSA), policy, 20),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            guard.check(&pin, Status::Unknown, POLICY, 10),
            Err(Denial::Unknown)
        );
        assert_eq!(guard.check(&pin, Active(RSA), POLICY, 10), Ok(()));
        assert_eq!(guard.check(&pin, Active(RSA), POLICY, 69), Ok(()));
        for now in [-1, 9, 68] {
            assert_eq!(
                guard.check(&pin, Active(RSA), POLICY, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.check(&pin, Active(RSA), POLICY, 70),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.check(&pin, Status::Deactivated, BAD, -1),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.check(&pin, Active(RSA), Policy { max_age_secs: 61 }, 70),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn successive_rotations_preserve_every_retirement_and_reject_cycles() {
        let mut guard = guard();
        let first = binding(RSA_PIN);
        let next = binding("nr4STHypoBvhCXG4smtrdZSp_Zg_BOJpCOZNyNso7PE");
        let key = PublicJwk::Rsa {
            alg: "PS256",
            n: &[0xab; 256],
            e: &[1, 0, 1],
        };
        assert_eq!(
            guard.confirm_rotation(&first, next.clone(), key, POLICY, 20),
            Ok(())
        );
        assert_eq!(
            guard.check(&first, Active(RSA), POLICY, 21),
            Err(Denial::RotatedOut)
        );
        assert_eq!(
            guard.confirm_rotation(&first, next.clone(), key, BAD, -1),
            Err(Denial::RotatedOut)
        );
        assert_eq!(guard.check(&next, Active(key), POLICY, 70), Ok(()));
        let last = binding(EC_PIN);
        let (x, y) = (decode(X), decode(Y));
        let ec = PublicJwk::Ec {
            alg: "ES256",
            crv: "P-256",
            x: &x,
            y: &y,
        };
        assert_eq!(
            guard.confirm_rotation(&next, last.clone(), ec, POLICY, 71),
            Ok(())
        );
        for old in [&first, &next] {
            assert_eq!(
                guard.check(old, Status::Unknown, BAD, -1),
                Err(Denial::RotatedOut)
            );
            assert_eq!(
                guard.check(old, Status::Compromised, POLICY, 72),
                Err(Denial::RotatedOut)
            );
        }
        assert_eq!(guard.check(&last, Active(ec), POLICY, 72), Ok(()));
        assert_eq!(
            guard.confirm_rotation(&last, first.clone(), RSA, POLICY, 73),
            Err(Denial::RotatedOut)
        );
        assert_eq!(
            guard.check(&first, Active(RSA), POLICY, 73),
            Err(Denial::RotatedOut)
        );
        assert_eq!(
            guard.check(&last, Active(ec), POLICY, 73),
            Err(Denial::RotatedOut)
        );
    }

    #[test]
    fn failed_successor_admission_never_reopens_the_confirmed_old_key() {
        let old = binding(RSA_PIN);
        let next = binding(EC_PIN);
        let foreign = Binding::new(8, ACCOUNT, decode(EC_PIN)).unwrap();
        for (candidate, key, policy, now, reason) in [
            (&next, RSA, BAD, 10, Denial::InvalidPolicy),
            (&next, RSA, POLICY, i64::MAX, Denial::InvalidPolicy),
            (&next, RSA, POLICY, -1, Denial::InvalidClock),
            (
                &next,
                PublicJwk::Unsupported,
                POLICY,
                10,
                Denial::InvalidKey,
            ),
            (&next, RSA, POLICY, 10, Denial::BindingMismatch),
            (&foreign, RSA, POLICY, 10, Denial::BindingMismatch),
            (&old, RSA, POLICY, 10, Denial::RotatedOut),
        ] {
            let mut guard = guard();
            assert_eq!(
                guard.confirm_rotation(&old, candidate.clone(), key, policy, now),
                Err(reason)
            );
            assert_eq!(
                guard.check(&old, Active(RSA), POLICY, 11),
                Err(Denial::RotatedOut)
            );
        }
    }

    #[test]
    fn full_history_fails_closed_without_eviction() {
        let mut guard = guard();
        let mut old = binding(RSA_PIN);
        for index in 0..=MAX_RETIRED_KEYS {
            let mut n = [0x81; 256];
            n[1] = u8::try_from(index).unwrap();
            let key = PublicJwk::Rsa {
                alg: "RS256",
                n: &n,
                e: &[1, 0, 1],
            };
            let jwk = format!(
                r#"{{"e":"AQAB","kty":"RSA","n":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(n)
            );
            let next = Binding::new(7, ACCOUNT, Sha256::digest(jwk).into()).unwrap();
            let result = guard.confirm_rotation(&old, next.clone(), key, POLICY, 10);
            if index == MAX_RETIRED_KEYS {
                assert_eq!(result, Err(Denial::AtCapacity));
                assert_eq!(
                    guard.check(&old, Status::Unknown, BAD, -1),
                    Err(Denial::RotatedOut)
                );
            } else {
                assert_eq!(result, Ok(()));
                old = next;
            }
        }
        assert_eq!(guard.retired.len(), MAX_RETIRED_KEYS);
        assert!(guard.is_retired(&binding(RSA_PIN).thumbprint));
    }

    #[test]
    fn diagnostics_never_include_key_account_or_thumbprint_data() {
        let key = PublicJwk::Rsa {
            alg: "sensitive",
            n: b"sensitive",
            e: b"sensitive",
        };
        let mut guard = guard();
        let pin = binding(RSA_PIN);
        let status = Active(key);
        let error = guard.check(&pin, status, POLICY, 10).unwrap_err();
        assert_eq!(format!("{pin:#?}"), "Binding([redacted])");
        assert_eq!(format!("{guard:?}"), "AcmeAccountKeyGuard([redacted])");
        assert_eq!(format!("{status:?}"), "Active(PublicJwk([redacted]))");
        assert_eq!(
            format!("{error} {error:?}"),
            "ACME account key denied InvalidKey"
        );
    }
}
