//! Assertion policy for one registered credential. Serialize all ceremonies for
//! that credential through one guard. Persist the counter and terminal alert
//! under the identity fence, including on denial. Never reopen a flagged key.
//! Losing the guard invalidates outstanding challenges.
//!
//! The caller verifies the live account, credential signature, ceremony type,
//! frame and cross-origin policy. Only pass authenticated evidence here. A
//! signed regression for this binding is terminal even on an old ceremony.
#![forbid(unsafe_code)]

use rand::{rngs::SysRng, TryRng};
use sha2::{digest::CtOutput, Digest, Sha256};
use subtle::ConstantTimeEq;

pub const MAX_TTL_SECS: i64 = 300;
pub const MAX_CREDENTIAL_BYTES: usize = 1023;
const UP: u8 = 0x01;
const UV: u8 = 0x04;

/// Tenant and user come from the server. Pin one approved, registrable RP
/// domain (never a public suffix) and one serialized HTTPS origin at enrollment.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub user_id: i64,
    pub credential_id: &'a [u8],
    pub rp_id: &'a str,
    pub origin: &'a str,
}

/// Values from the same verified assertion. Use the decoded client challenge
/// and the RP hash, flags and unsigned counter from signed authenticator data.
pub struct SignedAssertion<'a> {
    pub binding: Binding<'a>,
    pub rp_id_hash: [u8; 32],
    pub challenge: &'a [u8],
    pub flags: u8,
    pub sign_count: u32,
}

/// Return the bytes only to the initiating ceremony. Do not log them.
pub struct Challenge(pub [u8; 32]);

/// Internal outcomes. Collapse refusals to a uniform failure on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    ChallengePending,
    InvalidChallenge,
    InvalidFlags,
    CloneAlert,
    Unavailable,
}

fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(domain)) if domain == name)
}

impl Binding<'_> {
    fn validate(self) -> Result<(), Denial> {
        // Scheme, DNS name and optional colon plus five port digits.
        if self.tenant_id <= 0
            || self.user_id <= 0
            || !(1..=MAX_CREDENTIAL_BYTES).contains(&self.credential_id.len())
            || self.origin.len() > 267
            || !self.origin.starts_with("https://")
            || !dns_name(self.rp_id)
        {
            return Err(Denial::InvalidBinding);
        }
        let url = url::Url::parse(self.origin).map_err(|_| Denial::InvalidBinding)?;
        let host = url.domain().ok_or(Denial::InvalidBinding)?;
        if !dns_name(host)
            || url.port() == Some(0)
            || url.origin().ascii_serialization() != self.origin
            || !(host == self.rp_id
                || host
                    .strip_suffix(self.rp_id)
                    .is_some_and(|s| s.ends_with('.')))
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    // The stored side is already validated. Equality also bounds each input
    // before reading its contents, without normalizing any assertion fields.
    fn matches(self, other: Binding<'_>) -> bool {
        self.tenant_id == other.tenant_id
            && self.user_id == other.user_id
            && self.rp_id == other.rp_id
            && self.origin == other.origin
            && bool::from(self.credential_id.ct_eq(other.credential_id))
    }
}

struct Pending {
    digest: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard<'a> {
    binding: Binding<'a>,
    sign_count: u32,
    clone_alert: bool,
    require_uv: bool,
    ttl_secs: i64,
    last_seen: i64,
    pending: Option<Pending>,
}

impl<'a> Guard<'a> {
    /// Initialize only for a live, unflagged credential. The policy is fixed
    /// for the lifetime of this guard. Times are trusted Unix seconds.
    pub fn new(
        binding: Binding<'a>,
        sign_count: u32,
        require_uv: bool,
        ttl_secs: i64,
    ) -> Result<Self, Denial> {
        if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        binding.validate()?;
        Ok(Self {
            binding,
            sign_count,
            clone_alert: false,
            require_uv,
            ttl_secs,
            last_seen: 0,
            pending: None,
        })
    }

    fn check_binding(&self, binding: Binding<'_>) -> Result<(), Denial> {
        if !self.binding.matches(binding) {
            return Err(Denial::InvalidBinding);
        }
        if self.clone_alert {
            return Err(Denial::CloneAlert);
        }
        Ok(())
    }

    pub fn issue(&mut self, binding: Binding<'_>, now: i64) -> Result<Challenge, Denial> {
        self.check_binding(binding)?;
        if now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now.checked_add(self.ttl_secs).ok_or(Denial::InvalidClock)?;
        self.last_seen = now;
        if self.pending.as_ref().is_some_and(|p| now < p.expires_at) {
            return Err(Denial::ChallengePending);
        }
        let mut bytes = [0; 32];
        SysRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Denial::Unavailable)?;
        self.pending = Some(Pending {
            digest: CtOutput::new(Sha256::digest(bytes)),
            expires_at,
        });
        Ok(Challenge(bytes))
    }

    /// Return the new high-water mark only on success. A matching challenge
    /// is spent even if the authenticator failed the presence or UV policy.
    pub fn verify(&mut self, assertion: &SignedAssertion<'_>, now: i64) -> Result<u32, Denial> {
        let expected: [u8; 32] = Sha256::digest(self.binding.rp_id.as_bytes()).into();
        if assertion.rp_id_hash != expected {
            return Err(Denial::InvalidBinding);
        }
        self.check_binding(assertion.binding)?;

        // Only 0 -> 0 is counterless. A reset to zero is a regression too.
        // Preserve this evidence before checking time, freshness or policy.
        if self.sign_count != 0 && assertion.sign_count <= self.sign_count {
            self.clone_alert = true;
            self.pending = None;
            return Err(Denial::CloneAlert);
        }
        if now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        self.last_seen = now;
        let pending = self.pending.as_ref().ok_or(Denial::InvalidChallenge)?;
        if now >= pending.expires_at
            || assertion.challenge.len() != 32
            || pending.digest != CtOutput::new(Sha256::digest(assertion.challenge))
        {
            return Err(Denial::InvalidChallenge);
        }
        self.pending = None;
        if assertion.flags & UP == 0 || (self.require_uv && assertion.flags & UV == 0) {
            return Err(Denial::InvalidFlags);
        }
        self.sign_count = assertion.sign_count;
        Ok(self.sign_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Binding<'static> = Binding {
        tenant_id: 1,
        user_id: 2,
        credential_id: b"\x00\xff\x01",
        rp_id: "example.test",
        origin: "https://login.example.test:8443",
    };

    fn signed(challenge: &Challenge, sign_count: u32) -> SignedAssertion<'_> {
        SignedAssertion {
            binding: KEY,
            rp_id_hash: Sha256::digest(KEY.rp_id.as_bytes()).into(),
            challenge: &challenge.0,
            flags: UP | UV,
            sign_count,
        }
    }

    #[test]
    fn registration_bounds_and_canonical_https_origins() {
        fn invalid(binding: Binding<'_>) {
            assert_eq!(
                Guard::new(binding, 0, false, 1).err(),
                Some(Denial::InvalidBinding)
            );
        }
        invalid(Binding {
            tenant_id: 0,
            ..KEY
        });
        invalid(Binding { user_id: -1, ..KEY });
        invalid(Binding {
            credential_id: &[],
            ..KEY
        });
        invalid(Binding {
            credential_id: &[1; MAX_CREDENTIAL_BYTES + 1],
            ..KEY
        });
        for rp_id in [
            "",
            "test",
            ".example.test",
            "example..test",
            "example.test.",
            "Example.test",
            "-example.test",
            "bad_.test",
            "xn--.test",
            "127.0.0.1",
            "0x7f.1",
            "[::1]",
            "example.test:443",
            "ex\u{200b}ample.test",
        ] {
            let origin = format!("https://{rp_id}");
            invalid(Binding {
                rp_id,
                origin: &origin,
                ..KEY
            });
        }
        for origin in [
            "http://example.test",
            "https://badexample.test",
            "https://example.test.invalid",
            "https://example.test/",
            "https://example.test/path",
            "https://example.test?q",
            "https://example.test#frag",
            "https://user@example.test",
            "https://%65xample.test",
            "https://example.test:0",
            "https://example.test:443",
            "https://example.test:65536",
            "https://-bad.example.test",
            "https://bad_.example.test",
            "https://EXAMPLE.test",
            "https://example.\r\ntest",
            "https://exam\tple.test",
            "https://\u{202e}example.test",
        ] {
            invalid(Binding { origin, ..KEY });
        }
        let long_label = format!("https://{}.example.test", "a".repeat(64));
        invalid(Binding {
            origin: &long_label,
            ..KEY
        });
        let valid = Binding {
            origin: "https://example.test",
            credential_id: &[1; MAX_CREDENTIAL_BYTES],
            ..KEY
        };
        assert!(Guard::new(valid, 0, false, MAX_TTL_SECS).is_ok());
    }

    #[test]
    fn foreign_evidence_neither_latches_nor_spends() {
        let mut guard = Guard::new(KEY, 7, true, 10).unwrap();
        let token = guard.issue(KEY, 10).unwrap();
        for binding in [
            Binding {
                tenant_id: 2,
                ..KEY
            },
            Binding { user_id: 1, ..KEY },
            Binding {
                credential_id: b"\x00\xff\x02",
                ..KEY
            },
            Binding {
                rp_id: "login.example.test",
                ..KEY
            },
            Binding {
                origin: "https://login.example.test",
                ..KEY
            },
            Binding {
                origin: "https://other.example.test:8443",
                ..KEY
            },
        ] {
            let attempt = SignedAssertion {
                binding,
                ..signed(&token, 7)
            };
            assert_eq!(guard.issue(binding, 50).err(), Some(Denial::InvalidBinding));
            assert_eq!(guard.verify(&attempt, 50), Err(Denial::InvalidBinding));
        }
        let wrong_hash = SignedAssertion {
            rp_id_hash: [0; 32],
            ..signed(&token, 6)
        };
        assert_eq!(guard.verify(&wrong_hash, 11), Err(Denial::InvalidBinding));
        assert_eq!(guard.verify(&signed(&token, 8), 11), Ok(8));
    }

    #[test]
    fn counterless_challenges_are_single_use_and_can_start_counting() {
        let mut guard = Guard::new(KEY, 0, false, 10).unwrap();
        let first = guard.issue(KEY, 0).unwrap();
        assert_eq!(guard.issue(KEY, 0).err(), Some(Denial::ChallengePending));
        let mut attempt = signed(&first, 0);
        attempt.flags = UP;
        assert_eq!(guard.verify(&attempt, 0), Ok(0));
        assert_eq!(guard.verify(&attempt, 0), Err(Denial::InvalidChallenge));
        let second = guard.issue(KEY, 0).unwrap();
        assert_eq!(guard.verify(&attempt, 0), Err(Denial::InvalidChallenge));
        assert_eq!(guard.verify(&signed(&second, 1), 1), Ok(1));
        let third = guard.issue(KEY, 1).unwrap();
        assert_eq!(guard.verify(&signed(&third, u32::MAX), 1), Ok(u32::MAX));
        assert_eq!(guard.verify(&signed(&third, 0), 1), Err(Denial::CloneAlert));
    }

    #[test]
    fn wrong_or_malformed_challenges_cannot_spend_or_advance() {
        let mut guard = Guard::new(KEY, 3, true, 10).unwrap();
        let token = guard.issue(KEY, 10).unwrap();
        let mut wrong = token.0;
        wrong[31] ^= 1;
        for challenge in [&[][..], &[1; 31], &wrong, &[1; 33]] {
            let attempt = SignedAssertion {
                challenge,
                ..signed(&token, 99)
            };
            assert_eq!(guard.verify(&attempt, 11), Err(Denial::InvalidChallenge));
        }
        assert_eq!(guard.verify(&signed(&token, 4), 19), Ok(4));
    }

    #[test]
    fn up_is_mandatory_and_uv_is_policy_bound() {
        for (require_uv, flags) in [(false, 0), (false, UV), (true, UV), (true, UP)] {
            let mut guard = Guard::new(KEY, 2, require_uv, 10).unwrap();
            let token = guard.issue(KEY, 1).unwrap();
            let attempt = SignedAssertion {
                flags,
                ..signed(&token, 4)
            };
            assert_eq!(guard.verify(&attempt, 1), Err(Denial::InvalidFlags));
            assert_eq!(
                guard.verify(&signed(&token, 4), 1),
                Err(Denial::InvalidChallenge)
            );
            let fresh = guard.issue(KEY, 1).unwrap();
            assert_eq!(guard.verify(&signed(&fresh, 3), 1), Ok(3));
        }
    }

    #[test]
    fn regression_is_terminal_even_with_unusable_time_challenge_and_flags() {
        for (previous, new) in [(5, 5), (5, 4), (5, 0), (u32::MAX, u32::MAX)] {
            for now in [-1, 9, 10, 20, i64::MAX] {
                let mut guard = Guard::new(KEY, previous, true, 10).unwrap();
                let token = guard.issue(KEY, 10).unwrap();
                let mut attempt = signed(&token, new);
                if now != 10 {
                    attempt.flags = 0;
                    attempt.challenge = &[];
                }
                assert_eq!(guard.verify(&attempt, now), Err(Denial::CloneAlert));
                assert_eq!(guard.sign_count, previous);
                assert!(guard.pending.is_none());
                for retry in [-1, 11, i64::MAX] {
                    assert_eq!(guard.issue(KEY, retry).err(), Some(Denial::CloneAlert));
                    assert_eq!(
                        guard.verify(&signed(&token, u32::MAX), retry),
                        Err(Denial::CloneAlert)
                    );
                }
                let foreign = Binding {
                    tenant_id: 9,
                    ..KEY
                };
                assert_eq!(guard.issue(foreign, 11).err(), Some(Denial::InvalidBinding));
                attempt.rp_id_hash = [0; 32];
                assert_eq!(guard.verify(&attempt, 11), Err(Denial::InvalidBinding));
            }
        }
    }

    #[test]
    fn clock_errors_leave_a_live_ceremony_usable() {
        let mut guard = Guard::new(KEY, 1, true, 10).unwrap();
        let token = guard.issue(KEY, 10).unwrap();
        let attempt = signed(&token, 2);
        for now in [-1, 9] {
            assert_eq!(guard.verify(&attempt, now), Err(Denial::InvalidClock));
        }
        assert_eq!(guard.issue(KEY, i64::MAX).err(), Some(Denial::InvalidClock));
        assert_eq!(guard.verify(&attempt, 10), Ok(2));
    }

    #[test]
    fn ttl_is_checked_exclusive_and_rollback_cannot_revive_expiry() {
        for ttl in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                Guard::new(KEY, 0, true, ttl).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let mut guard = Guard::new(KEY, 0, true, 10).unwrap();
        for now in [-1, i64::MAX - 9] {
            assert_eq!(guard.issue(KEY, now).err(), Some(Denial::InvalidClock));
        }
        let token = guard.issue(KEY, 10).unwrap();
        let attempt = signed(&token, 1);
        assert_eq!(guard.verify(&attempt, 20), Err(Denial::InvalidChallenge));
        assert_eq!(guard.verify(&attempt, 19), Err(Denial::InvalidClock));
        let fresh = guard.issue(KEY, i64::MAX - 10).unwrap();
        assert_eq!(guard.verify(&signed(&fresh, 1), i64::MAX - 1), Ok(1));
    }
}
