//! Passive WS-Federation sign-in after signature verification. Serialize all
//! requests and trusted revocation events through one guard per tenant. Resolve
//! the tenant from trusted server context, reject duplicate parameters and bind
//! the browser transaction before projecting the signed assertion.
//!
//! State is process-local. Across replicas or restarts, require durable atomic
//! consumption and restore terminal evidence before accepting requests. Return
//! only a generic refusal to the browser.
#![forbid(unsafe_code)]

pub const MAX_SKEW_SECONDS: i64 = 180;
pub const MAX_WINDOW_SECONDS: i64 = 24 * 60 * 60;
pub const MAX_PINS_PER_TENANT: usize = 128;
pub const MAX_ASSERTIONS_PER_TENANT: usize = 4096;
const MAX_URL_BYTES: usize = 2048;
const ZERO: [u8; 32] = [0; 32];

/// Fixed internal diagnostics. No URLs, identifiers or parser errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    InvalidPolicy,
    WrongBinding,
    InvalidTime,
    Revoked,
    Replay,
    Capacity,
}

/// One trusted registration. Never combine fields from separate entries.
#[derive(Clone, Copy)]
pub struct RealmPin<'a> {
    pub wtrealm: &'a str,
    pub wreply: &'a str,
    pub issuer_sha256: [u8; 32],
    pub signing_thumbprint_sha256: [u8; 32],
}

/// Project only a successfully verified, unambiguous signed assertion. Hash
/// the exact issuer, the actual signing certificate DER and the canonical
/// signed assertion (including its conditions), independently of the envelope.
/// The verifier must establish the tenant independently of wire claims.
#[derive(Clone, Copy)]
pub struct VerifiedAssertion<'a> {
    pub tenant_id: i64,
    pub audience: &'a str,
    pub recipient: &'a str,
    pub issuer_sha256: [u8; 32],
    pub signing_thumbprint_sha256: [u8; 32],
    pub assertion_sha256: [u8; 32],
    pub not_before: i64,
    pub not_on_or_after: i64,
}

/// Trusted host primitives supplied by the ws_fed_realm_pin_provider! macro.
pub trait WsFedProvider {
    fn ct_eq(&self, left: &[u8; 32], right: &[u8; 32]) -> bool;
    fn canonical_https(&self, raw: &str) -> bool;
}

/// Invoke as setjoin_federation::ws_fed_realm_pin_provider!(Checks) in the
/// host with url 2 and sha2 0.10 (digest's mac feature via hmac 0.12).
#[macro_export]
macro_rules! ws_fed_realm_pin_provider {
    ($name:ident) => {
        pub struct $name;

        impl $crate::ws_fed_realm_pin_guard::WsFedProvider for $name {
            fn ct_eq(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new((*left).into()) == CtOutput::new((*right).into())
            }

            fn canonical_https(&self, raw: &str) -> bool {
                $crate::ws_fed_realm_pin_provider!(@url raw)
            }
        }
    };
    (@url $raw:expr) => {{
        ::url::Url::parse($raw).is_ok_and(|url| {
            url.scheme() == "https"
                && url.as_str() == $raw
                && url.username().is_empty()
                && url.password().is_none()
                && url.port() != Some(0)
                && url.query().is_none()
                && url.fragment().is_none()
                && url.domain().is_some_and(|host| {
                    matches!(::url::Host::parse(host), Ok(::url::Host::Domain(name)) if name == host)
                        && host.len() <= 253
                        && host.split('.').all(|label| {
                            (1..=63).contains(&label.len())
                                && !label.starts_with('-')
                                && !label.ends_with('-')
                                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        })
                })
                && !url.path().contains("//")
                && url.path().bytes().all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        })
    }};
}

fn valid_endpoint(raw: &str, provider: &impl WsFedProvider) -> bool {
    (1..=MAX_URL_BYTES).contains(&raw.len())
        && raw.bytes().all(|b| b.is_ascii_graphic())
        && provider.canonical_https(raw)
}

struct ReplayEntry {
    digest: [u8; 32],
    // A confirmed replay is terminal and cannot be reclaimed by a clock jump.
    expires: Option<i64>,
}

pub struct WsFedRealmPinGuard<'a, P> {
    tenant_id: i64,
    pins: &'a [RealmPin<'a>],
    revoked: Vec<&'a str>,
    seen: Vec<ReplayEntry>,
    capacity: usize,
    sealed: bool,
    skew_seconds: i64,
    last_now: i64,
    provider: P,
}

impl<'a, P: WsFedProvider> WsFedRealmPinGuard<'a, P> {
    /// Accept canonical HTTPS DNS URLs with simple unescaped paths. The
    /// configured pair and the wire values must agree byte for byte.
    pub fn new(
        tenant_id: i64,
        pins: &'a [RealmPin<'a>],
        skew_seconds: i64,
        capacity: usize,
        provider: P,
    ) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !(1..=MAX_PINS_PER_TENANT).contains(&pins.len())
            || !(0..=MAX_SKEW_SECONDS).contains(&skew_seconds)
            || !(1..=MAX_ASSERTIONS_PER_TENANT).contains(&capacity)
        {
            return Err(Denied::InvalidPolicy);
        }
        for (i, pin) in pins.iter().enumerate() {
            if !valid_endpoint(pin.wtrealm, &provider)
                || !valid_endpoint(pin.wreply, &provider)
                || provider.ct_eq(&pin.issuer_sha256, &ZERO)
                || provider.ct_eq(&pin.signing_thumbprint_sha256, &ZERO)
                || pins
                    .iter()
                    .take(i)
                    .any(|other| other.wtrealm == pin.wtrealm && other.wreply == pin.wreply)
            {
                return Err(Denied::InvalidPolicy);
            }
        }

        // Reserve every possible terminal slot before opening admission.
        let mut revoked = Vec::new();
        revoked
            .try_reserve_exact(pins.len())
            .map_err(|_| Denied::Capacity)?;
        let mut seen = Vec::new();
        seen.try_reserve_exact(capacity)
            .map_err(|_| Denied::Capacity)?;
        Ok(Self {
            tenant_id,
            pins,
            revoked,
            seen,
            capacity,
            sealed: false,
            skew_seconds,
            last_now: 0,
            provider,
        })
    }

    /// Apply authenticated revocations before processing any accompanying
    /// sign-in. One event permanently covers every reply for this realm.
    pub fn revoke(&mut self, tenant_id: i64, wtrealm: &str) -> Result<(), Denied> {
        if tenant_id != self.tenant_id || wtrealm.len() > MAX_URL_BYTES {
            return Err(Denied::WrongBinding);
        }
        let pin = self
            .pins
            .iter()
            .find(|pin| pin.wtrealm == wtrealm)
            .ok_or(Denied::WrongBinding)?;
        if !self.revoked.contains(&wtrealm) {
            self.revoked.push(pin.wtrealm);
        }
        Ok(())
    }

    fn mark_if_seen(&mut self, digest: &[u8; 32]) -> bool {
        let Some(entry) = self
            .seen
            .iter_mut()
            .find(|entry| self.provider.ct_eq(&entry.digest, digest))
        else {
            return false;
        };
        entry.expires = None;
        true
    }

    /// Apply independent trusted replay evidence even for a locally unseen
    /// assertion. If the latch cannot fit, close the tenant to all sign-ins.
    pub fn latch_replay(&mut self, tenant_id: i64, digest: [u8; 32]) -> Result<(), Denied> {
        if tenant_id != self.tenant_id || self.provider.ct_eq(&digest, &ZERO) {
            return Err(Denied::WrongBinding);
        }
        if !self.mark_if_seen(&digest) {
            if self.seen.len() >= self.capacity {
                self.sealed = true;
                return Err(Denied::Capacity);
            }
            self.seen.push(ReplayEntry {
                digest,
                expires: None,
            });
        }
        Ok(())
    }

    /// Check and consume under one lock. Sample trusted Unix seconds inside
    /// that lock. No fresh assertion can affect the clock on failure. A
    /// duplicate permanently occupies its slot, even after assertion expiry.
    pub fn consume(
        &mut self,
        wtrealm: &str,
        wreply: &str,
        assertion: &VerifiedAssertion<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        if assertion.tenant_id != self.tenant_id {
            return Err(Denied::WrongBinding);
        }
        // The verified digest is tenant-wide. A different reply, stale time
        // or simultaneous realm revocation must not suppress replay evidence.
        let replay = self.mark_if_seen(&assertion.assertion_sha256);
        if self.sealed
            || self.revoked.contains(&wtrealm)
            || self.revoked.contains(&assertion.audience)
        {
            return Err(Denied::Revoked);
        }
        if replay {
            return Err(Denied::Replay);
        }

        let expires = self.valid_until(assertion, now)?;
        // Equality with prevalidated pins also bounds the signed and wire
        // strings. Never parse and normalize a near match into a valid URL.
        let pin = self
            .pins
            .iter()
            .find(|pin| pin.wtrealm == wtrealm && pin.wreply == wreply)
            .ok_or(Denied::WrongBinding)?;
        // Nonzero registration pins make successful comparisons a nonzero
        // check on both verified digests. Always compare both pins.
        let pins_match = self
            .provider
            .ct_eq(&pin.issuer_sha256, &assertion.issuer_sha256)
            & self.provider.ct_eq(
                &pin.signing_thumbprint_sha256,
                &assertion.signing_thumbprint_sha256,
            );
        if !pins_match
            || self.provider.ct_eq(&assertion.assertion_sha256, &ZERO)
            || assertion.audience != pin.wtrealm
            || assertion.recipient != pin.wreply
        {
            return Err(Denied::WrongBinding);
        }

        if self.seen.len() >= self.capacity {
            self.seen
                .retain(|entry| entry.expires.is_none_or(|end| end > now));
            if self.seen.len() >= self.capacity {
                return Err(Denied::Capacity);
            }
        }
        self.last_now = now;
        self.seen.push(ReplayEntry {
            digest: assertion.assertion_sha256,
            expires: Some(expires),
        });
        Ok(())
    }

    fn valid_until(&self, assertion: &VerifiedAssertion<'_>, now: i64) -> Result<i64, Denied> {
        if now < 0 || now < self.last_now || assertion.not_before < 0 {
            return Err(Denied::InvalidTime);
        }
        let duration = assertion
            .not_on_or_after
            .checked_sub(assertion.not_before)
            .ok_or(Denied::InvalidTime)?;
        let latest_start = now
            .checked_add(self.skew_seconds)
            .ok_or(Denied::InvalidTime)?;
        let expires = assertion
            .not_on_or_after
            .checked_add(self.skew_seconds)
            .ok_or(Denied::InvalidTime)?;
        if !(1..=MAX_WINDOW_SECONDS).contains(&duration)
            || latest_start < assertion.not_before
            || now >= expires
        {
            return Err(Denied::InvalidTime);
        }
        Ok(expires)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Only the host has RustCrypto. Exercise the production URL parser here
    // with fixed synthetic digest fixtures.
    struct Checks;

    impl WsFedProvider for Checks {
        fn ct_eq(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            left == right
        }

        fn canonical_https(&self, raw: &str) -> bool {
            ws_fed_realm_pin_provider!(@url raw)
        }
    }

    const FIRST: RealmPin<'static> = RealmPin {
        wtrealm: "https://app.example/",
        wreply: "https://app.example/Sso/return",
        issuer_sha256: [1; 32],
        signing_thumbprint_sha256: [2; 32],
    };
    const SECOND: RealmPin<'static> = RealmPin {
        wtrealm: "https://other.example/app",
        wreply: "https://other.example/login",
        issuer_sha256: [3; 32],
        signing_thumbprint_sha256: [4; 32],
    };
    const PINS: &[RealmPin<'static>] = &[
        FIRST,
        SECOND,
        RealmPin {
            wreply: "https://app.example/alternative",
            ..FIRST
        },
    ];
    const GOOD: VerifiedAssertion<'static> = VerifiedAssertion {
        tenant_id: 7,
        audience: FIRST.wtrealm,
        recipient: FIRST.wreply,
        issuer_sha256: FIRST.issuer_sha256,
        signing_thumbprint_sha256: FIRST.signing_thumbprint_sha256,
        assertion_sha256: [5; 32],
        not_before: 100,
        not_on_or_after: 200,
    };

    type Guard = WsFedRealmPinGuard<'static, Checks>;

    fn guard(skew: i64, capacity: usize) -> Result<Guard, Denied> {
        Guard::new(7, PINS, skew, capacity, Checks)
    }

    fn submit(guard: &mut Guard, a: VerifiedAssertion<'_>, now: i64) -> Result<(), Denied> {
        guard.consume(a.audience, a.recipient, &a, now)
    }

    #[test]
    fn constructor_rejects_invalid_limits_and_ambiguous_pins() {
        for (tenant, skew, capacity) in [
            (-1, 0, 1),
            (0, 0, 1),
            (7, -1, 1),
            (7, MAX_SKEW_SECONDS + 1, 1),
            (7, 0, 0),
            (7, 0, MAX_ASSERTIONS_PER_TENANT + 1),
        ] {
            assert!(Guard::new(tenant, PINS, skew, capacity, Checks).is_err());
        }
        assert!(guard(MAX_SKEW_SECONDS, MAX_ASSERTIONS_PER_TENANT).is_ok());
        assert!(Guard::new(7, &[], 0, 1, Checks).is_err());
        assert!(Guard::new(7, &[FIRST; MAX_PINS_PER_TENANT + 1], 0, 1, Checks).is_err());
        let conflicting = RealmPin {
            issuer_sha256: [9; 32],
            ..FIRST
        };
        assert!(WsFedRealmPinGuard::new(7, &[FIRST, conflicting], 0, 1, Checks).is_err());
        for pin in [
            RealmPin {
                issuer_sha256: ZERO,
                ..FIRST
            },
            RealmPin {
                signing_thumbprint_sha256: ZERO,
                ..FIRST
            },
        ] {
            assert!(WsFedRealmPinGuard::new(7, &[pin], 0, 1, Checks).is_err());
        }
    }

    #[test]
    fn unsafe_or_noncanonical_urls_cannot_be_registered_even_as_exact_pins() {
        for raw in [
            "",
            "/return",
            "//other.example/return",
            "http://app.example/",
            "HTTPS://app.example/",
            "https://App.example/",
            "https://app.example",
            "https://app.example:443/",
            "https://app.example:0/",
            "https://app.example./",
            "https://app..example/",
            "https://xn--.example/",
            "https://0x7f000001/",
            "https://%61pp.example/",
            "https://@app.example/",
            "https://user:pass@app.example/",
            "https://app.example@other.example/",
            "https://app.example//other.example/",
            "https://app.example/\\other.example/",
            "https://app.example/%2f%2fother.example/",
            "https://app.example/%252Fother.example/",
            "https://app.example/../return",
            "https://app.example/%2e%2e/return",
            "https://app.example/#",
            "https://app.example/#fragment",
            "https://app.example/?next=https://other.example/",
            "https://app.example/\n",
            "https://app.example/\u{85}",
            "https://app.example/\u{202e}",
            "https://app.example/\u{200b}",
            "https://app.example/\u{115f}",
            "https://app.example/\u{1160}",
            "https://app.example/\u{3164}",
            "https://app.example/\u{ffa0}",
            "https://app.example/\u{fe00}",
            "https://app.example/\u{fe0f}",
            "https://app.example/\u{e0100}",
            "https://app.example/\u{e0fff}",
            &format!("https://app.example/{}", "a".repeat(MAX_URL_BYTES)),
        ] {
            for pin in [
                RealmPin {
                    wtrealm: raw,
                    ..FIRST
                },
                RealmPin {
                    wreply: raw,
                    ..FIRST
                },
            ] {
                assert!(WsFedRealmPinGuard::new(7, &[pin], 0, 1, Checks).is_err());
            }
        }
    }

    #[test]
    fn wire_pair_and_signed_evidence_must_match_one_complete_pin() -> Result<(), Denied> {
        let mut g = guard(0, 1)?;
        for (realm, reply) in [
            (SECOND.wtrealm, FIRST.wreply),
            (FIRST.wtrealm, SECOND.wreply),
            ("https://app.example.evil.example/", FIRST.wreply),
            ("https://APP.example/", FIRST.wreply),
            (FIRST.wtrealm, "https://app.example/Sso/return/"),
            (FIRST.wtrealm, "https://app.example/sso/return"),
            (
                FIRST.wtrealm,
                "https://app.example/Sso/return?url=//evil.example",
            ),
        ] {
            let a = VerifiedAssertion {
                audience: realm,
                recipient: reply,
                ..GOOD
            };
            assert_eq!(submit(&mut g, a, 150), Err(Denied::WrongBinding));
        }
        let mut wrong_key = FIRST.signing_thumbprint_sha256;
        wrong_key[31] ^= 1;
        for bad in [
            VerifiedAssertion {
                tenant_id: 8,
                ..GOOD
            },
            VerifiedAssertion {
                audience: SECOND.wtrealm,
                ..GOOD
            },
            VerifiedAssertion {
                recipient: PINS[2].wreply,
                ..GOOD
            },
            VerifiedAssertion {
                issuer_sha256: SECOND.issuer_sha256,
                ..GOOD
            },
            VerifiedAssertion {
                issuer_sha256: ZERO,
                ..GOOD
            },
            VerifiedAssertion {
                signing_thumbprint_sha256: wrong_key,
                ..GOOD
            },
            VerifiedAssertion {
                signing_thumbprint_sha256: ZERO,
                ..GOOD
            },
            VerifiedAssertion {
                assertion_sha256: ZERO,
                ..GOOD
            },
        ] {
            assert_eq!(
                g.consume(FIRST.wtrealm, FIRST.wreply, &bad, 150),
                Err(Denied::WrongBinding)
            );
        }
        assert!(g.seen.is_empty());
        submit(&mut g, GOOD, 100)
    }

    #[test]
    fn refusal_diagnostics_are_fixed_even_for_sensitive_inputs() -> Result<(), Denied> {
        let mut g = guard(0, 1)?;
        let refusal = g.consume(
            FIRST.wtrealm,
            "https://app.example/?token=private",
            &GOOD,
            100,
        );
        assert_eq!(format!("{refusal:?}"), "Err(WrongBinding)");
        submit(&mut g, GOOD, 100)
    }

    #[test]
    fn checked_half_open_window_with_and_without_skew() -> Result<(), Denied> {
        for (skew, start, end) in [(0, 100, 200), (10, 90, 210)] {
            for now in [start - 1, end] {
                assert_eq!(
                    submit(&mut guard(skew, 1)?, GOOD, now),
                    Err(Denied::InvalidTime)
                );
            }
            for now in [start, end - 1] {
                submit(&mut guard(skew, 1)?, GOOD, now)?;
            }
        }
        submit(&mut guard(MAX_SKEW_SECONDS, 1)?, GOOD, 0)
    }

    #[test]
    fn invalid_clock_or_window_never_consumes_or_advances_time() -> Result<(), Denied> {
        let mut g = guard(10, 1)?;
        for (start, end, now) in [
            (0, 10, -1),
            (-1, 10, 0),
            (100, 100, 100),
            (101, 100, 100),
            (0, MAX_WINDOW_SECONDS + 1, 100),
            (i64::MIN, i64::MAX, 0),
            (i64::MAX - 20, i64::MAX, i64::MAX - 20),
            (i64::MAX - 20, i64::MAX - 10, i64::MAX - 5),
        ] {
            let a = VerifiedAssertion {
                not_before: start,
                not_on_or_after: end,
                ..GOOD
            };
            assert_eq!(submit(&mut g, a, now), Err(Denied::InvalidTime));
        }
        assert_eq!(g.last_now, 0);
        assert!(g.seen.is_empty());
        submit(&mut g, GOOD, 100)
    }

    #[test]
    fn replay_latches_before_clock_and_policy_and_survives_pressure() -> Result<(), Denied> {
        for now in [-1, 99, 210, i64::MAX] {
            let mut g = guard(10, 2)?;
            submit(&mut g, GOOD, 100)?;
            let bad = VerifiedAssertion {
                issuer_sha256: ZERO,
                not_on_or_after: 0,
                ..GOOD
            };
            assert_eq!(
                g.consume(SECOND.wtrealm, "", &bad, now),
                Err(Denied::Replay)
            );
            assert_eq!(g.last_now, 100);
            submit(
                &mut g,
                VerifiedAssertion {
                    assertion_sha256: [6; 32],
                    ..GOOD
                },
                101,
            )?;
            let fresh = VerifiedAssertion {
                assertion_sha256: [7; 32],
                not_before: 210,
                not_on_or_after: 300,
                ..GOOD
            };
            submit(&mut g, fresh, 210)?;
            assert_eq!(submit(&mut g, GOOD, 211), Err(Denied::Replay));
            assert_eq!(g.seen.len(), 2);
        }
        Ok(())
    }

    #[test]
    fn revocation_covers_every_reply_and_cannot_mask_replay_evidence() -> Result<(), Denied> {
        let mut g = guard(0, 2)?;
        submit(&mut g, GOOD, 100)?;
        g.revoke(7, FIRST.wtrealm)?;
        g.revoke(7, FIRST.wtrealm)?;
        assert_eq!(g.revoked.len(), 1);
        for now in [-1, 100, i64::MAX] {
            assert_eq!(submit(&mut g, GOOD, now), Err(Denied::Revoked));
            let alt = VerifiedAssertion {
                recipient: PINS[2].wreply,
                assertion_sha256: [8; 32],
                ..GOOD
            };
            assert_eq!(submit(&mut g, alt, now), Err(Denied::Revoked));
            assert_eq!(
                g.consume(SECOND.wtrealm, SECOND.wreply, &alt, now),
                Err(Denied::Revoked)
            );
        }
        let other = VerifiedAssertion {
            audience: SECOND.wtrealm,
            recipient: SECOND.wreply,
            issuer_sha256: SECOND.issuer_sha256,
            signing_thumbprint_sha256: SECOND.signing_thumbprint_sha256,
            assertion_sha256: [9; 32],
            ..GOOD
        };
        submit(&mut g, other, 101)?;
        assert!(g.seen.iter().any(|entry| entry.expires.is_none()));
        Ok(())
    }

    #[test]
    fn replay_latch_is_idempotent_and_exhaustion_seals_only_its_tenant() -> Result<(), Denied> {
        let mut g = guard(0, 1)?;
        assert_eq!(
            g.latch_replay(8, GOOD.assertion_sha256),
            Err(Denied::WrongBinding)
        );
        assert_eq!(g.latch_replay(7, ZERO), Err(Denied::WrongBinding));
        assert_eq!(g.revoke(8, FIRST.wtrealm), Err(Denied::WrongBinding));
        assert_eq!(
            g.revoke(7, "https://unknown.example/"),
            Err(Denied::WrongBinding)
        );
        g.latch_replay(7, GOOD.assertion_sha256)?;
        g.latch_replay(7, GOOD.assertion_sha256)?;
        assert_eq!(submit(&mut g, GOOD, -1), Err(Denied::Replay));
        assert_eq!(g.latch_replay(7, [6; 32]), Err(Denied::Capacity));
        let fresh = VerifiedAssertion {
            assertion_sha256: [7; 32],
            ..GOOD
        };
        assert_eq!(submit(&mut g, fresh, 100), Err(Denied::Revoked));
        let mut other = Guard::new(8, PINS, 0, 1, Checks)?;
        submit(
            &mut other,
            VerifiedAssertion {
                tenant_id: 8,
                ..GOOD
            },
            100,
        )
    }

    #[test]
    fn capacity_preserves_live_entries_and_reclamation_fences_rollback() -> Result<(), Denied> {
        let mut g = guard(10, 1)?;
        submit(&mut g, GOOD, 100)?;
        let next = VerifiedAssertion {
            assertion_sha256: [6; 32],
            not_on_or_after: 300,
            ..GOOD
        };
        assert_eq!(submit(&mut g, next, 209), Err(Denied::Capacity));
        assert_eq!(g.last_now, 100);
        let foreign = VerifiedAssertion {
            tenant_id: 8,
            ..GOOD
        };
        assert_eq!(submit(&mut g, foreign, 209), Err(Denied::WrongBinding));
        submit(&mut g, next, 210)?;
        assert_eq!(submit(&mut g, GOOD, 209), Err(Denied::InvalidTime));
        assert_eq!(submit(&mut g, next, 211), Err(Denied::Replay));
        Ok(())
    }
}
