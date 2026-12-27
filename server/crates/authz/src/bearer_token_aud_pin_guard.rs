//! Single-use bearer admission for one resource and user generation (RFC 8707,
//! RFC 9068). Verify the JWT signature, algorithm, access-token type and required
//! claims first. Reject ambiguous encodings and duplicate claims upstream.
//! The route still checks live permissions, scopes and resource ownership.
//!
//! Serialize checks and revocation through one guard per binding and resource.
//! The host bounds active bindings per tenant and must preserve replay, clock
//! and terminal state across replicas and restarts. Never recreate a guard on
//! denial or fall back to another credential.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
pub use crate::session_step_up_guard::SessionStatus;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

pub const MAX_SKEW_SECONDS: i64 = crate::scope_token_binding_guard::MAX_SKEW_SECS;
pub const MAX_LIFETIME_SECONDS: i64 = 86_400;
pub const MAX_ISSUERS: usize = 16;
pub const MAX_IDS_PER_ISSUER: usize = 256;
const MAX_PIN_BYTES: usize = 2048;

/// Internal classifications only. Return a uniform failure at the wire boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    Revoked,
    Compromised,
    InvalidPolicy,
    InvalidToken,
    InvalidTime,
    Expired,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: Generation,
}

impl Binding {
    fn require_direct_user(self, user: &UserPrincipal) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user().get() != self.user_id
            || user.generation() == Generation(0)
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub skew_seconds: i64,
    pub max_lifetime_seconds: i64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(0..=ceiling.skew_seconds).contains(&self.skew_seconds)
            || !(1..=ceiling.max_lifetime_seconds).contains(&self.max_lifetime_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independent authority snapshot for the current request.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: SessionStatus,
    pub policy: Policy,
}

/// Project the complete signed aud (a string becomes a singleton). Resolve
/// the binding from this token's verified subject and issuance record. Supply
/// SHA-256 of the exact nonempty, bounded jti, never the bearer credential.
/// Times are integral Unix seconds. This profile requires nbf, iat and exp.
#[derive(Clone, Copy)]
pub struct Claims<'a> {
    pub binding: Binding,
    pub issuer: &'a str,
    pub audiences: &'a [&'a str],
    pub jti_sha256: [u8; 32],
    pub issued_at: i64,
    pub not_before: i64,
    pub expires_at: i64,
}

struct Entry {
    digest: CtOutput<Sha256>,
    retain_until: i64,
}

struct Issuer<'a> {
    name: &'a str,
    seen: Vec<Entry>,
}

pub struct BearerTokenAudPinGuard<'a> {
    binding: Binding,
    audience: &'a str,
    issuers: Vec<Issuer<'a>>,
    capacity_per_issuer: usize,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'a> BearerTokenAudPinGuard<'a> {
    /// Configure exact local names or canonical, unescaped HTTPS identifiers
    /// without userinfo, query or fragment. No request can create an issuer
    /// bucket or compete for another issuer's slots.
    pub fn new(
        binding: Binding,
        audience: &'a str,
        issuers: &[&'a str],
        capacity_per_issuer: usize,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.user_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy {
            skew_seconds: MAX_SKEW_SECONDS,
            max_lifetime_seconds: MAX_LIFETIME_SECONDS,
        })?;
        if !(1..=MAX_ISSUERS).contains(&issuers.len())
            || !(1..=MAX_IDS_PER_ISSUER).contains(&capacity_per_issuer)
            || !canonical_pin(audience)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut buckets: Vec<Issuer<'a>> = Vec::new();
        buckets
            .try_reserve_exact(issuers.len())
            .map_err(|_| Denial::Capacity)?;
        for &name in issuers {
            if !canonical_pin(name) || buckets.iter().any(|bucket| bucket.name == name) {
                return Err(Denial::InvalidPolicy);
            }
            buckets.push(Issuer {
                name,
                seen: Vec::new(),
            });
        }
        Ok(Self {
            binding,
            audience,
            issuers: buckets,
            capacity_per_issuer,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Apply trusted evidence even without a token, principal, clock or policy.
    /// The first terminal reason survives every later matching observation.
    pub fn observe(&mut self, binding: Binding, status: SessionStatus) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            SessionStatus::ActiveDirectUser => return Ok(()),
            SessionStatus::Ineligible => return Err(Denial::Ineligible),
            SessionStatus::Revoked => Denial::Revoked,
            SessionStatus::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Consume once. Supply the issuer of the *verification key* independently
    /// of the signed iss. A valid signature from one issuer cannot name another.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        verified_issuer: &str,
        claims: &Claims<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if claims.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.binding.require_direct_user(user)?;
        live.policy.validate(self.ceiling)?;
        if claims.audiences != [self.audience]
            || verified_issuer.len() > MAX_PIN_BYTES
            || claims.issuer != verified_issuer
        {
            return Err(Denial::InvalidToken);
        }
        let digest = CtOutput::<Sha256>::new(claims.jti_sha256.into());
        if digest == CtOutput::new([0; 32].into()) || digest == CtOutput::new(Sha256::digest([])) {
            return Err(Denial::InvalidToken);
        }

        let skew = live.policy.skew_seconds;
        let latest_start = now.checked_add(skew).ok_or(Denial::InvalidTime)?;
        let end = claims
            .expires_at
            .checked_add(skew)
            .ok_or(Denial::InvalidTime)?;
        let retain_until = claims
            .expires_at
            .checked_add(MAX_SKEW_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        let lifetime = claims
            .expires_at
            .checked_sub(claims.issued_at)
            .ok_or(Denial::InvalidTime)?;
        if now < 0
            || now < self.last_now
            || now.checked_add(MAX_SKEW_SECONDS).is_none()
            || claims.issued_at < 0
            || claims.not_before < 0
            || claims.not_before >= claims.expires_at
            || !(1..=live.policy.max_lifetime_seconds).contains(&lifetime)
            || claims.issued_at > latest_start
            || claims.not_before > latest_start
        {
            return Err(Denial::InvalidTime);
        }

        let issuer = self
            .issuers
            .iter_mut()
            .find(|bucket| bucket.name == verified_issuer)
            .ok_or(Denial::InvalidToken)?;
        // Record even an expired observation before freeing any slot. Rollback
        // cannot revive an expired token. A tighter live skew cannot shorten
        // retention and allow a second use after a policy change.
        self.last_now = now;
        issuer.seen.retain(|entry| now < entry.retain_until);
        if now >= end {
            return Err(Denial::Expired);
        }
        // Scan the whole bounded bucket without revealing the matching slot.
        let replay = issuer.seen.iter().fold(Choice::from(0), |found, entry| {
            found | entry.digest.ct_eq(&digest)
        });
        if bool::from(replay) {
            return Err(Denial::Replay);
        }
        if issuer.seen.len() >= self.capacity_per_issuer {
            return Err(Denial::Capacity);
        }
        issuer.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        issuer.seen.push(Entry {
            digest,
            retain_until,
        });
        Ok(())
    }
}

// Accept local names (including the gateway's first-party audience) or
// unescaped HTTPS identifiers. Reject parser repairs, including legacy IPv4
// notation. An absent path and a literal "/" are distinct pinned strings.
fn canonical_pin(raw: &str) -> bool {
    if !(1..=MAX_PIN_BYTES).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    if !raw.starts_with("https://") {
        if matches!(url::Host::parse(raw), Ok(url::Host::Ipv4(_))) {
            return raw.parse::<std::net::Ipv4Addr>().is_ok();
        }
        return raw.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    if raw != url.as_str() && !(url.path() == "/" && url.as_str().strip_suffix('/') == Some(raw)) {
        return false;
    }
    url.username().is_empty()
        && url.password().is_none()
        && url.port() != Some(0)
        && url.query().is_none()
        && url.fragment().is_none()
        && !url.path().contains("//")
        && url
            .path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
        && match url::Host::parse(host) {
            Ok(url::Host::Domain(name)) => {
                name == host
                    && host.len() <= 253
                    && host.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            }
            Ok(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => true,
            Err(_) => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::ActorId;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        user_id: 23,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        skew_seconds: MAX_SKEW_SECONDS,
        max_lifetime_seconds: 600,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        status: SessionStatus::ActiveDirectUser,
        policy: Policy {
            skew_seconds: 0,
            ..POLICY
        },
    };
    const ISS: &str = "https://issuer.example";
    const OTHER: &str = "https://other.example/realm";
    const AUD: &str = "https://resource.example/api";
    const TOKEN: Claims<'static> = Claims {
        binding: BINDING,
        issuer: ISS,
        audiences: &[AUD],
        jti_sha256: [1; 32],
        issued_at: 100,
        not_before: 110,
        expires_at: 200,
    };

    fn guard() -> BearerTokenAudPinGuard<'static> {
        BearerTokenAudPinGuard::new(BINDING, AUD, &[ISS, OTHER], 1, POLICY).unwrap()
    }

    fn user() -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(BINDING.user_id).unwrap(),
            false,
            Some(BINDING.tenant_id),
            Default::default(),
            Default::default(),
            BINDING.generation,
            None,
            AuditMeta::new("", ""),
        )
    }

    fn check(
        g: &mut BearerTokenAudPinGuard<'_>,
        claims: Claims<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.check(LIVE, &user(), ISS, &claims, now)
    }

    #[test]
    fn pins_are_canonical_and_exact_at_both_boundaries() {
        let long = "a".repeat(MAX_PIN_BYTES + 1);
        for pin in [
            "",
            "*",
            "api.*",
            "mail,drive",
            "mail drive",
            "a\u{000c}b",
            "a\u{85}",
            "a\u{202e}",
            "a\u{115f}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{a0}",
            "https://*.example",
            "http://example.org",
            "https://user@example.org",
            "https://EXAMPLE.org",
            "https://example.org:443",
            "https://example.org:0",
            "https://example.org./",
            "https://example.org/a/../b",
            "https://example.org/%61",
            "https://example.org/?q",
            "https://example.org/#f",
            "127.1",
            "0x7f000001",
            "https://127.1",
            "https://0x7f000001",
            "https://0177.0.0.1",
            &long,
        ] {
            for (issuer, audience) in [(ISS, pin), (pin, AUD)] {
                assert!(matches!(
                    BearerTokenAudPinGuard::new(BINDING, audience, &[issuer], 1, POLICY),
                    Err(InvalidPolicy)
                ));
            }
        }
        for (issuer, audience) in [
            ("mailserver", crate::token::AUDIENCE),
            (
                "https://issuer.example/",
                "https://resource.example:8443/a-b_~",
            ),
            ("https://192.0.2.1", "https://[2001:db8::1]/"),
        ] {
            let mut g =
                BearerTokenAudPinGuard::new(BINDING, audience, &[issuer], 1, POLICY).unwrap();
            let claims = Claims {
                issuer,
                audiences: &[audience],
                ..TOKEN
            };
            assert_eq!(g.check(LIVE, &user(), issuer, &claims, 110), Ok(()));
        }
    }

    #[test]
    fn never_select_one_member_or_trust_the_claim_as_the_key_issuer() {
        let mut g = guard();
        let lists: &[&[&str]] = &[
            &[],
            &[""],
            &["*"],
            &[AUD, "*"],
            &[AUD, AUD],
            &[OTHER, AUD],
            &[AUD, OTHER],
            &[ISS, OTHER],
            &["https://resource.example/API"],
            &["https://resource.example/api/"],
            &["https://resource.example/%61pi"],
            &["https://resource.example/api.more"],
        ];
        for &audiences in lists {
            assert_eq!(
                check(&mut g, Claims { audiences, ..TOKEN }, 150),
                Err(InvalidToken)
            );
        }
        for issuer in [
            "",
            "*",
            "https://issuer.example/",
            "https://ISSUER.example",
            "https://issuer.example.evil",
        ] {
            let claims = Claims { issuer, ..TOKEN };
            assert_eq!(
                g.check(LIVE, &user(), issuer, &claims, 150),
                Err(InvalidToken)
            );
        }
        assert_eq!(
            g.check(LIVE, &user(), OTHER, &TOKEN, 150),
            Err(InvalidToken)
        );
        assert_eq!(
            check(
                &mut g,
                Claims {
                    issuer: OTHER,
                    ..TOKEN
                },
                150
            ),
            Err(InvalidToken)
        );
        assert_eq!(check(&mut g, TOKEN, 110), Ok(()));
    }

    #[test]
    fn binding_precedes_latch_and_mismatches_never_consume_or_revoke() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                user_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                BearerTokenAudPinGuard::new(binding, AUD, &[ISS], 1, POLICY),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                user_id: 24,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            assert_eq!(
                g.observe(binding, SessionStatus::Revoked),
                Err(WrongBinding)
            );
            assert_eq!(
                check(&mut g, Claims { binding, ..TOKEN }, 150),
                Err(WrongBinding)
            );
            assert_eq!(check(&mut g, TOKEN, 110), Ok(()));
            assert_eq!(
                g.observe(BINDING, SessionStatus::Compromised),
                Err(Compromised)
            );
            assert_eq!(
                g.observe(binding, SessionStatus::Ineligible),
                Err(WrongBinding)
            );
        }
    }

    #[test]
    fn direct_principal_and_live_eligibility_are_mandatory() {
        let mut g = guard();
        assert_eq!(
            g.observe(BINDING, SessionStatus::Ineligible),
            Err(Ineligible)
        );
        let principal = |id, domain, generation, guest, actor| {
            UserPrincipal::new(
                ActorId::new(id).unwrap(),
                guest,
                domain,
                Default::default(),
                Default::default(),
                Generation(generation),
                actor,
                AuditMeta::new("", ""),
            )
        };
        for bad in [
            principal(24, Some(7), 4, false, None),
            principal(23, None, 4, false, None),
            principal(23, Some(8), 4, false, None),
            principal(23, Some(7), 0, false, None),
            principal(23, Some(7), 5, false, None),
            principal(23, Some(7), 4, true, None),
            principal(23, Some(7), 4, false, Some(ActorId::new(99).unwrap())),
            user().with_agent_grant_id(Some("agent".into())),
        ] {
            assert_eq!(g.check(LIVE, &bad, ISS, &TOKEN, 150), Err(Ineligible));
        }
        assert_eq!(check(&mut g, TOKEN, 110), Ok(()));
    }

    #[test]
    fn terminal_observations_survive_bad_auth_policy_time_and_stale_live_state() {
        for (status, reason) in [
            (SessionStatus::Revoked, Revoked),
            (SessionStatus::Compromised, Compromised),
        ] {
            let mut g = guard();
            let live = Live {
                status,
                policy: Policy {
                    skew_seconds: -1,
                    ..POLICY
                },
                ..LIVE
            };
            let bad = user().with_agent_grant_id(Some("agent".into()));
            assert_eq!(g.check(live, &bad, "", &TOKEN, i64::MAX), Err(reason));
            assert_eq!(g.observe(BINDING, SessionStatus::Ineligible), Err(reason));
            assert_eq!(check(&mut g, TOKEN, -1), Err(reason));
            assert_eq!(check(&mut g, TOKEN, 110), Err(reason));
            let mut g = guard();
            assert_eq!(g.observe(BINDING, status), Err(reason));
            assert_eq!(check(&mut g, TOKEN, 110), Err(reason));
        }
    }

    #[test]
    fn full_and_replayed_ids_are_isolated_by_issuer_and_reclaimed_at_maximum_skew() {
        let mut g = guard();
        for jti_sha256 in [[0; 32], Sha256::digest([]).into()] {
            assert_eq!(
                check(
                    &mut g,
                    Claims {
                        jti_sha256,
                        ..TOKEN
                    },
                    150
                ),
                Err(InvalidToken)
            );
        }
        assert_eq!(check(&mut g, TOKEN, 110), Ok(()));
        let other = Claims {
            issuer: OTHER,
            ..TOKEN
        };
        assert_eq!(g.check(LIVE, &user(), OTHER, &other, 110), Ok(()));
        let mut different = TOKEN;
        different.jti_sha256[31] = 2;
        assert_eq!(check(&mut g, different, 111), Err(Capacity));
        assert_eq!(check(&mut g, TOKEN, 112), Err(Replay));
        assert_eq!(g.check(LIVE, &user(), OTHER, &other, 113), Err(Replay));

        let until = TOKEN.expires_at + MAX_SKEW_SECONDS;
        let relaxed = Live {
            policy: POLICY,
            ..LIVE
        };
        assert_eq!(
            g.check(relaxed, &user(), ISS, &TOKEN, until - 1),
            Err(Replay)
        );
        let fresh = Claims {
            issued_at: 300,
            not_before: 300,
            expires_at: 700,
            ..different
        };
        assert_eq!(check(&mut g, fresh, until - 1), Err(Capacity));
        assert_eq!(check(&mut g, fresh, until), Ok(()));
        assert_eq!(check(&mut g, TOKEN, 110), Err(InvalidTime));
        assert_eq!(check(&mut g, fresh, until), Err(Replay));
    }

    #[test]
    fn out_of_order_expiry_reclaims_only_the_shorter_window() {
        let mut g = BearerTokenAudPinGuard::new(BINDING, AUD, &[ISS], 2, POLICY).unwrap();
        let long = Claims {
            jti_sha256: [2; 32],
            expires_at: 700,
            ..TOKEN
        };
        assert_eq!(check(&mut g, long, 110), Ok(()));
        assert_eq!(check(&mut g, TOKEN, 111), Ok(()));
        let until = TOKEN.expires_at + MAX_SKEW_SECONDS;
        let fresh = Claims {
            jti_sha256: [3; 32],
            ..long
        };
        assert_eq!(check(&mut g, fresh, until - 1), Err(Capacity));
        assert_eq!(check(&mut g, fresh, until), Ok(()));
        assert_eq!(check(&mut g, long, until), Err(Replay));
        assert_eq!(check(&mut g, fresh, until), Err(Replay));
    }

    #[test]
    fn checked_window_is_inclusive_at_start_and_exclusive_at_expiry() {
        let live = Live {
            policy: Policy {
                skew_seconds: 5,
                ..POLICY
            },
            ..LIVE
        };
        for (issued_at, not_before) in [(100, 110), (110, 100)] {
            let claims = Claims {
                issued_at,
                not_before,
                ..TOKEN
            };
            let mut g = guard();
            let mut attempt = |now| g.check(live, &user(), ISS, &claims, now);
            assert_eq!(attempt(104), Err(InvalidTime));
            assert_eq!(attempt(105), Ok(()));
            let mut g = guard();
            let mut attempt = |now| g.check(live, &user(), ISS, &claims, now);
            assert_eq!(attempt(204), Ok(()));
            assert_eq!(attempt(205), Err(Expired));
            assert_eq!(attempt(204), Err(InvalidTime));
        }
        let epoch = Claims {
            issued_at: 0,
            not_before: 0,
            ..TOKEN
        };
        assert_eq!(check(&mut guard(), epoch, 0), Ok(()));
    }

    #[test]
    fn invalid_clocks_and_dates_never_move_the_watermark() {
        let mut g = guard();
        for now in [-1, i64::MIN, i64::MAX, i64::MAX - MAX_SKEW_SECONDS + 1] {
            assert_eq!(check(&mut g, TOKEN, now), Err(InvalidTime));
        }
        for (issued_at, not_before, expires_at) in [
            (-1, 110, 200),
            (100, -1, 200),
            (100, 200, 200),
            (200, 110, 200),
            (100, 110, 701),
            (100, 110, i64::MAX),
            (i64::MIN, 110, 200),
        ] {
            let claims = Claims {
                issued_at,
                not_before,
                expires_at,
                ..TOKEN
            };
            assert_eq!(check(&mut g, claims, 150), Err(InvalidTime));
        }
        assert_eq!(check(&mut g, TOKEN, 110), Ok(()));
    }

    #[test]
    fn reject_invalid_or_widened_policy_without_advancing_or_pruning() {
        for policy in [
            Policy {
                skew_seconds: -1,
                ..POLICY
            },
            Policy {
                skew_seconds: MAX_SKEW_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_lifetime_seconds: 0,
                ..POLICY
            },
            Policy {
                max_lifetime_seconds: MAX_LIFETIME_SECONDS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                BearerTokenAudPinGuard::new(BINDING, AUD, &[ISS], 1, policy),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            Policy {
                skew_seconds: -1,
                ..LIVE.policy
            },
            Policy {
                skew_seconds: 1,
                ..LIVE.policy
            },
            Policy {
                max_lifetime_seconds: 601,
                ..LIVE.policy
            },
        ] {
            let mut g = BearerTokenAudPinGuard::new(BINDING, AUD, &[ISS], 1, LIVE.policy).unwrap();
            assert_eq!(check(&mut g, TOKEN, 110), Ok(()));
            assert_eq!(
                g.check(Live { policy, ..LIVE }, &user(), ISS, &TOKEN, 1000),
                Err(InvalidPolicy)
            );
            assert_eq!(check(&mut g, TOKEN, 111), Err(Replay));
        }
        for (issuers, capacity) in [
            (&[][..], 1),
            (&[ISS, ISS], 1),
            (&[ISS; MAX_ISSUERS + 1], 1),
            (&[ISS], 0),
            (&[ISS], MAX_IDS_PER_ISSUER + 1),
        ] {
            assert!(matches!(
                BearerTokenAudPinGuard::new(BINDING, AUD, issuers, capacity, POLICY),
                Err(InvalidPolicy)
            ));
        }
    }
}
