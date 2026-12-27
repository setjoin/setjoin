//! Verify one reusable, direct-user API key. Serialize checks and authority
//! events through one guard per binding. The host bounds keys per tenant,
//! persists revocation and clock state, and rotates the binding on replacement.
//! Never rebuild a guard from request data or fall back to another scheme.
//! Route authorization and live resource ownership remain separate checks.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_TTL_SECS: i64 = 365 * 86_400;
const MAX_PREFIX_BYTES: usize = 32;
const MAX_SECRET_BYTES: usize = 128;

// Only the direct-user scopes from delegated consent. No RBAC permissions,
// impersonation, wildcard expansion or implicit default grant.
const SCOPES: &[&str] = &["mail.read", "mail.send", "calendar.read", "drive.read"];

/// Internal classifications only. Return one uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidKey,
    InvalidTime,
    Expired,
    ScopeDenied,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub key_id: i64,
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
    pub max_ttl_secs: i64,
}

impl Policy {
    fn validate(self, ceiling: i64) -> Result<(), Denial> {
        if !(1..=ceiling).contains(&self.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted immutable issuance record. Hash the entire `prefix.secret` byte
/// string. Both components use ASCII letters, digits, '-' and '_'. Prefixes
/// are 1..=32 bytes, secrets 32..=128 bytes. Times are Unix seconds.
pub struct Issuance<'a> {
    pub binding: Binding,
    pub prefix: &'a str,
    pub key_sha256: [u8; 32],
    pub granted_scopes: &'a [&'a str],
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Independent evidence from the key authority. Preserve both terminal
/// flags even when current eligibility cannot be established.
#[derive(Clone, Copy, Default)]
pub struct Status {
    pub eligible: bool,
    pub revoked: bool,
    pub compromised: bool,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Resolve the target binding, prefix and required scopes from trusted route
/// context. Only the presented key comes from the client.
pub struct Request<'a> {
    pub binding: Binding,
    pub required_prefix: &'a str,
    pub requested_scopes: &'a [&'a str],
    pub key: &'a str,
}

pub struct ApiKeyPrefixScopeGuard<'a> {
    binding: Binding,
    prefix: CtOutput<Sha256>,
    key: CtOutput<Sha256>,
    granted_scopes: &'a [&'a str],
    ceiling: Policy,
    ttl_secs: i64,
    expires_at: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl<'a> ApiKeyPrefixScopeGuard<'a> {
    pub fn new(record: Issuance<'a>, ceiling: Policy) -> Result<Self, Denial> {
        let binding = record.binding;
        if binding.tenant_id <= 0
            || binding.user_id <= 0
            || binding.key_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(MAX_TTL_SECS)?;
        let ttl_secs = record
            .expires_at
            .checked_sub(record.issued_at)
            .ok_or(Denial::InvalidTime)?;
        if record.issued_at < 0
            || record.expires_at == i64::MAX
            || !(1..=ceiling.max_ttl_secs).contains(&ttl_secs)
        {
            return Err(Denial::InvalidTime);
        }
        if !valid_scopes(record.granted_scopes) {
            return Err(Denial::ScopeDenied);
        }
        let key = CtOutput::<Sha256>::new(record.key_sha256.into());
        if key == CtOutput::new([0; 32].into()) || key == digest("") {
            return Err(Denial::InvalidKey);
        }
        Ok(Self {
            binding,
            prefix: prefix_pin(record.prefix)?,
            key,
            granted_scopes: record.granted_scopes,
            ceiling,
            ttl_secs,
            expires_at: record.expires_at,
            last_now: record.issued_at,
            terminal: None,
        })
    }

    /// Apply matching evidence without a request, principal, policy or clock.
    /// Compromise upgrades revocation and can never be downgraded.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if status.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if status.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !status.eligible {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    /// Check the full issued lifetime against both ceilings. A shorter live
    /// limit cannot turn an overlong key into a valid short-lived key.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.binding.require_direct_user(user)?;
        live.policy.validate(self.ceiling.max_ttl_secs)?;
        if self.ttl_secs > live.policy.max_ttl_secs {
            return Err(Denial::InvalidPolicy);
        }
        // The watermark starts at issuance, inclusive.
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let requested = request.requested_scopes;
        if requested.len() > self.granted_scopes.len()
            || !valid_scopes(requested)
            || !requested.iter().all(|s| self.granted_scopes.contains(s))
        {
            return Err(Denial::ScopeDenied);
        }
        self.verify_key(request)?;
        // Remember authenticated expiry observations so rollback cannot
        // resurrect the key. Invalid credentials never advance this clock.
        self.last_now = now;
        if now >= self.expires_at {
            return Err(Denial::Expired);
        }
        Ok(())
    }

    fn verify_key(&self, request: &Request<'_>) -> Result<(), Denial> {
        if request.key.len() > MAX_PREFIX_BYTES + 1 + MAX_SECRET_BYTES {
            return Err(Denial::InvalidKey);
        }
        let (prefix, secret) = request.key.split_once('.').ok_or(Denial::InvalidKey)?;
        if !(32..=MAX_SECRET_BYTES).contains(&secret.len()) || !valid_component(secret) {
            return Err(Denial::InvalidKey);
        }
        let presented = prefix_pin(prefix)?;
        let required = prefix_pin(request.required_prefix)?;
        // Compare all three pins even when one differs.
        if (presented != self.prefix)
            | (required != self.prefix)
            | (digest(request.key) != self.key)
        {
            return Err(Denial::InvalidKey);
        }
        Ok(())
    }
}

fn digest(text: &str) -> CtOutput<Sha256> {
    CtOutput::new(Sha256::digest(text.as_bytes()))
}

fn prefix_pin(prefix: &str) -> Result<CtOutput<Sha256>, Denial> {
    if !(1..=MAX_PREFIX_BYTES).contains(&prefix.len()) || !valid_component(prefix) {
        return Err(Denial::InvalidKey);
    }
    Ok(digest(prefix))
}

fn valid_component(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_scopes(mut scopes: &[&str]) -> bool {
    if !(1..=SCOPES.len()).contains(&scopes.len()) {
        return false;
    }
    while let Some((scope, rest)) = scopes.split_first() {
        if !SCOPES.contains(scope) || rest.contains(scope) {
            return false;
        }
        scopes = rest;
    }
    true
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
        key_id: 51,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy { max_ttl_secs: 120 };
    const ACTIVE: Status = Status {
        eligible: true,
        revoked: false,
        compromised: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        status: ACTIVE,
        policy: POLICY,
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        required_prefix: "test_A",
        requested_scopes: &["mail.read"],
        key: concat!("test_A.", "a_b-cdef", "a_b-cdef", "a_b-cdef", "a_b-cdef"),
    };

    fn record() -> Issuance<'static> {
        Issuance {
            binding: BINDING,
            prefix: REQUEST.required_prefix,
            key_sha256: Sha256::digest(REQUEST.key).into(),
            granted_scopes: &["mail.read", "mail.send"],
            issued_at: 100,
            expires_at: 160,
        }
    }

    fn guard() -> ApiKeyPrefixScopeGuard<'static> {
        ApiKeyPrefixScopeGuard::new(record(), POLICY).unwrap()
    }

    fn principal(
        user_id: i64,
        domain: Option<i64>,
        generation: u64,
        guest: bool,
        impersonated: bool,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(user_id).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            impersonated.then(|| ActorId::new(42).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    fn owner() -> UserPrincipal {
        principal(23, Some(7), 4, false, false)
    }

    #[test]
    fn positive_complete_binding_and_sealed_direct_owner_are_mandatory() {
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
                key_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                ApiKeyPrefixScopeGuard::new(
                    Issuance {
                        binding,
                        ..record()
                    },
                    POLICY
                ),
                Err(InvalidBinding)
            ));
        }
        let mut g = guard();
        for actor in [
            principal(24, Some(7), 4, false, false),
            principal(23, None, 4, false, false),
            principal(23, Some(8), 4, false, false),
            principal(23, Some(7), 0, false, false),
            principal(23, Some(7), 5, false, false),
            principal(23, Some(7), 4, true, false),
            principal(23, Some(7), 4, false, true),
            owner().with_agent_grant_id(Some("test".into())),
        ] {
            assert_eq!(g.check(LIVE, &actor, &REQUEST, 160), Err(Ineligible));
        }
        assert_eq!(g.observe(BINDING, Status::default()), Err(Ineligible));
        assert_eq!(g.check(LIVE, &owner(), &REQUEST, 100), Ok(()));
    }

    #[test]
    fn a_foreign_binding_can_neither_set_nor_read_terminal_state() {
        let compromised = Status {
            compromised: true,
            ..ACTIVE
        };
        let revoked = Status {
            revoked: true,
            ..ACTIVE
        };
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
                key_id: 52,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let request = Request { binding, ..REQUEST };
            assert_eq!(g.check(LIVE, &owner(), &request, 160), Err(WrongBinding));
            let foreign = Live {
                binding,
                status: compromised,
                ..LIVE
            };
            assert_eq!(g.check(foreign, &owner(), &REQUEST, -1), Err(WrongBinding));
            assert_eq!(g.check(LIVE, &owner(), &REQUEST, 100), Ok(()));
            assert_eq!(g.observe(BINDING, revoked), Err(Revoked));
            assert_eq!(g.observe(binding, compromised), Err(WrongBinding));
            assert_eq!(g.observe(BINDING, ACTIVE), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_precedes_all_checks_and_compromise_dominates() {
        let revoked = Status {
            revoked: true,
            ..Status::default()
        };
        let compromised = Status {
            compromised: true,
            ..Status::default()
        };
        let both = Status {
            revoked: true,
            ..compromised
        };
        let invalid = Request {
            binding: Binding {
                key_id: 0,
                ..BINDING
            },
            key: "",
            requested_scopes: &[],
            ..REQUEST
        };
        let guest = principal(23, None, 0, true, false);
        for (status, reason) in [
            (revoked, Revoked),
            (compromised, Compromised),
            (both, Compromised),
        ] {
            for now in [-1, 100, i64::MAX] {
                let mut g = guard();
                let live = Live {
                    status,
                    policy: Policy { max_ttl_secs: 0 },
                    ..LIVE
                };
                assert_eq!(g.check(live, &guest, &invalid, now), Err(reason));
                assert_eq!(g.observe(BINDING, Status::default()), Err(reason));
                assert_eq!(g.check(LIVE, &owner(), &REQUEST, -1), Err(reason));
                assert_eq!(g.check(LIVE, &owner(), &REQUEST, 100), Err(reason));
                assert_eq!(g.observe(BINDING, compromised), Err(Compromised));
                assert_eq!(g.observe(BINDING, revoked), Err(Compromised));
                assert_eq!(g.check(LIVE, &owner(), &REQUEST, 100), Err(Compromised));
            }
        }
    }

    #[test]
    fn pin_covers_the_entire_key_and_both_prefixes_are_exact() {
        for key_sha256 in [[0; 32], Sha256::digest([]).into()] {
            assert!(matches!(
                ApiKeyPrefixScopeGuard::new(
                    Issuance {
                        key_sha256,
                        ..record()
                    },
                    POLICY
                ),
                Err(InvalidKey)
            ));
        }
        let mut g = guard();
        for required_prefix in ["test", "Test_A", "test_Ax", "test_B", ""] {
            let request = Request {
                required_prefix,
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, &owner(), &request, 160), Err(InvalidKey));
        }
        let other = format!("{}x", REQUEST.key);
        assert_eq!(
            g.check(
                LIVE,
                &owner(),
                &Request {
                    key: &other,
                    ..REQUEST
                },
                160
            ),
            Err(InvalidKey)
        );
        assert_eq!(g.check(LIVE, &owner(), &REQUEST, 100), Ok(()));

        let body = "x".repeat(32);
        for key in [
            format!("test.{body}"),
            format!("TEST_A.{body}"),
            format!("test_Ax.{body}"),
            format!("test_A{body}"),
            format!("test_A.{body}.extra"),
            format!("test_A.{body}\n"),
            format!("test_A.{}", "x".repeat(31)),
            format!("test_A.{}", "x".repeat(129)),
        ] {
            // Even a matching issuance digest cannot override prefix isolation.
            let issued = Issuance {
                key_sha256: Sha256::digest(&key).into(),
                ..record()
            };
            let mut g = ApiKeyPrefixScopeGuard::new(issued, POLICY).unwrap();
            let request = Request {
                key: &key,
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, &owner(), &request, 100), Err(InvalidKey));
        }
        let issued = Issuance {
            key_sha256: Sha256::digest(REQUEST.key.split_once('.').unwrap().1).into(),
            ..record()
        };
        let mut g = ApiKeyPrefixScopeGuard::new(issued, POLICY).unwrap();
        assert_eq!(g.check(LIVE, &owner(), &REQUEST, 100), Err(InvalidKey));
        assert_eq!(format!("{InvalidKey:?}"), "InvalidKey");
    }

    #[test]
    fn bounded_ascii_prefix_and_secret() {
        let long = "a".repeat(MAX_PREFIX_BYTES + 1);
        for prefix in [
            "",
            &long,
            "a.b",
            "a b",
            "a\t",
            "a\u{c}",
            "a\u{85}",
            "a\u{a0}",
            "a\u{202e}",
            "a\u{200b}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e01ef}",
        ] {
            assert!(matches!(
                ApiKeyPrefixScopeGuard::new(Issuance { prefix, ..record() }, POLICY),
                Err(InvalidKey)
            ));
        }
        let prefix = "a".repeat(MAX_PREFIX_BYTES);
        let key = format!("{prefix}.{}", "x".repeat(MAX_SECRET_BYTES));
        let issued = Issuance {
            prefix: &prefix,
            key_sha256: Sha256::digest(&key).into(),
            ..record()
        };
        let request = Request {
            required_prefix: &prefix,
            key: &key,
            ..REQUEST
        };
        let mut g = ApiKeyPrefixScopeGuard::new(issued, POLICY).unwrap();
        assert_eq!(g.check(LIVE, &owner(), &request, 100), Ok(()));
        let oversized = format!("{key}x");
        let bad = Request {
            key: &oversized,
            ..request
        };
        assert_eq!(g.check(LIVE, &owner(), &bad, 101), Err(InvalidKey));
    }

    #[test]
    fn grants_and_requests_are_nonempty_distinct_exact_user_scopes() {
        let invalid: &[&[&str]] = &[
            &[],
            &[""],
            &["*"],
            &["mail.*"],
            &["mail.read", "mail.read"],
            &["mail"],
            &["mail.Read"],
            &["mail.read.more"],
            &["mail.read "],
            &["mail.read\u{fe0f}"],
            &["admin"],
            &["admin:write"],
            &["roles.manage"],
            &["users.read"],
            &["users.impersonate"],
            &["mail.read", "users.impersonate"],
            &["mail.read"; 5],
        ];
        let mut g = guard();
        for &scopes in invalid {
            let issued = Issuance {
                granted_scopes: scopes,
                ..record()
            };
            assert!(matches!(
                ApiKeyPrefixScopeGuard::new(issued, POLICY),
                Err(ScopeDenied)
            ));
            let request = Request {
                requested_scopes: scopes,
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, &owner(), &request, 160), Err(ScopeDenied));
        }
        for requested_scopes in [
            &["drive.read"][..],
            &["mail.read", "calendar.read"],
            &["mail.send", "mail.read", "drive.read"],
        ] {
            let request = Request {
                requested_scopes,
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, &owner(), &request, 160), Err(ScopeDenied));
        }
        let equal = Request {
            requested_scopes: &["mail.send", "mail.read"],
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, &owner(), &equal, 100), Ok(()));
        assert_eq!(g.check(LIVE, &owner(), &REQUEST, 100), Ok(()));
        let issued = Issuance {
            granted_scopes: REQUEST.requested_scopes,
            ..record()
        };
        let mut single = ApiKeyPrefixScopeGuard::new(issued, POLICY).unwrap();
        assert_eq!(single.check(LIVE, &owner(), &REQUEST, 100), Ok(()));
    }

    #[test]
    fn issuance_rejects_unbounded_overlong_or_invalid_windows() {
        for max_ttl_secs in [-1, 0, 59, MAX_TTL_SECS + 1, i64::MAX] {
            assert!(ApiKeyPrefixScopeGuard::new(record(), Policy { max_ttl_secs }).is_err());
        }
        for (issued_at, expires_at) in [
            (-1, 1),
            (0, 0),
            (1, 0),
            (100, 221),
            (i64::MAX - 1, i64::MAX),
            (i64::MIN, i64::MAX),
            (1, i64::MIN),
        ] {
            let issued = Issuance {
                issued_at,
                expires_at,
                ..record()
            };
            assert!(matches!(
                ApiKeyPrefixScopeGuard::new(issued, POLICY),
                Err(InvalidTime)
            ));
        }
        let policy = Policy {
            max_ttl_secs: MAX_TTL_SECS,
        };
        let issued = Issuance {
            issued_at: 0,
            expires_at: MAX_TTL_SECS,
            ..record()
        };
        let mut g = ApiKeyPrefixScopeGuard::new(issued, policy).unwrap();
        let live = Live { policy, ..LIVE };
        assert_eq!(g.check(live, &owner(), &REQUEST, -1), Err(InvalidTime));
        assert_eq!(g.check(live, &owner(), &REQUEST, 0), Ok(()));
        assert_eq!(g.check(live, &owner(), &REQUEST, MAX_TTL_SECS - 1), Ok(()));
        assert_eq!(
            g.check(live, &owner(), &REQUEST, MAX_TTL_SECS),
            Err(Expired)
        );
    }

    #[test]
    fn bad_policy_or_clock_cannot_poison_time_and_rollback_cannot_revive() {
        let mut g = guard();
        for max_ttl_secs in [-1, 0, 59, 121, MAX_TTL_SECS + 1, i64::MAX] {
            let live = Live {
                policy: Policy { max_ttl_secs },
                ..LIVE
            };
            assert_eq!(g.check(live, &owner(), &REQUEST, 161), Err(InvalidPolicy));
        }
        for now in [i64::MIN, -1, 99, i64::MAX] {
            assert_eq!(g.check(LIVE, &owner(), &REQUEST, now), Err(InvalidTime));
        }
        let live = Live {
            policy: Policy { max_ttl_secs: 60 },
            ..LIVE
        };
        for now in [100, 159, 159] {
            assert_eq!(g.check(live, &owner(), &REQUEST, now), Ok(()));
        }
        assert_eq!(g.check(LIVE, &owner(), &REQUEST, 158), Err(InvalidTime));
        assert_eq!(g.check(LIVE, &owner(), &REQUEST, 160), Err(Expired));
        assert_eq!(g.check(LIVE, &owner(), &REQUEST, 159), Err(InvalidTime));
    }
}
