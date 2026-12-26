//! Additional admission check for one opaque personal or service API token.
//! Serialize observations and requests through the same guard. Change generation
//! on policy changes and explicitly supersede the old binding on key rotation.
//! The caller owns durable revocation, live owner eligibility and target RBAC.
//! Never reconstruct a guard from request data or fall back on another scheme.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
use ipnet::IpNet;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::net::IpAddr;

pub use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
pub const MAX_CIDRS: usize = 64;

/// Uniform refusal. Credentials, bindings and addresses have no debug output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Trusted issuance record. The digest covers the entire prefixed credential.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    owner_id: i64,
    token_sha256: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        owner_id: i64,
        token_sha256: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denied> {
        let token_sha256 = CtOutput::<Sha256>::new(token_sha256.into());
        if tenant_id <= 0
            || owner_id <= 0
            || generation == Generation(0)
            || token_sha256 == CtOutput::new([0; 32].into())
        {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            owner_id,
            token_sha256,
            generation,
        })
    }

    fn supersedes(&self, old: &Self) -> bool {
        self.generation > old.generation
            && self.tenant_id == old.tenant_id
            && self.owner_id == old.owner_id
            && self.token_sha256 == old.token_sha256
    }

    fn require_direct_user(&self, user: &UserPrincipal) -> Result<(), Denied> {
        if user.user().get() != self.owner_id
            || user.domain_id() != Some(self.tenant_id)
            || user.generation() == Generation(0)
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum TokenKind {
    Personal,
    Service,
}

impl TokenKind {
    /// Follow the prefix with 32 to 128 ASCII letters, digits, '-' or '_'.
    /// Agent credentials remain Agent-only.
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Personal => "sjpat_",
            Self::Service => "sjsvc_",
        }
    }

    fn digest(self, raw: &str) -> Result<CtOutput<Sha256>, Denied> {
        let body = raw.strip_prefix(self.prefix()).ok_or(Denied)?;
        if !(32..=128).contains(&body.len())
            || !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denied);
        }
        Ok(CtOutput::new(Sha256::digest(raw.as_bytes())))
    }
}

/// Live evidence from the token authority for the supplied binding. Active
/// requires current, enabled membership in that tenant.
#[derive(Clone, Copy)]
pub enum TokenStatus<'a> {
    ActivePersonal(&'a UserPrincipal),
    ActiveService { service_id: i64 },
    Ineligible,
    Revoked,
    Compromised,
    Superseded,
}

/// Fixed for the generation. Times are integer Unix seconds.
pub struct Policy<'a> {
    pub kind: TokenKind,
    pub granted_scopes: &'a [&'a str],
    /// None disables IP restriction. An explicit list must be nonempty.
    pub allowed_cidrs: Option<&'a [&'a str]>,
    pub issued_at: i64,
    pub lifetime_secs: i64,
}

/// Resolve target IDs and required scopes from the route and resource.
/// Only supply a peer resolved through the trusted proxy boundary.
pub struct Request<'a> {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub token: &'a str,
    pub requested_scopes: &'a [&'a str],
    pub peer: Option<IpAddr>,
}

enum State {
    Active { last_seen: i64 },
    Expired,
    Revoked,
}

pub struct ApiTokenScopeGuard<'a> {
    binding: Binding,
    kind: TokenKind,
    granted_scopes: &'a [&'a str],
    networks: Option<Vec<IpNet>>,
    expires_at: i64,
    state: State,
}

impl<'a> ApiTokenScopeGuard<'a> {
    pub fn new(binding: Binding, policy: Policy<'a>) -> Result<Self, Denied> {
        let expires_at = policy
            .issued_at
            .checked_add(policy.lifetime_secs)
            .ok_or(Denied)?;
        if policy.issued_at < 0 || policy.lifetime_secs <= 0 || !valid_scopes(policy.granted_scopes)
        {
            return Err(Denied);
        }
        let networks = policy.allowed_cidrs.map(compile_networks).transpose()?;
        Ok(Self {
            binding,
            kind: policy.kind,
            granted_scopes: policy.granted_scopes,
            networks,
            expires_at,
            state: State::Active {
                last_seen: policy.issued_at,
            },
        })
    }

    /// Observe authoritative retirement even without a credential or clock.
    /// A newer generation of the same token also retires this guard.
    pub fn observe(&mut self, live: &Binding, status: TokenStatus<'_>) {
        if !matches!(self.state, State::Active { .. }) {
            return;
        }
        if live.supersedes(&self.binding)
            || (live == &self.binding
                && matches!(
                    status,
                    TokenStatus::Revoked | TokenStatus::Compromised | TokenStatus::Superseded
                ))
        {
            self.state = State::Revoked;
        }
    }

    /// Success covers only this request. Requested scopes must form a nonempty
    /// subset of the grant, with case-sensitive, exact membership.
    pub fn authorize(
        &mut self,
        live: &Binding,
        status: TokenStatus<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        self.observe(live, status);
        let State::Active { last_seen } = self.state else {
            return Err(Denied);
        };
        // last_seen starts at the nonnegative issue time and never decreases.
        if now < last_seen || live != &self.binding {
            return Err(Denied);
        }
        match (self.kind, status) {
            (TokenKind::Personal, TokenStatus::ActivePersonal(user)) => {
                live.require_direct_user(user)?
            }
            (TokenKind::Service, TokenStatus::ActiveService { service_id })
                if service_id == live.owner_id => {}
            _ => return Err(Denied),
        }
        let requested = request.requested_scopes;
        if request.tenant_id != live.tenant_id
            || request.owner_id != live.owner_id
            || requested.len() > self.granted_scopes.len()
            || !valid_scopes(requested)
            || !requested.iter().all(|s| self.granted_scopes.contains(s))
            || self.kind.digest(request.token)? != live.token_sha256
        {
            return Err(Denied);
        }
        if let Some(networks) = &self.networks {
            let ip = request.peer.ok_or(Denied)?.to_canonical();
            if ip.is_unspecified()
                || ip.is_multicast()
                || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
                || !networks.iter().any(|net| net.contains(&ip))
            {
                return Err(Denied);
            }
        }
        // Only the matching request can advance time. Retirement evidence
        // above is independent of the request and always takes precedence.
        if now >= self.expires_at {
            self.state = State::Expired;
            return Err(Denied);
        }
        self.state = State::Active { last_seen: now };
        Ok(())
    }
}

// Same bounded ASCII vocabulary as scope_token_binding_guard, without globs.
fn valid_scopes(mut scopes: &[&str]) -> bool {
    if !(1..=MAX_SCOPES).contains(&scopes.len()) {
        return false;
    }
    while let Some((scope, rest)) = scopes.split_first() {
        if !(1..=MAX_SCOPE_BYTES).contains(&scope.len())
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-' | b'/'))
            || rest.contains(scope)
        {
            return false;
        }
        scopes = rest;
    }
    true
}

fn compile_networks(cidrs: &[&str]) -> Result<Vec<IpNet>, Denied> {
    if !(1..=MAX_CIDRS).contains(&cidrs.len()) {
        return Err(Denied);
    }
    let mut nets = Vec::new();
    nets.try_reserve_exact(cidrs.len()).map_err(|_| Denied)?;
    for text in cidrs {
        // Longest mixed IPv6 literal plus "/128".
        if text.len() > 49 {
            return Err(Denied);
        }
        let (host, bits) = text.split_once('/').ok_or(Denied)?;
        if bits.len() > 3
            || !bits.bytes().all(|b| b.is_ascii_digit())
            || (bits.len() > 1 && bits.starts_with('0'))
        {
            return Err(Denied);
        }
        let ip = host.parse::<IpAddr>().map_err(|_| Denied)?;
        let canonical = ip.to_canonical();
        let mut width = bits.parse::<u8>().map_err(|_| Denied)?;
        if ip != canonical {
            width = width.checked_sub(96).ok_or(Denied)?;
        }
        let net = IpNet::new(canonical, width).map_err(|_| Denied)?;
        // Reject host bits instead of silently broadening a rule.
        if net.network() != canonical {
            return Err(Denied);
        }
        nets.push(net);
    }
    Ok(nets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::ActorId;
    use TokenStatus::*;

    const SERVICE: TokenStatus<'static> = ActiveService { service_id: 23 };
    const GRANT: &[&str] = &["mail.read", "mail.send", "drive:read"];
    const REQUEST: Request<'static> = Request {
        tenant_id: 7,
        owner_id: 23,
        token: concat!("sjsvc_", "a_b-cdef", "a_b-cdef", "a_b-cdef", "a_b-cdef"),
        requested_scopes: &["mail.read"],
        peer: None,
    };

    fn policy() -> Policy<'static> {
        Policy {
            kind: TokenKind::Service,
            granted_scopes: GRANT,
            allowed_cidrs: None,
            issued_at: 100,
            lifetime_secs: 60,
        }
    }

    fn binding_for(raw: &str) -> Binding {
        Binding::new(7, 23, Sha256::digest(raw.as_bytes()).into(), Generation(4)).unwrap()
    }

    fn binding() -> Binding {
        binding_for(REQUEST.token)
    }

    fn guard() -> ApiTokenScopeGuard<'static> {
        ApiTokenScopeGuard::new(binding(), policy()).unwrap()
    }

    fn user(
        id: i64,
        guest: bool,
        delegated: bool,
        generation: u64,
        domain_id: Option<i64>,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(id).unwrap(),
            guest,
            domain_id,
            Default::default(),
            Default::default(),
            Generation(generation),
            delegated.then(|| ActorId::new(42).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    #[test]
    fn personal_requires_the_direct_owner_and_service_requires_the_bound_service() {
        let raw = format!("sjpat_{}", "p".repeat(32));
        let live = binding_for(&raw);
        let request = Request {
            token: &raw,
            ..REQUEST
        };
        let mut g = ApiTokenScopeGuard::new(
            binding_for(&raw),
            Policy {
                kind: TokenKind::Personal,
                ..policy()
            },
        )
        .unwrap();
        let owner = user(23, false, false, 4, Some(7));
        for other in [
            user(24, false, false, 4, Some(7)),
            user(23, true, false, 4, Some(7)),
            user(23, false, true, 4, Some(7)),
            user(23, false, false, 0, Some(7)),
            user(23, false, false, 4, None),
            user(23, false, false, 4, Some(8)),
            owner.clone().with_agent_grant_id(Some("agent".into())),
        ] {
            assert_eq!(
                g.authorize(&live, ActivePersonal(&other), &request, 110),
                Err(Denied)
            );
        }
        assert_eq!(g.authorize(&live, SERVICE, &request, 110), Err(Denied));
        assert_eq!(
            g.authorize(&live, ActivePersonal(&owner), &request, 100),
            Ok(())
        );

        let mut g = guard();
        for status in [
            ActivePersonal(&owner),
            Ineligible,
            ActiveService { service_id: 24 },
        ] {
            assert_eq!(
                g.authorize(&binding(), status, &REQUEST, i64::MAX),
                Err(Denied)
            );
        }
        assert_eq!(g.authorize(&binding(), SERVICE, &REQUEST, 100), Ok(()));
    }

    #[test]
    fn even_an_exact_digest_cannot_override_prefix_or_syntax() {
        let body = "x".repeat(32);
        for raw in [
            body.clone(),
            format!("sjpat_{body}"),
            format!("sja_{body}"),
            format!("SJSVC_{body}"),
            format!("sjsvc_{}", "x".repeat(31)),
            format!("sjsvc_{}", "x".repeat(129)),
            format!("sjsvc_{body}\n"),
            format!("sjsvc_{body}\u{3164}"),
            format!("sjsvc_{body}="),
        ] {
            let mut g = ApiTokenScopeGuard::new(binding_for(&raw), policy()).unwrap();
            let request = Request {
                token: &raw,
                ..REQUEST
            };
            assert_eq!(
                g.authorize(&binding_for(&raw), SERVICE, &request, 100),
                Err(Denied)
            );
        }
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn invalid_identity_and_unset_fingerprint_are_rejected_at_construction() {
        for (tenant, owner, hash, generation) in [
            (0, 23, [1; 32], 4),
            (7, -1, [1; 32], 4),
            (7, 23, [0; 32], 4),
            (7, 23, [1; 32], 0),
        ] {
            assert!(Binding::new(tenant, owner, hash, Generation(generation)).is_err());
        }
    }

    #[test]
    fn foreign_authority_cannot_admit_or_retire_and_request_cannot_advance_time() {
        let mut g = guard();
        for other in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                owner_id: 24,
                ..binding()
            },
            Binding {
                generation: Generation(3),
                ..binding()
            },
            binding_for("other"),
            Binding {
                generation: Generation(5),
                ..binding_for("other")
            },
        ] {
            for status in [SERVICE, Revoked, Compromised, Superseded] {
                assert_eq!(g.authorize(&other, status, &REQUEST, 110), Err(Denied));
            }
        }
        for request in [
            Request {
                tenant_id: 8,
                ..REQUEST
            },
            Request {
                owner_id: 24,
                ..REQUEST
            },
            Request {
                token: &format!("{}x", REQUEST.token),
                ..REQUEST
            },
        ] {
            assert_eq!(
                g.authorize(&binding(), SERVICE, &request, i64::MAX),
                Err(Denied)
            );
        }
        assert_eq!(g.authorize(&binding(), SERVICE, &REQUEST, 100), Ok(()));
    }

    #[test]
    fn retirement_precedes_clock_request_and_eligibility_and_is_irreversible() {
        let bad = Request {
            tenant_id: 0,
            token: "",
            requested_scopes: &[],
            ..REQUEST
        };
        for (live, status) in [
            (binding(), Revoked),
            (binding(), Compromised),
            (binding(), Superseded),
            (
                Binding {
                    generation: Generation(5),
                    ..binding()
                },
                SERVICE,
            ),
            (
                Binding {
                    generation: Generation(5),
                    ..binding()
                },
                Ineligible,
            ),
        ] {
            for now in [i64::MIN, 99, 100, 160, i64::MAX] {
                let mut g = guard();
                assert_eq!(g.authorize(&live, status, &bad, now), Err(Denied));
                for retry in [-1, 100, 160] {
                    assert_eq!(
                        g.authorize(&binding(), SERVICE, &REQUEST, retry),
                        Err(Denied)
                    );
                    assert!(matches!(g.state, State::Revoked));
                }
            }
        }
        let mut g = guard();
        g.observe(&binding(), Compromised);
        assert_eq!(g.authorize(&binding(), SERVICE, &REQUEST, 100), Err(Denied));
    }

    #[test]
    fn expiry_is_checked_exclusive_and_never_replaced() {
        for (issued_at, lifetime_secs) in [(-1, 5), (0, 0), (0, -1), (i64::MAX, 1)] {
            assert!(ApiTokenScopeGuard::new(
                binding(),
                Policy {
                    issued_at,
                    lifetime_secs,
                    ..policy()
                }
            )
            .is_err());
        }
        let mut g = guard();
        let live = binding();
        for now in [-1, 99] {
            assert_eq!(g.authorize(&live, SERVICE, &REQUEST, now), Err(Denied));
        }
        for now in [100, 159, 159] {
            assert_eq!(g.authorize(&live, SERVICE, &REQUEST, now), Ok(()));
        }
        assert_eq!(g.authorize(&live, SERVICE, &REQUEST, 158), Err(Denied));
        assert_eq!(g.authorize(&live, SERVICE, &REQUEST, 160), Err(Denied));
        g.observe(&live, Revoked);
        assert!(matches!(g.state, State::Expired));
        assert_eq!(g.authorize(&live, SERVICE, &REQUEST, 159), Err(Denied));

        let mut epoch = ApiTokenScopeGuard::new(
            binding(),
            Policy {
                issued_at: 0,
                ..policy()
            },
        )
        .unwrap();
        assert_eq!(epoch.authorize(&live, SERVICE, &REQUEST, -1), Err(Denied));
        assert_eq!(epoch.authorize(&live, SERVICE, &REQUEST, 0), Ok(()));
    }

    #[test]
    fn scopes_are_bounded_distinct_exact_and_strictly_narrower() {
        let mut g = guard();
        let long = "a".repeat(MAX_SCOPE_BYTES + 1);
        let invalid: &[&[&str]] = &[
            &[],
            &[""],
            &["*"],
            &["mail.*"],
            &["a*b"],
            &["mail.read", "mail.read"],
            &["mail.read "],
            &["mail.read\n"],
            &["\u{115f}"],
            &["\u{fe0f}"],
            &[&long],
            &["a"; MAX_SCOPES + 1],
        ];
        for &scopes in invalid {
            assert!(ApiTokenScopeGuard::new(
                binding(),
                Policy {
                    granted_scopes: scopes,
                    ..policy()
                }
            )
            .is_err());
            let request = Request {
                requested_scopes: scopes,
                ..REQUEST
            };
            assert_eq!(
                g.authorize(&binding(), SERVICE, &request, i64::MAX),
                Err(Denied)
            );
        }
        assert_eq!(
            g.authorize(
                &binding(),
                SERVICE,
                &Request {
                    requested_scopes: GRANT,
                    ..REQUEST
                },
                100
            ),
            Ok(())
        );
        let mut single = ApiTokenScopeGuard::new(
            binding(),
            Policy {
                granted_scopes: &["mail.read"],
                ..policy()
            },
        )
        .unwrap();
        assert_eq!(
            single.authorize(
                &binding(),
                SERVICE,
                &Request {
                    requested_scopes: &["mail.read"],
                    ..REQUEST
                },
                100
            ),
            Ok(())
        );
        for scopes in [
            &["mail.Read"][..],
            &["mail"][..],
            &["mail.read", "drive:write"][..],
        ] {
            let request = Request {
                requested_scopes: scopes,
                ..REQUEST
            };
            assert_eq!(g.authorize(&binding(), SERVICE, &request, 110), Err(Denied));
        }
        let request = Request {
            requested_scopes: &["drive:read", "mail.read"],
            ..REQUEST
        };
        assert_eq!(g.authorize(&binding(), SERVICE, &request, 100), Ok(()));
    }

    #[test]
    fn exact_limits_are_usable_without_broadening_the_grant() {
        let raw = format!("sjsvc_{}", "x".repeat(128));
        let names: Vec<_> = (0..MAX_SCOPES)
            .map(|i| format!("{i:0width$}", width = MAX_SCOPE_BYTES))
            .collect();
        let scopes: Vec<_> = names.iter().map(String::as_str).collect();
        let mut g = ApiTokenScopeGuard::new(
            binding_for(&raw),
            Policy {
                granted_scopes: &scopes,
                allowed_cidrs: Some(&["::ffff:192.0.2.1/128"; MAX_CIDRS]),
                issued_at: i64::MAX - 1,
                lifetime_secs: 1,
                ..policy()
            },
        )
        .unwrap();
        let request = Request {
            token: &raw,
            requested_scopes: &scopes[1..],
            peer: Some("192.0.2.1".parse().unwrap()),
            ..REQUEST
        };
        let live = binding_for(&raw);
        assert_eq!(g.authorize(&live, SERVICE, &request, i64::MAX - 1), Ok(()));
        assert_eq!(g.authorize(&live, SERVICE, &request, i64::MAX), Err(Denied));
    }

    #[test]
    fn allowlist_canonicalizes_both_network_and_peer_and_requires_a_match() {
        let mut g = ApiTokenScopeGuard::new(
            binding(),
            Policy {
                allowed_cidrs: Some(&["192.0.2.0/24", "::ffff:198.51.100.8/125", "2001:db8::/48"]),
                ..policy()
            },
        )
        .unwrap();
        assert_eq!(g.authorize(&binding(), SERVICE, &REQUEST, 100), Err(Denied));
        for (ip, allowed) in [
            ("::ffff:192.0.2.1", true),
            ("198.51.100.15", true),
            ("198.51.100.16", false),
            ("::ffff:198.51.100.7", false),
            ("2001:db8::1", true),
            ("2001:db8:1::1", false),
        ] {
            let request = Request {
                peer: Some(ip.parse().unwrap()),
                ..REQUEST
            };
            assert_eq!(
                g.authorize(&binding(), SERVICE, &request, 100).is_ok(),
                allowed
            );
        }
    }

    #[test]
    fn malformed_networks_never_disable_or_broaden_binding() {
        let invalid: &[&[&str]] = &[
            &[],
            &["192.0.2.1"],
            &["192.0.2.1/24"],
            &["192.0.2.0/024"],
            &["::ffff:192.0.2.0/95"],
            &["::/129"],
            &["192.0.2.0/33"],
            &["192.0.2.0/24", "bad/24"],
            &["::/0"; MAX_CIDRS + 1],
        ];
        for &nets in invalid {
            assert!(ApiTokenScopeGuard::new(
                binding(),
                Policy {
                    allowed_cidrs: Some(nets),
                    ..policy()
                }
            )
            .is_err());
        }
    }
}
