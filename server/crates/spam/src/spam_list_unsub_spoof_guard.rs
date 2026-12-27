//! Offline RFC 8058 screening. Serialize one guard per receiving tenant and
//! generation across retries. Restore stops, policy, clock and replay history
//! before reuse. Supply fresh authority, a complete message projection, local
//! DKIM results and complete DNS answers independently of sender claims.
//!
//! Accept one bracketed HTTPS URL on the default port and one One-Click pair.
//! A pass grants no permission to POST. Require user consent, pin a freshly
//! checked address and disable redirects at dispatch. Keep all results internal.
#![forbid(unsafe_code)]

use crate::spam_uribl_redirect_guard::{self as uribl, Chain, Hop, SpamUriblRedirectGuard};
use std::{collections::BTreeSet, net::IpAddr};

pub const IPV4: u8 = 1;
pub const IPV6: u8 = 2;
pub const MAX_REPLAYS: usize = 4096;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_HEADER_BYTES: usize = 998;
const ONE_CLICK: &str = "List-Unsubscribe=One-Click";
type Digest = [u8; 32];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Exact From and d= alignment is unconditional. Optionally pin the
    /// HTTPS destination to that same domain as well.
    pub require_same_host: bool,
    /// Nonempty subset of IPV4 | IPV6, applied to every canonical answer.
    pub allowed_families: u8,
    pub max_uri_bytes: usize,
    pub max_replays: usize,
    pub replay_seconds: i64,
}

impl Policy {
    fn intersect(self, held: Self) -> Result<Self, Denial> {
        let allowed_families = self.allowed_families & held.allowed_families;
        if self.allowed_families & !(IPV4 | IPV6) != 0
            || allowed_families == 0
            || !(1..=uribl::MAX_URI_BYTES).contains(&self.max_uri_bytes)
            || !(1..=MAX_REPLAYS).contains(&self.max_replays)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.replay_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            require_same_host: self.require_same_host || held.require_same_host,
            allowed_families,
            max_uri_bytes: self.max_uri_bytes.min(held.max_uri_bytes),
            max_replays: self.max_replays.min(held.max_replays),
            replay_seconds: self.replay_seconds.max(held.replay_seconds),
        })
    }
}

#[derive(Clone, Copy, Default)]
pub struct Stops {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub aborted: bool,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub stops: Stops,
    pub quarantined: bool,
    pub policy: Option<Policy>,
}

/// Preserve every occurrence, grouping field names case-insensitively after
/// wire validation and unfolding. Project one domain per single-mailbox From.
/// Hash the entire original message before any rewriting.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub message_sha256: Digest,
    pub from_domains: &'a [&'a str],
    pub list_unsubscribe: &'a [&'a str],
    pub list_unsubscribe_post: &'a [&'a str],
    pub resolved_host: &'a str,
    pub addresses: &'a [IpAddr],
}

/// Project exactly one locally verified full-body signature. Use None on
/// failure. Each signed value is the actual field selected by that signature,
/// in the same unfolding as Request. Never merge coverage across signatures.
#[derive(Clone, Copy)]
pub struct Dkim<'a> {
    pub binding: Binding,
    pub message_sha256: Digest,
    pub signing_domain: &'a str,
    pub signed_from_domain: Option<&'a str>,
    pub signed_list_unsubscribe: Option<&'a str>,
    pub signed_list_unsubscribe_post: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidDigest,
    InvalidHeader,
    InvalidDkim,
    UnsafeTarget,
    Replay,
    Capacity,
}

// Security column of admin-identity roles::PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[doc(hidden)]
pub struct Grant<'a> {
    pub admin_scope: Option<i64>,
    pub roles: usize,
    pub unconfined: bool,
    pub global_any: bool,
    pub classes: Option<&'a BTreeSet<String>>,
    pub permissions: &'a BTreeSet<String>,
}

impl Grant<'_> {
    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        // Prevent borrowing tenant or OU reach from a second assignment.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_any
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.contains("users.impersonate")
            || !self.permissions.contains("mail.security")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Construct in the mail-security host with sealed principals, url 2 and
/// sha2 0.10 (digest/mac). The admin and user must share a live session
/// generation independent of the tenant policy epoch.
#[macro_export]
macro_rules! spam_list_unsub_spoof_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_list_unsub_spoof_guard::SpamListUnsubSpoofGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                (user.domain_id() == Some(tenant_id)
                    && user.user().get() > 0
                    && user.generation().0 != 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
                    && admin.actor() == user.user()
                    && admin.generation() == user.generation())
                    .then(|| $crate::spam_list_unsub_spoof_guard::Grant {
                        admin_scope: admin.enforced_domain_scope(),
                        roles: admin.role_group_ids().len(),
                        unconfined: admin.is_unconfined() && admin.ou_reach().is_none(),
                        global_any: !admin.global_permissions().is_empty(),
                        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                        permissions: admin.permissions(),
                    })
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host))
                    if host.eq_ignore_ascii_case(name))
            },
            |tenant| $crate::spam_uribl_redirect_guard!(tenant),
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
        )
    };
}

type DirectUser<U, A> = for<'a> fn(&U, &'a A, i64) -> Option<Grant<'a>>;

pub struct SpamListUnsubSpoofGuard<U, A, D> {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    recent: Vec<(D, i64)>,
    require_direct_user: DirectUser<U, A>,
    is_domain: fn(&str) -> bool,
    validator: SpamUriblRedirectGuard,
    ct_output: fn(Digest) -> D,
}

impl<U, A, D: Eq> SpamListUnsubSpoofGuard<U, A, D> {
    /// Trusted host macro boundary. Never take adapters from a request.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy,
        require_direct_user: DirectUser<U, A>,
        is_domain: fn(&str) -> bool,
        validator: fn(i64) -> Result<SpamUriblRedirectGuard, uribl::Denial>,
        ct_output: fn(Digest) -> D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy.intersect(policy)?,
            last_now: 0,
            recent: Vec::new(),
            require_direct_user,
            is_domain,
            validator: validator(binding.tenant_id).map_err(|_| Denial::InvalidBinding)?,
            ct_output,
        })
    }

    /// Accept trusted stops even when the policy, clock or actor is unavailable.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let s = live.stops;
        self.terminal = [
            (s.legal_hold, Denial::LegalHold),
            (s.immutable, Denial::Immutable),
            (s.locked, Denial::Locked),
            (s.compromised, Denial::Compromised),
            (s.revoked, Denial::Revoked),
            (s.disabled, Denial::Disabled),
            (s.aborted, Denial::Aborted),
        ]
        .into_iter()
        .find_map(|(active, reason)| (active || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// One check per message before fanout. Only passes consume replay slots.
    pub fn evaluate(
        &mut self,
        user: &U,
        admin: &A,
        live: Live,
        request: Request<'_>,
        dkim: Option<Dkim<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || dkim.is_some_and(|d| d.binding != self.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        (self.require_direct_user)(user, admin, tenant)
            .ok_or(Denial::Forbidden)?
            .authorize(tenant)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let candidate = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .intersect(self.held_floor)?;
        if now < 0 || now < self.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(candidate.replay_seconds)
            .ok_or(Denial::InvalidClock)?;
        // A valid tightening survives a bad message. Apply longer windows
        // to existing keys without refreshing their original timestamps.
        self.held_floor = candidate;
        self.last_now = now;
        self.recent.retain(|(_, seen)| *seen > cutoff);

        let message = (self.ct_output)(request.message_sha256);
        if message == (self.ct_output)([0; 32]) {
            return Err(Denial::InvalidDigest);
        }
        let signature = dkim.ok_or(Denial::InvalidDkim)?;
        if message != (self.ct_output)(signature.message_sha256) {
            return Err(Denial::InvalidDkim);
        }
        let url = signed_target(request, signature, candidate, self.is_domain)?;
        let chain = Chain {
            original: Hop {
                url,
                addresses: request.addresses,
            },
            redirects: &[],
        };
        // Reuse the original-authority, decoded-text, normalized-length
        // and public-address checks, including cloud metadata exclusions.
        let limits = uribl::Policy {
            max_uris: 1,
            max_hops: 1,
            max_uri_bytes: candidate.max_uri_bytes,
        };
        let _ = self
            .validator
            .evaluate(tenant, limits, now, &[chain])
            .map_err(|reason| match reason {
                uribl::Denial::Capacity => Denial::Capacity,
                _ => Denial::UnsafeTarget,
            })?;
        if self.recent.iter().any(|(key, _)| key == &message) {
            return Err(Denial::Replay);
        }
        if self.recent.len() >= candidate.max_replays {
            return Err(Denial::Capacity);
        }
        self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.recent.push((message, now));
        Ok(())
    }
}

// Require an ASCII DNS name. Reject literals and URL parser aliases before
// matching signer, From and resolver evidence. The host validates A-labels.
fn domain(name: &str, is_domain: fn(&str) -> bool) -> bool {
    name.len() <= 253
        && name.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_err()
        && name
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && is_domain(name)
}

fn signed_target<'a>(
    request: Request<'a>,
    signature: Dkim<'_>,
    policy: Policy,
    is_domain: fn(&str) -> bool,
) -> Result<&'a str, Denial> {
    let ([from], [list], [post]) = (
        request.from_domains,
        request.list_unsubscribe,
        request.list_unsubscribe_post,
    ) else {
        return Err(Denial::InvalidHeader);
    };
    if !domain(from, is_domain)
        || list.len() > MAX_HEADER_BYTES
        || post.len() > MAX_HEADER_BYTES
        || post.trim_matches(' ') != ONE_CLICK
    {
        return Err(Denial::InvalidHeader);
    }
    let url = list
        .trim_matches(' ')
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .filter(|s| s.len() <= policy.max_uri_bytes && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(Denial::InvalidHeader)?;
    if !signature.signing_domain.eq_ignore_ascii_case(from)
        || !signature
            .signed_from_domain
            .is_some_and(|s| s.eq_ignore_ascii_case(from))
        || signature.signed_list_unsubscribe != Some(list)
        || signature.signed_list_unsubscribe_post != Some(post)
    {
        return Err(Denial::InvalidDkim);
    }

    let (scheme, rest) = url.split_once("://").ok_or(Denial::UnsafeTarget)?;
    let authority = rest.split(['/', '?']).next().ok_or(Denial::UnsafeTarget)?;
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if !scheme.eq_ignore_ascii_case("https")
        || !domain(host, is_domain)
        || !host.eq_ignore_ascii_case(request.resolved_host)
        || (policy.require_same_host && !host.eq_ignore_ascii_case(from))
        || request.addresses.is_empty()
        || request.addresses.len() > uribl::MAX_DNS_ANSWERS
        || request.addresses.iter().any(|ip| {
            let family = match ip.to_canonical() {
                IpAddr::V4(_) => IPV4,
                IpAddr::V6(_) => IPV6,
            };
            policy.allowed_families & family == 0
        })
    {
        return Err(Denial::UnsafeTarget);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surbl_uri_extract_cap_guard::Query;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(2),
    };
    const POLICY: Policy = Policy {
        require_same_host: false,
        allowed_families: IPV4 | IPV6,
        max_uri_bytes: 256,
        max_replays: 2,
        replay_seconds: 10,
    };
    const STRICT: Policy = Policy {
        require_same_host: true,
        allowed_families: IPV4,
        max_uri_bytes: 64,
        max_replays: 1,
        replay_seconds: 20,
    };
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    const LIST: &str = " <HTTPS://News.Example.com:443/unsubscribe?id=abc> ";
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        message_sha256: [1; 32],
        from_domains: &["news.example.com"],
        list_unsubscribe: &[LIST],
        list_unsubscribe_post: &[ONE_CLICK],
        resolved_host: "news.example.com",
        addresses: &[PUBLIC],
    };
    const DKIM: Dkim<'static> = Dkim {
        binding: BINDING,
        message_sha256: [1; 32],
        signing_domain: "NEWS.EXAMPLE.COM",
        signed_from_domain: Some("news.example.com"),
        signed_list_unsubscribe: Some(LIST),
        signed_list_unsubscribe_post: Some(ONE_CLICK),
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            stops: Stops::default(),
            quarantined: false,
            policy: Some(POLICY),
        }
    }

    struct Admin {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            classes: BTreeSet::from(["security".into()]),
            permissions: BTreeSet::from(["mail.security".into()]),
        }
    }

    impl Admin {
        fn grant(&self) -> Grant<'_> {
            Grant {
                admin_scope: Some(7),
                roles: 1,
                unconfined: true,
                global_any: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }
    }

    type Guard = SpamListUnsubSpoofGuard<bool, Admin, Digest>;

    // Stand in for the host's sealed principals, URL parser and CtOutput.
    fn build(binding: Binding, policy: Policy) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            policy,
            |&direct, admin, tenant| (direct && tenant == 7).then(|| admin.grant()),
            |name| name.parse::<IpAddr>().is_err(),
            |tenant| {
                SpamUriblRedirectGuard::with_parser(tenant, |raw, host| {
                    Some((Query::Domain(host.to_ascii_lowercase()), raw.to_owned()))
                })
            },
            |bytes| bytes,
        )
    }

    fn check(g: &mut Guard, policy: Policy, key: u8, now: i64) -> Result<(), Denial> {
        g.evaluate(
            &true,
            &admin(),
            Live {
                policy: Some(policy),
                ..live()
            },
            Request {
                message_sha256: [key; 32],
                ..REQUEST
            },
            Some(Dkim {
                message_sha256: [key; 32],
                ..DKIM
            }),
            now,
        )
    }

    #[test]
    fn binding_precedes_observation_and_all_latched_results() -> Result<(), Denial> {
        for binding in [
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
        ] {
            assert!(matches!(build(binding, POLICY), Err(InvalidBinding)));
        }
        let mut g = build(BINDING, POLICY)?;
        let mut revoked = live();
        revoked.stops.revoked = true;
        revoked.quarantined = true;
        revoked.policy = None;
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(
                g.evaluate(&false, &admin(), revoked, foreign, None, -1),
                Err(InvalidBinding)
            );
            let other = Dkim { binding, ..DKIM };
            assert_eq!(
                g.evaluate(&false, &admin(), revoked, REQUEST, Some(other), -1),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(Live { binding, ..revoked }), Err(InvalidBinding));
        }
        assert_eq!(g.observe(live()), Ok(()));
        assert_eq!(
            g.evaluate(&false, &admin(), revoked, REQUEST, None, -1),
            Err(Revoked)
        );
        let foreign = Binding {
            tenant_id: 8,
            ..BINDING
        };
        assert_eq!(
            g.observe(Live {
                binding: foreign,
                ..live()
            }),
            Err(InvalidBinding)
        );
        assert_eq!(
            g.evaluate(
                &true,
                &admin(),
                live(),
                Request {
                    binding: foreign,
                    ..REQUEST
                },
                None,
                0
            ),
            Err(InvalidBinding)
        );
        assert_eq!(g.observe(live()), Err(Revoked));
        Ok(())
    }

    #[test]
    fn clockless_stops_escalate_and_never_clear() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        let mut s = Stops::default();
        for reason in [
            Aborted,
            Disabled,
            Revoked,
            Compromised,
            Locked,
            Immutable,
            LegalHold,
        ] {
            match reason {
                Aborted => s.aborted = true,
                Disabled => s.disabled = true,
                Revoked => s.revoked = true,
                Compromised => s.compromised = true,
                Locked => s.locked = true,
                Immutable => s.immutable = true,
                LegalHold => s.legal_hold = true,
                _ => unreachable!(),
            }
            assert_eq!(
                g.observe(Live {
                    stops: s,
                    policy: None,
                    ..live()
                }),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_and_inventory() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        let mut bad = admin();
        bad.permissions.insert("users.impersonate".into());
        for quarantined in [false, true] {
            let state = Live {
                policy: None,
                quarantined,
                ..live()
            };
            let malformed = Request {
                from_domains: &[],
                ..REQUEST
            };
            assert_eq!(
                g.evaluate(&false, &admin(), state, malformed, None, -1),
                Err(Forbidden)
            );
            assert_eq!(
                g.evaluate(&true, &bad, state, malformed, None, i64::MAX),
                Err(Forbidden)
            );
            if quarantined {
                assert_eq!(
                    g.evaluate(&true, &admin(), state, malformed, None, -1),
                    Err(Quarantined)
                );
            }
        }
        check(&mut g, POLICY, 1, 0)
    }

    #[test]
    fn one_tenant_role_and_exact_security_permission_subset() {
        let a = admin();
        let extra = BTreeSet::from(["security".into(), "system".into()]);
        for grant in [
            Grant {
                admin_scope: None,
                ..a.grant()
            },
            Grant {
                admin_scope: Some(8),
                ..a.grant()
            },
            Grant {
                roles: 0,
                ..a.grant()
            },
            Grant {
                roles: 2,
                ..a.grant()
            },
            Grant {
                unconfined: false,
                ..a.grant()
            },
            Grant {
                global_any: true,
                ..a.grant()
            },
            Grant {
                classes: None,
                ..a.grant()
            },
            Grant {
                classes: Some(&extra),
                ..a.grant()
            },
        ] {
            assert_eq!(grant.authorize(7), Err(Forbidden));
        }
        for wrong in [
            "users.impersonate",
            "system.config",
            "mail.security.more",
            "*",
        ] {
            let mut invalid = admin();
            invalid.permissions.insert(wrong.into());
            assert_eq!(invalid.grant().authorize(7), Err(Forbidden));
        }
        let (_, table) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = table.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        let mut all = Admin {
            permissions: security.into_iter().map(String::from).collect(),
            ..admin()
        };
        assert_eq!(all.grant().authorize(7), Ok(()));
        all.permissions.remove("mail.security");
        assert_eq!(all.grant().authorize(7), Err(Forbidden));
    }

    #[test]
    fn stale_policy_cannot_undo_any_tightening_even_after_denial() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        check(&mut g, POLICY, 1, 0)?;
        assert_eq!(check(&mut g, STRICT, 0, 1), Err(InvalidDigest));
        assert_eq!(check(&mut g, POLICY, 1, 10), Err(Replay));
        assert_eq!(check(&mut g, POLICY, 2, 11), Err(Capacity));
        assert!(g.held_floor == STRICT);
        let external = "<https://other.example.com/unsubscribe>";
        let req = Request {
            list_unsubscribe: &[external],
            resolved_host: "other.example.com",
            ..REQUEST
        };
        let sig = Dkim {
            signed_list_unsubscribe: Some(external),
            ..DKIM
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), req, Some(sig), 20),
            Err(UnsafeTarget)
        );
        let ipv6 = Request {
            addresses: &[V6],
            ..REQUEST
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), ipv6, Some(DKIM), 20),
            Err(UnsafeTarget)
        );
        let long = format!("<https://news.example.com/{}>", "a".repeat(64));
        let req = Request {
            list_unsubscribe: &[&long],
            ..REQUEST
        };
        let sig = Dkim {
            signed_list_unsubscribe: Some(&long),
            ..DKIM
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), req, Some(sig), 20),
            Err(InvalidHeader)
        );
        check(&mut g, POLICY, 2, 20)
    }

    #[test]
    fn disjoint_invalid_or_bad_clock_updates_are_atomic() -> Result<(), Denial> {
        let v4 = Policy {
            allowed_families: IPV4,
            ..POLICY
        };
        let mut g = build(BINDING, v4)?;
        check(&mut g, POLICY, 1, 3)?;
        for invalid in [
            Policy {
                allowed_families: IPV6,
                ..STRICT
            },
            Policy {
                allowed_families: 0,
                ..STRICT
            },
            Policy {
                allowed_families: 5,
                ..STRICT
            },
            Policy {
                max_replays: 0,
                ..STRICT
            },
            Policy {
                max_uri_bytes: usize::MAX,
                ..STRICT
            },
            Policy {
                replay_seconds: i64::MAX,
                ..STRICT
            },
        ] {
            assert_eq!(check(&mut g, invalid, 2, 100), Err(InvalidPolicy));
        }
        for now in [-1, 2, i64::MAX] {
            assert_eq!(check(&mut g, STRICT, 2, now), Err(InvalidClock));
        }
        assert!(g.held_floor == v4);
        assert_eq!(g.last_now, 3);
        assert_eq!(check(&mut g, POLICY, 1, 3), Err(Replay));
        check(&mut g, POLICY, 2, 3)
    }

    #[test]
    fn expiry_is_per_key_and_retries_never_extend_a_slot() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        check(&mut g, POLICY, 1, 0)?;
        check(&mut g, POLICY, 2, 3)?;
        assert_eq!(check(&mut g, POLICY, 1, 9), Err(Replay));
        assert_eq!(check(&mut g, POLICY, 3, 9), Err(Capacity));
        check(&mut g, POLICY, 3, 10)?;
        assert_eq!(check(&mut g, POLICY, 2, 10), Err(Replay));
        check(&mut g, POLICY, 2, 13)
    }

    #[test]
    fn one_verified_signature_must_bind_the_message_from_and_both_fields() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        for sig in [
            None,
            Some(Dkim {
                signed_from_domain: None,
                ..DKIM
            }),
            Some(Dkim {
                signed_from_domain: Some("example.com"),
                ..DKIM
            }),
            Some(Dkim {
                signing_domain: "news.example.com.evil",
                ..DKIM
            }),
            Some(Dkim {
                signing_domain: "example.com",
                ..DKIM
            }),
            Some(Dkim {
                signed_list_unsubscribe: None,
                ..DKIM
            }),
            Some(Dkim {
                signed_list_unsubscribe_post: None,
                ..DKIM
            }),
            Some(Dkim {
                signed_list_unsubscribe: Some("<https://other.example.com>"),
                ..DKIM
            }),
            Some(Dkim {
                signed_list_unsubscribe_post: Some(""),
                ..DKIM
            }),
            Some(Dkim {
                message_sha256: [0; 32],
                ..DKIM
            }),
            Some(Dkim {
                message_sha256: [2; 32],
                ..DKIM
            }),
        ] {
            let result = g.evaluate(&true, &admin(), live(), REQUEST, sig, 0);
            assert_eq!(format!("{result:?}"), "Err(InvalidDkim)");
        }
        assert_eq!(check(&mut g, POLICY, 0, 0), Err(InvalidDigest));
        assert_eq!(format!("{:?}", check(&mut g, STRICT, 1, 0)), "Ok(())");
        Ok(())
    }

    #[test]
    fn reject_missing_duplicate_and_ambiguous_fields() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        for req in [
            Request {
                from_domains: &[],
                ..REQUEST
            },
            Request {
                from_domains: &["news.example.com", "news.example.com"],
                ..REQUEST
            },
            Request {
                list_unsubscribe: &[],
                ..REQUEST
            },
            Request {
                list_unsubscribe: &[LIST, LIST],
                ..REQUEST
            },
            Request {
                list_unsubscribe_post: &[],
                ..REQUEST
            },
            Request {
                list_unsubscribe_post: &[ONE_CLICK, ONE_CLICK],
                ..REQUEST
            },
            Request {
                list_unsubscribe_post: &["List-Unsubscribe=One-Click; a=b"],
                ..REQUEST
            },
            Request {
                list_unsubscribe_post: &["List-Unsubscribe=one-click"],
                ..REQUEST
            },
            Request {
                list_unsubscribe: &["https://news.example.com"],
                ..REQUEST
            },
        ] {
            assert_eq!(
                g.evaluate(&true, &admin(), live(), req, Some(DKIM), 0),
                Err(InvalidHeader)
            );
        }
        assert!(g.recent.is_empty());
        Ok(())
    }

    fn target(g: &mut Guard, list: &str, host: &str) -> Result<(), Denial> {
        let req = Request {
            list_unsubscribe: &[list],
            resolved_host: host,
            ..REQUEST
        };
        let sig = Dkim {
            signed_list_unsubscribe: Some(list),
            ..DKIM
        };
        g.evaluate(&true, &admin(), live(), req, Some(sig), 0)
    }

    #[test]
    fn reject_controls_invisible_text_and_encoded_variants() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{202e}',
            '\u{200d}',
            '\u{2066}',
            '\u{3000}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let list = format!("<https://news.example.com/{c}>");
            assert_eq!(
                target(&mut g, &list, REQUEST.resolved_host),
                Err(InvalidHeader)
            );
            let post = format!("{ONE_CLICK}{c}");
            let req = Request {
                list_unsubscribe_post: &[&post],
                ..REQUEST
            };
            assert_eq!(
                g.evaluate(&true, &admin(), live(), req, Some(DKIM), 0),
                Err(InvalidHeader)
            );
            let encoded = c
                .to_string()
                .bytes()
                .map(|b| format!("%{b:02X}"))
                .collect::<String>();
            let list = format!("<https://news.example.com/{encoded}>");
            assert_eq!(
                target(&mut g, &list, REQUEST.resolved_host),
                Err(UnsafeTarget)
            );
        }
        Ok(())
    }

    #[test]
    fn https_only_without_credentials_fragments_aliases_or_secondary_targets() -> Result<(), Denial>
    {
        let mut g = build(BINDING, POLICY)?;
        for list in [
            "<http://news.example.com/>",
            "<mailto:a@news.example.com>",
            "<https://news.example.com/>, <mailto:a@news.example.com>",
            "<https://news.example.com/>,<https://news.example.com/>",
            "<https://@news.example.com/>",
            "<https://news.example.com:8443/>",
            "<https://news.example.com/#fragment>",
            "<https://news.example.com/%250C>",
            "<https://news.example.com\\@other.example.com/>",
        ] {
            assert!(target(&mut g, list, REQUEST.resolved_host).is_err());
        }
        for host in [
            "localhost",
            "metadata.google.internal",
            "127.1",
            "0x7f000001",
            "2130706433",
            "169.254.169.254",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "news%2eexample.com",
        ] {
            assert_eq!(
                target(&mut g, &format!("<https://{host}/>"), host),
                Err(UnsafeTarget)
            );
        }
        assert_eq!(target(&mut g, LIST, "other.example.com"), Err(UnsafeTarget));
        target(
            &mut g,
            "<https://other.example.com/u?t=abc%2Fdef>",
            "other.example.com",
        )
    }

    #[test]
    fn every_dns_answer_must_be_public_after_canonicalization() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
        ] {
            let answers = [PUBLIC, bad.parse().unwrap()];
            let req = Request {
                addresses: &answers,
                ..REQUEST
            };
            assert_eq!(
                g.evaluate(&true, &admin(), live(), req, Some(DKIM), 0),
                Err(UnsafeTarget)
            );
        }
        for addresses in [&[][..], &[PUBLIC; uribl::MAX_DNS_ANSWERS + 1][..]] {
            let req = Request {
                addresses,
                ..REQUEST
            };
            assert_eq!(
                g.evaluate(&true, &admin(), live(), req, Some(DKIM), 0),
                Err(UnsafeTarget)
            );
        }
        let req = Request {
            addresses: &[PUBLIC, V6],
            ..REQUEST
        };
        g.evaluate(&true, &admin(), live(), req, Some(DKIM), 0)
    }
}
