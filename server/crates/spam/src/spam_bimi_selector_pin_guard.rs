//! Offline BIMI pin checks. Serialize one guard per receiving tenant and
//! configuration generation. Supply fresh authority, local DMARC results and
//! a single verified BIMI record for the authenticated selector. Restore the
//! clock, stops, policy and unexpired pins before resuming a generation.
//!
//! The host owns DNS, transport and SVG/VMC verification. Pin a public socket,
//! disable redirects and re-resolution, and validate the VMC against both the
//! author domain and exact logo bytes. A hit never waives these prerequisites.
//! Keep denials internal. Only digests and timing survive a successful check.
#![forbid(unsafe_code)]

#[doc(hidden)]
pub use crate::spam_spf_helo_align_guard::Access;
pub use crate::spam_spf_helo_align_guard::{Binding, Generation, Status};
use crate::spam_uribl_redirect_guard::{self as uribl, Chain, Hop, SpamUriblRedirectGuard};
use std::net::IpAddr;

pub const IPV4: u8 = 1;
pub const IPV6: u8 = 2;
pub const MAX_CACHE_ENTRIES: usize = 1024;
pub const MAX_TTL_SECONDS: i64 = 86_400;
pub const MAX_URL_BYTES: usize = 2048;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
type Digest = [u8; 32];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub default_only: bool,
    /// Nonempty subset of IPV4 | IPV6, enforced on every DNS answer.
    pub allowed_families: u8,
    pub max_url_bytes: usize,
    pub max_cache_entries: usize,
    pub max_ttl_seconds: i64,
}

impl Policy {
    fn intersect(self, held: Self) -> Result<Self, Denial> {
        let allowed_families = self.allowed_families & held.allowed_families;
        if allowed_families == 0
            || self.allowed_families & !(IPV4 | IPV6) != 0
            || !(1..=MAX_URL_BYTES).contains(&self.max_url_bytes)
            || !(1..=MAX_CACHE_ENTRIES).contains(&self.max_cache_entries)
            || !(1..=MAX_TTL_SECONDS).contains(&self.max_ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            default_only: self.default_only || held.default_only,
            allowed_families,
            max_url_bytes: self.max_url_bytes.min(held.max_url_bytes),
            max_cache_entries: self.max_cache_entries.min(held.max_cache_entries),
            max_ttl_seconds: self.max_ttl_seconds.min(held.max_ttl_seconds),
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Effective enforcement for the single aligned RFC 5322 From domain.
/// Map missing, ambiguous or unsuccessful local verification to Unconfirmed.
#[derive(Clone, Copy)]
pub enum Dmarc<'a> {
    Unconfirmed,
    Pass {
        from_domain: &'a str,
        policy: &'a str,
        pct: u8,
    },
}

#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub url: &'a str,
    /// Complete fresh A/AAAA answers for this exact absolute DNS name.
    pub resolved_host: &'a str,
    pub addresses: &'a [IpAddr],
    /// Host-computed digest of the verified body.
    pub sha256: Digest,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub dmarc: Dmarc<'a>,
    /// Use "default" only for an absent selector, never a malformed one.
    pub selector: &'a str,
    /// Original query name without a trailing root dot. No fallback.
    pub dns_owner: &'a str,
    pub svg: Target<'a>,
    pub vmc: Target<'a>,
    /// Trusted observation time and shortest DNS, HTTP and VMC lifetime.
    pub observed_at: i64,
    pub ttl_seconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cache {
    Inserted,
    Hit,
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
    DmarcRequired,
    InvalidSelector,
    InvalidOwner,
    UnsafeTarget,
    InvalidDigest,
    InvalidLifetime,
    PinConflict,
    Capacity,
}

// Exact security column of admin-identity's PERM_CLASSES, including shared reads.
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

fn require_direct_user(access: &Access<'_>) -> bool {
    // The actor's session epoch is independent of the resource generation.
    access.direct && access.user.0 > 0 && access.user.1 != 0 && access.user == access.admin
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    if !require_direct_user(&access)
        || access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || access.permissions.contains("users.impersonate")
        || !access.permissions.contains("mail.security")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Construct in the mail-security host with sealed principals, url 2 and
/// sha2 0.10 with digest/mac. Only a single unrestricted tenant role qualifies.
#[macro_export]
macro_rules! spam_bimi_selector_pin_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_bimi_selector_pin_guard::BimiSelectorPinGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::spam_bimi_selector_pin_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined() && admin.ou_reach().is_none(),
                    global_any: !admin.global_permissions().is_empty(),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host))
                    if host.eq_ignore_ascii_case(name))
            },
            |tenant| $crate::spam_uribl_redirect_guard!(tenant),
            |parts| {
                use ::sha2::{Digest, Sha256};
                let mut hash = Sha256::new();
                for part in parts {
                    hash.update(part);
                }
                hash.finalize().into()
            },
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
        )
    };
}

struct Entry<D> {
    owner: D,
    pin: D,
    observed_at: i64,
    expires_at: i64,
    conflict: bool,
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

pub struct BimiSelectorPinGuard<U, A, D> {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    entries: Vec<Entry<D>>,
    access: Project<U, A>,
    is_domain: fn(&str) -> bool,
    validator: SpamUriblRedirectGuard,
    sha256: fn(&[&[u8]]) -> Digest,
    ct_output: fn(Digest) -> D,
}

impl<U, A, D: Eq> BimiSelectorPinGuard<U, A, D> {
    /// Trusted host macro boundary. Never accept adapters from a request.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy,
        access: Project<U, A>,
        is_domain: fn(&str) -> bool,
        validator: fn(i64) -> Result<SpamUriblRedirectGuard, uribl::Denial>,
        sha256: fn(&[&[u8]]) -> Digest,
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
            entries: Vec::new(),
            access,
            is_domain,
            validator: validator(binding.tenant_id).map_err(|_| Denial::InvalidBinding)?,
            sha256,
            ct_output,
        })
    }

    /// Observe terminal evidence even when policy, actor or clock is unusable.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let s = live.status;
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

    /// Recheck every prerequisite on hits. A conflicting verified pair
    /// seals just this DNS owner until the original deadline, even on retry.
    pub fn check(
        &mut self,
        user: &U,
        admin: &A,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Cache, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        authorize((self.access)(user, admin, tenant), tenant)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.intersect(self.held_floor)?;
        if now < 0
            || now < self.last_now
            || now
                .checked_add(policy.max_ttl_seconds)
                .is_none_or(|end| end > MAX_UNIX_SECONDS)
        {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(policy.max_ttl_seconds)
            .ok_or(Denial::InvalidClock)?;
        // Commit valid tightening even on a bad message. Shorter TTLs apply
        // retroactively, measured from each original observation.
        self.held_floor = policy;
        self.last_now = now;
        self.entries
            .retain(|e| e.expires_at > now && e.observed_at > cutoff);
        // A lower cap must not evict a live conflict or allow excess hits.
        if self.entries.len() > policy.max_cache_entries {
            return Err(Denial::Capacity);
        }

        let owner = canonical_owner(request, policy.default_only, self.is_domain)?;
        if !(1..=MAX_TTL_SECONDS).contains(&request.ttl_seconds) {
            return Err(Denial::InvalidLifetime);
        }
        let expires_at = request
            .observed_at
            .checked_add(request.ttl_seconds.min(policy.max_ttl_seconds))
            .filter(|&end| (0..=now).contains(&request.observed_at) && end > now)
            .ok_or(Denial::InvalidLifetime)?;
        let chains = [
            target(request.svg, policy, self.is_domain)?,
            target(request.vmc, policy, self.is_domain)?,
        ];
        // The shared validator checks original authority vs full URL, all
        // resolved addresses, mapped IPs, transition and cloud metadata ranges.
        let limits = uribl::Policy {
            max_uris: 2,
            max_hops: 1,
            max_uri_bytes: policy.max_url_bytes,
        };
        let _ = self
            .validator
            .evaluate(tenant, limits, now, &chains)
            .map_err(|e| match e {
                uribl::Denial::Capacity => Denial::Capacity,
                _ => Denial::UnsafeTarget,
            })?;

        let ct = self.ct_output;
        let zero = ct([0; 32]);
        if (ct(request.svg.sha256) == zero) | (ct(request.vmc.sha256) == zero) {
            return Err(Denial::InvalidDigest);
        }
        let owner = ct((self.sha256)(&[owner.as_bytes()]));
        // URLs cannot contain NUL and both body digests are fixed width.
        let pin = ct((self.sha256)(&[
            request.svg.url.as_bytes(),
            b"\0",
            request.vmc.url.as_bytes(),
            &request.svg.sha256,
            &request.vmc.sha256,
        ]));
        if (owner == zero) | (pin == zero) {
            return Err(Denial::InvalidDigest);
        }
        if let Some(entry) = self.entries.iter_mut().find(|e| e.owner == owner) {
            entry.conflict |= entry.pin != pin;
            if entry.conflict {
                return Err(Denial::PinConflict);
            }
            entry.expires_at = entry.expires_at.min(expires_at);
            return Ok(Cache::Hit);
        }
        if self.entries.len() >= policy.max_cache_entries {
            return Err(Denial::Capacity);
        }
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.entries.push(Entry {
            owner,
            pin,
            observed_at: request.observed_at,
            expires_at,
            conflict: false,
        });
        Ok(Cache::Inserted)
    }
}

fn label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn domain(name: &str, is_domain: fn(&str) -> bool) -> bool {
    name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        && name.split('.').all(label)
        && is_domain(name)
}

fn canonical_owner(
    request: Request<'_>,
    default_only: bool,
    is_domain: fn(&str) -> bool,
) -> Result<String, Denial> {
    let Dmarc::Pass {
        from_domain,
        policy,
        pct: 100,
    } = request.dmarc
    else {
        return Err(Denial::DmarcRequired);
    };
    if !(policy.eq_ignore_ascii_case("reject") || policy.eq_ignore_ascii_case("quarantine"))
        || !domain(from_domain, is_domain)
    {
        return Err(Denial::DmarcRequired);
    }
    let selector = request.selector;
    if !label(selector) || (default_only && !selector.eq_ignore_ascii_case("default")) {
        return Err(Denial::InvalidSelector);
    }
    let len = selector
        .len()
        .checked_add("._bimi.".len())
        .and_then(|n| n.checked_add(from_domain.len()))
        .filter(|&n| n <= 253 && n == request.dns_owner.len())
        .ok_or(Denial::InvalidOwner)?;
    let mut owner = String::new();
    owner.try_reserve(len).map_err(|_| Denial::Capacity)?;
    owner.push_str(selector);
    owner.push_str("._bimi.");
    owner.push_str(from_domain);
    owner.make_ascii_lowercase();
    if !owner.eq_ignore_ascii_case(request.dns_owner) {
        return Err(Denial::InvalidOwner);
    }
    Ok(owner)
}

// Follow mail-security's narrow BIMI profile. No literals, credentials,
// escapes, dot segments, queries, fragments or non-default ports.
fn target<'a>(
    t: Target<'a>,
    policy: Policy,
    is_domain: fn(&str) -> bool,
) -> Result<Chain<'a>, Denial> {
    if t.url.len() > policy.max_url_bytes
        || !(1..=uribl::MAX_DNS_ANSWERS).contains(&t.addresses.len())
        || t.addresses.iter().any(|ip| {
            let family = match ip.to_canonical() {
                IpAddr::V4(_) => IPV4,
                IpAddr::V6(_) => IPV6,
            };
            policy.allowed_families & family == 0
        })
    {
        return Err(Denial::UnsafeTarget);
    }
    let (scheme, rest) = t.url.split_once("://").ok_or(Denial::UnsafeTarget)?;
    let (authority, path) = rest.split_once('/').ok_or(Denial::UnsafeTarget)?;
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if !scheme.eq_ignore_ascii_case("https")
        || !domain(host, is_domain)
        || !host.eq_ignore_ascii_case(t.resolved_host)
        || host
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("alt"))
        || host
            .split('.')
            .any(|s| s.eq_ignore_ascii_case("metadata") || s.eq_ignore_ascii_case("instance-data"))
        || !path.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
    {
        return Err(Denial::UnsafeTarget);
    }
    Ok(Chain {
        original: Hop {
            url: t.url,
            addresses: t.addresses,
        },
        redirects: &[],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surbl_uri_extract_cap_guard::Query;
    use std::{
        collections::BTreeSet,
        hash::{DefaultHasher, Hash, Hasher},
        net::{Ipv4Addr, Ipv6Addr},
    };
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(2),
    };
    const POLICY: Policy = Policy {
        default_only: false,
        allowed_families: IPV4 | IPV6,
        max_url_bytes: 256,
        max_cache_entries: 2,
        max_ttl_seconds: 60,
    };
    const STRICT: Policy = Policy {
        default_only: true,
        allowed_families: IPV4,
        max_url_bytes: 48,
        max_cache_entries: 1,
        max_ttl_seconds: 10,
    };
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        dmarc: Dmarc::Pass {
            from_domain: "Example.org",
            policy: "reject",
            pct: 100,
        },
        selector: "default",
        dns_owner: "default._bimi.example.org",
        svg: Target {
            url: "https://img.example.org/logo.svg",
            resolved_host: "img.example.org",
            addresses: &[PUBLIC],
            sha256: [1; 32],
        },
        vmc: Target {
            url: "HTTPS://ca.example.org:443/mark.pem",
            resolved_host: "CA.EXAMPLE.ORG",
            addresses: &[PUBLIC],
            sha256: [2; 32],
        },
        observed_at: 0,
        ttl_seconds: 30,
    };
    const OTHER: Request<'static> = Request {
        selector: "B-2",
        dns_owner: "b-2._BIMI.EXAMPLE.org",
        ..REQUEST
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            status: Status::default(),
            policy: POLICY,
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

    fn access<'a>(direct: &bool, admin: &'a Admin, tenant: i64) -> Access<'a> {
        Access {
            user: (11, 9),
            admin: (11, 9),
            direct: *direct && tenant == BINDING.tenant_id,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&admin.classes),
            permissions: &admin.permissions,
        }
    }

    type Guard = BimiSelectorPinGuard<bool, Admin, Digest>;

    // Substitute deterministic keys and a minimal DNS parser for host adapters.
    fn build(binding: Binding, policy: Policy) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            policy,
            access,
            |name| name.parse::<IpAddr>().is_err(),
            |tenant| {
                SpamUriblRedirectGuard::with_parser(tenant, |url, host| {
                    Some((Query::Domain(host.to_ascii_lowercase()), url.to_owned()))
                })
            },
            |parts| {
                let mut hash = DefaultHasher::new();
                parts.hash(&mut hash);
                let mut digest = [0; 32];
                digest[..8].copy_from_slice(&hash.finish().to_be_bytes());
                digest
            },
            |bytes| bytes,
        )
    }

    fn check(g: &mut Guard, request: Request<'_>, now: i64) -> Result<Cache, Denial> {
        g.check(&true, &admin(), live(), request, now)
    }

    #[test]
    fn foreign_bindings_cannot_read_or_set_stops() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(build(binding, POLICY), Err(InvalidBinding)));
        }
        let mut g = build(BINDING, POLICY)?;
        let mut stopped = live();
        stopped.status.revoked = true;
        stopped.status.quarantined = true;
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
                g.check(&true, &admin(), stopped, foreign, 0),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(Live { binding, ..stopped }), Err(InvalidBinding));
        }
        assert_eq!(g.observe(live()), Ok(()));
        assert_eq!(
            g.check(&false, &admin(), stopped, REQUEST, -1),
            Err(Revoked)
        );
        let binding = Binding {
            tenant_id: 8,
            ..BINDING
        };
        assert_eq!(
            check(&mut g, Request { binding, ..REQUEST }, 0),
            Err(InvalidBinding)
        );
        assert_eq!(g.observe(Live { binding, ..stopped }), Err(InvalidBinding));
        Ok(())
    }

    #[test]
    fn clockless_priority_is_monotone() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        for (status, reason) in [
            (
                Status {
                    aborted: true,
                    ..Status::default()
                },
                Aborted,
            ),
            (
                Status {
                    disabled: true,
                    ..Status::default()
                },
                Disabled,
            ),
            (
                Status {
                    revoked: true,
                    aborted: true,
                    ..Status::default()
                },
                Revoked,
            ),
            (
                Status {
                    compromised: true,
                    ..Status::default()
                },
                Compromised,
            ),
            (
                Status {
                    locked: true,
                    ..Status::default()
                },
                Locked,
            ),
            (
                Status {
                    immutable: true,
                    ..Status::default()
                },
                Immutable,
            ),
            (
                Status {
                    legal_hold: true,
                    ..Status::default()
                },
                LegalHold,
            ),
        ] {
            let mut evidence = Live { status, ..live() };
            evidence.policy.max_cache_entries = 0;
            assert_eq!(g.observe(evidence), Err(reason));
            assert_eq!(g.observe(live()), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_message() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        let mut evidence = live();
        evidence.policy.allowed_families = 0;
        let bad = Request {
            selector: "",
            ..REQUEST
        };
        for quarantined in [false, true] {
            evidence.status.quarantined = quarantined;
            assert_eq!(
                g.check(&false, &admin(), evidence, bad, i64::MAX),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.check(&true, &admin(), evidence, bad, -1),
            Err(Quarantined)
        );
        assert_eq!(check(&mut g, REQUEST, 0), Ok(Cache::Inserted));
        Ok(())
    }

    #[test]
    fn only_direct_tenant_security_role_with_matching_session() {
        let a = admin();
        let valid = || access(&true, &a, 7);
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        for invalid in [
            Access {
                user: (0, 9),
                admin: (0, 9),
                ..valid()
            },
            Access {
                user: (11, 0),
                admin: (11, 0),
                ..valid()
            },
            Access {
                admin: (11, 2),
                ..valid()
            },
            Access {
                admin: (12, 9),
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(8),
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                global_any: true,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
        ] {
            assert_eq!(authorize(invalid, 7), Err(Forbidden));
        }
        for permission in ["users.impersonate", "mail.security.extra", "domains.read"] {
            let permissions = BTreeSet::from(["mail.security".into(), permission.into()]);
            assert_eq!(
                authorize(
                    Access {
                        permissions: &permissions,
                        ..valid()
                    },
                    7
                ),
                Err(Forbidden)
            );
        }
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let mut all: BTreeSet<String> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            all,
            SECURITY_PERMISSIONS
                .iter()
                .copied()
                .map(String::from)
                .collect()
        );
        assert_eq!(
            authorize(
                Access {
                    permissions: &all,
                    ..valid()
                },
                7
            ),
            Ok(())
        );
        all.remove("mail.security");
        assert_eq!(
            authorize(
                Access {
                    permissions: &all,
                    ..valid()
                },
                7
            ),
            Err(Forbidden)
        );
    }

    #[test]
    fn one_ldh_label_and_exact_owner_only() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        for selector in [
            "",
            ".",
            "-a",
            "a-",
            "a.b",
            "a_b",
            "*",
            "a ",
            "a\0",
            &"a".repeat(64),
        ] {
            assert_eq!(
                check(
                    &mut g,
                    Request {
                        selector,
                        ..REQUEST
                    },
                    0
                ),
                Err(InvalidSelector)
            );
        }
        for dns_owner in [
            "b._bimi.example.org",
            "default._bimi.example.com",
            "default.example.org",
        ] {
            assert_eq!(
                check(
                    &mut g,
                    Request {
                        dns_owner,
                        ..REQUEST
                    },
                    0
                ),
                Err(InvalidOwner)
            );
        }
        let selector = "z".repeat(63);
        let label = "a".repeat(63);
        let from = format!("{label}.{label}.{}.org", "b".repeat(51));
        for extra in ["", "a"] {
            let from_domain = format!("{from}{extra}");
            let owner = format!("{selector}._bimi.{from_domain}");
            let request = Request {
                selector: &selector,
                dns_owner: &owner,
                dmarc: Dmarc::Pass {
                    from_domain: &from_domain,
                    policy: "reject",
                    pct: 100,
                },
                ..REQUEST
            };
            let expected = if extra.is_empty() {
                Ok(Cache::Inserted)
            } else {
                Err(InvalidOwner)
            };
            assert_eq!(check(&mut g, request, 0), expected);
        }
        Ok(())
    }

    #[test]
    fn dmarc_is_mandatory_even_on_hits() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        assert_eq!(check(&mut g, REQUEST, 0), Ok(Cache::Inserted));
        let unconfirmed = Request {
            dmarc: Dmarc::Unconfirmed,
            ..REQUEST
        };
        assert_eq!(check(&mut g, unconfirmed, 1), Err(DmarcRequired));
        for (policy, pct) in [
            ("none", 100),
            ("quarantine", 99),
            ("reject", 0),
            ("reject", 101),
            ("reject ", 100),
            ("", 100),
            ("p=reject", 100),
        ] {
            let dmarc = Dmarc::Pass {
                from_domain: "example.org",
                policy,
                pct,
            };
            assert_eq!(
                check(&mut g, Request { dmarc, ..REQUEST }, 1),
                Err(DmarcRequired)
            );
        }
        let dmarc = Dmarc::Pass {
            from_domain: "example.org",
            policy: "Quarantine",
            pct: 100,
        };
        assert_eq!(
            check(&mut g, Request { dmarc, ..OTHER }, 1),
            Ok(Cache::Inserted)
        );
        Ok(())
    }

    #[test]
    fn both_targets_require_safe_https_and_verified_bodies_on_hits() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        assert_eq!(check(&mut g, REQUEST, 0), Ok(Cache::Inserted));
        for url in [
            "http://img.example.org/logo.svg",
            "https://@img.example.org/logo.svg",
            "https://img.example.org:444/a",
            "https://img.example.org/../a",
            "https://img.example.org/%0C",
            "https://img.example.org/a?x",
            "https://img.example.org/a#x",
            "https://img.example.org\\evil/a",
            "https://metadata.example.org/a",
            "https://localhost/a",
            "https://169.254.169.254/a",
            "https://0x7f000001/a",
            "https://[::ffff:127.0.0.1]/a",
        ] {
            let resolved_host = url.split('/').nth(2).unwrap();
            let bad = Target {
                url,
                resolved_host,
                ..REQUEST.svg
            };
            for request in [
                Request {
                    svg: bad,
                    ..REQUEST
                },
                Request {
                    vmc: bad,
                    ..REQUEST
                },
            ] {
                assert_eq!(check(&mut g, request, 1), Err(UnsafeTarget));
            }
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "100.100.100.200",
            "169.254.169.254",
            "168.63.129.16",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "fe80::1",
            "2001:db8::1",
            "64:ff9b::7f00:1",
        ] {
            let addresses = [PUBLIC, ip.parse().unwrap()];
            let vmc = Target {
                addresses: &addresses,
                ..REQUEST.vmc
            };
            assert_eq!(
                check(&mut g, Request { vmc, ..REQUEST }, 1),
                Err(UnsafeTarget)
            );
        }
        for svg in [
            Target {
                addresses: &[],
                ..REQUEST.svg
            },
            Target {
                addresses: &[PUBLIC; uribl::MAX_DNS_ANSWERS + 1],
                ..REQUEST.svg
            },
            Target {
                resolved_host: "other.example.org",
                ..REQUEST.svg
            },
        ] {
            assert_eq!(
                check(&mut g, Request { svg, ..REQUEST }, 1),
                Err(UnsafeTarget)
            );
        }
        let zero = Target {
            sha256: [0; 32],
            ..REQUEST.svg
        };
        for request in [
            Request {
                svg: zero,
                ..REQUEST
            },
            Request {
                vmc: zero,
                ..REQUEST
            },
        ] {
            assert_eq!(check(&mut g, request, 1), Err(InvalidDigest));
        }
        assert_eq!(check(&mut g, REQUEST, 1), Ok(Cache::Hit));
        g.sha256 = |_| [0; 32];
        assert_eq!(check(&mut g, REQUEST, 1), Err(InvalidDigest));
        Ok(())
    }

    #[test]
    fn invisible_text_is_never_normalized_into_valid_input() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        for c in [
            '\u{000c}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let selector = format!("def{c}ault");
            let url = format!("https://img.example.org/a{c}.svg");
            let svg = Target {
                url: &url,
                ..REQUEST.svg
            };
            assert_eq!(
                check(
                    &mut g,
                    Request {
                        selector: &selector,
                        ..REQUEST
                    },
                    0
                ),
                Err(InvalidSelector)
            );
            assert_eq!(
                check(&mut g, Request { svg, ..REQUEST }, 0),
                Err(UnsafeTarget)
            );
        }
        Ok(())
    }

    #[test]
    fn stale_policy_cannot_relax_any_limit_even_after_message_denial() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        assert_eq!(check(&mut g, REQUEST, 0), Ok(Cache::Inserted));
        let strict = Live {
            policy: STRICT,
            ..live()
        };
        assert_eq!(
            g.check(&true, &admin(), strict, OTHER, 1),
            Err(InvalidSelector)
        );
        assert_eq!(check(&mut g, OTHER, 2), Err(InvalidSelector));
        for svg in [
            Target {
                addresses: &[V6],
                ..REQUEST.svg
            },
            Target {
                url: "https://img.example.org/very-long-directory-name/image.svg",
                ..REQUEST.svg
            },
        ] {
            assert_eq!(
                check(&mut g, Request { svg, ..REQUEST }, 2),
                Err(UnsafeTarget)
            );
        }
        let other = Request {
            dmarc: Dmarc::Pass {
                from_domain: "example.net",
                policy: "reject",
                pct: 100,
            },
            dns_owner: "default._bimi.example.net",
            ..REQUEST
        };
        assert_eq!(check(&mut g, other, 9), Err(Capacity));
        assert_eq!(check(&mut g, REQUEST, 10), Err(InvalidLifetime));
        assert_eq!(
            check(
                &mut g,
                Request {
                    observed_at: 10,
                    ..other
                },
                10
            ),
            Ok(Cache::Inserted)
        );
        assert!(g.held_floor == STRICT);
        Ok(())
    }

    #[test]
    fn lower_capacity_preserves_live_pins_until_expiry() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        let short = Request {
            ttl_seconds: 2,
            ..OTHER
        };
        assert_eq!(check(&mut g, REQUEST, 0), Ok(Cache::Inserted));
        assert_eq!(check(&mut g, short, 0), Ok(Cache::Inserted));
        let mut lower = live();
        lower.policy.max_cache_entries = 1;
        assert_eq!(g.check(&true, &admin(), lower, REQUEST, 1), Err(Capacity));
        assert_eq!(check(&mut g, short, 1), Err(Capacity));
        assert_eq!(check(&mut g, REQUEST, 2), Ok(Cache::Hit));
        assert_eq!(check(&mut g, OTHER, 2), Err(Capacity));
        Ok(())
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_cannot_advance_or_evict() -> Result<(), Denial> {
        let initial = Policy {
            allowed_families: IPV4,
            ..POLICY
        };
        let mut g = build(BINDING, initial)?;
        assert_eq!(check(&mut g, REQUEST, 2), Ok(Cache::Inserted));
        let disjoint = Policy {
            allowed_families: IPV6,
            ..STRICT
        };
        assert!(build(BINDING, disjoint).is_ok());
        for policy in [
            disjoint,
            Policy {
                allowed_families: 0,
                ..STRICT
            },
            Policy {
                allowed_families: 5,
                ..STRICT
            },
            Policy {
                max_cache_entries: 0,
                ..STRICT
            },
            Policy {
                max_ttl_seconds: i64::MAX,
                ..STRICT
            },
            Policy {
                max_url_bytes: MAX_URL_BYTES + 1,
                ..STRICT
            },
        ] {
            let bad = Live { policy, ..live() };
            assert_eq!(
                g.check(&true, &admin(), bad, REQUEST, 90),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 1, MAX_UNIX_SECONDS, i64::MAX] {
            let strict = Live {
                policy: STRICT,
                ..live()
            };
            assert_eq!(
                g.check(&true, &admin(), strict, REQUEST, now),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == initial);
        assert_eq!(g.last_now, 2);
        assert_eq!(check(&mut g, REQUEST, 2), Ok(Cache::Hit));
        assert_eq!(check(&mut g, OTHER, 2), Ok(Cache::Inserted));
        Ok(())
    }

    #[test]
    fn conflict_is_local_and_retries_cannot_extend_the_pin() -> Result<(), Denial> {
        for changed in [
            Target {
                sha256: [4; 32],
                ..REQUEST.vmc
            },
            Target {
                url: "https://ca.example.org/other.pem",
                ..REQUEST.vmc
            },
        ] {
            let mut g = build(BINDING, POLICY)?;
            assert_eq!(check(&mut g, REQUEST, 0), Ok(Cache::Inserted));
            let retry = Request {
                selector: "DEFAULT",
                observed_at: 5,
                ..REQUEST
            };
            assert_eq!(check(&mut g, retry, 5), Ok(Cache::Hit));
            let conflict = Request {
                vmc: changed,
                ..retry
            };
            assert_eq!(check(&mut g, conflict, 6), Err(PinConflict));
            assert_eq!(check(&mut g, OTHER, 6), Ok(Cache::Inserted));
            assert_eq!(check(&mut g, REQUEST, 29), Err(PinConflict));
            assert_eq!(check(&mut g, REQUEST, 30), Err(InvalidLifetime));
            assert_eq!(
                check(
                    &mut g,
                    Request {
                        observed_at: 30,
                        ..conflict
                    },
                    30
                ),
                Ok(Cache::Inserted)
            );
        }
        Ok(())
    }

    #[test]
    fn freshness_requires_a_live_observation_and_never_slides() -> Result<(), Denial> {
        let mut g = build(BINDING, POLICY)?;
        for (observed_at, ttl_seconds) in [
            (-1, 30),
            (5, 20),
            (i64::MAX, 10),
            (0, 0),
            (0, -1),
            (0, 4),
            (0, i64::MAX),
        ] {
            let request = Request {
                observed_at,
                ttl_seconds,
                ..REQUEST
            };
            assert_eq!(check(&mut g, request, 4), Err(InvalidLifetime));
        }
        assert!(g.entries.is_empty());
        assert_eq!(check(&mut g, REQUEST, 4), Ok(Cache::Inserted));
        let short = Request {
            observed_at: 5,
            ttl_seconds: 2,
            ..REQUEST
        };
        assert_eq!(check(&mut g, short, 5), Ok(Cache::Hit));
        assert_eq!(check(&mut g, short, 7), Err(InvalidLifetime));
        assert!(g.entries.is_empty());
        Ok(())
    }
}
