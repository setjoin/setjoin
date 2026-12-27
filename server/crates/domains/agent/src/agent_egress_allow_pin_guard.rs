//! Process-local HTTPS admission. Keep one serialized guard per tenant for the
//! lifetime of its trusted grant roster. Restore charges and terminal evidence
//! before reuse across restarts or replicas. No worker or route is installed.
//!
//! Only server projections supply the roster, live evidence and clock. Resolve
//! the admitted host without search suffixes and dispatch under the same lock.
//! Tool permissions, payload review and human approval remain separate gates.
//! Never log transport diagnostics, URLs, addresses or grant material.
#![forbid(unsafe_code)]

pub use crate::agent_webhook_egress_guard::{Resolution, MAX_DNS_ANSWERS, MAX_URL_BYTES};
use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::{
    principals::{AgentPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use url::{Host, Url};

pub const MAX_TENANT_GRANTS: usize = 256;
pub const MAX_ORIGINS: usize = 32;
pub const MAX_REDIRECTS: u8 = 5;
pub const MAX_REQUESTS: u32 = 10_000;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub grant_id: &'a str,
    pub generation: Generation,
}

/// Exact HTTPS host and effective port, including 443. Use lowercase ASCII
/// DNS names, canonical dotted decimal IPv4 or bracketed IPv6.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Origin<'a> {
    pub host: &'a str,
    pub port: u16,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub origins: &'a [Origin<'a>],
    pub max_redirects: u8,
    /// Lifetime budget including every redirect and failed transport attempt.
    pub max_requests: u32,
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_ORIGINS).contains(&self.origins.len())
            || self.max_redirects > MAX_REDIRECTS
            || !(1..=MAX_REQUESTS).contains(&self.max_requests)
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, origin) in self.origins.iter().enumerate() {
            if origin.port == 0
                || !valid_host(origin.host)
                || self.origins.iter().take(index).any(|prior| prior == origin)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }

    fn within(self, ceiling: Policy<'_>) -> Result<(), Denial> {
        if self.max_redirects > ceiling.max_redirects
            || self.max_requests == 0
            || self.max_requests > ceiling.max_requests
            || !(1..=ceiling.origins.len()).contains(&self.origins.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        // Membership in the validated ceiling also proves host syntax.
        for (index, origin) in self.origins.iter().enumerate() {
            if !ceiling.origins.contains(origin)
                || self.origins.iter().take(index).any(|prior| prior == origin)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding<'a>,
    pub required_scope: &'a str,
    pub ceiling: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    /// Includes current account, grant lifetime and outbound tool eligibility.
    pub eligible: bool,
    pub revoked: bool,
    pub killed: bool,
    pub suspended: bool,
    pub policy: Policy<'a>,
}

/// Internal classifications only. Return a uniform refusal to the agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Terminated,
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    Capacity,
    Budget,
    RedirectLimit,
    Destination,
    Transport,
}

struct Slot<'a> {
    grant: Grant<'a>,
    terminated: bool,
    spent: u32,
    last_now: i64,
}

pub struct AgentEgressAllowPinGuard<'a> {
    tenant_id: i64,
    grants: HashMap<&'a str, Slot<'a>>,
}

// Both projections are private. Only sealed principals can supply them.
struct Caller<'a> {
    domain_id: Option<i64>,
    guest: bool,
    impersonating: bool,
    agent_backed: bool,
    owner: ActorId,
    owner_generation: Generation,
    agent: Binding<'a>,
    scopes: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(&self, binding: Binding<'_>) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.guest
            || self.impersonating
            || self.agent_backed
            || self.owner != binding.user_id
            || self.owner_generation != binding.generation
            || self.agent != binding
            || self.scopes.is_empty()
            || self.scopes.len() > ALL_SUPPORTED_SCOPES.len()
            || self
                .scopes
                .iter()
                .any(|scope| !ALL_SUPPORTED_SCOPES.contains(&scope.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Opaque, single-use continuation. Only the transport may present this with
/// the next raw, absolute Location. Never pre-normalize a redirect target.
pub struct Redirect<'a> {
    binding: Binding<'a>,
    hops: u8,
    limit: u8,
}

pub struct Admission<'g, 'a> {
    slot: &'g mut Slot<'a>,
    url: Url,
    chain: Redirect<'a>,
    next_spent: u32,
    now: i64,
}

impl<'a> AgentEgressAllowPinGuard<'a> {
    /// Pin immutable grant identities and ceilings up front. No eviction,
    /// re-registration or allocation is needed when a grant is terminated.
    pub fn new(tenant_id: i64, roster: &[Grant<'a>]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_GRANTS {
            return Err(Denial::Capacity);
        }
        let mut grants = HashMap::new();
        grants
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &grant in roster {
            let binding = grant.binding;
            if binding.tenant_id != tenant_id
                || binding.generation == Generation(0)
                || binding.grant_id.len() != 36
                || parse_nonzero_uuid(binding.grant_id).as_deref() != Some(binding.grant_id)
                || grants.contains_key(binding.grant_id)
            {
                return Err(Denial::WrongBinding);
            }
            if !ALL_SUPPORTED_SCOPES.contains(&grant.required_scope) {
                return Err(Denial::InvalidPolicy);
            }
            grant.ceiling.validate()?;
            grants.insert(
                binding.grant_id,
                Slot {
                    grant,
                    terminated: false,
                    spent: 0,
                    last_now: 0,
                },
            );
        }
        Ok(Self { tenant_id, grants })
    }

    /// Apply trusted grant events even if no principals can be minted.
    /// Only a full binding match can set or reveal the permanent latch.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        let key = live.binding;
        if key.tenant_id != self.tenant_id
            || key.generation == Generation(0)
            || key.grant_id.len() != 36
        {
            return Err(Denial::WrongBinding);
        }
        let slot = self
            .grants
            .get_mut(key.grant_id)
            .filter(|s| s.grant.binding == key)
            .ok_or(Denial::WrongBinding)?;
        if !slot.terminated && (live.revoked || live.killed || live.suspended) {
            slot.terminated = true;
        }
        if slot.terminated {
            return Err(Denial::Terminated);
        }
        Ok(())
    }

    /// Require a current direct owner and the PolicyGate agent for each hop.
    /// Use trusted monotonic time and the original wire spelling of the URL.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        agent: &AgentPrincipal,
        live: Live<'_>,
        now: i64,
        raw: &str,
        redirect: Option<Redirect<'_>>,
    ) -> Result<Admission<'_, 'a>, Denial> {
        let caller = || {
            Ok(Caller {
                domain_id: user.domain_id(),
                guest: user.is_guest(),
                impersonating: user.impersonator().is_some(),
                agent_backed: user.agent_grant_id().is_some(),
                owner: user.user(),
                owner_generation: user.generation(),
                agent: Binding {
                    tenant_id: agent.domain_id().ok_or(Denial::Forbidden)?,
                    user_id: agent.user(),
                    grant_id: agent.grant_id(),
                    generation: agent.generation(),
                },
                scopes: agent.scopes(),
            })
        };
        self.check(caller, live, now, raw, redirect)
    }

    fn check<'s>(
        &mut self,
        caller: impl FnOnce() -> Result<Caller<'s>, Denial>,
        live: Live<'_>,
        now: i64,
        raw: &str,
        redirect: Option<Redirect<'_>>,
    ) -> Result<Admission<'_, 'a>, Denial> {
        self.observe(live)?;
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        let caller = caller()?;
        caller.require_direct_user(live.binding)?;
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let slot = self
            .grants
            .get_mut(live.binding.grant_id)
            .ok_or(Denial::WrongBinding)?;
        if !caller.scopes.contains(slot.grant.required_scope) {
            return Err(Denial::Forbidden);
        }
        if now < slot.last_now {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy;
        policy.within(slot.grant.ceiling)?;
        let mut chain = Redirect {
            binding: slot.grant.binding,
            hops: 0,
            limit: policy.max_redirects,
        };
        if let Some(previous) = redirect {
            if previous.binding != chain.binding {
                return Err(Denial::WrongBinding);
            }
            chain.hops = previous.hops.checked_add(1).ok_or(Denial::RedirectLimit)?;
            // Intersect two already validated limits. A policy change cannot
            // extend an in-flight chain.
            chain.limit = previous.limit.min(chain.limit);
            if chain.hops > chain.limit {
                return Err(Denial::RedirectLimit);
            }
        }
        let next_spent = slot.spent.checked_add(1).ok_or(Denial::Budget)?;
        if next_spent > policy.max_requests {
            return Err(Denial::Budget);
        }
        let url = destination(raw, policy)?;
        Ok(Admission {
            slot,
            url,
            chain,
            next_spent,
            now,
        })
    }
}

fn public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform virtual IP is outside the shared link-local denylist.
        IpAddr::V4(ip) => ip.octets() != [168, 63, 129, 16],
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            // Native global unicast only, excluding special-purpose ranges.
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn valid_host(raw: &str) -> bool {
    if raw.len() > 253 || !raw.is_ascii() || raw.contains('%') {
        return false;
    }
    match Host::parse(raw) {
        Ok(Host::Ipv4(ip)) => raw.parse::<Ipv4Addr>() == Ok(ip) && public(ip.into()),
        Ok(Host::Ipv6(ip)) => Host::<String>::Ipv6(ip).to_string() == raw && public(ip.into()),
        Ok(Host::Domain(name)) => {
            name == raw
                && name.contains('.')
                && ![
                    ".localhost",
                    ".local",
                    ".internal",
                    ".arpa",
                    ".lan",
                    ".localdomain",
                ]
                .iter()
                .any(|suffix| name.ends_with(suffix))
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
        Err(_) => false,
    }
}

// Validate escaped text once, without feeding decoded delimiters to the parser.
fn check_escapes(raw: &str) -> Result<(), Denial> {
    let Some((_, tail)) = raw.split_once('%') else {
        return Ok(());
    };
    let mut bytes = Vec::new();
    bytes
        .try_reserve(tail.len())
        .map_err(|_| Denial::Capacity)?;
    for part in tail.split('%') {
        let (pair, rest) = part.split_at_checked(2).ok_or(Denial::Destination)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Denial::Destination);
        }
        bytes.push(u8::from_str_radix(pair, 16).map_err(|_| Denial::Destination)?);
        bytes.extend_from_slice(rest.as_bytes());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Denial::Destination)?;
    if text.chars().any(|c| {
        c.is_control()
            || matches!(c,
                '\\' | '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    }) {
        return Err(Denial::Destination);
    }
    Ok(())
}

fn destination(raw: &str, policy: Policy<'_>) -> Result<Url, Denial> {
    use Denial::Destination;
    if raw.len() > MAX_URL_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '#', '"', '<', '>', '^', '`', '{', '|', '}'])
    {
        return Err(Destination);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Destination)?;
    let authority = rest.split(['/', '?']).next().ok_or(Destination)?;
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
    {
        return Err(Destination);
    }
    let raw_host = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => {
            if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Destination);
            }
            host
        }
        _ => authority,
    };
    check_escapes(raw)?;
    let url = Url::parse(raw).map_err(|_| Destination)?;
    let host = url.host_str().ok_or(Destination)?;
    let port = url.port_or_known_default().ok_or(Destination)?;
    // WHATWG rewrites octal, hex, integer, shortened and trailing-dot IPv4.
    // Require the original host to match the canonical, validated origin.
    if !raw_host.eq_ignore_ascii_case(host)
        || !policy.origins.contains(&Origin { host, port })
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.as_str().len() > MAX_URL_BYTES
    {
        return Err(Destination);
    }
    Ok(url)
}

impl<'a> Admission<'_, 'a> {
    /// Only the trusted resolver may receive this name. For literals supply
    /// the literal as the sole answer without issuing a DNS query.
    pub fn host(&self) -> Result<&str, Denial> {
        self.url.host_str().ok_or(Denial::Destination)
    }

    /// Hand off exactly once to a trusted transport. Dial only the pinned
    /// socket, retaining the URL for Host and TLS verification. Disable proxies,
    /// DNS fallback, connection reuse, retries and automatic redirects. Never
    /// forward credentials or request bodies to a new origin.
    pub fn dispatch(
        self,
        dns: Resolution<'_>,
        send: impl FnOnce(&Url, SocketAddr) -> Result<(), Denial>,
    ) -> Result<Redirect<'a>, Denial> {
        let pin = dns.pinned.to_canonical();
        if self.host()? != dns.host
            || !(1..=MAX_DNS_ANSWERS).contains(&dns.answers.len())
            || !dns.answers.iter().copied().all(public)
            || !dns.answers.iter().any(|ip| ip.to_canonical() == pin)
        {
            return Err(Denial::Destination);
        }
        if let Some(literal) = self.url.host().and_then(|host| match host {
            Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
            Host::Ipv6(ip) => Some(IpAddr::V6(ip).to_canonical()),
            Host::Domain(_) => None,
        }) {
            if dns.answers.len() != 1 || literal != pin {
                return Err(Denial::Destination);
            }
        }
        let port = self
            .url
            .port_or_known_default()
            .ok_or(Denial::Destination)?;
        self.slot.spent = self.next_spent;
        self.slot.last_now = self.now;
        send(&self.url, SocketAddr::new(pin, port)).map_err(|_| Denial::Transport)?;
        Ok(self.chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const HOST: &str = "api.example.test";
    const URL: &str = "https://api.example.test/data";
    const SCOPE: &str = "mail:read";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const DNS: Resolution<'static> = Resolution {
        host: HOST,
        answers: &[IP],
        pinned: IP,
    };
    const POLICY: Policy<'static> = Policy {
        origins: &[
            Origin {
                host: HOST,
                port: 443,
            },
            Origin {
                host: "cdn.example.test",
                port: 8443,
            },
            Origin {
                host: "8.8.8.8",
                port: 443,
            },
            Origin {
                host: "[2606:4700:4700::1111]",
                port: 443,
            },
        ],
        max_redirects: 1,
        max_requests: 2,
    };

    fn live() -> Live<'static> {
        Live {
            binding: Binding {
                tenant_id: 1,
                user_id: ActorId::new(2).unwrap(),
                grant_id: "00000000-0000-0000-0000-000000000003",
                generation: Generation(4),
            },
            eligible: true,
            revoked: false,
            killed: false,
            suspended: false,
            policy: POLICY,
        }
    }

    fn other() -> Live<'static> {
        let mut second = live();
        second.binding.grant_id = "00000000-0000-0000-0000-000000000005";
        second
    }

    fn grant(live: Live<'_>) -> Grant<'_> {
        Grant {
            binding: live.binding,
            ceiling: live.policy,
            required_scope: SCOPE,
        }
    }

    type Guard = AgentEgressAllowPinGuard<'static>;

    fn guard() -> Guard {
        Guard::new(1, &[grant(live()), grant(other())]).unwrap()
    }

    fn caller<'s>(scopes: &'s BTreeSet<String>, agent: Binding<'s>) -> Caller<'s> {
        Caller {
            domain_id: Some(agent.tenant_id),
            guest: false,
            impersonating: false,
            agent_backed: false,
            owner: agent.user_id,
            owner_generation: agent.generation,
            agent,
            scopes,
        }
    }

    fn admit<'g>(
        guard: &'g mut Guard,
        live: Live<'_>,
        now: i64,
        raw: &str,
        redirect: Option<Redirect<'_>>,
    ) -> Result<Admission<'g, 'static>, Denial> {
        let scopes = BTreeSet::from([SCOPE.to_owned()]);
        guard.check(
            || Ok(caller(&scopes, live.binding)),
            live,
            now,
            raw,
            redirect,
        )
    }

    fn send(guard: &mut Guard, live: Live<'_>, now: i64) -> Result<Redirect<'static>, Denial> {
        admit(guard, live, now, URL, None)?.dispatch(DNS, |_, _| Ok(()))
    }

    #[test]
    fn roster_requires_positive_tenant_nonzero_generation_and_unique_canonical_grants() {
        let valid = grant(live());
        assert!(Guard::new(0, &[valid]).is_err());
        assert!(Guard::new(2, &[valid]).is_err());
        assert!(Guard::new(1, &[]).is_err());
        assert!(Guard::new(1, &[valid, valid]).is_err());
        assert_eq!(
            Guard::new(1, &[valid; MAX_TENANT_GRANTS + 1]).err(),
            Some(Capacity)
        );
        for binding in [
            Binding {
                generation: Generation(0),
                ..valid.binding
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-000000000000",
                ..valid.binding
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-00000000000A",
                ..valid.binding
            },
            Binding {
                grant_id: "invalid",
                ..valid.binding
            },
        ] {
            assert_eq!(
                Guard::new(1, &[Grant { binding, ..valid }]).err(),
                Some(WrongBinding)
            );
        }
        assert_eq!(
            Guard::new(
                1,
                &[Grant {
                    required_scope: "*",
                    ..valid
                }]
            )
            .err(),
            Some(InvalidPolicy)
        );
    }

    #[test]
    fn direct_owner_agent_and_exact_scope_are_required_before_charging() {
        let mut guard = guard();
        let binding = live().binding;
        let scopes = BTreeSet::from([SCOPE.to_owned()]);
        let wrong = BTreeSet::from(["mail:act".to_owned()]);
        let good = || caller(&scopes, binding);
        for actor in [
            Caller {
                domain_id: None,
                ..good()
            },
            Caller {
                domain_id: Some(2),
                ..good()
            },
            Caller {
                guest: true,
                ..good()
            },
            Caller {
                impersonating: true,
                ..good()
            },
            Caller {
                agent_backed: true,
                ..good()
            },
            Caller {
                owner: ActorId::new(3).unwrap(),
                ..good()
            },
            Caller {
                owner_generation: Generation(0),
                ..good()
            },
            Caller {
                owner_generation: Generation(5),
                ..good()
            },
            Caller {
                agent: other().binding,
                ..good()
            },
            Caller {
                agent: Binding {
                    tenant_id: 2,
                    ..binding
                },
                ..good()
            },
            Caller {
                agent: Binding {
                    generation: Generation(0),
                    ..binding
                },
                ..good()
            },
            Caller {
                scopes: &wrong,
                ..good()
            },
        ] {
            assert_eq!(
                guard.check(|| Ok(actor), live(), 99, URL, None).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(
            send(
                &mut guard,
                Live {
                    eligible: false,
                    ..live()
                },
                99
            )
            .err(),
            Some(Forbidden)
        );
        assert!(send(&mut guard, live(), 0).is_ok());
    }

    #[test]
    fn terminal_evidence_wins_over_bad_caller_clock_policy_and_target() {
        for (revoked, killed, suspended) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let mut guard = guard();
            let mut stop = Live {
                revoked,
                killed,
                suspended,
                eligible: false,
                ..live()
            };
            stop.policy.max_requests = 0;
            assert_eq!(
                guard.check(|| unreachable!(), stop, -1, "", None).err(),
                Some(Terminated)
            );
            assert_eq!(guard.observe(live()), Err(Terminated));
            assert_eq!(
                send(
                    &mut guard,
                    Live {
                        eligible: false,
                        ..live()
                    },
                    -1
                )
                .err(),
                Some(Terminated)
            );
            assert_eq!(send(&mut guard, live(), 0).err(), Some(Terminated));
            assert!(send(&mut guard, other(), 0).is_ok());
        }
    }

    #[test]
    fn foreign_evidence_neither_sets_nor_probes_latches() {
        let mut guard = guard();
        let key = live().binding;
        let stop = Live {
            revoked: true,
            ..live()
        };
        let foreign = [
            Binding {
                tenant_id: 2,
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                generation: Generation(5),
                ..key
            },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..key
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-000000000009",
                ..key
            },
        ];
        for binding in foreign {
            assert_eq!(guard.observe(Live { binding, ..stop }), Err(WrongBinding));
        }
        assert!(send(&mut guard, live(), 1).is_ok());
        assert_eq!(guard.observe(stop), Err(Terminated));
        for binding in foreign {
            assert_eq!(guard.observe(Live { binding, ..stop }), Err(WrongBinding));
        }
        assert_eq!(send(&mut guard, live(), 2).err(), Some(Terminated));
    }

    #[test]
    fn invalid_limits_and_live_widening_never_advance_time_or_budget() {
        for policy in [
            Policy {
                origins: &[],
                ..POLICY
            },
            Policy {
                origins: &[Origin {
                    host: HOST,
                    port: 0,
                }],
                ..POLICY
            },
            Policy {
                origins: &[Origin {
                    host: HOST,
                    port: 443,
                }; MAX_ORIGINS + 1],
                ..POLICY
            },
            Policy {
                origins: &[Origin {
                    host: HOST,
                    port: 443,
                }; 2],
                ..POLICY
            },
            Policy {
                max_requests: 0,
                ..POLICY
            },
            Policy {
                max_requests: MAX_REQUESTS + 1,
                ..POLICY
            },
            Policy {
                max_redirects: MAX_REDIRECTS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(policy.validate(), Err(InvalidPolicy));
        }
        let mut guard = guard();
        for policy in [
            Policy {
                origins: &[Origin {
                    host: HOST,
                    port: 8443,
                }],
                ..POLICY
            },
            Policy {
                max_requests: 0,
                ..POLICY
            },
            Policy {
                max_requests: 3,
                ..POLICY
            },
            Policy {
                max_redirects: 2,
                ..POLICY
            },
        ] {
            assert_eq!(
                send(&mut guard, Live { policy, ..live() }, i64::MAX).err(),
                Some(InvalidPolicy)
            );
        }
        assert_eq!(send(&mut guard, live(), -1).err(), Some(InvalidTime));
        assert!(send(&mut guard, live(), 10).is_ok());
        assert_eq!(send(&mut guard, live(), 9).err(), Some(InvalidTime));
        assert!(send(&mut guard, live(), 10).is_ok());
        assert_eq!(send(&mut guard, live(), 11).err(), Some(Budget));
        assert!(send(&mut guard, other(), 0).is_ok());
    }

    #[test]
    fn alternate_public_ipv4_spellings_are_denied_before_and_after_allowlisting() {
        for host in [
            "010.010.010.010",
            "0x08080808",
            "0x8.8.8.8",
            "134744072",
            "8.8.2056",
            "8.526344",
            "8.8.8.8.",
            "%38.8.8.8",
        ] {
            assert!(matches!(Host::parse(host), Ok(Host::Ipv4(ip)) if IpAddr::V4(ip) == IP));
            assert!(!valid_host(host));
            for suffix in ["/", ":443/data", "?q=1"] {
                assert_eq!(
                    destination(&format!("https://{host}{suffix}"), POLICY).err(),
                    Some(Destination)
                );
            }
        }
        let mut guard = guard();
        let request = admit(&mut guard, live(), 1, "https://8.8.8.8:443/", None).unwrap();
        assert!(request
            .dispatch(
                Resolution {
                    host: "8.8.8.8",
                    ..DNS
                },
                |_, peer| {
                    assert_eq!(peer, SocketAddr::new(IP, 443));
                    Ok(())
                }
            )
            .is_ok());
    }

    #[test]
    fn exact_https_origin_and_unambiguous_wire_form_only() {
        for host in [
            "*",
            "*.example.test",
            "localhost",
            "a.local",
            "metadata.google.internal",
            "a..example.test",
            "-a.example.test",
            "a.example.test.",
            "a.example.test:443",
        ] {
            assert!(!valid_host(host));
        }
        for raw in [
            "http://api.example.test",
            "//api.example.test",
            "https:///api.example.test",
            "https://@api.example.test",
            "https://:@api.example.test",
            "https://x:y@api.example.test",
            "https://api.example.test#",
            "https://api.example.test/path#fragment",
            "https://api.example.test\\@other.test",
            "https://%61pi.example.test",
            "https://sub.api.example.test",
            "https://api.example.test.evil.test",
            "https://api.example.test:",
            "https://api.example.test:0",
            "https://api.example.test:0443",
            "https://api.example.test:8443",
            "https://cdn.example.test",
            "https://api.example.test/%",
            "https://api.example.test/%0D%0A",
            "https://api.example.test/%0c",
            "https://api.example.test/%E2%80%AE",
            "https://api.example.test/%EF%B8%8F",
            "https://api.example.test/%F3%A0%84%80",
            "https://api.example.test/%E1%85%9F",
            "https://api.example.test/%E3%85%A4",
        ] {
            assert_eq!(destination(raw, POLICY).err(), Some(Destination));
        }
        for c in [
            '\t',
            '\u{c}',
            '\u{85}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{e0fff}',
        ] {
            assert!(destination(&format!("{URL}{c}"), POLICY).is_err());
        }
        assert!(destination("HTTPS://API.EXAMPLE.TEST:443/a%20b?q=1", POLICY).is_ok());
        let full = format!("{URL}{}", "x".repeat(MAX_URL_BYTES - URL.len()));
        assert!(destination(&full, POLICY).is_ok());
        assert!(destination(&format!("{full}x"), POLICY).is_err());
    }

    #[test]
    fn literal_and_mixed_dns_filters_cover_metadata_and_mapped_addresses() {
        let mut guard = guard();
        for raw in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            let ip = raw.parse::<IpAddr>().unwrap();
            let host = if ip.is_ipv6() {
                format!("[{raw}]")
            } else {
                raw.to_owned()
            };
            assert!(!valid_host(&host));
            let request = admit(&mut guard, live(), 100, URL, None).unwrap();
            let dns = Resolution {
                answers: &[IP, ip],
                ..DNS
            };
            assert_eq!(
                request.dispatch(dns, |_, _| unreachable!()).err(),
                Some(Destination)
            );
        }
        assert!(send(&mut guard, live(), 1).is_ok());
    }

    #[test]
    fn pin_requires_complete_bound_answers_and_exact_literal() {
        let mut guard = guard();
        for dns in [
            Resolution {
                host: "cdn.example.test",
                ..DNS
            },
            Resolution {
                answers: &[],
                ..DNS
            },
            Resolution {
                answers: &[IP; MAX_DNS_ANSWERS + 1],
                ..DNS
            },
            Resolution {
                pinned: OTHER,
                ..DNS
            },
        ] {
            let request = admit(&mut guard, live(), 1, URL, None).unwrap();
            assert_eq!(
                request.dispatch(dns, |_, _| unreachable!()).err(),
                Some(Destination)
            );
        }
        let host = "[2606:4700:4700::1111]";
        let raw = format!("https://{host}/");
        let request = admit(&mut guard, live(), 1, &raw, None).unwrap();
        assert_eq!(
            request
                .dispatch(Resolution { host, ..DNS }, |_, _| unreachable!())
                .err(),
            Some(Destination)
        );
        let ipv6 = "2606:4700:4700::1111".parse().unwrap();
        let dns = Resolution {
            host,
            answers: &[ipv6],
            pinned: ipv6,
        };
        let request = admit(&mut guard, live(), 1, &raw, None).unwrap();
        assert!(request
            .dispatch(dns, |_, peer| {
                assert_eq!(peer.ip(), ipv6);
                Ok(())
            })
            .is_ok());
        let mapped = "::ffff:8.8.8.8".parse().unwrap();
        let request = admit(&mut guard, live(), 2, URL, None).unwrap();
        assert!(request
            .dispatch(
                Resolution {
                    pinned: mapped,
                    ..DNS
                },
                |_, peer| {
                    assert_eq!(peer.ip(), IP);
                    Ok(())
                }
            )
            .is_ok());
    }

    #[test]
    fn redirect_rechecks_binding_target_dns_and_policy_at_every_hop() {
        let mut guard = guard();
        let chain = send(&mut guard, live(), 1).unwrap();
        assert_eq!(
            admit(&mut guard, other(), 2, URL, Some(chain)).err(),
            Some(WrongBinding)
        );
        let chain = send(&mut guard, other(), 1).unwrap();
        assert_eq!(
            admit(&mut guard, other(), 2, "https://0x08080808/", Some(chain)).err(),
            Some(Destination)
        );
        let mut guard = self::guard();
        let chain = send(&mut guard, live(), 1).unwrap();
        let request = admit(
            &mut guard,
            live(),
            2,
            "https://cdn.example.test:8443/",
            Some(chain),
        )
        .unwrap();
        assert_eq!(
            request.dispatch(DNS, |_, _| unreachable!()).err(),
            Some(Destination)
        );
        let chain = send(&mut guard, other(), 2).unwrap();
        let mut stopped = other();
        stopped.killed = true;
        assert_eq!(
            admit(&mut guard, stopped, -1, URL, Some(chain)).err(),
            Some(Terminated)
        );
    }

    #[test]
    fn every_dispatch_charges_once_and_hops_cannot_be_reset_by_policy_changes() {
        let mut guard = guard();
        let chain = send(&mut guard, live(), 1).unwrap();
        let request = admit(
            &mut guard,
            live(),
            2,
            "https://cdn.example.test:8443/",
            Some(chain),
        )
        .unwrap();
        let dns = Resolution {
            host: "cdn.example.test",
            ..DNS
        };
        let next = request
            .dispatch(dns, |url, peer| {
                assert_eq!(url.host_str(), Some(dns.host));
                assert_eq!(peer, SocketAddr::new(IP, 8443));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            admit(&mut guard, live(), 3, URL, Some(next)).err(),
            Some(RedirectLimit)
        );
        assert_eq!(send(&mut guard, live(), 3).err(), Some(Budget));
        let mut disabled = other();
        disabled.policy.max_redirects = 0;
        let chain = send(&mut guard, disabled, 0).unwrap();
        assert_eq!(
            admit(&mut guard, other(), 1, URL, Some(chain)).err(),
            Some(RedirectLimit)
        );
        let request = admit(&mut guard, other(), 1, URL, None).unwrap();
        assert_eq!(
            request.dispatch(DNS, |_, _| Err(Forbidden)).err(),
            Some(Transport)
        );
        assert_eq!(send(&mut guard, other(), 2).err(), Some(Budget));
    }

    #[test]
    fn live_narrowing_applies_to_each_hop_without_resetting_usage() {
        let mut guard = guard();
        let chain = send(&mut guard, live(), 0).unwrap();
        let mut narrowed = live();
        narrowed.policy.origins = &[Origin {
            host: HOST,
            port: 443,
        }];
        assert_eq!(
            admit(
                &mut guard,
                narrowed,
                1,
                "https://cdn.example.test:8443/",
                Some(chain)
            )
            .err(),
            Some(Destination)
        );
        narrowed.policy.max_requests = 1;
        assert_eq!(send(&mut guard, narrowed, 1).err(), Some(Budget));
        assert!(send(&mut guard, live(), 2).is_ok());
        assert_eq!(send(&mut guard, live(), 2).err(), Some(Budget));
    }

    #[test]
    fn diagnostics_omit_all_input() {
        let raw = "https://api.example.test/data?prompt=private&token=secret#fragment";
        let denial = destination(raw, POLICY).err().unwrap();
        assert_eq!(format!("{denial:?}"), "Destination");
    }
}
