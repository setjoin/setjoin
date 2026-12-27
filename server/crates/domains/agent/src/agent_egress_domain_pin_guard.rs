//! Process-local HTTPS and webhook admission. Serialize trusted observations
//! and dispatch through one roster per tenant. Restore stops, turns and pins
//! before reuse across restarts or replicas. No route or worker is installed.
//!
//! Only the server supplies grants, current eligibility, turn numbers, clock
//! and complete DNS evidence. Tool permissions, payload review and human
//! confirmation remain separate gates. Never log request or resolver data.
#![forbid(unsafe_code)]

pub use crate::agent_oauth_consent_guard::{Binding, MAX_TENANT_BINDINGS};
pub use crate::agent_webhook_egress_guard::{Resolution, MAX_DNS_ANSWERS, MAX_URL_BYTES};
use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::{
    principals::{AgentPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use url::{Host, Url};

pub const MAX_ALLOWLIST_ENTRIES: usize = 32;
pub const MAX_REQUESTS_PER_TURN: usize = 32;
const HTTPS_PORT: u16 = 443;
const MAX_HOST_BYTES: usize = 253;

/// Lowercase ASCII DNS names, canonical public literals or "*.example.com".
/// A wildcard covers descendants only. Every entry is restricted to port 443.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowlist: &'a [&'a str],
    pub max_allowlist_entries: usize,
    pub max_requests_per_turn: usize,
}

impl Policy<'_> {
    fn validate(self, ceiling: Option<Self>) -> Result<(), Denial> {
        if !(1..=MAX_ALLOWLIST_ENTRIES).contains(&self.max_allowlist_entries)
            || !(1..=self.max_allowlist_entries).contains(&self.allowlist.len())
            || !(1..=MAX_REQUESTS_PER_TURN).contains(&self.max_requests_per_turn)
            || ceiling.is_some_and(|cap| {
                self.max_allowlist_entries > cap.max_allowlist_entries
                    || self.max_requests_per_turn > cap.max_requests_per_turn
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut rest = self.allowlist;
        while let Some((&entry, others)) = rest.split_first() {
            let base = entry.strip_prefix("*.");
            let host = base.unwrap_or(entry);
            if entry.len() > MAX_HOST_BYTES
                || !valid_host(host, base.is_some())
                || others.contains(&entry)
                || ceiling.is_some_and(|cap| !cap.permits(entry))
            {
                return Err(Denial::InvalidPolicy);
            }
            rest = others;
        }
        Ok(())
    }

    // Also used for validated live rules. An exact grant cannot become a
    // wildcard, but a wildcard may narrow to a child or a smaller subtree.
    fn permits(self, target: &str) -> bool {
        self.allowlist.iter().any(|&rule| {
            rule == target
                || rule.strip_prefix("*.").is_some_and(|base| {
                    target
                        .strip_suffix(base)
                        .is_some_and(|prefix| prefix.ends_with('.'))
                })
        })
    }
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding<'a>,
    /// Pin the individual grant as client IDs may be shared by multiple tokens.
    pub grant_id: &'a str,
    pub required_scope: &'a str,
    pub ceiling: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub kill_switch: bool,
    pub revoked: bool,
    /// Current account, grant lifetime and tool-specific egress approval.
    pub eligible: bool,
    /// Server sequence of turns using egress, starting at one. Retries,
    /// redirects and additional tool calls must retain the same turn.
    pub turn_id: u64,
    pub policy: Policy<'a>,
}

/// Internal classifications only. Return a uniform refusal to the agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    KillSwitch,
    Revoked,
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    InvalidTurn,
    RequestLimit,
    Destination,
    Capacity,
    Transport,
}

// Private projection of the direct owner and the PolicyGate agent.
struct Caller<'a> {
    domain: Option<i64>,
    user: ActorId,
    generation: Generation,
    direct: bool,
    agent: Binding<'a>,
    grant_id: &'a str,
    scopes: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(self, grant: Grant<'_>) -> Result<(), Denial> {
        let key = grant.binding;
        if !self.direct
            || self.domain != Some(key.tenant_id)
            || self.user != key.user_id
            || self.generation != key.generation
            || self.agent != key
            || self.grant_id != grant.grant_id
            || self.scopes.len() > ALL_SUPPORTED_SCOPES.len()
            || self
                .scopes
                .iter()
                .any(|s| !ALL_SUPPORTED_SCOPES.contains(&s.as_str()))
            || !self.scopes.contains(grant.required_scope)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Turn {
    id: u64,
    requests: usize,
    pins: Vec<(String, IpAddr)>,
}

impl Turn {
    // At most one new pin per charged request. Finish all fallible work
    // before retiring the previous turn's pins and budget.
    fn pin(&mut self, id: u64, host: &str, ip: IpAddr) -> Result<(), Denial> {
        if id == self.id {
            if let Some((_, prior)) = self.pins.iter().find(|(name, _)| name == host) {
                return if *prior == ip {
                    Ok(())
                } else {
                    Err(Denial::Destination)
                };
            }
        }
        let mut name = String::new();
        name.try_reserve(host.len()).map_err(|_| Denial::Capacity)?;
        name.push_str(host);
        if id == self.id || self.pins.is_empty() {
            self.pins.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        if id != self.id {
            self.pins.clear();
            self.id = id;
        }
        self.pins.push((name, ip));
        Ok(())
    }
}

struct Slot<'a> {
    grant: Grant<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    turn: Turn,
}

pub struct AgentEgressDomainPinGuard<'a> {
    tenant_id: i64,
    slots: Vec<Slot<'a>>,
}

/// Exclusive, single-use handoff. Dropping it before dispatch spends nothing.
pub struct Admission<'g, 'a> {
    slot: &'g mut Slot<'a>,
    url: Url,
    now: i64,
    turn_id: u64,
    requests: usize,
}

impl<'a> AgentEgressDomainPinGuard<'a> {
    /// Fix the roster at issuance. A stop never allocates or evicts a peer.
    pub fn new(tenant_id: i64, roster: &[Grant<'a>]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_BINDINGS {
            return Err(Denial::Capacity);
        }
        let mut slots: Vec<Slot<'a>> = Vec::new();
        slots
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &grant in roster {
            let key = grant.binding;
            if key.tenant_id != tenant_id
                || key.generation == Generation(0)
                || !(1..=512).contains(&key.agent_id.len())
                || !key
                    .agent_id
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'*')
                || grant.grant_id.len() != 36
                || parse_nonzero_uuid(grant.grant_id).as_deref() != Some(grant.grant_id)
                || slots.iter().any(|slot| {
                    let other = slot.grant.binding;
                    slot.grant.grant_id == grant.grant_id
                        || (other.agent_id == key.agent_id && other.user_id == key.user_id)
                })
            {
                return Err(Denial::WrongBinding);
            }
            if !ALL_SUPPORTED_SCOPES.contains(&grant.required_scope) {
                return Err(Denial::InvalidPolicy);
            }
            grant.ceiling.validate(None)?;
            slots.push(Slot {
                grant,
                terminal: None,
                last_now: 0,
                turn: Turn::default(),
            });
        }
        Ok(Self { tenant_id, slots })
    }

    /// Apply trusted stops even without a principal or usable clock.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_slot(live).map(|_| ())
    }

    fn observe_slot(&mut self, live: Live<'_>) -> Result<&mut Slot<'a>, Denial> {
        let key = live.binding;
        if key.tenant_id != self.tenant_id
            || key.generation == Generation(0)
            || !(1..=512).contains(&key.agent_id.len())
        {
            return Err(Denial::WrongBinding);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.grant.binding == key)
            .ok_or(Denial::WrongBinding)?;
        if live.kill_switch {
            slot.terminal = Some(Denial::KillSwitch);
        } else if live.revoked {
            slot.terminal.get_or_insert(Denial::Revoked);
        }
        if let Some(reason) = slot.terminal {
            return Err(reason);
        }
        Ok(slot)
    }

    /// Reacquire both principals for each attempt and supply the original
    /// absolute URL before any parser or redirect normalization.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        agent: &AgentPrincipal,
        live: Live<'_>,
        now: i64,
        raw_url: &str,
    ) -> Result<Admission<'_, 'a>, Denial> {
        self.check(live, now, raw_url, || {
            Ok(Caller {
                domain: user.domain_id(),
                user: user.user(),
                generation: user.generation(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                agent: Binding {
                    tenant_id: agent.domain_id().ok_or(Denial::Forbidden)?,
                    agent_id: agent.client_id(),
                    user_id: agent.user(),
                    generation: agent.generation(),
                },
                grant_id: agent.grant_id(),
                scopes: agent.scopes(),
            })
        })
    }

    fn check<'c>(
        &mut self,
        live: Live<'_>,
        now: i64,
        raw_url: &str,
        caller: impl FnOnce() -> Result<Caller<'c>, Denial>,
    ) -> Result<Admission<'_, 'a>, Denial> {
        let slot = self.observe_slot(live)?;
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        caller()?.require_direct_user(slot.grant)?;
        if !(0..i64::MAX).contains(&now) || now < slot.last_now {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate(Some(slot.grant.ceiling))?;
        let turn_id = live.turn_id;
        let spent = if turn_id != 0 && turn_id == slot.turn.id {
            slot.turn.requests
        } else if slot.turn.id.checked_add(1) == Some(turn_id) {
            0
        } else {
            return Err(Denial::InvalidTurn);
        };
        let requests = spent
            .checked_add(1)
            .filter(|&n| n <= live.policy.max_requests_per_turn)
            .ok_or(Denial::RequestLimit)?;
        let url = destination(raw_url, live.policy)?;
        Ok(Admission {
            slot,
            url,
            now,
            turn_id,
            requests,
        })
    }
}

fn public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure's platform address is outside link-local metadata space.
        IpAddr::V4(ip) => ip.octets() != [168, 63, 129, 16],
        IpAddr::V6(ip) => {
            // Native global unicast, excluding special-use and tunnel ranges.
            let [first, second, third, ..] = ip.segments();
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

fn valid_host(raw: &str, wildcard: bool) -> bool {
    if raw.len() > MAX_HOST_BYTES || !raw.is_ascii() || raw.contains('%') {
        return false;
    }
    match Host::parse(raw) {
        Ok(Host::Ipv4(ip)) => !wildcard && raw.parse::<Ipv4Addr>() == Ok(ip) && public(ip.into()),
        Ok(Host::Ipv6(ip)) => {
            !wildcard && Host::<String>::Ipv6(ip).to_string() == raw && public(ip.into())
        }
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

// Only printable ASCII escapes in paths and queries. Never feed decoded
// delimiters back to a URL parser.
fn valid_escapes(raw: &str) -> bool {
    raw.split('%').skip(1).all(|part| {
        let Some((hex, _)) = part.split_at_checked(2) else {
            return false;
        };
        hex.bytes().all(|b| b.is_ascii_hexdigit())
            && u8::from_str_radix(hex, 16)
                .is_ok_and(|b| (b == b' ' || b.is_ascii_graphic()) && b != b'\\')
    })
}

fn destination(raw: &str, policy: Policy<'_>) -> Result<Url, Denial> {
    use Denial::Destination;
    if raw.len() > MAX_URL_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '#', '"', '<', '>', '^', '`', '{', '|', '}'])
        || !valid_escapes(raw)
    {
        return Err(Destination);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Destination)?;
    let authority = rest.split(['/', '?']).next().ok_or(Destination)?;
    if !scheme.eq_ignore_ascii_case("https") || authority.contains(['@', '%']) {
        return Err(Destination);
    }
    let raw_host = authority.strip_suffix(":443").unwrap_or(authority);
    let url = Url::parse(raw).map_err(|_| Destination)?;
    let host = url.host_str().ok_or(Destination)?;
    // Compare wire spelling before admitting the parser's normalized host.
    // In particular, reject integer, abbreviated, hex and octal IPv4 aliases.
    if !raw_host.eq_ignore_ascii_case(host)
        || url.scheme() != "https"
        || url.port_or_known_default() != Some(HTTPS_PORT)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.as_str().len() > MAX_URL_BYTES
        || !valid_host(host, false)
        || !policy.permits(host)
    {
        return Err(Destination);
    }
    Ok(url)
}

impl Admission<'_, '_> {
    /// For the trusted resolver only. Resolve without search suffixes.
    /// Supply a literal unchanged as the sole answer without a DNS lookup.
    pub fn host(&self) -> Result<&str, Denial> {
        self.url.host_str().ok_or(Denial::Destination)
    }

    /// Charge before handing off to a trusted transport, even on send failure.
    /// Dial only this socket once, preserving URL authority for Host and TLS.
    /// Disable proxies, DNS fallback, connection reuse, retries and automatic
    /// redirects. Never forward credentials or bodies to another origin.
    pub fn dispatch(
        self,
        dns: Resolution<'_>,
        send: impl FnOnce(&Url, SocketAddr) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let host = self.url.host_str().ok_or(Denial::Destination)?;
        let pin = dns.pinned.to_canonical();
        if dns.host != host
            || !(1..=MAX_DNS_ANSWERS).contains(&dns.answers.len())
            || !dns.answers.iter().copied().all(public)
            || !dns.answers.iter().any(|ip| ip.to_canonical() == pin)
        {
            return Err(Denial::Destination);
        }
        let literal = match self.url.host().ok_or(Denial::Destination)? {
            Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
            Host::Ipv6(ip) => Some(IpAddr::V6(ip).to_canonical()),
            Host::Domain(_) => None,
        };
        if literal.is_some_and(|ip| dns.answers.len() != 1 || ip != pin) {
            return Err(Denial::Destination);
        }
        self.slot.turn.pin(self.turn_id, host, pin)?;
        self.slot.turn.requests = self.requests;
        self.slot.last_now = self.now;
        send(&self.url, SocketAddr::new(pin, HTTPS_PORT)).map_err(|_| Denial::Transport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const HOST: &str = "api.example.com";
    const URL: &str = "https://api.example.com/hook";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const DNS: Resolution<'static> = Resolution {
        host: HOST,
        answers: &[IP],
        pinned: IP,
    };
    const POLICY: Policy<'static> = Policy {
        allowlist: &[
            "*.example.com",
            "hooks.example.test",
            "8.8.8.8",
            "[2606:4700:4700::1111]",
        ],
        max_allowlist_entries: 4,
        max_requests_per_turn: 2,
    };
    const SCOPE: &str = "mail:act";
    type Guard = AgentEgressDomainPinGuard<'static>;

    fn live() -> Live<'static> {
        Live {
            binding: Binding {
                tenant_id: 1,
                agent_id: "assistant",
                user_id: ActorId::new(2).unwrap(),
                generation: Generation(3),
            },
            kill_switch: false,
            revoked: false,
            eligible: true,
            turn_id: 1,
            policy: POLICY,
        }
    }

    fn grant() -> Grant<'static> {
        Grant {
            binding: live().binding,
            grant_id: "00000000-0000-0000-0000-000000000004",
            required_scope: SCOPE,
            ceiling: POLICY,
        }
    }

    fn guard() -> Guard {
        Guard::new(1, &[grant()]).unwrap()
    }

    fn caller(scopes: &BTreeSet<String>) -> Caller<'_> {
        let key = live().binding;
        Caller {
            domain: Some(key.tenant_id),
            user: key.user_id,
            generation: key.generation,
            direct: true,
            agent: key,
            grant_id: grant().grant_id,
            scopes,
        }
    }

    fn admit<'g>(
        g: &'g mut Guard,
        evidence: Live<'_>,
        now: i64,
        url: &str,
    ) -> Result<Admission<'g, 'static>, Denial> {
        let scopes = BTreeSet::from([SCOPE.to_owned()]);
        g.check(evidence, now, url, || Ok(caller(&scopes)))
    }

    fn send(
        g: &mut Guard,
        evidence: Live<'_>,
        now: i64,
        dns: Resolution<'_>,
    ) -> Result<(), Denial> {
        admit(g, evidence, now, URL)?.dispatch(dns, |_, _| Ok(()))
    }

    #[test]
    fn roster_requires_unique_bounded_identities_and_known_scopes() {
        let key = live().binding;
        for binding in [
            Binding {
                tenant_id: 2,
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                agent_id: "",
                ..key
            },
            Binding {
                agent_id: "*",
                ..key
            },
            Binding {
                agent_id: "bad\u{115f}",
                ..key
            },
            Binding {
                agent_id: &"x".repeat(513),
                ..key
            },
        ] {
            assert!(matches!(
                AgentEgressDomainPinGuard::new(1, &[Grant { binding, ..grant() }]),
                Err(WrongBinding)
            ));
        }
        assert!(matches!(Guard::new(0, &[grant()]), Err(WrongBinding)));
        assert!(matches!(Guard::new(1, &[]), Err(WrongBinding)));
        assert!(matches!(Guard::new(1, &[grant(); 2]), Err(WrongBinding)));
        assert!(matches!(
            Guard::new(1, &[grant(); MAX_TENANT_BINDINGS + 1]),
            Err(Capacity)
        ));
        assert!(matches!(
            Guard::new(
                1,
                &[Grant {
                    grant_id: "",
                    ..grant()
                }]
            ),
            Err(WrongBinding)
        ));
        assert!(matches!(
            Guard::new(
                1,
                &[Grant {
                    required_scope: "users.impersonate",
                    ..grant()
                }]
            ),
            Err(InvalidPolicy)
        ));
    }

    #[test]
    fn only_current_direct_owner_and_sealed_agent_are_eligible() {
        let mut g = guard();
        let scopes = BTreeSet::from([SCOPE.to_owned()]);
        let other = ActorId::new(8).unwrap();
        let key = live().binding;
        for actor in [
            Caller {
                direct: false,
                ..caller(&scopes)
            },
            Caller {
                domain: None,
                ..caller(&scopes)
            },
            Caller {
                domain: Some(9),
                ..caller(&scopes)
            },
            Caller {
                user: other,
                ..caller(&scopes)
            },
            Caller {
                generation: Generation(0),
                ..caller(&scopes)
            },
            Caller {
                generation: Generation(4),
                ..caller(&scopes)
            },
            Caller {
                grant_id: "other",
                ..caller(&scopes)
            },
            Caller {
                agent: Binding {
                    tenant_id: 2,
                    ..key
                },
                ..caller(&scopes)
            },
            Caller {
                agent: Binding {
                    user_id: other,
                    ..key
                },
                ..caller(&scopes)
            },
            Caller {
                agent: Binding {
                    generation: Generation(4),
                    ..key
                },
                ..caller(&scopes)
            },
            Caller {
                agent: Binding {
                    agent_id: "Assistant",
                    ..key
                },
                ..caller(&scopes)
            },
            caller(&BTreeSet::from(["mail:read".into()])),
            caller(&BTreeSet::from([SCOPE.into(), "mail:act.extra".into()])),
        ] {
            assert!(matches!(
                g.check(live(), 99, URL, || Ok(actor)),
                Err(Forbidden)
            ));
        }
        assert_eq!(
            send(
                &mut g,
                Live {
                    eligible: false,
                    ..live()
                },
                99,
                DNS
            ),
            Err(Forbidden)
        );
        assert_eq!(send(&mut g, live(), 0, DNS), Ok(()));
    }

    #[test]
    fn clockless_stops_preempt_auth_and_upgrade_only_for_the_full_binding() {
        let key = live().binding;
        let stop = Live {
            eligible: false,
            revoked: true,
            turn_id: 0,
            policy: Policy {
                max_requests_per_turn: 0,
                ..POLICY
            },
            ..live()
        };
        let mut g = guard();
        for binding in [
            Binding {
                tenant_id: 2,
                ..key
            },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..key
            },
            Binding {
                agent_id: "other",
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                generation: Generation(4),
                ..key
            },
        ] {
            let foreign = Live {
                binding,
                kill_switch: true,
                ..stop
            };
            assert_eq!(g.observe(foreign), Err(WrongBinding));
            assert_eq!(g.observe(live()), Ok(()));
            let mut sealed = guard();
            assert_eq!(sealed.observe(stop), Err(Revoked));
            assert_eq!(sealed.observe(foreign), Err(WrongBinding));
            assert_eq!(sealed.observe(live()), Err(Revoked));
        }
        assert!(matches!(
            g.check(stop, -1, "", || unreachable!()),
            Err(Revoked)
        ));
        assert!(matches!(
            g.check(live(), i64::MAX, URL, || unreachable!()),
            Err(Revoked)
        ));
        let killed = Live {
            kill_switch: true,
            ..stop
        };
        assert_eq!(g.observe(killed), Err(KillSwitch));
        assert_eq!(g.observe(stop), Err(KillSwitch));
        assert_eq!(send(&mut g, live(), 0, DNS), Err(KillSwitch));
        assert!(matches!(
            guard().check(killed, i64::MAX, "", || unreachable!()),
            Err(KillSwitch)
        ));
    }

    #[test]
    fn policy_limits_and_narrowing_never_clamp_or_advance_the_clock() {
        let mut g = guard();
        for policy in [
            Policy {
                max_allowlist_entries: 0,
                ..POLICY
            },
            Policy {
                max_allowlist_entries: 3,
                ..POLICY
            },
            Policy {
                max_allowlist_entries: MAX_ALLOWLIST_ENTRIES + 1,
                ..POLICY
            },
            Policy {
                max_requests_per_turn: 0,
                ..POLICY
            },
            Policy {
                max_requests_per_turn: MAX_REQUESTS_PER_TURN + 1,
                ..POLICY
            },
            Policy {
                allowlist: &[],
                ..POLICY
            },
            Policy {
                allowlist: &[HOST, HOST],
                ..POLICY
            },
        ] {
            assert!(matches!(
                Guard::new(
                    1,
                    &[Grant {
                        ceiling: policy,
                        ..grant()
                    }]
                ),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                send(&mut g, Live { policy, ..live() }, 99, DNS),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                max_allowlist_entries: 5,
                ..POLICY
            },
            Policy {
                max_requests_per_turn: 3,
                ..POLICY
            },
            Policy {
                allowlist: &[HOST, "other.example.test"],
                ..POLICY
            },
            Policy {
                allowlist: &["*.hooks.example.test"],
                ..POLICY
            },
            Policy {
                allowlist: &["example.com"],
                ..POLICY
            },
        ] {
            assert_eq!(
                send(&mut g, Live { policy, ..live() }, 99, DNS),
                Err(InvalidPolicy)
            );
        }
        let narrowed = Policy {
            allowlist: &[HOST, "*.cdn.example.com"],
            max_allowlist_entries: 2,
            max_requests_per_turn: 1,
        };
        assert_eq!(
            send(
                &mut g,
                Live {
                    policy: narrowed,
                    ..live()
                },
                0,
                DNS
            ),
            Ok(())
        );
        assert_eq!(
            send(
                &mut g,
                Live {
                    policy: narrowed,
                    ..live()
                },
                0,
                DNS
            ),
            Err(RequestLimit)
        );
        assert!(Policy {
            max_allowlist_entries: MAX_ALLOWLIST_ENTRIES,
            max_requests_per_turn: MAX_REQUESTS_PER_TURN,
            ..POLICY
        }
        .validate(None)
        .is_ok());
    }

    #[test]
    fn exact_hard_caps_fit_and_the_next_turn_reclaims_all_pins() {
        let names: Vec<_> = (0..MAX_ALLOWLIST_ENTRIES)
            .map(|n| format!("host{n}.example.com"))
            .collect();
        let hosts: Vec<_> = names.iter().map(String::as_str).collect();
        let policy = Policy {
            allowlist: &hosts,
            max_allowlist_entries: MAX_ALLOWLIST_ENTRIES,
            max_requests_per_turn: MAX_REQUESTS_PER_TURN,
        };
        let mut g = AgentEgressDomainPinGuard::new(
            1,
            &[Grant {
                ceiling: policy,
                ..grant()
            }],
        )
        .unwrap();
        let scopes = BTreeSet::from([SCOPE.to_owned()]);
        let evidence = Live { policy, ..live() };
        for host in hosts.iter().copied().cycle().take(MAX_REQUESTS_PER_TURN) {
            let raw = format!("https://{host}/");
            let admission = g.check(evidence, 0, &raw, || Ok(caller(&scopes))).unwrap();
            assert_eq!(
                admission.dispatch(Resolution { host, ..DNS }, |_, _| Ok(())),
                Ok(())
            );
        }
        let host = hosts[0];
        let raw = format!("https://{host}/");
        assert!(matches!(
            g.check(evidence, 0, &raw, || Ok(caller(&scopes))),
            Err(RequestLimit)
        ));
        let next = Live {
            turn_id: 2,
            ..evidence
        };
        let admission = g.check(next, 1, &raw, || Ok(caller(&scopes))).unwrap();
        let changed = Resolution {
            host,
            answers: &[OTHER],
            pinned: OTHER,
        };
        assert_eq!(admission.dispatch(changed, |_, _| Ok(())), Ok(()));
        assert_eq!(g.slots[0].turn.pins.len(), 1);
    }

    #[test]
    fn exact_and_wildcard_rules_require_whole_labels() {
        for entry in [
            "",
            "*",
            "*.*",
            "*.com",
            "com",
            ".example.com",
            "*example.com",
            "*.*.example.com",
            "*.8.8.8.8",
            "localhost",
            "*.localhost",
            "x.localhost",
            "metadata.google.internal",
            "a.example.com.",
            "-a.example.com",
            "a-.example.com",
            "a..example.com",
            "EXAMPLE.COM",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "a%2eexample.com",
            "010.010.010.010",
            "134744072",
            "0x08080808",
            &format!("{}.example.com", "a".repeat(64)),
        ] {
            assert_eq!(
                Policy {
                    allowlist: &[entry],
                    ..POLICY
                }
                .validate(None),
                Err(InvalidPolicy)
            );
        }
        for raw in [
            "https://example.com",
            "https://myexample.com",
            "https://api.example.com.evil.test",
            "https://other.hooks.example.test",
            "https://myhooks.example.test",
            "https://a..example.com",
            "https://-x.example.com",
            "https://*.example.com",
        ] {
            assert!(matches!(destination(raw, POLICY), Err(Destination)));
        }
        for raw in [
            "https://hooks.example.test",
            "HTTPS://API.EXAMPLE.COM:443/a%20b?c=1",
            "https://a.b.example.com/",
        ] {
            assert!(destination(raw, POLICY).is_ok());
        }
    }

    #[test]
    fn reject_authority_aliases_unsafe_text_and_oversize_input_before_dns() {
        for raw in [
            "http://api.example.com",
            "//api.example.com",
            "https:///api.example.com",
            "https://api.example.com:8443",
            "https://api.example.com:",
            "https://api.example.com:0443",
            "https://@api.example.com",
            "https://x@api.example.com",
            "https://api.example.com#",
            "https://api.example.com.",
            "https://%61pi.example.com",
            "https://a\\@api.example.com",
            "https://010.010.010.010",
            "https://134744072",
            "https://0x08080808",
            "https://8.526344",
            "https://8.8.8.8.",
            "https://api.example.com/%",
            "https://api.example.com/%zz",
            "https://api.example.com/%0c",
            "https://api.example.com/%5c",
            "https://api.example.com/%C2%A0",
            "https://api.example.com/%EF%B8%8F",
        ] {
            assert!(matches!(destination(raw, POLICY), Err(Destination)));
        }
        for c in [
            '\u{c}',
            '\u{80}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(matches!(
                destination(&format!("{URL}{c}"), POLICY),
                Err(Destination)
            ));
        }
        let mut raw = format!("{URL}{}", "a".repeat(MAX_URL_BYTES - URL.len()));
        assert!(destination(&raw, POLICY).is_ok());
        raw.push('a');
        assert!(matches!(destination(&raw, POLICY), Err(Destination)));
    }

    #[test]
    fn private_literals_and_one_bad_answer_deny_the_whole_set() {
        let mut g = guard();
        for raw in [
            "0.1.2.3",
            "10.0.0.1",
            "127.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.169.254",
            "169.254.1.1",
            "168.63.129.16",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            let host = match ip {
                IpAddr::V4(addr) => addr.to_string(),
                IpAddr::V6(addr) => Host::<String>::Ipv6(addr).to_string(),
            };
            let policy = Policy {
                allowlist: &[&host],
                ..POLICY
            };
            assert_eq!(policy.validate(None), Err(InvalidPolicy));
            assert!(matches!(
                destination(&format!("https://{host}/"), policy),
                Err(Destination)
            ));
            let dns = Resolution {
                answers: &[IP, ip],
                ..DNS
            };
            assert_eq!(
                admit(&mut g, live(), 99, URL)
                    .unwrap()
                    .dispatch(dns, |_, _| unreachable!()),
                Err(Destination)
            );
        }
        assert_eq!(send(&mut g, live(), 0, DNS), Ok(()));
    }

    #[test]
    fn resolution_is_complete_host_bound_and_canonical_at_handoff() {
        let mut g = guard();
        for dns in [
            Resolution {
                answers: &[],
                ..DNS
            },
            Resolution {
                answers: &[IP; MAX_DNS_ANSWERS + 1],
                ..DNS
            },
            Resolution {
                host: "other.example.com",
                ..DNS
            },
            Resolution {
                pinned: OTHER,
                ..DNS
            },
        ] {
            assert_eq!(send(&mut g, live(), 42, dns), Err(Destination));
        }
        let admission = admit(&mut g, live(), 0, URL).unwrap();
        assert!(admission.host() == Ok(HOST));
        let mapped = Resolution {
            pinned: "::ffff:8.8.8.8".parse().unwrap(),
            ..DNS
        };
        assert_eq!(
            admission.dispatch(mapped, |url, peer| {
                assert!(url.as_str() == URL);
                assert!(peer == SocketAddr::new(IP, 443));
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(
            send(
                &mut g,
                live(),
                0,
                Resolution {
                    answers: &[IP; MAX_DNS_ANSWERS],
                    ..DNS
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn literal_can_only_dial_itself() {
        for (host, ip) in [
            ("8.8.8.8", IP),
            (
                "[2606:4700:4700::1111]",
                "2606:4700:4700::1111".parse().unwrap(),
            ),
        ] {
            let mut g = guard();
            let raw = format!("https://{host}:443/");
            let dns = Resolution {
                host,
                answers: &[ip],
                pinned: ip,
            };
            for bad in [
                Resolution {
                    answers: &[OTHER],
                    pinned: OTHER,
                    ..dns
                },
                Resolution {
                    answers: &[ip, OTHER],
                    ..dns
                },
            ] {
                assert_eq!(
                    admit(&mut g, live(), 7, &raw)
                        .unwrap()
                        .dispatch(bad, |_, _| unreachable!()),
                    Err(Destination)
                );
            }
            assert_eq!(
                admit(&mut g, live(), 0, &raw)
                    .unwrap()
                    .dispatch(dns, |_, peer| {
                        assert!(peer.ip() == ip);
                        Ok(())
                    }),
                Ok(())
            );
        }
    }

    #[test]
    fn failed_sends_spend_and_lock_the_pin_until_a_valid_next_turn() {
        let mut g = guard();
        let next = Live {
            turn_id: 2,
            ..live()
        };
        let changed = Resolution {
            answers: &[IP, OTHER],
            pinned: OTHER,
            ..DNS
        };
        for turn_id in [0, 2, u64::MAX] {
            assert_eq!(
                send(&mut g, Live { turn_id, ..live() }, 99, DNS),
                Err(InvalidTurn)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(send(&mut g, live(), now, DNS), Err(InvalidTime));
        }
        assert_eq!(
            admit(&mut g, live(), 7, URL)
                .unwrap()
                .dispatch(DNS, |_, _| Err(Forbidden)),
            Err(Transport)
        );
        assert_eq!(send(&mut g, live(), 6, DNS), Err(InvalidTime));
        assert_eq!(
            send(
                &mut g,
                next,
                99,
                Resolution {
                    answers: &[],
                    ..DNS
                }
            ),
            Err(Destination)
        );
        assert_eq!(send(&mut g, live(), 8, changed), Err(Destination));
        assert_eq!(send(&mut g, live(), 7, DNS), Ok(()));
        assert_eq!(send(&mut g, live(), 99, DNS), Err(RequestLimit));
        assert_eq!(send(&mut g, next, 8, changed), Ok(()));
        assert_eq!(send(&mut g, live(), 8, DNS), Err(InvalidTurn));
        assert_eq!(send(&mut g, next, 8, DNS), Err(Destination));
        assert_eq!(send(&mut g, next, 8, changed), Ok(()));
    }

    #[test]
    fn separate_hosts_and_users_do_not_share_pins_clocks_or_fences() {
        let second = Grant {
            grant_id: "00000000-0000-0000-0000-000000000005",
            binding: Binding {
                user_id: ActorId::new(6).unwrap(),
                ..live().binding
            },
            ..grant()
        };
        let mut g = Guard::new(1, &[grant(), second]).unwrap();
        assert_eq!(send(&mut g, live(), 88, DNS), Ok(()));
        let other = Resolution {
            host: "cdn.example.com",
            answers: &[OTHER],
            pinned: OTHER,
        };
        assert_eq!(
            admit(&mut g, live(), 88, "https://cdn.example.com")
                .unwrap()
                .dispatch(other, |_, _| Ok(())),
            Ok(())
        );
        assert_eq!(send(&mut g, live(), 88, DNS), Err(RequestLimit));
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..live()
            }),
            Err(Revoked)
        );
        let scopes = BTreeSet::from([SCOPE.to_owned()]);
        let evidence = Live {
            binding: second.binding,
            ..live()
        };
        let second_caller = Caller {
            user: second.binding.user_id,
            agent: second.binding,
            grant_id: second.grant_id,
            ..caller(&scopes)
        };
        let admission = g.check(evidence, 0, URL, || Ok(second_caller)).unwrap();
        assert_eq!(
            admission.dispatch(
                Resolution {
                    host: HOST,
                    ..other
                },
                |_, _| Ok(())
            ),
            Ok(())
        );
    }
}
