//! Serialize checks and clockless events through one guard per policy generation.
//! Keep tightened limits and terminal observations even on denial. After state
//! loss require a fresh approved generation. The route owns target checks and
//! audit and must return a uniform external refusal.
//!
//! The transport supplies the actual socket peer. A pinned proxy must overwrite
//! X-Forwarded-For with one client literal. Never select a hop from a chain.
#![forbid(unsafe_code)]

pub use crate::admin_api_ip_allow_guard::{Binding, MAX_CIDRS};
use crate::{just_in_time_approval_guard::Role, roles::ALL_PERMISSIONS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::{collections::BTreeSet, net::IpAddr};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const SECURITY: &str = "security";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Disabled,
}

#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_cidrs: usize,
    pub cidrs: &'a [&'a str],
    pub allow_open: bool,
    /// Adding or changing a hop requires a new generation. Removal is final.
    pub trusted_proxy: Option<IpAddr>,
}

/// Authenticated facts and the complete permission set required by the route.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub policy: Policy<'a>,
    pub peer: IpAddr,
    pub required_permissions: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// All field occurrences in wire order, without filtering or truncation.
    pub x_forwarded_for: &'a [&'a [u8]],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    Capacity,
}

// Only the sealed principals supply this projection in production.
struct Session<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global: bool,
}

impl Session<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64, required: &[&str]) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // A second assignment can splice an OU grant with unrestricted reach.
        // Role::new uses the parity-tested PERM_CLASSES mirror for shared reads.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > ALL_PERMISSIONS.len()
            || required.len() > self.permissions.len()
            || Role::new(SECURITY, required).is_err()
            || self
                .permissions
                .iter()
                .any(|p| p == "users.impersonate" || Role::new(SECURITY, &[p.as_str()]).is_err())
            || required.iter().any(|&p| !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn source(ip: IpAddr) -> Option<IpAddr> {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return None;
    }
    Some(ip)
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Network {
    ipv6: bool,
    first: u128,
    last: u128,
}

impl Network {
    fn parse(raw: &str) -> Option<Self> {
        // Longest mixed IPv6 literal plus "/128". IpAddr rejects padded,
        // abbreviated and integer IPv4 spellings, zones, ports and whitespace.
        if raw.len() > 49 {
            return None;
        }
        let (host, bits) = raw.split_once('/')?;
        if bits.len() > 3
            || (bits.len() > 1 && bits.starts_with('0'))
            || !bits.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let original = host.parse::<IpAddr>().ok()?;
        let ip = original.to_canonical();
        let mut prefix = bits.parse::<u32>().ok()?;
        if original != ip {
            prefix = prefix.checked_sub(96)?;
        }
        let width = if ip.is_ipv6() { u128::BITS } else { u32::BITS };
        let host_bits = width.checked_sub(prefix)?;
        let mask = if host_bits == u128::BITS {
            u128::MAX
        } else {
            1u128.checked_shl(host_bits)?.checked_sub(1)?
        };
        let first = number(ip);
        if first & mask != 0 {
            return None;
        }
        Some(Self {
            ipv6: ip.is_ipv6(),
            first,
            last: first | mask,
        })
    }

    fn contains(self, ip: IpAddr) -> bool {
        self.ipv6 == ip.is_ipv6() && (self.first..=self.last).contains(&number(ip))
    }

    fn open(self) -> bool {
        let end = if self.ipv6 {
            u128::MAX
        } else {
            u128::from(u32::MAX)
        };
        self.first == 0 && self.last == end
    }
}

fn networks(cidrs: &[&str], allow_open: bool) -> Result<Vec<Network>, Denial> {
    let mut ranges = Vec::new();
    ranges
        .try_reserve(cidrs.len())
        .map_err(|_| Denial::Capacity)?;
    for raw in cidrs {
        ranges.push(Network::parse(raw).ok_or(Denial::InvalidPolicy)?);
    }
    ranges.sort_unstable();
    if ranges
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a == b))
    {
        return Err(Denial::InvalidPolicy);
    }
    // Merge adjacent and overlapping ranges so split default routes are
    // subject to the same rule as /0, even across mapped IPv4 spellings.
    ranges.dedup_by(|next, prior| {
        if next.ipv6 != prior.ipv6 || next.first.saturating_sub(prior.last) > 1 {
            return false;
        }
        prior.last = prior.last.max(next.last);
        true
    });
    if !allow_open && ranges.iter().any(|net| net.open()) {
        return Err(Denial::InvalidPolicy);
    }
    Ok(ranges)
}

// Both inputs are sorted disjoint ranges. An intersection can fragment even
// when each input fits the cap. Never truncate it or widen it to a prefix.
fn intersect(held: &[Network], live: &[Network], cap: usize) -> Result<Vec<Network>, Denial> {
    let mut result = Vec::new();
    result.try_reserve(cap).map_err(|_| Denial::Capacity)?;
    let mut left = held.iter().peekable();
    let mut right = live.iter().peekable();
    while let (Some(&a), Some(&b)) = (left.peek(), right.peek()) {
        let first = a.first.max(b.first);
        let last = a.last.min(b.last);
        if a.ipv6 == b.ipv6 && first <= last {
            if result.len() == cap {
                return Err(Denial::InvalidPolicy);
            }
            result.push(Network {
                ipv6: a.ipv6,
                first,
                last,
            });
        }
        if (a.ipv6, a.last) <= (b.ipv6, b.last) {
            left.next();
        } else {
            right.next();
        }
    }
    if result.is_empty() {
        return Err(Denial::InvalidPolicy);
    }
    Ok(result)
}

struct Floor {
    max_cidrs: usize,
    ranges: Vec<Network>,
    allow_open: bool,
    proxy: Option<IpAddr>,
    forwarding: bool,
}

impl Floor {
    fn evaluate(live: Policy<'_>, held: Option<&Self>) -> Result<Self, Denial> {
        let max_cidrs = held.map_or(live.max_cidrs, |h| h.max_cidrs.min(live.max_cidrs));
        let allow_open = live.allow_open && held.is_none_or(|h| h.allow_open);
        if !(1..=MAX_CIDRS).contains(&live.max_cidrs)
            || live.cidrs.is_empty()
            || live.cidrs.len() > max_cidrs
        {
            return Err(Denial::InvalidPolicy);
        }
        let pin = match live.trusted_proxy {
            Some(ip) => Some(source(ip).ok_or(Denial::InvalidPolicy)?),
            None => None,
        };
        if pin.is_some() && held.is_some_and(|h| h.proxy != pin) {
            return Err(Denial::InvalidPolicy);
        }
        let mut ranges = networks(live.cidrs, allow_open)?;
        if let Some(h) = held {
            ranges = intersect(&h.ranges, &ranges, max_cidrs)?;
        }
        Ok(Self {
            max_cidrs,
            ranges,
            allow_open,
            proxy: held.map_or(pin, |h| h.proxy),
            forwarding: pin.is_some() && held.is_none_or(|h| h.forwarding),
        })
    }

    fn check_source(&self, peer: IpAddr, forwarded: &[&[u8]]) -> Result<(), Denial> {
        let peer = source(peer).ok_or(Denial::Forbidden)?;
        let client = if self.proxy == Some(peer) {
            // Even an allowlisted proxy cannot fall back to its own address
            // after trust is withdrawn or a forwarded field is malformed.
            let [raw] = forwarded else {
                return Err(Denial::Forbidden);
            };
            if !self.forwarding || raw.len() > 45 {
                return Err(Denial::Forbidden);
            }
            std::str::from_utf8(raw)
                .ok()
                .and_then(|s| s.parse().ok())
                .and_then(source)
                .filter(|&ip| ip != peer)
                .ok_or(Denial::Forbidden)?
        } else {
            peer
        };
        if self.ranges.iter().any(|range| range.contains(client)) {
            return Ok(());
        }
        Err(Denial::Forbidden)
    }
}

pub struct AdminApiIpAllowlistGuard {
    binding: Binding,
    held_floor: Floor,
    last_now: i64,
    terminal: Option<Denial>,
}

impl AdminApiIpAllowlistGuard {
    pub fn new(binding: Binding, policy: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            held_floor: Floor::evaluate(policy, None)?,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record trusted terminal evidence without a session, clock or policy.
    /// Success never authorizes a request. Quarantine is evaluated per call.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.state == State::Revoked, Denial::Revoked),
            (evidence.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh principals from the same session and trusted Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.attempt(live, request, now, |tenant, required| {
            Session {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
                global: !admin.global_permissions().is_empty(),
            }
            .authorize(tenant, required)?;
            if admin.refused_for_scope(required) {
                return Err(Denial::Forbidden);
            }
            Ok(())
        })
    }

    fn attempt(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64, &[&str]) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live.evidence)?;
        authorize(self.binding.tenant_id, live.required_permissions)?;
        if live.evidence.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Commit only a complete, nonempty intersection. A denied source
        // must still see the tighter policy on every subsequent attempt.
        self.held_floor = Floor::evaluate(live.policy, Some(&self.held_floor))?;
        self.last_now = now;
        self.held_floor
            .check_source(live.peer, request.x_forwarded_for)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use AdminApiIpAllowlistGuard as Guard;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 5,
        generation: Generation(3),
    };
    const ACTIVE: Evidence = Evidence {
        binding: BINDING,
        state: State::Active,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
    };
    const PROXY: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    const POLICY: Policy<'static> = Policy {
        max_cidrs: 4,
        cidrs: &["192.0.2.0/24", "2001:db8::/32"],
        allow_open: false,
        trusted_proxy: Some(PROXY),
    };
    const LIVE: Live<'static> = Live {
        evidence: ACTIVE,
        policy: POLICY,
        peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        required_permissions: &["access.policy_write"],
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        x_forwarded_for: &[],
    };

    fn ip(raw: &str) -> IpAddr {
        raw.parse().unwrap()
    }

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn check(g: &mut Guard, live: Live<'_>, now: i64) -> Result<(), Denial> {
        g.attempt(live, REQUEST, now, |_, _| Ok(()))
    }

    fn with_policy(policy: Policy<'_>) -> Live<'_> {
        Live { policy, ..LIVE }
    }

    fn session<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Session<'a> {
        let identity = (ActorId::new(9).unwrap(), Generation(8));
        Session {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(classes),
            permissions,
            global: false,
        }
    }

    #[test]
    fn only_one_direct_tenant_role_with_exact_security_permissions() {
        let security = BTreeSet::from([SECURITY.into()]);
        let permissions = BTreeSet::from(["users.read".into(), "access.policy_write".into()]);
        let base = || session(&security, &permissions);
        let required = ["users.read", "access.policy_write"];
        assert_eq!(base().authorize(7, &required), Ok(()));
        assert_eq!(base().authorize(7, LIVE.required_permissions), Ok(()));
        let mixed = BTreeSet::from([SECURITY.into(), "audit".into()]);
        let audit = BTreeSet::from(["audit".into()]);
        let zero = (base().user.0, Generation(0));
        for s in [
            Session {
                domain: None,
                ..base()
            },
            Session {
                domain: Some(8),
                ..base()
            },
            Session {
                direct: false,
                ..base()
            },
            Session {
                admin: (ActorId::new(10).unwrap(), base().user.1),
                ..base()
            },
            Session {
                admin: (base().user.0, Generation(9)),
                ..base()
            },
            Session {
                user: zero,
                admin: zero,
                ..base()
            },
            Session {
                admin_scope: None,
                ..base()
            },
            Session {
                admin_scope: Some(8),
                ..base()
            },
            Session { roles: 0, ..base() },
            Session { roles: 2, ..base() },
            Session {
                unconfined: false,
                ..base()
            },
            Session {
                global: true,
                ..base()
            },
            Session {
                classes: None,
                ..base()
            },
            Session {
                classes: Some(&mixed),
                ..base()
            },
            Session {
                classes: Some(&audit),
                ..base()
            },
        ] {
            assert_eq!(s.authorize(7, &required), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "system.config",
            "unknown",
        ] {
            let mut bad = permissions.clone();
            bad.insert(extra.into());
            assert_eq!(
                session(&security, &bad).authorize(7, &required),
                Err(Forbidden)
            );
        }
        for invalid in [
            &[][..],
            &["users.read", "users.read"],
            &["users.impersonate"],
            &["security.write"],
            &["access.policy_write", "users.read", "security.write"],
        ] {
            assert_eq!(base().authorize(7, invalid), Err(Forbidden));
        }
    }

    #[test]
    fn foreign_requests_and_events_cannot_set_or_read_latches() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                policy_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding, POLICY), Err(Forbidden)));
        }
        let compromised = Evidence {
            compromised: true,
            ..ACTIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                policy_id: 6,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..REQUEST };
            let event = Evidence {
                binding,
                ..compromised
            };
            let live = Live {
                evidence: compromised,
                ..LIVE
            };
            let unreachable = |_: i64, _: &[&str]| unreachable!();
            assert_eq!(g.attempt(live, foreign, 0, unreachable), Err(Forbidden));
            assert_eq!(g.observe(event), Err(Forbidden));
            assert_eq!(check(&mut g, LIVE, 0), Ok(()));
            let quarantine = Live {
                evidence: Evidence {
                    state: State::Quarantined,
                    ..ACTIVE
                },
                ..LIVE
            };
            assert_eq!(
                g.attempt(quarantine, foreign, 0, unreachable),
                Err(Forbidden)
            );
            assert_eq!(g.observe(compromised), Err(Compromised));
            assert_eq!(g.observe(event), Err(Forbidden));
            assert_eq!(g.attempt(LIVE, foreign, 0, unreachable), Err(Forbidden));
            let foreign_live = Live {
                evidence: event,
                ..LIVE
            };
            assert_eq!(check(&mut g, foreign_live, 0), Err(Forbidden));
        }
    }

    #[test]
    fn terminal_priority_survives_bad_clock_policy_and_absent_authority() {
        let mut g = guard();
        for (evidence, reason) in [
            (
                Evidence {
                    state: State::Disabled,
                    ..ACTIVE
                },
                Disabled,
            ),
            (
                Evidence {
                    state: State::Revoked,
                    ..ACTIVE
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    state: State::Revoked,
                    ..ACTIVE
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..ACTIVE
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..ACTIVE
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..ACTIVE
                },
                LegalHold,
            ),
        ] {
            let live = Live {
                evidence,
                policy: Policy {
                    cidrs: &[],
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.attempt(live, REQUEST, -1, |_, _| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(ACTIVE), Err(reason));
            assert_eq!(check(&mut g, LIVE, i64::MAX), Err(reason));
        }
        assert_eq!(
            g.observe(Evidence {
                compromised: true,
                ..ACTIVE
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_source() {
        let mut g = guard();
        let quarantine = Evidence {
            state: State::Quarantined,
            ..ACTIVE
        };
        assert_eq!(g.observe(quarantine), Ok(()));
        for evidence in [quarantine, ACTIVE] {
            let live = Live {
                evidence,
                policy: Policy {
                    max_cidrs: 0,
                    ..POLICY
                },
                peer: PROXY,
                ..LIVE
            };
            for now in [0, -1, i64::MAX] {
                let mut called = false;
                assert_eq!(
                    g.attempt(live, REQUEST, now, |tenant, keys| {
                        called = true;
                        assert_eq!(tenant, BINDING.tenant_id);
                        assert_eq!(keys, LIVE.required_permissions);
                        Err(Forbidden)
                    }),
                    Err(Forbidden)
                );
                assert!(called);
            }
        }
        let live = Live {
            evidence: quarantine,
            ..LIVE
        };
        assert_eq!(check(&mut g, live, 2), Err(Quarantined));
        assert_eq!(check(&mut g, LIVE, 0), Ok(()));
    }

    fn forwarded(g: &mut Guard, live: Live<'_>, fields: &[&[u8]], now: i64) -> Result<(), Denial> {
        let request = Request {
            x_forwarded_for: fields,
            ..REQUEST
        };
        g.attempt(live, request, now, |_, _| Ok(()))
    }

    #[test]
    fn only_the_canonical_pinned_peer_can_supply_one_client_literal() {
        let mut g = guard();
        let untrusted = Live {
            peer: ip("198.51.100.2"),
            ..LIVE
        };
        let proxy = Live {
            peer: ip("::ffff:198.51.100.1"),
            ..LIVE
        };
        assert_eq!(
            forwarded(&mut g, untrusted, &[b"192.0.2.7"], 0),
            Err(Forbidden)
        );
        assert_eq!(forwarded(&mut g, LIVE, &[b"\xff", &[0; 100]], 0), Ok(()));
        for raw in ["192.0.2.7", "::ffff:c000:207", "2001:db8::1"] {
            assert_eq!(forwarded(&mut g, proxy, &[raw.as_bytes()], 0), Ok(()));
        }
        assert_eq!(check(&mut g, proxy, 0), Err(Forbidden));
        assert_eq!(
            forwarded(&mut g, proxy, &[b"192.0.2.7", b"192.0.2.7"], 0),
            Err(Forbidden)
        );
        for bad in [
            "",
            "198.51.100.2",
            "192.0.2.7, 198.51.100.2",
            "198.51.100.2,192.0.2.7",
            "192.0.2.7:443",
            "192.0.02.7",
            " 192.0.2.7",
            "192.0.2.7\r\n",
            "2001:db8::1%3",
            "[2001:db8::1]",
            "-0.0",
            &"1".repeat(46),
        ] {
            assert_eq!(
                forwarded(&mut g, proxy, &[bad.as_bytes()], 0),
                Err(Forbidden)
            );
        }
        assert_eq!(forwarded(&mut g, proxy, &[b"\xff"], 0), Err(Forbidden));
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("192.0.2.7{c}");
            assert_eq!(
                forwarded(&mut g, proxy, &[bad.as_bytes()], 0),
                Err(Forbidden)
            );
            assert!(Network::parse(&format!("{bad}/32")).is_none());
        }
    }

    #[test]
    fn stale_pin_cannot_restore_forwarding_or_allow_direct_proxy_fallback() {
        let policy = Policy {
            cidrs: &["192.0.2.0/24", "198.51.100.1/32"],
            trusted_proxy: Some(ip("::ffff:198.51.100.1")),
            ..POLICY
        };
        let mut g = Guard::new(BINDING, policy).unwrap();
        let proxy = Live {
            policy,
            peer: PROXY,
            ..LIVE
        };
        assert_eq!(check(&mut g, proxy, 0), Err(Forbidden));
        assert_eq!(
            forwarded(&mut g, proxy, &[b"198.51.100.1"], 0),
            Err(Forbidden)
        );
        assert_eq!(forwarded(&mut g, proxy, &[b"192.0.2.7"], 0), Ok(()));
        let changed = Policy {
            trusted_proxy: Some(LIVE.peer),
            ..policy
        };
        assert_eq!(check(&mut g, with_policy(changed), 8), Err(InvalidPolicy));
        let removed = Policy {
            trusted_proxy: None,
            ..policy
        };
        assert_eq!(check(&mut g, with_policy(removed), 1), Ok(()));
        assert_eq!(forwarded(&mut g, proxy, &[b"192.0.2.7"], 2), Err(Forbidden));
        assert_eq!(check(&mut g, proxy, 2), Err(Forbidden));
        let mut direct = Guard::new(BINDING, removed).unwrap();
        assert_eq!(
            forwarded(&mut direct, proxy, &[b"192.0.2.7"], 0),
            Err(InvalidPolicy)
        );
    }

    #[test]
    fn stricter_flags_cap_and_networks_survive_denied_source_and_stale_policy() {
        let loose = Policy {
            allow_open: true,
            ..POLICY
        };
        let mut g = Guard::new(BINDING, loose).unwrap();
        let strict = Policy {
            max_cidrs: 2,
            cidrs: &["::ffff:192.0.2.128/121"],
            ..POLICY
        };
        assert_eq!(check(&mut g, with_policy(strict), 5), Err(Forbidden));
        let stale = with_policy(loose);
        assert_eq!(check(&mut g, stale, 6), Err(Forbidden));
        let inside = Live {
            peer: ip("::ffff:192.0.2.128"),
            ..stale
        };
        assert_eq!(check(&mut g, inside, 6), Ok(()));
        assert_eq!(check(&mut g, stale, 7), Err(Forbidden));
        for cidrs in [
            &["0.0.0.0/0"][..],
            &["::ffff:0.0.0.0/96"],
            &["0.0.0.0/1", "128.0.0.0/1"],
            &["192.0.2.0/24", "::/0"],
            &["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"],
        ] {
            let policy = Policy { cidrs, ..loose };
            assert_eq!(
                check(&mut g, Live { policy, ..inside }, 100),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(check(&mut g, inside, 7), Ok(()));
    }

    #[test]
    fn disjoint_or_invalid_inputs_cannot_poison_any_floor_or_clock() {
        let initial = Policy {
            cidrs: &["0.0.0.0/0"],
            allow_open: true,
            ..POLICY
        };
        let mut g = Guard::new(BINDING, initial).unwrap();
        let proxy = Live {
            policy: initial,
            peer: PROXY,
            ..LIVE
        };
        let through = |g: &mut Guard, now| forwarded(g, proxy, &[b"192.0.2.7"], now);
        assert_eq!(through(&mut g, 0), Ok(()));
        let tight = Policy {
            max_cidrs: 1,
            cidrs: &["192.0.2.0/25"],
            trusted_proxy: None,
            allow_open: false,
        };
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(check(&mut g, with_policy(tight), now), Err(InvalidTime));
        }
        for policy in [
            Policy {
                cidrs: &["2001:db8::/32"],
                ..tight
            },
            Policy {
                cidrs: &["192.0.2.7/24"],
                ..tight
            },
            Policy {
                max_cidrs: usize::MAX,
                ..tight
            },
            Policy {
                trusted_proxy: Some(ip("::")),
                ..tight
            },
        ] {
            assert_eq!(check(&mut g, with_policy(policy), 100), Err(InvalidPolicy));
            assert_eq!(through(&mut g, 1), Ok(()));
            assert_eq!(g.held_floor.max_cidrs, initial.max_cidrs);
        }
        assert_eq!(check(&mut g, with_policy(tight), 2), Ok(()));
        let disjoint = Policy {
            cidrs: &["192.0.2.128/25"],
            ..tight
        };
        assert_eq!(check(&mut g, with_policy(disjoint), 99), Err(InvalidPolicy));
        for now in [1, 2, MAX_UNIX_SECONDS] {
            let expected = if now < 2 { Err(InvalidTime) } else { Ok(()) };
            assert_eq!(check(&mut g, with_policy(tight), now), expected);
        }
    }

    #[test]
    fn intersection_over_a_tighter_cap_never_truncates_or_fills_a_gap() {
        let held = Policy {
            cidrs: &["192.0.2.7/32", "192.0.2.9/32"],
            ..POLICY
        };
        let mut g = Guard::new(BINDING, held).unwrap();
        let broad = Policy {
            max_cidrs: 1,
            cidrs: &["192.0.2.0/24"],
            ..POLICY
        };
        assert_eq!(check(&mut g, with_policy(broad), 99), Err(InvalidPolicy));
        for raw in ["192.0.2.7", "192.0.2.9"] {
            let live = Live {
                peer: ip(raw),
                ..with_policy(held)
            };
            assert_eq!(check(&mut g, live, 1), Ok(()));
        }
        let gap = Live {
            peer: ip("192.0.2.8"),
            ..LIVE
        };
        assert_eq!(check(&mut g, gap, 1), Err(Forbidden));
    }

    #[test]
    fn intersection_preserves_both_families_boundaries_and_holes() {
        let mut g = guard();
        let policy = Policy {
            cidrs: &[
                "2001:db8:1::/127",
                "192.0.2.8/31",
                "::ffff:c000:207/128",
                "192.0.2.11/32",
            ],
            ..POLICY
        };
        assert_eq!(check(&mut g, with_policy(policy), 0), Ok(()));
        for raw in [
            "192.0.2.7",
            "::ffff:192.0.2.8",
            "192.0.2.9",
            "192.0.2.11",
            "2001:db8:1::1",
        ] {
            let live = Live {
                peer: ip(raw),
                ..LIVE
            };
            assert_eq!(check(&mut g, live, 1), Ok(()));
        }
        for raw in [
            "192.0.2.6",
            "192.0.2.10",
            "192.0.2.12",
            "2001:db8:1::2",
            "::192.0.2.8",
        ] {
            let live = Live {
                peer: ip(raw),
                ..LIVE
            };
            assert_eq!(check(&mut g, live, 1), Err(Forbidden));
        }
    }

    #[test]
    fn malformed_duplicates_and_excessive_inputs_fail_as_a_whole() {
        for raw in [
            "",
            "192.0.2.7",
            "192.0.2.0/33",
            "192.0.2.0/024",
            "192.0.2.0/+24",
            "192.0.02.0/24",
            "192.0.2.0/24/0",
            "192.0.2.0/24 ",
            "::/129",
            "2001:db8::1/64",
            "::ffff:0.0.0.0/95",
            "::ffff:192.0.2.0/120",
            &"0".repeat(50),
        ] {
            let policy = Policy {
                cidrs: &["192.0.2.0/24", raw],
                ..POLICY
            };
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
        }
        for policy in [
            Policy {
                max_cidrs: 0,
                ..POLICY
            },
            Policy {
                max_cidrs: 1,
                ..POLICY
            },
            Policy {
                max_cidrs: MAX_CIDRS + 1,
                ..POLICY
            },
            Policy {
                cidrs: &[],
                ..POLICY
            },
            Policy {
                cidrs: &["8000::/1", "::/1"],
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
        }
        let raw: Vec<_> = (0..MAX_CIDRS).map(|i| format!("192.0.2.{i}/32")).collect();
        let cidrs: Vec<_> = raw.iter().map(String::as_str).collect();
        let policy = Policy {
            max_cidrs: MAX_CIDRS,
            cidrs: &cidrs,
            ..POLICY
        };
        let mut g = Guard::new(BINDING, policy).unwrap();
        assert_eq!(check(&mut g, Live { policy, ..LIVE }, 0), Ok(()));
    }

    #[test]
    fn explicit_open_access_is_family_specific_and_still_requires_a_source() {
        for cidr in ["0.0.0.0/0", "::ffff:0.0.0.0/96", "::/0"] {
            let policy = Policy {
                allow_open: true,
                cidrs: &[cidr],
                ..POLICY
            };
            let mut g = Guard::new(BINDING, policy).unwrap();
            for raw in ["::ffff:192.0.2.7", "2001:db8::7"] {
                let peer = ip(raw);
                let allowed = peer.to_canonical().is_ipv6() == (cidr == "::/0");
                assert_eq!(
                    check(
                        &mut g,
                        Live {
                            peer,
                            policy,
                            ..LIVE
                        },
                        0
                    )
                    .is_ok(),
                    allowed
                );
            }
            for raw in [
                "0.0.0.0",
                "::ffff:0.0.0.0",
                "::",
                "255.255.255.255",
                "224.0.0.1",
                "ff02::1",
            ] {
                let live = Live {
                    peer: ip(raw),
                    policy,
                    ..LIVE
                };
                assert_eq!(check(&mut g, live, 0), Err(Forbidden));
            }
        }
    }
}
