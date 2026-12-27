//! One in-memory trusted location set per tenant policy generation. Serialize
//! updates, peer checks and terminal events. Resolve live evidence on the
//! server and replay durable fences before serving after a restart. The host
//! still owns route authorization, transaction-time checks and audit.
#![forbid(unsafe_code)]

pub use crate::ip_geo_fence_guard::MAX_CIDRS_PER_TENANT;
use ipnet::IpNet;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

const WRITE: &[&str] = &["security.write", "access.policy_write"];
pub const MAX_NAME_BYTES: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub generation: Generation,
}

/// Server limits for the entire tenant. Prefix lengths refer to canonical
/// addresses. The hard minimums are /8 for IPv4 and /16 for IPv6.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub min_ipv4_prefix: u8,
    pub min_ipv6_prefix: u8,
    pub max_cidrs: usize,
    pub allow_private: bool,
    pub allow_loopback: bool,
    pub allow_link_local: bool,
}

/// Supply terminal evidence even if the policy could not be resolved.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub locked: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
}

/// One explicitly trusted location. Bare IPs denote individual hosts.
/// Names are display metadata only and are discarded after validation.
#[derive(Clone, Copy)]
pub struct TrustedLocation<'a> {
    pub tenant_id: i64,
    pub id: i64,
    pub name: &'a str,
    pub cidrs: &'a [&'a str],
}

/// Fixed internal codes. Return a uniform failure to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Locked,
    Revoked,
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    InvalidLocation,
    InvalidRange,
    Capacity,
    NotTrusted,
}

struct Writer<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn authorize(
        &self,
        tenant: i64,
        actor: (ActorId, Generation),
        permitted: impl FnOnce(&[&str]) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        if self.identity != actor
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || !permitted(WRITE)
            // An unconfined assignment cannot lift another role's OU grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(WRITE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn require_direct_user(
    tenant: i64,
    domain: Option<i64>,
    generation: Generation,
    guest: bool,
    impersonator: Option<ActorId>,
    agent: Option<&str>,
) -> Result<(), Denial> {
    if domain != Some(tenant)
        || generation == Generation(0)
        || guest
        || impersonator.is_some()
        || agent.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
        && name.trim() == name
        && name.chars().any(char::is_alphanumeric)
        && !name.chars().any(|c| {
            c.is_control()
                || (c.is_whitespace() && c != ' ')
                || matches!(c,
                    '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                    | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
                    | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                    | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                    | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
                )
        })
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<Self, Denial> {
        if self.binding != binding
            || !(8..=32).contains(&self.min_ipv4_prefix)
            || !(16..=128).contains(&self.min_ipv6_prefix)
            || !(1..=MAX_CIDRS_PER_TENANT).contains(&self.max_cidrs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn parse(self, text: &str) -> Result<IpNet, Denial> {
        // Longest mixed IPv6 literal plus "/128".
        if text.len() > 49 {
            return Err(Denial::InvalidRange);
        }
        let (host, bits) = match text.split_once('/') {
            Some((host, bits)) => {
                if bits.len() > 3
                    || bits.starts_with('0')
                    || !bits.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(Denial::InvalidRange);
                }
                (
                    host,
                    Some(bits.parse::<u8>().map_err(|_| Denial::InvalidRange)?),
                )
            }
            None => (text, None),
        };
        let raw = host.parse::<IpAddr>().map_err(|_| Denial::InvalidRange)?;
        let ip = raw.to_canonical();
        let prefix = match bits {
            Some(bits) if raw != ip => bits.checked_sub(96).ok_or(Denial::InvalidRange)?,
            Some(bits) => bits,
            None if ip.is_ipv4() => 32,
            None => 128,
        };
        let floor = if ip.is_ipv4() {
            self.min_ipv4_prefix
        } else {
            self.min_ipv6_prefix
        };
        let net = IpNet::new(ip, prefix).map_err(|_| Denial::InvalidRange)?;
        // Never widen a host by masking it, or accept a mapped /96 as /0.
        if prefix < floor || net.network() != ip || !self.allowed(net) {
            return Err(Denial::InvalidRange);
        }
        Ok(net)
    }

    fn allowed(self, net: IpNet) -> bool {
        // Aligned CIDRs intersect iff one contains the other's start. Check
        // both directions, including public-looking supernets of local space.
        let ip = net.network();
        if ip.is_unspecified() || ip.is_multicast() || (ip.is_loopback() && !self.allow_loopback) {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => {
                let contains = |a, b| net.contains(&IpAddr::V4(Ipv4Addr::new(a, b, 0, 0)));
                v4.octets()[0] != 0
                    && !net.contains(&IpAddr::V4(Ipv4Addr::BROADCAST))
                    && (self.allow_private
                        || !(v4.is_private()
                            || contains(10, 0)
                            || contains(172, 16)
                            || contains(192, 168)))
                    && (self.allow_link_local || !(v4.is_link_local() || contains(169, 254)))
            }
            // The /16 floor precludes supernets of ULA, link-local or
            // multicast. Any wider network covering ::1 starts at ::.
            IpAddr::V6(v6) => {
                (self.allow_private || !v6.is_unique_local())
                    && (self.allow_link_local || !v6.is_unicast_link_local())
            }
        }
    }

    fn compile(self, locations: &[TrustedLocation<'_>]) -> Result<Vec<(i64, IpNet)>, Denial> {
        if locations.len() > self.max_cidrs {
            return Err(Denial::Capacity);
        }
        let mut count = 0_usize;
        for location in locations {
            if location.tenant_id != self.binding.tenant_id
                || location.id <= 0
                || location.cidrs.is_empty()
            {
                return Err(Denial::InvalidLocation);
            }
            count = count
                .checked_add(location.cidrs.len())
                .ok_or(Denial::Capacity)?;
            if count > self.max_cidrs {
                return Err(Denial::Capacity);
            }
        }
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(count)
            .map_err(|_| Denial::Capacity)?;
        for location in locations {
            if !valid_name(location.name) || ranges.iter().any(|&(id, _)| id == location.id) {
                return Err(Denial::InvalidLocation);
            }
            for text in location.cidrs {
                ranges.push((location.id, self.parse(text)?));
            }
        }
        Ok(ranges)
    }
}

pub struct LocationNamedRangeGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    installed: Option<Policy>,
    ranges: Vec<(i64, IpNet)>,
}

impl LocationNamedRangeGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
            installed: None,
            ranges: Vec::new(),
        })
    }

    /// Deliver even without a principal or clock. A foreign observation
    /// cannot read or change the first terminal reason for this binding.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.locked {
            Denial::Locked
        } else if live.revoked {
            Denial::Revoked
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn check(
        &mut self,
        live: Live,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Policy, Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        authorize(self.binding.tenant_id)?;
        live.policy
            .ok_or(Denial::InvalidPolicy)?
            .validate(self.binding)
    }

    /// Replace all trusted locations atomically. An empty set clears trust.
    /// Use fresh sealed principals from the same request.
    pub fn set_trusted_locations(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        locations: &[TrustedLocation<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.install(live, locations, now, |tenant| {
            direct(user, tenant)?;
            Writer {
                identity: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .authorize(
                tenant,
                (user.user(), user.generation()),
                |keys| admin.require_any_permission(keys).is_ok(),
                |keys| admin.global_any(keys),
            )
        })
    }

    fn install(
        &mut self,
        live: Live,
        locations: &[TrustedLocation<'_>],
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let policy = self.check(live, now, authorize)?;
        self.ranges = policy.compile(locations)?;
        self.installed = Some(policy);
        self.last_now = now;
        Ok(())
    }

    /// Only Ok confirms the verified connection peer for this location ID.
    /// Changed limits require a fresh validated snapshot before any match.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        location_id: i64,
        peer: IpAddr,
        now: i64,
    ) -> Result<(), Denial> {
        self.match_peer(live, location_id, peer, now, |tenant| direct(user, tenant))
    }

    fn match_peer(
        &mut self,
        live: Live,
        location_id: i64,
        peer: IpAddr,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let policy = self.check(live, now, authorize)?;
        if self.installed != Some(policy) {
            return Err(Denial::InvalidPolicy);
        }
        let ip = peer.to_canonical();
        if location_id <= 0
            || !self
                .ranges
                .iter()
                .any(|(id, net)| *id == location_id && net.contains(&ip))
        {
            return Err(Denial::NotTrusted);
        }
        self.last_now = now;
        Ok(())
    }
}

fn direct(user: &UserPrincipal, tenant: i64) -> Result<(), Denial> {
    require_direct_user(
        tenant,
        user.domain_id(),
        user.generation(),
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        min_ipv4_prefix: 24,
        min_ipv6_prefix: 48,
        max_cidrs: 4,
        allow_private: false,
        allow_loopback: false,
        allow_link_local: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        locked: false,
        revoked: false,
        policy: Some(POLICY),
    };
    const SITE: TrustedLocation<'static> = TrustedLocation {
        tenant_id: 7,
        id: 1,
        name: "Test site",
        cidrs: &["::ffff:192.0.2.0/120", "2001:db8:1::/48"],
    };

    fn guard() -> LocationNamedRangeGuard {
        LocationNamedRangeGuard::new(BINDING).unwrap()
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        if tenant == BINDING.tenant_id {
            Ok(())
        } else {
            Err(Forbidden)
        }
    }

    #[test]
    fn only_direct_sealed_tenant_sessions() {
        let actor = ActorId::new(11).unwrap();
        let g = Generation(2);
        for (domain, generation, guest, impersonator, grant) in [
            (None, g, false, None, None),
            (Some(8), g, false, None, None),
            (Some(7), Generation(0), false, None, None),
            (Some(7), g, true, None, None),
            (Some(7), g, false, Some(actor), None),
            (Some(7), g, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(7, domain, generation, guest, impersonator, grant),
                Err(Forbidden)
            );
        }
        assert_eq!(
            require_direct_user(7, Some(7), g, false, None, None),
            Ok(())
        );
    }

    #[test]
    fn writer_checks_identity_scope_and_exact_class_before_permissions() {
        let actor = (ActorId::new(11).unwrap(), Generation(2));
        let classes = BTreeSet::from(["security".to_owned()]);
        let writer = Writer {
            identity: actor,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
        };
        let denied = |w: Writer<'_>| {
            assert_eq!(
                w.authorize(7, actor, |_| unreachable!(), |_| unreachable!()),
                Err(Forbidden)
            );
        };
        denied(Writer {
            identity: (ActorId::new(12).unwrap(), actor.1),
            ..writer
        });
        denied(Writer {
            identity: (actor.0, Generation(3)),
            ..writer
        });
        denied(Writer {
            admin_scope: Some(8),
            ..writer
        });
        denied(Writer {
            unconfined: false,
            ..writer
        });
        denied(Writer { roles: 0, ..writer });
        for invalid in [
            vec![],
            vec!["system"],
            vec!["audit"],
            vec!["Security"],
            vec!["security", "audit"],
        ] {
            let invalid_set = invalid.into_iter().map(str::to_owned).collect();
            denied(Writer {
                classes: Some(&invalid_set),
                ..writer
            });
        }
        // When SoD mode is disabled (`classes: None`), unclassified admins are allowed.
        assert_eq!(
            Writer {
                classes: None,
                ..writer
            }
            .authorize(7, actor, |keys| keys.contains(&"security.write"), |_| false),
            Ok(())
        );
        assert_eq!(
            writer.authorize(
                7,
                actor,
                |keys| keys.contains(&"access.policy_read"),
                |_| true
            ),
            Err(Forbidden)
        );
        for permission in ["security.write", "access.policy_write"] {
            let allowed = |keys: &[&str]| keys.contains(&permission);
            assert_eq!(writer.authorize(7, actor, allowed, |_| false), Ok(()));
            for scoped in [
                Writer { roles: 2, ..writer },
                Writer {
                    admin_scope: None,
                    ..writer
                },
            ] {
                assert_eq!(
                    scoped.authorize(7, actor, allowed, |keys| keys.contains(&"users.create")),
                    Err(Forbidden)
                );
                assert_eq!(scoped.authorize(7, actor, allowed, allowed), Ok(()));
            }
        }
    }

    #[test]
    fn foreign_evidence_cannot_set_or_probe_a_fence() {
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
            assert!(matches!(
                LocationNamedRangeGuard::new(binding),
                Err(BindingMismatch)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                policy_id: 4,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut guard = guard();
            let foreign = Live {
                binding,
                locked: true,
                ..LIVE
            };
            assert_eq!(guard.observe(foreign), Err(BindingMismatch));
            assert_eq!(guard.observe(LIVE), Ok(()));
            assert_eq!(
                guard.observe(Live {
                    revoked: true,
                    ..LIVE
                }),
                Err(Revoked)
            );
            assert_eq!(guard.observe(foreign), Err(BindingMismatch));
            assert_eq!(guard.observe(LIVE), Err(Revoked));
        }
    }

    #[test]
    fn first_terminal_reason_precedes_auth_clock_and_policy() {
        for (locked, revoked, reason) in [
            (true, true, Locked),
            (true, false, Locked),
            (false, true, Revoked),
        ] {
            let mut guard = guard();
            let stop = Live {
                locked,
                revoked,
                policy: None,
                ..LIVE
            };
            assert_eq!(
                guard.install(stop, &[], -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(
                guard.observe(Live {
                    locked: !locked,
                    revoked: !revoked,
                    ..LIVE
                }),
                Err(reason)
            );
            assert_eq!(
                guard.match_peer(
                    LIVE,
                    1,
                    "192.0.2.1".parse().unwrap(),
                    i64::MIN,
                    |_| unreachable!()
                ),
                Err(reason)
            );
            assert_eq!(guard.check(LIVE, 0, |_| Err(Forbidden)).err(), Some(reason));
            assert_eq!(guard.observe(LIVE), Err(reason));
        }
    }

    #[test]
    fn invalid_policy_and_time_cannot_poison_existing_snapshot() {
        let mut guard = guard();
        guard.install(LIVE, &[SITE], 5, authorized).unwrap();
        for now in [-1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.install(LIVE, &[], now, |_| unreachable!()),
                Err(InvalidTime)
            );
        }
        let mut reject = |policy| {
            assert_eq!(
                guard.install(Live { policy, ..LIVE }, &[], MAX_UNIX_SECONDS, authorized),
                Err(InvalidPolicy)
            );
        };
        reject(None);
        let foreign = Binding {
            tenant_id: 8,
            ..BINDING
        };
        reject(Some(Policy {
            binding: foreign,
            ..POLICY
        }));
        for min_ipv4_prefix in [0, 7, 33] {
            reject(Some(Policy {
                min_ipv4_prefix,
                ..POLICY
            }));
        }
        for min_ipv6_prefix in [0, 15, 129] {
            reject(Some(Policy {
                min_ipv6_prefix,
                ..POLICY
            }));
        }
        for max_cidrs in [0, MAX_CIDRS_PER_TENANT + 1, usize::MAX] {
            reject(Some(Policy {
                max_cidrs,
                ..POLICY
            }));
        }
        let peer = "192.0.2.4".parse().unwrap();
        let changed = Policy {
            min_ipv4_prefix: 32,
            min_ipv6_prefix: 128,
            ..POLICY
        };
        assert!(changed.validate(BINDING).is_ok());
        let updated = Live {
            policy: Some(changed),
            ..LIVE
        };
        assert_eq!(
            guard.match_peer(updated, 1, peer, 90, authorized),
            Err(InvalidPolicy)
        );
        assert_eq!(
            guard.install(LIVE, &[], 90, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            guard.match_peer(LIVE, 1, peer, 90, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.last_now, 5);
        assert_eq!(guard.match_peer(LIVE, 1, peer, 5, authorized), Ok(()));
    }

    #[test]
    fn canonical_hosts_and_networks_match_only_the_requested_location() {
        let mut guard = guard();
        let check = |g: &mut LocationNamedRangeGuard, id, ip: &str| {
            g.match_peer(LIVE, id, ip.parse().unwrap(), 10, authorized)
        };
        assert_eq!(check(&mut guard, 1, "192.0.2.1"), Err(InvalidPolicy));
        let other = TrustedLocation {
            id: 2,
            name: "第二地点",
            cidrs: &["198.51.100.2", "::ffff:203.0.113.1"],
            ..SITE
        };
        guard.install(LIVE, &[SITE, other], 0, authorized).unwrap();
        for (id, ip) in [
            (1, "192.0.2.1"),
            (1, "::ffff:c000:2ff"),
            (1, "2001:db8:1:ffff::1"),
            (2, "::ffff:198.51.100.2"),
            (2, "203.0.113.1"),
        ] {
            assert_eq!(check(&mut guard, id, ip), Ok(()));
        }
        for (id, ip) in [
            (2, "192.0.2.1"),
            (1, "198.51.100.2"),
            (1, "2001:db8:2::"),
            (2, "203.0.113.2"),
            (0, "192.0.2.1"),
        ] {
            assert_eq!(check(&mut guard, id, ip), Err(NotTrusted));
        }
        guard.install(LIVE, &[], 10, authorized).unwrap();
        assert_eq!(check(&mut guard, 1, "192.0.2.1"), Err(NotTrusted));
    }

    #[test]
    fn reject_wildcards_malformed_tails_and_host_bits_atomically() {
        let mut guard = guard();
        guard.install(LIVE, &[SITE], 1, authorized).unwrap();
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "::ffff:0.0.0.0/96",
            "::ffff:0:0/95",
            "::ffff:0:0/0",
            "::ffff:192.0.2.0/119",
            "::ffff:192.0.2.1/120",
            "::ffff:192.0.2.0/129",
            "192.0.2.0/23",
            "192.0.2.1/24",
            "192.0.2.0/33",
            "2001:db8::/47",
            "2001:db8::1/48",
            "2001:db8::/129",
            "192.0.2.0/024",
            "192.0.2.0/+24",
            "192.0.2.0/24/",
            "192.0.2.0/",
            "192.0.2.0/24\n",
            "192.0.2.1:443",
            "fe80::1%2",
            " 192.0.2.0/24",
            "192.0.002.1",
            "",
            &"a".repeat(50),
        ] {
            let proposal = TrustedLocation {
                cidrs: &["198.51.100.1", bad],
                ..SITE
            };
            let result = guard.install(LIVE, &[proposal], 100, authorized);
            assert_eq!(format!("{result:?}"), "Err(InvalidRange)");
        }
        assert_eq!(guard.last_now, 1);
        assert_eq!(
            guard.match_peer(LIVE, 1, "198.51.100.1".parse().unwrap(), 100, authorized),
            Err(NotTrusted)
        );
        assert_eq!(guard.last_now, 1);
        assert_eq!(
            guard.match_peer(LIVE, 1, "192.0.2.1".parse().unwrap(), 1, authorized),
            Ok(())
        );
    }

    #[test]
    fn every_mapped_prefix_uses_the_ipv4_floor_and_width() {
        let policy = Policy {
            min_ipv6_prefix: 128,
            ..POLICY
        };
        for bits in 0..=u8::MAX {
            let mapped = policy.parse(&format!("::ffff:192.0.2.0/{bits}"));
            if (120..=128).contains(&bits) {
                let native = policy.parse(&format!("192.0.2.0/{}", bits - 96));
                assert!(native.is_ok() && mapped == native);
            } else {
                assert!(matches!(mapped, Err(InvalidRange)));
            }
        }
    }

    #[test]
    fn explicit_exceptions_are_independent_and_cover_overlaps() {
        let base = Policy {
            min_ipv4_prefix: 8,
            min_ipv6_prefix: 16,
            ..POLICY
        };
        let private = Policy {
            allow_private: true,
            ..base
        };
        let local = Policy {
            allow_link_local: true,
            ..base
        };
        let loopback = Policy {
            allow_loopback: true,
            ..base
        };
        for (ip, allowed) in [
            ("10.0.0.0/8", private),
            ("::ffff:172.16.0.0/108", private),
            ("192.0.0.0/8", private),
            ("172.0.0.0/11", private),
            ("fd00::/32", private),
            ("169.0.0.0/8", local),
            ("::ffff:169.254.0.1", local),
            ("fe80::1", local),
            ("127.0.0.0/8", loopback),
            ("::ffff:127.0.0.1", loopback),
            ("::1", loopback),
        ] {
            for p in [base, private, local, loopback] {
                assert_eq!(p.parse(ip).is_ok(), p == allowed);
            }
        }
        let all = Policy {
            allow_link_local: true,
            allow_loopback: true,
            ..private
        };
        for invalid in [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "224.0.0.0/8",
            "ff02::1",
            "255.255.255.255",
            "::ffff:0:0/96",
        ] {
            assert!(matches!(all.parse(invalid), Err(InvalidRange)));
        }
    }

    #[test]
    fn names_are_bounded_single_lines_and_errors_never_echo_them() {
        assert!(valid_name(&"a".repeat(MAX_NAME_BYTES)));
        for c in [
            '\0',
            '\n',
            '\t',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert!(!valid_name(&format!("a{c}b")));
        }
        for name in [
            "",
            " ",
            " site",
            "site ",
            "site\n",
            &"é".repeat(MAX_NAME_BYTES),
        ] {
            let result = guard().install(LIVE, &[TrustedLocation { name, ..SITE }], 0, authorized);
            assert_eq!(format!("{result:?}"), "Err(InvalidLocation)");
        }
    }

    #[test]
    fn aggregate_cap_counts_duplicates_and_rejects_ambiguous_targets() {
        let policy = Policy {
            max_cidrs: MAX_CIDRS_PER_TENANT,
            ..POLICY
        };
        let entries = vec!["192.0.2.1"; MAX_CIDRS_PER_TENANT];
        let full = TrustedLocation {
            cidrs: &entries,
            ..SITE
        };
        let mut guard = guard();
        let live = Live {
            policy: Some(policy),
            ..LIVE
        };
        guard.install(live, &[full], 0, authorized).unwrap();
        let extra = TrustedLocation {
            id: 2,
            cidrs: &["invalid"],
            ..SITE
        };
        assert_eq!(
            guard.install(live, &[full, extra], 10, authorized),
            Err(Capacity)
        );
        assert_eq!(
            guard.install(LIVE, &[SITE, SITE], 10, authorized),
            Err(InvalidLocation)
        );
        for invalid in [
            TrustedLocation {
                tenant_id: 8,
                ..SITE
            },
            TrustedLocation { id: 0, ..SITE },
            TrustedLocation { cidrs: &[], ..SITE },
        ] {
            assert_eq!(
                guard.install(LIVE, &[invalid], 10, authorized),
                Err(InvalidLocation)
            );
        }
        assert_eq!(guard.last_now, 0);
        assert_eq!(guard.ranges.len(), MAX_CIDRS_PER_TENANT);
    }
}
