//! One serialized public trust list per tenant policy generation. Resolve
//! lifecycle and limits on the server. Restore the strictest observed limits,
//! clock and terminal fences before reuse after a restart.
//! The host owns the audited write and supplies the verified connection peer.
//! Location IDs select ranges. Display names never enter the guard.
#![forbid(unsafe_code)]

pub use crate::location_named_range_guard::{Binding, MAX_CIDRS_PER_TENANT};
use ipnet::IpNet;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Limits apply to the complete list after address canonicalization. The
/// hard minimums are /8 for IPv4 and /16 for IPv6. Raising a prefix floor
/// or lowering the entry cap is irreversible within a generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub min_ipv4_prefix: u8,
    pub min_ipv6_prefix: u8,
    pub max_cidrs: usize,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
    Revoked,
    Disabled,
}

/// Fresh server evidence. Deliver terminal states even on a policy outage.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy>,
}

/// Explicit network prefixes only. A mapped IPv6 /120 denotes IPv4 /24.
#[derive(Clone, Copy)]
pub struct TrustedLocation<'a> {
    pub tenant_id: i64,
    pub id: i64,
    pub cidrs: &'a [&'a str],
}

/// Internal codes only. Give the client a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Revoked,
    Disabled,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidLocation,
    InvalidCidr,
    Overlap,
    Capacity,
    NotTrusted,
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant) || self.generation == Generation(0) || !self.direct {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including shared permissions. The catalog parity test guards against drift.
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

struct Authority<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn authorize(
        &self,
        writer: Actor,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        writer.require_direct_user(tenant)?;
        let expected = "security";
        let [write] = crate::POLICY_WRITE;
        if self.identity != (writer.id, writer.generation)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !(1..=256).contains(&self.roles)
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(write)
            // A second, unrestricted role cannot lift an OU-only write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::POLICY_WRITE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// For aligned prefixes, any intersection means one contains the other.
// Check the whole network, including supernets of metadata endpoints.
fn public_network(net: IpNet) -> bool {
    let disjoint = |addr, prefix| {
        IpNet::new(addr, prefix).is_ok_and(|other| !net.contains(&other) && !other.contains(&net))
    };
    match net {
        IpNet::V4(_) => [
            ([0, 0, 0, 0], 8),
            ([10, 0, 0, 0], 8),
            ([100, 64, 0, 0], 10),
            ([127, 0, 0, 0], 8),
            ([168, 63, 129, 16], 32), // Platform virtual IP
            ([169, 254, 0, 0], 16),
            ([172, 16, 0, 0], 12),
            ([192, 0, 0, 0], 24),
            ([192, 0, 2, 0], 24),
            ([192, 31, 196, 0], 24),
            ([192, 52, 193, 0], 24),
            ([192, 88, 99, 0], 24),
            ([192, 168, 0, 0], 16),
            ([192, 175, 48, 0], 24),
            ([198, 18, 0, 0], 15),
            ([198, 51, 100, 0], 24),
            ([203, 0, 113, 0], 24),
            ([224, 0, 0, 0], 3), // Multicast and reserved space
        ]
        .into_iter()
        .all(|(addr, prefix)| disjoint(Ipv4Addr::from(addr).into(), prefix)),
        IpNet::V6(v6) => {
            // Native global unicast only. The /16 minimum keeps the entire
            // network inside 2000::/3. Exclude special and transition ranges.
            let [first, ..] = v6.addr().segments();
            (0x2000..=0x3fff).contains(&first)
                && [
                    (0x2001, 0, 0, 23),
                    (0x2001, 0xdb8, 0, 32),
                    (0x2002, 0, 0, 16),
                    (0x2620, 0x4f, 0x8000, 48),
                    (0x3ffe, 0, 0, 16),
                    (0x3fff, 0, 0, 20),
                ]
                .into_iter()
                .all(|(a, b, c, prefix)| {
                    disjoint(Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0).into(), prefix)
                })
        }
    }
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding
            || !(8..=32).contains(&self.min_ipv4_prefix)
            || !(16..=128).contains(&self.min_ipv6_prefix)
            || !(1..=MAX_CIDRS_PER_TENANT).contains(&self.max_cidrs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn allows(self, net: IpNet) -> bool {
        match net {
            IpNet::V4(v4) => v4.prefix_len() >= self.min_ipv4_prefix,
            IpNet::V6(v6) => v6.prefix_len() >= self.min_ipv6_prefix,
        }
    }

    fn parse(self, text: &str) -> Result<IpNet, Denial> {
        // Longest mixed IPv6 literal followed by "/128".
        if text.len() > 49 {
            return Err(Denial::InvalidCidr);
        }
        let (host, bits) = text.split_once('/').ok_or(Denial::InvalidCidr)?;
        if bits.len() > 3 || bits.starts_with('0') || !bits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denial::InvalidCidr);
        }
        let mut prefix = bits.parse::<u8>().map_err(|_| Denial::InvalidCidr)?;
        let raw = host.parse::<IpAddr>().map_err(|_| Denial::InvalidCidr)?;
        let ip = raw.to_canonical();
        if ip != raw {
            prefix = prefix.checked_sub(96).ok_or(Denial::InvalidCidr)?;
        }
        let net = IpNet::new(ip, prefix).map_err(|_| Denial::InvalidCidr)?;
        if prefix == 0 || net.network() != ip || !self.allows(net) || !public_network(net) {
            return Err(Denial::InvalidCidr);
        }
        Ok(net)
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
            if ranges.iter().any(|&(id, _)| id == location.id) {
                return Err(Denial::InvalidLocation);
            }
            for text in location.cidrs {
                ranges.push((location.id, self.parse(text)?));
            }
        }
        // The first start inside any earlier interval must be adjacent to
        // an overlapping interval. Equal starts also catch mapped aliases.
        ranges.sort_unstable_by_key(|(_, net)| net.addr());
        for ((_, left), (_, right)) in ranges.iter().zip(ranges.iter().skip(1)) {
            if left.contains(&right.addr()) {
                return Err(Denial::Overlap);
            }
        }
        Ok(ranges)
    }
}

pub struct CaNamedLocationCidrGuard {
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    ranges: Vec<(i64, IpNet)>,
}

impl CaNamedLocationCidrGuard {
    /// Start with no trusted networks. The original server limits bound all
    /// subsequent policy snapshots for this generation.
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(binding)?;
        Ok(Self {
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            ranges: Vec::new(),
        })
    }

    /// Deliver matching lifecycle evidence even without a principal, policy
    /// or usable clock. Only the first terminal reason survives.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Revoked => Denial::Revoked,
            State::Disabled => Denial::Disabled,
            State::Unknown | State::Quarantined => return Err(Denial::Forbidden),
            State::Active => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn check(
        &mut self,
        live: Live,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        authorize(self.ceiling.binding.tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling.binding)?;
        if policy.min_ipv4_prefix < self.ceiling.min_ipv4_prefix
            || policy.min_ipv6_prefix < self.ceiling.min_ipv6_prefix
            || policy.max_cidrs > self.ceiling.max_cidrs
        {
            return Err(Denial::InvalidPolicy);
        }
        let floor = Policy {
            binding: self.ceiling.binding,
            min_ipv4_prefix: self.held_floor.min_ipv4_prefix.max(policy.min_ipv4_prefix),
            min_ipv6_prefix: self.held_floor.min_ipv6_prefix.max(policy.min_ipv6_prefix),
            max_cidrs: self.held_floor.max_cidrs.min(policy.max_cidrs),
        };
        // Live limits apply to the installed list even if a replacement fails.
        if floor != self.held_floor
            && (self.ranges.len() > floor.max_cidrs
                || self.ranges.iter().any(|&(_, net)| !floor.allows(net)))
        {
            self.ranges.clear();
        }
        self.held_floor = floor;
        Ok(())
    }

    /// Replace the complete tenant list atomically. An empty list clears
    /// trust. Use sealed principals from the same administration request.
    pub fn set_trusted_locations(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        locations: &[TrustedLocation<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.install(live, locations, now, |tenant| {
            Authority {
                identity: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(user.into(), tenant, |keys| admin.global_any(keys))
        })
    }

    fn install(
        &mut self,
        live: Live,
        locations: &[TrustedLocation<'_>],
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.check(live, now, authorize)?;
        self.ranges = self.held_floor.compile(locations)?;
        self.last_now = now;
        Ok(())
    }

    /// Only success establishes membership of this peer in this location.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        location_id: i64,
        peer: IpAddr,
        now: i64,
    ) -> Result<(), Denial> {
        self.match_peer(live, location_id, peer, now, |tenant| {
            Actor::from(user).require_direct_user(tenant)
        })
    }

    fn match_peer(
        &mut self,
        live: Live,
        location_id: i64,
        peer: IpAddr,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.check(live, now, authorize)?;
        self.last_now = now;

        // The selector does not determine whether the server limits apply.
        if location_id <= 0 {
            return Err(Denial::InvalidLocation);
        }
        // Disjoint sorted ranges leave at most one possible match, the
        // last network starting at or before the canonical peer.
        let ip = peer.to_canonical();
        let end = self.ranges.partition_point(|(_, net)| net.addr() <= ip);
        match end.checked_sub(1).and_then(|i| self.ranges.get(i)) {
            Some((id, net)) if *id == location_id && net.contains(&ip) => Ok(()),
            _ => Err(Denial::NotTrusted),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 9,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        min_ipv4_prefix: 24,
        min_ipv6_prefix: 48,
        max_cidrs: 4,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(POLICY),
    };
    const SITE: TrustedLocation<'static> = TrustedLocation {
        tenant_id: 7,
        id: 1,
        cidrs: &["::ffff:8.8.8.0/120", "2606:4700:1::/48"],
    };
    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    fn guard() -> CaNamedLocationCidrGuard {
        CaNamedLocationCidrGuard::new(BINDING, POLICY).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            domain: Some(7),
            id: ActorId::new(12).unwrap(),
            generation: Generation(2),
            direct: true,
        }
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        actor().require_direct_user(tenant)
    }

    fn unexpected(_: i64) -> Result<(), Denial> {
        unreachable!("authorization must not run")
    }

    #[test]
    fn only_positive_bound_generations_and_same_tenant_direct_users() {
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
                CaNamedLocationCidrGuard::new(binding, POLICY),
                Err(BindingMismatch)
            ));
        }
        for user in [
            Actor {
                domain: None,
                ..actor()
            },
            Actor {
                domain: Some(8),
                ..actor()
            },
            Actor {
                direct: false,
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
        ] {
            assert_eq!(user.require_direct_user(7), Err(Forbidden));
        }
    }

    #[test]
    fn exact_security_column_and_confined_writes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);

        let permissions = security.into_iter().map(str::to_owned).collect();
        let classes = BTreeSet::from(["security".into()]);
        let writer = Authority {
            identity: (actor().id, actor().generation),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(writer.authorize(actor(), 7, |_| false), Ok(()));
        for invalid in [
            Authority {
                identity: (ActorId::new(13).unwrap(), actor().generation),
                ..writer
            },
            Authority {
                identity: (actor().id, Generation(1)),
                ..writer
            },
            Authority {
                admin_scope: Some(8),
                ..writer
            },
            Authority {
                unconfined: false,
                ..writer
            },
            Authority { roles: 0, ..writer },
            Authority {
                roles: 257,
                ..writer
            },
            Authority {
                classes: None,
                ..writer
            },
        ] {
            assert_eq!(
                invalid.authorize(actor(), 7, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["Security".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            let invalid = Authority {
                classes: Some(&classes),
                ..writer
            };
            assert_eq!(invalid.authorize(actor(), 7, |_| true), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "access.policy_write.extra",
            "audit.read",
            "users.create",
            "*",
        ] {
            let mixed = BTreeSet::from(["access.policy_write".into(), extra.into()]);
            let invalid = Authority {
                permissions: &mixed,
                ..writer
            };
            assert_eq!(invalid.authorize(actor(), 7, |_| true), Err(Forbidden));
        }
        let read = BTreeSet::from(["access.policy_read".into(), "security.write".into()]);
        let invalid = Authority {
            permissions: &read,
            ..writer
        };
        assert_eq!(invalid.authorize(actor(), 7, |_| true), Err(Forbidden));
        for (admin_scope, roles) in [(Some(7), 2), (None, 1), (None, 2)] {
            let multi = Authority {
                admin_scope,
                roles,
                ..writer
            };
            assert_eq!(
                multi.authorize(actor(), 7, |keys| keys.contains(&"access.policy_read")),
                Err(Forbidden)
            );
            assert_eq!(
                multi.authorize(actor(), 7, |keys| keys == ["access.policy_write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn foreign_events_cannot_set_or_read_the_first_terminal_reason() {
        for (state, reason) in [(State::Disabled, Disabled), (State::Revoked, Revoked)] {
            let mut g = guard();
            let foreign = [
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                Binding {
                    policy_id: 10,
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
            ];
            for binding in foreign {
                assert_eq!(g.observe(binding, state), Err(BindingMismatch));
            }
            for transient in [State::Quarantined, State::Unknown] {
                assert_eq!(g.observe(BINDING, transient), Err(Forbidden));
                assert_eq!(g.observe(BINDING, State::Active), Ok(()));
            }
            let terminal = Live {
                state,
                policy: None,
                ..LIVE
            };
            assert_eq!(g.install(terminal, &[], -1, unexpected), Err(reason));
            for binding in foreign {
                assert_eq!(g.observe(binding, State::Active), Err(BindingMismatch));
            }
            for later in [
                State::Active,
                State::Quarantined,
                State::Disabled,
                State::Revoked,
            ] {
                assert_eq!(g.observe(BINDING, later), Err(reason));
            }
            let mut other = guard();
            assert_eq!(
                other.match_peer(terminal, 0, PEER, i64::MAX, unexpected),
                Err(reason)
            );
            assert_eq!(other.install(LIVE, &[SITE], 0, unexpected), Err(reason));
        }
    }

    #[test]
    fn invalid_limits_clock_or_actor_cannot_poison_the_guard() {
        let mut g = guard();
        g.install(LIVE, &[SITE], 5, authorized).unwrap();
        let tight = Policy {
            min_ipv4_prefix: 32,
            min_ipv6_prefix: 128,
            max_cidrs: 1,
            ..POLICY
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        for now in [i64::MIN, -1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.install(live, &[], now, unexpected), Err(InvalidClock));
            assert_eq!(
                g.match_peer(live, 1, PEER, now, unexpected),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.install(live, &[], 90, |_| Err(Forbidden)), Err(Forbidden));
        assert_eq!(
            g.match_peer(live, 1, PEER, 90, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    policy_id: 1,
                    ..BINDING
                },
                ..tight
            }),
            Some(Policy {
                min_ipv4_prefix: 23,
                ..tight
            }),
            Some(Policy {
                min_ipv4_prefix: 33,
                ..tight
            }),
            Some(Policy {
                min_ipv6_prefix: 47,
                ..tight
            }),
            Some(Policy {
                min_ipv6_prefix: 129,
                ..tight
            }),
            Some(Policy {
                max_cidrs: 0,
                ..tight
            }),
            Some(Policy {
                max_cidrs: 5,
                ..tight
            }),
            Some(Policy {
                max_cidrs: usize::MAX,
                ..tight
            }),
        ] {
            let invalid = Live { policy, ..LIVE };
            assert_eq!(
                g.install(invalid, &[], MAX_UNIX_SECONDS, authorized),
                Err(InvalidPolicy)
            );
            assert_eq!(
                g.match_peer(invalid, 1, PEER, MAX_UNIX_SECONDS, authorized),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 5);
        assert!(g.held_floor == POLICY);
        assert_eq!(g.match_peer(LIVE, 1, PEER, 5, authorized), Ok(()));
    }

    #[test]
    fn valid_tightening_survives_a_miss_and_later_relaxation() {
        let mut g = guard();
        g.install(LIVE, &[SITE], 0, authorized).unwrap();
        let strict = Policy {
            min_ipv4_prefix: 32,
            ..POLICY
        };
        let live = Live {
            policy: Some(strict),
            ..LIVE
        };
        assert_eq!(g.match_peer(live, 1, PEER, 1, authorized), Err(NotTrusted));
        assert_eq!(g.match_peer(LIVE, 1, PEER, 1, authorized), Err(NotTrusted));
        assert_eq!(g.install(LIVE, &[SITE], 2, authorized), Err(InvalidCidr));
        let next = Policy {
            min_ipv6_prefix: 128,
            max_cidrs: 1,
            ..POLICY
        };
        let single = TrustedLocation {
            cidrs: &["8.8.8.8/32"],
            ..SITE
        };
        g.install(
            Live {
                policy: Some(next),
                ..LIVE
            },
            &[single],
            2,
            authorized,
        )
        .unwrap();
        assert_eq!(g.install(LIVE, &[SITE], 3, authorized), Err(Capacity));
        for cidr in ["8.8.8.0/24", "2606:4700:1::/48"] {
            let broad = TrustedLocation {
                cidrs: &[cidr],
                ..SITE
            };
            assert_eq!(g.install(LIVE, &[broad], 3, authorized), Err(InvalidCidr));
        }
        assert_eq!(g.match_peer(LIVE, 1, PEER, 2, authorized), Ok(()));
    }

    #[test]
    fn rejected_replacement_retains_live_limits_and_only_compliant_ranges() {
        let host = TrustedLocation {
            cidrs: &["8.8.8.8/32"],
            ..SITE
        };
        let strict = Live {
            policy: Some(Policy {
                min_ipv4_prefix: 32,
                max_cidrs: 1,
                ..POLICY
            }),
            ..LIVE
        };
        let broad = TrustedLocation {
            cidrs: &["8.8.8.0/24"],
            ..SITE
        };
        for (original, expected) in [(broad, Err(NotTrusted)), (host, Ok(()))] {
            let mut g = guard();
            assert_eq!(g.install(LIVE, &[original], 0, authorized), Ok(()));
            assert_eq!(g.install(strict, &[SITE], 1, authorized), Err(Capacity));
            assert_eq!(g.match_peer(LIVE, 1, PEER, 2, authorized), expected);
            assert_eq!(g.install(LIVE, &[SITE], 2, authorized), Err(Capacity));
            assert_eq!(g.install(LIVE, &[broad], 2, authorized), Err(InvalidCidr));
        }
    }

    #[test]
    fn invalid_location_does_not_discard_validated_limits() {
        let mut g = guard();
        assert_eq!(g.install(LIVE, &[SITE], 0, authorized), Ok(()));
        let live = Live {
            policy: Some(Policy {
                min_ipv4_prefix: 32,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            g.match_peer(live, 0, PEER, 1, authorized),
            Err(InvalidLocation)
        );
        assert_eq!(
            g.match_peer(LIVE, 1, PEER, 0, authorized),
            Err(InvalidClock)
        );
        assert_eq!(g.match_peer(LIVE, 1, PEER, 1, authorized), Err(NotTrusted));
        assert_eq!(g.install(LIVE, &[SITE], 1, authorized), Err(InvalidCidr));
    }

    #[test]
    fn lowered_live_cap_invalidates_the_entire_snapshot_until_replaced() {
        let mut g = guard();
        g.install(LIVE, &[SITE], 0, authorized).unwrap();
        let live = Live {
            policy: Some(Policy {
                max_cidrs: 1,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(g.match_peer(live, 1, PEER, 1, authorized), Err(NotTrusted));
        assert_eq!(g.match_peer(LIVE, 1, PEER, 1, authorized), Err(NotTrusted));
        assert_eq!(g.install(LIVE, &[SITE], 1, authorized), Err(Capacity));
        let host = TrustedLocation {
            cidrs: &["8.8.8.8/32"],
            ..SITE
        };
        g.install(LIVE, &[host], 1, authorized).unwrap();
        assert_eq!(g.match_peer(LIVE, 1, PEER, 1, authorized), Ok(()));
    }

    #[test]
    fn mapped_and_native_peers_share_only_the_requested_location() {
        let mut g = guard();
        let next = TrustedLocation {
            id: 2,
            cidrs: &["8.8.9.0/24", "2606:4700:2::/48"],
            ..SITE
        };
        assert_eq!(g.match_peer(LIVE, 1, PEER, 0, authorized), Err(NotTrusted));
        g.install(LIVE, &[next, SITE], 0, authorized).unwrap();
        for (id, address) in [
            (1, "8.8.8.0"),
            (1, "::ffff:808:8ff"),
            (1, "2606:4700:1:ffff::1"),
            (2, "::ffff:8.8.9.1"),
            (2, "2606:4700:2::"),
        ] {
            let peer = address.parse().unwrap();
            assert_eq!(g.match_peer(LIVE, id, peer, 0, authorized), Ok(()));
            assert_eq!(
                g.match_peer(LIVE, 3 - id, peer, 0, authorized),
                Err(NotTrusted)
            );
        }
        assert_eq!(
            g.match_peer(LIVE, 0, PEER, 0, authorized),
            Err(InvalidLocation)
        );
        for outside in ["8.8.7.255", "8.8.10.0", "2606:4700::1", "2606:4700:3::"] {
            let peer = outside.parse().unwrap();
            for id in [1, 2] {
                assert_eq!(g.match_peer(LIVE, id, peer, 0, authorized), Err(NotTrusted));
            }
        }
        g.install(LIVE, &[], 0, authorized).unwrap();
        assert_eq!(g.match_peer(LIVE, 1, PEER, 0, authorized), Err(NotTrusted));
    }

    #[test]
    fn duplicates_and_nested_ranges_fail_atomically_in_either_order() {
        let mut g = guard();
        g.install(LIVE, &[SITE], 0, authorized).unwrap();
        for (a, b) in [
            ("8.8.8.0/24", "8.8.8.0/24"),
            ("8.8.8.0/24", "::ffff:808:800/120"),
            ("::ffff:8.8.8.0/120", "8.8.8.128/25"),
            ("8.8.8.0/24", "8.8.8.0/32"),
            ("2606:4700:1::/48", "2606:4700:1:ff00::/56"),
        ] {
            let left = TrustedLocation {
                cidrs: &[a],
                ..SITE
            };
            let right = TrustedLocation {
                id: 2,
                cidrs: &[b],
                ..SITE
            };
            for list in [[left, right], [right, left]] {
                assert_eq!(g.install(LIVE, &list, 1, authorized), Err(Overlap));
            }
            let same = TrustedLocation {
                cidrs: &[a, b],
                ..SITE
            };
            assert_eq!(g.install(LIVE, &[same], 1, authorized), Err(Overlap));
        }
        assert_eq!(g.match_peer(LIVE, 1, PEER, 0, authorized), Ok(()));
    }

    #[test]
    fn explicit_prefixes_only_and_no_host_masking_or_wildcards() {
        for text in [
            "0.0.0.0/0",
            "::/0",
            "::ffff:0.0.0.0/96",
            "::ffff:0:0/95",
            "8.8.8.0/23",
            "8.8.8.0/33",
            "8.8.8.1/24",
            "::ffff:8.8.8.1/120",
            "2606:4700::/47",
            "2606:4700::/129",
            "2606:4700::1/48",
            "8.8.8.8",
            "08.8.8.0/24",
            "8.8.8.0/024",
            "8.8.8.0/+24",
            "8.8.8.0/",
            "8.8.8.0/24/32",
            "8.8.8.0/24\n",
            "8.8.8.0/24\u{c}",
            "8.8.8.0/24\u{a0}",
            "2606:4700::%1/48",
            "8.8.8.0/24\u{fe0f}",
            "8.8.8.0/24\u{115f}",
            &"a".repeat(50),
        ] {
            let error = POLICY.parse(text).map(|_| ()).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidCidr");
        }
        for bits in 0..=u8::MAX {
            let mapped = POLICY.parse(&format!("::ffff:8.8.8.0/{bits}"));
            if (120..=128).contains(&bits) {
                let native = POLICY.parse(&format!("8.8.8.0/{}", bits - 96));
                assert!(native.is_ok() && mapped == native);
            } else {
                assert!(matches!(mapped, Err(InvalidCidr)));
            }
        }
    }

    #[test]
    fn public_only_including_mapped_metadata_and_covering_supernets() {
        let broad = Policy {
            min_ipv4_prefix: 8,
            min_ipv6_prefix: 16,
            ..POLICY
        };
        for text in [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "127.0.0.1/32",
            "172.16.0.0/12",
            "172.0.0.0/8",
            "192.168.1.0/24",
            "192.0.0.0/8",
            "::ffff:10.0.0.1/128",
            "169.254.169.254/32",
            "::ffff:a9fe:a9fe/128",
            "169.0.0.0/8",
            "100.100.100.200/32",
            "100.0.0.0/8",
            "168.63.0.0/16",
            "198.18.0.0/15",
            "224.0.0.0/8",
            "255.255.255.255/32",
            "192.0.2.0/24",
            "::/128",
            "::1/128",
            "::a9fe:a9fe/128",
            "fd00:ec2::254/128",
            "fe80::/64",
            "64:ff9b::a9fe:a9fe/128",
            "ff02::/16",
            "2002:a9fe:a9fe::/48",
            "2001::/16",
            "2001:db8::/32",
            "3fff::/16",
        ] {
            assert!(matches!(broad.parse(text), Err(InvalidCidr)));
        }
        for text in ["8.0.0.0/8", "172.32.0.0/12", "2606::/16", "2001:4860::/32"] {
            assert!(broad.parse(text).is_ok());
        }
    }

    #[test]
    fn aggregate_capacity_is_exact_and_checked_before_parsing() {
        for bad in [
            Policy {
                max_cidrs: 0,
                ..POLICY
            },
            Policy {
                max_cidrs: MAX_CIDRS_PER_TENANT + 1,
                ..POLICY
            },
            Policy {
                min_ipv4_prefix: 7,
                ..POLICY
            },
            Policy {
                min_ipv6_prefix: 15,
                ..POLICY
            },
        ] {
            assert!(matches!(
                CaNamedLocationCidrGuard::new(BINDING, bad),
                Err(InvalidPolicy)
            ));
        }
        for invalid in [
            TrustedLocation { id: 0, ..SITE },
            TrustedLocation {
                tenant_id: 8,
                ..SITE
            },
            TrustedLocation { cidrs: &[], ..SITE },
        ] {
            assert!(matches!(POLICY.compile(&[invalid]), Err(InvalidLocation)));
        }
        assert!(matches!(
            POLICY.compile(&[SITE, SITE]),
            Err(InvalidLocation)
        ));
        let extra = TrustedLocation {
            id: 2,
            cidrs: &[""; 3],
            ..SITE
        };
        assert!(matches!(POLICY.compile(&[SITE, extra]), Err(Capacity)));
        let limit = Policy {
            max_cidrs: MAX_CIDRS_PER_TENANT,
            ..POLICY
        };
        let hosts: Vec<_> = (0..MAX_CIDRS_PER_TENANT)
            .map(|i| format!("8.8.{}.{}/32", i / 256, i % 256))
            .collect();
        let cidrs: Vec<_> = hosts.iter().map(String::as_str).collect();
        let full = TrustedLocation {
            cidrs: &cidrs,
            ..SITE
        };
        assert_eq!(limit.compile(&[full]).unwrap().len(), MAX_CIDRS_PER_TENANT);
        assert!(matches!(limit.compile(&[full, extra]), Err(Capacity)));
    }
}
