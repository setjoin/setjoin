//! Serialize checks and changes through one guard per committed policy generation.
//! Supply locked policy facts, the server's route permission, and one transport-
//! verified peer literal. Never pass a client-supplied forwarding header.
//! Persist terminal observations even on refusal. The writer must recheck the
//! generation, consume any approvals, replace the list and audit atomically.
//! On uncertain commit keep the old generation closed. Map all errors to a
//! uniform external refusal. No addresses or principals are retained.
#![forbid(unsafe_code)]

use crate::roles;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::{collections::BTreeSet, net::IpAddr};

pub const MAX_CIDRS: usize = 64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "access.policy_write";
const APPROVE: &str = "approvals.manage";

// roles::PERM_CLASSES is private. The parity test covers the complete catalog.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Quarantined,
    Revoked,
    Suspended,
}

/// Trusted limits apply equally to the committed and proposed networks.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub strict: bool,
    pub max_cidrs: usize,
    pub cidrs: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    SelfLockout,
    Revoked,
    Suspended,
    Retired,
}

// Only sealed principals can supply permission evidence outside this module.
trait Grants: Sync {
    fn allows(&self, key: &str, require_global: bool) -> bool;
}

impl Grants for AdminPrincipal {
    fn allows(&self, key: &str, require_global: bool) -> bool {
        !self.refused_for_scope(&[key])
            && self.has_permission(key)
            && (!require_global || self.global_any(&[key]))
    }
}

/// Borrow fresh user and admin evidence from the same authenticated session.
pub struct Signer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
    grants: &'a dyn Grants,
}

impl<'a> Signer<'a> {
    pub fn new(user: &'a UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            grants: admin,
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64, key: &str) -> Result<ActorId, Denial> {
        self.require_direct_user(tenant)?;
        let active = self.enforced_classes.ok_or(Denial::Forbidden)?;
        let expected = PERM_CLASSES
            .iter()
            .find(|(name, _)| *name == key)
            .and_then(|(_, classes)| {
                classes
                    .iter()
                    .copied()
                    .find(|class| active.contains(*class))
            })
            .ok_or(Denial::Forbidden)?;
        // A second unconfined role cannot extend an OU-only grant.
        let require_global = self.roles > 1 || self.admin_scope.is_none();
        if !roles::is_known(key)
            || self
                .enforced_classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !self.grants.allows(key, require_global)
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

/// One verified, current and unconsumed affirmative break-glass decision.
pub struct Approval<'a> {
    pub signer: Signer<'a>,
    pub binding: Binding,
    pub requester: ActorId,
    pub proposed: &'a [&'a str],
}

// FromStr requires four decimal octets without leading zeroes, including
// embedded IPv4. The longest mixed IPv6 address occupies 45 ASCII bytes.
fn literal(raw: &str) -> Option<IpAddr> {
    if raw.len() > 45 {
        return None;
    }
    raw.parse().ok()
}

fn peer(raw: &str) -> Result<IpAddr, Denial> {
    let ip = literal(raw).ok_or(Denial::Forbidden)?.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(Denial::Forbidden);
    }
    Ok(ip)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Network {
    ipv6: bool,
    first: u128,
    last: u128,
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

impl Network {
    fn parse(raw: &str) -> Option<Self> {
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
        let original = literal(host)?;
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
}

// Sorted ranges also catch a default route split across multiple prefixes.
fn covers_family(nets: &[Network], ipv6: bool) -> bool {
    let end = if ipv6 {
        u128::MAX
    } else {
        u128::from(u32::MAX)
    };
    let mut next = 0;
    for net in nets.iter().filter(|net| net.ipv6 == ipv6) {
        if net.first > next {
            break;
        }
        if net.last == end {
            return true;
        }
        let Some(after) = net.last.checked_add(1) else {
            return true;
        };
        next = next.max(after);
    }
    false
}

impl Policy<'_> {
    fn permits(self, ip: IpAddr) -> Result<bool, Denial> {
        if !(1..=MAX_CIDRS).contains(&self.max_cidrs)
            || self.cidrs.is_empty()
            || self.cidrs.len() > self.max_cidrs
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut nets = Vec::new();
        nets.try_reserve(self.cidrs.len())
            .map_err(|_| Denial::InvalidPolicy)?;
        for cidr in self.cidrs {
            nets.push(Network::parse(cidr).ok_or(Denial::InvalidPolicy)?);
        }
        nets.sort_unstable();
        nets.dedup();
        if nets.len() != self.cidrs.len()
            || (self.strict && (covers_family(&nets, false) || covers_family(&nets, true)))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(nets.iter().any(|net| net.contains(ip)))
    }
}

/// No shared tenant table. Once retired, a generation cannot admit more calls.
pub struct AdminApiIpAllowGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: Option<i64>,
}

impl AdminApiIpAllowGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: None,
        })
    }

    /// Deliver trusted events even without a clock, session or readable policy.
    /// Success here never authorizes an API request.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Revoked => Denial::Revoked,
            Status::Suspended => Denial::Suspended,
            Status::Quarantined => return Err(Denial::Forbidden),
            Status::Active => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn validate(
        &self,
        live: Live<'_>,
        signer: &Signer<'_>,
        raw_peer: &str,
        key: &str,
        now: i64,
    ) -> Result<(ActorId, IpAddr), Denial> {
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidTime);
        }
        let actor = signer.authorize(self.binding.tenant_id, key)?;
        let ip = peer(raw_peer)?;
        if !live.policy.permits(ip)? {
            return Err(Denial::Forbidden);
        }
        Ok((actor, ip))
    }

    /// Check one route permission at the trusted Unix time in seconds.
    /// Allowlist changes must go through `admit_replacement`.
    pub fn check(
        &mut self,
        live: Live<'_>,
        signer: &Signer<'_>,
        raw_peer: &str,
        permission: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        self.validate(live, signer, raw_peer, permission, now)?;
        self.last_now = Some(now);
        Ok(())
    }

    /// Admit only the proposed CIDRs under the current limits. Two independent
    /// approvals may allow self-lockout, never bypass the current allowlist.
    /// Success consumes this generation and returns the next one for the writer.
    pub fn admit_replacement(
        &mut self,
        live: Live<'_>,
        signer: &Signer<'_>,
        raw_peer: &str,
        proposed: &[&str],
        quorum: Option<[Approval<'_>; 2]>,
        now: i64,
    ) -> Result<Generation, Denial> {
        self.observe(live.binding, live.status)?;
        let next = self
            .binding
            .generation
            .0
            .checked_add(1)
            .ok_or(Denial::InvalidPolicy)?;
        let (requester, ip) = self.validate(live, signer, raw_peer, WRITE, now)?;
        let replacement = Policy {
            cidrs: proposed,
            ..live.policy
        };
        if !replacement.permits(ip)? {
            let [first, second] = quorum.ok_or(Denial::SelfLockout)?;
            let verify = |approval: Approval<'_>| {
                if approval.binding != self.binding
                    || approval.requester != requester
                    || approval.proposed != proposed
                {
                    return Err(Denial::SelfLockout);
                }
                approval.signer.authorize(self.binding.tenant_id, APPROVE)
            };
            let a = verify(first)?;
            let b = verify(second)?;
            if a == requester || b == requester || a == b {
                return Err(Denial::SelfLockout);
            }
        }
        self.last_now = Some(now);
        self.terminal = Some(Denial::Retired);
        Ok(Generation(next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 3,
        generation: Generation(8),
    };
    const PEER: &str = "192.0.2.7";
    const OTHER: &[&str] = &["198.51.100.0/24"];
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        status: Status::Active,
        policy: Policy {
            strict: true,
            max_cidrs: 3,
            cidrs: &["192.0.2.0/24", "2001:db8::/48"],
        },
    };

    fn guard() -> AdminApiIpAllowGuard {
        AdminApiIpAllowGuard::new(BINDING).unwrap()
    }

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    struct Grant(&'static str, bool);

    impl Grants for Grant {
        fn allows(&self, key: &str, require_global: bool) -> bool {
            self.0 == key && (!require_global || self.1)
        }
    }

    fn signer(classes: &BTreeSet<String>) -> Signer<'_> {
        Signer {
            user: (actor(1), Generation(2)),
            admin: (actor(1), Generation(2)),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            enforced_classes: Some(classes),
            grants: &Grant(WRITE, false),
        }
    }

    fn vote(classes: &BTreeSet<String>, id: i64) -> Approval<'_> {
        Approval {
            signer: Signer {
                user: (actor(id), Generation(2)),
                admin: (actor(id), Generation(2)),
                grants: &Grant(APPROVE, false),
                ..signer(classes)
            },
            binding: BINDING,
            requester: actor(1),
            proposed: OTHER,
        }
    }

    #[test]
    fn exact_class_mapping_tracks_private_role_catalog() {
        let (_, table) = include_str!("roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (_, entries) = table.split_once("= &[").unwrap();
        let (entries, _) = entries.split_once("];").unwrap();
        let expected: Vec<_> = PERM_CLASSES
            .iter()
            .map(|(key, classes)| format!("({key:?}, &{classes:?}),"))
            .collect();
        assert_eq!(
            entries.trim().lines().map(str::trim).collect::<Vec<_>>(),
            expected
        );
        for class in ["security", "audit", "system"] {
            let classes = BTreeSet::from([class.to_owned()]);
            for &(key, allowed) in PERM_CLASSES {
                let grant = Grant(key, true);
                let s = Signer {
                    grants: &grant,
                    ..signer(&classes)
                };
                assert_eq!(s.authorize(7, key).is_ok(), allowed.contains(&class));
            }
            for key in [
                "users.impersonate",
                "access.policy_write.more",
                "access.*",
                "USERS.READ",
                "",
            ] {
                let grant = Grant(key, true);
                let s = Signer {
                    grants: &grant,
                    ..signer(&classes)
                };
                assert_eq!(s.authorize(7, key), Err(Denial::Forbidden));
            }
        }
    }

    struct NoLookup;
    impl Grants for NoLookup {
        fn allows(&self, _: &str, _: bool) -> bool {
            unreachable!()
        }
    }

    #[test]
    fn identity_scope_and_enforced_single_class_precede_lookup() {
        let classes = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let empty = BTreeSet::new();
        let base = || Signer {
            grants: &NoLookup,
            ..signer(&classes)
        };
        for s in [
            Signer {
                domain: Some(8),
                ..base()
            },
            Signer {
                domain: None,
                ..base()
            },
            Signer {
                admin_scope: Some(8),
                ..base()
            },
            Signer {
                unconfined: false,
                ..base()
            },
            Signer { roles: 0, ..base() },
            Signer {
                guest: true,
                ..base()
            },
            Signer {
                agent: true,
                ..base()
            },
            Signer {
                impersonated: true,
                ..base()
            },
            Signer {
                admin: (actor(2), Generation(2)),
                ..base()
            },
            Signer {
                admin: (actor(1), Generation(1)),
                ..base()
            },
            Signer {
                user: (actor(1), Generation(0)),
                admin: (actor(1), Generation(0)),
                ..base()
            },
            Signer {
                enforced_classes: None,
                ..base()
            },
            Signer {
                enforced_classes: Some(&mixed),
                ..base()
            },
            Signer {
                enforced_classes: Some(&empty),
                ..base()
            },
        ] {
            assert_eq!(s.authorize(7, WRITE), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn unrestricted_reach_cannot_lift_an_ou_only_grant() {
        let classes = BTreeSet::from(["security".into()]);
        for mut s in [
            Signer {
                roles: 2,
                ..signer(&classes)
            },
            Signer {
                admin_scope: None,
                ..signer(&classes)
            },
        ] {
            assert_eq!(s.authorize(7, WRITE), Err(Denial::Forbidden));
            s.grants = &Grant(WRITE, true);
            assert_eq!(s.authorize(7, WRITE), Ok(actor(1)));
            assert_eq!(s.authorize(7, APPROVE), Err(Denial::Forbidden));
        }
    }

    fn permits(cidrs: &[&str], ip: &str, strict: bool) -> Result<bool, Denial> {
        Policy {
            strict,
            cidrs,
            ..LIVE.policy
        }
        .permits(peer(ip)?)
    }

    #[test]
    fn matches_only_canonical_peers_and_the_correct_family() {
        for ip in [PEER, "::ffff:192.0.2.7", "::FFFF:c000:207"] {
            assert_eq!(permits(&["192.0.2.7/32"], ip, true), Ok(true));
            assert_eq!(permits(&["::ffff:192.0.2.0/120"], ip, true), Ok(true));
            assert_eq!(permits(&["::ffff:c000:207/128"], ip, true), Ok(true));
            assert_eq!(permits(&["::/0"], ip, false), Ok(false));
        }
        assert_eq!(permits(&["192.0.2.0/31"], "192.0.2.1", true), Ok(true));
        assert_eq!(permits(&["192.0.2.0/31"], "192.0.2.2", true), Ok(false));
        assert_eq!(permits(&["2001:db8::/127"], "2001:db8::1", true), Ok(true));
        assert_eq!(permits(&["2001:db8::/127"], "2001:db8::2", true), Ok(false));
        assert_eq!(permits(&["2001:db8::1/128"], "2001:db8::1", true), Ok(true));
        assert_eq!(permits(&["0.0.0.0/0"], "::192.0.2.7", false), Ok(false));
        for raw in [
            "",
            "192.0.02.7",
            "192.0.2.007",
            "192.0.519",
            "0xc0000207",
            "3221225991",
            "::ffff:192.0.2.007",
            "192.0.2.7:443",
            "192.0.2.7 ",
            "192.0.2.7,192.0.2.8",
            "[2001:db8::1]",
            "2001:db8::1%3",
            "192.0.2.7\u{c}",
            "192.0.2.7\u{fe0f}",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "255.255.255.255",
            "ff02::1",
            "224.0.0.1",
        ] {
            assert!(peer(raw).is_err());
        }
    }

    #[test]
    fn every_prefix_width_stops_at_the_first_outside_address() {
        for prefix in 1..=32 {
            let net = Network::parse(&format!("0.0.0.0/{prefix}")).unwrap();
            let outside = 1u32 << (32 - prefix);
            assert!(net.contains(IpAddr::V4((outside - 1).into())));
            assert!(!net.contains(IpAddr::V4(outside.into())));
            let mapped = format!("::ffff:0.0.0.0/{}", 96 + prefix);
            assert!(Network::parse(&mapped) == Some(net));
        }
        for prefix in 1..=128 {
            let net = Network::parse(&format!("::/{prefix}")).unwrap();
            let outside = 1u128 << (128 - prefix);
            assert!(net.contains(IpAddr::V6((outside - 1).into())));
            assert!(!net.contains(IpAddr::V6(outside.into())));
        }
    }

    #[test]
    fn strict_mode_rejects_default_routes_including_mapped_and_split_forms() {
        for cidrs in [
            &["0.0.0.0/0"][..],
            &["::ffff:0.0.0.0/96"],
            &["::/0"],
            &["128.0.0.0/1", "0.0.0.0/1"],
            &["::/1", "8000::/1"],
        ] {
            assert_eq!(permits(cidrs, PEER, true), Err(Denial::InvalidPolicy));
        }
        assert_eq!(permits(&["0.0.0.0/0"], PEER, false), Ok(true));
        assert_eq!(permits(&["::/0"], "2001:db8::1", false), Ok(true));
        assert_eq!(permits(&["::ffff:0.0.0.0/96"], PEER, false), Ok(true));
    }

    #[test]
    fn malformed_trailing_rules_and_excessive_limits_invalidate_the_whole_list() {
        for raw in [
            "",
            "192.0.2.7",
            "192.0.2.7/24",
            "192.0.2.0/33",
            "192.0.2.0/+24",
            "192.0.2.0/024",
            "192.0.02.0/24",
            "192.0.2.0/24/0",
            "192.0.2.0/24 ",
            "2001:db8::/129",
            "2001:db8::1/64",
            "::ffff:0.0.0.0/95",
            "::ffff:192.0.2.0/120",
            &"0".repeat(50),
        ] {
            assert_eq!(
                permits(&["192.0.2.0/24", raw], PEER, false),
                Err(Denial::InvalidPolicy)
            );
        }
        let ip = peer(PEER).unwrap();
        for max_cidrs in [0, 1, MAX_CIDRS + 1, usize::MAX] {
            assert_eq!(
                Policy {
                    max_cidrs,
                    ..LIVE.policy
                }
                .permits(ip),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(permits(&[], PEER, false), Err(Denial::InvalidPolicy));
        let rules: Vec<_> = (0..MAX_CIDRS).map(|n| format!("192.0.2.{n}/32")).collect();
        let cidrs: Vec<_> = rules.iter().map(String::as_str).collect();
        let policy = Policy {
            cidrs: &cidrs,
            max_cidrs: MAX_CIDRS,
            ..LIVE.policy
        };
        assert_eq!(policy.permits(ip), Ok(true));
    }

    #[test]
    fn binding_precedes_terminal_evidence_and_existing_latches() {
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
            assert!(AdminApiIpAllowGuard::new(binding).is_err());
        }
        for other in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                policy_id: 4,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let mut g = guard();
            assert_eq!(g.observe(other, Status::Suspended), Err(Denial::Forbidden));
            assert_eq!(
                g.observe(BINDING, Status::Quarantined),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe(BINDING, Status::Active), Ok(()));
            assert_eq!(g.observe(BINDING, Status::Revoked), Err(Denial::Revoked));
            assert_eq!(g.observe(other, Status::Active), Err(Denial::Forbidden));
            assert_eq!(
                g.observe(BINDING, Status::Quarantined),
                Err(Denial::Revoked)
            );
        }
    }

    #[test]
    fn matching_events_latch_before_time_policy_auth_and_peer_validation() {
        let classes = BTreeSet::from(["security".into()]);
        let s = Signer {
            grants: &NoLookup,
            ..signer(&classes)
        };
        for (status, denial) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Suspended, Denial::Suspended),
        ] {
            let live = Live {
                status,
                policy: Policy {
                    max_cidrs: 0,
                    ..LIVE.policy
                },
                ..LIVE
            };
            let mut g = guard();
            assert_eq!(g.check(live, &s, "", "", -1), Err(denial));
            assert_eq!(g.check(LIVE, &s, PEER, WRITE, i64::MAX), Err(denial));
            assert_eq!(g.observe(BINDING, Status::Active), Err(denial));
            let mut g = guard();
            assert_eq!(
                g.admit_replacement(live, &s, "", &[], None, -1),
                Err(denial)
            );
            assert_eq!(
                g.check(LIVE, &signer(&classes), PEER, WRITE, 3),
                Err(denial)
            );
        }
    }

    #[test]
    fn only_valid_admissions_advance_the_clock() {
        let classes = BTreeSet::from(["security".into()]);
        let s = signer(&classes);
        let mut g = guard();
        assert_eq!(g.check(LIVE, &s, PEER, WRITE, 0), Ok(()));
        assert_eq!(g.check(LIVE, &s, PEER, WRITE, 5), Ok(()));
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                g.check(LIVE, &s, PEER, WRITE, now),
                Err(Denial::InvalidTime)
            );
            assert_eq!(
                g.admit_replacement(LIVE, &s, PEER, OTHER, None, now),
                Err(Denial::InvalidTime)
            );
        }
        let invalid = Live {
            policy: Policy {
                max_cidrs: usize::MAX,
                ..LIVE.policy
            },
            ..LIVE
        };
        assert_eq!(
            g.check(invalid, &s, PEER, WRITE, 100),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.admit_replacement(LIVE, &s, PEER, &["::/0"], None, 100),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.check(LIVE, &s, "198.51.100.1", WRITE, 100),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.check(LIVE, &s, PEER, WRITE, 5), Ok(()));
        assert_eq!(
            g.admit_replacement(LIVE, &s, PEER, &["::ffff:192.0.2.7/128"], None, 6),
            Ok(Generation(9))
        );
        assert_eq!(g.check(LIVE, &s, PEER, WRITE, 7), Err(Denial::Retired));
    }

    #[test]
    fn quorum_requires_distinct_eligible_reviewers_of_the_exact_change() {
        let classes = BTreeSet::from(["security".into()]);
        let s = signer(&classes);
        let first = || vote(&classes, 2);
        let second = || vote(&classes, 3);
        let mut g = guard();
        let mut change =
            |quorum| g.admit_replacement(LIVE, &s, "::ffff:192.0.2.7", OTHER, quorum, 4);
        assert_eq!(change(None), Err(Denial::SelfLockout));
        for bad in [
            first(),
            vote(&classes, 1),
            Approval {
                requester: actor(2),
                ..second()
            },
            Approval {
                proposed: LIVE.policy.cidrs,
                ..second()
            },
            Approval {
                binding: Binding {
                    generation: Generation(9),
                    ..BINDING
                },
                ..second()
            },
        ] {
            assert_eq!(change(Some([first(), bad])), Err(Denial::SelfLockout));
        }
        let mut bad = second();
        bad.signer.domain = Some(8);
        assert_eq!(change(Some([first(), bad])), Err(Denial::Forbidden));
        let mut bad = second();
        bad.signer.grants = &Grant(WRITE, true);
        assert_eq!(change(Some([first(), bad])), Err(Denial::Forbidden));
        assert_eq!(change(Some([first(), second()])), Ok(Generation(9)));
        assert_eq!(change(Some([first(), second()])), Err(Denial::Retired));
    }

    #[test]
    fn quorum_never_bypasses_existing_policy_or_generation_overflow() {
        let classes = BTreeSet::from(["security".into()]);
        let s = signer(&classes);
        let quorum = Some([vote(&classes, 2), vote(&classes, 3)]);
        assert_eq!(
            guard().admit_replacement(LIVE, &s, "198.51.100.7", OTHER, quorum, 1),
            Err(Denial::Forbidden)
        );
        let binding = Binding {
            generation: Generation(u64::MAX),
            ..BINDING
        };
        let mut g = AdminApiIpAllowGuard::new(binding).unwrap();
        let live = Live { binding, ..LIVE };
        let s = Signer {
            grants: &NoLookup,
            ..s
        };
        assert_eq!(
            g.admit_replacement(live, &s, PEER, OTHER, None, 3),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.last_now, None);
    }
}
