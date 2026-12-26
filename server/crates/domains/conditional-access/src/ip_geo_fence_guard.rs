//! Keep one guard per tenant and serialize successful sign-ins through it.
//! Use trusted peer and GeoIP evidence for the same connection. Run this as
//! the final gate so a failed authentication cannot move the travel baseline.
//! History is in memory only. No raw addresses or coordinates in diagnostics.
#![forbid(unsafe_code)]

use ipnet::IpNet;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::HashMap;
use std::net::IpAddr;

pub const MAX_CIDRS_PER_TENANT: usize = 1024;
pub const MAX_ACTORS_PER_TENANT: usize = 65_536;
pub const MAX_SPEED_KMH: u32 = 2000;
// Last whole second of year 9999. This also bounds every speed * time product.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Complete tenant snapshot. Empty allow lists deny every sign-in.
/// Use network addresses with explicit prefixes. Mapped IPv6 prefixes
/// /96 through /128 correspond to IPv4 /0 through /32.
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub allow: &'a [&'a str],
    pub block: &'a [&'a str],
    pub max_speed_kmh: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Location {
    pub latitude_microdegrees: i32,
    pub longitude_microdegrees: i32,
}

#[derive(Clone, Copy)]
pub struct SignIn {
    pub ip: IpAddr,
    /// Only a confirmed negative admits the peer.
    pub tor_or_proxy: Option<bool>,
    pub location: Option<Location>,
    pub now_unix_seconds: i64,
}

/// Internal reasons only. Return a uniform denial to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    Capacity,
    InvalidPeer,
    Blocked,
    NotAllowed,
    TorOrProxy,
    InvalidLocation,
    InvalidTime,
    ImpossibleTravel,
}

struct Networks {
    allow: Vec<IpNet>,
    block: Vec<IpNet>,
    max_speed_kmh: u32,
}

fn parse_cidr(text: &str) -> Result<IpNet, Denial> {
    // Longest mixed IPv6 literal plus "/128".
    if text.len() > 49 {
        return Err(Denial::InvalidPolicy);
    }
    let (host, bits) = text.split_once('/').ok_or(Denial::InvalidPolicy)?;
    if bits.len() > 3
        || !bits.bytes().all(|b| b.is_ascii_digit())
        || (bits.len() > 1 && bits.starts_with('0'))
    {
        return Err(Denial::InvalidPolicy);
    }
    let ip = host.parse::<IpAddr>().map_err(|_| Denial::InvalidPolicy)?;
    let mut prefix = bits.parse::<u8>().map_err(|_| Denial::InvalidPolicy)?;
    let canonical = ip.to_canonical();
    if ip != canonical {
        prefix = prefix.checked_sub(96).ok_or(Denial::InvalidPolicy)?;
    }
    let net = IpNet::new(canonical, prefix).map_err(|_| Denial::InvalidPolicy)?;
    // Never broaden a misconfigured rule by silently masking host bits.
    if net.network() != canonical {
        return Err(Denial::InvalidPolicy);
    }
    Ok(net)
}

fn parse_list(cidrs: &[&str]) -> Result<Vec<IpNet>, Denial> {
    let mut networks = Vec::new();
    networks
        .try_reserve_exact(cidrs.len())
        .map_err(|_| Denial::Capacity)?;
    for text in cidrs {
        networks.push(parse_cidr(text)?);
    }
    Ok(networks)
}

impl Networks {
    fn compile(policy: Policy<'_>) -> Result<Self, Denial> {
        let count = policy
            .allow
            .len()
            .checked_add(policy.block.len())
            .ok_or(Denial::Capacity)?;
        if count > MAX_CIDRS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        if !(1..=MAX_SPEED_KMH).contains(&policy.max_speed_kmh) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allow: parse_list(policy.allow)?,
            block: parse_list(policy.block)?,
            max_speed_kmh: policy.max_speed_kmh,
        })
    }

    fn check_peer(&self, sign_in: SignIn) -> Result<(), Denial> {
        let ip = sign_in.ip.to_canonical();
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(Denial::InvalidPeer);
        }
        if self.block.iter().any(|net| net.contains(&ip)) {
            return Err(Denial::Blocked);
        }
        if sign_in.tor_or_proxy != Some(false) {
            return Err(Denial::TorOrProxy);
        }
        if !self.allow.iter().any(|net| net.contains(&ip)) {
            return Err(Denial::NotAllowed);
        }
        Ok(())
    }
}

impl Location {
    fn validated(mut self) -> Result<Self, Denial> {
        if !(-90_000_000..=90_000_000).contains(&self.latitude_microdegrees)
            || !(-180_000_000..=180_000_000).contains(&self.longitude_microdegrees)
        {
            return Err(Denial::InvalidLocation);
        }
        // Equivalent coordinates must also agree at zero elapsed time.
        if self.latitude_microdegrees.unsigned_abs() == 90_000_000 {
            self.longitude_microdegrees = 0;
        } else if self.longitude_microdegrees == 180_000_000 {
            self.longitude_microdegrees = -180_000_000;
        }
        Ok(self)
    }

    // Great-circle distance on a sphere. atan2 stays well conditioned at
    // antipodes and across the date line. Inputs are bounded before conversion.
    fn distance_km(self, other: Self) -> f64 {
        const EARTH_RADIUS_KM: f64 = 6371.0088;
        let radians = |micro: i32| (f64::from(micro) / 1_000_000.0).to_radians();
        let (sin_a, cos_a) = radians(self.latitude_microdegrees).sin_cos();
        let (sin_b, cos_b) = radians(other.latitude_microdegrees).sin_cos();
        let delta = radians(other.longitude_microdegrees) - radians(self.longitude_microdegrees);
        let (sin_delta, cos_delta) = delta.sin_cos();
        let east = cos_b * sin_delta;
        let north = cos_a * sin_b - sin_a * cos_b * cos_delta;
        let dot = sin_a * sin_b + cos_a * cos_b * cos_delta;
        EARTH_RADIUS_KM * east.hypot(north).atan2(dot)
    }
}

struct Seen {
    at: i64,
    location: Location,
}

impl Seen {
    fn check_travel(&self, next: &Self, max_speed_kmh: u32) -> Result<(), Denial> {
        let seconds = next
            .at
            .checked_sub(self.at)
            .filter(|&s| s >= 0)
            .ok_or(Denial::InvalidTime)?;
        if self.location == next.location {
            return Ok(());
        }
        // Compare cross products to avoid truncating velocity or dividing by zero.
        let budget = seconds
            .checked_mul(i64::from(max_speed_kmh))
            .ok_or(Denial::InvalidTime)?;
        let required = self.location.distance_km(next.location) * 3600.0;
        if seconds == 0 || !required.is_finite() || required > budget as f64 {
            return Err(Denial::ImpossibleTravel);
        }
        Ok(())
    }
}

pub struct IpGeoFenceGuard {
    tenant_id: i64,
    networks: Option<Networks>,
    last_seen: HashMap<ActorId, Seen>,
}

impl IpGeoFenceGuard {
    /// Start closed until a complete policy has been installed.
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            networks: None,
            last_seen: HashMap::new(),
        })
    }

    fn require_direct_user(
        &self,
        tenant: Option<i64>,
        guest: bool,
        impersonator: Option<ActorId>,
        agent_grant: Option<&str>,
    ) -> Result<(), Denial> {
        if tenant != Some(self.tenant_id)
            || guest
            || impersonator.is_some()
            || agent_grant.is_some()
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn direct_actor(&self, user: &UserPrincipal) -> Result<ActorId, Denial> {
        if user.generation() == Generation(0) {
            return Err(Denial::Forbidden);
        }
        self.require_direct_user(
            user.domain_id(),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        Ok(user.user())
    }

    /// Reject the entire proposed change on failure. Retain travel history
    /// across replacements, including changes to the speed limit.
    pub fn set_policy(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        policy: Policy<'_>,
    ) -> Result<(), Denial> {
        let actor = self.direct_actor(user)?;
        self.install(
            policy,
            (actor, user.generation()),
            (admin.actor(), admin.generation()),
            || !admin.sod_enforced() || admin.active_sod_classes().contains("security"),
            |required| admin.require_global_permission(required).is_ok(),
        )
    }

    fn install(
        &mut self,
        policy: Policy<'_>,
        user: (ActorId, Generation),
        admin: (ActorId, Generation),
        sod_allowed: impl FnOnce() -> bool,
        has_global: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        if policy.tenant_id != self.tenant_id
            || user.1 == Generation(0)
            || user != admin
            || !sod_allowed()
            || !has_global(&crate::POLICY_WRITE)
        {
            return Err(Denial::Forbidden);
        }
        self.networks = Some(Networks::compile(policy)?);
        Ok(())
    }

    /// Successful admission advances only this direct user's baseline.
    pub fn admit(&mut self, user: &UserPrincipal, sign_in: SignIn) -> Result<(), Denial> {
        let actor = self.direct_actor(user)?;
        self.admit_actor(actor, sign_in)
    }

    fn admit_actor(&mut self, actor: ActorId, sign_in: SignIn) -> Result<(), Denial> {
        let at = sign_in.now_unix_seconds;
        if !(0..=MAX_UNIX_SECONDS).contains(&at) {
            return Err(Denial::InvalidTime);
        }
        let networks = self.networks.as_ref().ok_or(Denial::InvalidPolicy)?;
        networks.check_peer(sign_in)?;
        let location = sign_in
            .location
            .ok_or(Denial::InvalidLocation)?
            .validated()?;
        let next = Seen { at, location };
        if let Some(previous) = self.last_seen.get_mut(&actor) {
            previous.check_travel(&next, networks.max_speed_kmh)?;
            *previous = next;
        } else {
            if self.last_seen.len() >= MAX_ACTORS_PER_TENANT {
                return Err(Denial::Capacity);
            }
            self.last_seen
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
            self.last_seen.insert(actor, next);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        allow: &["192.0.2.0/24", "2001:db8::/32"],
        block: &["192.0.2.128/25"],
        max_speed_kmh: 100,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn install(guard: &mut IpGeoFenceGuard, policy: Policy<'_>) -> Result<(), Denial> {
        let writer = (actor(1), Generation(3));
        guard.install(
            policy,
            writer,
            writer,
            || true,
            |perms| perms == ["access.policy_write"],
        )
    }

    fn guard(policy: Policy<'_>) -> IpGeoFenceGuard {
        let mut guard = IpGeoFenceGuard::new(policy.tenant_id).unwrap();
        install(&mut guard, policy).unwrap();
        guard
    }

    fn event(ip: &str, now: i64, longitude: i32) -> SignIn {
        SignIn {
            ip: ip.parse().unwrap(),
            tor_or_proxy: Some(false),
            location: Some(Location {
                latitude_microdegrees: 0,
                longitude_microdegrees: longitude,
            }),
            now_unix_seconds: now,
        }
    }

    #[test]
    fn direct_user_must_have_the_bound_tenant_and_no_delegation() {
        let guard = guard(POLICY);
        for (tenant, guest, impersonator, grant) in [
            (None, false, None, None),
            (Some(8), false, None, None),
            (Some(7), true, None, None),
            (Some(7), false, Some(actor(1)), None),
            (Some(7), false, None, Some("")),
        ] {
            assert_eq!(
                guard.require_direct_user(tenant, guest, impersonator, grant),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.require_direct_user(Some(7), false, None, None),
            Ok(())
        );
    }

    #[test]
    fn closed_until_same_tenant_authorized_writer_installs_a_policy() {
        assert!(IpGeoFenceGuard::new(0).is_err());
        let mut guard = IpGeoFenceGuard::new(7).unwrap();
        let writer = (actor(1), Generation(3));
        let sign_in = event("192.0.2.1", 0, 0);
        assert_eq!(
            install(
                &mut guard,
                Policy {
                    tenant_id: 8,
                    ..POLICY
                }
            ),
            Err(Denial::Forbidden)
        );
        for (admin, sod, permitted) in [
            ((actor(2), Generation(3)), true, true),
            ((actor(1), Generation(4)), true, true),
            (writer, false, true),
            (writer, true, false),
        ] {
            assert_eq!(
                guard.install(POLICY, writer, admin, || sod, |_| permitted),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.admit_actor(actor(1), sign_in),
            Err(Denial::InvalidPolicy)
        );
        install(
            &mut guard,
            Policy {
                allow: &[],
                ..POLICY
            },
        )
        .unwrap();
        assert_eq!(
            guard.admit_actor(actor(1), sign_in),
            Err(Denial::NotAllowed)
        );
        assert!(guard.last_seen.is_empty());
    }

    #[test]
    fn blocks_win_across_mapped_addresses_prefix_lengths_and_families() {
        let mut guard = guard(Policy {
            allow: &["::ffff:192.0.2.0/120", "192.0.2.128/32", "2001:db8::/32"],
            block: &["192.0.2.128/25", "::ffff:192.0.2.1/128", "2001:db8:1::/48"],
            ..POLICY
        });
        for ip in [
            "192.0.2.128",
            "::ffff:192.0.2.128",
            "192.0.2.1",
            "::ffff:c000:201",
            "2001:db8:1::1",
        ] {
            assert_eq!(
                guard.admit_actor(actor(1), event(ip, 0, 0)),
                Err(Denial::Blocked)
            );
        }
        for ip in ["198.51.100.1", "::ffff:198.51.100.1", "2001:db9::1"] {
            assert_eq!(
                guard.admit_actor(actor(1), event(ip, 0, 0)),
                Err(Denial::NotAllowed)
            );
        }
        for ip in ["192.0.2.127", "::ffff:192.0.2.127", "2001:db8:2::1"] {
            assert_eq!(guard.admit_actor(actor(1), event(ip, 0, 0)), Ok(()));
        }
    }

    #[test]
    fn wildcard_cannot_admit_special_peers_or_unverified_evidence() {
        let mut guard = guard(Policy {
            allow: &["0.0.0.0/0", "::/0"],
            ..POLICY
        });
        for ip in [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "224.0.0.1",
            "::ffff:224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "::ffff:255.255.255.255",
        ] {
            assert_eq!(
                guard.admit_actor(actor(1), event(ip, 0, 0)),
                Err(Denial::InvalidPeer)
            );
        }
        let mut sign_in = event("192.0.2.1", 1, 0);
        for flag in [Some(true), None] {
            sign_in.tor_or_proxy = flag;
            assert_eq!(
                guard.admit_actor(actor(1), sign_in),
                Err(Denial::TorOrProxy)
            );
        }
        sign_in.tor_or_proxy = Some(false);
        for location in [
            None,
            Some(Location {
                latitude_microdegrees: i32::MIN,
                longitude_microdegrees: 0,
            }),
            Some(Location {
                latitude_microdegrees: 0,
                longitude_microdegrees: 180_000_001,
            }),
        ] {
            sign_in.location = location;
            assert_eq!(
                guard.admit_actor(actor(1), sign_in),
                Err(Denial::InvalidLocation)
            );
        }
        assert!(guard.last_seen.is_empty());
    }

    #[test]
    fn reject_invalid_tail_or_speed_without_replacing_active_policy() {
        let mut guard = guard(POLICY);
        for bad in [
            "",
            "192.0.2.1",
            "192.0.2.1/24",
            "192.0.2.0/33",
            "192.0.2.0/+24",
            "192.0.2.0/024",
            "192.0.2.0/24\n",
            "2001:db8::/129",
            "::ffff:0.0.0.0/95",
            "::ffff:192.0.2.0/129",
            &"0".repeat(50),
        ] {
            let policy = Policy {
                block: &["198.51.100.0/24", bad],
                ..POLICY
            };
            assert_eq!(install(&mut guard, policy), Err(Denial::InvalidPolicy));
        }
        for max_speed_kmh in [0, MAX_SPEED_KMH + 1, u32::MAX] {
            assert_eq!(
                install(
                    &mut guard,
                    Policy {
                        max_speed_kmh,
                        ..POLICY
                    }
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        let result = guard.admit_actor(actor(1), event("192.0.2.128", 42, 0));
        assert_eq!(result, Err(Denial::Blocked));
        assert_eq!(format!("{result:?}"), "Err(Blocked)");
    }

    #[test]
    fn combined_cidr_limit_counts_duplicates_before_parsing() {
        let entries = vec!["192.0.2.0/24"; MAX_CIDRS_PER_TENANT];
        let mut first = guard(Policy {
            allow: &entries,
            block: &[],
            ..POLICY
        });
        assert_eq!(
            install(
                &mut first,
                Policy {
                    allow: &entries,
                    block: &["bad"],
                    ..POLICY
                }
            ),
            Err(Denial::Capacity)
        );
        let mut second = guard(Policy {
            tenant_id: 8,
            allow: &[],
            block: &entries,
            ..POLICY
        });
        let sign_in = event("192.0.2.1", 0, 0);
        assert_eq!(first.admit_actor(actor(1), sign_in), Ok(()));
        assert_eq!(second.admit_actor(actor(1), sign_in), Err(Denial::Blocked));
    }

    #[test]
    fn invalid_time_and_denials_never_move_or_create_a_baseline() {
        let mut guard = guard(POLICY);
        let user = actor(1);
        let at = |now, lon| event("192.0.2.1", now, lon);
        for invalid in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.admit_actor(user, at(invalid, 0)),
                Err(Denial::InvalidTime)
            );
        }
        assert!(guard.last_seen.is_empty());
        guard.admit_actor(user, at(10, 0)).unwrap();
        assert_eq!(guard.admit_actor(user, at(9, 0)), Err(Denial::InvalidTime));
        assert_eq!(
            guard.admit_actor(user, at(10, 1)),
            Err(Denial::ImpossibleTravel)
        );
        assert_eq!(
            guard.admit_actor(user, event("192.0.2.128", 5000, 1_000_000)),
            Err(Denial::Blocked)
        );
        assert_eq!(guard.admit_actor(user, at(10, 0)), Ok(()));
        // One equatorial degree at 100 km/h takes just over 4003 seconds.
        assert_eq!(
            guard.admit_actor(user, at(4013, 1_000_000)),
            Err(Denial::ImpossibleTravel)
        );
        assert_eq!(guard.admit_actor(user, at(4014, 1_000_000)), Ok(()));
        install(&mut guard, POLICY).unwrap();
        assert_eq!(
            guard.admit_actor(user, at(4015, 0)),
            Err(Denial::ImpossibleTravel)
        );
        assert_eq!(guard.admit_actor(actor(2), at(4015, 0)), Ok(()));
        assert_eq!(guard.admit_actor(user, at(MAX_UNIX_SECONDS, 0)), Ok(()));
    }

    #[test]
    fn great_circle_uses_short_arc_and_equivalent_coordinates() {
        let mut guard = guard(POLICY);
        let at = |now, lon| event("2001:db8::1", now, lon);
        guard.admit_actor(actor(1), at(0, 180_000_000)).unwrap();
        guard.admit_actor(actor(1), at(0, -180_000_000)).unwrap();
        guard.admit_actor(actor(1), at(5, 179_999_000)).unwrap();
        guard.admit_actor(actor(1), at(14, -179_999_000)).unwrap();
        assert_eq!(
            guard.admit_actor(actor(1), at(3600, 1000)),
            Err(Denial::ImpossibleTravel)
        );
        for lon in [0, 90_000_000] {
            let mut pole = at(0, lon);
            pole.location.as_mut().unwrap().latitude_microdegrees = 90_000_000;
            guard.admit_actor(actor(2), pole).unwrap();
        }
    }

    #[test]
    fn full_tenant_keeps_existing_history_and_cannot_starve_another() {
        let mut first = guard(POLICY);
        let sign_in = event("192.0.2.1", 0, 0);
        for id in (1..).take(MAX_ACTORS_PER_TENANT) {
            first.admit_actor(actor(id), sign_in).unwrap();
        }
        let extra = actor(i64::MAX);
        assert_eq!(first.admit_actor(extra, sign_in), Err(Denial::Capacity));
        assert_eq!(first.admit_actor(actor(1), sign_in), Ok(()));
        let mut second = guard(Policy {
            tenant_id: 8,
            ..POLICY
        });
        assert_eq!(second.admit_actor(extra, sign_in), Ok(()));
    }
}
