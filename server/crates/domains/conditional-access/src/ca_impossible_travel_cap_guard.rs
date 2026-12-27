//! Serialize events for one verified user generation. Run as the final gate
//! after all other sign-in checks. Only a successful non-VPN sign-in moves
//! the physical baseline. Persist the history, policy floor and terminal
//! evidence together or require fresh enrollment after state loss.
#![forbid(unsafe_code)]

use crate::ca_geo_impossible_travel_guard as geo;
pub use crate::impossible_travel_guard::{Admission, MAX_CLOCK_SKEW_SECS, MAX_SPEED_KMH};
pub use geo::{Binding, Location};
use ipnet::IpNet;
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{ActorId, Generation};
use std::net::{IpAddr, Ipv4Addr};

pub const MAX_VPN_CIDRS_PER_USER: usize = 32;
pub const MIN_ELAPSED_SECS: i64 = 60;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Internal codes only. Return a uniform denial and never log the inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Compromised,
    Revoked,
    InvalidPolicy,
    Capacity,
    InvalidClock,
    InvalidEvidence,
    ImpossibleTravel,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
}

/// Terminal signals are independent, including during a policy outage.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub compromised: bool,
    pub revoked: bool,
    pub state: State,
    pub policy: Option<&'a Policy>,
}

#[derive(Clone, Copy)]
pub struct Observation {
    pub binding: Binding,
    pub location: Location,
    pub at_unix_seconds: i64,
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || !self.direct
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Limits {
    max_kmh: u32,
    skew_secs: i64,
}

impl Limits {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_kmh).contains(&self.max_kmh)
            || !(0..=ceiling.skew_secs).contains(&self.skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

const HARD_LIMITS: Limits = Limits {
    max_kmh: MAX_SPEED_KMH,
    skew_secs: MAX_CLOCK_SKEW_SECS,
};

/// Immutable snapshot of an audited policy for a single target generation.
/// Empty VPN lists disable exemptions. CIDRs must be network-aligned.
pub struct Policy {
    binding: Binding,
    limits: Limits,
    vpns: Vec<IpNet>,
}

impl Policy {
    /// Use both sealed principals from the same administrative request.
    pub fn authorize(
        writer: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        max_kmh: u32,
        skew_secs: i64,
        vpns: &[IpNet],
    ) -> Result<Self, Denial> {
        validate_binding(binding)?;
        if admin.role_group_ids().len() > 256 {
            return Err(Denial::Forbidden);
        }
        // Reuse the CA writer gate, including enforced security SoD, exact
        // PERM_CLASSES membership and multi-role global write reach. Only
        // the per-user CIDRs below can grant a VPN exemption.
        geo::Policy::authorize(writer, admin, binding.tenant_id, max_kmh, &[]).map_err(
            |e| match e {
                geo::Denial::InvalidPolicy => Denial::InvalidPolicy,
                _ => Denial::Forbidden,
            },
        )?;
        Self::compile(binding, Limits { max_kmh, skew_secs }, vpns)
    }

    fn compile(binding: Binding, limits: Limits, ranges: &[IpNet]) -> Result<Self, Denial> {
        limits.validate(HARD_LIMITS)?;
        if ranges.len() > MAX_VPN_CIDRS_PER_USER {
            return Err(Denial::Capacity);
        }
        let mut vpns = Vec::<IpNet>::new();
        vpns.try_reserve_exact(ranges.len())
            .map_err(|_| Denial::Capacity)?;
        for &range in ranges {
            let net = vpn_range(range)?;
            if vpns
                .iter()
                .any(|old| old.contains(&net) || net.contains(old))
            {
                return Err(Denial::InvalidPolicy);
            }
            vpns.push(net);
        }
        Ok(Self {
            binding,
            limits,
            vpns,
        })
    }

    fn validate_live(&self, ceiling: &Self) -> Result<(), Denial> {
        if self.binding != ceiling.binding || self.vpns.len() > ceiling.vpns.len() {
            return Err(Denial::InvalidPolicy);
        }
        self.limits.validate(ceiling.limits)?;
        if self.vpns.iter().any(|net| !ceiling.vpns.contains(net)) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn validate_binding(binding: Binding) -> Result<(), Denial> {
    if binding.tenant_id <= 0 || binding.generation == Generation(0) {
        return Err(Denial::BindingMismatch);
    }
    Ok(())
}

const PLATFORM_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16));

fn public(ip: IpAddr) -> bool {
    if ssrf::blocked(ip) || ip == PLATFORM_IP {
        return false;
    }
    match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

fn vpn_range(raw: IpNet) -> Result<IpNet, Denial> {
    let ip = raw.addr().to_canonical();
    let prefix = if ip != raw.addr() {
        raw.prefix_len()
            .checked_sub(96)
            .ok_or(Denial::InvalidPolicy)?
    } else {
        raw.prefix_len()
    };
    let net = IpNet::new(ip, prefix).map_err(|_| Denial::InvalidPolicy)?;
    // At /24 and /64 all excluded blocks cover the entire aligned range,
    // except the platform virtual IP which must be checked for containment.
    let minimum = if ip.is_ipv4() { 24 } else { 64 };
    if prefix < minimum || net.network() != ip || !public(ip) || net.contains(&PLATFORM_IP) {
        return Err(Denial::InvalidPolicy);
    }
    Ok(net)
}

fn position(mut point: Location) -> Result<Location, Denial> {
    let valid = |n: f64, limit: f64| {
        n.is_finite() && n.abs() <= limit && n.to_bits() != (-0.0_f64).to_bits()
    };
    if !valid(point.latitude, 90.0) || !valid(point.longitude, 180.0) {
        return Err(Denial::InvalidEvidence);
    }
    if point.latitude.abs() == 90.0 {
        point.longitude = 0.0;
    } else if point.longitude == 180.0 {
        point.longitude = -180.0;
    }
    Ok(point)
}

fn distance_mm(a: Location, b: Location) -> Result<u64, Denial> {
    if a == b {
        return Ok(0);
    }
    // Great-circle angle from cross and dot products, stable at antipodes.
    let (sa, ca) = a.latitude.to_radians().sin_cos();
    let (sb, cb) = b.latitude.to_radians().sin_cos();
    let (sd, cd) = (b.longitude - a.longitude).to_radians().sin_cos();
    let cross = (cb * sd).hypot(ca * sb - sa * cb * cd);
    let dot = sa * sb + ca * cb * cd;
    let mm = 6_371_008_800.0 * cross.atan2(dot);
    if !mm.is_finite() || mm <= 0.0 || mm > 21_000_000_000.0 {
        return Err(Denial::InvalidEvidence);
    }
    Ok(mm.ceil() as u64)
}

fn velocity_kmh(mm: u64, elapsed: i64) -> Result<u64, Denial> {
    if elapsed < MIN_ELAPSED_SECS {
        return Err(Denial::InvalidClock);
    }
    // 1 km/h = 2500/9 mm/s. Round both distance and speed upwards.
    let required = mm.checked_mul(9).ok_or(Denial::InvalidEvidence)?;
    let divisor = elapsed
        .unsigned_abs()
        .checked_mul(2500)
        .ok_or(Denial::InvalidClock)?;
    Ok(required.div_ceil(divisor))
}

pub struct CaImpossibleTravelCapGuard {
    ceiling: Policy,
    held_floor: Limits,
    trusted: Vec<IpNet>,
    baseline: Location,
    baseline_at: i64,
    last_observed: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl CaImpossibleTravelCapGuard {
    /// Initialize from a verified, successful physical sign-in with its
    /// authoritative server timestamp in `baseline.at_unix_seconds`. The ceiling
    /// fixes the original CIDR grants. New ranges require a new generation.
    pub fn new(
        binding: Binding,
        ceiling: Policy,
        baseline: Observation,
        now: i64,
    ) -> Result<Self, Denial> {
        validate_binding(binding)?;
        if baseline.binding != binding || ceiling.binding != binding {
            return Err(Denial::BindingMismatch);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || !(0..=now).contains(&baseline.at_unix_seconds)
        {
            return Err(Denial::InvalidClock);
        }
        let location = position(baseline.location)?;
        let mut trusted = Vec::new();
        trusted
            .try_reserve_exact(ceiling.vpns.len())
            .map_err(|_| Denial::Capacity)?;
        trusted.extend_from_slice(&ceiling.vpns);
        Ok(Self {
            held_floor: ceiling.limits,
            ceiling,
            trusted,
            baseline: location,
            baseline_at: baseline.at_unix_seconds,
            last_observed: baseline.at_unix_seconds,
            last_now: now,
            terminal: None,
        })
    }

    /// Deliver authoritative events without a principal, time or policy.
    /// Compromise supersedes revocation even when the reports arrive apart.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        if live.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if live.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        match live.state {
            State::Active => Ok(()),
            State::Unknown | State::Quarantined => Err(Denial::Forbidden),
        }
    }

    /// Supply trusted Unix seconds and a verified peer and observation from
    /// this connection. Missing evidence, including VPN evidence, fails closed.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        peer: IpAddr,
        current: Option<Observation>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check(user, live, peer, current, now)
    }

    fn check(
        &mut self,
        actor: impl Into<Actor>,
        live: Live<'_>,
        peer: IpAddr,
        current: Option<Observation>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.observe(live)?;
        actor.into().require_direct_user(live.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let current = current.ok_or(Denial::InvalidEvidence)?;
        if current.binding != live.binding {
            return Err(Denial::BindingMismatch);
        }
        let at = current.at_unix_seconds;
        if !(self.last_observed..=MAX_UNIX_SECONDS).contains(&at) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate_live(&self.ceiling)?;
        let floor = Limits {
            max_kmh: self.held_floor.max_kmh.min(policy.limits.max_kmh),
            skew_secs: self.held_floor.skew_secs.min(policy.limits.skew_secs),
        };
        if at.abs_diff(now) > floor.skew_secs.unsigned_abs() {
            return Err(Denial::InvalidClock);
        }
        // Use the earliest possible arrival and latest possible departure.
        // A delayed report must not buy extra time on the following leg.
        let elapsed = at
            .min(now)
            .checked_sub(self.baseline_at)
            .ok_or(Denial::InvalidClock)?;
        let location = position(current.location)?;
        let peer = peer.to_canonical();
        if !public(peer) {
            return Err(Denial::InvalidEvidence);
        }
        let speed = velocity_kmh(distance_mm(self.baseline, location)?, elapsed)?;

        // Valid tightening survives a velocity denial and rollback to an
        // earlier policy. Only physical admission moves the baseline.
        self.held_floor = floor;
        self.trusted.retain(|net| policy.vpns.contains(net));
        self.last_now = now;
        self.last_observed = at;
        if self.trusted.iter().any(|net| net.contains(&peer)) {
            return Ok(Admission::KeepBaseline);
        }
        if speed > u64::from(floor.max_kmh) {
            return Err(Denial::ImpossibleTravel);
        }
        self.baseline = location;
        self.baseline_at = at.max(now);
        Ok(Admission::AdvanceBaseline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Admission::*;
    use Denial::*;

    const LIMITS: Limits = Limits {
        max_kmh: 200,
        skew_secs: 30,
    };
    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            user_id: ActorId::new(4).unwrap(),
            generation: Generation(3),
        }
    }

    fn others() -> [Binding; 4] {
        [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(5).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(2),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ]
    }

    fn direct() -> Actor {
        let b = binding();
        Actor {
            domain: Some(b.tenant_id),
            user_id: b.user_id,
            generation: b.generation,
            direct: true,
        }
    }

    fn fix(at_unix_seconds: i64, longitude: f64) -> Observation {
        Observation {
            binding: binding(),
            location: Location {
                latitude: 0.0,
                longitude,
            },
            at_unix_seconds,
        }
    }

    fn policy(ranges: &[&str]) -> Policy {
        let nets: Vec<_> = ranges.iter().map(|s| s.parse().unwrap()).collect();
        Policy::compile(binding(), LIMITS, &nets).unwrap()
    }

    fn live(policy: &Policy) -> Live<'_> {
        Live {
            binding: binding(),
            compromised: false,
            revoked: false,
            state: State::Active,
            policy: Some(policy),
        }
    }

    fn guard(ranges: &[&str]) -> CaImpossibleTravelCapGuard {
        CaImpossibleTravelCapGuard::new(binding(), policy(ranges), fix(0, 0.0), 0).unwrap()
    }

    #[test]
    fn binding_checks_precede_fences_and_reject_unbound_inputs() {
        let p = policy(&[]);
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            let baseline = Observation {
                binding: b,
                ..fix(0, 0.0)
            };
            let ceiling = Policy {
                binding: b,
                ..policy(&[])
            };
            assert!(matches!(
                CaImpossibleTravelCapGuard::new(b, ceiling, baseline, 0),
                Err(BindingMismatch)
            ));
        }
        for other in others() {
            let mut g = guard(&[]);
            let foreign = Live {
                binding: other,
                compromised: true,
                ..live(&p)
            };
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            let evidence = Observation {
                binding: other,
                ..fix(60, 0.0)
            };
            assert_eq!(
                g.check(direct(), live(&p), PEER, Some(evidence), 60),
                Err(BindingMismatch)
            );
            let other_policy = Policy {
                binding: other,
                ..policy(&[])
            };
            assert_eq!(
                g.check(direct(), live(&other_policy), PEER, Some(fix(60, 0.0)), 60),
                Err(InvalidPolicy)
            );
            assert_eq!(
                g.observe(Live {
                    revoked: true,
                    ..live(&p)
                }),
                Err(Revoked)
            );
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(g.observe(live(&p)), Err(Revoked));
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn only_the_bound_direct_user_can_evaluate() {
        let mut g = guard(&[]);
        let p = policy(&[]);
        for actor in [
            Actor {
                domain: None,
                ..direct()
            },
            Actor {
                domain: Some(8),
                ..direct()
            },
            Actor {
                user_id: ActorId::new(5).unwrap(),
                ..direct()
            },
            Actor {
                generation: Generation(0),
                ..direct()
            },
            Actor {
                generation: Generation(4),
                ..direct()
            },
            Actor {
                direct: false,
                ..direct()
            },
        ] {
            assert_eq!(
                g.check(actor, live(&p), PEER, Some(fix(60, 0.0)), 60),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.check(direct(), live(&p), PEER, None, 60),
            Err(InvalidEvidence)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn terminal_evidence_wins_over_actor_clock_policy_and_transient_state() {
        let p = policy(&[]);
        let bad = Actor {
            direct: false,
            ..direct()
        };
        let revoked = Live {
            revoked: true,
            state: State::Quarantined,
            policy: None,
            ..live(&p)
        };
        for compromised in [false, true] {
            let mut g = guard(&[]);
            let event = Live {
                compromised,
                ..revoked
            };
            let reason = if compromised { Compromised } else { Revoked };
            assert_eq!(g.check(bad, event, PEER, None, i64::MAX), Err(reason));
            assert_eq!(g.check(bad, live(&p), PEER, None, -1), Err(reason));
            assert_eq!(
                g.observe(Live {
                    compromised: true,
                    ..live(&p)
                }),
                Err(Compromised)
            );
            assert_eq!(g.observe(revoked), Err(Compromised));
            assert_eq!(g.observe(live(&p)), Err(Compromised));
            assert_eq!(g.last_now, 0);
        }
        let mut g = guard(&[]);
        for state in [State::Unknown, State::Quarantined] {
            assert_eq!(g.observe(Live { state, ..live(&p) }), Err(Forbidden));
        }
        assert_eq!(
            g.check(direct(), live(&p), PEER, Some(fix(60, 0.0)), 60),
            Ok(AdvanceBaseline)
        );
    }

    #[test]
    fn invalid_policy_and_extreme_clocks_cannot_change_any_watermark() {
        let ranges = ["8.8.8.0/24"];
        let p = policy(&ranges);
        let mut g = guard(&ranges);
        let tight = Limits {
            max_kmh: 1,
            skew_secs: 0,
        };
        for limits in [
            Limits {
                max_kmh: 0,
                ..tight
            },
            Limits {
                max_kmh: MAX_SPEED_KMH + 1,
                ..tight
            },
            Limits {
                skew_secs: -1,
                ..tight
            },
            Limits {
                skew_secs: MAX_CLOCK_SKEW_SECS + 1,
                ..tight
            },
        ] {
            assert!(matches!(
                Policy::compile(binding(), limits, &[]),
                Err(InvalidPolicy)
            ));
        }
        let fast = Policy {
            limits: Limits {
                max_kmh: LIMITS.max_kmh + 1,
                ..tight
            },
            ..policy(&[])
        };
        let skewed = Policy {
            limits: Limits {
                skew_secs: LIMITS.skew_secs + 1,
                ..tight
            },
            ..policy(&[])
        };
        let foreign = Policy {
            limits: tight,
            ..policy(&["1.1.1.1/32"])
        };
        for policy in [None, Some(&fast), Some(&skewed), Some(&foreign)] {
            let bad = Live { policy, ..live(&p) };
            assert_eq!(
                g.check(direct(), bad, PEER, Some(fix(900, 0.0)), 900),
                Err(InvalidPolicy)
            );
        }
        let strict = Policy {
            limits: tight,
            ..policy(&[])
        };
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(direct(), live(&strict), PEER, Some(fix(now, 0.0)), now),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == LIMITS);
        assert_eq!((g.last_now, g.last_observed), (0, 0));
        assert_eq!(
            g.check(direct(), live(&p), PEER, Some(fix(60, 90.0)), 60),
            Ok(KeepBaseline)
        );
    }

    #[test]
    fn velocity_denial_retains_tighter_speed_skew_and_removed_exemptions() {
        let ranges = ["8.8.8.0/24"];
        let mut g = guard(&ranges);
        let original = policy(&ranges);
        let tight = Policy {
            limits: Limits {
                max_kmh: 100,
                skew_secs: 0,
            },
            ..policy(&[])
        };
        let first = g.check(direct(), live(&tight), PEER, Some(fix(3600, 1.0)), 3600);
        assert_eq!(first, Err(ImpossibleTravel));
        assert_eq!(format!("{first:?}"), "Err(ImpossibleTravel)");
        assert_eq!(g.baseline_at, 0);
        let mut retry = |at, now| g.check(direct(), live(&original), PEER, Some(fix(at, 1.0)), now);
        assert_eq!(retry(3599, 3599), Err(InvalidClock));
        assert_eq!(retry(3601, 3602), Err(InvalidClock));
        assert_eq!(retry(4003, 4003), Err(ImpossibleTravel));
        assert_eq!(retry(4004, 4004), Ok(AdvanceBaseline));
        assert_eq!(g.baseline_at, 4004);
        assert!(g.held_floor == tight.limits);
    }

    #[test]
    fn skew_at_departure_cannot_extend_the_next_leg() {
        let p = policy(&[]);
        for (at, now) in [(60, 90), (90, 60)] {
            let mut g = guard(&[]);
            let mut sign_in =
                |time, server, lon| g.check(direct(), live(&p), PEER, Some(fix(time, lon)), server);
            assert_eq!(sign_in(at, now, 0.0), Ok(AdvanceBaseline));
            assert_eq!(sign_in(149, 149, 0.0), Err(InvalidClock));
            assert_eq!(sign_in(150, 150, 0.04), Err(ImpossibleTravel));
        }
    }

    #[test]
    fn elapsed_window_and_skew_never_create_travel_time() {
        let p = policy(&[]);
        for at in [i64::MIN, -1, 61, i64::MAX] {
            assert!(matches!(
                CaImpossibleTravelCapGuard::new(binding(), policy(&[]), fix(at, 0.0), 60),
                Err(InvalidClock)
            ));
        }
        let mut g = guard(&[]);
        for (at, now) in [
            (0, 0),
            (59, 60),
            (60, 59),
            (91, 60),
            (60, 91),
            (i64::MAX, 60),
            (i64::MIN, 60),
        ] {
            assert_eq!(
                g.check(direct(), live(&p), PEER, Some(fix(at, 0.0)), now),
                Err(InvalidClock)
            );
        }
        // 0.04 degrees would fit at 90 seconds but cannot fit at 60.
        for (at, now) in [(60, 90), (90, 60)] {
            assert_eq!(
                guard(&[]).check(direct(), live(&p), PEER, Some(fix(at, 0.04)), now),
                Err(ImpossibleTravel)
            );
        }
        assert_eq!(
            g.check(direct(), live(&p), PEER, Some(fix(60, 0.0)), 60),
            Ok(AdvanceBaseline)
        );
        assert_eq!(
            g.check(direct(), live(&p), PEER, Some(fix(119, 0.0)), 119),
            Err(InvalidClock)
        );
        assert_eq!(
            g.check(
                direct(),
                live(&p),
                PEER,
                Some(fix(MAX_UNIX_SECONDS, 180.0)),
                MAX_UNIX_SECONDS
            ),
            Ok(AdvanceBaseline)
        );
    }

    #[test]
    fn invalid_coordinates_fail_on_both_sides_even_for_trusted_peers() {
        let ranges = ["8.8.8.8/32"];
        let p = policy(&ranges);
        let mut g = guard(&ranges);
        for n in [
            -0.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            90.0_f64.next_up(),
            (-90.0_f64).next_down(),
        ] {
            for location in [
                Location {
                    latitude: n,
                    longitude: 0.0,
                },
                Location {
                    latitude: 0.0,
                    longitude: 2.0 * n,
                },
            ] {
                let bad = Observation {
                    location,
                    ..fix(60, 0.0)
                };
                assert!(matches!(
                    CaImpossibleTravelCapGuard::new(binding(), policy(&[]), bad, 60),
                    Err(InvalidEvidence)
                ));
                assert_eq!(
                    g.check(direct(), live(&p), PEER, Some(bad), 60),
                    Err(InvalidEvidence)
                );
            }
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn distance_and_velocity_round_outward_and_handle_global_extremes() {
        let point = |latitude, longitude| {
            position(Location {
                latitude,
                longitude,
            })
            .unwrap()
        };
        for lat in [-90.0, 0.0, 90.0] {
            let lon = if lat == 0.0 { 180.0 } else { 7.0 };
            assert_eq!(distance_mm(point(lat, -180.0), point(lat, lon)), Ok(0));
        }
        let short = distance_mm(point(0.0, 179.999), point(0.0, -179.999)).unwrap();
        assert_eq!(short, 222_391);
        let far = distance_mm(point(0.0, 0.0), point(0.0, 180.0)).unwrap();
        assert_eq!(far, 20_015_114_443);
        assert_eq!(velocity_kmh(100_000_000, 3600), Ok(100));
        assert_eq!(velocity_kmh(100_000_001, 3600), Ok(101));
        assert_eq!(velocity_kmh(u64::MAX, 60), Err(InvalidEvidence));
        assert_eq!(velocity_kmh(1, i64::MAX), Err(InvalidClock));
    }

    #[test]
    fn vpn_exemption_is_canonical_and_keeps_physical_history_and_time_order() {
        for (range, ip) in [
            ("8.8.8.0/24", "::ffff:8.8.8.9"),
            ("::ffff:8.8.8.0/120", "8.8.8.9"),
            ("2606:4700:4700::/64", "2606:4700:4700::1111"),
        ] {
            let mut g = guard(&[range]);
            let p = policy(&[range]);
            let peer = ip.parse().unwrap();
            assert_eq!(
                g.check(direct(), live(&p), peer, Some(fix(100, 90.0)), 100),
                Ok(KeepBaseline)
            );
            assert_eq!(
                g.check(direct(), live(&p), peer, Some(fix(99, 90.0)), 101),
                Err(InvalidClock)
            );
            let other = "1.1.1.1".parse().unwrap();
            assert_eq!(
                g.check(direct(), live(&p), other, Some(fix(160, 90.0)), 160),
                Err(ImpossibleTravel)
            );
            assert_eq!(
                g.check(direct(), live(&p), other, Some(fix(220, 0.0)), 220),
                Ok(AdvanceBaseline)
            );
        }
    }

    #[test]
    fn reject_special_peers_and_whole_unsafe_or_ambiguous_ranges() {
        let good: IpNet = "8.8.8.0/24".parse().unwrap();
        let p = policy(&[]);
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "100.100.100.200",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "192.0.2.1",
            "224.0.0.1",
            "::",
            "::1",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "64:ff9b::a9fe:a9fe",
            "2001:db8::1",
            "2002:a9fe:a9fe::1",
        ] {
            let peer: IpAddr = ip.parse().unwrap();
            assert!(matches!(
                Policy::compile(binding(), LIMITS, &[good, peer.into()]),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                guard(&[]).check(direct(), live(&p), peer, Some(fix(60, 0.0)), 60),
                Err(InvalidEvidence)
            );
        }
        for range in [
            "0.0.0.0/0",
            "8.8.8.1/24",
            "8.8.8.0/23",
            "168.63.129.0/24",
            "169.254.0.0/16",
            "::/0",
            "::ffff:8.8.8.0/95",
            "2606:4700:4700::/63",
            "2606:4700:4700::1/64",
            "8.8.8.8/32",
            "::ffff:8.8.8.0/120",
        ] {
            assert!(matches!(
                Policy::compile(binding(), LIMITS, &[good, range.parse().unwrap()]),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn per_user_capacity_is_bounded_before_compilation() {
        let mut ranges: Vec<IpNet> = (1..=MAX_VPN_CIDRS_PER_USER)
            .map(|n| IpAddr::V4(Ipv4Addr::new(8, 8, 8, n.try_into().unwrap())).into())
            .collect();
        assert!(Policy::compile(binding(), HARD_LIMITS, &ranges).is_ok());
        ranges.push(PEER.into());
        assert!(matches!(
            Policy::compile(binding(), LIMITS, &ranges),
            Err(Capacity)
        ));
    }
}
