//! Serialize checks and revocation through one guard per verified session.
//! Restore terminal state from the session authority after restart. Supply
//! server-side policy, connection evidence and the actor's last successful
//! non-egress sign-in across sessions. Never advance that baseline on denial.
//! This guard stores no travel history.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
pub use setjoin_authz::session_step_up_guard::SessionStatus;
use setjoin_authz::session_step_up_guard::{
    Denial as SessionDenial, SessionBinding, SessionStepUpGuard,
};
use setjoin_contracts::ids::{ActorId, Generation};
use std::net::IpAddr;

pub use crate::ip_geo_fence_guard::MAX_SPEED_KMH;
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;
pub const MAX_TRUSTED_IPS_PER_TENANT: usize = 1024;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // End of year 9999.

/// The same verified issuance record supplies all four fields. The shared
/// session guard retains only a constant-time comparable JTI fingerprint.
pub struct Binding {
    tenant_id: i64,
    actor: ActorId,
    generation: Generation,
    session: SessionBinding,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        actor: ActorId,
        generation: Generation,
        jti: &str,
    ) -> Result<Self, Denial> {
        let session = SessionBinding::new(tenant_id, actor.get(), jti, generation.0)
            .map_err(|_| Denial::Forbidden)?;
        Ok(Self {
            tenant_id,
            actor,
            generation,
            session,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_speed_kmh: u32,
    pub max_clock_skew_secs: i64,
    /// Exact VPN or trusted egress addresses for this tenant.
    pub trusted_ips: &'a [IpAddr],
}

#[derive(Clone, Copy)]
pub struct Observation {
    pub latitude: f64,
    pub longitude: f64,
    pub at_unix_seconds: i64,
}

/// Resolve both observations for this actor. The peer is the verified
/// current connection address, never an untrusted forwarding header.
#[derive(Clone, Copy)]
pub struct Travel {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub peer: IpAddr,
    pub previous: Observation,
    pub current: Observation,
}

/// Apply only after the entire sign-in succeeds. Keep this internal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// The current observation may replace the previous one.
    AdvanceBaseline,
    /// Never record a VPN exit as the user's position or roll history back.
    KeepBaseline,
}

/// Fixed internal outcomes. Only StepUpRequired can start a fresh challenge.
/// Never expose the evaluation inputs to the client or diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Fenced,
    InvalidPolicy,
    InvalidTime,
    InvalidEvidence,
    StepUpRequired,
}

struct Principal {
    tenant_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Principal {
    fn require_direct_user(&self, live: &Binding) -> Result<(), Denial> {
        if self.tenant_id != Some(live.tenant_id)
            || self.actor != live.actor
            || self.generation == Generation(0)
            || self.generation != live.generation
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct ImpossibleTravelGuard {
    session: SessionStepUpGuard,
}

impl ImpossibleTravelGuard {
    pub fn new(binding: Binding) -> Self {
        Self {
            session: SessionStepUpGuard::new(binding.session),
        }
    }

    /// Apply authoritative lifecycle events even without travel evidence
    /// or an eligible principal. Success here grants no admission.
    pub fn observe(&mut self, live: &Binding, status: SessionStatus) -> Result<(), Denial> {
        self.session
            .observe(&live.session, status)
            .map_err(|reason| match reason {
                SessionDenial::Terminal => Denial::Fenced,
                _ => Denial::Forbidden,
            })
    }

    /// Only Ok passes the travel check. Supply None for incomplete history.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: &Binding,
        status: SessionStatus,
        policy: Policy<'_>,
        travel: Option<Travel>,
        now: i64,
    ) -> Result<Admission, Denial> {
        let principal = Principal {
            tenant_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        };
        self.check(principal, live, status, policy, travel, now)
    }

    fn check(
        &mut self,
        principal: Principal,
        live: &Binding,
        status: SessionStatus,
        policy: Policy<'_>,
        travel: Option<Travel>,
        now: i64,
    ) -> Result<Admission, Denial> {
        // Matching terminal evidence takes precedence over every fallible
        // input, including the clock and actor eligibility.
        self.observe(live, status)?;
        principal.require_direct_user(live)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if policy.tenant_id != live.tenant_id
            || !(1..=MAX_SPEED_KMH).contains(&policy.max_speed_kmh)
            || !(0..=MAX_CLOCK_SKEW_SECS).contains(&policy.max_clock_skew_secs)
            || policy.trusted_ips.len() > MAX_TRUSTED_IPS_PER_TENANT
        {
            return Err(Denial::InvalidPolicy);
        }
        let travel = travel.ok_or(Denial::StepUpRequired)?;
        if travel.tenant_id != live.tenant_id || travel.actor != live.actor {
            return Err(Denial::Forbidden);
        }
        let seconds = travel.elapsed(now, policy.max_clock_skew_secs)?;
        let previous = travel.previous.validated()?;
        let current = travel.current.validated()?;
        let peer = travel.peer.to_canonical();
        if !valid_peer(peer) {
            return Err(Denial::InvalidEvidence);
        }
        // Validate the entire list even after a match.
        let mut trusted = false;
        for ip in policy.trusted_ips {
            let ip = ip.to_canonical();
            if !valid_peer(ip) {
                return Err(Denial::InvalidPolicy);
            }
            trusted |= ip == peer;
        }
        if trusted {
            return Ok(Admission::KeepBaseline);
        }
        check_velocity(
            previous.distance_mm(current)?,
            seconds,
            policy.max_speed_kmh,
        )?;
        if seconds == 0 {
            Ok(Admission::KeepBaseline)
        } else {
            Ok(Admission::AdvanceBaseline)
        }
    }
}

fn valid_peer(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

impl Travel {
    fn elapsed(self, now: i64, skew: i64) -> Result<u64, Denial> {
        let current = self.current.at_unix_seconds;
        let previous = self.previous.at_unix_seconds;
        if !(0..=MAX_UNIX_SECONDS).contains(&current)
            || !(0..=MAX_UNIX_SECONDS).contains(&previous)
            || current.abs_diff(now) > skew.unsigned_abs()
        {
            return Err(Denial::InvalidTime);
        }
        // Tolerated rollback earns no travel time. A future timestamp
        // cannot increase the budget beyond the server clock.
        let delta = current
            .min(now)
            .checked_sub(previous)
            .ok_or(Denial::InvalidTime)?;
        if delta < 0 {
            return if delta.unsigned_abs() <= skew.unsigned_abs() {
                Ok(0)
            } else {
                Err(Denial::InvalidTime)
            };
        }
        u64::try_from(delta).map_err(|_| Denial::InvalidTime)
    }
}

impl Observation {
    fn validated(mut self) -> Result<Self, Denial> {
        if !self.latitude.is_finite()
            || !self.longitude.is_finite()
            || !(-90.0..=90.0).contains(&self.latitude)
            || !(-180.0..=180.0).contains(&self.longitude)
        {
            return Err(Denial::InvalidEvidence);
        }
        if self.latitude.abs() == 90.0 {
            self.longitude = 0.0;
        } else if self.longitude == 180.0 {
            self.longitude = -180.0;
        }
        Ok(self)
    }

    fn distance_mm(self, other: Self) -> Result<u64, Denial> {
        if self.latitude == other.latitude && self.longitude == other.longitude {
            return Ok(0);
        }
        // Spherical great-circle arc, stable near antipodes and the date line.
        const EARTH_RADIUS_MM: f64 = 6_371_008_800.0;
        let (sin_a, cos_a) = self.latitude.to_radians().sin_cos();
        let (sin_b, cos_b) = other.latitude.to_radians().sin_cos();
        let (sin_delta, cos_delta) = (other.longitude - self.longitude).to_radians().sin_cos();
        let east = cos_b * sin_delta;
        let north = cos_a * sin_b - sin_a * cos_b * cos_delta;
        let dot = sin_a * sin_b + cos_a * cos_b * cos_delta;
        let mm = EARTH_RADIUS_MM * east.hypot(north).atan2(dot);
        // Round outward once. Distinct points lost to floating-point
        // precision must never count as identical at zero elapsed time.
        if !mm.is_finite() || mm <= 0.0 || mm > 21_000_000_000.0 {
            return Err(Denial::InvalidEvidence);
        }
        Ok(mm.ceil() as u64)
    }
}

fn check_velocity(mm: u64, seconds: u64, max_speed_kmh: u32) -> Result<(), Denial> {
    // 1 km/h = 2500/9 mm/s. Cross multiplication preserves equality and
    // handles simultaneous observations without division or truncation.
    let required = mm.checked_mul(9).ok_or(Denial::InvalidEvidence)?;
    let budget = seconds
        .checked_mul(u64::from(max_speed_kmh))
        .and_then(|n| n.checked_mul(2500))
        .ok_or(Denial::InvalidTime)?;
    if required > budget {
        return Err(Denial::StepUpRequired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Admission::{AdvanceBaseline, KeepBaseline};
    use SessionStatus::{ActiveDirectUser, Compromised, Ineligible, Revoked};

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_speed_kmh: 100,
        max_clock_skew_secs: 5,
        trusted_ips: &[],
    };
    const ORIGIN: Observation = Observation {
        latitude: 0.0,
        longitude: 0.0,
        at_unix_seconds: 100,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn direct() -> Principal {
        Principal {
            tenant_id: Some(7),
            actor: actor(1),
            generation: Generation(2),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn binding() -> Binding {
        Binding::new(7, actor(1), Generation(2), "a").unwrap()
    }

    fn journey() -> Travel {
        Travel {
            tenant_id: 7,
            actor: actor(1),
            peer: "192.0.2.1".parse().unwrap(),
            previous: ORIGIN,
            current: Observation {
                longitude: 1.0,
                ..ORIGIN
            },
        }
    }

    fn evaluate(travel: Travel, policy: Policy<'_>, now: i64) -> Result<Admission, Denial> {
        ImpossibleTravelGuard::new(binding()).check(
            direct(),
            &binding(),
            ActiveDirectUser,
            policy,
            Some(travel),
            now,
        )
    }

    #[test]
    fn only_the_bound_direct_user_can_pass() {
        assert!(Binding::new(0, actor(1), Generation(2), "a").is_err());
        assert!(Binding::new(7, actor(1), Generation(0), "a").is_err());
        assert!(Binding::new(7, actor(1), Generation(2), "").is_err());
        let mut guard = ImpossibleTravelGuard::new(binding());
        let travel = Travel {
            current: ORIGIN,
            ..journey()
        };
        for principal in [
            Principal {
                tenant_id: None,
                ..direct()
            },
            Principal {
                tenant_id: Some(8),
                ..direct()
            },
            Principal {
                actor: actor(2),
                ..direct()
            },
            Principal {
                generation: Generation(0),
                ..direct()
            },
            Principal {
                generation: Generation(3),
                ..direct()
            },
            Principal {
                guest: true,
                ..direct()
            },
            Principal {
                agent: true,
                ..direct()
            },
            Principal {
                impersonated: true,
                ..direct()
            },
        ] {
            assert_eq!(
                guard.check(
                    principal,
                    &binding(),
                    ActiveDirectUser,
                    POLICY,
                    Some(travel),
                    100
                ),
                Err(Denial::Forbidden)
            );
        }
        for foreign in [
            Travel {
                actor: actor(2),
                ..travel
            },
            Travel {
                tenant_id: 8,
                ..travel
            },
        ] {
            assert_eq!(evaluate(foreign, POLICY, 100), Err(Denial::Forbidden));
        }
        assert_eq!(
            guard.observe(&binding(), Ineligible),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.check(direct(), &binding(), ActiveDirectUser, POLICY, None, 100),
            Err(Denial::StepUpRequired)
        );
        assert_eq!(
            guard.check(
                direct(),
                &binding(),
                ActiveDirectUser,
                POLICY,
                Some(travel),
                100
            ),
            Ok(KeepBaseline)
        );
    }

    #[test]
    fn terminal_status_is_sticky_even_with_bad_clock_policy_or_principal() {
        let trusted = [journey().peer];
        let policy = Policy {
            trusted_ips: &trusted,
            ..POLICY
        };
        for terminal in [Revoked, Compromised] {
            for now in [-1, 100, i64::MAX] {
                let mut guard = ImpossibleTravelGuard::new(binding());
                let invalid = Policy {
                    tenant_id: 8,
                    max_speed_kmh: 0,
                    ..POLICY
                };
                let guest = Principal {
                    guest: true,
                    ..direct()
                };
                assert_eq!(
                    guard.check(guest, &binding(), terminal, invalid, None, now),
                    Err(Denial::Fenced)
                );
                assert_eq!(
                    guard.check(direct(), &binding(), Ineligible, POLICY, None, -1),
                    Err(Denial::Fenced)
                );
                assert_eq!(
                    guard.check(
                        direct(),
                        &binding(),
                        ActiveDirectUser,
                        policy,
                        Some(journey()),
                        100
                    ),
                    Err(Denial::Fenced)
                );
            }
            let mut guard = ImpossibleTravelGuard::new(binding());
            assert_eq!(
                guard.check(direct(), &binding(), terminal, policy, Some(journey()), 100),
                Err(Denial::Fenced)
            );
        }
    }

    #[test]
    fn foreign_session_cannot_set_or_probe_latch() {
        for (tenant, id, generation, jti) in [
            (8, 1, 2, "a"),
            (7, 2, 2, "a"),
            (7, 1, 3, "a"),
            (7, 1, 2, "b"),
        ] {
            let other = Binding::new(tenant, actor(id), Generation(generation), jti).unwrap();
            let mut guard = ImpossibleTravelGuard::new(binding());
            assert_eq!(guard.observe(&other, Revoked), Err(Denial::Forbidden));
            assert_eq!(guard.observe(&binding(), ActiveDirectUser), Ok(()));
            assert_eq!(guard.observe(&binding(), Compromised), Err(Denial::Fenced));
            assert_eq!(
                guard.observe(&other, ActiveDirectUser),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn only_an_exact_canonical_egress_match_exempts_velocity() {
        for (peer, trusted) in [
            ("192.0.2.1", "::ffff:192.0.2.1"),
            ("::ffff:c000:201", "192.0.2.1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            let travel = Travel {
                peer: peer.parse().unwrap(),
                ..journey()
            };
            let ips = [trusted.parse().unwrap()];
            let policy = Policy {
                trusted_ips: &ips,
                ..POLICY
            };
            assert_eq!(evaluate(travel, policy, 100), Ok(KeepBaseline));
            let mut later = travel;
            later.current.at_unix_seconds = 5000;
            assert_eq!(evaluate(later, policy, 5000), Ok(KeepBaseline));
            assert_eq!(evaluate(later, POLICY, 5000), Ok(AdvanceBaseline));
            let other = Travel {
                peer: "192.0.2.2".parse().unwrap(),
                ..travel
            };
            let result = evaluate(other, policy, 100);
            assert_eq!(result, Err(Denial::StepUpRequired));
            assert_eq!(format!("{result:?}"), "Err(StepUpRequired)");
        }
        for ip in [
            "::",
            "::ffff:0.0.0.0",
            "255.255.255.255",
            "ff02::1",
            "::ffff:224.0.0.1",
        ] {
            let bad = ip.parse().unwrap();
            let ips = [journey().peer, bad];
            let policy = Policy {
                trusted_ips: &ips,
                ..POLICY
            };
            assert_eq!(evaluate(journey(), policy, 100), Err(Denial::InvalidPolicy));
            let travel = Travel {
                peer: bad,
                ..journey()
            };
            assert_eq!(evaluate(travel, POLICY, 100), Err(Denial::InvalidEvidence));
        }
    }

    #[test]
    fn policy_bounds_reject_instead_of_clamping_even_on_trusted_egress() {
        let ips = [journey().peer; MAX_TRUSTED_IPS_PER_TENANT];
        let excess = [journey().peer; MAX_TRUSTED_IPS_PER_TENANT + 1];
        let valid = Policy {
            trusted_ips: &ips,
            max_speed_kmh: MAX_SPEED_KMH,
            max_clock_skew_secs: MAX_CLOCK_SKEW_SECS,
            ..POLICY
        };
        assert_eq!(evaluate(journey(), valid, 100), Ok(KeepBaseline));
        for policy in [
            Policy {
                tenant_id: 8,
                ..valid
            },
            Policy {
                max_speed_kmh: 0,
                ..valid
            },
            Policy {
                max_speed_kmh: MAX_SPEED_KMH + 1,
                ..valid
            },
            Policy {
                max_clock_skew_secs: -1,
                ..valid
            },
            Policy {
                max_clock_skew_secs: MAX_CLOCK_SKEW_SECS + 1,
                ..valid
            },
            Policy {
                trusted_ips: &excess,
                ..valid
            },
        ] {
            assert_eq!(evaluate(journey(), policy, 100), Err(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn invalid_coordinates_on_either_side_are_never_exempt() {
        let ips = [journey().peer];
        let policy = Policy {
            trusted_ips: &ips,
            ..POLICY
        };
        for value in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            90.0_f64.next_up(),
            (-90.0_f64).next_down(),
        ] {
            for bad in [
                Observation {
                    latitude: value,
                    ..ORIGIN
                },
                Observation {
                    longitude: value * 2.0,
                    ..ORIGIN
                },
            ] {
                for travel in [
                    Travel {
                        current: bad,
                        ..journey()
                    },
                    Travel {
                        previous: bad,
                        ..journey()
                    },
                ] {
                    assert_eq!(evaluate(travel, policy, 100), Err(Denial::InvalidEvidence));
                }
            }
        }
    }

    #[test]
    fn poles_date_line_and_antipodes_use_the_short_arc() {
        for latitude in [-90.0, 0.0, 90.0] {
            let previous = Observation {
                latitude,
                longitude: -180.0,
                ..ORIGIN
            };
            let longitude = if latitude == 0.0 { 180.0 } else { 42.0 };
            let current = Observation {
                longitude,
                ..previous
            };
            assert_eq!(
                evaluate(
                    Travel {
                        previous,
                        current,
                        ..journey()
                    },
                    POLICY,
                    100
                ),
                Ok(KeepBaseline)
            );
        }
        let previous = Observation {
            longitude: 179.999,
            ..ORIGIN
        };
        let current = Observation {
            longitude: -179.999,
            at_unix_seconds: 109,
            ..ORIGIN
        };
        assert_eq!(
            evaluate(
                Travel {
                    previous,
                    current,
                    ..journey()
                },
                POLICY,
                109
            ),
            Ok(AdvanceBaseline)
        );
        let opposite = Observation {
            longitude: 180.0,
            at_unix_seconds: 3700,
            ..ORIGIN
        };
        assert_eq!(
            evaluate(
                Travel {
                    current: opposite,
                    ..journey()
                },
                POLICY,
                3700
            ),
            Err(Denial::StepUpRequired)
        );
    }

    #[test]
    fn skew_is_bounded_relative_to_both_clocks_even_for_trusted_ips() {
        let ips = [journey().peer];
        let policy = Policy {
            trusted_ips: &ips,
            ..POLICY
        };
        let at = |previous, current, now| {
            let mut travel = journey();
            travel.previous.at_unix_seconds = previous;
            travel.current.at_unix_seconds = current;
            evaluate(travel, policy, now)
        };
        for bad in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(at(100, 100, bad), Err(Denial::InvalidTime));
            assert_eq!(at(bad, 100, 100), Err(Denial::InvalidTime));
            assert_eq!(at(100, bad, 100), Err(Denial::InvalidTime));
        }
        assert_eq!(at(0, 0, 0), Ok(KeepBaseline));
        assert_eq!(at(0, 105, 100), Ok(KeepBaseline));
        assert_eq!(at(0, 106, 100), Err(Denial::InvalidTime));
        assert_eq!(at(0, 95, 100), Ok(KeepBaseline));
        assert_eq!(at(0, 94, 100), Err(Denial::InvalidTime));
        assert_eq!(at(105, 100, 100), Ok(KeepBaseline));
        assert_eq!(at(106, 105, 100), Err(Denial::InvalidTime));
        assert_eq!(at(101, 95, 100), Err(Denial::InvalidTime));
    }

    #[test]
    fn skew_never_supplies_extra_travel_time() {
        let mut travel = journey();
        travel.current.longitude = 0.0001;
        for current in [95, 100, 105] {
            travel.current.at_unix_seconds = current;
            assert_eq!(evaluate(travel, POLICY, 100), Err(Denial::StepUpRequired));
            let same = Travel {
                current: Observation {
                    longitude: 0.0,
                    ..travel.current
                },
                ..travel
            };
            assert_eq!(evaluate(same, POLICY, 100), Ok(KeepBaseline));
        }
        let strict = Policy {
            max_clock_skew_secs: 0,
            ..POLICY
        };
        assert_eq!(evaluate(travel, strict, 100), Err(Denial::InvalidTime));
        assert_eq!(evaluate(travel, strict, 105), Ok(AdvanceBaseline));
    }

    #[test]
    fn checked_products_include_the_exact_limit_and_reject_even_one_mm_over() {
        assert_eq!(check_velocity(2500, 9, 1), Ok(()));
        assert_eq!(check_velocity(2501, 9, 1), Err(Denial::StepUpRequired));
        assert_eq!(check_velocity(u64::MAX, 1, 1), Err(Denial::InvalidEvidence));
        assert_eq!(check_velocity(1, u64::MAX, 1), Err(Denial::InvalidTime));
        assert_eq!(check_velocity(1, u64::MAX, 2), Err(Denial::InvalidTime));
        let mut travel = journey();
        // One equatorial degree at 100 km/h needs just over 4003 seconds.
        travel.current.at_unix_seconds = 4103;
        assert_eq!(evaluate(travel, POLICY, 4103), Err(Denial::StepUpRequired));
        travel.current.at_unix_seconds = 4104;
        assert_eq!(evaluate(travel, POLICY, 4104), Ok(AdvanceBaseline));
        travel.previous.at_unix_seconds = 0;
        travel.current.at_unix_seconds = MAX_UNIX_SECONDS;
        let fast = Policy {
            max_speed_kmh: MAX_SPEED_KMH,
            ..POLICY
        };
        assert_eq!(
            evaluate(travel, fast, MAX_UNIX_SECONDS),
            Ok(AdvanceBaseline)
        );
    }
}
