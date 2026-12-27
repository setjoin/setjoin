//! Serialize sign-ins and lifecycle events for one verified account generation.
//! Supply current server policy, the verified peer and the last successful
//! non-egress sign-in. Advance history only after the entire sign-in succeeds.
//! The host owns persistence and the challenge ceremony. Restore fences
//! and clocks before reuse after restart. Never log the inputs.
#![forbid(unsafe_code)]

pub use crate::impossible_travel_guard::{Admission, MAX_SPEED_KMH, MAX_TRUSTED_IPS_PER_TENANT};
use setjoin_authz::{
    mfa_stepup_freshness_guard as mfa,
    principals::{AdminPrincipal, UserPrincipal},
};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // End of year 9999.

// Security column of admin-identity's private roles::PERM_CLASSES. Shared
// reads are valid alongside the exact CA write grant. See the parity test.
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
    Revoked,
    UserDisabled,
    Compromised,
}

/// Deliver terminal evidence even if the policy is unavailable.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy, PartialEq)]
pub struct Location {
    pub latitude: f64,
    pub longitude: f64,
}

/// Both positions belong to this binding. The current observation and
/// verified peer come from the same connection at server time `now`.
#[derive(Clone, Copy)]
pub struct Travel {
    pub binding: Binding,
    /// Unique positive server ID for this sign-in and any resulting MFA action.
    pub action_id: i64,
    pub peer: IpAddr,
    pub previous: Location,
    pub previous_at: i64,
    pub current: Location,
}

/// Use the challenged sign-in's MFA guard and current MFA policy. Share
/// the replay cache across tenant actions.
pub struct StepUp<'a> {
    pub policy: mfa::Policy,
    pub proof: mfa::Proof<'a>,
    pub verifier: &'a mut mfa::MfaStepUpFreshnessGuard,
    pub cache: &'a mut mfa::ReplayCache,
}

/// Internal outcomes only. Return a uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Revoked,
    UserDisabled,
    Compromised,
    InvalidClock,
    InvalidPolicy,
    InvalidEvidence,
    StepUpRequired,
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
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Writer<'a> {
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn authorize(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let [write] = crate::POLICY_WRITE;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // A different role can supply unconfined reach without CA write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::POLICY_WRITE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn valid_peer(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_private()
                && !v4.is_link_local()
                && v4.octets()[0] != 0
                && !(v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
        }
    }
}

/// Immutable, shareable tenant policy. An empty list disables exemptions.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    tenant_id: i64,
    max_speed_kmh: u32,
    trusted_ips: &'a [IpAddr],
}

impl<'a> Policy<'a> {
    /// Authorize a policy snapshot with both sealed principals from the same
    /// request. The writer may differ from the user signing in.
    pub fn authorize(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        tenant_id: i64,
        max_speed_kmh: u32,
        trusted_ips: &'a [IpAddr],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Actor::from(user).require_direct_user(Binding {
            tenant_id,
            user_id: admin.actor(),
            generation: admin.generation(),
        })?;
        Writer {
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(tenant_id, |keys| admin.global_any(keys))?;
        Self::validate(tenant_id, max_speed_kmh, trusted_ips)
    }

    fn validate(
        tenant_id: i64,
        max_speed_kmh: u32,
        trusted_ips: &'a [IpAddr],
    ) -> Result<Self, Denial> {
        if !(1..=MAX_SPEED_KMH).contains(&max_speed_kmh)
            || trusted_ips.len() > MAX_TRUSTED_IPS_PER_TENANT
            || trusted_ips.iter().any(|ip| !valid_peer(ip.to_canonical()))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            max_speed_kmh,
            trusted_ips,
        })
    }
}

impl Location {
    fn validated(mut self) -> Result<Self, Denial> {
        let valid = |value: f64, limit: f64| {
            value.is_finite() && value.abs() <= limit && value.to_bits() != (-0.0_f64).to_bits()
        };
        if !valid(self.latitude, 90.0) || !valid(self.longitude, 180.0) {
            return Err(Denial::InvalidEvidence);
        }
        // Give identical points one representation, even at zero elapsed time.
        if self.latitude.abs() == 90.0 {
            self.longitude = 0.0;
        } else if self.longitude == 180.0 {
            self.longitude = -180.0;
        }
        Ok(self)
    }

    fn exceeds(self, other: Self, seconds: i64, kmh: u32) -> Result<bool, Denial> {
        if self == other {
            return Ok(false);
        }
        if seconds == 0 {
            return Ok(true);
        }
        // Spherical great-circle angle, stable near antipodes and the date line.
        let (sa, ca) = self.latitude.to_radians().sin_cos();
        let (sb, cb) = other.latitude.to_radians().sin_cos();
        let (sd, cd) = (other.longitude - self.longitude).to_radians().sin_cos();
        let cross = (cb * sd).hypot(ca * sb - sa * cb * cd);
        let dot = sa * sb + ca * cb * cd;
        let km = 6371.0088 * cross.atan2(dot);
        if !km.is_finite() || km <= 0.0 {
            return Err(Denial::InvalidEvidence);
        }
        // Both bounds keep the integer product below 2^53, exactly
        // representable as f64. Compare without dividing or rounding speed.
        let budget = seconds
            .checked_mul(i64::from(kmh))
            .ok_or(Denial::InvalidClock)?;
        Ok(km * 3600.0 > budget as f64)
    }
}

pub struct CaGeoImpossibleTravelGuard {
    binding: Binding,
    terminal: Option<Denial>,
    pending_action: Option<mfa::Binding>,
    last_now: i64,
}

impl CaGeoImpossibleTravelGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            pending_action: None,
            last_now: 0,
        })
    }

    /// Apply authoritative events without a clock or principal. A terminal
    /// event supersedes a pending challenge. Success here grants no access.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Revoked => Denial::Revoked,
            State::UserDisabled => Denial::UserDisabled,
            State::Compromised => Denial::Compromised,
            State::Unknown | State::Quarantined => return Err(Denial::Forbidden),
            State::Active => return Ok(()),
        };
        self.pending_action = None;
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Resolve only the challenged sign-in. A new ceremony must follow
    /// the challenge and pass the tenant's single-use MFA check. The host
    /// still checks all other CA requirements before recording success.
    pub fn complete_step_up(
        &mut self,
        live: Live<'_>,
        step_up: StepUp<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let auth_time = step_up.proof.authorized.context().auth_time();
        self.resolve(live, now, auth_time, |action| {
            step_up
                .verifier
                .check(
                    mfa::Live {
                        binding: action,
                        status: mfa::SessionStatus::ActiveDirectUser,
                        policy: step_up.policy,
                    },
                    step_up.proof,
                    step_up.cache,
                    now,
                )
                .map_err(|_| Denial::StepUpRequired)
        })
    }

    fn resolve(
        &mut self,
        live: Live<'_>,
        now: i64,
        auth_time: Option<i64>,
        verify: impl FnOnce(mfa::Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        let action = self.pending_action.ok_or(Denial::Forbidden)?;
        self.policy(live, now)?;
        // The clock stays at challenge issuance until successful verification.
        // A same-second proof could have been minted before the challenge.
        if auth_time.is_none_or(|time| time <= self.last_now || time > now) {
            return Err(Denial::StepUpRequired);
        }
        verify(action)?;
        self.last_now = now;
        self.pending_action = None;
        Ok(())
    }

    fn policy<'a>(&self, live: Live<'a>, now: i64) -> Result<Policy<'a>, Denial> {
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        live.policy
            .filter(|p| p.tenant_id == self.binding.tenant_id)
            .ok_or(Denial::InvalidPolicy)
    }

    /// Use trusted Unix seconds. Only Ok passes this gate. Never advance the
    /// physical baseline on a denial or on a trusted VPN exit.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        travel: Option<Travel>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check(user.into(), live, travel, now)
    }

    fn check(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        travel: Option<Travel>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.observe(live.binding, live.state)?;
        actor.require_direct_user(self.binding)?;
        if self.pending_action.is_some() {
            return Err(Denial::StepUpRequired);
        }
        let policy = self.policy(live, now)?;
        let travel = travel.ok_or(Denial::InvalidEvidence)?;
        if travel.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let action = mfa::Binding::new(
            self.binding.tenant_id,
            self.binding.user_id,
            travel.action_id,
            self.binding.generation,
        )
        .map_err(|_| Denial::InvalidEvidence)?;
        let seconds = now
            .checked_sub(travel.previous_at)
            .filter(|&delta| delta >= 0 && travel.previous_at >= 0)
            .ok_or(Denial::InvalidClock)?;
        let previous = travel.previous.validated()?;
        let current = travel.current.validated()?;
        let peer = travel.peer.to_canonical();
        if !valid_peer(peer) {
            return Err(Denial::InvalidEvidence);
        }
        let trusted = policy
            .trusted_ips
            .iter()
            .any(|ip| ip.to_canonical() == peer);
        let challenge = !trusted && previous.exceeds(current, seconds, policy.max_speed_kmh)?;
        self.last_now = now;
        if challenge {
            self.pending_action = Some(action);
            return Err(Denial::StepUpRequired);
        }
        if trusted || seconds == 0 {
            Ok(Admission::KeepBaseline)
        } else {
            Ok(Admission::AdvanceBaseline)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Admission::{AdvanceBaseline, KeepBaseline};
    use Denial::*;

    const ORIGIN: Location = Location {
        latitude: 0.0,
        longitude: 0.0,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn direct() -> Actor {
        let b = binding();
        Actor {
            domain: Some(b.tenant_id),
            id: b.user_id,
            generation: b.generation,
            direct: true,
        }
    }

    fn guard() -> CaGeoImpossibleTravelGuard {
        CaGeoImpossibleTravelGuard::new(binding()).unwrap()
    }

    fn live(ips: &[IpAddr]) -> Live<'_> {
        Live {
            binding: binding(),
            state: State::Active,
            policy: Some(Policy::validate(7, 100, ips).unwrap()),
        }
    }

    fn trip() -> Travel {
        Travel {
            binding: binding(),
            action_id: 12,
            peer: "192.0.2.1".parse().unwrap(),
            previous: ORIGIN,
            previous_at: 0,
            current: Location {
                longitude: 1.0,
                ..ORIGIN
            },
        }
    }

    fn check(t: Travel, now: i64) -> Result<Admission, Denial> {
        guard().check(direct(), live(&[]), Some(t), now)
    }

    #[test]
    fn invalid_bindings_and_indirect_or_unscoped_principals_fail_closed() {
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(
                CaGeoImpossibleTravelGuard::new(b),
                Err(BindingMismatch)
            ));
        }
        let mut g = guard();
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
                id: ActorId::new(5).unwrap(),
                ..direct()
            },
            Actor {
                generation: Generation(0),
                ..direct()
            },
            Actor {
                generation: Generation(5),
                ..direct()
            },
            Actor {
                direct: false,
                ..direct()
            },
        ] {
            assert_eq!(g.check(actor, live(&[]), Some(trip()), 1), Err(Forbidden));
        }
        assert_eq!(g.check(direct(), live(&[]), None, 1), Err(InvalidEvidence));
        assert_eq!(g.last_now, 0);
        assert_eq!(g.observe(binding(), State::Active), Ok(()));
    }

    #[test]
    fn foreign_evidence_cannot_set_or_read_a_fence() {
        for other in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(5).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(5),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            let mut g = guard();
            assert_eq!(g.observe(other, State::Revoked), Err(BindingMismatch));
            let foreign = Travel {
                binding: other,
                ..trip()
            };
            assert_eq!(
                g.check(direct(), live(&[]), Some(foreign), 1),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(binding(), State::Active), Ok(()));
            assert_eq!(g.observe(binding(), State::UserDisabled), Err(UserDisabled));
            assert_eq!(g.observe(other, State::Active), Err(BindingMismatch));
        }
    }

    #[test]
    fn terminal_events_win_even_without_a_valid_user_policy_clock_or_history() {
        let ips = [trip().peer];
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::UserDisabled, UserDisabled),
            (State::Compromised, Compromised),
        ] {
            let mut g = guard();
            let bad = Actor {
                direct: false,
                ..direct()
            };
            let event = Live {
                state,
                policy: None,
                ..live(&[])
            };
            assert_eq!(g.check(bad, event, None, i64::MAX), Err(reason));
            assert_eq!(g.observe(binding(), State::Quarantined), Err(reason));
            assert_eq!(g.check(direct(), live(&ips), Some(trip()), -1), Err(reason));
            assert_eq!(g.check(direct(), live(&ips), Some(trip()), 0), Err(reason));
            assert_eq!(g.last_now, 0);
        }
        let mut g = guard();
        for state in [State::Unknown, State::Quarantined] {
            assert_eq!(g.observe(binding(), state), Err(Forbidden));
        }
        assert_eq!(
            g.check(direct(), live(&ips), Some(trip()), 0),
            Ok(KeepBaseline)
        );
    }

    #[test]
    fn challenge_survives_vpn_retry_and_cannot_mask_a_terminal_event() {
        let mut g = guard();
        let vpn = [trip().peer];
        let result = g.check(direct(), live(&[]), Some(trip()), 0);
        assert_eq!(result, Err(StepUpRequired));
        assert_eq!(format!("{result:?}"), "Err(StepUpRequired)");
        assert_eq!(
            g.check(direct(), live(&vpn), Some(trip()), 5000),
            Err(StepUpRequired)
        );
        assert_eq!(g.check(direct(), live(&[]), None, -1), Err(StepUpRequired));
        assert_eq!(g.observe(binding(), State::Compromised), Err(Compromised));
        assert_eq!(
            g.check(direct(), live(&vpn), Some(trip()), 1),
            Err(Compromised)
        );
    }

    #[test]
    fn only_the_pending_action_can_complete_and_only_once() {
        let mut g = guard();
        let live = live(&[]);
        let invalid = Travel {
            action_id: 0,
            ..trip()
        };
        assert_eq!(
            g.check(direct(), live, Some(invalid), 5),
            Err(InvalidEvidence)
        );
        assert_eq!(
            g.check(direct(), live, Some(trip()), 5),
            Err(StepUpRequired)
        );
        let expected = mfa::Binding::new(7, binding().user_id, 12, Generation(4)).unwrap();
        assert_eq!(
            g.resolve(live, i64::MAX, Some(6), |_| unreachable!()),
            Err(InvalidClock)
        );
        let missing = Live {
            policy: None,
            ..live
        };
        assert_eq!(
            g.resolve(missing, 50, Some(6), |_| unreachable!()),
            Err(InvalidPolicy)
        );
        let quarantined = Live {
            state: State::Quarantined,
            ..live
        };
        assert_eq!(
            g.resolve(quarantined, 50, Some(6), |_| unreachable!()),
            Err(Forbidden)
        );
        for time in [None, Some(4), Some(5), Some(11)] {
            assert_eq!(
                g.resolve(live, 10, time, |_| unreachable!()),
                Err(StepUpRequired)
            );
        }
        assert_eq!(
            g.resolve(live, 20, Some(6), |_| Err(StepUpRequired)),
            Err(StepUpRequired)
        );
        assert_eq!(
            g.resolve(live, 10, Some(6), |action| {
                assert!(action == expected);
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(
            g.resolve(live, 11, Some(6), |_| unreachable!()),
            Err(Forbidden)
        );
        assert_eq!(g.check(direct(), live, Some(trip()), 9), Err(InvalidClock));
        assert_eq!(
            g.check(direct(), live, Some(trip()), 5000),
            Ok(AdvanceBaseline)
        );
    }

    #[test]
    fn a_terminal_event_during_completion_fences_before_verification() {
        let mut g = guard();
        assert_eq!(
            g.check(direct(), live(&[]), Some(trip()), 5),
            Err(StepUpRequired)
        );
        let disabled = Live {
            state: State::UserDisabled,
            policy: None,
            ..live(&[])
        };
        assert_eq!(
            g.resolve(disabled, -1, None, |_| unreachable!()),
            Err(UserDisabled)
        );
        assert_eq!(
            g.resolve(live(&[]), 10, Some(6), |_| unreachable!()),
            Err(UserDisabled)
        );
    }

    #[test]
    fn clock_and_policy_errors_do_not_advance_the_watermark() {
        let mut g = guard();
        let ips = [trip().peer];
        let sign_in = |g: &mut CaGeoImpossibleTravelGuard, now| {
            g.check(direct(), live(&ips), Some(trip()), now)
        };
        assert_eq!(sign_in(&mut g, 0), Ok(KeepBaseline));
        assert_eq!(sign_in(&mut g, 10), Ok(KeepBaseline));
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(sign_in(&mut g, now), Err(InvalidClock));
        }
        for previous_at in [i64::MIN, -1, 12, i64::MAX] {
            let bad = Travel {
                previous_at,
                ..trip()
            };
            assert_eq!(
                g.check(direct(), live(&ips), Some(bad), 11),
                Err(InvalidClock)
            );
        }
        for policy in [None, Some(Policy::validate(8, 100, &ips).unwrap())] {
            let bad = Live {
                policy,
                ..live(&ips)
            };
            assert_eq!(
                g.check(direct(), bad, Some(trip()), MAX_UNIX_SECONDS),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 10);
        assert_eq!(sign_in(&mut g, 11), Ok(KeepBaseline));
    }

    #[test]
    fn only_exact_canonical_egress_matches_preserve_the_baseline() {
        for (peer, trusted) in [
            ("192.0.2.1", "::ffff:192.0.2.1"),
            ("::ffff:c000:201", "192.0.2.1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            let t = Travel {
                peer: peer.parse().unwrap(),
                ..trip()
            };
            let ips = [trusted.parse().unwrap()];
            assert_eq!(
                guard().check(direct(), live(&ips), Some(t), 1),
                Ok(KeepBaseline)
            );
            let other = Travel {
                peer: "192.0.2.2".parse().unwrap(),
                ..t
            };
            assert_eq!(
                guard().check(direct(), live(&ips), Some(other), 1),
                Err(StepUpRequired)
            );
        }
    }

    #[test]
    fn policy_rejects_excess_limits_and_invalid_entries_after_a_match() {
        let ips = [trip().peer; MAX_TRUSTED_IPS_PER_TENANT + 1];
        let full = &ips[..MAX_TRUSTED_IPS_PER_TENANT];
        assert!(Policy::validate(7, 1, full).is_ok());
        let fast = Policy::validate(7, MAX_SPEED_KMH, full).unwrap();
        assert!(matches!(Policy::validate(7, 100, &ips), Err(InvalidPolicy)));
        for speed in [0, MAX_SPEED_KMH + 1, u32::MAX] {
            assert!(matches!(
                Policy::validate(7, speed, full),
                Err(InvalidPolicy)
            ));
        }
        for bad in [
            "::",
            "::ffff:0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "255.255.255.255",
            "ff02::1",
            "::1",
            "127.0.0.1",
        ] {
            let peer = bad.parse().unwrap();
            assert!(matches!(
                Policy::validate(7, 100, &[trip().peer, peer]),
                Err(InvalidPolicy)
            ));
            assert_eq!(check(Travel { peer, ..trip() }, 1), Err(InvalidEvidence));
        }
        let other = Travel {
            peer: "192.0.2.2".parse().unwrap(),
            ..trip()
        };
        let active = Live {
            policy: Some(fast),
            ..live(&[])
        };
        assert_eq!(
            guard().check(direct(), active, Some(other), MAX_UNIX_SECONDS),
            Ok(AdvanceBaseline)
        );
    }

    #[test]
    fn invalid_coordinates_on_either_side_fail_even_for_trusted_egress() {
        let ips = [trip().peer];
        let mut g = guard();
        for n in [
            -0.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            90.0_f64.next_up(),
            (-90.0_f64).next_down(),
        ] {
            for point in [
                Location {
                    latitude: n,
                    ..ORIGIN
                },
                Location {
                    longitude: n * 2.0,
                    ..ORIGIN
                },
            ] {
                for t in [
                    Travel {
                        previous: point,
                        ..trip()
                    },
                    Travel {
                        current: point,
                        ..trip()
                    },
                ] {
                    assert_eq!(
                        g.check(direct(), live(&ips), Some(t), 10),
                        Err(InvalidEvidence)
                    );
                }
            }
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn zero_time_distinguishes_equivalent_positions_from_any_displacement() {
        for latitude in [-90.0, 0.0, 90.0] {
            let previous = Location {
                latitude,
                longitude: -180.0,
            };
            let current = Location {
                latitude,
                longitude: if latitude == 0.0 { 180.0 } else { 1.0 },
            };
            assert_eq!(
                check(
                    Travel {
                        previous,
                        current,
                        ..trip()
                    },
                    0
                ),
                Ok(KeepBaseline)
            );
        }
        let current = Location {
            longitude: f64::from_bits(1),
            ..ORIGIN
        };
        assert_eq!(check(Travel { current, ..trip() }, 0), Err(StepUpRequired));
    }

    #[test]
    fn velocity_uses_the_short_arc_and_does_not_round_speed_down() {
        // One degree at the equator needs just over 4003 seconds at 100 km/h.
        let t = Travel {
            previous_at: 100,
            ..trip()
        };
        assert_eq!(check(t, 4103), Err(StepUpRequired));
        assert_eq!(check(t, 4104), Ok(AdvanceBaseline));
        let longitude = |n| Location {
            longitude: n,
            ..ORIGIN
        };
        let across = Travel {
            previous: longitude(179.999),
            current: longitude(-179.999),
            ..trip()
        };
        assert_eq!(check(across, 9), Ok(AdvanceBaseline));
        assert_eq!(check(across, 8), Err(StepUpRequired));
        assert_eq!(
            check(
                Travel {
                    current: longitude(180.0),
                    ..trip()
                },
                3600
            ),
            Err(StepUpRequired)
        );
        assert_eq!(ORIGIN.exceeds(t.current, i64::MAX, 2), Err(InvalidClock));
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn policy_writer_requires_enforced_exact_security_grants_and_tenant_reach() {
        let security = set(&["security"]);
        let grants = set(&["access.policy_write", "users.read"]);
        let writer = Writer {
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&security),
            permissions: &grants,
        };
        assert_eq!(writer.authorize(7, |_| false), Ok(()));
        for denied in [
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                classes: None,
                ..writer
            },
        ] {
            assert_eq!(denied.authorize(7, |_| true), Err(Forbidden));
        }
        for classes in [
            set(&[]),
            set(&["security", "audit"]),
            set(&["security.extra"]),
        ] {
            let bad = Writer {
                classes: Some(&classes),
                ..writer
            };
            assert_eq!(bad.authorize(7, |_| true), Err(Forbidden));
        }
        for grants in [
            set(&["access.policy_read"]),
            set(&["access.policy_write.any"]),
            set(&["access.policy_write", "users.impersonate"]),
            set(&["access.policy_write", "audit.read"]),
            set(&["access.policy_write", "security.write.extra"]),
        ] {
            let bad = Writer {
                permissions: &grants,
                ..writer
            };
            assert_eq!(bad.authorize(7, |_| true), Err(Forbidden));
        }
        for broad in [
            Writer { roles: 2, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
        ] {
            assert_eq!(broad.authorize(7, |_| false), Err(Forbidden));
            assert_eq!(
                broad.authorize(7, |keys| keys == ["access.policy_write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn security_grants_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }
}
