//! Serialize issuance, CAE events and requests through one guard per tenant.
//! Use freshly verified server evidence for the same connection and session.
//! The host verifies token validity, owns durable revocation and must require
//! fresh sign-in on state loss. Never recreate an entry on a request or refresh.
//! Retire the table only when its entire cohort is permanently invalid.
//!
//! Times are Unix seconds. Only successful evaluations change the network
//! baseline. Return a uniform denial to clients and never log the inputs.
#![forbid(unsafe_code)]

use ipnet::IpNet;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

pub const MAX_SESSIONS_PER_TENANT: usize = 4_096;
pub const MAX_WINDOW_SECS: i64 = 86_400;
pub const MAX_SHIFTS: usize = 32;

#[derive(Clone, Eq, PartialEq)]
struct SessionId(CtOutput<Sha256>);

impl Hash for SessionId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.clone().into_bytes().hash(state);
    }
}

/// Resolve independently on each use. Supply the decoded session identifier
/// and the digest of the entire verified token.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: i64,
    session_id: SessionId,
    device_id: i64,
    generation: Generation,
    token_sha256: CtOutput<Sha256>,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: i64,
        session_id: [u8; 16],
        device_id: i64,
        generation: Generation,
        token_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let session_id = CtOutput::new(Sha256::digest(session_id));
        let token_sha256 = CtOutput::<Sha256>::new(token_sha256.into());
        if tenant_id <= 0
            || user_id <= 0
            || device_id <= 0
            || generation == Generation(0)
            || session_id == CtOutput::new(Sha256::digest([0; 16]))
            || token_sha256 == CtOutput::new([0; 32].into())
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            user_id,
            session_id: SessionId(session_id),
            device_id,
            generation,
            token_sha256,
        })
    }
}

/// Single-use projection of the sealed principal, without audit metadata.
pub struct Actor {
    tenant_id: Option<i64>,
    user_id: i64,
    generation: Generation,
    direct: bool,
}

impl Actor {
    pub fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(self, binding: &Binding) -> Result<(), Denial> {
        if !self.direct
            || self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Ordered levels of verified device trust. Report missing evidence as
/// Unavailable and authoritative failures as Stopped(PostureFailed).
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Posture {
    Registered,
    Managed,
    Attested,
}

/// The prefixes and window define what the ledger counts. Changing them
/// requires fresh issuance. Budgets can tighten down to zero (no changes).
/// A live policy must stay within the issuance limits. Returning to those
/// limits cannot undo a previously enforced tightening.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
    pub window_secs: i64,
    pub max_subnet_shifts: usize,
    pub max_asn_shifts: usize,
    pub min_posture: Posture,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=32).contains(&self.ipv4_prefix)
            || !(1..=128).contains(&self.ipv6_prefix)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || self.max_subnet_shifts > MAX_SHIFTS
            || self.max_asn_shifts > MAX_SHIFTS
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn validate_live(self, issued: Self) -> Result<(), Denial> {
        self.validate(issued.tenant_id)?;
        if self.ipv4_prefix != issued.ipv4_prefix
            || self.ipv6_prefix != issued.ipv6_prefix
            || self.window_secs != issued.window_secs
            || self.max_subnet_shifts > issued.max_subnet_shifts
            || self.max_asn_shifts > issued.max_asn_shifts
            || self.min_posture < issued.min_posture
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn expiry(self, now: i64) -> Result<i64, Denial> {
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        now.checked_add(self.window_secs)
            .ok_or(Denial::InvalidClock)
    }
}

#[derive(Clone, Copy)]
pub struct Observation {
    pub peer: IpAddr,
    pub asn: u32,
    pub posture: Posture,
}

struct Network {
    subnet: IpNet,
    asn: u32,
}

impl Observation {
    fn network(self, policy: Policy) -> Result<Network, Denial> {
        let ip = self.peer.to_canonical();
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            // Reserved ASNs and the AS_TRANS placeholder cannot identify a peer.
            || matches!(self.asn, 0 | 23_456 | 65_535 | u32::MAX)
        {
            return Err(Denial::InvalidEvidence);
        }
        let prefix = if ip.is_ipv4() {
            policy.ipv4_prefix
        } else {
            policy.ipv6_prefix
        };
        let subnet = IpNet::new(ip, prefix).map_err(|_| Denial::InvalidPolicy)?;
        Ok(Network {
            subnet: subnet.trunc(),
            asn: self.asn,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    Revoked,
    Compromised,
    PostureFailed,
    Wiped,
    Expired,
}

/// Always deliver authoritative stops, even when the user or policy is gone.
pub enum Evidence {
    Stopped(Stop),
    Unavailable,
    Active(Actor, Policy, Observation),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Stopped(Stop),
    InvalidPolicy,
    InvalidClock,
    InvalidEvidence,
    Capacity,
    SubnetShift,
    AsnShift,
}

/// Reserve both ledgers before publishing a session. Each admitted shift
/// occupies one slot through (but excluding) its own expiry.
struct Window {
    limit: usize,
    expiries: VecDeque<i64>,
}

impl Window {
    fn new(limit: usize) -> Result<Self, Denial> {
        let mut expiries = VecDeque::new();
        expiries.try_reserve(limit).map_err(|_| Denial::Capacity)?;
        Ok(Self { limit, expiries })
    }

    fn permits(&mut self, now: i64, limit: usize, changed: bool) -> bool {
        self.limit = self.limit.min(limit);
        while self.expiries.front().is_some_and(|&end| end <= now) {
            self.expiries.pop_front();
        }
        self.expiries.len() < self.limit || (!changed && self.expiries.len() == self.limit)
    }
}

struct Session {
    binding: Binding,
    issued: Policy,
    last_now: i64,
    network: Network,
    posture: Posture,
    subnets: Window,
    asns: Window,
    stopped: Option<Stop>,
}

impl Session {
    fn stop(&mut self, reason: Stop) -> Result<(), Denial> {
        self.stopped = Some(reason);
        Err(Denial::Stopped(reason))
    }

    fn evaluate(&mut self, evidence: Evidence, now: i64) -> Result<(), Denial> {
        if let Some(reason) = self.stopped {
            return Err(Denial::Stopped(reason));
        }
        let (actor, policy, observation) = match evidence {
            Evidence::Stopped(reason) => return self.stop(reason),
            Evidence::Unavailable => return Err(Denial::InvalidEvidence),
            Evidence::Active(actor, policy, observation) => (actor, policy, observation),
        };
        // A confirmed downgrade is itself a terminal event, independent
        // of network evidence, the availability of policy or a usable clock.
        if observation.posture < self.posture {
            return self.stop(Stop::PostureFailed);
        }
        actor.require_direct_user(&self.binding)?;
        // Only a valid, in-scope policy can establish a new requirement.
        policy.validate_live(self.issued)?;
        if observation.posture < policy.min_posture {
            return self.stop(Stop::PostureFailed);
        }
        let expiry = policy.expiry(now)?;
        if now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let next = observation.network(policy)?;
        let subnet_changed = next.subnet != self.network.subnet;
        let asn_changed = next.asn != self.network.asn;

        // Retain valid tightening and time even on a budget denial. Charge
        // neither window until both pass. Never ratchet to a rejected peer.
        self.last_now = now;
        self.posture = self.posture.max(policy.min_posture);
        let subnet_ok = self
            .subnets
            .permits(now, policy.max_subnet_shifts, subnet_changed);
        let asn_ok = self.asns.permits(now, policy.max_asn_shifts, asn_changed);
        if !subnet_ok {
            return Err(Denial::SubnetShift);
        }
        if !asn_ok {
            return Err(Denial::AsnShift);
        }
        if subnet_changed {
            self.subnets.expiries.push_back(expiry);
        }
        if asn_changed {
            self.asns.expiries.push_back(expiry);
        }
        self.network = next;
        self.posture = observation.posture;
        Ok(())
    }
}

/// No eviction or rebinding. A full tenant still receives CAE events.
pub struct TokenBindingIpShiftGuard {
    tenant_id: i64,
    sessions: HashMap<SessionId, Session>,
}

impl TokenBindingIpShiftGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            sessions: HashMap::new(),
        })
    }

    /// Establish the initial network only at successful direct sign-in.
    pub fn issue(
        &mut self,
        binding: Binding,
        actor: Actor,
        policy: Policy,
        initial: Observation,
        now: i64,
    ) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        actor.require_direct_user(&binding)?;
        policy.validate(self.tenant_id)?;
        policy.expiry(now)?;
        if initial.posture < policy.min_posture {
            return Err(Denial::Stopped(Stop::PostureFailed));
        }
        let network = initial.network(policy)?;
        if self.sessions.contains_key(&binding.session_id) {
            return Err(Denial::BindingMismatch);
        }
        if self.sessions.len() >= MAX_SESSIONS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let session = Session {
            binding,
            issued: policy,
            last_now: now,
            network,
            posture: initial.posture,
            subnets: Window::new(policy.max_subnet_shifts)?,
            asns: Window::new(policy.max_asn_shifts)?,
            stopped: None,
        };
        self.sessions.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.sessions
            .insert(session.binding.session_id.clone(), session);
        Ok(())
    }

    /// Record an out-of-band terminal CAE stop event without a clock.
    /// Binding is verified before reading or writing `session.stopped`.
    pub fn observe(&mut self, live: &Binding, stop: Stop) -> Result<(), Denial> {
        if live.tenant_id != self.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        let session = self
            .sessions
            .get_mut(&live.session_id)
            .filter(|s| s.binding == *live)
            .ok_or(Denial::BindingMismatch)?;
        if let Some(reason) = session.stopped {
            return Err(Denial::Stopped(reason));
        }
        session.stop(stop)
    }

    /// Only Ok admits. Resolve the complete binding before consulting any
    /// latch. This lookup must also work for stops without a usable clock.
    pub fn evaluate(&mut self, live: &Binding, evidence: Evidence, now: i64) -> Result<(), Denial> {
        if live.tenant_id != self.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        let session = self
            .sessions
            .get_mut(&live.session_id)
            .filter(|s| s.binding == *live)
            .ok_or(Denial::BindingMismatch)?;
        session.evaluate(evidence, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        ipv4_prefix: 24,
        ipv6_prefix: 64,
        window_secs: 10,
        max_subnet_shifts: 2,
        max_asn_shifts: 1,
        min_posture: Posture::Registered,
    };
    const FIRST: Observation = Observation {
        peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        asn: 64_496,
        posture: Posture::Managed,
    };
    const SECOND: Observation = Observation {
        peer: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        ..FIRST
    };

    fn binding() -> Binding {
        Binding::new(1, 2, [3; 16], 4, Generation(5), [6; 32]).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            tenant_id: Some(1),
            user_id: 2,
            generation: Generation(5),
            direct: true,
        }
    }

    fn active(observation: Observation) -> Evidence {
        Evidence::Active(actor(), POLICY, observation)
    }

    fn issue(policy: Policy, initial: Observation, now: i64) -> TokenBindingIpShiftGuard {
        let mut guard = TokenBindingIpShiftGuard::new(1).unwrap();
        guard
            .issue(binding(), actor(), policy, initial, now)
            .unwrap();
        guard
    }

    #[test]
    fn incomplete_bindings_are_never_admitted() {
        for id in [i64::MIN, -1, 0] {
            assert!(matches!(
                TokenBindingIpShiftGuard::new(id),
                Err(BindingMismatch)
            ));
            for (tenant, user, device) in [(id, 2, 4), (1, id, 4), (1, 2, id)] {
                assert!(matches!(
                    Binding::new(tenant, user, [3; 16], device, Generation(5), [6; 32]),
                    Err(BindingMismatch)
                ));
            }
        }
        for invalid in [
            Binding::new(1, 2, [0; 16], 4, Generation(5), [6; 32]),
            Binding::new(1, 2, [3; 16], 4, Generation(0), [6; 32]),
            Binding::new(1, 2, [3; 16], 4, Generation(5), [0; 32]),
        ] {
            assert!(matches!(invalid, Err(BindingMismatch)));
        }
    }

    #[test]
    fn every_binding_field_protects_against_setting_or_probing_a_latch() {
        for other in [
            Binding::new(9, 2, [3; 16], 4, Generation(5), [6; 32]),
            Binding::new(1, 9, [3; 16], 4, Generation(5), [6; 32]),
            Binding::new(1, 2, [9; 16], 4, Generation(5), [6; 32]),
            Binding::new(1, 2, [3; 16], 9, Generation(5), [6; 32]),
            Binding::new(1, 2, [3; 16], 4, Generation(9), [6; 32]),
            Binding::new(1, 2, [3; 16], 4, Generation(5), [9; 32]),
        ] {
            let other = other.unwrap();
            let mut guard = issue(POLICY, FIRST, 0);
            let stop = || Evidence::Stopped(Stop::Revoked);
            assert_eq!(guard.evaluate(&other, stop(), -1), Err(BindingMismatch));
            assert_eq!(guard.evaluate(&binding(), active(FIRST), 0), Ok(()));
            assert_eq!(
                guard.evaluate(&binding(), stop(), 1),
                Err(Stopped(Stop::Revoked))
            );
            assert_eq!(
                guard.evaluate(&other, active(FIRST), 1),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn direct_actor_and_sealed_tenant_are_required_for_issue_and_use() {
        for denied in [
            Actor {
                direct: false,
                ..actor()
            },
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(9),
                ..actor()
            },
            Actor {
                user_id: 9,
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(6),
                ..actor()
            },
        ] {
            let mut guard = TokenBindingIpShiftGuard::new(1).unwrap();
            let invalid = Actor { ..denied };
            assert_eq!(
                guard.issue(binding(), invalid, POLICY, FIRST, 0),
                Err(Forbidden)
            );
            guard.issue(binding(), actor(), POLICY, FIRST, 0).unwrap();
            let evidence = Evidence::Active(denied, POLICY, SECOND);
            assert_eq!(guard.evaluate(&binding(), evidence, 20), Err(Forbidden));
            assert_eq!(guard.evaluate(&binding(), active(FIRST), 0), Ok(()));
        }
    }

    #[test]
    fn first_terminal_event_wins_regardless_of_clock_policy_or_later_evidence() {
        for reason in [
            Stop::Revoked,
            Stop::Compromised,
            Stop::PostureFailed,
            Stop::Wiped,
            Stop::Expired,
        ] {
            for now in [i64::MIN, -1, 99, 100, i64::MAX] {
                let mut guard = issue(POLICY, FIRST, 100);
                let expected = Err(Stopped(reason));
                let bad = Policy {
                    window_secs: 0,
                    ..POLICY
                };
                for evidence in [
                    Evidence::Stopped(reason),
                    Evidence::Stopped(Stop::Compromised),
                    Evidence::Unavailable,
                    Evidence::Active(actor(), bad, FIRST),
                ] {
                    assert_eq!(guard.evaluate(&binding(), evidence, now), expected);
                }
                assert_eq!(
                    guard.issue(binding(), actor(), POLICY, FIRST, 100),
                    Err(BindingMismatch)
                );
                assert_eq!(guard.evaluate(&binding(), active(FIRST), 100), expected);
            }
        }
    }

    #[test]
    fn posture_rollback_is_terminal_even_with_invalid_time_policy_and_network() {
        let high = Observation {
            posture: Posture::Attested,
            ..FIRST
        };
        let bad = Policy {
            window_secs: 0,
            ..POLICY
        };
        for now in [-1, 0, i64::MAX] {
            let mut guard = issue(POLICY, FIRST, 0);
            assert_eq!(guard.evaluate(&binding(), active(high), 1), Ok(()));
            let downgrade = Evidence::Active(actor(), bad, Observation { asn: 0, ..FIRST });
            let expected = Err(Stopped(Stop::PostureFailed));
            assert_eq!(guard.evaluate(&binding(), downgrade, now), expected);
            assert_eq!(guard.evaluate(&binding(), active(high), 2), expected);
        }
        let strict = Policy {
            min_posture: Posture::Attested,
            ..POLICY
        };
        for now in [-1, 0, 1, i64::MAX] {
            let mut guard = issue(POLICY, FIRST, 1);
            let failed = Evidence::Active(actor(), strict, FIRST);
            let expected = Err(Stopped(Stop::PostureFailed));
            assert_eq!(guard.evaluate(&binding(), failed, now), expected);
            assert_eq!(guard.evaluate(&binding(), active(high), 1), expected);
        }
    }

    #[test]
    fn mapped_v4_and_native_v6_use_the_correct_prefix_and_family() {
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 254).to_ipv6_mapped());
        let v6 = |subnet, host| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, subnet, 0, 0, 0, host));
        let strict = Policy {
            max_subnet_shifts: 0,
            ..POLICY
        };
        for (initial, same, different) in [
            (FIRST.peer, mapped, SECOND.peer),
            (mapped, FIRST.peer, v6(0, 1)),
            (v6(0, 1), v6(0, 2), v6(1, 1)),
            (v6(0, 1), v6(0, 2), mapped),
        ] {
            let mut guard = issue(
                strict,
                Observation {
                    peer: initial,
                    ..FIRST
                },
                0,
            );
            let with_peer = |peer| Evidence::Active(actor(), strict, Observation { peer, ..FIRST });
            assert_eq!(guard.evaluate(&binding(), with_peer(same), 0), Ok(()));
            assert_eq!(
                guard.evaluate(&binding(), with_peer(different), 0),
                Err(SubnetShift)
            );
            assert_eq!(guard.evaluate(&binding(), with_peer(initial), 0), Ok(()));
        }
    }

    #[test]
    fn host_prefixes_and_maximum_budgets_include_the_exact_limits() {
        let policy = Policy {
            ipv4_prefix: 32,
            ipv6_prefix: 128,
            window_secs: MAX_WINDOW_SECS,
            max_subnet_shifts: MAX_SHIFTS,
            max_asn_shifts: MAX_SHIFTS,
            ..POLICY
        };
        for (a, b) in [
            (FIRST.peer, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            ),
        ] {
            let mut guard = issue(policy, Observation { peer: a, ..FIRST }, 0);
            let mut check = |peer, now| {
                let live = Evidence::Active(actor(), policy, Observation { peer, ..FIRST });
                guard.evaluate(&binding(), live, now)
            };
            let mut next = b;
            for _ in 0..MAX_SHIFTS {
                assert_eq!(check(next, 0), Ok(()));
                next = if next == b { a } else { b };
            }
            assert_eq!(check(next, MAX_WINDOW_SECS - 1), Err(SubnetShift));
            assert_eq!(check(next, MAX_WINDOW_SECS), Ok(()));
        }
    }

    #[test]
    fn sliding_windows_expire_each_shift_independently_at_the_exact_boundary() {
        let mut guard = issue(POLICY, FIRST, 0);
        let mut check = |obs, now| guard.evaluate(&binding(), active(obs), now);
        assert_eq!(check(SECOND, 1), Ok(()));
        assert_eq!(check(FIRST, 5), Ok(()));
        assert_eq!(check(SECOND, 10), Err(SubnetShift));
        assert_eq!(check(FIRST, 9), Err(InvalidClock));
        assert_eq!(check(FIRST, 10), Ok(()));
        assert_eq!(check(SECOND, 11), Ok(()));
        assert_eq!(check(FIRST, 14), Err(SubnetShift));
        assert_eq!(check(FIRST, 15), Ok(()));
    }

    #[test]
    fn simultaneous_shifts_charge_both_or_neither_and_denials_never_rebase() {
        let mut guard = issue(POLICY, FIRST, 0);
        let other = |obs: Observation| Observation { asn: 64_497, ..obs };
        let mut check = |obs, now| guard.evaluate(&binding(), active(obs), now);
        assert_eq!(check(other(SECOND), 1), Ok(()));
        assert_eq!(check(FIRST, 1), Err(AsnShift));
        assert_eq!(check(other(FIRST), 1), Ok(()));
        assert_eq!(check(other(SECOND), 1), Err(SubnetShift));
        assert_eq!(check(FIRST, 10), Err(AsnShift));
        assert_eq!(check(FIRST, 11), Ok(()));
        assert_eq!(check(other(FIRST), 11), Err(AsnShift));
    }

    #[test]
    fn invalid_policies_do_not_raise_the_floor_or_move_the_clock() {
        let mut guard = issue(POLICY, FIRST, 0);
        for bad in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                ipv4_prefix: 0,
                ..POLICY
            },
            Policy {
                ipv4_prefix: 33,
                ..POLICY
            },
            Policy {
                ipv6_prefix: 0,
                ..POLICY
            },
            Policy {
                ipv6_prefix: 129,
                ..POLICY
            },
            Policy {
                window_secs: -1,
                ..POLICY
            },
            Policy {
                window_secs: 0,
                ..POLICY
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..POLICY
            },
            Policy {
                max_subnet_shifts: MAX_SHIFTS + 1,
                ..POLICY
            },
            Policy {
                max_asn_shifts: usize::MAX,
                ..POLICY
            },
        ] {
            let mut empty = TokenBindingIpShiftGuard::new(1).unwrap();
            assert_eq!(
                empty.issue(binding(), actor(), bad, FIRST, 0),
                Err(InvalidPolicy)
            );
            let bad = Policy {
                min_posture: Posture::Attested,
                ..bad
            };
            let input = Evidence::Active(actor(), bad, FIRST);
            assert_eq!(guard.evaluate(&binding(), input, 20), Err(InvalidPolicy));
        }
        for change in [
            Policy {
                max_subnet_shifts: 3,
                ..POLICY
            },
            Policy {
                max_asn_shifts: 2,
                ..POLICY
            },
            Policy {
                window_secs: 9,
                ..POLICY
            },
            Policy {
                ipv4_prefix: 32,
                ..POLICY
            },
            Policy {
                ipv6_prefix: 128,
                ..POLICY
            },
        ] {
            let change = Policy {
                min_posture: Posture::Attested,
                ..change
            };
            let input = Evidence::Active(actor(), change, FIRST);
            assert_eq!(guard.evaluate(&binding(), input, 20), Err(InvalidPolicy));
        }
        assert_eq!(guard.evaluate(&binding(), active(SECOND), 0), Ok(()));
    }

    #[test]
    fn tightening_applies_to_outstanding_shifts_and_cannot_be_rolled_back() {
        let mut guard = issue(POLICY, FIRST, 0);
        assert_eq!(guard.evaluate(&binding(), active(SECOND), 1), Ok(()));
        let strict = Policy {
            max_subnet_shifts: 0,
            ..POLICY
        };
        let input = Evidence::Active(actor(), strict, SECOND);
        assert_eq!(guard.evaluate(&binding(), input, 2), Err(SubnetShift));
        assert_eq!(
            guard.evaluate(&binding(), active(SECOND), 10),
            Err(SubnetShift)
        );
        assert_eq!(guard.evaluate(&binding(), active(SECOND), 11), Ok(()));
        assert_eq!(
            guard.evaluate(&binding(), active(FIRST), 11),
            Err(SubnetShift)
        );
    }

    #[test]
    fn invalid_peer_and_unavailable_evidence_cannot_move_state() {
        let mut guard = issue(POLICY, FIRST, 0);
        for peer in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv4Addr::BROADCAST.to_ipv6_mapped()),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        ] {
            let invalid = active(Observation { peer, ..FIRST });
            assert_eq!(
                guard.evaluate(&binding(), invalid, 20),
                Err(InvalidEvidence)
            );
        }
        for asn in [0, 23_456, 65_535, u32::MAX] {
            let invalid = active(Observation { asn, ..FIRST });
            assert_eq!(
                guard.evaluate(&binding(), invalid, 20),
                Err(InvalidEvidence)
            );
        }
        assert_eq!(
            guard.evaluate(&binding(), Evidence::Unavailable, 20),
            Err(InvalidEvidence)
        );
        assert_eq!(guard.evaluate(&binding(), active(FIRST), 0), Ok(()));
    }

    #[test]
    fn invalid_clocks_never_prune_charge_or_tighten() {
        let mut guard = TokenBindingIpShiftGuard::new(1).unwrap();
        for now in [-1, i64::MAX - 9] {
            assert_eq!(
                guard.issue(binding(), actor(), POLICY, FIRST, now),
                Err(InvalidClock)
            );
        }
        guard.issue(binding(), actor(), POLICY, FIRST, 1).unwrap();
        assert_eq!(guard.evaluate(&binding(), active(SECOND), 2), Ok(()));
        for now in [-1, 1, i64::MAX - 9, i64::MAX] {
            let strict = Policy {
                max_subnet_shifts: 0,
                ..POLICY
            };
            let input = Evidence::Active(actor(), strict, FIRST);
            assert_eq!(guard.evaluate(&binding(), input, now), Err(InvalidClock));
        }
        assert_eq!(guard.evaluate(&binding(), active(FIRST), 2), Ok(()));
        assert_eq!(
            guard.evaluate(&binding(), active(SECOND), 3),
            Err(SubnetShift)
        );
        assert_eq!(
            guard.evaluate(&binding(), active(SECOND), i64::MAX - 10),
            Ok(())
        );
    }

    #[test]
    fn capacity_cannot_evict_fences_starve_another_tenant_or_block_stops() {
        let mut guard = issue(POLICY, FIRST, 0);
        let revoke = || Evidence::Stopped(Stop::Revoked);
        let expected = Err(Stopped(Stop::Revoked));
        assert_eq!(guard.evaluate(&binding(), revoke(), 0), expected);
        let next =
            |id: u128| Binding::new(1, 2, id.to_be_bytes(), 4, Generation(5), [6; 32]).unwrap();
        for id in 1..MAX_SESSIONS_PER_TENANT {
            guard
                .issue(next(id as u128), actor(), POLICY, FIRST, 0)
                .unwrap();
        }
        assert_eq!(
            guard.issue(next(u128::MAX), actor(), POLICY, FIRST, 0),
            Err(Capacity)
        );
        assert_eq!(guard.evaluate(&binding(), active(FIRST), 0), expected);
        assert_eq!(guard.evaluate(&next(1), active(FIRST), 0), Ok(()));
        assert_eq!(guard.evaluate(&next(1), revoke(), -1), expected);
        let mut other = TokenBindingIpShiftGuard::new(2).unwrap();
        let owner = Actor {
            tenant_id: Some(2),
            ..actor()
        };
        let policy = Policy {
            tenant_id: 2,
            ..POLICY
        };
        let live = Binding::new(2, 2, [3; 16], 4, Generation(5), [6; 32]).unwrap();
        assert_eq!(other.issue(live, owner, policy, FIRST, 0), Ok(()));
    }
}
