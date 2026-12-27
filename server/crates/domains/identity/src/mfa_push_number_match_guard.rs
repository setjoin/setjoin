//! Serialize one guard per tenant/user across all their push devices. The caller
//! owns enrollment, fresh random nonces, session binding and verification of
//! the signed device assertion (including its nonce, decision and exact code).
//! Persist burns, rolling budgets, floors and terminal observations even on
//! denial under the identity fence. Reconcile them before replacing the roster
//! or recovering from state loss. This local guard cannot coordinate writers.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

const MAX_DEVICES: usize = 64;
const WINDOW_SECS: i64 = 300;
const MAX_PUSHES: usize = 3;
const MAX_TTL_SECS: i64 = 120;

/// Internal only. Return a uniform refusal to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    LegalHold,
    Immutable,
    Compromised,
    Locked,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidChallenge,
    Replayed,
    Expired,
    Declined,
    InvalidResponse,
    Fatigue,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    device_id: i64,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        device_id: i64,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || device_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            device_id,
            generation,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Methods {
    NumberMatch,
    OneTap,
    Either,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub methods: Methods,
    pub ttl_secs: i64,
    /// Declines and failed matches per rolling five minutes, across devices.
    pub max_denials: usize,
}

impl Policy {
    pub fn standard(tenant_id: i64) -> Self {
        Self {
            tenant_id,
            methods: Methods::NumberMatch,
            ttl_secs: MAX_TTL_SECS,
            max_denials: MAX_PUSHES,
        }
    }

    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=MAX_TTL_SECS).contains(&self.ttl_secs)
            || !(1..=MAX_PUSHES).contains(&self.max_denials)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        let methods = match (self.methods, live.methods) {
            (Methods::Either, m) | (m, Methods::Either) => m,
            (a, b) if a == b => a,
            _ => return Err(Denial::InvalidPolicy),
        };
        Ok(Self {
            tenant_id: self.tenant_id,
            methods,
            ttl_secs: self.ttl_secs.min(live.ttl_secs),
            max_denials: self.max_denials.min(live.max_denials),
        })
    }
}

/// Ascending precedence. Only active and quarantined are transient.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Status {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Locked,
    Compromised,
    Immutable,
    LegalHold,
}

/// Fresh authoritative state. Supply None for missing or malformed policy.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Option<Policy>,
}

/// Compute SHA-256 over the decoded 32-byte nonce independently on each
/// path. Never trust a digest supplied by the client or reuse an issued nonce.
#[derive(Clone, Copy)]
pub struct Challenge {
    pub binding: Binding,
    pub nonce_sha256: [u8; 32],
}

pub enum Approval<'a> {
    Number(&'a str),
    OneTap,
}

pub enum Decision<'a> {
    Approve(Approval<'a>),
    Deny,
}

type Pin = CtOutput<Sha256>;

fn nonzero(pin: Pin) -> Result<Pin, Denial> {
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::InvalidChallenge);
    }
    Ok(pin)
}

impl Approval<'_> {
    fn verifier(self, challenge: Challenge, methods: Methods) -> Result<Pin, Denial> {
        let mut hash = Sha256::new();
        hash.update(challenge.nonce_sha256);
        match self {
            Self::Number(code)
                if methods != Methods::OneTap
                    && code.len() == 2
                    && code.bytes().all(|b| b.is_ascii_digit()) =>
            {
                hash.update(code.as_bytes());
            }
            Self::OneTap if methods != Methods::NumberMatch => hash.update(b"one-tap"),
            _ => return Err(Denial::InvalidResponse),
        }
        nonzero(Pin::new(hash.finalize()))
    }
}

#[derive(Clone, Copy)]
struct Actor {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Device {
    binding: Binding,
    status: Status,
}

struct Entry {
    binding: Binding,
    nonce: Pin,
    expected: Option<Pin>,
    issued_at: i64,
    push_until: i64,
    denial_until: i64,
}

pub struct Guard {
    devices: Vec<Device>,
    held_floor: Policy,
    last_now: i64,
    entries: Vec<Entry>,
}

impl Guard {
    /// Install a trusted roster for one owner and generation, never from a request.
    pub fn new(bindings: &[Binding], held_floor: Policy) -> Result<Self, Denial> {
        let owner = bindings.first().ok_or(Denial::InvalidBinding)?;
        if bindings.len() > MAX_DEVICES {
            return Err(Denial::InvalidBinding);
        }
        held_floor.validate(owner.tenant_id)?;
        let mut devices = Vec::new();
        devices
            .try_reserve(bindings.len())
            .map_err(|_| Denial::Unavailable)?;
        for &binding in bindings {
            if binding.tenant_id != owner.tenant_id
                || binding.user_id != owner.user_id
                || binding.generation != owner.generation
                || devices.iter().any(|d: &Device| d.binding == binding)
            {
                return Err(Denial::InvalidBinding);
            }
            devices.push(Device {
                binding,
                status: Status::Active,
            });
        }
        Ok(Self {
            devices,
            held_floor,
            last_now: 0,
            entries: Vec::new(),
        })
    }

    /// Clockless terminal observations grant nothing. Check quarantine only
    /// after authenticating a direct user on the request path.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        let device = self
            .devices
            .iter_mut()
            .find(|d| d.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;
        if live.status > Status::Quarantined {
            device.status = device.status.max(live.status);
        }
        Err(match device.status {
            Status::Active | Status::Quarantined => return Ok(()),
            Status::Disabled => Denial::Disabled,
            Status::Revoked => Denial::Revoked,
            Status::Locked => Denial::Locked,
            Status::Compromised => Denial::Compromised,
            Status::Immutable => Denial::Immutable,
            Status::LegalHold => Denial::LegalHold,
        })
    }

    fn authorize(&mut self, actor: Actor, live: Live, binding: Binding) -> Result<(), Denial> {
        if binding != live.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        actor.require_direct_user(binding)?;
        if live.status == Status::Quarantined {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    fn admit(
        &mut self,
        actor: Actor,
        live: Live,
        challenge: Challenge,
        now: i64,
    ) -> Result<(Pin, i64), Denial> {
        self.authorize(actor, live, challenge.binding)?;
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let until = now
            .checked_add(WINDOW_SECS)
            .filter(|deadline| *deadline < i64::MAX)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = floor;
        self.last_now = now;
        self.entries
            .retain(|e| e.push_until > now || e.denial_until > now);
        Ok((nonzero(Pin::new(challenge.nonce_sha256.into()))?, until))
    }

    fn fatigued(&self, now: i64) -> bool {
        self.entries.iter().filter(|e| e.denial_until > now).count() >= self.held_floor.max_denials
    }

    /// Charge before sending. Supply the server-selected approval and trusted Unix seconds.
    pub fn issue(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        challenge: Challenge,
        expected: Approval<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.issue_for(user.into(), live, challenge, expected, now)
    }

    fn issue_for(
        &mut self,
        actor: Actor,
        live: Live,
        challenge: Challenge,
        expected: Approval<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let (nonce, push_until) = self.admit(actor, live, challenge, now)?;
        if self.entries.iter().any(|e| e.nonce == nonce) {
            return Err(Denial::Replayed);
        }
        if self.fatigued(now)
            || self.entries.iter().filter(|e| e.push_until > now).count() >= MAX_PUSHES
        {
            return Err(Denial::Fatigue);
        }
        let expected = expected.verifier(challenge, self.held_floor.methods)?;
        // A denial can outlive its push by at most one TTL. At most two
        // rolling issuance windows can have entries in the table.
        if self.entries.len() >= 2 * MAX_PUSHES {
            return Err(Denial::Unavailable);
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| Denial::Unavailable)?;
        self.entries.push(Entry {
            binding: challenge.binding,
            nonce,
            expected: Some(expected),
            issued_at: now,
            push_until,
            denial_until: 0,
        });
        Ok(())
    }

    /// Consume the exact challenge on the first authenticated decision, even
    /// on a refusal. Only success permits the caller to proceed with MFA.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        challenge: Challenge,
        decision: Decision<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.verify_for(user.into(), live, challenge, decision, now)
    }

    fn verify_for(
        &mut self,
        actor: Actor,
        live: Live,
        challenge: Challenge,
        decision: Decision<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let (nonce, until) = self.admit(actor, live, challenge, now)?;
        let fatigued = self.fatigued(now);
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.binding == challenge.binding && e.nonce == nonce)
            .ok_or(Denial::InvalidChallenge)?;
        let expected = entry.expected.take().ok_or(Denial::Replayed)?;
        let age = now
            .checked_sub(entry.issued_at)
            .ok_or(Denial::InvalidClock)?;
        if age >= self.held_floor.ttl_secs {
            return Err(Denial::Expired);
        }
        if fatigued {
            return Err(Denial::Fatigue);
        }
        let reason = match decision {
            Decision::Deny => Denial::Declined,
            Decision::Approve(response) => {
                if response
                    .verifier(challenge, self.held_floor.methods)
                    .is_ok_and(|pin| pin == expected)
                {
                    return Ok(());
                }
                Denial::InvalidResponse
            }
        };
        entry.denial_until = until;
        Err(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Approval::{Number, OneTap};
    use Decision::{Approve, Deny};
    use Denial::*;

    fn key(device: i64) -> Binding {
        Binding::new(1, ActorId::new(2).unwrap(), device, Generation(3)).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            domain_id: Some(1),
            user_id: key(4).user_id,
            generation: Generation(3),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live(device: i64) -> Live {
        Live {
            binding: key(device),
            status: Status::Active,
            policy: Some(Policy::standard(1)),
        }
    }

    fn challenge(device: i64, id: u8) -> Challenge {
        Challenge {
            binding: key(device),
            nonce_sha256: [id; 32],
        }
    }

    fn guard() -> Guard {
        Guard::new(&[key(4), key(5)], Policy::standard(1)).unwrap()
    }

    fn issue(g: &mut Guard, c: Challenge, now: i64) -> Result<(), Denial> {
        g.issue_for(actor(), live(c.binding.device_id), c, Number("07"), now)
    }

    fn answer(g: &mut Guard, c: Challenge, decision: Decision<'_>, now: i64) -> Result<(), Denial> {
        g.verify_for(actor(), live(c.binding.device_id), c, decision, now)
    }

    #[test]
    fn trusted_roster_and_policy_are_bounded_and_owner_specific() {
        let b = key(4);
        for (tenant, device, generation) in [(0, 4, 3), (1, -1, 3), (1, 4, 0)] {
            assert_eq!(
                Binding::new(tenant, b.user_id, device, Generation(generation)).err(),
                Some(InvalidBinding)
            );
        }
        let p = Policy::standard(1);
        assert_eq!(Guard::new(&[], p).err(), Some(InvalidBinding));
        assert_eq!(
            Guard::new(&[b; MAX_DEVICES + 1], p).err(),
            Some(InvalidBinding)
        );
        for other in [
            b,
            Binding {
                tenant_id: 2,
                ..key(5)
            },
            Binding {
                user_id: ActorId::new(6).unwrap(),
                ..key(5)
            },
            Binding {
                generation: Generation(4),
                ..key(5)
            },
        ] {
            assert_eq!(Guard::new(&[b, other], p).err(), Some(InvalidBinding));
        }
        assert_eq!(
            Guard::new(&[b], Policy::standard(2)).err(),
            Some(InvalidPolicy)
        );
    }

    #[test]
    fn foreign_binding_cannot_set_or_read_latches() {
        let mut g = guard();
        let event = Live {
            status: Status::Locked,
            policy: None,
            ..live(4)
        };
        let c = challenge(4, 1);
        for foreign in [
            key(5),
            key(99),
            Binding {
                tenant_id: 9,
                ..key(4)
            },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..key(4)
            },
            Binding {
                generation: Generation(9),
                ..key(4)
            },
        ] {
            let request = Challenge {
                binding: foreign,
                ..c
            };
            assert_eq!(
                g.verify_for(actor(), event, request, Deny, -1),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(live(4)), Ok(()));
        }
        assert_eq!(g.observe(event), Err(Locked));
        for status in [Status::Active, Status::Quarantined] {
            let snapshot = Live { status, ..live(4) };
            assert_eq!(
                g.issue_for(actor(), snapshot, challenge(5, 1), OneTap, 0),
                Err(InvalidBinding)
            );
        }
        assert_eq!(g.observe(live(99)), Err(InvalidBinding));
        assert_eq!(g.observe(live(5)), Ok(()));
    }

    #[test]
    fn terminal_evidence_precedes_authorization_and_only_upgrades() {
        let mut g = guard();
        let guest = Actor {
            guest: true,
            ..actor()
        };
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Locked, Locked),
            (Status::Compromised, Compromised),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let event = Live {
                status,
                policy: None,
                ..live(4)
            };
            assert_eq!(
                g.verify_for(guest, event, challenge(4, 1), Deny, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(live(4)), Err(reason));
            assert_eq!(
                g.observe(Live {
                    status: Status::Disabled,
                    ..event
                }),
                Err(reason)
            );
        }
        assert_eq!(issue(&mut g, challenge(5, 1), 0), Ok(()));
    }

    #[test]
    fn direct_owner_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let a = actor();
        let c = challenge(4, 1);
        issue(&mut g, c, 2).unwrap();
        let quarantine = Live {
            status: Status::Quarantined,
            policy: None,
            ..live(4)
        };
        for bad in [
            Actor {
                domain_id: None,
                ..a
            },
            Actor {
                domain_id: Some(2),
                ..a
            },
            Actor {
                user_id: ActorId::new(9).unwrap(),
                ..a
            },
            Actor {
                generation: Generation(0),
                ..a
            },
            Actor {
                generation: Generation(4),
                ..a
            },
            Actor { guest: true, ..a },
            Actor {
                impersonated: true,
                ..a
            },
            Actor { agent: true, ..a },
        ] {
            assert_eq!(g.verify_for(bad, quarantine, c, Deny, -1), Err(Forbidden));
            assert_eq!(
                g.issue_for(bad, live(4), challenge(4, 0), OneTap, i64::MAX),
                Err(Forbidden)
            );
            assert_eq!(g.verify_for(bad, live(4), c, Deny, 999), Err(Forbidden));
        }
        assert_eq!(g.verify_for(a, quarantine, c, Deny, 0), Err(Quarantined));
        assert_eq!(answer(&mut g, c, Approve(Number("07")), 2), Ok(()));
    }

    #[test]
    fn invalid_or_disjoint_policy_and_bad_clock_preserve_floor_time_and_burns() {
        let p = Policy::standard(1);
        let mut g = guard();
        let spent = challenge(4, 1);
        let pending = challenge(4, 2);
        for c in [spent, pending] {
            issue(&mut g, c, 10).unwrap();
        }
        answer(&mut g, spent, Approve(Number("07")), 10).unwrap();
        let tighter = Policy {
            ttl_secs: 1,
            max_denials: 1,
            ..p
        };
        for policy in [
            None,
            Some(Policy::standard(2)),
            Some(Policy {
                ttl_secs: 0,
                ..tighter
            }),
            Some(Policy {
                ttl_secs: 121,
                ..tighter
            }),
            Some(Policy {
                max_denials: 0,
                ..tighter
            }),
            Some(Policy {
                max_denials: 4,
                ..tighter
            }),
            Some(Policy {
                methods: Methods::OneTap,
                ..tighter
            }),
        ] {
            let snapshot = Live { policy, ..live(4) };
            assert_eq!(
                g.verify_for(actor(), snapshot, pending, Deny, 999),
                Err(InvalidPolicy)
            );
        }
        let snapshot = Live {
            policy: Some(tighter),
            ..live(4)
        };
        for now in [-1, 9, i64::MAX - WINDOW_SECS, i64::MAX] {
            assert_eq!(
                g.verify_for(actor(), snapshot, pending, Deny, now),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == p);
        assert_eq!((g.last_now, g.entries.len()), (10, 2));
        assert_eq!(answer(&mut g, spent, Deny, 10), Err(Replayed));
        assert_eq!(answer(&mut g, pending, Approve(Number("07")), 11), Ok(()));
    }

    #[test]
    fn shorter_ttl_fences_pending_challenges_even_after_relaxation() {
        let mut g = guard();
        let first = challenge(4, 1);
        let other = challenge(5, 2);
        issue(&mut g, first, 0).unwrap();
        issue(&mut g, other, 0).unwrap();
        let strict = Live {
            policy: Some(Policy {
                ttl_secs: 5,
                ..Policy::standard(1)
            }),
            ..live(4)
        };
        assert_eq!(
            g.verify_for(actor(), strict, first, Approve(Number("07")), 5),
            Err(Expired)
        );
        assert_eq!(
            answer(&mut g, other, Approve(Number("07")), 5),
            Err(Expired)
        );
    }

    #[test]
    fn optional_policy_still_pins_the_issued_method() {
        let policy = Policy {
            methods: Methods::Either,
            ..Policy::standard(1)
        };
        let snapshot = Live {
            policy: Some(policy),
            ..live(4)
        };
        let mut g = Guard::new(&[key(4)], policy).unwrap();
        for (id, expected, response) in [(1, OneTap, Number("07")), (2, Number("07"), OneTap)] {
            let c = challenge(4, id);
            g.issue_for(actor(), snapshot, c, expected, 0).unwrap();
            assert_eq!(
                g.verify_for(actor(), snapshot, c, Approve(response), 0),
                Err(InvalidResponse)
            );
        }
    }

    #[test]
    fn mandatory_floor_survives_relaxation_and_applies_to_pending_pushes() {
        let optional = Policy {
            methods: Methods::Either,
            ..Policy::standard(1)
        };
        let mut g = Guard::new(&[key(4)], optional).unwrap();
        let relaxed = Live {
            policy: Some(optional),
            ..live(4)
        };
        let first = challenge(4, 1);
        let second = challenge(4, 2);
        for c in [first, second] {
            g.issue_for(actor(), relaxed, c, OneTap, 0).unwrap();
        }
        assert_eq!(
            g.verify_for(actor(), relaxed, first, Approve(OneTap), 0),
            Ok(())
        );
        let third = challenge(4, 3);
        issue(&mut g, third, 1).unwrap();
        for c in [second, third] {
            assert_eq!(
                g.verify_for(actor(), relaxed, c, Approve(OneTap), 1),
                Err(InvalidResponse)
            );
            assert_eq!(answer(&mut g, c, Approve(Number("07")), 1), Err(Replayed));
        }
        assert_eq!(
            g.issue_for(actor(), relaxed, challenge(4, 4), OneTap, 301),
            Err(InvalidResponse)
        );
    }

    #[test]
    fn only_exact_two_ascii_digits_can_match_and_guesses_burn() {
        for bad in [
            "",
            "7",
            "70",
            "08",
            "-0.0",
            "07 ",
            "0\x0c",
            "0\u{a0}",
            "0\u{115f}",
            "0\u{1160}",
            "0\u{3164}",
            "0\u{ffa0}",
            "0\u{fe0f}",
            "0\u{e0100}",
            "\u{ff10}\u{ff17}",
        ] {
            let mut g = guard();
            let c = challenge(4, 1);
            assert_eq!(
                g.issue_for(actor(), live(4), c, Number(bad), 0),
                if matches!(bad, "70" | "08") {
                    Ok(())
                } else {
                    Err(InvalidResponse)
                }
            );
            let c = challenge(4, 2);
            issue(&mut g, c, 0).unwrap();
            assert_eq!(
                answer(&mut g, c, Approve(Number(bad)), 0),
                Err(InvalidResponse)
            );
            assert_eq!(answer(&mut g, c, Approve(Number("07")), 0), Err(Replayed));
        }
    }

    #[test]
    fn nonce_and_device_isolation_expiry_and_single_use() {
        let mut g = guard();
        let c = challenge(4, 1);
        let other = challenge(5, 2);
        assert_eq!(issue(&mut g, challenge(4, 0), 0), Err(InvalidChallenge));
        issue(&mut g, c, 0).unwrap();
        issue(&mut g, other, 1).unwrap();
        assert_eq!(issue(&mut g, challenge(5, 1), 1), Err(Replayed));
        for foreign in [challenge(5, 1), challenge(4, 0), challenge(4, 3)] {
            assert_eq!(
                answer(&mut g, foreign, Approve(Number("07")), 1),
                Err(InvalidChallenge)
            );
        }
        assert_eq!(answer(&mut g, c, Approve(Number("07")), 119), Ok(()));
        assert_eq!(answer(&mut g, c, Deny, 119), Err(Replayed));
        assert_eq!(issue(&mut g, c, 119), Err(Replayed));
        assert_eq!(
            answer(&mut g, other, Approve(Number("07")), 121),
            Err(Expired)
        );
        assert_eq!(answer(&mut g, other, Deny, 121), Err(Replayed));
        assert_eq!(answer(&mut g, other, Deny, 120), Err(InvalidClock));
    }

    #[test]
    fn denials_slide_from_decision_across_devices_and_survive_success() {
        let mut g = guard();
        let first = challenge(4, 1);
        let second = challenge(5, 2);
        let third = challenge(5, 3);
        for c in [first, second, third] {
            issue(&mut g, c, 0).unwrap();
        }
        assert_eq!(answer(&mut g, first, Deny, 100), Err(Declined));
        assert_eq!(answer(&mut g, first, Deny, 100), Err(Replayed));
        answer(&mut g, second, Approve(Number("07")), 101).unwrap();
        let strict = Policy {
            max_denials: 1,
            ..Policy::standard(1)
        };
        let snapshot = Live {
            policy: Some(strict),
            ..live(5)
        };
        assert_eq!(
            g.verify_for(actor(), snapshot, third, Approve(Number("07")), 102),
            Err(Fatigue)
        );
        assert_eq!(answer(&mut g, third, Deny, 102), Err(Replayed));
        let next = challenge(5, 4);
        assert_eq!(issue(&mut g, next, 399), Err(Fatigue));
        assert_eq!(issue(&mut g, next, 400), Ok(()));
        assert_eq!(g.entries.len(), 1);
        assert_eq!(
            answer(&mut g, next, Approve(Number("08")), 401),
            Err(InvalidResponse)
        );
        assert_eq!(issue(&mut g, challenge(4, 5), 402), Err(Fatigue));
    }

    #[test]
    fn unanswered_pushes_are_capped_and_reclaimed_without_evicting_live_entries() {
        let mut g = guard();
        for id in 1..=3 {
            issue(&mut g, challenge(4, id), i64::from(id)).unwrap();
        }
        let next = challenge(5, 4);
        assert_eq!(issue(&mut g, next, 300), Err(Fatigue));
        assert_eq!(issue(&mut g, next, 301), Ok(()));
        assert_eq!(g.entries.len(), 3);
        assert_eq!(
            answer(&mut g, challenge(4, 1), Deny, 301),
            Err(InvalidChallenge)
        );
        assert_eq!(answer(&mut g, next, Approve(Number("07")), 301), Ok(()));
    }
}
