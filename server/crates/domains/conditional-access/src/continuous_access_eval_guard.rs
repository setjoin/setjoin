//! Serialize authenticated CAE events and token checks through one guard per
//! session generation. Fan account events out to every affected binding.
//! The host owns durable ordering and tenant session limits. On state loss
//! require fresh sign-in with a new binding. Never reset on token refresh.
//! Only a successful evaluate admits. Return uniform failures to the client.
#![forbid(unsafe_code)]

use setjoin_authz::{
    policy_gate::{AuthKind, GateAdmission},
    principals::UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

pub use crate::impossible_travel_guard::MAX_CLOCK_SKEW_SECS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_EVENTS_PER_SESSION: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidEpoch,
    MissingEvent,
    InvalidDigest,
    StaleEvent,
    FutureEvent,
    Replay,
    Capacity,
    InvalidToken,
    StaleToken,
    UserDisabled,
    Compromised,
    Revoked,
}

fn nonzero(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let digest = CtOutput::new(bytes.into());
    if digest == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(digest)
}

/// Stable server session identity, independent of individual access JTIs.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    session_id: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        session_id: [u8; 16],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        let session_id = nonzero(Sha256::digest(session_id).into())?;
        if session_id == CtOutput::new(Sha256::digest([0; 16])) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            user_id,
            session_id,
            generation,
        })
    }
}

/// Independent authoritative signals. A subsequent clear cannot undo a stop.
#[derive(Clone, Copy)]
pub struct Status {
    pub user_disabled: bool,
    pub compromised: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_clock_skew_secs: i64,
}

impl Policy {
    fn validate(self, tenant_id: i64, ceiling: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id || !(0..=ceiling).contains(&self.max_clock_skew_secs) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// For an event, use the binding and epoch authenticated with that event.
/// For access, read both from fresh session authority, never from the token.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub revocation_epoch: u64,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum CriticalEvent {
    PasswordReset,
    UserDisabled,
    MfaReset,
    RiskElevated,
    LocationChanged,
}

/// Immutable server issuance record for the presented access JTI.
pub struct TokenRecord<'a> {
    pub binding: &'a Binding,
    pub epoch: u64,
    pub jti_sha256: [u8; 32],
}

struct Proof<'a> {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    direct: bool,
    jti: &'a str,
    issued_at: i64,
    expires_at: Option<i64>,
}

impl Proof<'_> {
    fn require_direct_user(&self, binding: &Binding) -> Result<(), Denial> {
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

    fn verify_token(&self, token: &TokenRecord<'_>, now: i64) -> Result<i64, Denial> {
        let expires_at = self.expires_at.ok_or(Denial::InvalidToken)?;
        if token.epoch == 0
            || self.issued_at < 0
            || self.issued_at > now
            || expires_at <= self.issued_at
            || expires_at > MAX_UNIX_SECONDS
            || !(1..=128).contains(&self.jti.len())
            || !self
                .jti
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || nonzero(Sha256::digest(self.jti.as_bytes()).into())? != nonzero(token.jti_sha256)?
        {
            return Err(Denial::InvalidToken);
        }
        Ok(expires_at)
    }
}

struct Receipt {
    jti: CtOutput<Sha256>,
    valid_through: i64,
}

pub struct ContinuousAccessEvalGuard {
    binding: Binding,
    skew_ceiling: i64,
    epoch: u64,
    required_epoch: u64,
    last_event_at: Option<i64>,
    last_now: i64,
    terminal: Option<Denial>,
    receipts: Vec<Receipt>,
}

impl ContinuousAccessEvalGuard {
    /// Only at fresh sign-in, with a nonzero epoch from durable authority.
    pub fn new(binding: Binding, epoch: u64, policy: Policy) -> Result<Self, Denial> {
        if epoch == 0 {
            return Err(Denial::InvalidEpoch);
        }
        policy.validate(binding.tenant_id, MAX_CLOCK_SKEW_SECS)?;
        Ok(Self {
            binding,
            skew_ceiling: policy.max_clock_skew_secs,
            epoch,
            required_epoch: epoch,
            last_event_at: None,
            last_now: 0,
            terminal: None,
            receipts: Vec::new(),
        })
    }

    /// Deliver trusted terminal evidence even without a principal or clock.
    /// A stronger signal upgrades an existing stop, including on retry.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.terminal = if status.user_disabled || self.terminal == Some(Denial::UserDisabled) {
            Some(Denial::UserDisabled)
        } else if status.compromised || self.terminal == Some(Denial::Compromised) {
            Some(Denial::Compromised)
        } else if status.revoked {
            Some(Denial::Revoked)
        } else {
            self.terminal
        };
        match self.terminal {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    fn valid_clock(&self, now: i64) -> bool {
        (self.last_now..=MAX_UNIX_SECONDS).contains(&now)
    }

    fn validate(&self, live: Live<'_>, now: i64) -> Result<i64, Denial> {
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id, self.skew_ceiling)?;
        if !self.valid_clock(now) {
            return Err(Denial::InvalidClock);
        }
        if live.revocation_epoch < self.required_epoch {
            return Err(Denial::InvalidEpoch);
        }
        Ok(policy.max_clock_skew_secs)
    }

    /// The issuer authenticates the event, timestamp (Unix seconds), epoch
    /// and complete event JTI together. A disable is itself terminal evidence.
    pub fn apply_event(
        &mut self,
        mut live: Live<'_>,
        kind: CriticalEvent,
        occurred_at: i64,
        event_jti_sha256: [u8; 32],
        now: i64,
    ) -> Result<(), Denial> {
        live.status.user_disabled |= kind == CriticalEvent::UserDisabled;
        self.observe(live.binding, live.status)?;
        let jti = nonzero(event_jti_sha256)?;
        // Only a trustworthy clock can retire replay evidence. A broken
        // clock or missing policy cannot hide a duplicate authenticated JTI.
        let as_of = if self.valid_clock(now) {
            now
        } else {
            self.last_now
        };
        if self
            .receipts
            .iter()
            .any(|r| r.valid_through >= as_of && r.jti == jti)
        {
            self.terminal = Some(Denial::Replay);
            return Err(Denial::Replay);
        }
        let skew = self.validate(live, now)?;
        if occurred_at < 0 || occurred_at < now.checked_sub(skew).ok_or(Denial::InvalidClock)? {
            return Err(Denial::StaleEvent);
        }
        if occurred_at > MAX_UNIX_SECONDS
            || occurred_at > now.checked_add(skew).ok_or(Denial::InvalidClock)?
        {
            return Err(Denial::FutureEvent);
        }
        // Keep the inclusive window even if live skew temporarily tightens.
        let valid_through = occurred_at
            .checked_add(self.skew_ceiling)
            .ok_or(Denial::InvalidClock)?;
        if live.revocation_epoch <= self.epoch {
            return Err(Denial::InvalidEpoch);
        }
        if self.last_event_at.is_some_and(|at| occurred_at < at) {
            return Err(Denial::StaleEvent);
        }

        // A full ledger must never leave an earlier token usable. Keep the
        // required epoch and cutoff until this or a newer event can be recorded.
        self.required_epoch = live.revocation_epoch;
        self.last_event_at = Some(occurred_at);
        self.last_now = now;
        self.receipts.retain(|r| r.valid_through >= now);
        if self.receipts.len() >= MAX_EVENTS_PER_SESSION {
            return Err(Denial::Capacity);
        }
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push(Receipt { jti, valid_through });
        self.epoch = live.revocation_epoch;
        Ok(())
    }

    /// Pass the sealed principal minted from the same verified JWT admission.
    pub fn evaluate(
        &mut self,
        live: Live<'_>,
        token: TokenRecord<'_>,
        user: &UserPrincipal,
        admission: &GateAdmission,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, token, now, || Proof {
            tenant_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && admission.actor() == user.user()
                && admission.auth_kind() == AuthKind::JwtBearer
                && !admission.is_guest()
                && !admission.mailbox_blocked()
                && admission.impersonator().is_none()
                && admission.agent_grant_id().is_none(),
            jti: admission.token_id(),
            issued_at: admission.issued_at(),
            expires_at: admission.expires_at(),
        })
    }

    fn check<'a>(
        &mut self,
        live: Live<'_>,
        token: TokenRecord<'_>,
        now: i64,
        proof: impl FnOnce() -> Proof<'a>,
    ) -> Result<(), Denial> {
        let status = self.observe(live.binding, live.status);
        if token.binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        status?;
        let proof = proof();
        proof.require_direct_user(live.binding)?;
        self.validate(live, now)?;
        let expires_at = proof.verify_token(&token, now)?;

        // Do not let an older snapshot or a clock rollback revive a token.
        self.last_now = now;
        self.required_epoch = live.revocation_epoch;
        if self.epoch != self.required_epoch {
            return Err(Denial::MissingEvent);
        }
        // Match the durable revocation predicate, including the event second.
        if token.epoch != self.epoch || self.last_event_at.is_some_and(|at| proof.issued_at <= at) {
            return Err(Denial::StaleToken);
        }
        if now >= expires_at {
            return Err(Denial::InvalidToken);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CriticalEvent::{LocationChanged, MfaReset, PasswordReset, RiskElevated};
    use Denial::*;

    const ACTIVE: Status = Status {
        user_disabled: false,
        compromised: false,
        revoked: false,
    };
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_clock_skew_secs: 10,
    };

    fn binding() -> Binding {
        Binding::new(1, ActorId::new(2).unwrap(), [3; 16], Generation(4)).unwrap()
    }

    fn guard() -> ContinuousAccessEvalGuard {
        ContinuousAccessEvalGuard::new(binding(), 1, POLICY).unwrap()
    }

    fn live(binding: &Binding, epoch: u64) -> Live<'_> {
        Live {
            binding,
            status: ACTIVE,
            revocation_epoch: epoch,
            policy: Some(POLICY),
        }
    }

    fn proof(issued_at: i64) -> Proof<'static> {
        Proof {
            tenant_id: Some(1),
            user_id: ActorId::new(2).unwrap(),
            generation: Generation(4),
            direct: true,
            jti: "fixture",
            issued_at,
            expires_at: Some(200),
        }
    }

    fn token(binding: &Binding, epoch: u64) -> TokenRecord<'_> {
        TokenRecord {
            binding,
            epoch,
            jti_sha256: Sha256::digest(proof(0).jti.as_bytes()).into(),
        }
    }

    #[test]
    fn malformed_bindings_and_epoch_are_refused() {
        let id = ActorId::new(2).unwrap();
        for bad in [
            Binding::new(0, id, [3; 16], Generation(4)),
            Binding::new(-1, id, [3; 16], Generation(4)),
            Binding::new(1, id, [0; 16], Generation(4)),
            Binding::new(1, id, [3; 16], Generation(0)),
        ] {
            assert!(matches!(bad, Err(BindingMismatch)));
        }
        assert!(matches!(
            ContinuousAccessEvalGuard::new(binding(), 0, POLICY),
            Err(InvalidEpoch)
        ));
    }

    #[test]
    fn only_exact_binding_can_install_or_read_a_stop() {
        let b = binding();
        let id = b.user_id;
        let revoked = Status {
            revoked: true,
            ..ACTIVE
        };
        for foreign in [
            Binding::new(9, id, [3; 16], Generation(4)),
            Binding::new(1, ActorId::new(9).unwrap(), [3; 16], Generation(4)),
            Binding::new(1, id, [9; 16], Generation(4)),
            Binding::new(1, id, [3; 16], Generation(9)),
        ] {
            let other = foreign.unwrap();
            let mut g = guard();
            assert_eq!(
                g.apply_event(live(&other, 2), CriticalEvent::UserDisabled, 0, [1; 32], -1),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&other, revoked), Err(BindingMismatch));
            assert_eq!(
                g.check(live(&b, 1), token(&other, 1), 10, || proof(1)),
                Err(BindingMismatch)
            );
            assert_eq!(g.check(live(&b, 1), token(&b, 1), 1, || proof(1)), Ok(()));
            assert_eq!(g.observe(&b, revoked), Err(Revoked));
            assert_eq!(g.observe(&other, ACTIVE), Err(BindingMismatch));
            assert_eq!(
                g.check(live(&b, 1), token(&other, 1), -1, || unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&b, ACTIVE), Err(Revoked));
        }
    }

    #[test]
    fn terminal_priority_preempts_all_other_checks_and_never_downgrades() {
        let b = binding();
        let revoked = Status {
            revoked: true,
            ..ACTIVE
        };
        let compromised = Status {
            compromised: true,
            ..revoked
        };
        let disabled = Status {
            user_disabled: true,
            ..compromised
        };
        for (status, reason) in [
            (revoked, Revoked),
            (compromised, Compromised),
            (disabled, UserDisabled),
        ] {
            let mut g = guard();
            let bad = Live {
                status,
                policy: None,
                ..live(&b, 0)
            };
            assert_eq!(
                g.check(bad, token(&b, 0), -1, || unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&b, revoked), Err(reason));
            assert_eq!(
                g.check(live(&b, 1), token(&b, 1), 1, || proof(1)),
                Err(reason)
            );
            assert_eq!(g.last_now, 0);
        }

        let mut g = guard();
        assert_eq!(g.observe(&b, revoked), Err(Revoked));
        assert_eq!(g.observe(&b, compromised), Err(Compromised));
        let bad = Live {
            policy: None,
            ..live(&b, 0)
        };
        assert_eq!(
            g.apply_event(bad, CriticalEvent::UserDisabled, -1, [0; 32], i64::MAX),
            Err(UserDisabled)
        );
        assert_eq!(g.observe(&b, ACTIVE), Err(UserDisabled));
    }

    #[test]
    fn requires_sealed_direct_owner_and_matching_issuance() {
        let b = binding();
        let mut g = guard();
        for bad in [
            Proof {
                tenant_id: None,
                ..proof(1)
            },
            Proof {
                tenant_id: Some(2),
                ..proof(1)
            },
            Proof {
                user_id: ActorId::new(9).unwrap(),
                ..proof(1)
            },
            Proof {
                generation: Generation(0),
                ..proof(1)
            },
            Proof {
                generation: Generation(5),
                ..proof(1)
            },
            Proof {
                direct: false,
                ..proof(1)
            },
        ] {
            assert_eq!(
                g.check(live(&b, 2), token(&b, 1), 10, || bad),
                Err(Forbidden)
            );
        }
        for bad in [
            Proof {
                jti: "",
                ..proof(1)
            },
            Proof {
                jti: "other",
                ..proof(1)
            },
            Proof {
                jti: "bad\u{000c}",
                ..proof(1)
            },
            Proof {
                expires_at: None,
                ..proof(1)
            },
            Proof {
                expires_at: Some(1),
                ..proof(1)
            },
            Proof {
                expires_at: Some(i64::MAX),
                ..proof(1)
            },
            proof(-1),
            proof(11),
        ] {
            assert_eq!(
                g.check(live(&b, 2), token(&b, 1), 10, || bad),
                Err(InvalidToken)
            );
        }
        let zero = TokenRecord {
            jti_sha256: [0; 32],
            ..token(&b, 1)
        };
        assert_eq!(
            g.check(live(&b, 2), zero, 10, || proof(1)),
            Err(InvalidDigest)
        );
        assert_eq!(
            g.check(live(&b, 1), token(&b, 0), 10, || proof(1)),
            Err(InvalidToken)
        );
        assert_eq!(g.check(live(&b, 1), token(&b, 1), 1, || proof(1)), Ok(()));
    }

    #[test]
    fn every_critical_event_fences_by_both_epoch_and_time() {
        let b = binding();
        for kind in [PasswordReset, MfaReset, RiskElevated, LocationChanged] {
            let mut g = guard();
            assert_eq!(g.check(live(&b, 1), token(&b, 1), 99, || proof(99)), Ok(()));
            assert_eq!(g.apply_event(live(&b, 2), kind, 100, [1; 32], 100), Ok(()));
            for (epoch, at) in [(1, 101), (3, 101), (2, 99), (2, 100)] {
                assert_eq!(
                    g.check(live(&b, 2), token(&b, epoch), 101, || proof(at)),
                    Err(StaleToken)
                );
            }
            assert_eq!(
                g.check(live(&b, 2), token(&b, 2), 101, || proof(101)),
                Ok(())
            );
            assert_eq!(g.apply_event(live(&b, 3), kind, 101, [2; 32], 101), Ok(()));
            assert_eq!(
                g.check(live(&b, 3), token(&b, 3), 102, || proof(101)),
                Err(StaleToken)
            );
        }
    }

    #[test]
    fn snapshot_ahead_of_delivery_and_rollback_both_fail_closed() {
        let b = binding();
        let mut g = guard();
        assert_eq!(
            g.check(live(&b, 3), token(&b, 1), 90, || proof(1)),
            Err(MissingEvent)
        );
        assert_eq!(
            g.check(live(&b, 1), token(&b, 1), 90, || proof(1)),
            Err(InvalidEpoch)
        );
        assert_eq!(
            g.apply_event(live(&b, 2), MfaReset, 91, [1; 32], 91),
            Err(InvalidEpoch)
        );
        assert_eq!(
            g.apply_event(live(&b, 3), MfaReset, 90, [1; 32], 90),
            Ok(())
        );
        for epoch in [0, 1, 3] {
            assert_eq!(
                g.apply_event(live(&b, epoch), RiskElevated, 92, [2; 32], 92),
                Err(InvalidEpoch)
            );
        }
        assert_eq!(
            g.apply_event(live(&b, 4), RiskElevated, 89, [2; 32], 91),
            Err(StaleEvent)
        );
        assert_eq!(
            g.apply_event(live(&b, 4), RiskElevated, 90, [2; 32], 91),
            Ok(())
        );
        assert_eq!(g.check(live(&b, 4), token(&b, 4), 91, || proof(91)), Ok(()));
        assert_eq!(
            g.check(live(&b, 4), token(&b, 4), 200, || proof(91)),
            Err(InvalidToken)
        );
        assert_eq!(
            g.check(live(&b, 4), token(&b, 4), 199, || proof(91)),
            Err(InvalidClock)
        );
    }

    #[test]
    fn skew_is_inclusive_and_future_events_fence_immediately() {
        let b = binding();
        let mut g = guard();
        for (at, reason) in [
            (-1, StaleEvent),
            (89, StaleEvent),
            (111, FutureEvent),
            (i64::MAX, FutureEvent),
        ] {
            assert_eq!(
                g.apply_event(live(&b, 2), PasswordReset, at, [1; 32], 100),
                Err(reason)
            );
        }
        assert_eq!(
            g.apply_event(live(&b, 2), PasswordReset, 90, [0; 32], 100),
            Err(InvalidDigest)
        );
        assert_eq!(
            g.apply_event(live(&b, 2), PasswordReset, 90, [1; 32], 100),
            Ok(())
        );
        assert_eq!(
            g.apply_event(live(&b, 3), MfaReset, 110, [2; 32], 100),
            Ok(())
        );
        assert_eq!(
            g.check(live(&b, 3), token(&b, 3), 100, || proof(100)),
            Err(StaleToken)
        );
        assert_eq!(
            g.check(live(&b, 3), token(&b, 3), 111, || proof(111)),
            Ok(())
        );
    }

    #[test]
    fn bad_policy_or_clock_cannot_advance_any_floor() {
        let b = binding();
        let mut g = guard();
        for skew in [-1, MAX_CLOCK_SKEW_SECS + 1, i64::MAX] {
            let p = Policy {
                max_clock_skew_secs: skew,
                ..POLICY
            };
            assert!(matches!(
                ContinuousAccessEvalGuard::new(binding(), 1, p),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 9,
                ..POLICY
            }),
            Some(Policy {
                max_clock_skew_secs: -1,
                ..POLICY
            }),
            Some(Policy {
                max_clock_skew_secs: 11,
                ..POLICY
            }),
        ] {
            let bad = Live {
                policy,
                ..live(&b, 2)
            };
            assert_eq!(
                g.apply_event(bad, MfaReset, 120, [1; 32], 120),
                Err(InvalidPolicy)
            );
            assert_eq!(
                g.check(bad, token(&b, 1), 120, || proof(0)),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.apply_event(live(&b, 2), MfaReset, 0, [1; 32], now),
                Err(InvalidClock)
            );
            assert_eq!(
                g.check(live(&b, 2), token(&b, 1), now, || proof(0)),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.check(live(&b, 1), token(&b, 1), 0, || proof(0)), Ok(()));
        let exact = Live {
            policy: Some(Policy {
                max_clock_skew_secs: 0,
                ..POLICY
            }),
            ..live(&b, 2)
        };
        assert_eq!(
            g.apply_event(exact, MfaReset, 0, [1; 32], 1),
            Err(StaleEvent)
        );
        assert_eq!(g.apply_event(exact, MfaReset, 1, [1; 32], 1), Ok(()));
        assert_eq!(
            g.apply_event(live(&b, 3), MfaReset, 0, [2; 32], 0),
            Err(InvalidClock)
        );
    }

    #[test]
    fn replay_survives_unavailable_policy_and_invalid_clocks() {
        let b = binding();
        for now in [-1, 0, 1, i64::MAX] {
            let mut g = guard();
            let event = live(&b, 2);
            assert_eq!(g.apply_event(event, PasswordReset, 1, [1; 32], 1), Ok(()));
            let bad = Live {
                policy: None,
                ..event
            };
            assert_eq!(
                g.apply_event(bad, PasswordReset, 1, [1; 32], now),
                Err(Replay)
            );
            assert_eq!(g.observe(&b, ACTIVE), Err(Replay));
            assert_eq!(g.last_now, 1);
        }
    }

    #[test]
    fn replay_is_terminal_only_for_the_matching_session() {
        let b = binding();
        let mut g = guard();
        assert_eq!(g.apply_event(live(&b, 2), MfaReset, 1, [1; 32], 1), Ok(()));
        assert_eq!(g.apply_event(live(&b, 3), MfaReset, 2, [2; 32], 2), Ok(()));
        assert_eq!(
            g.apply_event(live(&b, 4), RiskElevated, 11, [1; 32], 11),
            Err(Replay)
        );
        assert_eq!(
            g.check(live(&b, 3), token(&b, 3), -1, || unreachable!()),
            Err(Replay)
        );
        let other = || Binding::new(1, b.user_id, [9; 16], Generation(4)).unwrap();
        let mut second = ContinuousAccessEvalGuard::new(other(), 1, POLICY).unwrap();
        assert_eq!(
            second.apply_event(live(&other(), 2), MfaReset, 1, [1; 32], 1),
            Ok(())
        );
        assert_eq!(
            second.check(live(&other(), 2), token(&other(), 2), 2, || proof(2)),
            Ok(())
        );
    }

    #[test]
    fn capacity_never_evicts_live_receipts_or_admits_an_old_epoch() {
        let b = binding();
        let mut g = guard();
        for i in 1..=MAX_EVENTS_PER_SESSION {
            let next = live(&b, i as u64 + 1);
            assert_eq!(g.apply_event(next, MfaReset, 1, [i as u8; 32], 1), Ok(()));
        }
        let epoch = g.epoch;
        let next = live(&b, epoch + 1);
        assert_eq!(
            g.apply_event(next, MfaReset, 11, [99; 32], 11),
            Err(Capacity)
        );
        assert_eq!(
            g.check(live(&b, epoch), token(&b, epoch), 11, || proof(2)),
            Err(InvalidEpoch)
        );
        assert_eq!(
            g.check(next, token(&b, epoch), 11, || proof(2)),
            Err(MissingEvent)
        );
        assert_eq!(
            g.apply_event(live(&b, epoch + 2), RiskElevated, 10, [100; 32], 12),
            Err(StaleEvent)
        );
        assert_eq!(g.apply_event(next, MfaReset, 11, [99; 32], 12), Ok(()));
        assert_eq!(g.receipts.len(), 1);
        assert_eq!(
            g.check(next, token(&b, epoch + 1), 12, || proof(11)),
            Err(StaleToken)
        );
        assert_eq!(
            g.check(next, token(&b, epoch + 1), 12, || proof(12)),
            Ok(())
        );
    }
}
