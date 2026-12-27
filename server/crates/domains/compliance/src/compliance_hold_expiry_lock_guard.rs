//! In-memory preflight for one server-owned hold generation. Serialize across
//! writers, including denials. Under the hold lock recheck the exact pre-image,
//! grants and approvals, then commit the change, operation consumption and
//! audit together. Preserve the strongest floor, fences, clock and replay
//! history durably across restarts. This guard never releases a hold.
//!
//! Only the requested deadline comes from the caller. Supply trusted UTC Unix
//! seconds and authenticated server evidence. Only fieldless outcomes are
//! suitable for diagnostics. No case, custodian or justification text enters.
#![forbid(unsafe_code)]

pub use crate::litigation_hold_release_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, OperationId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const WINDOW_SECONDS: i64 = 300;
const MAX_OPERATIONS: usize = 4096;
const WRITE: &str = "compliance.write";

// Exact Security column of admin-identity's private roles::PERM_CLASSES.
// The catalog test covers shared reads as well as exclusive grants.
const PERM_CLASSES: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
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

/// Declaration order makes indefinite protection stronger than every deadline.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum HoldUntil {
    Finite(i64),
    Indefinite,
}

/// Allowed replacement kinds, independent of the existing hold.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Allowed {
    FiniteOnly,
    IndefiniteOnly,
    Both,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Minimum remaining protection at write time, even with quorum.
    pub min_retention_secs: i64,
    /// Current committed expiry in live evidence, highest known expiry in the floor.
    pub hold_until: HoldUntil,
    pub allowed: Allowed,
}

impl Policy {
    fn minimum(self, now: i64) -> Result<i64, Denial> {
        if self.min_retention_secs <= 0
            || matches!(self.hold_until, HoldUntil::Finite(end) if end <= now || end > MAX_UNIX_SECONDS)
        {
            return Err(Denial::InvalidPolicy);
        }
        now.checked_add(self.min_retention_secs)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidPolicy)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let allowed = match (self.allowed, live.allowed) {
            (Allowed::Both, kind) | (kind, Allowed::Both) => kind,
            (a, b) if a == b => a,
            _ => return Err(Denial::InvalidPolicy),
        };
        Ok(Self {
            min_retention_secs: self.min_retention_secs.max(live.min_retention_secs),
            hold_until: self.hold_until.max(live.hold_until),
            allowed,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

/// Forward positive fences on partial reads. Missing evidence never clears
/// a fence. Legal hold denotes an independent preservation order.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy>,
    /// Server-issued, unique and inseparable from its original issue time.
    pub operation: OperationId,
    pub issued_at: i64,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub hold_until: HoldUntil,
}

/// Resolve each affirmative vote from its own authenticated session and
/// independently stored approval record. A caller-supplied hash proves nothing.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    /// SHA-256 of `b"setjoin/compliance/hold-expiry/v1\0"`, tenant, hold,
    /// generation, 16 operation bytes, issue time, current policy, effective
    /// floor, proposed deadline, writer session and reviewer session. Integers
    /// are 64-bit big-endian. Each policy encodes minimum seconds, deadline
    /// (zero means indefinite) and one allowed-kinds byte (finite 1, indefinite
    /// 2, both 3). Each session encodes actor ID then session generation.
    pub pin: Digest,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Extended,
    ApprovedReduction,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    IncompleteEvidence,
    InvalidPolicy,
    InvalidClock,
    InvalidOperation,
    InvalidExpiry,
    QuorumRequired,
    InvalidApproval,
    Replay,
    Capacity,
}

type Session = (ActorId, Generation);
type Vote = (Session, Digest);

#[derive(Clone, Copy)]
struct Access<'a> {
    user: Session,
    admin: Session,
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<Session, Denial> {
        // Unconfined reach on another assignment cannot widen an OU grant.
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !PERM_CLASSES.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user)
    }
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<Session, Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: admin.global_any(PERM_CLASSES),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

pub struct ComplianceHoldExpiryLockGuard {
    binding: Binding,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    consumed: HashMap<[u8; 16], i64>,
}

impl ComplianceHoldExpiryLockGuard {
    /// Seed from an independently verified active hold and its clock floor.
    pub fn new(binding: Binding, initial: Policy, last_now: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.hold_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&last_now) {
            return Err(Denial::InvalidClock);
        }
        initial.minimum(last_now)?;
        Ok(Self {
            binding,
            held_floor: initial,
            last_now,
            terminal: None,
            consumed: HashMap::new(),
        })
    }

    /// Clockless. Only stronger evidence for this hold can replace a fence.
    /// A clear result grants no authority to write.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// A reduction requires two distinct compliance reviewers independent
    /// of the writer. Revalidate every supplied principal before reading policy.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request,
        approvals: Option<[Approval<'_>; 2]>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, request, now, |tenant| {
            let writer = authorize(tenant, user, admin)?;
            let vote = |a: Approval<'_>| -> Result<Vote, Denial> {
                Ok((authorize(tenant, a.user, a.admin)?, a.pin))
            };
            let votes = match approvals {
                Some([a, b]) => Some([vote(a)?, vote(b)?]),
                None => None,
            };
            Ok((writer, votes))
        })
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(Session, Option<[Vote; 2]>), Denial>,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let (writer, votes) = authorize(self.binding.tenant_id)?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::IncompleteEvidence);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let current = live.policy.ok_or(Denial::InvalidPolicy)?;
        current.minimum(now)?;
        let floor = self.held_floor.intersect(current)?;
        let minimum = floor.minimum(now)?;

        let expires = live
            .issued_at
            .checked_add(WINDOW_SECONDS)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidOperation)?;
        if live.operation.0 == [0; 16]
            || live.issued_at < 0
            || !(live.issued_at..expires).contains(&now)
        {
            return Err(Denial::InvalidOperation);
        }
        // Keep verified tightenings even if this particular change is denied.
        // Advance the clock before reclaiming keys so rollback cannot revive them.
        self.held_floor = floor;
        self.last_now = now;
        self.consumed.retain(|_, end| *end > now);
        if self.consumed.contains_key(&live.operation.0) {
            return Err(Denial::Replay);
        }

        let next = request.hold_until;
        let allowed = match next {
            HoldUntil::Finite(end) => {
                floor.allowed != Allowed::IndefiniteOnly
                    && (minimum..=MAX_UNIX_SECONDS).contains(&end)
            }
            HoldUntil::Indefinite => floor.allowed != Allowed::FiniteOnly,
        };
        if !allowed || next == current.hold_until {
            return Err(Denial::InvalidExpiry);
        }
        let decision = if next < floor.hold_until {
            let votes = votes.ok_or(Denial::QuorumRequired)?;
            let [(first, _), (second, _)] = votes;
            if first.0 == second.0 || first.0 == writer.0 || second.0 == writer.0 {
                return Err(Denial::InvalidApproval);
            }
            for (reviewer, pin) in votes {
                let supplied = CtOutput::<Sha256>::new(pin.0.into());
                let expected = approval_pin(live, current, floor, next, writer, reviewer);
                if supplied == CtOutput::new([0; 32].into()) || supplied != expected {
                    return Err(Denial::InvalidApproval);
                }
            }
            Decision::ApprovedReduction
        } else {
            if votes.is_some() {
                return Err(Denial::InvalidApproval);
            }
            Decision::Extended
        };

        if self.consumed.len() >= MAX_OPERATIONS {
            return Err(Denial::Capacity);
        }
        self.consumed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.consumed.insert(live.operation.0, expires);
        // Quorum grants one exception. It never lowers the high-water mark.
        self.held_floor.hold_until = floor.hold_until.max(next);
        Ok(decision)
    }
}

// SHA-256 over fixed-width big-endian fields. Zero is reserved for indefinite
// protection because finite deadlines must be strictly in the future.
fn approval_pin(
    live: &Live,
    current: Policy,
    floor: Policy,
    next: HoldUntil,
    writer: Session,
    reviewer: Session,
) -> CtOutput<Sha256> {
    let deadline = |expiry| match expiry {
        HoldUntil::Finite(end) => end,
        HoldUntil::Indefinite => 0,
    };
    let mut hash = Sha256::new()
        .chain_update(b"setjoin/compliance/hold-expiry/v1\0")
        .chain_update(live.binding.tenant_id.to_be_bytes())
        .chain_update(live.binding.hold_id.to_be_bytes())
        .chain_update(live.binding.generation.0.to_be_bytes())
        .chain_update(live.operation.0)
        .chain_update(live.issued_at.to_be_bytes());
    for policy in [current, floor] {
        hash.update(policy.min_retention_secs.to_be_bytes());
        hash.update(deadline(policy.hold_until).to_be_bytes());
        hash.update([match policy.allowed {
            Allowed::FiniteOnly => 1,
            Allowed::IndefiniteOnly => 2,
            Allowed::Both => 3,
        }]);
    }
    hash.update(deadline(next).to_be_bytes());
    for (actor, generation) in [writer, reviewer] {
        hash.update(actor.get().to_be_bytes());
        hash.update(generation.0.to_be_bytes());
    }
    CtOutput::new(hash.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::*;
    use Denial::*;
    use HoldUntil::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        hold_id: 11,
        generation: Generation(13),
    };
    const INITIAL: Policy = Policy {
        min_retention_secs: 10,
        hold_until: Finite(1000),
        allowed: Allowed::Both,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        legal_hold: Some(false),
        immutable: Some(false),
        locked: Some(false),
        state: Some(State::Active),
        policy: Some(INITIAL),
        operation: OperationId([1; 16]),
        issued_at: 0,
    };
    const EXTEND: Request = Request {
        binding: BINDING,
        hold_until: Finite(1100),
    };

    fn guard() -> ComplianceHoldExpiryLockGuard {
        ComplianceHoldExpiryLockGuard::new(BINDING, INITIAL, 0).unwrap()
    }

    fn session(id: i64) -> Session {
        (ActorId::new(id).unwrap(), Generation(3))
    }

    fn run(
        g: &mut ComplianceHoldExpiryLockGuard,
        live: Live,
        next: HoldUntil,
        now: i64,
        votes: Option<[Vote; 2]>,
    ) -> Result<Decision, Denial> {
        let request = Request {
            hold_until: next,
            ..EXTEND
        };
        g.check(&live, request, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok((session(1), votes))
        })
    }

    fn approvals(live: Live, floor: Policy, next: HoldUntil) -> [Vote; 2] {
        [session(2), session(3)].map(|reviewer| {
            let pin = approval_pin(
                &live,
                live.policy.unwrap(),
                floor,
                next,
                session(1),
                reviewer,
            );
            (reviewer, Digest(pin.into_bytes().into()))
        })
    }

    #[test]
    fn binding_precedes_observation_and_every_latch() {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                hold_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                ComplianceHoldExpiryLockGuard::new(invalid, INITIAL, 0),
                Err(BindingMismatch)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                hold_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(14),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let blocked = Live {
                legal_hold: Some(true),
                ..LIVE
            };
            let request = Request { binding, ..EXTEND };
            assert_eq!(
                g.observe(&Live { binding, ..blocked }),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.check(&blocked, request, 0, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&LIVE), Ok(()));
            assert_eq!(g.observe(&blocked), Err(LegalHold));
            assert_eq!(
                g.check(&LIVE, request, 0, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&Live { binding, ..LIVE }), Err(BindingMismatch));
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_strengthens_even_on_partial_reads() {
        let mut g = guard();
        let partial = Live {
            policy: None,
            state: None,
            ..LIVE
        };
        for (live, reason) in [
            (
                Live {
                    state: Some(State::Disabled),
                    ..partial
                },
                Disabled,
            ),
            (
                Live {
                    state: Some(State::Revoked),
                    ..partial
                },
                Revoked,
            ),
            (
                Live {
                    state: Some(State::Compromised),
                    ..partial
                },
                Compromised,
            ),
            (
                Live {
                    locked: Some(true),
                    ..partial
                },
                Locked,
            ),
            (
                Live {
                    immutable: Some(true),
                    ..partial
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: Some(true),
                    immutable: Some(true),
                    ..partial
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(&live, EXTEND, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(
                g.observe(&Live {
                    state: Some(State::Disabled),
                    ..LIVE
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorize_before_transient_state_policy_clock_and_replay() {
        let mut g = guard();
        let quarantined = Live {
            state: Some(State::Quarantined),
            ..LIVE
        };
        for live in [
            quarantined,
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                state: None,
                ..LIVE
            },
            Live {
                immutable: None,
                ..LIVE
            },
            LIVE,
        ] {
            assert_eq!(
                g.check(&live, EXTEND, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(
            run(&mut g, quarantined, Indefinite, 1, None),
            Err(Quarantined)
        );
        assert_eq!(
            run(
                &mut g,
                Live {
                    locked: None,
                    ..LIVE
                },
                Indefinite,
                1,
                None
            ),
            Err(IncompleteEvidence)
        );
        assert_eq!(run(&mut g, LIVE, Indefinite, 0, None), Ok(Extended));
        assert_eq!(
            g.check(&LIVE, EXTEND, 0, |_| Err(Forbidden)),
            Err(Forbidden)
        );
    }

    #[test]
    fn invalid_policy_and_extreme_clocks_never_change_history() {
        let mut g = guard();
        let tighter = Policy {
            min_retention_secs: 50,
            hold_until: Indefinite,
            ..INITIAL
        };
        for now in [-1, i64::MAX] {
            assert!(matches!(
                ComplianceHoldExpiryLockGuard::new(BINDING, INITIAL, now),
                Err(InvalidClock)
            ));
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        policy: Some(tighter),
                        ..LIVE
                    },
                    Indefinite,
                    now,
                    None
                ),
                Err(InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                min_retention_secs: 0,
                ..tighter
            }),
            Some(Policy {
                min_retention_secs: i64::MAX,
                ..tighter
            }),
            Some(Policy {
                min_retention_secs: MAX_UNIX_SECONDS,
                ..tighter
            }),
            Some(Policy {
                hold_until: Finite(i64::MAX),
                ..tighter
            }),
            Some(Policy {
                hold_until: Finite(1),
                ..tighter
            }),
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..LIVE }, Finite(2000), 1, None),
                Err(InvalidPolicy)
            );
        }
        for issued_at in [-1, 2, i64::MAX] {
            let live = Live {
                issued_at,
                policy: Some(tighter),
                ..LIVE
            };
            assert_eq!(
                run(&mut g, live, Finite(2000), 1, None),
                Err(InvalidOperation)
            );
        }
        assert!(g.held_floor == INITIAL && g.last_now == 0 && g.consumed.is_empty());
        assert_eq!(
            run(&mut g, LIVE, Finite(i64::MAX), 0, None),
            Err(InvalidExpiry)
        );
        assert_eq!(run(&mut g, LIVE, Finite(1100), 0, None), Ok(Extended));
    }

    #[test]
    fn stale_looser_policy_cannot_undo_any_tightening_even_after_denial() {
        let mut g = guard();
        let tight = Policy {
            min_retention_secs: 1200,
            hold_until: Finite(1500),
            allowed: Allowed::FiniteOnly,
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        assert_eq!(
            run(&mut g, live, Finite(1300), 1, None),
            Err(QuorumRequired)
        );
        assert_eq!(run(&mut g, LIVE, Finite(1200), 1, None), Err(InvalidExpiry));
        assert_eq!(run(&mut g, LIVE, Indefinite, 1, None), Err(InvalidExpiry));
        assert_eq!(
            run(&mut g, LIVE, Finite(1499), 1, None),
            Err(QuorumRequired)
        );
        assert!(g.held_floor == tight);
        assert_eq!(run(&mut g, LIVE, Finite(1600), 1, None), Ok(Extended));
        let other = Live {
            operation: OperationId([2; 16]),
            ..LIVE
        };
        assert_eq!(
            run(&mut g, other, Finite(1550), 1, None),
            Err(QuorumRequired)
        );
        assert!(
            g.held_floor
                == Policy {
                    hold_until: Finite(1600),
                    ..tight
                }
        );
    }

    #[test]
    fn disjoint_valid_policy_cannot_raise_floors_advance_time_or_prune_keys() {
        let mut g = guard();
        let policy = Policy {
            allowed: Allowed::FiniteOnly,
            ..INITIAL
        };
        let live = Live {
            policy: Some(policy),
            ..LIVE
        };
        assert_eq!(run(&mut g, live, Finite(1100), 1, None), Ok(Extended));
        let prior = g.held_floor;
        let disjoint = Policy {
            min_retention_secs: 500,
            hold_until: Indefinite,
            allowed: Allowed::IndefiniteOnly,
        };
        let conflicting = Live {
            policy: Some(disjoint),
            issued_at: WINDOW_SECONDS,
            ..LIVE
        };
        assert_eq!(
            run(&mut g, conflicting, Indefinite, WINDOW_SECONDS, None),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == prior);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.consumed.get(&LIVE.operation.0), Some(&WINDOW_SECONDS));
        assert_eq!(run(&mut g, live, Finite(1200), 2, None), Err(Replay));
    }

    #[test]
    fn reductions_require_two_independent_nonzero_exact_votes_and_preserve_the_floor() {
        for hold_until in [Finite(1000), Indefinite] {
            let mut g = guard();
            let policy = Policy {
                hold_until,
                ..INITIAL
            };
            let live = Live {
                policy: Some(policy),
                ..LIVE
            };
            let next = Finite(11);
            let [a, b] = approvals(live, policy, next);
            assert_eq!(run(&mut g, live, next, 1, None), Err(QuorumRequired));
            let below = approvals(live, policy, Finite(10));
            assert_eq!(
                run(&mut g, live, Finite(10), 1, Some(below)),
                Err(InvalidExpiry)
            );
            for votes in [
                [a, a],
                [a, (session(1), b.1)],
                [a, ((session(2).0, Generation(4)), b.1)],
                [a, ((session(3).0, Generation(4)), b.1)],
                [(a.0, Digest([0; 32])), b],
                [a, (b.0, a.1)],
                approvals(live, policy, Finite(12)),
                approvals(
                    Live {
                        issued_at: 1,
                        ..live
                    },
                    policy,
                    next,
                ),
                approvals(
                    Live {
                        operation: OperationId([2; 16]),
                        ..live
                    },
                    policy,
                    next,
                ),
                approvals(
                    live,
                    Policy {
                        min_retention_secs: 11,
                        ..policy
                    },
                    next,
                ),
            ] {
                assert_eq!(
                    run(&mut g, live, next, 1, Some(votes)),
                    Err(InvalidApproval)
                );
            }
            assert_eq!(
                run(&mut g, live, next, 1, Some([a, b])),
                Ok(ApprovedReduction)
            );
            assert_eq!(run(&mut g, live, next, 1, Some([a, b])), Err(Replay));
            assert!(g.held_floor == policy);
            let stale = Live {
                operation: OperationId([2; 16]),
                policy: Some(Policy {
                    hold_until: next,
                    ..policy
                }),
                ..LIVE
            };
            assert_eq!(
                run(&mut g, stale, Finite(900), 1, None),
                Err(QuorumRequired)
            );
        }
    }

    #[test]
    fn votes_cannot_move_between_bindings_writers_or_preimages() {
        let mut g = guard();
        let next = Finite(500);
        let votes = approvals(LIVE, INITIAL, next);
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                hold_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(14),
                ..BINDING
            },
        ] {
            let foreign = approvals(Live { binding, ..LIVE }, INITIAL, next);
            assert_eq!(
                run(&mut g, LIVE, next, 1, Some(foreign)),
                Err(InvalidApproval)
            );
        }
        let request = Request {
            hold_until: next,
            ..EXTEND
        };
        for writer in [session(4), (session(1).0, Generation(4))] {
            assert_eq!(
                g.check(&LIVE, request, 1, |_| Ok((writer, Some(votes)))),
                Err(InvalidApproval)
            );
        }
        let stale = Policy {
            hold_until: Finite(999),
            ..INITIAL
        };
        let live = Live {
            policy: Some(stale),
            ..LIVE
        };
        assert_eq!(
            run(&mut g, live, next, 1, Some(votes)),
            Err(InvalidApproval)
        );
        assert!(g.consumed.is_empty());
    }

    #[test]
    fn strict_extensions_and_replay_are_per_operation_with_exclusive_expiry() {
        let mut g = guard();
        assert_eq!(
            run(&mut g, LIVE, INITIAL.hold_until, 0, None),
            Err(InvalidExpiry)
        );
        assert_eq!(run(&mut g, LIVE, Finite(1001), 0, None), Ok(Extended));
        assert_eq!(run(&mut g, LIVE, Indefinite, 0, None), Err(Replay));
        let other = Live {
            operation: OperationId([2; 16]),
            issued_at: 1,
            ..LIVE
        };
        assert_eq!(run(&mut g, other, Indefinite, 1, None), Ok(Extended));
        assert_eq!(
            run(&mut g, LIVE, Indefinite, WINDOW_SECONDS, None),
            Err(InvalidOperation)
        );
        assert_eq!(
            run(&mut g, other, Indefinite, WINDOW_SECONDS, None),
            Err(Replay)
        );
        assert_eq!(g.consumed.len(), 1);
        assert_eq!(run(&mut g, LIVE, Indefinite, 1, None), Err(InvalidClock));
        assert!(g.held_floor.hold_until == Indefinite);
    }

    #[test]
    fn capacity_never_evicts_live_keys_or_pins_an_unadmitted_extension() {
        let mut g = guard();
        for n in 0..MAX_OPERATIONS {
            g.consumed.insert((n as u128).to_be_bytes(), WINDOW_SECONDS);
        }
        assert_eq!(run(&mut g, LIVE, Indefinite, 0, None), Err(Capacity));
        assert!(g.held_floor == INITIAL);
        assert_eq!(g.consumed.len(), MAX_OPERATIONS);
        let fresh = Live {
            issued_at: WINDOW_SECONDS,
            ..LIVE
        };
        assert_eq!(
            run(&mut g, fresh, Indefinite, WINDOW_SECONDS, None),
            Ok(Extended)
        );
        assert_eq!(g.consumed.len(), 1);
    }

    #[test]
    fn permission_subset_matches_exact_security_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|name| name == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, PERM_CLASSES.iter().copied().collect());
    }

    #[test]
    fn only_direct_single_role_tenant_scoped_security_writers_qualify() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let all = PERM_CLASSES.iter().copied().map(str::to_owned).collect();
        let access = Access {
            user: session(1),
            admin: session(1),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &all,
        };
        assert!(access.require_direct_user(7).is_ok());
        let zero = (session(1).0, Generation(0));
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        for bad in [
            Access {
                direct: false,
                ..access
            },
            Access {
                admin: session(2),
                ..access
            },
            Access {
                admin: (session(1).0, Generation(4)),
                ..access
            },
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                global: true,
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&mixed),
                ..access
            },
        ] {
            assert!(matches!(bad.require_direct_user(7), Err(Forbidden)));
        }
        let allowed = |keys: &[&str]| {
            let permissions = keys.iter().copied().map(str::to_owned).collect();
            Access {
                permissions: &permissions,
                ..access
            }
            .require_direct_user(7)
            .is_ok()
        };
        assert!(allowed(&[WRITE]));
        assert!(allowed(&[WRITE, "compliance.read"]));
        assert!(!allowed(&["compliance.read"]));
        for bad in ["users.impersonate", "audit.export", "compliance.write.more"] {
            assert!(!allowed(&[WRITE, bad]));
        }
        for suffix in [
            '\u{c}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(!allowed(&[WRITE, &format!("compliance.read{suffix}")]));
        }
    }
}
