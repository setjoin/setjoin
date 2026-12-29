//! In-memory admission for one case generation's ordered hold sync stream.
//! Serialize all writers under the case lock. Seed from the complete committed
//! inventory, authenticate the source independently and apply only the checked
//! snapshot. Persist progress, operation consumption and audit together. Keep
//! floors, clock and terminal evidence across denials and restarts. A release
//! needs separate authorization and a new generation. Never infer a release
//! from a missing row. Only fieldless outcomes are suitable for diagnostics.
#![forbid(unsafe_code)]

use crate::ediscovery_hold::HoldBinding;
use crate::hold_scope_resolver::MAX_HOLDS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, OperationId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_OPERATIONS: usize = 4096;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The catalog parity test detects changes.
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub case_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_sync_lag_secs: i64,
    pub min_hold_count: usize,
    pub allow_replica: bool,
    pub allow_worker: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        max_sync_lag_secs: 86_400,
        min_hold_count: 1,
        allow_replica: true,
        allow_worker: true,
    };

    fn validate(self) -> Result<Self, Denial> {
        if !(1..=Self::MAX.max_sync_lag_secs).contains(&self.max_sync_lag_secs)
            || !(1..=MAX_HOLDS).contains(&self.min_hold_count)
            || !(self.allow_replica || self.allow_worker)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_sync_lag_secs: self.max_sync_lag_secs.min(live.max_sync_lag_secs),
            min_hold_count: self.min_hold_count.max(live.min_hold_count),
            allow_replica: self.allow_replica && live.allow_replica,
            allow_worker: self.allow_worker && live.allow_worker,
        }
        .validate()
    }

    fn allows(self, target: Target) -> bool {
        match target {
            Target::Replica => self.allow_replica,
            Target::Worker => self.allow_worker,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Target {
    Replica,
    Worker,
}

/// Server-authenticated source checkpoint. The operation is unique and
/// inseparable from its binding, target, version, capture time and digest.
#[derive(Clone, Copy)]
pub struct Source {
    pub target: Target,
    pub operation: OperationId,
    pub version: u64,
    pub captured_at: i64,
    pub digest: Digest,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

/// Forward positive fences even on partial reads. Legal hold here means
/// an independent freeze on sync, distinct from the rows being preserved.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy>,
    pub source: Option<Source>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub version: u64,
    pub captured_at: i64,
    pub digest: Digest,
    /// Complete active set in strictly increasing hold ID order.
    pub holds: &'a [HoldBinding],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriftAlert {
    Version,
    Lag,
    DigestMismatch,
    BelowMinimum,
    ActiveHoldDrop,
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
    InvalidInventory,
    InvalidOperation,
    TargetDenied,
    Drift(DriftAlert),
    Replay,
    Capacity,
}

type Session = (ActorId, Generation);

#[derive(Clone, Copy)]
struct Access<'a> {
    user: Session,
    admin: Session,
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        // Reach and write permission must come from one tenant assignment.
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
        Ok(())
    }
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

fn pin(digest: Digest) -> CtOutput<Sha256> {
    CtOutput::new(digest.0.into())
}

/// SHA-256 over the domain tag followed by fixed-width 64-bit big-endian
/// fields. Zero search ID encodes whole-mailbox protection. Callers must
/// authenticate the resulting checkpoint independently of the sync request.
pub fn hold_set_digest(
    binding: Binding,
    version: u64,
    captured_at: i64,
    holds: &[HoldBinding],
) -> Result<Digest, Denial> {
    if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
        return Err(Denial::BindingMismatch);
    }
    if version == 0 {
        return Err(Denial::Drift(DriftAlert::Version));
    }
    if !(0..=MAX_UNIX_SECONDS).contains(&captured_at) {
        return Err(Denial::InvalidClock);
    }
    if !(1..=MAX_HOLDS).contains(&holds.len()) {
        return Err(Denial::InvalidInventory);
    }
    let count = u64::try_from(holds.len()).map_err(|_| Denial::InvalidInventory)?;
    let mut hash = Sha256::new();
    hash.update(b"setjoin/compliance/edisc-hold-sync/v1\0");
    hash.update(binding.tenant_id.to_be_bytes());
    hash.update(binding.case_id.to_be_bytes());
    hash.update(binding.generation.0.to_be_bytes());
    hash.update(version.to_be_bytes());
    hash.update(captured_at.to_be_bytes());
    hash.update(count.to_be_bytes());
    let mut previous = 0;
    for hold in holds {
        let scope = hold.scope;
        if hold.hold_id <= previous
            || scope.case_id != binding.case_id
            || scope.custodian_id <= 0
            || scope.mailbox_id <= 0
            || scope.search_id.is_some_and(|id| id <= 0)
            || !(0..=captured_at).contains(&hold.placed_at_unix_seconds)
        {
            return Err(Denial::InvalidInventory);
        }
        previous = hold.hold_id;
        hash.update(hold.hold_id.to_be_bytes());
        hash.update(scope.custodian_id.to_be_bytes());
        hash.update(scope.mailbox_id.to_be_bytes());
        hash.update(scope.search_id.unwrap_or(0).to_be_bytes());
        hash.update(hold.placed_at_unix_seconds.to_be_bytes());
    }
    Ok(Digest(hash.finalize().into()))
}

impl Request<'_> {
    fn verify(self, expected: Digest) -> Result<(), Denial> {
        let computed = hold_set_digest(self.binding, self.version, self.captured_at, self.holds)?;
        let expected = pin(expected);
        if (expected == pin(Digest([0; 32])))
            | (expected != pin(self.digest))
            | (expected != pin(computed))
        {
            return Err(Denial::Drift(DriftAlert::DigestMismatch));
        }
        Ok(())
    }
}

pub struct ComplianceEdiscHoldSyncGuard {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    version: u64,
    captured_at: i64,
    protected: Vec<HoldBinding>,
    consumed: HashMap<[u8; 16], i64>,
}

impl ComplianceEdiscHoldSyncGuard {
    /// Restore the last committed inventory under the case lock. It may
    /// predate a tightened floor. Only a compliant update can advance it.
    pub fn new(initial: Request<'_>, policy: Policy, last_now: i64) -> Result<Self, Denial> {
        initial.verify(initial.digest)?;
        policy.validate()?;
        if !(initial.captured_at..=MAX_UNIX_SECONDS).contains(&last_now) {
            return Err(Denial::InvalidClock);
        }
        let mut protected = Vec::new();
        protected
            .try_reserve(initial.holds.len())
            .map_err(|_| Denial::Capacity)?;
        protected.extend_from_slice(initial.holds);
        Ok(Self {
            binding: initial.binding,
            held_floor: policy,
            terminal: None,
            last_now,
            version: initial.version,
            captured_at: initial.captured_at,
            protected,
            consumed: HashMap::new(),
        })
    }

    /// Clockless and independent of authorization. Only stronger matching
    /// evidence can replace a terminal reason. A clear result grants no access.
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

    /// Supply fresh sealed principals and trusted UTC Unix seconds. Report
    /// Drift to the operator and leave the destination unchanged on denial.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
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
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        let source = live.source.ok_or(Denial::IncompleteEvidence)?;
        if !(0..=now).contains(&source.captured_at) || !(0..=now).contains(&request.captured_at) {
            return Err(Denial::InvalidClock);
        }
        let advances = source.version > self.version && request.version == source.version;
        if advances
            && (source.captured_at != request.captured_at || source.captured_at < self.captured_at)
        {
            return Err(Denial::InvalidClock);
        }
        let oldest = now
            .checked_sub(floor.max_sync_lag_secs)
            .ok_or(Denial::InvalidClock)?;

        // Preserve verified policy even on drift. An invalid policy or clock
        // must never advance time, discard replay keys or change the floor.
        self.held_floor = floor;
        self.last_now = now;
        // Apply a shortened lag window to existing operations as well.
        self.consumed.retain(|_, captured| *captured >= oldest);

        if !floor.allows(source.target) {
            return Err(Denial::TargetDenied);
        }
        if source.operation.0 == [0; 16] {
            return Err(Denial::InvalidOperation);
        }
        if self.consumed.contains_key(&source.operation.0) {
            return Err(Denial::Replay);
        }
        if !advances {
            return Err(Denial::Drift(DriftAlert::Version));
        }
        if source.captured_at < oldest {
            return Err(Denial::Drift(DriftAlert::Lag));
        }
        if request.holds.len() < self.protected.len() {
            return Err(Denial::Drift(DriftAlert::ActiveHoldDrop));
        }
        if request.holds.len() < floor.min_hold_count {
            return Err(Denial::Drift(DriftAlert::BelowMinimum));
        }
        request.verify(source.digest)?;
        // Both sets are canonical. A larger set can still silently replace
        // an existing hold or narrow its coverage. Compare every old row.
        let mut next = request.holds.iter();
        for old in &self.protected {
            if next.find(|h| h.hold_id >= old.hold_id) != Some(old) {
                return Err(Denial::Drift(DriftAlert::ActiveHoldDrop));
            }
        }

        if self.consumed.len() >= MAX_OPERATIONS {
            return Err(Denial::Capacity);
        }
        let growth = request
            .holds
            .len()
            .checked_sub(self.protected.len())
            .ok_or(Denial::Capacity)?;
        self.protected
            .try_reserve(growth)
            .map_err(|_| Denial::Capacity)?;
        self.consumed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.protected.clear();
        self.protected.extend_from_slice(request.holds);
        self.consumed.insert(source.operation.0, source.captured_at);
        self.version = source.version;
        self.captured_at = source.captured_at;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ediscovery_hold::HoldScope;
    use Denial::*;
    use DriftAlert::*;

    const CASE: Binding = Binding {
        tenant_id: 7,
        case_id: 11,
        generation: Generation(13),
    };
    const HOLD: HoldBinding = HoldBinding {
        hold_id: 5,
        scope: HoldScope {
            case_id: CASE.case_id,
            custodian_id: 17,
            mailbox_id: 19,
            search_id: None,
        },
        placed_at_unix_seconds: 0,
    };
    const ONE: &[HoldBinding] = &[HOLD];
    const TWO: &[HoldBinding] = &[HoldBinding { hold_id: 3, ..HOLD }, HOLD];
    const STRICT: Policy = Policy {
        max_sync_lag_secs: 5,
        min_hold_count: 2,
        allow_replica: false,
        allow_worker: true,
    };

    fn request(version: u64, captured_at: i64, holds: &[HoldBinding]) -> Request<'_> {
        Request {
            binding: CASE,
            version,
            captured_at,
            holds,
            digest: hold_set_digest(CASE, version, captured_at, holds).unwrap(),
        }
    }

    fn guard() -> ComplianceEdiscHoldSyncGuard {
        ComplianceEdiscHoldSyncGuard::new(request(1, 0, ONE), Policy::MAX, 0).unwrap()
    }

    fn live(req: Request<'_>, key: u8) -> Live {
        Live {
            binding: CASE,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: Some(State::Active),
            policy: Some(Policy::MAX),
            source: Some(Source {
                target: Target::Worker,
                operation: OperationId([key; 16]),
                version: req.version,
                captured_at: req.captured_at,
                digest: req.digest,
            }),
        }
    }

    fn granted(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, CASE.tenant_id);
        Ok(())
    }

    #[test]
    fn refuses_invalid_seed_and_foreign_bindings_before_any_latch() {
        let req = request(2, 10, ONE);
        let mut frozen = live(req, 1);
        frozen.legal_hold = Some(true);
        for binding in [
            Binding {
                tenant_id: 0,
                ..CASE
            },
            Binding {
                case_id: -1,
                ..CASE
            },
            Binding {
                generation: Generation(0),
                ..CASE
            },
        ] {
            assert!(matches!(
                ComplianceEdiscHoldSyncGuard::new(Request { binding, ..req }, Policy::MAX, 10),
                Err(BindingMismatch)
            ));
        }
        assert!(matches!(
            ComplianceEdiscHoldSyncGuard::new(
                Request {
                    digest: Digest([0; 32]),
                    ..req
                },
                Policy::MAX,
                10
            ),
            Err(Drift(DigestMismatch))
        ));
        for binding in [
            Binding {
                tenant_id: 8,
                ..CASE
            },
            Binding {
                case_id: 12,
                ..CASE
            },
            Binding {
                generation: Generation(14),
                ..CASE
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..req };
            let other = Live { binding, ..frozen };
            assert_eq!(
                g.check(&other, req, 10, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.check(&frozen, foreign, 10, |_| unreachable!()),
                Err(BindingMismatch)
            );
            let quarantine = Live {
                state: Some(State::Quarantined),
                ..live(req, 1)
            };
            assert_eq!(
                g.check(&quarantine, foreign, 10, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&quarantine), Ok(()));
            assert_eq!(g.observe(&frozen), Err(LegalHold));
            assert_eq!(g.observe(&other), Err(BindingMismatch));
            assert_eq!(
                g.check(&frozen, foreign, 10, |_| unreachable!()),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn clockless_partial_evidence_only_strengthens_a_matching_fence() {
        let mut g = guard();
        let req = request(2, 10, ONE);
        let clean = live(req, 1);
        let partial = Live {
            source: None,
            policy: None,
            state: None,
            ..clean
        };
        for (evidence, reason) in [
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
                g.check(&evidence, req, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&clean), Err(reason));
            assert_eq!(
                g.observe(&Live {
                    state: Some(State::Disabled),
                    ..partial
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_and_inventory() {
        let req = request(2, 10, ONE);
        let mut g = guard();
        let evidence = live(req, 1);
        let quarantine = Live {
            state: Some(State::Quarantined),
            ..evidence
        };
        for bad in [
            quarantine,
            Live {
                state: None,
                ..evidence
            },
            Live {
                policy: None,
                ..evidence
            },
            Live {
                source: None,
                ..evidence
            },
            Live {
                policy: Some(STRICT),
                ..evidence
            },
        ] {
            assert_eq!(
                g.check(&bad, Request { holds: &[], ..req }, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.check(&quarantine, req, 10, granted), Err(Quarantined));
        for partial in [
            Live {
                state: None,
                ..evidence
            },
            Live {
                legal_hold: None,
                ..evidence
            },
            Live {
                immutable: None,
                ..evidence
            },
            Live {
                locked: None,
                ..evidence
            },
            Live {
                source: None,
                ..evidence
            },
        ] {
            assert_eq!(g.check(&partial, req, 10, granted), Err(IncompleteEvidence));
        }
        assert_eq!(g.check(&evidence, req, 10, granted), Ok(()));
        assert_eq!(
            g.check(&evidence, req, 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
    }

    #[test]
    fn stale_policy_cannot_reopen_either_limit_or_target_after_drift() {
        let mut g = guard();
        let first = request(2, 10, ONE);
        let strict = Live {
            policy: Some(STRICT),
            ..live(first, 1)
        };
        assert_eq!(
            g.check(&strict, first, 10, granted),
            Err(Drift(BelowMinimum))
        );
        assert_eq!(
            g.check(&live(first, 1), first, 11, granted),
            Err(Drift(BelowMinimum))
        );
        let req = request(2, 10, TWO);
        let mut replica = live(req, 1);
        replica.source.as_mut().unwrap().target = Target::Replica;
        assert_eq!(g.check(&replica, req, 12, granted), Err(TargetDenied));
        assert_eq!(g.check(&live(req, 1), req, 16, granted), Err(Drift(Lag)));
        assert!(g.held_floor == STRICT);
        assert_eq!(g.version, 1);
        assert!(g.consumed.is_empty());
        let fresh = request(2, 11, TWO);
        assert_eq!(g.check(&live(fresh, 2), fresh, 16, granted), Ok(()));
    }

    #[test]
    fn disjoint_and_invalid_policy_or_time_cannot_mutate_floor_clock_or_replays() {
        let mut g = guard();
        let req = request(2, 10, TWO);
        let strict = Live {
            policy: Some(STRICT),
            ..live(req, 1)
        };
        assert_eq!(g.check(&strict, req, 10, granted), Ok(()));
        let disjoint = Policy {
            max_sync_lag_secs: 1,
            min_hold_count: 3,
            allow_replica: true,
            allow_worker: false,
        };
        assert!(disjoint.validate().is_ok());
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                max_sync_lag_secs: 0,
                ..STRICT
            }),
            Some(Policy {
                max_sync_lag_secs: i64::MAX,
                ..STRICT
            }),
            Some(Policy {
                min_hold_count: 0,
                ..STRICT
            }),
            Some(Policy {
                min_hold_count: MAX_HOLDS + 1,
                ..STRICT
            }),
            Some(Policy {
                allow_worker: false,
                ..STRICT
            }),
        ] {
            assert_eq!(
                g.check(&Live { policy, ..strict }, req, 100, granted),
                Err(InvalidPolicy)
            );
        }
        let tighter = Live {
            policy: Some(Policy {
                min_hold_count: 3,
                ..STRICT
            }),
            ..strict
        };
        for now in [-1, 9, i64::MAX] {
            assert_eq!(g.check(&tighter, req, now, granted), Err(InvalidClock));
        }
        let invalid_time = Request {
            captured_at: i64::MAX,
            ..req
        };
        let invalid_source = Live {
            policy: tighter.policy,
            ..live(invalid_time, 2)
        };
        assert_eq!(
            g.check(&invalid_source, req, 100, granted),
            Err(InvalidClock)
        );
        assert_eq!(
            g.check(&tighter, invalid_time, 100, granted),
            Err(InvalidClock)
        );
        assert_eq!(g.last_now, 10);
        assert!(g.held_floor == STRICT);
        assert_eq!(g.check(&strict, req, 11, granted), Err(Replay));
        let next = request(3, 11, TWO);
        assert_eq!(g.check(&live(next, 2), next, 11, granted), Ok(()));
    }

    #[test]
    fn invalid_capture_times_preserve_clock_policy_and_replay_history() {
        let mut g = guard();
        let first = request(2, 10, TWO);
        assert_eq!(g.check(&live(first, 1), first, 10, granted), Ok(()));
        for (source, proposed) in [(9, 9), (11, 12)] {
            let evidence = Live {
                policy: Some(STRICT),
                ..live(request(3, source, TWO), 2)
            };
            let next = request(3, proposed, TWO);
            assert_eq!(g.check(&evidence, next, 20, granted), Err(InvalidClock));
            assert_eq!(g.last_now, 10);
            assert!(g.held_floor == Policy::MAX);
            assert_eq!(g.consumed.get(&[1; 16]), Some(&10));
        }
        let next = request(3, 11, TWO);
        assert_eq!(g.check(&live(next, 2), next, 11, granted), Ok(()));
    }

    #[test]
    fn even_authentic_newer_sets_cannot_replace_narrow_or_drop_an_active_hold() {
        let mut g = guard();
        let changed = |scope| HoldBinding { scope, ..HOLD };
        for other in [
            HoldBinding { hold_id: 6, ..HOLD },
            HoldBinding {
                placed_at_unix_seconds: 1,
                ..HOLD
            },
            changed(HoldScope {
                mailbox_id: 20,
                ..HOLD.scope
            }),
            changed(HoldScope {
                custodian_id: 18,
                ..HOLD.scope
            }),
            changed(HoldScope {
                search_id: Some(1),
                ..HOLD.scope
            }),
        ] {
            let same_size = [other];
            let larger = [HoldBinding { hold_id: 2, ..HOLD }, other];
            for holds in [same_size.as_slice(), larger.as_slice()] {
                let req = request(2, 10, holds);
                assert_eq!(
                    g.check(&live(req, 1), req, 10, granted),
                    Err(Drift(ActiveHoldDrop))
                );
            }
        }
        let add = request(2, 10, TWO);
        assert_eq!(g.check(&live(add, 1), add, 10, granted), Ok(()));
        let drop = request(3, 11, ONE);
        assert_eq!(
            g.check(&live(drop, 2), drop, 11, granted),
            Err(Drift(ActiveHoldDrop))
        );
        assert_eq!(g.version, 2);
        assert!(g.protected == TWO);
    }

    #[test]
    fn source_and_proposal_must_match_recomputed_nonzero_case_bound_digest() {
        let mut g = guard();
        let req = request(2, 10, ONE);
        let evidence = live(req, 1);
        let known =
            Digest::from_hex("ca38a638808bdcbcceb8b202727695b26d595503f647c093a30aaaf35ecbeafa")
                .unwrap();
        assert!(req.digest == known);
        let foreign = Binding {
            tenant_id: 8,
            ..CASE
        };
        for digest in [
            Digest([0; 32]),
            hold_set_digest(foreign, 2, 10, ONE).unwrap(),
            request(3, 10, ONE).digest,
            request(2, 11, ONE).digest,
            request(2, 10, TWO).digest,
        ] {
            let bad = Request { digest, ..req };
            for (source, proposal) in [(bad, req), (req, bad), (bad, bad)] {
                assert_eq!(
                    g.check(&live(source, 1), proposal, 10, granted),
                    Err(Drift(DigestMismatch))
                );
            }
        }
        assert_eq!(
            g.check(&evidence, Request { holds: TWO, ..req }, 10, granted),
            Err(Drift(DigestMismatch))
        );
        assert_eq!(g.check(&evidence, req, 10, granted), Ok(()));
    }

    #[test]
    fn rejects_noncanonical_oversized_or_invalid_inventories() {
        let oversized = vec![HOLD; MAX_HOLDS + 1];
        for rows in [
            &[][..],
            &[HOLD, HOLD],
            &[HOLD, HoldBinding { hold_id: 4, ..HOLD }],
            &[HoldBinding { hold_id: 0, ..HOLD }],
            &[HoldBinding {
                placed_at_unix_seconds: 11,
                ..HOLD
            }],
            &[HoldBinding {
                placed_at_unix_seconds: -1,
                ..HOLD
            }],
            oversized.as_slice(),
        ] {
            assert!(matches!(
                hold_set_digest(CASE, 1, 10, rows),
                Err(InvalidInventory)
            ));
        }
        for scope in [
            HoldScope {
                case_id: 12,
                ..HOLD.scope
            },
            HoldScope {
                custodian_id: 0,
                ..HOLD.scope
            },
            HoldScope {
                mailbox_id: -1,
                ..HOLD.scope
            },
            HoldScope {
                search_id: Some(0),
                ..HOLD.scope
            },
        ] {
            assert!(matches!(
                hold_set_digest(CASE, 1, 10, &[HoldBinding { scope, ..HOLD }]),
                Err(InvalidInventory)
            ));
        }
    }

    #[test]
    fn version_must_advance_across_targets_and_capture_time_cannot_regress() {
        let mut g = guard();
        let first = request(3, 10, ONE);
        let mut replica = live(first, 1);
        replica.source.as_mut().unwrap().target = Target::Replica;
        assert_eq!(g.check(&replica, first, 10, granted), Ok(()));
        for version in [0, 1, 3] {
            let old = Request { version, ..first };
            assert_eq!(
                g.check(&live(old, 2), old, 11, granted),
                Err(Drift(Version))
            );
        }
        let fresh = request(4, 11, ONE);
        assert_eq!(
            g.check(&live(fresh, 2), first, 11, granted),
            Err(Drift(Version))
        );
        for captured_at in [9, 12, i64::MAX] {
            let bad = Request {
                captured_at,
                ..fresh
            };
            assert_eq!(g.check(&live(bad, 2), bad, 11, granted), Err(InvalidClock));
        }
        assert_eq!(g.check(&live(fresh, 2), fresh, 11, granted), Ok(()));
    }

    #[test]
    fn replay_keys_are_independent_and_reclaimed_only_after_inclusive_lag_limit() {
        let mut g = guard();
        let first = request(2, 0, TWO);
        let strict = Live {
            policy: Some(STRICT),
            ..live(first, 1)
        };
        assert_eq!(
            g.check(&live(first, 0), first, 0, granted),
            Err(InvalidOperation)
        );
        assert_eq!(g.check(&strict, first, 0, granted), Ok(()));
        let second = request(3, 5, TWO);
        assert_eq!(g.check(&live(second, 1), second, 5, granted), Err(Replay));
        assert_eq!(g.check(&live(second, 2), second, 5, granted), Ok(()));
        assert_eq!(g.consumed.len(), 2);
        assert_eq!(g.check(&live(second, 2), second, 6, granted), Err(Replay));
        assert_eq!(g.consumed.len(), 1);
        assert_eq!(g.check(&strict, first, 5, granted), Err(InvalidClock));
        assert_eq!(g.check(&strict, first, 6, granted), Err(Drift(Version)));
        let next = request(4, 6, TWO);
        assert_eq!(g.check(&live(next, 3), next, 6, granted), Ok(()));
    }

    #[test]
    fn capacity_fails_closed_until_a_tighter_window_reclaims_expired_keys() {
        let mut g = guard();
        for n in 0..MAX_OPERATIONS {
            g.consumed.insert((n as u128).to_be_bytes(), 0);
        }
        let req = request(2, 6, TWO);
        let evidence = live(req, 1);
        assert_eq!(g.check(&evidence, req, 6, granted), Err(Capacity));
        assert_eq!(g.version, 1);
        assert!(g.protected == ONE);
        let strict = Live {
            policy: Some(STRICT),
            ..evidence
        };
        assert_eq!(g.check(&strict, req, 6, granted), Ok(()));
        assert_eq!(g.consumed.len(), 1);
    }

    #[test]
    fn permission_subset_tracks_the_security_catalog_exactly() {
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
        assert_eq!(expected.len(), PERM_CLASSES.len());
        assert_eq!(expected, PERM_CLASSES.iter().copied().collect());
    }

    #[test]
    fn only_one_direct_scoped_security_role_and_a_matching_nonzero_session() {
        let actor = ActorId::new(1).unwrap();
        let session = (actor, Generation(3));
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let all = PERM_CLASSES.iter().copied().map(str::to_owned).collect();
        let access = Access {
            user: session,
            admin: session,
            direct: true,
            domain: Some(CASE.tenant_id),
            admin_scope: Some(CASE.tenant_id),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &all,
        };
        assert_ne!(session.1, CASE.generation);
        let req = request(2, 10, ONE);
        let mut g = guard();
        assert_eq!(
            g.check(&live(req, 1), req, 10, |tenant| access
                .require_direct_user(tenant)),
            Ok(())
        );
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                direct: false,
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), session.1),
                ..access
            },
            Access {
                admin: (actor, CASE.generation),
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
                unconfined: false,
                ..access
            },
            Access {
                global: true,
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
            assert_eq!(bad.require_direct_user(CASE.tenant_id), Err(Forbidden));
        }
        for keys in [
            vec!["compliance.read"],
            vec![WRITE, "users.impersonate"],
            vec![WRITE, "mail.export"],
            vec![WRITE, "audit.read"],
            vec![WRITE, "unknown"],
        ] {
            let permissions = keys.into_iter().map(str::to_owned).collect();
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..access
                }
                .require_direct_user(CASE.tenant_id),
                Err(Forbidden)
            );
        }
    }
}
