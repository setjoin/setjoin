//! In-memory preflight under one connector lease. The owner joins the complete
//! active inventory to all staged disables and tombstones, including inferred
//! removals from an empty OU. Never submit pages, additions or request claims.
//! Only success admits that exact plan. Recheck reach and commit the effects,
//! audit and checkpoint atomically. Persist fences even on denial. After state
//! loss reconcile under a new generation before admitting further work.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::{ObjectGuid, MAX_ROWS};
pub use crate::dirsync_soft_delete_floor_guard::{Binding, Policy, Protection, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub protection: Option<Protection>,
    /// Independent owner fence. Only a locally pinned plan can be acknowledged.
    pub circuit_open: bool,
    pub policy: Policy,
}

/// Resolve locally, including inherited roles. Break-glass and last-admin
/// protection always take precedence over ordinary administrator status.
#[derive(Clone, Copy)]
pub enum AccountKind {
    Ordinary,
    Admin,
    BreakGlass,
    LastAdmin,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct DirectoryObject {
    pub binding: Binding,
    pub object_id: ObjectGuid,
    pub kind: AccountKind,
    pub staged_delete: bool,
}

#[derive(Clone, Copy)]
pub struct Batch<'a> {
    pub binding: Binding,
    /// Strictly increasing source sequence in 1..u64::MAX, stable across retries.
    pub sequence: u64,
    /// Every previously active managed object exactly once, including survivors.
    pub directory: &'a [DirectoryObject],
}

/// Closed diagnostics. Neither the guard nor the input types implement Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    InvalidBatch,
    AllocationFailed,
    Forbidden,
    ProtectedAccount,
    CircuitOpen,
    NoMatchingHalt,
    Quarantined,
    Frozen,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    LegalHold,
    Immutable,
    Locked,
}

use Denial::*;

fn validate_policy(policy: Policy, ceiling: Policy) -> Result<(), Denial> {
    if policy.max_delete_count > ceiling.max_delete_count
        || !policy.max_delete_pct.is_finite()
        || policy.max_delete_pct.is_sign_negative()
        || policy.max_delete_pct > ceiling.max_delete_pct
    {
        return Err(InvalidPolicy);
    }
    Ok(())
}

type Fingerprint = CtOutput<Sha256>;

struct Inspection {
    fingerprint: Fingerprint,
    exceeded: bool,
    protected: bool,
}

impl Batch<'_> {
    fn inspect(self, policy: Policy) -> Result<Inspection, Denial> {
        let population = self.directory.len();
        if population > MAX_ROWS {
            return Err(InvalidBatch);
        }
        let mut rows = Vec::new();
        rows.try_reserve(population).map_err(|_| AllocationFailed)?;
        for row in self.directory {
            if row.binding != self.binding {
                return Err(InvalidBinding);
            }
            if row.object_id == [0; 16] || matches!(row.kind, AccountKind::Unknown) {
                return Err(InvalidBatch);
            }
            rows.push(row);
        }
        rows.sort_unstable_by_key(|row| row.object_id);
        // Fixed-width canonical rows pin survivors and protection changes too.
        let mut hash = Sha256::new();
        hash.update(self.sequence.to_be_bytes());
        let mut previous = None;
        let mut deletes = 0usize;
        let mut deleting_admin = false;
        let mut surviving_admin = false;
        let mut protected = false;
        for row in rows {
            if previous == Some(row.object_id) {
                return Err(InvalidBatch);
            }
            previous = Some(row.object_id);
            match (row.kind, row.staged_delete) {
                (AccountKind::BreakGlass | AccountKind::LastAdmin, true) => protected = true,
                (AccountKind::Admin, true) => deleting_admin = true,
                (AccountKind::Admin | AccountKind::LastAdmin, false) => surviving_admin = true,
                _ => {}
            }
            deletes = deletes
                .checked_add(usize::from(row.staged_delete))
                .ok_or(InvalidBatch)?;
            hash.update(row.object_id);
            hash.update([row.kind as u8, u8::from(row.staged_delete)]);
        }
        // Two admins can each be individually removable but not both together.
        protected |= deleting_admin && !surviving_admin;
        let fingerprint = Fingerprint::new(hash.finalize());
        if fingerprint == Fingerprint::new([0; 32].into()) {
            return Err(InvalidBatch);
        }
        // Compare against floor(population * pct / 100) without rounding an
        // allowance up. Scale bounded integers first and divide only once.
        let scaled = deletes.checked_mul(100).ok_or(InvalidBatch)?;
        let scaled = u32::try_from(scaled).map_err(|_| InvalidBatch)?;
        let population = u32::try_from(population).map_err(|_| InvalidBatch)?;
        let exceeded = deletes > policy.max_delete_count
            || (population != 0
                && f64::from(scaled) / f64::from(population) > policy.max_delete_pct);
        Ok(Inspection {
            fingerprint,
            exceeded,
            protected,
        })
    }
}

/// Fixed space per leased binding. Only a digest survives a threshold trip.
pub struct DirSyncSoftDeleteCapGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    halted: Option<Fingerprint>,
    last_sequence: u64,
    last_now: i64,
}

impl DirSyncSoftDeleteCapGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        validate_policy(
            ceiling,
            Policy {
                max_delete_count: MAX_ROWS,
                max_delete_pct: 100.0,
            },
        )?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            halted: None,
            last_sequence: 0,
            last_now: 0,
        })
    }

    /// Record matching terminal evidence even without a clock or operator.
    /// An open local circuit masks revocation but never clears it.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        if self.terminal.is_none() {
            self.terminal = match (live.protection, live.state) {
                (Some(Protection::LegalHold), _) => Some(LegalHold),
                (Some(Protection::Immutable), _) => Some(Immutable),
                (Some(Protection::Locked), _) => Some(Locked),
                (None, _) if live.circuit_open => Some(CircuitOpen),
                (None, State::Revoked) => Some(Revoked),
                (None, State::Frozen) => Some(Frozen),
                (None, State::Wiped) => Some(Wiped),
                (None, State::Cloned) => Some(Cloned),
                (None, State::Replay) => Some(Replay),
                (None, State::Active | State::Quarantined) => None,
            };
        }
        match self.terminal {
            None | Some(Revoked) if self.halted.is_some() => Err(CircuitOpen),
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    /// Worker preflight. A threshold breach blocks even smaller subsequent
    /// proposals until a direct operator acknowledges the original batch.
    /// A protected or discarded plan requires reconciliation in a new generation.
    pub fn check_batch(&mut self, live: Live, batch: Batch<'_>, now: i64) -> Result<(), Denial> {
        self.evaluate(live, batch, now, None)
    }

    /// Rebuild the reviewed inventory under the lease with current protection
    /// evidence. Acknowledgment admits it once and leaves all limits intact.
    pub fn acknowledge(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(
            live,
            batch,
            now,
            Some(&|tenant| {
                Operator {
                    user: (user.user(), user.generation()),
                    admin: (admin.actor(), admin.generation()),
                    domain: user.domain_id(),
                    guest: user.is_guest(),
                    impersonated: user.impersonator().is_some(),
                    agent: user.agent_grant_id().is_some(),
                    admin_scope: admin.enforced_domain_scope(),
                    unconfined: admin.is_unconfined(),
                    roles: admin.role_group_ids().len(),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
                .require_direct_user(tenant, |keys| admin.global_any(keys))
            }),
        )
    }

    fn evaluate(
        &mut self,
        live: Live,
        batch: Batch<'_>,
        now: i64,
        acknowledge: Option<&dyn Fn(i64) -> Result<(), Denial>>,
    ) -> Result<(), Denial> {
        // A foreign proposal cannot suppress independent matching evidence
        // or learn the status of this connector.
        let bound = batch.binding == self.binding;
        let observed = self.observe(live);
        if !bound {
            return Err(InvalidBinding);
        }
        match observed {
            Err(CircuitOpen) if acknowledge.is_some() && self.terminal.is_none() => {}
            other => other?,
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        validate_policy(live.policy, self.ceiling)?;
        if batch.sequence == 0 || batch.sequence == u64::MAX {
            return Err(InvalidBatch);
        }
        if let Some(authorize) = acknowledge {
            authorize(self.binding.tenant_id)?;
        }
        if batch.sequence <= self.last_sequence {
            return Err(Replay);
        }
        let plan = batch.inspect(live.policy)?;
        // A protected target must not hide a mass deletion. An unsafe plan
        // cannot be released by acknowledgment, even after reclassification.
        if acknowledge.is_none() && (plan.exceeded || plan.protected) {
            self.halted = Some(plan.fingerprint);
            self.last_now = now;
            return Err(if plan.protected {
                ProtectedAccount
            } else {
                CircuitOpen
            });
        }
        if plan.protected {
            return Err(ProtectedAccount);
        }
        if acknowledge.is_some() {
            let held = self.halted.as_ref().ok_or(NoMatchingHalt)?;
            if held != &plan.fingerprint {
                return Err(NoMatchingHalt);
            }
            self.halted = None;
        }
        self.last_sequence = batch.sequence;
        self.last_now = now;
        Ok(())
    }
}

// Security column of admin-identity's private roles::PERM_CLASSES. The
// catalog parity test includes shared reads and excludes unclassified keys.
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

// Private projection of the two sealed principals. No caller-supplied claims.
struct Operator<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Operator<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let [permission] = crate::IDENTITY_WRITE;
        if self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // A second unrestricted read grant cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 8,
        generation: Generation(9),
    };
    const FOREIGN: Binding = Binding {
        tenant_id: 2,
        ..BINDING
    };
    const POLICY: Policy = Policy {
        max_delete_count: 2,
        max_delete_pct: 50.0,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        protection: None,
        circuit_open: false,
        policy: POLICY,
    };

    fn guard() -> DirSyncSoftDeleteCapGuard {
        DirSyncSoftDeleteCapGuard::new(BINDING, POLICY).unwrap()
    }

    fn row(id: u8, staged_delete: bool) -> DirectoryObject {
        DirectoryObject {
            binding: BINDING,
            object_id: [id; 16],
            kind: AccountKind::Ordinary,
            staged_delete,
        }
    }

    fn batch(directory: &[DirectoryObject]) -> Batch<'_> {
        Batch {
            binding: BINDING,
            sequence: 1,
            directory,
        }
    }

    fn approve(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn inclusive_caps_trip_independently_and_empty_ou_halts() {
        let exact = [row(1, true), row(2, true), row(3, false), row(4, false)];
        assert_eq!(guard().check_batch(LIVE, batch(&exact), 0), Ok(()));
        assert_eq!(guard().check_batch(LIVE, batch(&[]), 0), Ok(()));
        // Three out of six passes the percentage. Two out of three passes the count.
        let count = [
            row(1, true),
            row(2, true),
            row(3, true),
            row(4, false),
            row(5, false),
            row(6, false),
        ];
        let pct = [row(1, true), row(2, true), row(3, false)];
        let wiped = [row(1, true)];
        for rows in [count.as_slice(), &pct, &wiped] {
            let mut g = guard();
            assert_eq!(g.check_batch(LIVE, batch(rows), 1), Err(CircuitOpen));
            assert_eq!(g.last_sequence, 0);
            assert_eq!(g.observe(LIVE), Err(CircuitOpen));
            assert_eq!(g.check_batch(LIVE, batch(&[]), -1), Err(CircuitOpen));
        }
        for policy in [
            Policy {
                max_delete_pct: 50.0_f64.next_down(),
                ..POLICY
            },
            Policy {
                max_delete_pct: 0.0,
                ..POLICY
            },
            Policy {
                max_delete_count: 0,
                ..POLICY
            },
        ] {
            let mut g = guard();
            assert_eq!(
                g.check_batch(Live { policy, ..LIVE }, batch(&exact), 1),
                Err(CircuitOpen)
            );
            assert_eq!(g.check_batch(LIVE, batch(&exact), 2), Err(CircuitOpen));
        }
    }

    #[test]
    fn fractional_cap_uses_the_full_bounded_population() {
        let policy = Policy {
            max_delete_count: MAX_ROWS,
            max_delete_pct: 12.5,
        };
        let live = Live { policy, ..LIVE };
        let mut rows: Vec<_> = (1..=MAX_ROWS)
            .map(|i| DirectoryObject {
                object_id: (i as u128).to_be_bytes(),
                ..row(1, i <= MAX_ROWS / 8)
            })
            .collect();
        let mut g = DirSyncSoftDeleteCapGuard::new(BINDING, policy).unwrap();
        assert_eq!(g.check_batch(live, batch(&rows), 0), Ok(()));
        // One fewer survivor lowers the integer allowance by one.
        rows.pop();
        let next = Batch {
            sequence: 2,
            ..batch(&rows)
        };
        assert_eq!(g.check_batch(live, next, 1), Err(CircuitOpen));
        assert_eq!(g.last_sequence, 1);
    }

    #[test]
    fn only_the_exact_reviewed_plan_is_admitted_once() {
        let mut g = guard();
        let rows = [row(1, true), row(2, true), row(3, false)];
        let plan = batch(&rows);
        assert_eq!(
            g.evaluate(LIVE, plan, 1, Some(&approve)),
            Err(NoMatchingHalt)
        );
        assert_eq!(g.check_batch(LIVE, plan, 2), Err(CircuitOpen));
        assert_eq!(
            g.evaluate(LIVE, plan, 99, Some(&|_| Err(Forbidden))),
            Err(Forbidden)
        );
        for other in [
            Batch {
                sequence: 2,
                ..plan
            },
            batch(&[row(1, true), row(3, true), row(2, false)]),
            batch(&[row(1, true), row(2, true), row(4, false)]),
            batch(&[row(1, true), row(2, true)]),
        ] {
            assert_eq!(
                g.evaluate(LIVE, other, 99, Some(&approve)),
                Err(NoMatchingHalt)
            );
        }
        let reordered = [rows[2], rows[0], rows[1]];
        assert_eq!(
            g.evaluate(LIVE, batch(&reordered), 3, Some(&approve)),
            Ok(())
        );
        assert_eq!(g.evaluate(LIVE, plan, 3, Some(&approve)), Err(Replay));
        assert_eq!(g.check_batch(LIVE, plan, 3), Err(Replay));
        assert_eq!(
            g.check_batch(
                LIVE,
                Batch {
                    sequence: 2,
                    ..plan
                },
                4
            ),
            Err(CircuitOpen)
        );
        assert_eq!(g.last_sequence, 1);
    }

    #[test]
    fn protected_empty_ou_trips_and_cannot_be_reclassified_for_approval() {
        let mut g = guard();
        let rows = [DirectoryObject {
            kind: AccountKind::BreakGlass,
            ..row(1, true)
        }];
        assert_eq!(g.check_batch(LIVE, batch(&rows), 1), Err(ProtectedAccount));
        assert_eq!(g.check_batch(LIVE, batch(&[]), 2), Err(CircuitOpen));
        assert_eq!(
            g.evaluate(LIVE, batch(&rows), 2, Some(&approve)),
            Err(ProtectedAccount)
        );
        assert_eq!(
            g.evaluate(LIVE, batch(&[row(1, true)]), 2, Some(&approve)),
            Err(NoMatchingHalt)
        );
        assert_eq!(g.observe(LIVE), Err(CircuitOpen));
        assert_eq!(g.last_sequence, 0);
    }

    #[test]
    fn protected_delete_below_both_caps_stays_halted_after_reclassification() {
        let mut g = guard();
        let mut rows = [row(1, true), row(2, false), row(3, false)];
        rows[0].kind = AccountKind::LastAdmin;
        assert_eq!(g.check_batch(LIVE, batch(&rows), 1), Err(ProtectedAccount));
        rows[0].kind = AccountKind::Ordinary;
        assert_eq!(g.check_batch(LIVE, batch(&rows), 2), Err(CircuitOpen));
        assert_eq!(
            g.evaluate(LIVE, batch(&rows), 2, Some(&approve)),
            Err(NoMatchingHalt)
        );
        assert_eq!(g.last_sequence, 0);
    }

    #[test]
    fn protection_is_rechecked_even_on_acknowledgment() {
        let mut g = guard();
        let rows = [row(1, true), row(2, true)];
        assert_eq!(g.check_batch(LIVE, batch(&rows), 1), Err(CircuitOpen));
        for kind in [
            AccountKind::BreakGlass,
            AccountKind::LastAdmin,
            AccountKind::Admin,
        ] {
            let target = DirectoryObject {
                kind,
                ..row(1, true)
            };
            assert_eq!(
                guard().check_batch(LIVE, batch(&[target, row(2, false)]), 1),
                Err(ProtectedAccount)
            );
            assert_eq!(
                g.evaluate(LIVE, batch(&[target, row(2, true)]), 2, Some(&approve)),
                Err(ProtectedAccount)
            );
        }
        let first = DirectoryObject {
            kind: AccountKind::Admin,
            ..row(1, true)
        };
        let second = DirectoryObject {
            kind: AccountKind::Admin,
            ..row(2, true)
        };
        assert_eq!(
            guard().check_batch(LIVE, batch(&[first, second]), 1),
            Err(ProtectedAccount)
        );
        let survivor = DirectoryObject {
            staged_delete: false,
            ..second
        };
        assert_eq!(
            guard().check_batch(LIVE, batch(&[first, survivor]), 1),
            Ok(())
        );
        assert_eq!(g.observe(LIVE), Err(CircuitOpen));
    }

    #[test]
    fn invalid_inventory_and_sequence_never_commit() {
        let mut g = guard();
        let oversized = vec![row(1, true); MAX_ROWS + 1];
        for plan in [
            batch(&oversized),
            batch(&[row(0, true)]),
            batch(&[row(1, false), row(1, true)]),
            batch(&[DirectoryObject {
                kind: AccountKind::Unknown,
                ..row(2, false)
            }]),
            Batch {
                sequence: 0,
                ..batch(&[])
            },
            Batch {
                sequence: u64::MAX,
                ..batch(&[])
            },
        ] {
            assert_eq!(g.check_batch(LIVE, plan, 100), Err(InvalidBatch));
        }
        let foreign = DirectoryObject {
            binding: FOREIGN,
            ..row(1, true)
        };
        assert_eq!(
            g.check_batch(LIVE, batch(&[foreign]), 100),
            Err(InvalidBinding)
        );
        assert_eq!(g.check_batch(LIVE, batch(&[]), 0), Ok(()));
    }

    #[test]
    fn policy_and_clock_failures_cannot_poison_a_halt_or_advance_time() {
        let mut g = guard();
        let rows = [row(1, true)];
        let plan = batch(&rows);
        for max_delete_pct in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
            -0.01,
            100.1,
        ] {
            let policy = Policy {
                max_delete_pct,
                ..POLICY
            };
            assert!(matches!(
                DirSyncSoftDeleteCapGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                g.check_batch(Live { policy, ..LIVE }, plan, 90),
                Err(InvalidPolicy)
            );
        }
        let excessive = Policy {
            max_delete_count: MAX_ROWS + 1,
            ..POLICY
        };
        assert!(matches!(
            DirSyncSoftDeleteCapGuard::new(BINDING, excessive),
            Err(InvalidPolicy)
        ));
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check_batch(LIVE, plan, now), Err(InvalidClock));
        }
        assert_eq!(g.check_batch(LIVE, plan, 2), Err(CircuitOpen));
        for policy in [
            excessive,
            Policy {
                max_delete_count: 3,
                ..POLICY
            },
            Policy {
                max_delete_pct: 50.1,
                ..POLICY
            },
        ] {
            let invalid = Live { policy, ..LIVE };
            assert_eq!(g.check_batch(invalid, plan, 90), Err(CircuitOpen));
            assert_eq!(
                g.evaluate(invalid, plan, 90, Some(&approve)),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                g.evaluate(LIVE, plan, now, Some(&approve)),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.evaluate(LIVE, plan, 2, Some(&approve)), Ok(()));
    }

    #[test]
    fn binding_precedes_status_and_foreign_batches_cannot_suppress_live_evidence() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                connector_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                DirSyncSoftDeleteCapGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        let revoked = Live {
            state: State::Revoked,
            ..LIVE
        };
        for binding in [
            FOREIGN,
            Binding {
                connector_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(1),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Live { binding, ..revoked };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Ok(()));
            let proposal = Batch {
                binding,
                ..batch(&[])
            };
            assert_eq!(g.check_batch(revoked, proposal, -1), Err(InvalidBinding));
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Err(Revoked));
            assert_eq!(g.check_batch(LIVE, proposal, 0), Err(InvalidBinding));
        }
    }

    #[test]
    fn terminal_fences_are_clockless_and_never_acknowledgeable() {
        for (state, protection, circuit_open, reason) in [
            (State::Revoked, None, true, CircuitOpen),
            (State::Active, None, true, CircuitOpen),
            (State::Revoked, None, false, Revoked),
            (State::Frozen, None, false, Frozen),
            (State::Wiped, None, false, Wiped),
            (State::Cloned, None, false, Cloned),
            (State::Replay, None, false, Replay),
            (
                State::Revoked,
                Some(Protection::LegalHold),
                false,
                LegalHold,
            ),
            (
                State::Revoked,
                Some(Protection::Immutable),
                false,
                Immutable,
            ),
            (State::Revoked, Some(Protection::Locked), false, Locked),
        ] {
            let mut g = guard();
            let bad = Live {
                state,
                protection,
                circuit_open,
                policy: Policy {
                    max_delete_pct: f64::NAN,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.evaluate(bad, batch(&[]), -1, Some(&|_| unreachable!())),
                Err(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(
                g.check_batch(
                    Live {
                        state: State::Quarantined,
                        ..LIVE
                    },
                    batch(&[]),
                    i64::MAX
                ),
                Err(reason)
            );
            assert_eq!(g.evaluate(LIVE, batch(&[]), 1, Some(&approve)), Err(reason));
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn revocation_during_review_is_permanent_but_quarantine_is_transient() {
        let rows = [row(1, true)];
        let plan = batch(&rows);
        let quarantined = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let mut g = guard();
        assert_eq!(g.check_batch(quarantined, plan, 5), Err(Quarantined));
        assert_eq!(g.check_batch(LIVE, plan, 1), Err(CircuitOpen));
        assert_eq!(
            g.evaluate(quarantined, plan, 5, Some(&approve)),
            Err(Quarantined)
        );
        assert_eq!(g.evaluate(LIVE, plan, 2, Some(&approve)), Ok(()));
        let mut g = guard();
        assert_eq!(g.check_batch(LIVE, plan, 1), Err(CircuitOpen));
        assert_eq!(
            g.observe(Live {
                state: State::Revoked,
                ..LIVE
            }),
            Err(CircuitOpen)
        );
        assert_eq!(g.evaluate(LIVE, plan, 2, Some(&approve)), Err(CircuitOpen));
        assert_eq!(g.last_sequence, 0);
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| (*s).to_owned()).collect()
    }

    fn operator<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Operator<'a> {
        let session = (ActorId::new(5).unwrap(), Generation(6));
        Operator {
            user: session,
            admin: session,
            domain: Some(BINDING.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(BINDING.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn only_a_direct_same_tenant_session_can_acknowledge() {
        let classes = set(&["security"]);
        let permissions = set(&crate::IDENTITY_WRITE);
        let valid = operator(&classes, &permissions);
        let tenant = BINDING.tenant_id;
        let stale = (valid.user.0, Generation(0));
        assert_eq!(
            valid.require_direct_user(tenant, |_| unreachable!()),
            Ok(())
        );
        for denied in [
            Operator {
                user: stale,
                admin: stale,
                ..valid
            },
            Operator {
                admin: (valid.user.0, Generation(7)),
                ..valid
            },
            Operator {
                admin: (ActorId::new(4).unwrap(), valid.user.1),
                ..valid
            },
            Operator {
                domain: None,
                ..valid
            },
            Operator {
                domain: Some(3),
                ..valid
            },
            Operator {
                admin_scope: Some(3),
                ..valid
            },
            Operator {
                guest: true,
                ..valid
            },
            Operator {
                impersonated: true,
                ..valid
            },
            Operator {
                agent: true,
                ..valid
            },
            Operator { roles: 0, ..valid },
            Operator {
                unconfined: false,
                ..valid
            },
        ] {
            let mut g = guard();
            let rows = [row(1, true)];
            let plan = batch(&rows);
            assert_eq!(g.check_batch(LIVE, plan, 1), Err(CircuitOpen));
            assert_eq!(
                g.evaluate(
                    LIVE,
                    plan,
                    5,
                    Some(&|id| denied.require_direct_user(id, |_| unreachable!()))
                ),
                Err(Forbidden)
            );
            assert_eq!(
                g.evaluate(
                    LIVE,
                    plan,
                    2,
                    Some(&|id| valid.require_direct_user(id, |_| false))
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn unrestricted_read_role_cannot_lift_an_ou_only_write() {
        let classes = set(&["security"]);
        let permissions = set(&["users.read", "identity.write"]);
        let valid = operator(&classes, &permissions);
        for writer in [
            Operator { roles: 2, ..valid },
            Operator {
                admin_scope: None,
                ..valid
            },
        ] {
            let tenant = BINDING.tenant_id;
            assert_eq!(
                writer.require_direct_user(tenant, |keys| keys.contains(&"users.read")),
                Err(Forbidden)
            );
            assert_eq!(
                writer.require_direct_user(tenant, |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn sod_must_be_enforced_and_every_grant_must_match_exactly() {
        let security = set(&["security"]);
        let grants = set(SECURITY_PERMISSIONS);
        let valid = operator(&security, &grants);
        let tenant = BINDING.tenant_id;
        assert_eq!(valid.require_direct_user(tenant, |_| false), Ok(()));
        for classes in [
            None,
            Some(set(&[])),
            Some(set(&["system"])),
            Some(set(&["security", "audit"])),
        ] {
            let denied = Operator {
                classes: classes.as_ref(),
                ..valid
            };
            assert_eq!(
                denied.require_direct_user(tenant, |_| false),
                Err(Forbidden)
            );
        }
        for permissions in [
            set(&["identity.write.extra"]),
            set(&["security.write"]),
            set(&["identity.write", "identity.write.extra"]),
            set(&["identity.write", "users.impersonate"]),
            set(&["identity.write", "users.delete"]),
            set(&["identity.write", "audit.read"]),
        ] {
            let denied = operator(&security, &permissions);
            assert_eq!(
                denied.require_direct_user(tenant, |_| false),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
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
