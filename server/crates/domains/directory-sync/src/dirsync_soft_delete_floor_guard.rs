//! In-memory deletion brake for one connector generation under its source lease.
//! The worker supplies the complete plan and current owner evidence. Never check
//! individual pages or take counts, hashes or policy from a directory client.
//! Only Ok admits the exact batch. The writer must recheck reach and commit the
//! changes and checkpoint atomically. Persist halts and fences even on denial.
//! After loss of guard state require a fresh generation and reconciliation.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::MAX_ROWS;
pub use crate::upn_suffix_allow_guard::Protection;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub connector_id: i64,
    /// Connector generation, independent of the administrator's session.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Frozen,
    Revoked,
    Wiped,
    Cloned,
    Replay,
}

/// Inclusive limits. Zero in either field halts every nonempty deletion set.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_delete_count: usize,
    /// Percentage points in 0..=100, including fractional values.
    pub max_delete_pct: f64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.max_delete_count > ceiling.max_delete_count
            || !self.max_delete_pct.is_finite()
            || self.max_delete_pct.is_sign_negative()
            || self.max_delete_pct > ceiling.max_delete_pct
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub protection: Option<Protection>,
    pub policy: Policy,
}

/// Trusted preflight evidence. Count each previously active managed account
/// once, including disables and tombstones. Additions never dilute the ratio.
#[derive(Clone, Copy)]
pub struct Batch {
    pub binding: Binding,
    /// Positive, strictly increasing source sequence, stable across retries.
    pub sequence: u64,
    pub active_before: usize,
    pub pending_deletes: usize,
    /// SHA-256 of the canonical plan including immutable target identities.
    pub plan_sha256: [u8; 32],
}

impl Batch {
    fn exceeds(self, policy: Policy) -> Result<bool, Denial> {
        if self.sequence == 0
            || self.active_before > MAX_ROWS
            || self.pending_deletes > self.active_before
            || digest(self.plan_sha256) == digest([0; 32])
        {
            return Err(InvalidBatch);
        }
        if self.pending_deletes == 0 {
            return Ok(false);
        }
        // Scale as integers first. Both operands fit exactly in f64 and
        // active_before is positive. Round only the final percentage.
        let scaled = self.pending_deletes.checked_mul(100).ok_or(InvalidBatch)?;
        let scaled = u32::try_from(scaled).map_err(|_| InvalidBatch)?;
        let active = u32::try_from(self.active_before).map_err(|_| InvalidBatch)?;
        Ok(self.pending_deletes > policy.max_delete_count
            || f64::from(scaled) / f64::from(active) > policy.max_delete_pct)
    }

    fn matches(self, other: Self) -> bool {
        self.binding == other.binding
            && self.sequence == other.sequence
            && self.active_before == other.active_before
            && self.pending_deletes == other.pending_deletes
            && digest(self.plan_sha256) == digest(other.plan_sha256)
    }
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

/// Closed diagnostics. No target names, connector identifiers or plan bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    InvalidBatch,
    Forbidden,
    Quarantined,
    Frozen,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    LegalHold,
    Immutable,
    Locked,
    MassDeletion,
    NoMatchingHalt,
}

use Denial::*;

/// One fixed-size slot per leased connector. An override consumes the halt
/// immediately and never changes the limits for subsequent batches.
pub struct DirSyncSoftDeleteFloorGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    halted: Option<Batch>,
    last_sequence: u64,
    last_now: i64,
}

impl DirSyncSoftDeleteFloorGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        ceiling.validate(Policy {
            max_delete_count: MAX_ROWS,
            max_delete_pct: 100.0,
        })?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            halted: None,
            last_sequence: 0,
            last_now: 0,
        })
    }

    /// Record the first matching terminal observation even without a batch,
    /// clock or session. Success here never admits a write.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match (live.protection, live.state) {
            (Some(Protection::LegalHold), _) => LegalHold,
            (Some(Protection::Immutable), _) => Immutable,
            (Some(Protection::Locked), _) => Locked,
            (None, State::Frozen) => Frozen,
            (None, State::Revoked) => Revoked,
            (None, State::Wiped) => Wiped,
            (None, State::Cloned) => Cloned,
            (None, State::Replay) => Replay,
            (None, State::Active | State::Quarantined) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Worker preflight in Unix seconds. A halt pins the whole plan without
    /// advancing the admitted sequence. No subsequent page can bypass it.
    pub fn check_batch(&mut self, live: Live, batch: Batch, now: i64) -> Result<(), Denial> {
        let exceeded = self.preflight(live, batch, now, |_| Ok(()))?;
        if self.halted.is_some() {
            return Err(MassDeletion);
        }
        if exceeded {
            self.halted = Some(batch);
            self.last_now = now;
            return Err(MassDeletion);
        }
        self.admit(batch, now);
        Ok(())
    }

    /// Require a fresh direct session and the exact plan the admin reviewed.
    /// Recompute its digest under the lease before applying it. No transferable
    /// approval or connector-wide bypass is issued.
    pub fn override_batch(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        batch: Batch,
        now: i64,
    ) -> Result<(), Denial> {
        self.override_with(live, batch, now, |tenant| {
            Approver {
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
        })
    }

    fn override_with(
        &mut self,
        live: Live,
        batch: Batch,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.preflight(live, batch, now, authorize)?;
        if self.halted.is_none_or(|held| !held.matches(batch)) {
            return Err(NoMatchingHalt);
        }
        self.admit(batch, now);
        Ok(())
    }

    fn preflight(
        &mut self,
        live: Live,
        batch: Batch,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<bool, Denial> {
        // A foreign proposal cannot suppress independent live evidence or
        // learn the terminal reason for a different connector.
        let bound = batch.binding == self.binding;
        let observed = self.observe(live);
        if !bound {
            return Err(InvalidBinding);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        let exceeded = batch.exceeds(live.policy)?;
        authorize(self.binding.tenant_id)?;
        if batch.sequence <= self.last_sequence {
            return Err(Replay);
        }
        Ok(exceeded)
    }

    fn admit(&mut self, batch: Batch, now: i64) {
        self.halted = None;
        self.last_sequence = batch.sequence;
        self.last_now = now;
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
struct Approver<'a> {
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

impl Approver<'_> {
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
    const POLICY: Policy = Policy {
        max_delete_count: 3,
        max_delete_pct: 12.5,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        protection: None,
        policy: POLICY,
    };
    const BATCH: Batch = Batch {
        binding: BINDING,
        sequence: 1,
        active_before: 24,
        pending_deletes: 3,
        plan_sha256: [1; 32],
    };
    const LARGE: Batch = Batch {
        pending_deletes: 4,
        ..BATCH
    };

    fn guard() -> DirSyncSoftDeleteFloorGuard {
        DirSyncSoftDeleteFloorGuard::new(BINDING, POLICY).unwrap()
    }

    #[test]
    fn inclusive_limits_trip_independently_without_partial_admission() {
        assert_eq!(guard().check_batch(LIVE, BATCH, 0), Ok(()));
        for batch in [
            Batch {
                active_before: 32,
                ..LARGE
            },
            Batch {
                active_before: 23,
                ..BATCH
            },
        ] {
            let mut g = guard();
            assert_eq!(g.check_batch(LIVE, batch, 1), Err(MassDeletion));
            assert_eq!(g.last_sequence, 0);
            assert_eq!(g.check_batch(LIVE, BATCH, 2), Err(MassDeletion));
            assert!(g.halted.is_some_and(|held| held.matches(batch)));
        }
        let below = Policy {
            max_delete_pct: 12.5_f64.next_down(),
            ..POLICY
        };
        assert_eq!(
            guard().check_batch(
                Live {
                    policy: below,
                    ..LIVE
                },
                BATCH,
                1
            ),
            Err(MassDeletion)
        );
    }

    #[test]
    fn zero_limits_empty_inventory_and_maximum_population() {
        let empty = Batch {
            active_before: 0,
            pending_deletes: 0,
            ..BATCH
        };
        for policy in [
            Policy {
                max_delete_count: 0,
                ..POLICY
            },
            Policy {
                max_delete_pct: 0.0,
                ..POLICY
            },
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(guard().check_batch(live, empty, 0), Ok(()));
            assert_eq!(guard().check_batch(live, BATCH, 0), Err(MassDeletion));
        }
        let policy = Policy {
            max_delete_count: MAX_ROWS,
            max_delete_pct: 100.0,
        };
        let mut g = DirSyncSoftDeleteFloorGuard::new(BINDING, policy).unwrap();
        let all = Batch {
            active_before: MAX_ROWS,
            pending_deletes: MAX_ROWS,
            ..BATCH
        };
        assert_eq!(
            g.check_batch(Live { policy, ..LIVE }, all, MAX_UNIX_SECONDS),
            Ok(())
        );
    }

    #[test]
    fn malformed_plans_cannot_halt_or_advance_the_stream() {
        let mut g = guard();
        for invalid in [
            Batch {
                sequence: 0,
                ..BATCH
            },
            Batch {
                active_before: 0,
                ..BATCH
            },
            Batch {
                active_before: MAX_ROWS + 1,
                ..BATCH
            },
            Batch {
                pending_deletes: usize::MAX,
                ..BATCH
            },
            Batch {
                pending_deletes: 25,
                ..BATCH
            },
            Batch {
                plan_sha256: [0; 32],
                ..BATCH
            },
        ] {
            assert_eq!(g.check_batch(LIVE, invalid, 42), Err(InvalidBatch));
        }
        assert_eq!(g.check_batch(LIVE, BATCH, 0), Ok(()));
    }

    #[test]
    fn reject_invalid_and_over_ceiling_policy_without_poisoning_clock() {
        let mut g = guard();
        for max_delete_pct in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
            -0.1,
            100.01,
        ] {
            let policy = Policy {
                max_delete_pct,
                ..POLICY
            };
            assert!(matches!(
                DirSyncSoftDeleteFloorGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                g.check_batch(Live { policy, ..LIVE }, LARGE, 25),
                Err(InvalidPolicy)
            );
        }
        let invalid = Policy {
            max_delete_count: usize::MAX,
            ..POLICY
        };
        assert!(matches!(
            DirSyncSoftDeleteFloorGuard::new(BINDING, invalid),
            Err(InvalidPolicy)
        ));
        for policy in [
            invalid,
            Policy {
                max_delete_count: 4,
                ..POLICY
            },
            Policy {
                max_delete_pct: 12.51,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.check_batch(Live { policy, ..LIVE }, LARGE, 25),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check_batch(LIVE, LARGE, now), Err(InvalidClock));
        }
        assert_eq!(g.check_batch(LIVE, BATCH, 1), Ok(()));
        assert_eq!(
            g.check_batch(
                LIVE,
                Batch {
                    sequence: 2,
                    ..BATCH
                },
                0
            ),
            Err(InvalidClock)
        );
    }

    #[test]
    fn override_only_spends_the_reviewed_halt_once() {
        let mut g = guard();
        let approve = |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        };
        assert_eq!(
            g.override_with(LIVE, LARGE, 5, approve),
            Err(NoMatchingHalt)
        );
        assert_eq!(g.check_batch(LIVE, LARGE, 6), Err(MassDeletion));
        assert_eq!(g.override_with(LIVE, LARGE, 5, approve), Err(InvalidClock));
        assert_eq!(
            g.override_with(LIVE, LARGE, i64::MAX, approve),
            Err(InvalidClock)
        );
        let invalid = Live {
            policy: Policy {
                max_delete_pct: 13.0,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.override_with(invalid, LARGE, 50, approve),
            Err(InvalidPolicy)
        );
        assert_eq!(
            g.override_with(LIVE, LARGE, 50, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for other in [
            BATCH,
            Batch {
                sequence: 2,
                ..LARGE
            },
            Batch {
                active_before: 25,
                ..LARGE
            },
            Batch {
                plan_sha256: [2; 32],
                ..LARGE
            },
        ] {
            assert_eq!(
                g.override_with(LIVE, other, 50, approve),
                Err(NoMatchingHalt)
            );
        }
        assert_eq!(g.override_with(LIVE, LARGE, 7, approve), Ok(()));
        assert_eq!(g.override_with(LIVE, LARGE, 7, approve), Err(Replay));
        assert_eq!(g.check_batch(LIVE, BATCH, 7), Err(Replay));
        let next = Batch {
            sequence: 2,
            ..LARGE
        };
        assert_eq!(g.check_batch(LIVE, next, 8), Err(MassDeletion));
        assert_eq!(g.last_sequence, 1);
    }

    #[test]
    fn a_relaxed_policy_does_not_clear_a_halt() {
        let strict = Live {
            policy: Policy {
                max_delete_count: 1,
                ..POLICY
            },
            ..LIVE
        };
        let mut g = guard();
        assert_eq!(g.check_batch(strict, BATCH, 1), Err(MassDeletion));
        assert_eq!(g.check_batch(LIVE, BATCH, 2), Err(MassDeletion));
        assert_eq!(g.override_with(LIVE, BATCH, 2, |_| Ok(())), Ok(()));
    }

    #[test]
    fn binding_checked_before_latches_and_independent_evidence_survives_bad_proposals() {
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
                DirSyncSoftDeleteFloorGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        let frozen = Live {
            state: State::Frozen,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 1,
                ..BINDING
            },
            Binding {
                connector_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Live { binding, ..frozen };
            let batch = Batch { binding, ..BATCH };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(g.check_batch(frozen, batch, -1), Err(InvalidBinding));
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Err(Frozen));
            assert_eq!(g.check_batch(LIVE, batch, 0), Err(InvalidBinding));
        }
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_authorization_even_during_override() {
        for (state, protection, reason) in [
            (State::Frozen, None, Frozen),
            (State::Revoked, None, Revoked),
            (State::Wiped, None, Wiped),
            (State::Cloned, None, Cloned),
            (State::Replay, None, Replay),
            (State::Revoked, Some(Protection::LegalHold), LegalHold),
            (State::Revoked, Some(Protection::Immutable), Immutable),
            (State::Revoked, Some(Protection::Locked), Locked),
        ] {
            let mut g = guard();
            let bad = Live {
                state,
                protection,
                policy: Policy {
                    max_delete_pct: f64::NAN,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(g.check_batch(LIVE, LARGE, 1), Err(MassDeletion));
            assert_eq!(
                g.override_with(bad, LARGE, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
            let transient = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(g.check_batch(transient, BATCH, i64::MAX), Err(reason));
            assert_eq!(g.override_with(LIVE, LARGE, 2, |_| Ok(())), Err(reason));
            assert_eq!(g.last_sequence, 0);
            assert_eq!(g.last_now, 1);
        }
    }

    #[test]
    fn quarantine_is_transient_and_cannot_spend_the_halt() {
        let mut g = guard();
        let q = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(g.check_batch(q, LARGE, 10), Err(Quarantined));
        assert_eq!(g.check_batch(LIVE, LARGE, 1), Err(MassDeletion));
        assert_eq!(g.override_with(q, LARGE, 10, |_| Ok(())), Err(Quarantined));
        assert_eq!(g.override_with(LIVE, LARGE, 2, |_| Ok(())), Ok(()));
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| (*s).to_owned()).collect()
    }

    fn approver<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Approver<'a> {
        let session = (ActorId::new(5).unwrap(), Generation(6));
        Approver {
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
    fn only_a_direct_same_tenant_session_can_override() {
        let classes = set(&["security"]);
        let permissions = set(&crate::IDENTITY_WRITE);
        let valid = approver(&classes, &permissions);
        let tenant = BINDING.tenant_id;
        let stale = (valid.user.0, Generation(0));
        assert_eq!(
            valid.require_direct_user(tenant, |_| unreachable!()),
            Ok(())
        );
        for denied in [
            Approver {
                user: stale,
                admin: stale,
                ..valid
            },
            Approver {
                admin: (valid.user.0, Generation(7)),
                ..valid
            },
            Approver {
                admin: (ActorId::new(4).unwrap(), valid.user.1),
                ..valid
            },
            Approver {
                domain: None,
                ..valid
            },
            Approver {
                domain: Some(3),
                ..valid
            },
            Approver {
                admin_scope: Some(3),
                ..valid
            },
            Approver {
                guest: true,
                ..valid
            },
            Approver {
                impersonated: true,
                ..valid
            },
            Approver {
                agent: true,
                ..valid
            },
            Approver { roles: 0, ..valid },
            Approver {
                unconfined: false,
                ..valid
            },
        ] {
            let mut g = guard();
            assert_eq!(g.check_batch(LIVE, LARGE, 1), Err(MassDeletion));
            assert_eq!(
                g.override_with(LIVE, LARGE, 5, |id| denied
                    .require_direct_user(id, |_| unreachable!())),
                Err(Forbidden)
            );
            assert_eq!(
                g.override_with(LIVE, LARGE, 2, |id| valid
                    .require_direct_user(id, |_| false)),
                Ok(())
            );
        }
    }

    #[test]
    fn unrestricted_read_role_cannot_lift_an_ou_only_write() {
        let classes = set(&["security"]);
        let permissions = set(&["users.read", "identity.write"]);
        let valid = approver(&classes, &permissions);
        for writer in [
            Approver { roles: 2, ..valid },
            Approver {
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
        let valid = approver(&security, &grants);
        let tenant = BINDING.tenant_id;
        assert_eq!(valid.require_direct_user(tenant, |_| false), Ok(()));
        for classes in [
            None,
            Some(set(&[])),
            Some(set(&["system"])),
            Some(set(&["security", "audit"])),
        ] {
            let denied = Approver {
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
            let denied = approver(&security, &permissions);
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
