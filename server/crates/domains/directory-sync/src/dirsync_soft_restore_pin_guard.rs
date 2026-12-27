//! One direct approval per SCIM/LDAP tombstone under the connector lease.
//! A binding names one source and protocol. The owner resolves the current
//! soft-deleted record and effective roles independently, and hashes the
//! authenticated immutable anchor in the same namespace as the stored pin.
//! Never select an account by address or DN, or trust a client-supplied digest.
//!
//! Recheck reach and the exact deletion revision at commit. Replace all role
//! assignments with the approved set atomically with restore, audit and usage.
//! Persist fences even on refusal. Reconcile after state loss before starting
//! a fresh generation. No transferable approval or raw directory data here.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::MAX_ROWS;
pub use crate::dirsync_soft_delete_floor_guard::{Binding, Protection};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

pub const MAX_ROLES: usize = 1024;
pub const MAX_RESTORE_TTL_SECONDS: i64 = 90 * 86_400;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Disabled,
    Compromised,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub restore_ttl_seconds: i64,
    pub max_restores_per_window: usize,
    /// Sliding window width is fixed for the generation. Changing it would
    /// require reconstructing charges that may already have been reclaimed.
    pub window_seconds: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_RESTORE_TTL_SECONDS).contains(&self.restore_ttl_seconds)
            || !(1..=MAX_ROWS).contains(&self.max_restores_per_window)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        if live.window_seconds != self.window_seconds {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            restore_ttl_seconds: self.restore_ttl_seconds.min(live.restore_ttl_seconds),
            max_restores_per_window: self
                .max_restores_per_window
                .min(live.max_restores_per_window),
            window_seconds: self.window_seconds,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub protection: Option<Protection>,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub target: ActorId,
    pub deletion_id: u64,
    pub anchor_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum RoleKind {
    Ordinary,
    Privileged,
    Admin,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Role {
    pub id: i64,
    pub kind: RoleKind,
}

/// Supply only a current soft deletion. Resolve inherited privilege as well
/// as direct grants. Never reuse a deletion ID for the same target.
pub struct Tombstone<'a> {
    pub binding: Binding,
    pub target: ActorId,
    pub deletion_id: u64,
    pub deleted_at: i64,
    pub anchor_sha256: [u8; 32],
    pub roles: &'a [Role],
}

/// Complete replacement, including when empty. Never merge with old grants.
#[must_use]
pub struct RestorePlan {
    binding: Binding,
    target: ActorId,
    deletion_id: u64,
    replacement_role_ids: Vec<i64>,
}

impl RestorePlan {
    pub fn binding(&self) -> Binding {
        self.binding
    }

    pub fn target(&self) -> ActorId {
        self.target
    }

    pub fn deletion_id(&self) -> u64 {
        self.deletion_id
    }

    pub fn replacement_role_ids(&self) -> &[i64] {
        &self.replacement_role_ids
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    Forbidden,
    Quarantined,
    Revoked,
    Disabled,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    InvalidTombstone,
    AnchorMismatch,
    Expired,
    InvalidRoles,
    Replay,
    RestoreLimit,
    HistoryFull,
    AllocationFailed,
}

use Denial::*;

impl Tombstone<'_> {
    fn check(&self, request: Request, now: i64, ttl: i64) -> Result<(), Denial> {
        if self.target != request.target
            || self.deletion_id == 0
            || self.deletion_id != request.deletion_id
            || !(0..=now).contains(&self.deleted_at)
        {
            return Err(InvalidTombstone);
        }
        let pin = CtOutput::<Sha256>::new(self.anchor_sha256.into());
        let presented = CtOutput::<Sha256>::new(request.anchor_sha256.into());
        let zero = CtOutput::<Sha256>::new([0; 32].into());
        if (pin == zero) | (presented == zero) | (presented != pin) {
            return Err(AnchorMismatch);
        }
        if now >= self.deleted_at.checked_add(ttl).ok_or(InvalidTombstone)? {
            return Err(Expired);
        }
        Ok(())
    }

    fn plan(&self) -> Result<RestorePlan, Denial> {
        if self.roles.len() > MAX_ROLES {
            return Err(InvalidRoles);
        }
        let mut seen = HashSet::new();
        let mut replacement_role_ids = Vec::new();
        seen.try_reserve(self.roles.len())
            .map_err(|_| AllocationFailed)?;
        replacement_role_ids
            .try_reserve(self.roles.len())
            .map_err(|_| AllocationFailed)?;
        for role in self.roles {
            // Conflicting classifications must never smuggle an admin ID back in.
            if role.id <= 0 || !seen.insert(role.id) {
                return Err(InvalidRoles);
            }
            match role.kind {
                RoleKind::Ordinary => replacement_role_ids.push(role.id),
                RoleKind::Privileged | RoleKind::Admin => {}
                RoleKind::Unknown => return Err(InvalidRoles),
            }
        }
        Ok(RestorePlan {
            binding: self.binding,
            target: self.target,
            deletion_id: self.deletion_id,
            replacement_role_ids,
        })
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including shared reads. A parity test guards against catalog drift.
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

// Private projection of the fresh sealed principals.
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
    global_write: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Approver<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        let [write] = crate::IDENTITY_WRITE;
        // Reach and identity.write must come from one tenant assignment.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_write
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

struct Spent {
    target: ActorId,
    deletion_id: u64,
    deleted_at: i64,
    charged_until: i64,
}

pub struct DirSyncSoftRestorePinGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    spent: Vec<Spent>,
}

impl DirSyncSoftRestorePinGuard {
    pub fn new(binding: Binding, floor: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        floor.validate()?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless connector evidence. Only stronger terminal evidence can
    /// supersede a fence. Quarantine is checked anew on each authorized call.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        let observed = match (live.protection, live.state) {
            (Some(Protection::LegalHold), _) => Some(LegalHold),
            (Some(Protection::Immutable), _) => Some(Immutable),
            (Some(Protection::Locked), _) => Some(Locked),
            (None, State::Compromised) => Some(Compromised),
            (None, State::Disabled) => Some(Disabled),
            (None, State::Revoked) => Some(Revoked),
            (None, State::Active | State::Quarantined) => None,
        };
        self.terminal = [self.terminal, observed]
            .into_iter()
            .flatten()
            .max_by_key(|reason| match reason {
                LegalHold => 6,
                Immutable => 5,
                Locked => 4,
                Compromised => 3,
                Disabled => 2,
                Revoked => 1,
                _ => 0,
            });
        self.terminal.map_or(Ok(()), Err)
    }

    /// A successful direct approval immediately spends this deletion revision.
    pub fn approve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request,
        tombstone: &Tombstone<'_>,
        now: i64,
    ) -> Result<RestorePlan, Denial> {
        self.approve_with(live, request, tombstone, now, |tenant| {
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
                global_write: admin.global_any(&crate::IDENTITY_WRITE),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(tenant)
        })
    }

    fn approve_with(
        &mut self,
        live: Live,
        request: Request,
        tombstone: &Tombstone<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<RestorePlan, Denial> {
        if request.binding != self.binding || tombstone.binding != self.binding {
            return Err(InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(InvalidClock);
        }
        let charged_until = now.checked_add(floor.window_seconds).ok_or(InvalidClock)?;
        let expired_through = now
            .checked_sub(floor.restore_ttl_seconds)
            .ok_or(InvalidClock)?;

        // Even a refused proposal cannot roll back a valid tighter floor or
        // revive an expired tombstone. Replay pins and quota expire separately.
        self.held_floor = floor;
        self.last_now = now;
        self.spent
            .retain(|s| s.deleted_at > expired_through || now < s.charged_until);

        tombstone.check(request, now, floor.restore_ttl_seconds)?;
        if self
            .spent
            .iter()
            .any(|s| s.target == request.target && s.deletion_id == request.deletion_id)
        {
            return Err(Replay);
        }
        if self.spent.iter().filter(|s| now < s.charged_until).count()
            >= floor.max_restores_per_window
        {
            return Err(RestoreLimit);
        }
        if self.spent.len() >= MAX_ROWS {
            return Err(HistoryFull);
        }
        let plan = tombstone.plan()?;
        self.spent.try_reserve(1).map_err(|_| AllocationFailed)?;
        self.spent.push(Spent {
            target: tombstone.target,
            deletion_id: tombstone.deletion_id,
            deleted_at: tombstone.deleted_at,
            charged_until,
        });
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 22,
        generation: Generation(5),
    };
    const POLICY: Policy = Policy {
        restore_ttl_seconds: 60,
        max_restores_per_window: 2,
        window_seconds: 10,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        protection: None,
        policy: POLICY,
    };
    const QUARANTINE: Live = Live {
        state: State::Quarantined,
        ..LIVE
    };
    const ADMIN: Role = Role {
        id: 1,
        kind: RoleKind::Admin,
    };
    const ORDINARY: Role = Role {
        id: 2,
        kind: RoleKind::Ordinary,
    };
    const PRIVILEGED: Role = Role {
        id: 3,
        kind: RoleKind::Privileged,
    };

    fn guard() -> DirSyncSoftRestorePinGuard {
        DirSyncSoftRestorePinGuard::new(BINDING, POLICY).unwrap()
    }

    fn record(id: i64) -> Tombstone<'static> {
        Tombstone {
            binding: BINDING,
            target: ActorId::new(id).unwrap(),
            deletion_id: 9,
            deleted_at: 0,
            anchor_sha256: [7; 32],
            roles: &[ADMIN, ORDINARY, PRIVILEGED],
        }
    }

    fn request(t: &Tombstone<'_>) -> Request {
        Request {
            binding: BINDING,
            target: t.target,
            deletion_id: t.deletion_id,
            anchor_sha256: [7; 32],
        }
    }

    fn approve(
        g: &mut DirSyncSoftRestorePinGuard,
        live: Live,
        t: &Tombstone<'_>,
        now: i64,
    ) -> Result<RestorePlan, Denial> {
        g.approve_with(live, request(t), t, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn reject_invalid_bindings_and_foreign_proposals_before_latches() {
        let mut g = guard();
        let t = record(1);
        let revoked = Live {
            state: State::Revoked,
            ..LIVE
        };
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
                DirSyncSoftRestorePinGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 23,
                ..BINDING
            },
            Binding {
                generation: Generation(6),
                ..BINDING
            },
        ] {
            let foreign = Request {
                binding,
                ..request(&t)
            };
            assert_eq!(g.observe(Live { binding, ..revoked }), Err(InvalidBinding));
            for live in [QUARANTINE, revoked] {
                assert_eq!(
                    g.approve_with(live, foreign, &t, 0, |_| unreachable!())
                        .err(),
                    Some(InvalidBinding)
                );
            }
            let other = Tombstone {
                binding,
                ..record(1)
            };
            assert_eq!(
                approve(&mut g, revoked, &other, 0).err(),
                Some(InvalidBinding)
            );
            assert_eq!(g.observe(LIVE), Ok(()));
            let mut latched = guard();
            assert_eq!(latched.observe(revoked), Err(Revoked));
            assert_eq!(
                latched
                    .approve_with(LIVE, foreign, &t, 0, |_| unreachable!())
                    .err(),
                Some(InvalidBinding)
            );
            assert_eq!(
                latched.observe(Live { binding, ..LIVE }),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn clockless_evidence_escalates_and_cannot_be_downgraded() {
        let mut g = guard();
        let t = record(1);
        let events = [
            (State::Revoked, None, Revoked),
            (State::Disabled, None, Disabled),
            (State::Compromised, None, Compromised),
            (State::Compromised, Some(Protection::Locked), Locked),
            (State::Disabled, Some(Protection::Immutable), Immutable),
            (State::Quarantined, Some(Protection::LegalHold), LegalHold),
        ];
        for (state, protection, reason) in events {
            let live = Live {
                state,
                protection,
                policy: Policy {
                    window_seconds: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.approve_with(live, request(&t), &t, i64::MAX, |_| unreachable!())
                    .err(),
                Some(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(
                g.observe(Live {
                    state: State::Revoked,
                    ..LIVE
                }),
                Err(reason)
            );
        }
        assert_eq!(g.observe(QUARANTINE), Err(LegalHold));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_inventory_and_usage() {
        let mut g = guard();
        let bad = Live {
            policy: Policy {
                restore_ttl_seconds: 0,
                ..POLICY
            },
            ..LIVE
        };
        let t = Tombstone {
            deleted_at: -1,
            ..record(1)
        };
        assert_eq!(g.observe(QUARANTINE), Ok(()));
        for (live, now) in [(QUARANTINE, 1), (bad, 2), (LIVE, -1), (LIVE, 8)] {
            assert_eq!(
                g.approve_with(live, request(&t), &t, now, |_| Err(Forbidden))
                    .err(),
                Some(Forbidden)
            );
        }
        assert_eq!(approve(&mut g, QUARANTINE, &t, 3).err(), Some(Quarantined));
        assert_eq!(g.last_now, 0);
        assert!(approve(&mut g, LIVE, &record(1), 0).is_ok());
        assert!(approve(&mut g, LIVE, &record(2), 0).is_ok());
        let replay = record(1);
        assert_eq!(
            g.approve_with(LIVE, request(&replay), &replay, 1, |_| Err(Forbidden))
                .err(),
            Some(Forbidden)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn exact_nonzero_pin_and_deletion_revision_are_mandatory() {
        let mut g = guard();
        let mut t = record(1);
        let good = request(&t);
        for index in 0..32 {
            let mut changed = good;
            changed.anchor_sha256[index] ^= 1;
            assert_eq!(
                g.approve_with(LIVE, changed, &t, 0, |_| Ok(())).err(),
                Some(AnchorMismatch)
            );
        }
        for (stored, presented) in [([0; 32], [7; 32]), ([7; 32], [0; 32]), ([0; 32], [0; 32])] {
            t.anchor_sha256 = stored;
            let r = Request {
                anchor_sha256: presented,
                ..good
            };
            assert_eq!(
                g.approve_with(LIVE, r, &t, 0, |_| Ok(())).err(),
                Some(AnchorMismatch)
            );
        }
        for bad in [
            record(2),
            Tombstone {
                deletion_id: 0,
                ..record(1)
            },
            Tombstone {
                deletion_id: 10,
                ..record(1)
            },
            Tombstone {
                deleted_at: -1,
                ..record(1)
            },
            Tombstone {
                deleted_at: i64::MAX,
                ..record(1)
            },
        ] {
            assert_eq!(
                g.approve_with(LIVE, good, &bad, 0, |_| Ok(())).err(),
                Some(InvalidTombstone)
            );
        }
        assert!(g.spent.is_empty());
    }

    #[test]
    fn role_inventory_is_bounded_unambiguous_and_always_replaced() {
        let mut g = guard();
        let too_many = [ORDINARY; MAX_ROLES + 1];
        let invalid: &[&[Role]] = &[
            &too_many,
            &[Role { id: 0, ..ORDINARY }],
            &[Role {
                kind: RoleKind::Unknown,
                ..ORDINARY
            }],
            &[
                ADMIN,
                Role {
                    id: ADMIN.id,
                    ..ORDINARY
                },
            ],
        ];
        for roles in invalid {
            let bad = Tombstone { roles, ..record(1) };
            assert_eq!(approve(&mut g, LIVE, &bad, 0).err(), Some(InvalidRoles));
        }
        let plan = approve(&mut g, LIVE, &record(1), 0).unwrap();
        assert!(plan.binding() == BINDING);
        assert_eq!(plan.replacement_role_ids(), [ORDINARY.id]);
        assert_eq!(plan.target(), record(1).target);
        assert_eq!(plan.deletion_id(), 9);
        let elevated = Tombstone {
            roles: &[ADMIN, PRIVILEGED],
            ..record(2)
        };
        assert!(approve(&mut g, LIVE, &elevated, 0)
            .unwrap()
            .replacement_role_ids()
            .is_empty());
    }

    #[test]
    fn invalid_live_values_never_advance_time_or_ratchet_the_floor() {
        let mut g = guard();
        let t = record(1);
        let tight = Policy {
            max_restores_per_window: 1,
            restore_ttl_seconds: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                restore_ttl_seconds: 0,
                ..tight
            },
            Policy {
                restore_ttl_seconds: i64::MAX,
                ..tight
            },
            Policy {
                max_restores_per_window: 0,
                ..tight
            },
            Policy {
                max_restores_per_window: MAX_ROWS + 1,
                ..tight
            },
            Policy {
                window_seconds: 0,
                ..tight
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..tight
            },
        ] {
            assert!(matches!(
                DirSyncSoftRestorePinGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                approve(&mut g, Live { policy, ..LIVE }, &t, 20).err(),
                Some(InvalidPolicy)
            );
        }
        let changed_window = Policy {
            window_seconds: 9,
            ..tight
        };
        assert_eq!(
            approve(
                &mut g,
                Live {
                    policy: changed_window,
                    ..LIVE
                },
                &t,
                20
            )
            .err(),
            Some(InvalidPolicy)
        );
        for now in [-1, i64::MIN, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(
                approve(
                    &mut g,
                    Live {
                        policy: tight,
                        ..LIVE
                    },
                    &t,
                    now
                )
                .err(),
                Some(InvalidClock)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 0);
        assert!(approve(&mut g, LIVE, &t, 59).is_ok());
    }

    #[test]
    fn tighter_valid_floor_survives_denial_and_expiry_is_exclusive() {
        let mut g = guard();
        let tight = Policy {
            restore_ttl_seconds: 5,
            max_restores_per_window: 1,
            ..POLICY
        };
        let t = record(1);
        assert_eq!(
            approve(
                &mut g,
                Live {
                    policy: tight,
                    ..LIVE
                },
                &t,
                5
            )
            .err(),
            Some(Expired)
        );
        assert_eq!(approve(&mut g, LIVE, &t, 4).err(), Some(InvalidClock));
        assert_eq!(approve(&mut g, LIVE, &t, 5).err(), Some(Expired));
        let recent = Tombstone {
            deleted_at: 5,
            ..record(2)
        };
        assert!(approve(&mut g, LIVE, &recent, 5).is_ok());
        let later = Tombstone {
            deleted_at: 10,
            ..record(3)
        };
        // Even when the replay TTL expires first the charge is still live.
        assert_eq!(approve(&mut g, LIVE, &later, 14).err(), Some(RestoreLimit));
        let fresh = Tombstone {
            deleted_at: 15,
            ..record(4)
        };
        assert!(approve(&mut g, LIVE, &fresh, 15).is_ok());
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn sliding_quota_and_replay_have_independent_deadlines_and_keys() {
        let mut g = guard();
        let a = record(1);
        let b = record(2);
        assert!(approve(&mut g, LIVE, &a, 0).is_ok());
        assert_eq!(approve(&mut g, LIVE, &a, 1).err(), Some(Replay));
        assert!(approve(&mut g, LIVE, &b, 3).is_ok());
        let again = Tombstone {
            deletion_id: 10,
            deleted_at: 4,
            ..record(1)
        };
        assert_eq!(approve(&mut g, LIVE, &again, 9).err(), Some(RestoreLimit));
        assert_eq!(approve(&mut g, LIVE, &a, 10).err(), Some(Replay));
        assert!(approve(&mut g, LIVE, &again, 10).is_ok());
        assert_eq!(
            approve(&mut g, LIVE, &record(3), 12).err(),
            Some(RestoreLimit)
        );
        assert!(approve(&mut g, LIVE, &record(3), 13).is_ok());
        assert_eq!(g.spent.len(), 4);
        assert_eq!(approve(&mut g, LIVE, &a, 60).err(), Some(Expired));
        assert_eq!(g.spent.len(), 1);
        assert_eq!(approve(&mut g, LIVE, &again, 64).err(), Some(Expired));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn full_history_never_evicts_live_pins_to_make_room() {
        let mut g = guard();
        g.spent = (1..=MAX_ROWS)
            .map(|id| Spent {
                target: ActorId::new(i64::try_from(id).unwrap()).unwrap(),
                deletion_id: 9,
                deleted_at: 0,
                charged_until: 10,
            })
            .collect();
        let fresh = Tombstone {
            deleted_at: 59,
            ..record(i64::MAX)
        };
        assert_eq!(approve(&mut g, LIVE, &fresh, 59).err(), Some(HistoryFull));
        assert_eq!(approve(&mut g, LIVE, &record(1), 59).err(), Some(Replay));
        assert!(approve(&mut g, LIVE, &fresh, 60).is_ok());
        assert_eq!(g.spent.len(), 1);
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|s| (*s).to_owned()).collect()
    }

    fn approver<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Approver<'a> {
        let session = (ActorId::new(8).unwrap(), Generation(2));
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
            global_write: false,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn requires_direct_session_and_one_tenant_role_without_splicing() {
        let classes = set(&["security"]);
        let permissions = set(&["users.read", "identity.write"]);
        let valid = approver(&classes, &permissions);
        let tenant = BINDING.tenant_id;
        assert_eq!(valid.authorize(tenant), Ok(()));
        let stale = (valid.user.0, Generation(0));
        for bad in [
            Approver {
                user: stale,
                admin: stale,
                ..valid
            },
            Approver {
                admin: (valid.user.0, Generation(1)),
                ..valid
            },
            Approver {
                admin: (ActorId::new(9).unwrap(), valid.user.1),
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
            Approver {
                admin_scope: Some(8),
                ..valid
            },
            Approver {
                admin_scope: None,
                ..valid
            },
            Approver { roles: 0, ..valid },
            Approver { roles: 2, ..valid },
            Approver {
                global_write: true,
                ..valid
            },
            Approver {
                unconfined: false,
                ..valid
            },
            Approver {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(bad.authorize(tenant), Err(Forbidden));
        }
    }

    #[test]
    fn security_class_and_permission_subset_are_exact() {
        let security = set(&["security"]);
        let all = set(SECURITY_PERMISSIONS);
        let tenant = BINDING.tenant_id;
        assert_eq!(approver(&security, &all).authorize(tenant), Ok(()));
        assert_eq!(
            approver(&security, &set(&crate::IDENTITY_WRITE)).authorize(tenant),
            Ok(())
        );
        for classes in [set(&[]), set(&["system"]), set(&["security", "audit"])] {
            assert_eq!(approver(&classes, &all).authorize(tenant), Err(Forbidden));
        }
        for grants in [
            set(&["users.read"]),
            set(&["identity.write", "users.impersonate"]),
            set(&["identity.write", "audit.read"]),
            set(&["identity.write", "users.delete"]),
            set(&["identity.write", "identity.write.extra"]),
        ] {
            assert_eq!(
                approver(&security, &grants).authorize(tenant),
                Err(Forbidden)
            );
        }
        for invalid in [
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
            let grants = set(&["identity.write", &format!("users.read{invalid}")]);
            assert_eq!(
                approver(&security, &grants).authorize(tenant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn permissions_match_the_security_column_of_perm_classes() {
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
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }
}
