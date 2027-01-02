//! Administrative Recoverable Items preflight. Keep one guard per trusted
//! binding across retries and restore durable fences before use after restart.
//! Recheck under the reducer's write lock. A denial always keeps the original.
//! Internal preservation and post-release sweeps are separate operations.
#![forbid(unsafe_code)]

pub use crate::mailbox_quota_warn_guard::{Binding, State, MAX_QUOTA_BYTES};
pub use crate::recoverable_items::{Folder, QuotaStatus, Usage};
use crate::recoverable_items::{Item, Quota};
use crate::retention_tag_assign::MAX_RETENTION_DAYS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_RETENTION_SECONDS: u64 = MAX_RETENTION_DAYS as u64 * 86_400;
const MAX_ROLES: usize = 256;

// System entries (including shared grants) of admin-identity's private
// PERM_CLASSES. Reject an unclassifiable or foreign-class grant on any role.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub warning_bytes: u64,
    pub quota_bytes: u64,
    pub retention_seconds: u64,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Add {
        folder: Folder,
        bytes: u64,
    },
    /// Use the original deletion or version capture time, even after a move.
    HardPurge {
        folder: Folder,
        bytes: u64,
        deleted_at: i64,
    },
}

/// Resolve the operation, item facts and usage for this binding on the server.
/// Forward positive evidence even on partial reads. Only explicit negatives
/// establish clearance. Include all matching holds in the two hold lookups.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    pub litigation_hold: Option<bool>,
    pub discovery_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    pub usage: Option<Usage>,
    pub operation: Option<Operation>,
}

/// Internal categories only. Give untrusted callers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidSize,
    Overflow,
    QuotaReached,
    RestrictedFolder,
    RetentionActive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Decision {
    AdmitCopy(QuotaStatus),
    /// No capacity credit before the reducer commits the deletion.
    PurgeEligible,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        binding: Binding,
        permission: &str,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "system";
        if self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || !self.direct
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=MAX_ROLES).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.iter().all(|p| SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(permission)
            // Another unconfined role cannot lift this permission's OU limit.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct RecoverablePurgesCapGuard {
    binding: Binding,
    ceiling_bytes: u64,
    held_floor: u64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl RecoverablePurgesCapGuard {
    /// Pin the tenant's provisioned ceiling. ActorId and MailboxId are positive
    /// by construction. Releasing a fence or lowering the retention floor
    /// requires a fresh generation.
    pub fn new(binding: Binding, ceiling_bytes: u64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if !(2..=MAX_QUOTA_BYTES).contains(&ceiling_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_bytes,
            held_floor: 0,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record matching terminal evidence even without a clock or session.
    /// Stronger protections supersede weaker ones. Success grants no access.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let held = live.litigation_hold == Some(true) || live.discovery_hold == Some(true);
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, now, |binding, permission| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, permission, |wanted| admin.global_any(wanted))
        })
    }

    fn check(
        &mut self,
        live: &Snapshot,
        now: i64,
        authorize: impl FnOnce(Binding, &str) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.litigation_hold != Some(false)
            || live.discovery_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..policy.quota_bytes).contains(&policy.warning_bytes)
            || policy.quota_bytes > self.ceiling_bytes
            || !(1..=MAX_RETENTION_SECONDS).contains(&policy.retention_seconds)
            || policy.retention_seconds < self.held_floor
        {
            return Err(Denial::InvalidPolicy);
        }

        let mut usage = live.usage.ok_or(Denial::Unavailable)?;
        let operation = live.operation.ok_or(Denial::Unavailable)?;
        let (folder, bytes) = match operation {
            Operation::Add { folder, bytes } | Operation::HardPurge { folder, bytes, .. } => {
                (folder, bytes)
            }
        };
        if bytes == 0 {
            return Err(Denial::InvalidSize);
        }
        if usage.total_bytes().map_err(|_| Denial::Overflow)? > MAX_QUOTA_BYTES {
            return Err(Denial::InvalidSize);
        }
        let stored = match folder {
            Folder::Purges => &mut usage.purges,
            Folder::DiscoveryHolds => &mut usage.discovery_holds,
            Folder::Deletions => &mut usage.deletions,
            Folder::Versions => &mut usage.versions,
            Folder::SubstrateHolds => return Err(Denial::RestrictedFolder),
        };
        let decision = match operation {
            Operation::Add { .. } => {
                *stored = stored.checked_add(bytes).ok_or(Denial::Overflow)?;
                let quota = Quota::new(policy.warning_bytes, policy.quota_bytes)
                    .map_err(|_| Denial::InvalidPolicy)?;
                let status = quota.evaluate(usage, 0).map_err(|_| Denial::Overflow)?;
                let [permission] = crate::USERS_CREATE;
                authorize(self.binding, permission)?;
                if status == QuotaStatus::QuotaReached {
                    Err(Denial::QuotaReached)
                } else {
                    Ok(Decision::AdmitCopy(status))
                }
            }
            Operation::HardPurge { deleted_at, .. } => {
                if folder == Folder::DiscoveryHolds {
                    return Err(Denial::RestrictedFolder);
                }
                if bytes > *stored {
                    return Err(Denial::InvalidSize);
                }
                if !(0..=now).contains(&deleted_at) {
                    return Err(Denial::InvalidTime);
                }
                let [permission] = crate::USERS_DELETE;
                authorize(self.binding, permission)?;
                let item = Item { folder, deleted_at };
                if item.expired(now, policy.retention_seconds) {
                    Ok(Decision::PurgeEligible)
                } else {
                    Err(Denial::RetentionActive)
                }
            }
        };
        // A valid, authorized observation still establishes the retention
        // minimum when the policy itself prevents this write.
        self.held_floor = policy.retention_seconds;
        if decision.is_ok() {
            self.last_now = now;
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;
    use Denial::*;
    use Folder::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 11,
            mailbox_id: MailboxId::new(33).unwrap(),
            actor_id: ActorId::new(22).unwrap(),
            generation: Generation(4),
        }
    }

    fn guard() -> RecoverablePurgesCapGuard {
        RecoverablePurgesCapGuard::new(binding(), 100).unwrap()
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            state: State::Active,
            litigation_hold: Some(false),
            discovery_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(Policy {
                binding: binding(),
                warning_bytes: 80,
                quota_bytes: 100,
                retention_seconds: 10,
            }),
            usage: Some(Usage {
                purges: 20,
                discovery_holds: 10,
                deletions: 15,
                versions: 20,
                substrate_holds: 5,
            }),
            operation: Some(Operation::HardPurge {
                folder: Purges,
                bytes: 20,
                deleted_at: 0,
            }),
        }
    }

    fn allow(_: Binding, _: &str) -> Result<(), Denial> {
        Ok(())
    }

    #[test]
    fn binding_precedes_observation_and_existing_latches() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                RecoverablePurgesCapGuard::new(invalid, 100),
                Err(Forbidden)
            ));
        }
        for foreign in [
            Binding { tenant_id: 12, ..b },
            Binding {
                mailbox_id: MailboxId::new(34).unwrap(),
                ..b
            },
            Binding {
                actor_id: ActorId::new(23).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Snapshot {
                binding: foreign,
                litigation_hold: Some(true),
                ..live()
            };
            assert_eq!(g.observe(&other), Err(Forbidden));
            assert_eq!(g.observe(&live()), Ok(()));
            assert_eq!(
                g.observe(&Snapshot {
                    locked: Some(true),
                    ..live()
                }),
                Err(Locked)
            );
            assert_eq!(g.check(&other, -1, allow), Err(Forbidden));
            assert_eq!(g.observe(&live()), Err(Locked));
        }
    }

    #[test]
    fn terminal_priority_survives_bad_clock_missing_policy_and_failed_auth() {
        let mut evidence = Snapshot {
            state: State::Revoked,
            policy: None,
            usage: None,
            operation: None,
            ..live()
        };
        let mut prior = guard();
        for reason in [Revoked, Locked, Immutable, LegalHold] {
            match reason {
                Locked => evidence.locked = Some(true),
                Immutable => evidence.immutable = Some(true),
                LegalHold => evidence.litigation_hold = Some(true),
                _ => {}
            }
            let mut g = guard();
            assert_eq!(
                g.check(&evidence, i64::MAX, |_, _| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.check(&live(), 10, allow), Err(reason));
            let transient = Snapshot {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(g.check(&transient, -1, allow), Err(reason));
            assert_eq!(prior.observe(&evidence), Err(reason));
            assert_eq!(prior.observe(&live()), Err(reason));
        }
        let discovery = Snapshot {
            litigation_hold: None,
            discovery_hold: Some(true),
            ..live()
        };
        let mut g = guard();
        assert_eq!(
            g.check(&discovery, 10, |_, _| Err(Forbidden)),
            Err(LegalHold)
        );
        assert_eq!(g.observe(&live()), Err(LegalHold));
    }

    #[test]
    fn incomplete_reads_and_quarantine_deny_only_the_current_attempt() {
        let mut g = guard();
        for partial in [
            Snapshot {
                state: State::Quarantined,
                ..live()
            },
            Snapshot {
                state: State::Unavailable,
                ..live()
            },
            Snapshot {
                litigation_hold: None,
                ..live()
            },
            Snapshot {
                discovery_hold: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                usage: None,
                ..live()
            },
            Snapshot {
                operation: None,
                ..live()
            },
        ] {
            assert_eq!(g.check(&partial, 50, allow), Err(Unavailable));
        }
        assert_eq!(g.check(&live(), 10, allow), Ok(Decision::PurgeEligible));
    }

    #[test]
    fn invalid_inputs_never_advance_the_clock_or_retention_floor() {
        for ceiling in [0, 1, u64::MAX] {
            assert!(matches!(
                RecoverablePurgesCapGuard::new(binding(), ceiling),
                Err(InvalidPolicy)
            ));
        }
        let mut g = guard();
        let p = live().policy.unwrap();
        let mut other = p.binding;
        other.tenant_id = 12;
        for policy in [
            None,
            Some(Policy {
                binding: other,
                ..p
            }),
            Some(Policy {
                warning_bytes: 0,
                ..p
            }),
            Some(Policy {
                warning_bytes: 100,
                ..p
            }),
            Some(Policy {
                quota_bytes: 0,
                ..p
            }),
            Some(Policy {
                quota_bytes: 101,
                retention_seconds: 60,
                ..p
            }),
            Some(Policy {
                retention_seconds: 0,
                ..p
            }),
            Some(Policy {
                retention_seconds: u64::MAX,
                ..p
            }),
        ] {
            assert_eq!(
                g.check(&Snapshot { policy, ..live() }, 99, allow),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                g.check(&live(), now, |_, _| unreachable!()),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.check(&live(), 90, |_, _| Err(Forbidden)), Err(Forbidden));
        assert_eq!((g.last_now, g.held_floor), (0, 0));
        assert_eq!(g.check(&live(), 10, allow), Ok(Decision::PurgeEligible));
        let weaker = Snapshot {
            policy: Some(Policy {
                retention_seconds: 9,
                ..p
            }),
            ..live()
        };
        assert_eq!(g.check(&weaker, 20, allow), Err(InvalidPolicy));
        assert_eq!(g.check(&live(), 9, allow), Err(InvalidTime));
        assert_eq!((g.last_now, g.held_floor), (10, 10));
    }

    #[test]
    fn refused_purge_cannot_retry_with_a_shorter_retention_window() {
        let mut g = guard();
        let mut longer = live();
        longer.policy.as_mut().unwrap().retention_seconds = 20;
        assert_eq!(g.check(&longer, 10, allow), Err(RetentionActive));
        assert_eq!(g.check(&live(), 11, allow), Err(InvalidPolicy));
        assert_eq!(g.check(&longer, 20, allow), Ok(Decision::PurgeEligible));
    }

    #[test]
    fn copies_charge_the_shared_store_including_substrate_at_inclusive_limits() {
        for folder in [Purges, DiscoveryHolds, Versions, Deletions] {
            let mut g = guard();
            let mut add = |bytes| {
                let operation = Some(Operation::Add { folder, bytes });
                g.check(
                    &Snapshot {
                        operation,
                        ..live()
                    },
                    0,
                    |_, permission| {
                        assert_eq!(permission, "users.create");
                        Ok(())
                    },
                )
            };
            assert_eq!(add(0), Err(InvalidSize));
            assert_eq!(add(9), Ok(Decision::AdmitCopy(QuotaStatus::BelowWarning)));
            assert_eq!(add(10), Ok(Decision::AdmitCopy(QuotaStatus::Warning)));
            assert_eq!(add(29), Ok(Decision::AdmitCopy(QuotaStatus::Warning)));
            assert_eq!(add(30), Err(QuotaReached));
            assert_eq!(add(31), Err(QuotaReached));
            assert_eq!(add(u64::MAX), Err(Overflow));
            assert_eq!(add(u64::MAX - 69), Err(Overflow));
        }
    }

    #[test]
    fn stored_usage_must_fit_signed_storage_before_authorization() {
        let mut g = guard();
        let mut snapshot = live();
        let mut usage = Usage {
            purges: 20,
            versions: MAX_QUOTA_BYTES - 19,
            ..Usage::default()
        };
        snapshot.usage = Some(usage);
        let copy = Snapshot {
            operation: Some(Operation::Add {
                folder: Versions,
                bytes: 1,
            }),
            ..snapshot
        };
        for invalid in [snapshot, copy] {
            assert_eq!(
                g.check(&invalid, 10, |_, _| unreachable!()),
                Err(InvalidSize)
            );
            assert_eq!((g.last_now, g.held_floor), (0, 0));
        }
        usage.versions -= 1;
        snapshot.usage = Some(usage);
        assert_eq!(g.check(&snapshot, 10, allow), Ok(Decision::PurgeEligible));
    }

    #[test]
    fn hard_purge_requires_expiry_and_real_bytes_in_an_eligible_folder() {
        let mut g = guard();
        let mut purge = |folder, bytes, deleted_at| {
            let operation = Some(Operation::HardPurge {
                folder,
                bytes,
                deleted_at,
            });
            g.check(
                &Snapshot {
                    operation,
                    ..live()
                },
                10,
                |_, permission| {
                    assert_eq!(permission, "users.delete");
                    Ok(())
                },
            )
        };
        assert_eq!(purge(Purges, 0, 0), Err(InvalidSize));
        assert_eq!(purge(Purges, 21, 0), Err(InvalidSize));
        assert_eq!(purge(DiscoveryHolds, 1, 0), Err(RestrictedFolder));
        assert_eq!(purge(SubstrateHolds, 1, 0), Err(RestrictedFolder));
        for folder in [Purges, Deletions, Versions] {
            assert_eq!(purge(folder, 1, -1), Err(InvalidTime));
            assert_eq!(purge(folder, 1, 11), Err(InvalidTime));
            assert_eq!(purge(folder, 1, 1), Err(RetentionActive));
            assert_eq!(purge(folder, 1, 0), Ok(Decision::PurgeEligible));
        }
        let mut full = live();
        full.usage.as_mut().unwrap().versions = u64::MAX;
        assert_eq!(g.check(&full, 20, |_, _| unreachable!()), Err(Overflow));
        assert_eq!(g.last_now, 10);
    }

    #[test]
    fn system_grants_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_direct_same_tenant_single_class_authority_can_use_exact_grants() {
        let b = binding();
        let set = |values: &[&str]| {
            values
                .iter()
                .map(|v| v.to_string())
                .collect::<BTreeSet<_>>()
        };
        let valid = Access {
            user: (b.actor_id, b.generation),
            admin: (b.actor_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(&set(&["system"])),
            permissions: &set(&["users.read", "users.delete"]),
        };
        let check =
            |access: Access<'_>| access.require_direct_user(b, "users.delete", |_| unreachable!());
        assert_eq!(check(valid), Ok(()));
        let stale = (b.actor_id, Generation(0));
        let other = (ActorId::new(23).unwrap(), b.generation);
        for invalid in [
            Access {
                user: other,
                admin: other,
                ..valid
            },
            Access {
                user: stale,
                admin: stale,
                ..valid
            },
            Access {
                admin: stale,
                ..valid
            },
            Access {
                user: stale,
                ..valid
            },
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(12),
                ..valid
            },
            Access {
                direct: false,
                ..valid
            },
            Access {
                admin_scope: Some(12),
                ..valid
            },
            Access { roles: 0, ..valid },
            Access {
                roles: MAX_ROLES + 1,
                ..valid
            },
            Access {
                unconfined: false,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
            Access {
                classes: Some(&set(&[])),
                ..valid
            },
            Access {
                classes: Some(&set(&["security"])),
                ..valid
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..valid
            },
            Access {
                permissions: &set(&["users.create"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.delete.extra"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.delete", "users.impersonate"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.delete", "audit.read"]),
                ..valid
            },
        ] {
            assert_eq!(check(invalid), Err(Forbidden));
        }
        for restricted in [
            Access { roles: 2, ..valid },
            Access {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(
                restricted.require_direct_user(b, "users.delete", |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                restricted.require_direct_user(b, "users.delete", |p| p == ["users.delete"]),
                Ok(())
            );
        }
    }
}
