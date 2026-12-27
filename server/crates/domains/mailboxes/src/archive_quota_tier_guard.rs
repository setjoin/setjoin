//! Online Archive quota preflight. Keep one guard per directory binding across
//! requests. Supply trusted live rows and recheck reach, holds, usage and the
//! complete tenant inventory under the reducer's write lock. Restore durable
//! fences before serving a binding after restart. This guard does no I/O.
//!
//! Migration here is a primary-to-archive copy only. It grants neither job
//! control nor source removal. An expansion is an absolute proposal against
//! the observed policy, never space available to the operation that triggered it.
#![forbid(unsafe_code)]

use crate::archive_mailbox_policy::{Binding, Mailbox, State};
use crate::mailbox_quota::Disposition;
use crate::recoverable_items::Hold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::HashSet;

pub const MAX_ARCHIVES_PER_TENANT: usize = 50_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub warning_bytes: u64,
    pub prohibit_send_bytes: u64,
    pub hard_cap_bytes: u64,
    /// At warning, advance all three limits by one whole step. None is fixed.
    pub expand_by_bytes: Option<u64>,
}

#[derive(Clone, Copy)]
pub struct Reservation {
    pub archive: Mailbox,
    pub hard_cap_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct TenantBudget<'a> {
    pub tenant_id: i64,
    pub ceiling_bytes: u64,
    /// Budget for the sum of reserved hard caps, including disabled archives.
    pub total_bytes: u64,
    pub max_archives: usize,
    /// Exclude only the target. None means an incomplete inventory.
    pub others: Option<&'a [Reservation]>,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    /// Aggregate protection on this binding. Only Some(Hold::None) is clear.
    pub hold: Option<Hold>,
    pub policy: Policy,
    pub used_bytes: u64,
    pub confirmed_capacity_bytes: u64,
    pub primary_used_bytes: u64,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Inspect,
    Send { sent_copy_bytes: u64 },
    Migrate { source: Mailbox, bytes: u64 },
    ChangePolicy(Policy),
    Purge { bytes: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    LegalHold,
    UnknownHold,
    InvalidTime,
    Inactive,
    InvalidPolicy,
    InvalidUsage,
    Overflow,
    IncompleteInventory,
    TenantLimit,
    AllocationFailed,
    SendProhibited,
    HardCap,
    InsufficientCapacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Expansion {
    None,
    AtCeiling,
    TenantLimit,
    Proposed(Policy),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    pub disposition: Disposition,
    pub expansion: Expansion,
    /// Preserve protection on any admitted copy.
    pub held: bool,
}

pub struct ArchiveQuotaGuard {
    binding: Binding,
    held: bool,
    held_floor: Option<Policy>,
    revoked: bool,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent: Option<&str>,
) -> Result<(), Denial> {
    if user != admin
        || user.1 == Generation(0)
        || guest
        || impersonator.is_some()
        || agent.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl ArchiveQuotaGuard {
    /// Bind to an independently resolved directory pair, never request IDs.
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        let Binding {
            primary,
            archive,
            generation,
        } = binding;
        if primary.tenant_id <= 0
            || archive.tenant_id != primary.tenant_id
            || primary.mailbox_id <= 0
            || archive.mailbox_id <= 0
            || primary == archive
            || generation == 0
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            held: false,
            held_floor: None,
            revoked: false,
        })
    }

    /// Require the same live direct session and an exact tenant grant. Purge
    /// follows mailbox lifecycle permissions. Archive imports are mailbox writes.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot,
        budget: TenantBudget<'_>,
        operation: Operation,
        now: i64,
    ) -> Result<Decision, Denial> {
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        let tenant = self.binding.archive.tenant_id;
        let assignments = admin.role_group_ids().len();
        if user.domain_id() != Some(tenant) || !admin.is_unconfined() || assignments == 0 {
            return Err(Denial::Forbidden);
        }
        let [permission] = operation.permission();
        if assignments > 1 && !admin.global_any(&[permission]) {
            return Err(Denial::Forbidden);
        }
        let proof = admin
            .require_permission(permission)
            .map_err(|_| Denial::Forbidden)?;
        require_scope(
            tenant,
            proof.enforced_domain_scope(),
            proof.sod_enforced(),
            admin.active_sod_classes().contains("system"),
        )?;
        if proof.enforced_domain_scope().is_none() && !admin.global_any(&[permission]) {
            return Err(Denial::Forbidden);
        }
        self.check(live, budget, operation, now)
    }

    fn enforce_fences(
        &mut self,
        live: Snapshot,
        ceiling_bytes: u64,
        operation: Operation,
    ) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        // Only matching evidence can tighten these fences. Even a failed
        // observation must keep them, independently of clock and policy.
        self.revoked |= live.state == State::Revoked;
        self.held |= matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if self.held {
            let live_valid = live.policy.validate(ceiling_bytes).is_ok();
            if let Some(floor) = self.held_floor {
                if live.policy.shrinks(floor) {
                    return Err(Denial::LegalHold);
                }
                if live_valid {
                    self.held_floor = Some(live.policy);
                }
            } else if live_valid {
                self.held_floor = Some(live.policy);
            }
            match operation {
                Operation::Purge { .. } => return Err(Denial::LegalHold),
                Operation::ChangePolicy(next)
                    if next.shrinks(live.policy)
                        || self.held_floor.is_some_and(|floor| next.shrinks(floor)) =>
                {
                    return Err(Denial::LegalHold);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn check(
        &mut self,
        live: Snapshot,
        budget: TenantBudget<'_>,
        operation: Operation,
        now: i64,
    ) -> Result<Decision, Denial> {
        if budget.tenant_id != self.binding.archive.tenant_id
            || matches!(operation, Operation::Migrate { source, .. } if source != self.binding.primary)
        {
            return Err(Denial::Forbidden);
        }
        self.enforce_fences(live, budget.ceiling_bytes, operation)?;
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active {
            return Err(Denial::Inactive);
        }
        live.hold.ok_or(Denial::UnknownHold)?;
        live.policy.validate(budget.ceiling_bytes)?;
        if live.confirmed_capacity_bytes == 0 || live.used_bytes > live.confirmed_capacity_bytes {
            return Err(Denial::InvalidUsage);
        }

        let mut policy = live.policy;
        let added = match operation {
            Operation::Inspect => 0,
            Operation::Send { sent_copy_bytes } => sent_copy_bytes,
            Operation::Migrate { bytes, .. } => {
                if bytes == 0 || bytes > live.primary_used_bytes {
                    return Err(Denial::InvalidUsage);
                }
                bytes
            }
            Operation::ChangePolicy(next) => {
                next.validate(budget.ceiling_bytes)?;
                if next.hard_cap_bytes <= live.used_bytes {
                    return Err(Denial::HardCap);
                }
                policy = next;
                0
            }
            Operation::Purge { bytes } => {
                if bytes == 0 || bytes > live.used_bytes {
                    return Err(Denial::InvalidUsage);
                }
                // Never credit uncommitted reclamation.
                0
            }
        };
        let projected = live.used_bytes.checked_add(added).ok_or(Denial::Overflow)?;
        let disposition = policy.disposition(projected);
        if matches!(
            operation,
            Operation::Send { .. } | Operation::Migrate { .. }
        ) {
            if disposition == Disposition::DenyAll {
                return Err(Denial::HardCap);
            }
            if matches!(operation, Operation::Send { .. }) && disposition == Disposition::DenySend {
                return Err(Denial::SendProhibited);
            }
            if projected > live.confirmed_capacity_bytes {
                return Err(Denial::InsufficientCapacity);
            }
        }
        let candidate = if disposition == Disposition::Allow
            || matches!(
                operation,
                Operation::Purge { .. } | Operation::ChangePolicy(_)
            ) {
            Expansion::None
        } else {
            policy.expansion(budget.ceiling_bytes)?
        };
        let available = budget.available(self.binding)?;
        if policy.hard_cap_bytes > available {
            return Err(Denial::TenantLimit);
        }
        let expansion = match candidate {
            Expansion::Proposed(next) if next.hard_cap_bytes > available => Expansion::TenantLimit,
            _ => candidate,
        };
        Ok(Decision {
            disposition,
            expansion,
            held: self.held,
        })
    }
}

fn require_scope(tenant: i64, scope: Option<i64>, sod: bool, system: bool) -> Result<(), Denial> {
    if scope.is_some_and(|id| id != tenant) || (sod && !system) {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Operation {
    fn permission(self) -> [&'static str; 1] {
        match self {
            Self::Purge { .. } => crate::USERS_DELETE,
            Self::Inspect | Self::Send { .. } | Self::Migrate { .. } | Self::ChangePolicy(_) => {
                crate::USERS_CREATE
            }
        }
    }
}

impl Policy {
    fn validate(self, ceiling: u64) -> Result<(), Denial> {
        if self.warning_bytes == 0
            || self.warning_bytes >= self.prohibit_send_bytes
            || self.prohibit_send_bytes >= self.hard_cap_bytes
            || self.hard_cap_bytes > ceiling
            || self
                .expand_by_bytes
                .is_some_and(|step| step == 0 || step > ceiling)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn shrinks(self, current: Self) -> bool {
        self.warning_bytes < current.warning_bytes
            || self.prohibit_send_bytes < current.prohibit_send_bytes
            || self.hard_cap_bytes < current.hard_cap_bytes
            || self.expand_by_bytes < current.expand_by_bytes
    }

    fn disposition(self, used: u64) -> Disposition {
        if used >= self.hard_cap_bytes {
            Disposition::DenyAll
        } else if used >= self.prohibit_send_bytes {
            Disposition::DenySend
        } else if used >= self.warning_bytes {
            Disposition::Warn
        } else {
            Disposition::Allow
        }
    }

    fn expansion(self, ceiling: u64) -> Result<Expansion, Denial> {
        let Some(step) = self.expand_by_bytes else {
            return Ok(Expansion::None);
        };
        if self.hard_cap_bytes == ceiling {
            return Ok(Expansion::AtCeiling);
        }
        let grow = |n: u64| n.checked_add(step).ok_or(Denial::Overflow);
        let hard_cap_bytes = grow(self.hard_cap_bytes)?;
        if hard_cap_bytes > ceiling {
            return Ok(Expansion::AtCeiling);
        }
        Ok(Expansion::Proposed(Self {
            warning_bytes: grow(self.warning_bytes)?,
            prohibit_send_bytes: grow(self.prohibit_send_bytes)?,
            hard_cap_bytes,
            ..self
        }))
    }
}

impl TenantBudget<'_> {
    fn available(self, binding: Binding) -> Result<u64, Denial> {
        if !(1..=MAX_ARCHIVES_PER_TENANT).contains(&self.max_archives)
            || self.ceiling_bytes > self.total_bytes
        {
            return Err(Denial::InvalidPolicy);
        }
        let others = self.others.ok_or(Denial::IncompleteInventory)?;
        if others.len() >= self.max_archives {
            return Err(Denial::TenantLimit);
        }
        let mut reserved = 0_u64;
        for row in others {
            if row.archive.tenant_id != self.tenant_id
                || row.archive.mailbox_id <= 0
                || row.archive == binding.primary
                || row.archive == binding.archive
                || !(1..=self.ceiling_bytes).contains(&row.hard_cap_bytes)
            {
                return Err(Denial::IncompleteInventory);
            }
            reserved = reserved
                .checked_add(row.hard_cap_bytes)
                .ok_or(Denial::Overflow)?;
        }
        let remaining = self
            .total_bytes
            .checked_sub(reserved)
            .ok_or(Denial::TenantLimit)?;
        let mut seen = HashSet::new();
        seen.try_reserve(others.len())
            .map_err(|_| Denial::AllocationFailed)?;
        if others
            .iter()
            .any(|row| !seen.insert(row.archive.mailbox_id))
        {
            return Err(Denial::IncompleteInventory);
        }
        Ok(remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::*;

    const PRIMARY: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 2,
    };
    const BINDING: Binding = Binding {
        primary: PRIMARY,
        archive: Mailbox {
            mailbox_id: 3,
            ..PRIMARY
        },
        generation: 1,
    };
    const POLICY: Policy = Policy {
        warning_bytes: 80,
        prohibit_send_bytes: 90,
        hard_cap_bytes: 100,
        expand_by_bytes: Some(20),
    };
    const BIGGER: Policy = Policy {
        warning_bytes: 100,
        prohibit_send_bytes: 110,
        hard_cap_bytes: 120,
        ..POLICY
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        state: State::Active,
        hold: Some(Hold::None),
        policy: POLICY,
        used_bytes: 79,
        confirmed_capacity_bytes: 100,
        primary_used_bytes: 25,
    };
    const OTHER: Reservation = Reservation {
        archive: Mailbox {
            mailbox_id: 4,
            ..PRIMARY
        },
        hard_cap_bytes: 80,
    };
    const BUDGET: TenantBudget<'static> = TenantBudget {
        tenant_id: 1,
        ceiling_bytes: 120,
        total_bytes: 200,
        max_archives: 2,
        others: Some(&[OTHER]),
    };

    fn guard() -> ArchiveQuotaGuard {
        ArchiveQuotaGuard::new(BINDING).expect("valid binding")
    }

    fn migrate(bytes: u64) -> Operation {
        Migrate {
            source: PRIMARY,
            bytes,
        }
    }

    #[test]
    fn direct_same_session_exact_grant_and_system_class_only() {
        let actor = ActorId::new(7).expect("positive");
        let other = ActorId::new(8).expect("positive");
        let user = (actor, Generation(1));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (admin, guest, impersonator, agent) in [
            ((other, Generation(1)), false, None, None),
            ((actor, Generation(2)), false, None, None),
            (user, true, None, None),
            (user, false, Some(other), None),
            (user, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(user, admin, guest, impersonator, agent),
                Err(Denial::Forbidden)
            );
        }
        let stale = (actor, Generation(0));
        assert_eq!(
            require_direct_user(stale, stale, false, None, None),
            Err(Denial::Forbidden)
        );
        assert_eq!(ChangePolicy(BIGGER).permission(), ["users.create"]);
        assert_eq!(migrate(1).permission(), ["users.create"]);
        assert_eq!(Purge { bytes: 1 }.permission(), ["users.delete"]);
        assert_eq!(
            require_scope(1, Some(2), false, true),
            Err(Denial::Forbidden)
        );
        assert_eq!(require_scope(1, None, false, true), Ok(()));
        assert_eq!(
            require_scope(1, Some(1), true, false),
            Err(Denial::Forbidden)
        );
        assert_eq!(require_scope(1, Some(1), true, true), Ok(()));
    }

    #[test]
    fn inclusive_tiers_and_one_whole_step_never_grant_pending_capacity() -> Result<(), Denial> {
        let mut g = guard();
        assert_eq!(
            g.check(LIVE, BUDGET, Inspect, 0)?,
            Decision {
                disposition: Disposition::Allow,
                expansion: Expansion::None,
                held: false,
            }
        );
        let warning = g.check(LIVE, BUDGET, migrate(1), 0)?;
        assert_eq!(warning.disposition, Disposition::Warn);
        assert_eq!(warning.expansion, Expansion::Proposed(BIGGER));
        assert_eq!(g.check(LIVE, BUDGET, migrate(1), 0)?, warning);
        assert_eq!(
            g.check(LIVE, BUDGET, migrate(11), 0)?.disposition,
            Disposition::DenySend
        );
        assert_eq!(
            g.check(
                LIVE,
                BUDGET,
                Send {
                    sent_copy_bytes: 11
                },
                0
            ),
            Err(Denial::SendProhibited)
        );
        assert_eq!(g.check(LIVE, BUDGET, migrate(21), 0), Err(Denial::HardCap));
        let tight = Snapshot {
            confirmed_capacity_bytes: 80,
            ..LIVE
        };
        assert_eq!(
            g.check(tight, BUDGET, migrate(2), 0),
            Err(Denial::InsufficientCapacity)
        );
        let full = Snapshot {
            used_bytes: 100,
            ..LIVE
        };
        assert_eq!(
            g.check(full, BUDGET, Inspect, 0)?.disposition,
            Disposition::DenyAll
        );
        assert_eq!(
            g.check(full, BUDGET, Purge { bytes: 25 }, 0)?.disposition,
            Disposition::DenyAll
        );
        Ok(())
    }

    #[test]
    fn validates_both_policies_without_clamping_or_partial_growth() -> Result<(), Denial> {
        for policy in [
            Policy {
                warning_bytes: 0,
                ..POLICY
            },
            Policy {
                warning_bytes: 90,
                ..POLICY
            },
            Policy {
                prohibit_send_bytes: 100,
                ..POLICY
            },
            Policy {
                hard_cap_bytes: 89,
                ..POLICY
            },
            Policy {
                hard_cap_bytes: 121,
                ..POLICY
            },
            Policy {
                expand_by_bytes: Some(0),
                ..POLICY
            },
            Policy {
                expand_by_bytes: Some(121),
                ..POLICY
            },
        ] {
            let bad = Snapshot { policy, ..LIVE };
            assert_eq!(
                guard().check(bad, BUDGET, Inspect, 0),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                guard().check(LIVE, BUDGET, ChangePolicy(policy), 0),
                Err(Denial::InvalidPolicy)
            );
        }
        let near = TenantBudget {
            ceiling_bytes: 119,
            ..BUDGET
        };
        assert_eq!(
            guard().check(LIVE, near, migrate(1), 0)?.expansion,
            Expansion::AtCeiling
        );
        let fixed = Snapshot {
            policy: Policy {
                expand_by_bytes: None,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            guard().check(fixed, BUDGET, migrate(1), 0)?.expansion,
            Expansion::None
        );
        let small = Policy {
            warning_bytes: 60,
            prohibit_send_bytes: 70,
            hard_cap_bytes: 79,
            ..POLICY
        };
        assert_eq!(
            guard().check(LIVE, BUDGET, ChangePolicy(small), 0),
            Err(Denial::HardCap)
        );
        Ok(())
    }

    #[test]
    fn hold_survives_bad_clock_inactive_state_and_false_release() -> Result<(), Denial> {
        for hold in [Hold::Litigation, Hold::Discovery] {
            let mut g = guard();
            let held = Snapshot {
                hold: Some(hold),
                state: State::Disabled,
                ..LIVE
            };
            assert_eq!(g.check(held, BUDGET, Inspect, -1), Err(Denial::InvalidTime));
            assert_eq!(
                g.check(LIVE, BUDGET, Purge { bytes: 0 }, -1),
                Err(Denial::LegalHold)
            );
            for next in [
                Policy {
                    warning_bytes: 79,
                    ..POLICY
                },
                Policy {
                    prohibit_send_bytes: 89,
                    ..POLICY
                },
                Policy {
                    hard_cap_bytes: 0,
                    ..POLICY
                },
                Policy {
                    expand_by_bytes: None,
                    ..POLICY
                },
            ] {
                assert_eq!(
                    g.check(LIVE, BUDGET, ChangePolicy(next), -1),
                    Err(Denial::LegalHold)
                );
            }
            assert!(g.check(LIVE, BUDGET, ChangePolicy(BIGGER), 0)?.held);
            assert!(g.check(LIVE, BUDGET, migrate(1), 0)?.held);
            let grown = Snapshot {
                policy: BIGGER,
                ..LIVE
            };
            assert_eq!(
                g.check(grown, BUDGET, Inspect, -1),
                Err(Denial::InvalidTime)
            );
            assert_eq!(g.check(LIVE, BUDGET, Inspect, 0), Err(Denial::LegalHold));
            assert!(g.check(grown, BUDGET, Inspect, 0)?.held);
            let invalid = Snapshot {
                policy: Policy {
                    hard_cap_bytes: BUDGET.ceiling_bytes + 1,
                    ..BIGGER
                },
                ..LIVE
            };
            assert_eq!(
                g.check(invalid, BUDGET, Inspect, 0),
                Err(Denial::InvalidPolicy)
            );
            assert!(g.check(grown, BUDGET, Inspect, 0)?.held);
            assert_eq!(g.check(LIVE, BUDGET, Inspect, 0), Err(Denial::LegalHold));
        }
        Ok(())
    }

    #[test]
    fn only_matching_binding_can_latch_and_revocation_precedes_all_nonterminal_checks() {
        let mut g = guard();
        let revoked = Snapshot {
            state: State::Revoked,
            hold: Some(Hold::Discovery),
            ..LIVE
        };
        for binding in [
            Binding {
                archive: PRIMARY,
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    tenant_id: 2,
                    ..BINDING.archive
                },
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert!(matches!(
                ArchiveQuotaGuard::new(binding),
                Err(Denial::Forbidden)
            ));
        }
        let stale = Snapshot {
            binding: Binding {
                generation: 2,
                ..BINDING
            },
            ..revoked
        };
        assert_eq!(g.check(stale, BUDGET, Inspect, 0), Err(Denial::Forbidden));
        assert!(g.check(LIVE, BUDGET, Purge { bytes: 1 }, 0).is_ok());
        assert_eq!(g.check(revoked, BUDGET, Inspect, -1), Err(Denial::Revoked));
        let disabled = Snapshot {
            state: State::Disabled,
            hold: None,
            ..LIVE
        };
        assert_eq!(g.check(disabled, BUDGET, Inspect, -1), Err(Denial::Revoked));
        assert_eq!(g.check(LIVE, BUDGET, Inspect, 1), Err(Denial::Revoked));
    }

    #[test]
    fn invalid_migration_or_unconfirmed_evidence_fails_before_inventory() {
        let missing = TenantBudget {
            others: None,
            ..BUDGET
        };
        let foreign = Migrate {
            source: OTHER.archive,
            bytes: 1,
        };
        assert_eq!(
            guard().check(LIVE, missing, foreign, 0),
            Err(Denial::Forbidden)
        );
        for bytes in [0, 26] {
            assert_eq!(
                guard().check(LIVE, missing, migrate(bytes), 0),
                Err(Denial::InvalidUsage)
            );
        }
        let unknown = Snapshot { hold: None, ..LIVE };
        assert_eq!(
            guard().check(unknown, missing, migrate(1), 0),
            Err(Denial::UnknownHold)
        );
        for state in [State::Disabled, State::Unprovisioned] {
            assert_eq!(
                guard().check(Snapshot { state, ..LIVE }, missing, Inspect, 0),
                Err(Denial::Inactive)
            );
        }
        let overflow = Send {
            sent_copy_bytes: u64::MAX,
        };
        assert_eq!(
            guard().check(LIVE, missing, overflow, 0),
            Err(Denial::Overflow)
        );
        assert_eq!(
            guard().check(LIVE, missing, Inspect, 0),
            Err(Denial::IncompleteInventory)
        );
    }

    #[test]
    fn inventory_is_tenant_local_bounded_and_charges_target_once() -> Result<(), Denial> {
        let check = |budget| guard().check(LIVE, budget, migrate(1), 0);
        assert_eq!(
            check(TenantBudget {
                tenant_id: 2,
                ..BUDGET
            }),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            check(TenantBudget {
                max_archives: 1,
                ..BUDGET
            }),
            Err(Denial::TenantLimit)
        );
        assert_eq!(
            check(TenantBudget {
                max_archives: MAX_ARCHIVES_PER_TENANT + 1,
                ..BUDGET
            }),
            Err(Denial::InvalidPolicy)
        );
        let duplicate = TenantBudget {
            max_archives: 3,
            total_bytes: 300,
            others: Some(&[OTHER, OTHER]),
            ..BUDGET
        };
        assert_eq!(check(duplicate), Err(Denial::IncompleteInventory));
        for archive in [
            BINDING.archive,
            PRIMARY,
            Mailbox {
                tenant_id: 2,
                ..OTHER.archive
            },
        ] {
            let rows = [Reservation { archive, ..OTHER }];
            assert_eq!(
                guard().check(
                    LIVE,
                    TenantBudget {
                        others: Some(&rows),
                        ..BUDGET
                    },
                    Inspect,
                    0
                ),
                Err(Denial::IncompleteInventory)
            );
        }
        let tight = TenantBudget {
            total_bytes: 199,
            ..BUDGET
        };
        assert_eq!(check(tight)?.expansion, Expansion::TenantLimit);
        assert_eq!(
            guard().check(LIVE, tight, ChangePolicy(BIGGER), 0),
            Err(Denial::TenantLimit)
        );
        assert!(guard().check(LIVE, BUDGET, ChangePolicy(BIGGER), 0).is_ok());
        Ok(())
    }

    #[test]
    fn total_reservation_and_expansion_overflow_are_denied() {
        let policy = Policy {
            hard_cap_bytes: u64::MAX - 1,
            ..POLICY
        };
        let live = Snapshot {
            policy,
            used_bytes: 80,
            ..LIVE
        };
        let rows = [
            OTHER,
            Reservation {
                archive: Mailbox {
                    mailbox_id: 5,
                    ..PRIMARY
                },
                hard_cap_bytes: u64::MAX,
            },
        ];
        let budget = TenantBudget {
            ceiling_bytes: u64::MAX,
            total_bytes: u64::MAX,
            max_archives: 3,
            others: Some(&rows),
            ..BUDGET
        };
        assert_eq!(
            guard().check(LIVE, budget, Inspect, 0),
            Err(Denial::Overflow)
        );
        let alone = TenantBudget {
            others: Some(&[]),
            ..budget
        };
        assert_eq!(
            guard().check(live, alone, Inspect, 0),
            Err(Denial::Overflow)
        );
    }
}
