//! In-memory admission for one tenant's AD source generation. Seed from the
//! complete managed inventory, including durable tombstones. Submit the whole
//! sync batch together, never individual LDAP pages. Only a successful check
//! admits writes. A matching disable or revocation permanently fences the
//! binding in this guard even when the batch is rejected.
//!
//! The caller owns persistence, live target reach and atomic application under
//! the source lease. Preserve fences across retries and inventory rebuilds.
//! No names, DNs, credentials or directory-supplied role labels are needed.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::{ObjectGuid, MAX_ROWS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{HashMap, HashSet};

pub const ACCOUNTDISABLE: u32 = 0x0000_0002;
pub const PASSWD_NOTREQD: u32 = 0x0000_0020;
pub const NORMAL_ACCOUNT: u32 = 0x0000_0200;
pub const SMARTCARD_REQUIRED: u32 = 0x0004_0000;
pub const TRUSTED_FOR_DELEGATION: u32 = 0x0008_0000;
pub const NOT_DELEGATED: u32 = 0x0010_0000;
pub const USE_DES_KEY_ONLY: u32 = 0x0020_0000;
pub const DONT_REQ_PREAUTH: u32 = 0x0040_0000;

const UNSAFE_FLAGS: u32 =
    PASSWD_NOTREQD | USE_DES_KEY_ONLY | DONT_REQ_PREAUTH | TRUSTED_FOR_DELEGATION;
const ALLOWED_FLAGS: u32 = NORMAL_ACCOUNT | ACCOUNTDISABLE | SMARTCARD_REQUIRED | NOT_DELEGATED;
pub const MAX_GROUP_WRITES: usize = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidBinding,
    DuplicateBinding,
    InvalidClock,
    InvalidPolicy,
    LimitExceeded,
    AllocationFailed,
    UnsafeFlags,
    UnsupportedFlags,
    ProtectedGroup,
    MassDisable,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SourceScope {
    pub tenant_id: i64,
    pub source_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Binding {
    pub scope: SourceScope,
    pub object_guid: ObjectGuid,
    pub user_id: ActorId,
}

/// An existing managed account or its authoritative new state. A revocation
/// comes from trusted binding evidence, independently of the AD disabled bit.
#[derive(Clone, Copy)]
pub struct Account {
    pub binding: Binding,
    pub user_account_control: u32,
    pub revoked: bool,
}

impl Account {
    fn validate_flags(self) -> Result<(), Denial> {
        let flags = self.user_account_control;
        if flags & UNSAFE_FLAGS != 0 {
            return Err(Denial::UnsafeFlags);
        }
        if flags & NORMAL_ACCOUNT == 0 || flags & !ALLOWED_FLAGS != 0 {
            return Err(Denial::UnsupportedFlags);
        }
        Ok(())
    }

    fn tombstone(self) -> Option<Tombstone> {
        if self.revoked {
            Some(Tombstone::Revoked)
        } else if self.user_account_control & ACCOUNTDISABLE != 0 {
            Some(Tombstone::Disabled)
        } else {
            None
        }
    }
}

/// Resolve each destination locally, including indirect privilege through
/// nested groups. Include removals as well as additions. Failed or ambiguous
/// classification must be Unknown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Ordinary,
    Privileged,
    AdminRole,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct GroupWrite {
    pub tenant_id: i64,
    pub group_id: i64,
    pub kind: GroupKind,
}

#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub account: Account,
    pub group_writes: &'a [GroupWrite],
}

/// Inclusive limits. Zero forbids all new disables. Count revocations against
/// both limits, once per previously active account.
#[derive(Clone, Copy)]
pub struct Policy {
    /// 0..=100, measured against the active managed inventory before this batch.
    pub max_disable_pct: u8,
    /// 0..=MAX_ROWS, independently of the percentage allowance.
    pub max_disable_count: usize,
}

#[derive(Clone, Copy)]
enum Tombstone {
    Disabled,
    Revoked,
}

struct Slot {
    user_id: ActorId,
    terminal: Option<Tombstone>,
}

/// Fixed inventory per source. Incoming rows cannot allocate new slots, evict
/// tombstones, or inflate the breaker denominator.
pub struct AdUacSyncGuard {
    scope: SourceScope,
    slots: HashMap<ObjectGuid, Slot>,
}

impl AdUacSyncGuard {
    pub fn new(scope: SourceScope, inventory: &[Account]) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.source_id <= 0 || scope.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if inventory.len() > MAX_ROWS {
            return Err(Denial::LimitExceeded);
        }
        let mut slots = HashMap::new();
        let mut users = HashSet::new();
        slots
            .try_reserve(inventory.len())
            .map_err(|_| Denial::AllocationFailed)?;
        users
            .try_reserve(inventory.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for account in inventory {
            let binding = account.binding;
            if binding.scope != scope || binding.object_guid == [0; 16] {
                return Err(Denial::InvalidBinding);
            }
            account.validate_flags()?;
            let slot = Slot {
                user_id: binding.user_id,
                terminal: account.tombstone(),
            };
            if !users.insert(binding.user_id) || slots.insert(binding.object_guid, slot).is_some() {
                return Err(Denial::DuplicateBinding);
            }
        }
        Ok(Self { scope, slots })
    }

    /// Require current principals from the same direct session. The caller
    /// must verify live identity.write reach (including OU restrictions) for
    /// every target under the same source lease before submitting evidence.
    pub fn check_batch(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        batch: &[Change<'_>],
        policy: Policy,
        now_secs: i64,
    ) -> Result<(), Denial> {
        require_direct_user(
            user.is_guest(),
            user.impersonator().is_some(),
            user.agent_grant_id().is_some(),
        )?;
        if user.domain_id() != Some(self.scope.tenant_id)
            || user.user() != admin.actor()
            || user.generation() == Generation(0)
            || user.generation() != admin.generation()
            || admin
                .enforced_domain_scope()
                .is_some_and(|id| id != self.scope.tenant_id)
            || admin
                .require_any_permission(&crate::IDENTITY_WRITE)
                .is_err()
            || (admin.sod_enforced() && !admin.active_sod_classes().contains("security"))
        {
            return Err(Denial::Forbidden);
        }
        self.admit(batch, policy, now_secs)
    }

    fn slot(&mut self, binding: Binding) -> Option<&mut Slot> {
        if binding.scope != self.scope || binding.object_guid == [0; 16] {
            return None;
        }
        self.slots
            .get_mut(&binding.object_guid)
            .filter(|slot| slot.user_id == binding.user_id)
    }

    // Scan every bounded row, even after another row fails. Recording a fence
    // needs no allocation, policy, clock, group resolution or valid flag set.
    fn observe(&mut self, batch: &[Change<'_>]) -> Result<(), Denial> {
        let mut invalid = false;
        let mut terminal = None;
        for change in batch {
            let Some(slot) = self.slot(change.account.binding) else {
                invalid = true;
                continue;
            };
            match slot.terminal {
                Some(Tombstone::Revoked) => terminal = Some(Denial::Revoked),
                Some(Tombstone::Disabled) => {
                    terminal.get_or_insert(Denial::Disabled);
                }
                None => {
                    if let Some(fence) = change.account.tombstone() {
                        slot.terminal = Some(fence);
                    }
                }
            }
        }
        if invalid {
            return Err(Denial::InvalidBinding);
        }
        terminal.map_or(Ok(()), Err)
    }

    fn admit(&mut self, batch: &[Change<'_>], policy: Policy, now_secs: i64) -> Result<(), Denial> {
        if batch.is_empty() || batch.len() > MAX_ROWS {
            return Err(Denial::LimitExceeded);
        }
        self.observe(batch)?;
        if now_secs < 0 {
            return Err(Denial::InvalidClock);
        }
        if policy.max_disable_pct > 100 || policy.max_disable_count > MAX_ROWS {
            return Err(Denial::InvalidPolicy);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(batch.len())
            .map_err(|_| Denial::AllocationFailed)?;
        let mut remaining = MAX_GROUP_WRITES;
        let mut disabling = 0usize;
        for change in batch {
            let account = change.account;
            if !seen.insert(account.binding.object_guid) {
                return Err(Denial::DuplicateBinding);
            }
            account.validate_flags()?;
            remaining = remaining
                .checked_sub(change.group_writes.len())
                .ok_or(Denial::LimitExceeded)?;
            if change.group_writes.iter().any(|group| {
                group.tenant_id != self.scope.tenant_id
                    || group.group_id <= 0
                    || group.kind != GroupKind::Ordinary
            }) {
                return Err(Denial::ProtectedGroup);
            }
            if account.tombstone().is_some() {
                disabling = disabling.checked_add(1).ok_or(Denial::LimitExceeded)?;
            }
        }
        if disabling == 0 {
            return Ok(());
        }
        // Every observed binding was active and unique on entry. Add back
        // only this batch's new fences to recover the original denominator.
        let active = self
            .slots
            .values()
            .filter(|slot| slot.terminal.is_none())
            .count()
            .checked_add(disabling)
            .ok_or(Denial::LimitExceeded)?;
        let scaled = disabling.checked_mul(100).ok_or(Denial::LimitExceeded)?;
        let allowed = active
            .checked_mul(usize::from(policy.max_disable_pct))
            .ok_or(Denial::LimitExceeded)?;
        if disabling > policy.max_disable_count || scaled > allowed {
            return Err(Denial::MassDisable);
        }
        Ok(())
    }
}

fn require_direct_user(guest: bool, impersonated: bool, agent: bool) -> Result<(), Denial> {
    if guest || impersonated || agent {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: SourceScope = SourceScope {
        tenant_id: 7,
        source_id: 11,
        generation: Generation(3),
    };
    const ALLOW: Policy = Policy {
        max_disable_pct: 100,
        max_disable_count: MAX_ROWS,
    };
    const INVALID: Policy = Policy {
        max_disable_pct: 101,
        ..ALLOW
    };
    const ORDINARY: GroupWrite = GroupWrite {
        tenant_id: SCOPE.tenant_id,
        group_id: 12,
        kind: GroupKind::Ordinary,
    };

    fn account(n: u8) -> Account {
        Account {
            binding: Binding {
                scope: SCOPE,
                object_guid: [n; 16],
                user_id: ActorId::new(i64::from(n)).unwrap(),
            },
            user_account_control: NORMAL_ACCOUNT,
            revoked: false,
        }
    }

    fn change(n: u8, flags: u32) -> Change<'static> {
        let mut account = account(n);
        account.user_account_control |= flags;
        Change {
            account,
            group_writes: &[],
        }
    }

    fn revoke(n: u8) -> Change<'static> {
        let mut row = change(n, 0);
        row.account.revoked = true;
        row
    }

    fn guard() -> AdUacSyncGuard {
        AdUacSyncGuard::new(SCOPE, &[account(1), account(2), account(3)]).unwrap()
    }

    #[test]
    fn only_direct_users_are_eligible() {
        assert_eq!(require_direct_user(false, false, false), Ok(()));
        for (guest, impersonated, agent) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonated, agent),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn normal_person_account_and_closed_flag_mask_on_both_sides() {
        for flag in [
            PASSWD_NOTREQD,
            USE_DES_KEY_ONLY,
            DONT_REQ_PREAUTH,
            TRUSTED_FOR_DELEGATION,
        ] {
            let row = change(1, flag | SMARTCARD_REQUIRED);
            assert_eq!(guard().admit(&[row], ALLOW, 0), Err(Denial::UnsafeFlags));
            assert!(matches!(
                AdUacSyncGuard::new(SCOPE, &[row.account]),
                Err(Denial::UnsafeFlags)
            ));
        }
        for flags in [
            0,
            2,
            0x1000,
            NORMAL_ACCOUNT | 0x2000,
            NORMAL_ACCOUNT | 0x8000_0000,
        ] {
            let mut row = change(1, 0);
            row.account.user_account_control = flags;
            assert_eq!(
                guard().admit(&[row], ALLOW, 0),
                Err(Denial::UnsupportedFlags)
            );
        }
        let safe = change(1, SMARTCARD_REQUIRED | NOT_DELEGATED);
        assert_eq!(guard().admit(&[safe], ALLOW, 0), Ok(()));
    }

    #[test]
    fn local_group_writes_require_positive_in_tenant_ordinary_targets() {
        let mut guard = guard();
        for target in [
            GroupWrite {
                kind: GroupKind::AdminRole,
                ..ORDINARY
            },
            GroupWrite {
                kind: GroupKind::Privileged,
                ..ORDINARY
            },
            GroupWrite {
                kind: GroupKind::Unknown,
                ..ORDINARY
            },
            GroupWrite {
                tenant_id: 8,
                ..ORDINARY
            },
            GroupWrite {
                group_id: 0,
                ..ORDINARY
            },
        ] {
            let row = Change {
                group_writes: &[ORDINARY, target],
                ..change(1, 0)
            };
            assert_eq!(guard.admit(&[row], ALLOW, 1), Err(Denial::ProtectedGroup));
        }
        let row = Change {
            group_writes: &[ORDINARY],
            ..change(1, 0)
        };
        assert_eq!(guard.admit(&[row], ALLOW, 1), Ok(()));
    }

    #[test]
    fn a_protected_destination_cannot_suppress_a_disable_or_revoke() {
        let mut g = guard();
        let protected = Change {
            group_writes: &[GroupWrite {
                kind: GroupKind::AdminRole,
                ..ORDINARY
            }],
            ..change(1, ACCOUNTDISABLE)
        };
        assert_eq!(
            g.admit(&[protected, revoke(2)], ALLOW, 1),
            Err(Denial::ProtectedGroup)
        );
        assert_eq!(g.admit(&[change(1, 0)], ALLOW, 2), Err(Denial::Disabled));
        assert_eq!(g.admit(&[change(2, 0)], ALLOW, 2), Err(Denial::Revoked));
    }

    #[test]
    fn one_third_exceeds_33_percent_and_disabled_inventory_cannot_dilute_it() {
        let inventory = [
            account(1),
            account(2),
            account(3),
            change(4, ACCOUNTDISABLE).account,
            revoke(5).account,
        ];
        let mut guard = AdUacSyncGuard::new(SCOPE, &inventory).unwrap();
        let row = change(1, ACCOUNTDISABLE);
        let policy = Policy {
            max_disable_pct: 33,
            ..ALLOW
        };
        assert_eq!(guard.admit(&[row], policy, 1), Err(Denial::MassDisable));
        assert_eq!(
            guard.admit(&[change(1, 0)], ALLOW, 2),
            Err(Denial::Disabled)
        );
        assert_eq!(
            guard.admit(&[change(4, 0)], INVALID, -1),
            Err(Denial::Disabled)
        );
        assert_eq!(
            guard.admit(&[change(5, 0)], INVALID, -1),
            Err(Denial::Revoked)
        );
        let mut fresh = AdUacSyncGuard::new(SCOPE, &inventory).unwrap();
        assert_eq!(
            fresh.admit(
                &[row],
                Policy {
                    max_disable_pct: 34,
                    ..ALLOW
                },
                1
            ),
            Ok(())
        );
    }

    #[test]
    fn count_and_percentage_are_independent_inclusive_limits_per_batch() {
        let policy = Policy {
            max_disable_pct: 50,
            max_disable_count: 1,
        };
        let mut g = guard();
        assert_eq!(g.admit(&[change(1, ACCOUNTDISABLE)], policy, 0), Ok(()));
        assert_eq!(g.admit(&[revoke(2)], policy, 1), Ok(()));
        assert_eq!(
            g.admit(&[change(3, ACCOUNTDISABLE)], policy, 2),
            Err(Denial::MassDisable)
        );
        let both = [change(1, ACCOUNTDISABLE), revoke(2)];
        let count_only = Policy {
            max_disable_count: 1,
            ..ALLOW
        };
        assert_eq!(
            guard().admit(&both, count_only, 0),
            Err(Denial::MassDisable)
        );
        for forbid in [
            Policy {
                max_disable_pct: 0,
                ..ALLOW
            },
            Policy {
                max_disable_count: 0,
                ..ALLOW
            },
        ] {
            assert_eq!(
                guard().admit(&[revoke(1)], forbid, 0),
                Err(Denial::MassDisable)
            );
            assert_eq!(guard().admit(&[change(1, 0)], forbid, 0), Ok(()));
        }
    }

    #[test]
    fn terminal_evidence_survives_bad_clocks_and_invalid_policy_without_clamping() {
        for (now, policy, expected) in [
            (-1, ALLOW, Denial::InvalidClock),
            (1, INVALID, Denial::InvalidPolicy),
            (
                1,
                Policy {
                    max_disable_count: MAX_ROWS + 1,
                    ..ALLOW
                },
                Denial::InvalidPolicy,
            ),
            (
                1,
                Policy {
                    max_disable_count: usize::MAX,
                    ..ALLOW
                },
                Denial::InvalidPolicy,
            ),
        ] {
            let mut g = guard();
            let batch = [change(1, ACCOUNTDISABLE), revoke(2)];
            assert_eq!(g.admit(&batch, policy, now), Err(expected));
            assert_eq!(g.admit(&[change(1, 0)], INVALID, -1), Err(Denial::Disabled));
            assert_eq!(
                g.admit(&[change(2, ACCOUNTDISABLE)], INVALID, -1),
                Err(Denial::Revoked)
            );
            assert_eq!(g.admit(&[change(2, 0)], ALLOW, 10), Err(Denial::Revoked));
            assert_eq!(g.admit(&[change(3, 0)], ALLOW, 10), Ok(()));
        }
    }

    #[test]
    fn failed_rows_and_prior_fences_do_not_hide_later_terminal_evidence() {
        let mut g = guard();
        let unsafe_disable = change(1, ACCOUNTDISABLE | DONT_REQ_PREAUTH);
        assert_eq!(
            g.admit(&[unsafe_disable, revoke(2)], ALLOW, 0),
            Err(Denial::UnsafeFlags)
        );
        assert_eq!(g.admit(&[change(1, 0)], ALLOW, 1), Err(Denial::Disabled));
        assert_eq!(
            g.admit(&[change(2, 0), revoke(3)], INVALID, -1),
            Err(Denial::Revoked)
        );
        assert_eq!(g.admit(&[change(3, 0)], ALLOW, 1), Err(Denial::Revoked));
    }

    #[test]
    fn only_exact_binding_evidence_can_latch() {
        let mut g = guard();
        let valid = account(1).binding;
        for binding in [
            Binding {
                scope: SourceScope {
                    tenant_id: 8,
                    ..SCOPE
                },
                ..valid
            },
            Binding {
                scope: SourceScope {
                    source_id: 9,
                    ..SCOPE
                },
                ..valid
            },
            Binding {
                scope: SourceScope {
                    generation: Generation(0),
                    ..SCOPE
                },
                ..valid
            },
            Binding {
                scope: SourceScope {
                    generation: Generation(4),
                    ..SCOPE
                },
                ..valid
            },
            Binding {
                object_guid: [0; 16],
                ..valid
            },
            Binding {
                user_id: account(2).binding.user_id,
                ..valid
            },
            account(4).binding,
        ] {
            let mut bad = revoke(1);
            bad.account.binding = binding;
            assert_eq!(g.admit(&[bad], ALLOW, 0), Err(Denial::InvalidBinding));
        }
        assert_eq!(g.admit(&[change(1, 0), change(2, 0)], ALLOW, 1), Ok(()));
        assert_eq!(
            g.admit(&[revoke(4), revoke(3)], INVALID, -1),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(g.admit(&[change(3, 0)], ALLOW, 1), Err(Denial::Revoked));
    }

    #[test]
    fn invalid_scopes_and_duplicate_anchors_fail_closed() {
        for scope in [
            SourceScope {
                tenant_id: 0,
                ..SCOPE
            },
            SourceScope {
                source_id: -1,
                ..SCOPE
            },
            SourceScope {
                generation: Generation(0),
                ..SCOPE
            },
        ] {
            assert!(matches!(
                AdUacSyncGuard::new(scope, &[]),
                Err(Denial::InvalidBinding)
            ));
        }
        let mut same_user = account(2);
        same_user.binding.user_id = account(1).binding.user_id;
        let mut same_guid = account(2);
        same_guid.binding.object_guid = account(1).binding.object_guid;
        for duplicate in [same_user, same_guid] {
            assert!(matches!(
                AdUacSyncGuard::new(SCOPE, &[account(1), duplicate]),
                Err(Denial::DuplicateBinding)
            ));
        }
        let mut g = guard();
        assert_eq!(
            g.admit(&[change(1, 0), revoke(1)], ALLOW, 0),
            Err(Denial::DuplicateBinding)
        );
        assert_eq!(g.admit(&[change(1, 0)], ALLOW, 1), Err(Denial::Revoked));
    }

    #[test]
    fn no_truncation_of_inventories_batches_or_group_writes() {
        assert!(matches!(
            AdUacSyncGuard::new(SCOPE, &vec![account(1); MAX_ROWS + 1]),
            Err(Denial::LimitExceeded)
        ));
        assert_eq!(guard().admit(&[], ALLOW, 0), Err(Denial::LimitExceeded));
        assert_eq!(
            guard().admit(&vec![change(1, 0); MAX_ROWS + 1], ALLOW, 0),
            Err(Denial::LimitExceeded)
        );
        let groups = vec![ORDINARY; MAX_GROUP_WRITES / 2 + 1];
        let rows = [1, 2].map(|n| Change {
            group_writes: &groups,
            ..change(n, 0)
        });
        assert_eq!(guard().admit(&rows, ALLOW, 0), Err(Denial::LimitExceeded));
    }
}
