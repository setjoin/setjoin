//! Process-local preflight for guest_transfer. Serialize lifecycle observations
//! and transfers through one guard per guest under the lifecycle lock. Rebuild
//! only from authoritative state after restart. The reducer owns the write,
//! live assignment checks and audit.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const PERMISSION: &str = "guests.manage";
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// Uniform refusal, including missing or inaccessible directory records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    /// Guest host domain, independent of the guest's login address.
    pub tenant_id: i64,
    pub guest_id: ActorId,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum GuestStatus {
    Active,
    Invited,
    Disabled,
    Expired,
    Revoked,
    Deleted,
}

/// Committed lifecycle facts, including tombstones. None denotes a known
/// absence of a sponsor or deadline. Never substitute defaults on read errors.
#[derive(Clone, Copy)]
pub struct GuestRecord {
    pub binding: Binding,
    pub status: GuestStatus,
    pub sponsor_id: Option<ActorId>,
    /// Exclusive UTC deadline in Unix seconds.
    pub expires_at: Option<i64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum AccountKind {
    Member,
    Guest,
    Agent,
}

/// Fresh directory projection for the actor or proposed sponsor.
#[derive(Clone, Copy)]
pub struct Account {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub kind: AccountKind,
    pub active: bool,
}

impl Account {
    fn active_member(self, tenant: i64, user: ActorId) -> bool {
        self.tenant_id == tenant
            && self.user_id == user
            && self.active
            && self.kind == AccountKind::Member
    }
}

/// All three inputs must come from the same authenticated request.
pub struct TransferAdmin<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub account: Account,
}

fn require_direct_user(
    binding: Binding,
    account: Account,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denied> {
    if user != admin
        || user.1 == Generation(0)
        || user.0 == binding.guest_id
        || !account.active_member(binding.tenant_id, user.0)
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denied);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct AdminScope<'a> {
    tenant: Option<i64>,
    domain_scope: Option<i64>,
    role_count: usize,
    unconfined: bool,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl AdminScope<'_> {
    fn check(
        self,
        tenant: i64,
        permitted: impl FnOnce(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denied> {
        if self.tenant != Some(tenant)
            || self.domain_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.role_count == 0
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("system"))
            || !permitted(PERMISSION)
        {
            return Err(Denied);
        }
        // A different role's unconfined grant cannot widen an OU/set grant.
        // Only a single domain role proves the permission from the union.
        if (self.domain_scope.is_none() || self.role_count != 1) && !global_any(&[PERMISSION]) {
            return Err(Denied);
        }
        Ok(())
    }
}

impl TransferAdmin<'_> {
    fn check(self, binding: Binding) -> Result<(), Denied> {
        let Self {
            user,
            admin,
            account,
        } = self;
        require_direct_user(
            binding,
            account,
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        AdminScope {
            tenant: user.domain_id(),
            domain_scope: admin.enforced_domain_scope(),
            role_count: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        }
        .check(
            binding.tenant_id,
            |key| admin.require_permission(key).is_ok(),
            |keys| admin.global_any(keys),
        )
    }
}

pub struct GuestSponsorTransferGuard {
    binding: Binding,
    terminal: Option<GuestStatus>,
    last_seen: i64,
}

impl GuestSponsorTransferGuard {
    pub fn new(binding: Binding) -> Result<Self, Denied> {
        if binding.tenant_id <= 0 {
            return Err(Denied);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_seen: 0,
        })
    }

    /// Accept committed lifecycle notifications even without a transfer
    /// request, an available admin principal or a reliable clock.
    pub fn observe(&mut self, guest: GuestRecord) {
        if self.terminal.is_none()
            && guest.binding == self.binding
            && matches!(
                guest.status,
                GuestStatus::Revoked | GuestStatus::Deleted | GuestStatus::Expired
            )
        {
            self.terminal = Some(guest.status);
        }
    }

    /// Check one proposed replacement. Resolve only by the supplied host
    /// tenant and user ID. Return None for incomplete or ambiguous results.
    pub fn authorize(
        &mut self,
        actor: TransferAdmin<'_>,
        guest: GuestRecord,
        replacement: ActorId,
        now: i64,
        resolve: impl FnOnce(i64, ActorId) -> Option<Account>,
    ) -> Result<(), Denied> {
        self.check(
            guest,
            replacement,
            now,
            |binding| actor.check(binding),
            resolve,
        )
    }

    fn check(
        &mut self,
        guest: GuestRecord,
        replacement: ActorId,
        now: i64,
        authorize_admin: impl FnOnce(Binding) -> Result<(), Denied>,
        resolve: impl FnOnce(i64, ActorId) -> Option<Account>,
    ) -> Result<(), Denied> {
        // A matching tombstone is authoritative even on a failed request.
        self.observe(guest);
        if self.terminal.is_some() || guest.binding != self.binding {
            return Err(Denied);
        }
        if !(0..=MAX_UTC_SECS).contains(&now)
            || guest
                .expires_at
                .is_some_and(|end| !(0..=MAX_UTC_SECS).contains(&end))
        {
            return Err(Denied);
        }
        if guest.expires_at.is_some_and(|end| now >= end) {
            self.terminal = Some(GuestStatus::Expired);
            return Err(Denied);
        }
        if now < self.last_seen
            || guest.status != GuestStatus::Active
            || guest.sponsor_id == Some(self.binding.guest_id)
            || guest.sponsor_id == Some(replacement)
            || replacement == self.binding.guest_id
        {
            return Err(Denied);
        }
        authorize_admin(self.binding)?;
        let tenant = self.binding.tenant_id;
        let target = resolve(tenant, replacement).ok_or(Denied)?;
        if !target.active_member(tenant, replacement) {
            return Err(Denied);
        }
        self.last_seen = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 7;

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn live() -> GuestRecord {
        GuestRecord {
            binding: Binding {
                tenant_id: TENANT,
                guest_id: id(11),
            },
            status: GuestStatus::Active,
            sponsor_id: Some(id(12)),
            expires_at: Some(100),
        }
    }

    fn guard() -> GuestSponsorTransferGuard {
        GuestSponsorTransferGuard::new(live().binding).unwrap()
    }

    fn member() -> Account {
        Account {
            tenant_id: TENANT,
            user_id: id(13),
            kind: AccountKind::Member,
            active: true,
        }
    }

    fn allowed(binding: Binding) -> Result<(), Denied> {
        assert!(binding == live().binding);
        Ok(())
    }

    fn no_lookup(_: i64, _: ActorId) -> Option<Account> {
        panic!("unexpected sponsor lookup")
    }

    #[test]
    fn direct_actor_and_live_admin_must_agree() {
        let actor = (id(1), Generation(1));
        let zero = (id(1), Generation(0));
        let account = Account {
            user_id: actor.0,
            ..member()
        };
        let check = |user, admin, guest, impersonator, agent| {
            require_direct_user(
                live().binding,
                account,
                user,
                admin,
                guest,
                impersonator,
                agent,
            )
        };
        assert_eq!(check(actor, actor, false, None, None), Ok(()));
        for (user, admin, guest, impersonator, agent) in [
            (zero, zero, false, None, None),
            (actor, (id(2), Generation(1)), false, None, None),
            (actor, (id(1), Generation(2)), false, None, None),
            (actor, actor, true, None, None),
            (actor, actor, false, Some(id(2)), None),
            (actor, actor, false, None, Some("")),
        ] {
            assert_eq!(check(user, admin, guest, impersonator, agent), Err(Denied));
        }
    }

    #[test]
    fn actor_directory_facts_must_confirm_a_distinct_active_member() {
        let account = member();
        let check = |user, record| {
            let actor = (user, Generation(1));
            require_direct_user(live().binding, record, actor, actor, false, None, None)
        };
        for invalid in [
            Account {
                active: false,
                ..account
            },
            Account {
                tenant_id: 8,
                ..account
            },
            Account {
                user_id: id(42),
                ..account
            },
            Account {
                kind: AccountKind::Guest,
                ..account
            },
            Account {
                kind: AccountKind::Agent,
                ..account
            },
        ] {
            assert_eq!(check(account.user_id, invalid), Err(Denied));
        }
        let guest = live().binding.guest_id;
        assert_eq!(
            check(
                guest,
                Account {
                    user_id: guest,
                    ..account
                }
            ),
            Err(Denied)
        );
    }

    const DOMAIN: AdminScope<'static> = AdminScope {
        tenant: Some(TENANT),
        domain_scope: Some(TENANT),
        role_count: 1,
        unconfined: true,
        enforced_classes: None,
    };

    #[test]
    fn exact_permission_cannot_borrow_unconfined_reach_from_another_role() {
        let manage = |key: &str| key == "guests.manage";
        let global = |keys: &[&str]| keys == ["guests.manage"];
        let unrelated = |keys: &[&str]| keys.contains(&"guests.view");
        assert_eq!(DOMAIN.check(TENANT, manage, unrelated), Ok(()));
        for scope in [
            AdminScope {
                domain_scope: None,
                ..DOMAIN
            },
            AdminScope {
                role_count: 2,
                ..DOMAIN
            },
            AdminScope {
                domain_scope: None,
                role_count: 2,
                ..DOMAIN
            },
        ] {
            assert_eq!(scope.check(TENANT, manage, unrelated), Err(Denied));
            assert_eq!(scope.check(TENANT, manage, global), Ok(()));
        }
        for other in [
            "guests.view",
            "guests.*",
            "users.create",
            "guests.manage.extra",
        ] {
            assert_eq!(
                DOMAIN.check(TENANT, |key| key == other, unrelated),
                Err(Denied)
            );
        }
        for scope in [
            AdminScope {
                tenant: None,
                ..DOMAIN
            },
            AdminScope {
                tenant: Some(8),
                ..DOMAIN
            },
            AdminScope {
                domain_scope: Some(8),
                ..DOMAIN
            },
            AdminScope {
                unconfined: false,
                ..DOMAIN
            },
            AdminScope {
                role_count: 0,
                ..DOMAIN
            },
        ] {
            assert_eq!(scope.check(TENANT, manage, global), Err(Denied));
        }
    }

    #[test]
    fn enforced_sod_requires_only_the_system_class() {
        for (names, expected) in [
            (vec!["system"], Ok(())),
            (vec![], Err(Denied)),
            (vec!["security"], Err(Denied)),
            (vec!["audit"], Err(Denied)),
            (vec!["System"], Err(Denied)),
            (vec!["system", "security"], Err(Denied)),
        ] {
            let classes = names.into_iter().map(str::to_owned).collect();
            let scope = AdminScope {
                enforced_classes: Some(&classes),
                ..DOMAIN
            };
            assert_eq!(scope.check(TENANT, |_| true, |_| false), expected);
        }
    }

    #[test]
    fn only_the_requested_active_member_in_the_host_tenant_qualifies() {
        let mut guard = guard();
        let target = member();
        let requested = target.user_id;
        for result in [
            None,
            Some(Account {
                tenant_id: 8,
                ..target
            }),
            Some(Account {
                user_id: id(14),
                ..target
            }),
            Some(Account {
                active: false,
                ..target
            }),
            Some(Account {
                kind: AccountKind::Guest,
                ..target
            }),
            Some(Account {
                kind: AccountKind::Agent,
                ..target
            }),
        ] {
            let denial = guard
                .check(live(), requested, 10, allowed, |_, _| result)
                .unwrap_err();
            assert_eq!(format!("{denial:?}"), "Denied");
        }
        assert_eq!(
            guard.check(live(), requested, 11, allowed, |tenant, user| {
                assert_eq!((tenant, user), (TENANT, requested));
                Some(target)
            }),
            Ok(())
        );
        assert_eq!(
            guard.check(live(), requested, 10, allowed, no_lookup),
            Err(Denied)
        );
        assert_eq!(
            guard.check(live(), requested, 12, allowed, |_, _| None),
            Err(Denied)
        );
    }

    #[test]
    fn invalid_inputs_and_unauthorized_requests_do_not_probe_the_directory() {
        let mut guard = guard();
        let guest = live();
        let target = member().user_id;
        for tenant_id in [0, -1] {
            assert!(GuestSponsorTransferGuard::new(Binding {
                tenant_id,
                ..guest.binding
            })
            .is_err());
        }
        for replacement in [guest.binding.guest_id, guest.sponsor_id.unwrap()] {
            assert_eq!(
                guard.check(guest, replacement, 30, allowed, no_lookup),
                Err(Denied)
            );
        }
        for invalid in [
            GuestRecord {
                status: GuestStatus::Disabled,
                ..guest
            },
            GuestRecord {
                status: GuestStatus::Invited,
                ..guest
            },
            GuestRecord {
                sponsor_id: Some(guest.binding.guest_id),
                ..guest
            },
            GuestRecord {
                expires_at: Some(i64::MAX),
                ..guest
            },
            GuestRecord {
                expires_at: Some(-1),
                ..guest
            },
        ] {
            assert_eq!(
                guard.check(invalid, target, 30, allowed, no_lookup),
                Err(Denied)
            );
        }
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                guard.check(guest, target, now, allowed, no_lookup),
                Err(Denied)
            );
        }
        assert_eq!(
            guard.check(guest, target, 30, |_| Err(Denied), no_lookup),
            Err(Denied)
        );
        assert_eq!(
            guard.check(guest, target, 0, allowed, |_, _| Some(member())),
            Ok(())
        );
    }

    #[test]
    fn deletion_without_a_request_blocks_later_transfers() {
        let mut guard = guard();
        guard.observe(GuestRecord {
            status: GuestStatus::Deleted,
            sponsor_id: None,
            ..live()
        });
        guard.observe(live());
        assert_eq!(
            guard.check(live(), member().user_id, 10, allowed, no_lookup),
            Err(Denied)
        );
    }

    #[test]
    fn matching_terminal_evidence_precedes_clock_policy_and_nonterminal_checks() {
        let no_admin = |_: Binding| panic!("unexpected permission check");
        for status in [
            GuestStatus::Revoked,
            GuestStatus::Deleted,
            GuestStatus::Expired,
        ] {
            let mut guard = guard();
            let guest = GuestRecord {
                status,
                expires_at: Some(i64::MAX),
                ..live()
            };
            let target = member().user_id;
            assert_eq!(
                guard.check(guest, guest.binding.guest_id, -1, no_admin, no_lookup),
                Err(Denied)
            );
            assert!(guard.terminal == Some(status));
            for replay in [
                GuestStatus::Disabled,
                GuestStatus::Revoked,
                GuestStatus::Expired,
                GuestStatus::Active,
            ] {
                let stale = GuestRecord {
                    status: replay,
                    ..live()
                };
                assert_eq!(
                    guard.check(stale, target, -1, no_admin, no_lookup),
                    Err(Denied)
                );
                assert_eq!(
                    guard.check(stale, target, 10, no_admin, no_lookup),
                    Err(Denied)
                );
                assert!(guard.terminal == Some(status));
            }
        }
    }

    #[test]
    fn foreign_tombstones_cannot_burn_a_guest_and_expiry_is_exclusive() {
        let mut guard = guard();
        let target = member().user_id;
        for binding in [
            Binding {
                tenant_id: 8,
                ..live().binding
            },
            Binding {
                guest_id: id(22),
                ..live().binding
            },
        ] {
            let foreign = GuestRecord {
                binding,
                status: GuestStatus::Deleted,
                ..live()
            };
            assert_eq!(
                guard.check(foreign, target, 100, allowed, no_lookup),
                Err(Denied)
            );
        }
        assert_eq!(
            guard.check(live(), target, 99, allowed, |_, _| Some(member())),
            Ok(())
        );
        assert_eq!(
            guard.check(live(), target, 100, allowed, no_lookup),
            Err(Denied)
        );
        let stale = GuestRecord {
            expires_at: None,
            ..live()
        };
        assert_eq!(
            guard.check(stale, target, 99, allowed, no_lookup),
            Err(Denied)
        );
        assert!(guard.terminal == Some(GuestStatus::Expired));
    }
}
