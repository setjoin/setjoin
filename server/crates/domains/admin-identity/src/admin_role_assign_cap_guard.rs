//! Preflight one assignment under the tenant's authority fence. Keep one
//! guard per binding across retries. Persist terminal evidence even on denial.
//! The writer must lock and recheck the complete roster, role, target reach,
//! protection and approvals, then apply and audit atomically. Admission alone
//! reserves no slot. Return a uniform refusal outside the domain.
#![forbid(unsafe_code)]

use crate::just_in_time_approval_guard::Role as ClassifiedRole;
pub use crate::role_assign_quorum_guard::Hold;
use crate::roles::{ALL_PERMISSIONS, ROLES_MANAGE};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

pub const MAX_GLOBAL_ADMINS_PER_TENANT: usize = 1024;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub target_user_id: ActorId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_global_admins: usize,
}

/// Effective assignment after domain overrides. Only object-unrestricted
/// assignments are supported. None means organization-wide.
#[derive(Clone, Copy)]
pub struct Role<'a> {
    pub role_id: i64,
    pub domain_scope: Option<i64>,
    pub sod_class: &'a str,
    pub permissions: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub role: Role<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Authoritative facts resolved independently of the request. Report fences
/// even on partial reads. Missing or truncated inventories must be None.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// Includes confirmed clone, wipe or replay evidence.
    pub compromised: bool,
    pub hold: Option<Hold>,
    pub policy: Option<Policy>,
    pub target_domain_id: Option<i64>,
    /// Distinct classes of all existing assignments, including dormant roles.
    pub target_classes: Option<&'a [&'a str]>,
    /// Distinct holders of global assignments in this tenant, including
    /// eligible roles. Multiple roles on a user consume only one slot.
    pub global_admins: Option<&'a [ActorId]>,
    /// Complete stored role and effective scope that the writer would apply.
    pub proposed: Option<Role<'a>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    SelfAssignment,
    InvalidRole,
    ClassConflict,
    InvalidPolicy,
    InvalidTime,
    Unavailable,
    GlobalAdminLimit,
    Capacity,
    Quarantined,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
}

// This private projection can only come from sealed principals in production.
struct Session<'a> {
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

impl Session<'_> {
    fn require_direct_user(&self, binding: Binding, global: bool) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        if !self.direct
            || self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || (global && self.admin_scope.is_some())
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > ALL_PERMISSIONS.len()
            || self
                .permissions
                .iter()
                .any(|p| ClassifiedRole::new(expected, &[p.as_str()]).is_err())
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize_base(
        &self,
        binding: Binding,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding, false)?;
        // An unrelated unrestricted role cannot extend an OU-only grant.
        let require_global = self.roles > 1 || self.admin_scope.is_none();
        let [manage] = ROLES_MANAGE;
        if !self.permissions.contains(manage) || (require_global && !global_any(&[manage])) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        binding: Binding,
        role: Role<'_>,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding, role.domain_scope.is_none())?;
        // An unrelated unrestricted role cannot extend an OU-only grant.
        // Prove reach independently for management and every delegated key.
        let require_global = self.roles > 1 || self.admin_scope.is_none();
        let holds =
            |key: &str| self.permissions.contains(key) && (!require_global || global_any(&[key]));
        let [manage] = ROLES_MANAGE;
        if !holds(manage) || !role.permissions.iter().copied().all(holds) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Live<'_> {
    fn validate_role(&self, requested: Role<'_>) -> Result<Role<'_>, Denial> {
        let role = self.proposed.ok_or(Denial::Unavailable)?;
        if role.role_id <= 0
            || role.role_id != requested.role_id
            || role.domain_scope != requested.domain_scope
            || role
                .domain_scope
                .is_some_and(|id| id != self.binding.tenant_id)
            || !matches!(role.sod_class, "system" | "security" | "audit")
            || role.sod_class != requested.sod_class
        {
            return Err(Denial::InvalidRole);
        }
        // Reuse the exact, parity-tested roles::PERM_CLASSES mirror. Neither
        // an unknown key nor an unclassified permission can be delegated.
        for candidate in [requested, role] {
            if ClassifiedRole::new(candidate.sod_class, candidate.permissions).is_err()
                || candidate.permissions.contains(&"users.impersonate")
            {
                return Err(Denial::InvalidRole);
            }
        }
        if role.permissions.len() > requested.permissions.len()
            || role
                .permissions
                .iter()
                .any(|key| !requested.permissions.contains(key))
        {
            return Err(Denial::Forbidden);
        }
        let classes = self.target_classes.ok_or(Denial::Unavailable)?;
        if classes.len() > 1 || classes.first().is_some_and(|&c| c != role.sod_class) {
            return Err(Denial::ClassConflict);
        }
        Ok(role)
    }

    fn check_roster(&self, roster: &[ActorId], limit: usize, global: bool) -> Result<(), Denial> {
        let mut holders = HashSet::new();
        holders
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &id in roster {
            if !holders.insert(id) {
                return Err(Denial::Unavailable);
            }
        }
        let existing = holders.contains(&self.binding.target_user_id);
        // A global grant requires global roles.manage, so its grantor must
        // already be counted. An existing holder must have a known class.
        if (global && !holders.contains(&self.binding.actor_id))
            || (existing && self.target_classes.is_none_or(|classes| classes.is_empty()))
        {
            return Err(Denial::Unavailable);
        }
        let count = holders
            .len()
            .checked_add(usize::from(global && !existing))
            .ok_or(Denial::GlobalAdminLimit)?;
        if global && count > limit {
            return Err(Denial::GlobalAdminLimit);
        }
        Ok(())
    }
}

pub struct AdminRoleAssignCapGuard {
    binding: Binding,
    ceiling: usize,
    terminal: Option<Denial>,
    last_now: i64,
}

impl AdminRoleAssignCapGuard {
    /// Pin the independently configured tenant ceiling for this binding.
    pub fn new(binding: Binding, ceiling: usize) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if binding.actor_id == binding.target_user_id {
            return Err(Denial::SelfAssignment);
        }
        if !(1..=MAX_GLOBAL_ADMINS_PER_TENANT).contains(&ceiling) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    fn observe_terminal(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (
                matches!(live.hold, Some(Hold::LegalHold)),
                Denial::LegalHold,
            ),
            (
                matches!(live.hold, Some(Hold::Immutable)),
                Denial::Immutable,
            ),
            (matches!(live.hold, Some(Hold::Locked)), Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if self.terminal == Some(reason) || present {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Clockless and independent of authorization. Stronger matching evidence
    /// supersedes a weaker fence. A clear snapshot never releases one.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        self.observe_terminal(live)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    /// Supply fresh, same-session principals and trusted UTC Unix seconds.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let session = Session {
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
        };
        self.check_with(
            live,
            request,
            now,
            || session.authorize_base(request.binding, |keys| admin.global_any(keys)),
            |role| session.authorize(request.binding, role, |keys| admin.global_any(keys)),
        )
    }

    fn check_with(
        &mut self,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize_base: impl FnOnce() -> Result<(), Denial>,
        authorize: impl FnOnce(Role<'_>) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let bound = request.binding == self.binding;
        let obs = self.observe_terminal(live);
        if !bound {
            return Err(Denial::Forbidden);
        }
        obs?;
        authorize_base()?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.target_domain_id != Some(self.binding.tenant_id) {
            return Err(Denial::Forbidden);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=self.ceiling).contains(&policy.max_global_admins)
        {
            return Err(Denial::InvalidPolicy);
        }
        let roster = live.global_admins.ok_or(Denial::Unavailable)?;
        if roster.len() > MAX_GLOBAL_ADMINS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let role = live.validate_role(request.role)?;
        authorize(role)?;
        live.check_roster(
            roster,
            policy.max_global_admins,
            role.domain_scope.is_none(),
        )?;
        self.last_now = now;
        Ok(())
    }

    #[cfg(test)]
    fn check(
        &mut self,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Role<'_>) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, || Ok(()), authorize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            target_user_id: id(2),
            actor_id: id(1),
            generation: Generation(3),
        }
    }

    fn guard() -> AdminRoleAssignCapGuard {
        AdminRoleAssignCapGuard::new(binding(), 2).unwrap()
    }

    fn role() -> Role<'static> {
        Role {
            role_id: 8,
            domain_scope: Some(7),
            sod_class: "security",
            permissions: &["users.read"],
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            role: role(),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            state: State::Active,
            compromised: false,
            hold: None,
            policy: Some(Policy {
                tenant_id: 7,
                max_global_admins: 2,
            }),
            target_domain_id: Some(7),
            target_classes: Some(&[]),
            global_admins: Some(&[]),
            proposed: Some(role()),
        }
    }

    fn keys(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    fn session<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Session<'a> {
        Session {
            user: (id(1), Generation(3)),
            admin: (id(1), Generation(3)),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(classes),
            permissions,
        }
    }

    fn no_lookup(_: Role<'_>) -> Result<(), Denial> {
        panic!("authorization must not run")
    }

    #[test]
    fn binding_is_checked_before_reading_or_setting_fences() {
        let b = binding();
        for (bad, reason) in [
            (Binding { tenant_id: 0, ..b }, Denial::Forbidden),
            (
                Binding {
                    generation: Generation(0),
                    ..b
                },
                Denial::Forbidden,
            ),
            (
                Binding {
                    target_user_id: b.actor_id,
                    ..b
                },
                Denial::SelfAssignment,
            ),
        ] {
            assert_eq!(AdminRoleAssignCapGuard::new(bad, 1).err(), Some(reason));
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                target_user_id: id(3),
                ..b
            },
            Binding {
                actor_id: id(3),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Live {
                binding: foreign,
                compromised: true,
                ..live()
            };
            assert_eq!(g.observe(&other), Err(Denial::Forbidden));
            assert_eq!(g.observe(&live()), Ok(()));
            let wrong = Request {
                binding: foreign,
                ..request()
            };
            assert_eq!(
                g.check(&live(), wrong, 1, no_lookup),
                Err(Denial::Forbidden)
            );
            let revoked = Live {
                state: State::Revoked,
                ..live()
            };
            assert_eq!(g.observe(&revoked), Err(Denial::Revoked));
            assert_eq!(g.observe(&other), Err(Denial::Forbidden));
            assert_eq!(g.observe(&live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn matching_fences_precede_every_fallible_check_and_survive_clear_evidence() {
        for (hold, compromised, reason) in [
            (None, false, Denial::Revoked),
            (None, true, Denial::Compromised),
            (Some(Hold::LegalHold), false, Denial::LegalHold),
            (Some(Hold::Immutable), false, Denial::Immutable),
            (Some(Hold::Locked), false, Denial::Locked),
        ] {
            let bad = Live {
                hold,
                compromised,
                state: State::Revoked,
                policy: None,
                target_domain_id: None,
                proposed: None,
                ..live()
            };
            let mut g = guard();
            let mut wrong = request();
            wrong.binding.tenant_id = 0;
            // Foreign request gets uniform Forbidden, yet matching live fence still latches.
            assert_eq!(g.check(&bad, wrong, -1, no_lookup), Err(Denial::Forbidden));
            assert_eq!(
                g.check(&live(), request(), i64::MAX, no_lookup),
                Err(reason)
            );
            assert_eq!(
                g.observe(&Live {
                    state: State::Quarantined,
                    ..live()
                }),
                Err(reason)
            );
            assert_eq!(g.last_now, 0);
        }
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(g.observe(&quarantine), Err(Denial::Quarantined));
        assert_eq!(g.observe(&live()), Ok(()));
        let revoked = Live {
            state: State::Revoked,
            ..live()
        };
        assert_eq!(g.observe(&revoked), Err(Denial::Revoked));
        assert_eq!(
            g.observe(&Live {
                compromised: true,
                ..quarantine
            }),
            Err(Denial::Compromised)
        );
        assert_eq!(g.observe(&revoked), Err(Denial::Compromised));
        assert_eq!(guard().observe(&live()), Ok(()));
    }

    #[test]
    fn invalid_policy_and_time_do_not_advance_clock() {
        for cap in [0, MAX_GLOBAL_ADMINS_PER_TENANT + 1, usize::MAX] {
            assert_eq!(
                AdminRoleAssignCapGuard::new(binding(), cap).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let mut g = guard();
        assert_eq!(g.check(&live(), request(), 10, |_| Ok(())), Ok(()));
        for (tenant_id, max_global_admins) in [(7, 0), (7, 3), (7, usize::MAX), (8, 1)] {
            let bad = Live {
                policy: Some(Policy {
                    tenant_id,
                    max_global_admins,
                }),
                ..live()
            };
            assert_eq!(
                g.check(&bad, request(), 99, no_lookup),
                Err(Denial::InvalidPolicy)
            );
        }
        let missing = Live {
            policy: None,
            ..live()
        };
        assert_eq!(
            g.check(&missing, request(), 99, no_lookup),
            Err(Denial::InvalidPolicy)
        );
        for now in [-1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(&live(), request(), now, no_lookup),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(g.last_now, 10);
        assert_eq!(g.check(&live(), request(), 11, |_| Ok(())), Ok(()));
    }

    #[test]
    fn exact_role_class_and_permission_subset_are_required() {
        for permissions in [
            &[][..],
            &["users.impersonate"],
            &["users.read.extra"],
            &["users.*"],
            &["users.read", "users.read"],
            &["office.manage"],
            &["users.create", "roles.manage"],
            &["audit.read"],
            &["users.read"; 65],
            &["users.read\u{fe0f}"],
        ] {
            let invalid = Role {
                permissions,
                ..role()
            };
            for (proposed, requested) in [(invalid, role()), (role(), invalid)] {
                let live = Live {
                    proposed: Some(proposed),
                    ..live()
                };
                let request = Request {
                    role: requested,
                    ..request()
                };
                let result = guard().check(&live, request, 0, no_lookup);
                assert_eq!(format!("{result:?}"), "Err(InvalidRole)");
            }
        }
        let wider = Role {
            permissions: &["roles.manage", "users.read"],
            ..role()
        };
        let changed = Role {
            permissions: &["compliance.read"],
            ..role()
        };
        for proposed in [wider, changed] {
            let bad = Live {
                proposed: Some(proposed),
                ..live()
            };
            assert_eq!(
                guard().check(&bad, request(), 1, no_lookup),
                Err(Denial::Forbidden)
            );
        }
        for requested in [role(), wider] {
            let r = Request {
                role: requested,
                ..request()
            };
            assert_eq!(guard().check(&live(), r, 0, |_| Ok(())), Ok(()));
        }
    }

    #[test]
    fn even_shared_reads_cannot_mix_target_classes() {
        for class in ["system", "security", "audit"] {
            let role = Role {
                sod_class: class,
                ..role()
            };
            let req = Request { role, ..request() };
            for existing in ["system", "security", "audit", "", "security.extra"] {
                let classes = [existing];
                let snapshot = Live {
                    proposed: Some(role),
                    target_classes: Some(&classes),
                    ..live()
                };
                if existing == class {
                    assert_eq!(guard().check(&snapshot, req, 1, |_| Ok(())), Ok(()));
                } else {
                    assert_eq!(
                        guard().check(&snapshot, req, 1, no_lookup),
                        Err(Denial::ClassConflict)
                    );
                }
            }
        }
        let mixed = Live {
            target_classes: Some(&["security", "audit"]),
            ..live()
        };
        assert_eq!(
            guard().check(&mixed, request(), 1, no_lookup),
            Err(Denial::ClassConflict)
        );
    }

    #[test]
    fn target_and_effective_scope_must_match_before_lookup() {
        for invalid in [
            Live {
                target_domain_id: None,
                ..live()
            },
            Live {
                target_domain_id: Some(8),
                ..live()
            },
            Live {
                proposed: None,
                ..live()
            },
            Live {
                target_classes: None,
                ..live()
            },
        ] {
            assert!(guard().check(&invalid, request(), 0, no_lookup).is_err());
        }
        for proposed in [
            Role {
                role_id: 0,
                ..role()
            },
            Role {
                role_id: 9,
                ..role()
            },
            Role {
                domain_scope: None,
                ..role()
            },
            Role {
                domain_scope: Some(8),
                ..role()
            },
            Role {
                sod_class: "audit",
                ..role()
            },
        ] {
            let bad = Live {
                proposed: Some(proposed),
                ..live()
            };
            assert_eq!(
                guard().check(&bad, request(), 1, no_lookup),
                Err(Denial::InvalidRole)
            );
        }
        let foreign = Role {
            domain_scope: Some(8),
            ..role()
        };
        let bad = Live {
            proposed: Some(foreign),
            ..live()
        };
        let req = Request {
            role: foreign,
            ..request()
        };
        assert_eq!(
            guard().check(&bad, req, 1, no_lookup),
            Err(Denial::InvalidRole)
        );
    }

    #[test]
    fn only_a_direct_bound_security_administrator_can_delegate() {
        let classes = keys(&["security"]);
        let permissions = keys(&["roles.manage", "users.read"]);
        let base = || session(&classes, &permissions);
        let check = |s: Session<'_>| s.authorize(binding(), role(), |_| panic!("global lookup"));
        assert_eq!(check(base()), Ok(()));
        for bad in [
            Session {
                user: (id(2), Generation(3)),
                admin: (id(2), Generation(3)),
                ..base()
            },
            Session {
                admin: (id(2), Generation(3)),
                ..base()
            },
            Session {
                admin: (id(1), Generation(4)),
                ..base()
            },
            Session {
                user: (id(1), Generation(0)),
                ..base()
            },
            Session {
                domain: None,
                ..base()
            },
            Session {
                domain: Some(8),
                admin_scope: None,
                ..base()
            },
            Session {
                direct: false,
                ..base()
            },
            Session {
                admin_scope: Some(8),
                ..base()
            },
            Session { roles: 0, ..base() },
            Session {
                unconfined: false,
                ..base()
            },
            Session {
                classes: None,
                ..base()
            },
            session(&keys(&[]), &permissions),
            session(&keys(&["audit"]), &permissions),
            session(&keys(&["security", "system"]), &permissions),
            session(&classes, &keys(&["roles.manage"])),
            session(&classes, &keys(&["users.read"])),
            session(
                &classes,
                &keys(&["roles.manage", "users.read", "users.impersonate"]),
            ),
            session(
                &classes,
                &keys(&["roles.manage", "users.read", "users.create"]),
            ),
        ] {
            assert_eq!(check(bad), Err(Denial::Forbidden));
        }
        let global = Role {
            domain_scope: None,
            ..role()
        };
        assert_eq!(
            base().authorize(binding(), global, |_| true),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn unscoped_or_multi_role_requires_each_permission_globally() {
        let classes = keys(&["security"]);
        let permissions = keys(&["roles.manage", "users.read"]);
        let base = || session(&classes, &permissions);
        for signer in [
            Session { roles: 2, ..base() },
            Session {
                admin_scope: None,
                ..base()
            },
        ] {
            for only in ["roles.manage", "users.read"] {
                assert_eq!(
                    signer.authorize(binding(), role(), |keys| keys.contains(&only)),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(signer.authorize(binding(), role(), |_| true), Ok(()));
        }
    }

    #[test]
    fn count_distinct_global_holders_and_fail_closed_on_incomplete_rosters() {
        let classes = keys(&["security"]);
        let permissions = keys(&["roles.manage", "users.read"]);
        let signer = Session {
            admin_scope: None,
            ..session(&classes, &permissions)
        };
        let authorize = |role: Role<'_>| signer.authorize(binding(), role, |_| true);
        let global = Role {
            domain_scope: None,
            ..role()
        };
        let req = Request {
            role: global,
            ..request()
        };
        let one = [id(1)];
        let full = [id(1), id(3)];
        let existing = [id(1), id(2)];
        let first = Live {
            global_admins: Some(&one),
            proposed: Some(global),
            ..live()
        };
        let mut g = guard();
        assert_eq!(g.check(&first, req, 0, authorize), Ok(()));
        let capped = Live {
            global_admins: Some(&full),
            ..first
        };
        assert_eq!(
            g.check(&capped, req, 50, authorize),
            Err(Denial::GlobalAdminLimit)
        );
        let tight = Live {
            policy: Some(Policy {
                tenant_id: 7,
                max_global_admins: 1,
            }),
            ..first
        };
        assert_eq!(
            g.check(&tight, req, 51, authorize),
            Err(Denial::GlobalAdminLimit)
        );
        assert_eq!(g.last_now, 0);
        let scoped = Live {
            global_admins: Some(&full),
            ..live()
        };
        assert_eq!(g.check(&scoped, request(), 1, authorize), Ok(()));
        let duplicate = [id(1), id(1)];
        for roster in [None, Some(&[][..]), Some(&duplicate), Some(&existing)] {
            let bad = Live {
                global_admins: roster,
                ..first
            };
            assert_eq!(g.check(&bad, req, 50, authorize), Err(Denial::Unavailable));
        }
        let known = Live {
            global_admins: Some(&existing),
            target_classes: Some(&["security"]),
            ..first
        };
        assert_eq!(g.check(&known, req, 2, authorize), Ok(()));
        let too_many = [id(1), id(2), id(3)];
        let over = Live {
            global_admins: Some(&too_many),
            ..known
        };
        assert_eq!(
            g.check(&over, req, 3, authorize),
            Err(Denial::GlobalAdminLimit)
        );
    }

    #[test]
    fn unauthorized_caller_is_denied_before_non_terminal_oracles() {
        let mut g = guard();
        let probe = Live {
            state: State::Quarantined,
            target_domain_id: None,
            policy: None,
            global_admins: None,
            proposed: None,
            ..live()
        };
        assert_eq!(
            g.check_with(
                &probe,
                request(),
                -1,
                || Err(Denial::Forbidden),
                no_lookup,
            ),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn tightened_global_cap_does_not_wedge_domain_scoped_grants_or_hide_duplicates() {
        let classes = keys(&["security"]);
        let permissions = keys(&["roles.manage", "users.read"]);
        let signer = Session {
            admin_scope: None,
            ..session(&classes, &permissions)
        };
        let authorize = |role: Role<'_>| signer.authorize(binding(), role, |_| true);
        let roster = [id(1), id(3), id(4)];
        let dup_roster = [id(1), id(3), id(1)];
        let mut g = AdminRoleAssignCapGuard::new(binding(), 5).unwrap();
        let scoped_live = Live {
            policy: Some(Policy {
                tenant_id: 7,
                max_global_admins: 2,
            }),
            global_admins: Some(&roster),
            ..live()
        };
        // Domain-scoped grant adds zero global admins and must succeed under tightened cap.
        assert_eq!(g.check(&scoped_live, request(), 1, authorize), Ok(()));
        // Duplicate roster longer than tightened cap is Unavailable, not GlobalAdminLimit.
        let dup_live = Live {
            global_admins: Some(&dup_roster),
            ..scoped_live
        };
        assert_eq!(
            g.check(&dup_live, request(), 2, authorize),
            Err(Denial::Unavailable)
        );
        // Global grant under the same tightened cap still fails closed with GlobalAdminLimit.
        let global = Role {
            domain_scope: None,
            ..role()
        };
        let global_req = Request {
            role: global,
            ..request()
        };
        let global_live = Live {
            proposed: Some(global),
            ..scoped_live
        };
        assert_eq!(
            g.check(&global_live, global_req, 3, authorize),
            Err(Denial::GlobalAdminLimit)
        );
    }

    #[test]
    fn hard_ceiling_accepts_the_final_slot_without_clamping() {
        let max = MAX_GLOBAL_ADMINS_PER_TENANT;
        let mut g = AdminRoleAssignCapGuard::new(binding(), max).unwrap();
        let role = Role {
            domain_scope: None,
            ..role()
        };
        let req = Request { role, ..request() };
        let mut roster: Vec<_> = (1..=i64::try_from(max).unwrap()).map(id).collect();
        roster.retain(|&holder| holder != binding().target_user_id);
        let snapshot = Live {
            policy: Some(Policy {
                tenant_id: 7,
                max_global_admins: max,
            }),
            global_admins: Some(&roster),
            proposed: Some(role),
            ..live()
        };
        assert_eq!(g.check(&snapshot, req, 0, |_| Ok(())), Ok(()));
        let excessive = Live {
            policy: Some(Policy {
                tenant_id: 7,
                max_global_admins: max + 1,
            }),
            ..snapshot
        };
        assert_eq!(
            g.check(&excessive, req, 1, no_lookup),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.last_now, 0);
    }
}
