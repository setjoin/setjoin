//! Preflight one new delegate under the mailbox ACL lock. Load a complete
//! roster and the proposed directory join independently of the request.
//! Serialize the check with the reducer write and consumption of approvals.
//! A successful check reserves no slot and confers no mailbox or send rights.
//! Keep the guard across retries and rotate the generation after a fence.
#![forbid(unsafe_code)]

use crate::delegation_drift_diff::Mailbox;
use crate::recoverable_items::Hold;
pub use crate::shared_delegation_depth_guard::{Grant, MAX_DELEGATES_PER_MAILBOX};
use setjoin_authz::principals::{AdminPrincipal, DelegatePermission, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::{BTreeSet, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MANAGE: &str = "sharing.manage";
const APPROVE: &str = "approvals.manage";

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The catalog parity test covers every entry.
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
    APPROVE,
    "sharing.read",
    MANAGE,
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub max_delegates: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request {
    pub binding: Binding,
    pub delegate_id: ActorId,
    pub permission: DelegatePermission,
}

/// A current, unconsumed affirmative decision for the exact recorded request.
/// Resolve both sealed principals afresh from the signer's direct session.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub request: Request,
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Inactive,
    Revoked,
}

/// Trusted live facts. Report known fences even on partial reads. None for
/// the roster means missing or truncated. An empty slice confirms zero rows.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Policy>,
    pub proposed: Option<Grant>,
    pub roster: Option<&'a [Grant]>,
    pub approvals: Option<[Approval<'a>; 2]>,
}

/// Internal reasons only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidPolicy,
    InvalidTime,
    ApprovalRequired,
    DuplicateDelegate,
    MailboxLimit,
    AllocationFailed,
}

struct Session<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Session<'a> {
    fn new(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(
        &self,
        tenant: i64,
        permission: &str,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        if !self.direct
            || self.user.1 == Generation(0)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(permission)
            // An unrelated role cannot lift the required permission's OU restriction.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Votes = [(Request, ActorId); 2];

fn require_quorum(request: Request, votes: Option<Votes>) -> Result<(), Denial> {
    match (request.permission, votes) {
        (DelegatePermission::Read, None) => Ok(()),
        (DelegatePermission::FullAccess | DelegatePermission::SendAs, Some(votes)) => {
            let [(a, first), (b, second)] = votes;
            let parties = [request.binding.actor_id, request.delegate_id];
            if a != request
                || b != request
                || first == second
                || parties.contains(&first)
                || parties.contains(&second)
            {
                return Err(Denial::ApprovalRequired);
            }
            Ok(())
        }
        _ => Err(Denial::ApprovalRequired),
    }
}

pub struct MailboxDelegateAclCapGuard {
    binding: Binding,
    ceiling: usize,
    terminal: Option<Denial>,
    last_now: i64,
}

impl MailboxDelegateAclCapGuard {
    /// Pin the independently resolved tenant ceiling for this binding.
    pub fn new(binding: Binding, ceiling: usize) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_DELEGATES_PER_MAILBOX).contains(&ceiling) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless observation never authorizes a grant. A stronger protection
    /// supersedes an earlier fence. No clear snapshot can release one.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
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

    /// Recheck live mailbox reach for the grantor. Use two independent
    /// security approvers for FullAccess or SendAs. Read takes no votes.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request,
        now: i64,
        check_reach: impl FnOnce(ActorId, Mailbox) -> bool,
    ) -> Result<(), Denial> {
        self.check(
            live,
            request,
            now,
            || {
                let binding = request.binding;
                let session = Session::new(user, admin);
                if session.user != (binding.actor_id, binding.generation) {
                    return Err(Denial::Forbidden);
                }
                session.require_direct_user(binding.tenant_id, MANAGE, |keys| {
                    admin.global_any(keys)
                })?;
                let vote = |approval: Approval<'_>| -> Result<_, Denial> {
                    let signer = Session::new(approval.user, approval.admin);
                    signer.require_direct_user(binding.tenant_id, APPROVE, |keys| {
                        approval.admin.global_any(keys)
                    })?;
                    Ok((approval.request, signer.user.0))
                };
                match live.approvals {
                    Some([a, b]) => Ok(Some([vote(a)?, vote(b)?])),
                    None => Ok(None),
                }
            },
            check_reach,
        )
    }

    fn check(
        &mut self,
        live: &Snapshot<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce() -> Result<Option<Votes>, Denial>,
        check_reach: impl FnOnce(ActorId, Mailbox) -> bool,
    ) -> Result<(), Denial> {
        let binding = self.binding;
        if request.binding != binding {
            return Err(Denial::InvalidScope);
        }
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != binding || !(1..=self.ceiling).contains(&policy.max_delegates) {
            return Err(Denial::InvalidPolicy);
        }
        let proposed = live.proposed.ok_or(Denial::Unavailable)?;
        let mailbox = Mailbox {
            tenant_id: binding.tenant_id,
            mailbox_id: binding.mailbox_id,
        };
        validate_grant(proposed, mailbox)?;
        if proposed.delegate.actor_id != request.delegate_id
            || request.delegate_id == binding.actor_id
            || proposed.permission != request.permission
            || !matches!(
                request.permission,
                DelegatePermission::Read
                    | DelegatePermission::FullAccess
                    | DelegatePermission::SendAs
            )
        {
            return Err(Denial::Forbidden);
        }
        require_quorum(request, authorize()?)?;
        // Count every entry before allocating. A second right for an existing
        // delegate must never turn an insert into an implicit upgrade.
        let roster = live.roster.ok_or(Denial::Unavailable)?;
        let count = roster
            .len()
            .checked_add(1)
            .filter(|n| *n <= policy.max_delegates)
            .ok_or(Denial::MailboxLimit)?;
        if !check_reach(binding.actor_id, mailbox) {
            return Err(Denial::Forbidden);
        }
        let mut delegates = HashSet::new();
        delegates
            .try_reserve(count)
            .map_err(|_| Denial::AllocationFailed)?;
        delegates.insert(request.delegate_id);
        for row in roster {
            validate_grant(*row, mailbox)?;
            if row.owner != proposed.owner {
                return Err(Denial::Unavailable);
            }
            if !delegates.insert(row.delegate.actor_id) {
                return Err(Denial::DuplicateDelegate);
            }
        }
        self.last_now = now;
        Ok(())
    }
}

fn validate_grant(row: Grant, mailbox: Mailbox) -> Result<(), Denial> {
    let tenant = mailbox.tenant_id;
    if row.mailbox != mailbox
        || row.tenant_id != tenant
        || !row.mailbox_enabled
        || row.delegate.tenant_id != tenant
        || !row.delegate.active
        || row.guest
        || row.agent
        || row.owner.is_some_and(|o| {
            o.tenant_id != tenant || !o.active || o.actor_id == row.delegate.actor_id
        })
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_drift_diff::Grantee;
    use DelegatePermission::{FullAccess, Read, SendAs};
    use Denial::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(20).unwrap(),
            actor_id: actor(1),
            generation: Generation(9),
        }
    }

    fn request(permission: DelegatePermission) -> Request {
        // Independent mailbox and user sequences can have the same value.
        Request {
            binding: binding(),
            delegate_id: actor(20),
            permission,
        }
    }

    fn grant(id: i64, permission: DelegatePermission) -> Grant {
        Grant {
            tenant_id: 7,
            mailbox: Mailbox {
                tenant_id: 7,
                mailbox_id: binding().mailbox_id,
            },
            mailbox_enabled: true,
            owner: None,
            delegate: Grantee {
                tenant_id: 7,
                actor_id: actor(id),
                active: true,
            },
            guest: false,
            agent: false,
            permission,
        }
    }

    fn live<'a>(permission: DelegatePermission, roster: &'a [Grant]) -> Snapshot<'a> {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            state: State::Active,
            policy: Some(Policy {
                binding: binding(),
                max_delegates: 3,
            }),
            proposed: Some(grant(20, permission)),
            roster: Some(roster),
            approvals: None,
        }
    }

    fn guard() -> MailboxDelegateAclCapGuard {
        MailboxDelegateAclCapGuard::new(binding(), 3).unwrap()
    }

    fn allow(actor_id: ActorId, mailbox: Mailbox) -> bool {
        actor_id == binding().actor_id && mailbox == grant(20, Read).mailbox
    }

    fn read(live: &Snapshot<'_>) -> Result<(), Denial> {
        guard().check(live, request(Read), 0, || Ok(None), allow)
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_direct_same_tenant_security_sessions_with_exact_grants_pass() {
        let security = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let id = (actor(1), Generation(9));
        let valid = Session {
            user: id,
            admin: id,
            direct: true,
            domain: Some(7),
            roles: 1,
            admin_scope: Some(7),
            unconfined: true,
            classes: Some(&security),
            permissions: &permissions,
        };
        assert_eq!(
            valid.require_direct_user(7, MANAGE, |_| unreachable!()),
            Ok(())
        );
        assert_eq!(
            valid.require_direct_user(7, APPROVE, |_| unreachable!()),
            Err(Forbidden)
        );
        let zero = (actor(1), Generation(0));
        for denied in [
            Session {
                direct: false,
                ..valid
            },
            Session {
                domain: None,
                ..valid
            },
            Session {
                domain: Some(8),
                ..valid
            },
            Session {
                admin_scope: Some(8),
                ..valid
            },
            Session { roles: 0, ..valid },
            Session {
                unconfined: false,
                ..valid
            },
            Session {
                user: zero,
                admin: zero,
                ..valid
            },
            Session {
                admin: (actor(2), id.1),
                ..valid
            },
            Session {
                admin: (id.0, Generation(8)),
                ..valid
            },
            Session {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(
                denied.require_direct_user(7, MANAGE, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["system".to_owned()]),
            BTreeSet::from(["security".to_owned(), "audit".to_owned()]),
        ] {
            let denied = Session {
                classes: Some(&classes),
                ..valid
            };
            assert_eq!(
                denied.require_direct_user(7, MANAGE, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for bad in [
            "users.impersonate",
            "users.create",
            "sharing.manage.more",
            "sharing",
            "audit.read",
        ] {
            let mixed = BTreeSet::from([MANAGE.to_owned(), bad.to_owned()]);
            let denied = Session {
                permissions: &mixed,
                ..valid
            };
            assert_eq!(
                denied.require_direct_user(7, MANAGE, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        for scoped in [
            Session {
                roles: 2,
                permissions: &all,
                ..valid
            },
            Session {
                admin_scope: None,
                permissions: &all,
                ..valid
            },
        ] {
            for permission in [MANAGE, APPROVE] {
                assert_eq!(
                    scoped.require_direct_user(7, permission, |_| false),
                    Err(Forbidden)
                );
                assert_eq!(
                    scoped.require_direct_user(7, permission, |keys| keys == [permission]),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn inclusive_cap_requires_complete_consistent_unique_roster() {
        let a = grant(2, Read);
        let b = grant(3, FullAccess);
        assert_eq!(read(&live(Read, &[a, b])), Ok(()));
        assert_eq!(
            read(&live(Read, &[a, b, grant(4, SendAs)])),
            Err(MailboxLimit)
        );
        assert_eq!(read(&live(Read, &[a, a])), Err(DuplicateDelegate));
        assert_eq!(
            read(&live(Read, &[grant(20, Read)])),
            Err(DuplicateDelegate)
        );
        assert_eq!(
            read(&Snapshot {
                roster: None,
                ..live(Read, &[])
            }),
            Err(Unavailable)
        );
        assert_eq!(
            read(&Snapshot {
                proposed: None,
                ..live(Read, &[])
            }),
            Err(Unavailable)
        );
        let owned = Grant {
            owner: Some(b.delegate),
            ..a
        };
        assert_eq!(read(&live(Read, &[owned])), Err(Unavailable));
        assert_eq!(
            guard().check(
                &live(Read, &[]),
                request(Read),
                0,
                || Ok(None),
                |_, _| false
            ),
            Err(Forbidden)
        );
    }

    #[test]
    fn directory_checks_cover_proposed_and_existing_rows() {
        let valid = grant(20, Read);
        let account = valid.delegate;
        for bad in [
            Grant {
                tenant_id: 8,
                ..valid
            },
            Grant {
                mailbox: Mailbox {
                    tenant_id: 8,
                    ..valid.mailbox
                },
                ..valid
            },
            Grant {
                mailbox: Mailbox {
                    mailbox_id: MailboxId::new(21).unwrap(),
                    ..valid.mailbox
                },
                ..valid
            },
            Grant {
                mailbox_enabled: false,
                ..valid
            },
            Grant {
                delegate: Grantee {
                    tenant_id: 8,
                    ..account
                },
                ..valid
            },
            Grant {
                delegate: Grantee {
                    active: false,
                    ..account
                },
                ..valid
            },
            Grant {
                owner: Some(account),
                ..valid
            },
            Grant {
                owner: Some(Grantee {
                    tenant_id: 8,
                    actor_id: actor(8),
                    ..account
                }),
                ..valid
            },
            Grant {
                guest: true,
                ..valid
            },
            Grant {
                agent: true,
                ..valid
            },
        ] {
            assert_eq!(
                read(&Snapshot {
                    proposed: Some(bad),
                    ..live(Read, &[])
                }),
                Err(Forbidden)
            );
            assert_eq!(read(&live(Read, &[bad])), Err(Forbidden));
        }
    }

    #[test]
    fn no_silent_upgrade_or_self_grant_even_with_approvals() {
        for right in [FullAccess, SendAs] {
            let r = request(right);
            let votes = || Ok(Some([(r, actor(4)), (r, actor(5))]));
            assert_eq!(read(&live(right, &[])), Err(Forbidden));
            assert_eq!(guard().check(&live(right, &[]), r, 0, votes, allow), Ok(()));
            let current = [grant(20, Read)];
            assert_eq!(
                guard().check(&live(right, &current), r, 0, votes, allow),
                Err(DuplicateDelegate)
            );
        }
        for right in [Read, FullAccess, SendAs] {
            let r = Request {
                delegate_id: actor(1),
                ..request(right)
            };
            let snapshot = Snapshot {
                proposed: Some(grant(1, right)),
                ..live(right, &[])
            };
            assert_eq!(
                guard().check(&snapshot, r, 0, || unreachable!(), allow),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn privileged_grants_require_two_independent_exact_votes() {
        for right in [FullAccess, SendAs] {
            let r = request(right);
            let first = (r, actor(4));
            assert_eq!(
                guard().check(&live(right, &[]), r, 0, || Ok(None), allow),
                Err(ApprovalRequired)
            );
            for second in [
                first,
                (r, r.binding.actor_id),
                (r, r.delegate_id),
                (request(Read), actor(5)),
                (
                    Request {
                        delegate_id: actor(8),
                        ..r
                    },
                    actor(5),
                ),
                (
                    Request {
                        binding: Binding {
                            generation: Generation(8),
                            ..binding()
                        },
                        ..r
                    },
                    actor(5),
                ),
            ] {
                for pair in [[first, second], [second, first]] {
                    assert_eq!(require_quorum(r, Some(pair)), Err(ApprovalRequired));
                }
            }
        }
    }

    #[test]
    fn invalid_time_or_policy_never_advances_the_clock() {
        let mut g = guard();
        let s = live(Read, &[]);
        let r = request(Read);
        assert_eq!(g.check(&s, r, 4, || Ok(None), allow), Ok(()));
        for now in [-1, 3, i64::MAX] {
            assert_eq!(
                g.check(&s, r, now, || unreachable!(), allow),
                Err(InvalidTime)
            );
        }
        for max_delegates in [0, 4, usize::MAX] {
            let bad = Snapshot {
                policy: Some(Policy {
                    binding: binding(),
                    max_delegates,
                }),
                ..s
            };
            assert_eq!(
                g.check(&bad, r, MAX_TIME, || unreachable!(), allow),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.check(&s, r, 4, || Ok(None), allow), Ok(()));
        for limit in [0, MAX_DELEGATES_PER_MAILBOX + 1, usize::MAX] {
            assert_eq!(
                MailboxDelegateAclCapGuard::new(binding(), limit).err(),
                Some(InvalidPolicy)
            );
        }
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(
                MailboxDelegateAclCapGuard::new(b, 1).err(),
                Some(InvalidScope)
            );
        }
    }

    #[test]
    fn all_binding_components_precede_latch_disclosure_and_mutation() {
        let mut g = guard();
        let s = live(Read, &[]);
        for other in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(21).unwrap(),
                ..binding()
            },
            Binding {
                actor_id: actor(2),
                ..binding()
            },
            Binding {
                generation: Generation(10),
                ..binding()
            },
        ] {
            let foreign = Snapshot {
                binding: other,
                hold: Some(Hold::Discovery),
                ..s
            };
            assert_eq!(g.observe(&foreign), Err(InvalidScope));
            assert_eq!(g.observe(&s), Ok(()));
            let mismatched = Request {
                binding: other,
                ..request(Read)
            };
            let held = Snapshot {
                hold: Some(Hold::Discovery),
                ..s
            };
            for live in [&s, &held] {
                assert_eq!(
                    g.check(live, mismatched, 0, || unreachable!(), allow),
                    Err(InvalidScope)
                );
            }
            assert_eq!(g.observe(&s), Ok(()));
            let policy = Policy {
                binding: other,
                max_delegates: 1,
            };
            assert_eq!(
                read(&Snapshot {
                    policy: Some(policy),
                    ..s
                }),
                Err(InvalidPolicy)
            );
            let mut closed = guard();
            assert_eq!(
                closed.observe(&Snapshot {
                    locked: Some(true),
                    ..s
                }),
                Err(Locked)
            );
            assert_eq!(closed.observe(&foreign), Err(InvalidScope));
            assert_eq!(
                closed.check(&s, mismatched, 0, || unreachable!(), allow),
                Err(InvalidScope)
            );
            assert_eq!(closed.observe(&s), Err(Locked));
        }
    }

    #[test]
    fn stronger_fences_win_even_without_valid_policy_clock_or_session() {
        let mut g = guard();
        let clear = live(Read, &[]);
        let revoked = Snapshot {
            state: State::Revoked,
            policy: None,
            ..clear
        };
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        let immutable = Snapshot {
            immutable: Some(true),
            ..locked
        };
        for (s, reason) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    ..immutable
                },
                LegalHold,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Discovery),
                    ..immutable
                },
                LegalHold,
            ),
        ] {
            assert_eq!(guard().observe(&s), Err(reason));
            assert_eq!(
                g.check(&s, request(Read), -1, || unreachable!(), allow),
                Err(reason)
            );
            assert_eq!(g.observe(&clear), Err(reason));
            let partial = Snapshot {
                state: State::Quarantined,
                hold: None,
                ..clear
            };
            assert_eq!(
                g.check(&partial, request(Read), i64::MAX, || unreachable!(), allow),
                Err(reason)
            );
        }
    }

    #[test]
    fn quarantine_and_missing_clearance_are_transient() {
        let mut g = guard();
        let clear = live(Read, &[]);
        for s in [
            Snapshot {
                state: State::Quarantined,
                ..clear
            },
            Snapshot {
                state: State::Inactive,
                ..clear
            },
            Snapshot {
                locked: None,
                ..clear
            },
            Snapshot {
                immutable: None,
                ..clear
            },
            Snapshot {
                hold: None,
                ..clear
            },
        ] {
            assert_eq!(
                g.check(&s, request(Read), 1, || unreachable!(), allow),
                Err(Unavailable)
            );
        }
        assert_eq!(
            g.check(&clear, request(Read), 0, || Ok(None), allow),
            Ok(())
        );
    }
}
