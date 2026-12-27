//! Preflight one SendOnBehalf grant and its subsequent uses. Keep one guard
//! per server-issued binding across retries. Never reuse a generation after
//! removal, replacement, ownership change or loss of the guard.
//!
//! Resolve principals and directory facts afresh under the delegation lock.
//! The reducer owns durable grants, audit and serialization with final handoff.
//! Success conveys neither SendAs nor permission to reuse a cached decision.
#![forbid(unsafe_code)]

use crate::delegation_drift_diff::Mailbox;
use crate::recoverable_items::Hold;
pub use crate::shared_delegation_depth_guard::{Authority, Grant, MAX_DELEGATES_PER_MAILBOX};
use setjoin_authz::principals::{DelegatePermission, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const MANAGE: &str = "sharing.manage";
const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.

/// Grant generation is independent of the authenticated session generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub mailbox: Mailbox,
    pub delegate_user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_per_mailbox: usize,
    pub max_ttl_secs: i64,
}

/// Independently resolved live evidence. Report known revocations and holds
/// even on partial reads. None means unknown, including a truncated roster.
/// The roster contains every current SendOnBehalf binding for this mailbox,
/// before the proposed addition at grant time, including the grant at use.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub revoked: Option<bool>,
    pub hold: Option<Hold>,
    /// Directory join for the proposed right at issue or the effective right
    /// at handoff. An absent owner must mean confirmed ownerless.
    pub directory: Option<Grant>,
    pub policy: Option<Policy>,
    pub roster: Option<&'a [Binding]>,
}

/// Internal reason codes only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    Unavailable,
    MailboxLimit,
    AllocationFailed,
    Revoked,
    MailboxHold,
    Expired,
}

#[derive(Clone, Copy)]
struct Session {
    actor: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Session {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            actor: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Session {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.generation == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_grantor(
        self,
        binding: Binding,
        actor: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding.mailbox.tenant_id)?;
        if self.actor != actor || self.generation != generation || actor == binding.delegate_user_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn require_admin(
    tenant: i64,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&BTreeSet<String>>,
    permitted: impl FnOnce(&str, bool) -> bool,
) -> Result<(), Denial> {
    if admin_scope.is_some_and(|id| id != tenant)
        || !unconfined
        || roles == 0
        || sod.is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        // An unrelated unrestricted role cannot lift an OU restriction.
        || !permitted(MANAGE, roles > 1 || admin_scope.is_none())
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

struct Window {
    owner: Option<ActorId>,
    issued_at: i64,
    expires_at: i64,
}

pub struct DelegateSendOnBehalfGuard {
    binding: Binding,
    window: Option<Window>,
    terminal: Option<Denial>,
}

impl DelegateSendOnBehalfGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.mailbox.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            window: None,
            terminal: None,
        })
    }

    /// Record trusted lifecycle evidence without live principals or a clock.
    /// Verifies the full binding first; hold takes precedence over revocation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if matches!(live.hold, Some(Hold::Litigation | Hold::Discovery)) {
            self.terminal = Some(Denial::MailboxHold);
            return Err(Denial::MailboxHold);
        }
        if live.revoked == Some(true) {
            self.terminal = Some(Denial::Revoked);
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Preflight a fresh generation. Returns the exclusive Unix expiry for
    /// the reducer. An admin needs live reach over an ownerless mailbox.
    pub fn grant(
        &mut self,
        user: &UserPrincipal,
        authority: Authority<'_>,
        live: &Snapshot<'_>,
        now: i64,
        ttl_secs: i64,
    ) -> Result<i64, Denial> {
        self.observe(live)?;
        let session = Session::from(user);
        let mailbox = self.binding.mailbox;
        let tenant = mailbox.tenant_id;
        match authority {
            Authority::Owner(owner) => {
                session.require_grantor(self.binding, owner.actor(), owner.generation())?;
                if owner.mailbox() != mailbox.mailbox_id
                    || owner.impersonator().is_some()
                    || owner.agent_grant_id().is_some()
                    || owner.require_owner().is_err()
                {
                    return Err(Denial::Forbidden);
                }
                self.issue(Some(session.actor), live, now, ttl_secs, || true)
            }
            Authority::Admin {
                principal,
                check_reach,
            } => {
                session.require_grantor(self.binding, principal.actor(), principal.generation())?;
                require_admin(
                    tenant,
                    principal.enforced_domain_scope(),
                    principal.is_unconfined(),
                    principal.role_group_ids().len(),
                    principal
                        .sod_enforced()
                        .then(|| principal.active_sod_classes()),
                    |permission, global| {
                        principal.require_permission(permission).is_ok()
                            && (!global || principal.global_any(&[permission]))
                    },
                )?;
                self.issue(None, live, now, ttl_secs, || {
                    check_reach(session.actor, mailbox)
                })
            }
        }
    }

    fn issue(
        &mut self,
        owner: Option<ActorId>,
        live: &Snapshot<'_>,
        now: i64,
        ttl_secs: i64,
        check_reach: impl FnOnce() -> bool,
    ) -> Result<i64, Denial> {
        let policy = self.check(live, now)?;
        if self.window.is_some() || !(1..=policy.max_ttl_secs).contains(&ttl_secs) {
            return Err(Denial::Forbidden);
        }
        let expires_at = now
            .checked_add(ttl_secs)
            .filter(|end| *end <= MAX_TIME)
            .ok_or(Denial::InvalidTime)?;
        live.require_eligible(owner)?;
        if !check_reach() {
            return Err(Denial::Forbidden);
        }
        live.check_roster(policy.max_per_mailbox, owner, true)?;
        self.window = Some(Window {
            owner,
            issued_at: now,
            expires_at,
        });
        Ok(expires_at)
    }

    /// Check each submission, including queued retries. The delegate must
    /// authenticate directly and the exact grant must still be present.
    pub fn authorize_send(
        &mut self,
        user: &UserPrincipal,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.send(Session::from(user), live, now)
    }

    fn send(&mut self, session: Session, live: &Snapshot<'_>, now: i64) -> Result<(), Denial> {
        self.observe(live)?;
        session.require_direct_user(self.binding.mailbox.tenant_id)?;
        if session.actor != self.binding.delegate_user_id {
            return Err(Denial::Forbidden);
        }
        let policy = self.check(live, now)?;
        let window = self.window.as_ref().ok_or(Denial::Forbidden)?;
        let ttl = window
            .expires_at
            .checked_sub(window.issued_at)
            .ok_or(Denial::InvalidTime)?;
        if ttl > policy.max_ttl_secs {
            return Err(Denial::InvalidPolicy);
        }
        live.require_eligible(window.owner)?;
        live.check_roster(policy.max_per_mailbox, window.owner, false)
    }

    fn check(&mut self, live: &Snapshot<'_>, now: i64) -> Result<Policy, Denial> {
        // Only the binding qualifies terminal evidence. A bad clock, missing
        // directory row or unreadable policy must never lose the first fence.
        self.observe(live)?;
        if !(0..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if let Some(window) = &self.window {
            if now < window.issued_at {
                return Err(Denial::InvalidTime);
            }
            if now >= window.expires_at {
                self.terminal = Some(Denial::Expired);
                return Err(Denial::Expired);
            }
        }
        if live.revoked != Some(false) || live.hold != Some(Hold::None) {
            return Err(Denial::Unavailable);
        }
        live.policy
            .filter(|policy| {
                policy.tenant_id == self.binding.mailbox.tenant_id
                    && (1..=MAX_DELEGATES_PER_MAILBOX).contains(&policy.max_per_mailbox)
                    && (1..=MAX_TIME).contains(&policy.max_ttl_secs)
            })
            .ok_or(Denial::InvalidPolicy)
    }
}

impl Snapshot<'_> {
    fn require_eligible(&self, owner: Option<ActorId>) -> Result<(), Denial> {
        let row = self.directory.ok_or(Denial::Unavailable)?;
        let tenant = self.binding.mailbox.tenant_id;
        if row.tenant_id != tenant
            || row.mailbox != self.binding.mailbox
            || !row.mailbox_enabled
            || row.permission != DelegatePermission::SendOnBehalf
            || row.owner.map(|o| o.actor_id) != owner
            || row
                .owner
                .is_some_and(|o| o.tenant_id != tenant || !o.active)
            || row.delegate.tenant_id != tenant
            || row.delegate.actor_id != self.binding.delegate_user_id
            || Some(row.delegate.actor_id) == owner
            || !row.delegate.active
            || row.guest
            || row.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn check_roster(&self, cap: usize, owner: Option<ActorId>, adding: bool) -> Result<(), Denial> {
        let rows = self.roster.ok_or(Denial::Unavailable)?;
        let count = rows
            .len()
            .checked_add(usize::from(adding))
            .filter(|n| *n <= cap)
            .ok_or(Denial::MailboxLimit)?;
        let mut delegates = HashSet::new();
        delegates
            .try_reserve(count)
            .map_err(|_| Denial::AllocationFailed)?;
        for row in rows {
            if row.mailbox != self.binding.mailbox
                || row.generation == Generation(0)
                || Some(row.delegate_user_id) == owner
                || !delegates.insert(row.delegate_user_id)
            {
                return Err(Denial::Unavailable);
            }
        }
        if adding {
            if !delegates.insert(self.binding.delegate_user_id) {
                return Err(Denial::Forbidden);
            }
        } else if !rows.contains(&self.binding) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_drift_diff::Grantee;
    use setjoin_contracts::ids::MailboxId;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_per_mailbox: 2,
        max_ttl_secs: 60,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            mailbox: Mailbox {
                tenant_id: 7,
                mailbox_id: MailboxId::new(20).unwrap(),
            },
            // Mailbox and user IDs come from independent sequences.
            delegate_user_id: actor(20),
            generation: Generation(9),
        }
    }

    fn session(id: i64) -> Session {
        Session {
            actor: actor(id),
            generation: Generation(4),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn snapshot(roster: &[Binding]) -> Snapshot<'_> {
        let member = |id| Grantee {
            tenant_id: 7,
            actor_id: actor(id),
            active: true,
        };
        Snapshot {
            binding: binding(),
            revoked: Some(false),
            hold: Some(Hold::None),
            policy: Some(POLICY),
            directory: Some(Grant {
                tenant_id: 7,
                mailbox: binding().mailbox,
                mailbox_enabled: true,
                owner: Some(member(10)),
                delegate: member(20),
                guest: false,
                agent: false,
                permission: DelegatePermission::SendOnBehalf,
            }),
            roster: Some(roster),
        }
    }

    fn fresh() -> DelegateSendOnBehalfGuard {
        DelegateSendOnBehalfGuard::new(binding()).unwrap()
    }

    fn issued() -> DelegateSendOnBehalfGuard {
        let mut guard = fresh();
        assert_eq!(
            guard.issue(Some(actor(10)), &snapshot(&[]), 10, 60, || true),
            Ok(70)
        );
        guard
    }

    #[test]
    fn only_same_tenant_direct_sessions_and_matching_grantors() {
        let b = binding();
        for bad in [
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                mailbox: Mailbox {
                    tenant_id: 0,
                    ..b.mailbox
                },
                ..b
            },
        ] {
            assert!(matches!(
                DelegateSendOnBehalfGuard::new(bad),
                Err(Forbidden)
            ));
        }
        let owner = session(10);
        assert_eq!(owner.require_grantor(b, actor(10), Generation(4)), Ok(()));
        for (id, generation) in [(11, 4), (10, 5), (10, 0)] {
            assert_eq!(
                owner.require_grantor(b, actor(id), Generation(generation)),
                Err(Forbidden)
            );
        }
        let delegate = session(20);
        assert_eq!(
            delegate.require_grantor(b, actor(20), Generation(4)),
            Err(Forbidden)
        );
        let mut guard = issued();
        let bindings = [b];
        let non_terminal = snapshot(&bindings);
        for bad in [
            owner,
            Session {
                domain: None,
                ..delegate
            },
            Session {
                domain: Some(8),
                ..delegate
            },
            Session {
                generation: Generation(0),
                ..delegate
            },
            Session {
                guest: true,
                ..delegate
            },
            Session {
                impersonated: true,
                ..delegate
            },
            Session {
                agent: true,
                ..delegate
            },
        ] {
            assert_eq!(guard.send(bad, &non_terminal, -1), Err(Forbidden));
        }
        assert_eq!(guard.send(delegate, &snapshot(&[b]), 10), Ok(()));
        let mut revoked = snapshot(&[]);
        revoked.revoked = Some(true);
        assert_eq!(guard.send(owner, &revoked, -1), Err(Revoked));
        assert_eq!(guard.send(delegate, &snapshot(&[b]), 10), Err(Revoked));
    }

    #[test]
    fn sharing_manage_requires_exact_security_class_and_unrestricted_reach() {
        let security = BTreeSet::from(["security".to_owned()]);
        let check = |scope, unconfined, roles, global| {
            require_admin(
                7,
                scope,
                unconfined,
                roles,
                Some(&security),
                |permission, need_global| {
                    permission == "sharing.manage" && (!need_global || global)
                },
            )
        };
        assert_eq!(check(Some(7), true, 1, false), Ok(()));
        assert_eq!(check(Some(7), true, 2, true), Ok(()));
        assert_eq!(check(None, true, 1, true), Ok(()));
        for result in [
            check(Some(8), true, 2, true),
            check(Some(7), false, 1, true),
            check(Some(7), true, 0, true),
            check(Some(7), true, 2, false),
            check(None, true, 1, false),
            require_admin(7, Some(7), true, 1, None, |_, _| false),
        ] {
            assert_eq!(result, Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "system".into()]),
        ] {
            assert_eq!(
                require_admin(7, Some(7), true, 1, Some(&classes), |_, _| true),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn cross_tenant_self_and_ineligible_grants_fail_before_reach() {
        let live = snapshot(&[]);
        let row = live.directory.unwrap();
        let owner = row.owner.unwrap();
        let delegate = row.delegate;
        for bad in [
            Grant {
                tenant_id: 8,
                ..row
            },
            Grant {
                mailbox: Mailbox {
                    tenant_id: 8,
                    ..row.mailbox
                },
                ..row
            },
            Grant {
                owner: Some(Grantee {
                    tenant_id: 8,
                    ..owner
                }),
                ..row
            },
            Grant {
                owner: Some(Grantee {
                    active: false,
                    ..owner
                }),
                ..row
            },
            Grant {
                owner: Some(delegate),
                ..row
            },
            Grant {
                delegate: Grantee {
                    tenant_id: 8,
                    ..delegate
                },
                ..row
            },
            Grant {
                delegate: Grantee {
                    active: false,
                    ..delegate
                },
                ..row
            },
            Grant {
                delegate: owner,
                ..row
            },
            Grant { guest: true, ..row },
            Grant { agent: true, ..row },
            Grant {
                mailbox_enabled: false,
                ..row
            },
            Grant {
                permission: DelegatePermission::FullAccess,
                ..row
            },
            Grant {
                permission: DelegatePermission::SendAs,
                ..row
            },
        ] {
            let live = Snapshot {
                directory: Some(bad),
                ..live
            };
            let expected_owner = bad.owner.map(|o| o.actor_id);
            assert_eq!(
                fresh().issue(expected_owner, &live, 0, 1, || panic!()),
                Err(Forbidden)
            );
            assert_eq!(issued().send(session(20), &live, 11), Err(Forbidden));
        }
    }

    #[test]
    fn admin_needs_ownerless_mailbox_and_live_reach() {
        let mut guard = fresh();
        let mut live = snapshot(&[]);
        assert_eq!(guard.issue(None, &live, 0, 1, || panic!()), Err(Forbidden));
        live.directory.as_mut().unwrap().owner = None;
        assert_eq!(guard.issue(None, &live, 0, 1, || false), Err(Forbidden));
        assert_eq!(guard.issue(None, &live, 0, 1, || true), Ok(1));
        let roster = [binding()];
        live.roster = Some(&roster);
        assert_eq!(guard.send(session(20), &live, 0), Ok(()));
        assert_eq!(
            guard.send(session(20), &snapshot(&roster), 0),
            Err(Forbidden)
        );
    }

    #[test]
    fn bad_time_and_policy_never_consume_a_generation_or_trigger_reach() {
        let mut guard = fresh();
        let live = snapshot(&[]);
        for (now, ttl) in [
            (-1, 1),
            (0, 0),
            (0, -1),
            (0, 61),
            (0, i64::MAX),
            (MAX_TIME, 1),
            (i64::MAX, 1),
        ] {
            assert!(guard
                .issue(Some(actor(10)), &live, now, ttl, || panic!())
                .is_err());
        }
        for policy in [
            Policy {
                max_per_mailbox: 0,
                ..POLICY
            },
            Policy {
                max_per_mailbox: MAX_DELEGATES_PER_MAILBOX + 1,
                ..POLICY
            },
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_ttl_secs: 0,
                ..POLICY
            },
            Policy {
                max_ttl_secs: i64::MAX,
                ..POLICY
            },
        ] {
            let live = Snapshot {
                policy: Some(policy),
                ..live
            };
            assert_eq!(
                guard.issue(Some(actor(10)), &live, 0, 1, || panic!()),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.issue(Some(actor(10)), &live, MAX_TIME - 1, 1, || true),
            Ok(MAX_TIME)
        );
    }

    #[test]
    fn hard_cap_is_inclusive_and_live_reductions_apply_at_handoff() {
        let b = binding();
        let mut rows: Vec<_> = (100..)
            .take(MAX_DELEGATES_PER_MAILBOX - 1)
            .map(|id| Binding {
                delegate_user_id: actor(id),
                ..b
            })
            .collect();
        let policy = Policy {
            max_per_mailbox: MAX_DELEGATES_PER_MAILBOX,
            ..POLICY
        };
        let mut guard = fresh();
        let live = Snapshot {
            policy: Some(policy),
            ..snapshot(&rows)
        };
        assert_eq!(guard.issue(Some(actor(10)), &live, 0, 10, || true), Ok(10));
        rows.push(b);
        let live = Snapshot {
            policy: Some(policy),
            ..snapshot(&rows)
        };
        assert_eq!(guard.send(session(20), &live, 0), Ok(()));
        assert_eq!(
            guard.send(session(20), &snapshot(&rows), 1),
            Err(MailboxLimit)
        );
        assert_eq!(
            fresh().issue(Some(actor(10)), &live, 0, 10, || true),
            Err(MailboxLimit)
        );
    }

    #[test]
    fn complete_unique_roster_includes_proposal_once_and_pins_the_generation() {
        let b = binding();
        let other = Binding {
            delegate_user_id: actor(21),
            ..b
        };
        let stale = Binding {
            generation: Generation(8),
            ..b
        };
        let foreign = Binding {
            mailbox: Mailbox {
                tenant_id: 8,
                ..b.mailbox
            },
            ..other
        };
        let zero = Binding {
            generation: Generation(0),
            ..other
        };
        let mut guard = fresh();
        let issue = |guard: &mut DelegateSendOnBehalfGuard, rows: &[Binding]| {
            guard.issue(Some(actor(10)), &snapshot(rows), 0, 10, || true)
        };
        assert_eq!(issue(&mut guard, &[other, stale]), Err(MailboxLimit));
        let owner = Binding {
            delegate_user_id: actor(10),
            ..b
        };
        for bad in [foreign, zero, stale, b, owner] {
            assert!(issue(&mut guard, &[bad]).is_err());
        }
        assert_eq!(guard.send(session(20), &snapshot(&[b]), 0), Err(Forbidden));
        assert_eq!(issue(&mut guard, &[other]), Ok(10));
        assert_eq!(issue(&mut guard, &[]), Err(Forbidden));
        for rows in [
            &[b, b][..],
            &[stale],
            &[other],
            &[b, foreign],
            &[b, zero],
            &[],
        ] {
            assert!(guard.send(session(20), &snapshot(rows), 1).is_err());
        }
        assert_eq!(guard.send(session(20), &snapshot(&[b, other]), 1), Ok(()));
    }

    #[test]
    fn incomplete_evidence_and_clock_errors_never_authorize_or_poison_retries() {
        let mut guard = issued();
        let rows = [binding()];
        let live = snapshot(&rows);
        for incomplete in [
            Snapshot {
                revoked: None,
                ..live
            },
            Snapshot { hold: None, ..live },
            Snapshot {
                directory: None,
                ..live
            },
            Snapshot {
                policy: None,
                ..live
            },
            Snapshot {
                policy: Some(Policy {
                    max_ttl_secs: 59,
                    ..POLICY
                }),
                ..live
            },
            Snapshot {
                roster: None,
                ..live
            },
        ] {
            assert!(guard.send(session(20), &incomplete, 11).is_err());
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(guard.send(session(20), &live, now), Err(InvalidTime));
        }
        assert_eq!(guard.send(session(20), &live, 69), Ok(()));
        assert_eq!(guard.send(session(20), &live, 70), Err(Expired));
        let revoked = Snapshot {
            revoked: Some(true),
            ..live
        };
        assert_eq!(guard.send(session(20), &revoked, -1), Err(Expired));
        assert_eq!(guard.send(session(20), &live, 10), Err(Expired));
    }

    #[test]
    fn binding_precedes_latch_and_first_terminal_evidence_wins_even_before_issue() {
        let b = binding();
        let rows = [b];
        let live = snapshot(&rows);
        let wrong = [
            Binding {
                mailbox: Mailbox {
                    tenant_id: 8,
                    ..b.mailbox
                },
                ..b
            },
            Binding {
                mailbox: Mailbox {
                    mailbox_id: MailboxId::new(21).unwrap(),
                    ..b.mailbox
                },
                ..b
            },
            Binding {
                delegate_user_id: actor(21),
                ..b
            },
            Binding {
                generation: Generation(10),
                ..b
            },
        ];
        for (revoked, hold, reason) in [
            (Some(true), None, Revoked),
            (None, Some(Hold::Litigation), MailboxHold),
            (None, Some(Hold::Discovery), MailboxHold),
            (Some(true), Some(Hold::Litigation), MailboxHold),
            (Some(true), Some(Hold::Discovery), MailboxHold),
        ] {
            let terminal = Snapshot {
                binding: b,
                revoked,
                hold,
                policy: None,
                roster: None,
                directory: None,
            };
            let mut pending = fresh();
            assert_eq!(
                pending.issue(None, &terminal, -1, 0, || panic!()),
                Err(reason)
            );
            assert_eq!(
                pending.issue(Some(actor(10)), &snapshot(&[]), 0, 1, || panic!()),
                Err(reason)
            );

            let mut guard = issued();
            for binding in wrong {
                let foreign = Snapshot {
                    binding,
                    ..terminal
                };
                assert_eq!(guard.send(session(20), &foreign, -1), Err(Forbidden));
            }
            assert_eq!(guard.send(session(20), &live, 10), Ok(()));
            assert_eq!(guard.send(session(20), &terminal, i64::MAX), Err(reason));
            for binding in wrong {
                assert_eq!(
                    guard.send(session(20), &Snapshot { binding, ..live }, 10),
                    Err(Forbidden)
                );
            }
            let later = Snapshot {
                revoked: Some(reason != Revoked),
                hold: Some(Hold::Discovery),
                ..live
            };
            assert_eq!(guard.send(session(20), &later, -1), Err(reason));
            assert_eq!(guard.send(session(20), &live, 70), Err(reason));
            assert_eq!(guard.send(session(20), &live, 10), Err(reason));
        }
    }
}
