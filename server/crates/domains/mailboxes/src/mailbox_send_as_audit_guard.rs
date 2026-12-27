//! Preflight Exchange Send-As under the submission lock, including retries.
//! Keep one guard per trusted binding. Rotate the generation after replacement,
//! revocation or loss of the guard. The reducer owns durable fences and must
//! commit the audit stamp and handoff together. Never cache a successful check.
#![forbid(unsafe_code)]

use crate::recoverable_items::Hold;
pub use crate::shared_delegation_depth_guard::{MAX_DELEGATES_PER_MAILBOX, MAX_GRANTS};
use setjoin_authz::principals::{
    AdminPrincipal, DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::{BTreeSet, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MANAGE: &str = "sharing.manage";

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The catalog parity test checks the complete set.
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
    pub delegate_id: ActorId,
    /// Must match the delegate's sealed user and mailbox principals.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub max_active_delegates: usize,
}

/// A directory row verified against effective rights and account eligibility.
/// Unix seconds, inclusive start and exclusive expiry.
#[derive(Clone, Copy)]
pub struct Grant {
    pub binding: Binding,
    pub permission: DelegatePermission,
    pub verified: bool,
    pub starts_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Inactive,
    Revoked,
}

/// Independently loaded facts. Active requires an enabled mailbox and eligible
/// delegate. Report known fences even on partial reads. None means unknown.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Policy>,
    /// Complete Send-As roster for this mailbox, including the selected grant.
    /// Exclude historical rows already reclaimed by storage. Supply None for
    /// failed or truncated reads.
    pub roster: Option<&'a [Grant]>,
    /// Trusted writer staged the stamp for this binding and exact submission.
    /// Never derive this flag from a request header or a previous attempt.
    pub audit_stamped: bool,
}

/// Internal codes only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Expired,
    InvalidTime,
    InvalidPolicy,
    Unavailable,
    Forbidden,
    AuditRequired,
    MailboxLimit,
    AllocationFailed,
}

#[derive(Clone, Copy)]
struct Session {
    identity: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
}

impl From<&UserPrincipal> for Session {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            identity: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Session {
    fn require_direct_user(
        self,
        tenant: i64,
        authority: (ActorId, Generation),
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.identity != authority
            || self.identity.1 == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_delegate(
        self,
        binding: Binding,
        identity: (ActorId, Generation),
        mailbox: MailboxId,
        direct: bool,
        authority: &MailboxAuthority,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding.tenant_id, identity)?;
        if !direct
            || mailbox != binding.mailbox_id
            || identity != (binding.delegate_id, binding.generation)
        {
            return Err(Denial::Forbidden);
        }
        match authority {
            MailboxAuthority::Delegated(rights) if rights.contains(&DelegatePermission::SendAs) => {
                Ok(())
            }
            _ => Err(Denial::Forbidden),
        }
    }
}

struct Revoker<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Revoker<'_> {
    fn authorize(
        &self,
        user: Session,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        user.require_direct_user(tenant, self.identity)?;
        let expected = "security";
        if self.identity.0 == binding.delegate_id
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(MANAGE)
            // An unrelated unconfined assignment cannot widen an OU grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[MANAGE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxSendAsAuditGuard {
    binding: Binding,
    ceiling: usize,
    terminal: Option<Denial>,
    last_now: i64,
    expires_at: Option<i64>,
}

impl MailboxSendAsAuditGuard {
    /// Pin the tenant ceiling independently of the live mailbox policy.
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
            expires_at: None,
        })
    }

    /// Clockless observation never authorizes a send. Stronger fences supersede
    /// weaker ones. No clear snapshot can reopen a closed generation.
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
        self.terminal.map_or(Ok(()), Err)
    }

    fn preflight(&mut self, live: &Snapshot<'_>, now: i64) -> Result<Policy, Denial> {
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
        live.policy
            .filter(|p| {
                p.binding == self.binding && (1..=self.ceiling).contains(&p.max_active_delegates)
            })
            .ok_or(Denial::InvalidPolicy)
    }

    /// Require fresh sealed principals and an explicit delegated Send-As right.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_send(live, now, |binding| {
            Session::from(user).require_delegate(
                binding,
                (mailbox.actor(), mailbox.generation()),
                mailbox.mailbox(),
                mailbox.impersonator().is_none() && mailbox.agent_grant_id().is_none(),
                mailbox.authority(),
            )
        })
    }

    fn check_send(
        &mut self,
        live: &Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let policy = self.preflight(live, now)?;
        authorize(self.binding)?;
        if self.expires_at.is_some_and(|end| now >= end) {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        let rows = live
            .roster
            .filter(|r| r.len() <= MAX_GRANTS)
            .ok_or(Denial::Unavailable)?;
        let mut matching = rows.iter().filter(|row| row.binding == self.binding);
        let grant = matching.next().ok_or(Denial::Forbidden)?;
        if matching.next().is_some() {
            return Err(Denial::Unavailable);
        }
        grant.validate(self.binding)?;
        if now >= grant.expires_at {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        if now < grant.starts_at {
            return Err(Denial::Forbidden);
        }
        policy.check_roster(rows, now)?;
        // Renewal requires a fresh generation. A stale read cannot extend a
        // shorter lifetime already verified, even if stamp staging failed.
        self.last_now = now;
        self.expires_at = Some(
            self.expires_at
                .map_or(grant.expires_at, |old| old.min(grant.expires_at)),
        );
        if !live.audit_stamped {
            return Err(Denial::AuditRequired);
        }
        Ok(())
    }

    /// Close the exact binding after checking live administrator reach. The
    /// reducer must persist the revocation. An overfull roster or missing send
    /// stamp must never prevent removal.
    pub fn revoke(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        now: i64,
        check_reach: impl FnOnce(ActorId, Binding) -> bool,
    ) -> Result<(), Denial> {
        self.revoke_with(live, now, |binding| {
            Revoker {
                identity: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(Session::from(user), binding, |wanted| {
                admin.global_any(wanted)
            })?;
            if !check_reach(admin.actor(), binding) {
                return Err(Denial::Forbidden);
            }
            Ok(())
        })
    }

    fn revoke_with(
        &mut self,
        live: &Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.preflight(live, now)?;
        authorize(self.binding)?;
        self.terminal = Some(Denial::Revoked);
        Ok(())
    }
}

impl Grant {
    fn validate(&self, target: Binding) -> Result<(), Denial> {
        if self.binding.tenant_id != target.tenant_id
            || self.binding.mailbox_id != target.mailbox_id
            || self.binding.generation == Generation(0)
            || !self.verified
            || self.permission != DelegatePermission::SendAs
        {
            return Err(Denial::Forbidden);
        }
        if self.starts_at < 0 || self.starts_at >= self.expires_at || self.expires_at > MAX_TIME {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }
}

impl Policy {
    fn check_roster(self, rows: &[Grant], now: i64) -> Result<(), Denial> {
        // Rebuild only the active set. Historical grants never occupy a slot.
        let mut active = HashSet::new();
        active
            .try_reserve(self.max_active_delegates)
            .map_err(|_| Denial::AllocationFailed)?;
        for row in rows {
            row.validate(self.binding)?;
            if !(row.starts_at..row.expires_at).contains(&now) {
                continue;
            }
            if active.len() >= self.max_active_delegates {
                return Err(Denial::MailboxLimit);
            }
            if !active.insert(row.binding.delegate_id) {
                return Err(Denial::Unavailable);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DelegatePermission::{FullAccess, SendAs, SendOnBehalf};
    use Denial::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(8).unwrap(),
            delegate_id: actor(9),
            generation: Generation(10),
        }
    }

    fn grant() -> Grant {
        Grant {
            binding: binding(),
            permission: SendAs,
            verified: true,
            starts_at: 0,
            expires_at: 100,
        }
    }

    fn snapshot(rows: &[Grant]) -> Snapshot<'_> {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            state: State::Active,
            policy: Some(Policy {
                binding: binding(),
                max_active_delegates: 2,
            }),
            roster: Some(rows),
            audit_stamped: true,
        }
    }

    fn guard() -> MailboxSendAsAuditGuard {
        MailboxSendAsAuditGuard::new(binding(), 2).unwrap()
    }

    fn session() -> Session {
        Session {
            identity: (binding().delegate_id, binding().generation),
            domain: Some(binding().tenant_id),
            direct: true,
        }
    }

    fn send(
        guard: &mut MailboxSendAsAuditGuard,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        guard.check_send(live, now, |b| {
            let user = session();
            user.require_delegate(
                b,
                user.identity,
                b.mailbox_id,
                true,
                &MailboxAuthority::Delegated(BTreeSet::from([SendAs])),
            )
        })
    }

    #[test]
    fn full_binding_precedes_clockless_fences_and_existing_latches() {
        let b = binding();
        let clear = snapshot(&[]);
        let mut g = guard();
        let revoked = Snapshot {
            state: State::Revoked,
            ..clear
        };
        for other in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(7).unwrap(),
                ..b
            },
            Binding {
                delegate_id: actor(8),
                ..b
            },
            Binding {
                generation: Generation(11),
                ..b
            },
        ] {
            let foreign = Snapshot {
                binding: other,
                ..revoked
            };
            assert_eq!(g.observe(&foreign), Err(InvalidScope));
            assert_eq!(g.observe(&clear), Ok(()));
            let mut closed = guard();
            assert_eq!(closed.observe(&revoked), Err(Revoked));
            assert_eq!(closed.observe(&foreign), Err(InvalidScope));
        }
        assert_eq!(g.observe(&revoked), Err(Revoked));
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        let immutable = Snapshot {
            immutable: Some(true),
            ..locked
        };
        let held = Snapshot {
            hold: Some(Hold::Discovery),
            ..immutable
        };
        for (live, reason) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            let partial = Snapshot {
                policy: None,
                roster: None,
                ..live
            };
            assert_eq!(g.check_send(&partial, -1, |_| unreachable!()), Err(reason));
            assert_eq!(g.observe(&clear), Err(reason));
            let mut fresh = guard();
            assert_eq!(
                fresh.revoke_with(&partial, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(
                fresh.check_send(
                    &Snapshot {
                        state: State::Quarantined,
                        ..clear
                    },
                    -1,
                    |_| unreachable!()
                ),
                Err(reason)
            );
        }
        assert_eq!(g.observe(&revoked), Err(LegalHold));
        assert_eq!(
            guard().observe(&Snapshot {
                hold: Some(Hold::Litigation),
                ..clear
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn transient_or_incomplete_reads_cannot_authorize_or_permanently_close() {
        let rows = [grant()];
        let live = snapshot(&rows);
        let mut g = guard();
        for bad in [
            Snapshot {
                state: State::Quarantined,
                ..live
            },
            Snapshot {
                state: State::Inactive,
                ..live
            },
            Snapshot { hold: None, ..live },
            Snapshot {
                locked: None,
                ..live
            },
            Snapshot {
                immutable: None,
                ..live
            },
        ] {
            assert_eq!(g.check_send(&bad, 50, |_| unreachable!()), Err(Unavailable));
        }
        assert_eq!(
            send(
                &mut g,
                &Snapshot {
                    roster: None,
                    ..live
                },
                50
            ),
            Err(Unavailable)
        );
        assert_eq!(send(&mut g, &live, 0), Ok(()));
    }

    #[test]
    fn ceilings_and_clock_fail_before_authority_and_preserve_time() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                MailboxSendAsAuditGuard::new(bad, 1),
                Err(InvalidScope)
            ));
        }
        for limit in [0, MAX_DELEGATES_PER_MAILBOX + 1, usize::MAX] {
            assert!(matches!(
                MailboxSendAsAuditGuard::new(b, limit),
                Err(InvalidPolicy)
            ));
        }
        let mut g = guard();
        let rows = [grant()];
        let mut live = snapshot(&rows);
        assert_eq!(send(&mut g, &live, 4), Ok(()));
        for now in [-1, 3, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                g.check_send(&live, now, |_| unreachable!()),
                Err(InvalidTime)
            );
        }
        let valid = live.policy.unwrap();
        for bad in [
            None,
            Some(Policy {
                max_active_delegates: 0,
                ..valid
            }),
            Some(Policy {
                max_active_delegates: 3,
                ..valid
            }),
            Some(Policy {
                max_active_delegates: usize::MAX,
                ..valid
            }),
            Some(Policy {
                binding: Binding { tenant_id: 8, ..b },
                ..valid
            }),
        ] {
            live.policy = bad;
            assert_eq!(
                g.check_send(&live, 200, |_| unreachable!()),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, 4);
        }
        assert_eq!(send(&mut g, &snapshot(&rows), 5), Ok(()));
    }

    #[test]
    fn every_attempt_requires_a_verified_current_grant_and_its_own_stamp() {
        let row = grant();
        let b = binding();
        let mut g = guard();
        assert_eq!(send(&mut g, &snapshot(&[]), 1), Err(Forbidden));
        for bad in [
            Grant {
                permission: FullAccess,
                ..row
            },
            Grant {
                permission: SendOnBehalf,
                ..row
            },
            Grant {
                verified: false,
                ..row
            },
            Grant {
                starts_at: 2,
                ..row
            },
            Grant {
                binding: Binding {
                    generation: Generation(9),
                    ..b
                },
                ..row
            },
            Grant {
                binding: Binding {
                    delegate_id: actor(3),
                    ..b
                },
                ..row
            },
        ] {
            assert_eq!(send(&mut g, &snapshot(&[bad]), 1), Err(Forbidden));
        }
        for bad in [
            Grant {
                starts_at: -1,
                ..row
            },
            Grant {
                starts_at: 100,
                ..row
            },
            Grant {
                expires_at: i64::MAX,
                ..row
            },
        ] {
            assert_eq!(send(&mut g, &snapshot(&[bad]), 1), Err(InvalidTime));
        }
        let rows = [row];
        let mut live = snapshot(&rows);
        assert_eq!(send(&mut g, &live, 1), Ok(()));
        live.audit_stamped = false;
        assert_eq!(send(&mut g, &live, 2), Err(AuditRequired));
        live.audit_stamped = true;
        assert_eq!(send(&mut g, &live, 2), Ok(()));
        assert_eq!(send(&mut g, &snapshot(&[]), 2), Err(Forbidden));
    }

    #[test]
    fn exclusive_expiry_cannot_be_extended_or_replayed() {
        let mut g = guard();
        let short = Grant {
            starts_at: 8,
            expires_at: 10,
            ..grant()
        };
        assert_eq!(send(&mut g, &snapshot(&[short]), 8), Ok(()));
        assert_eq!(send(&mut g, &snapshot(&[grant()]), 9), Ok(()));
        assert_eq!(send(&mut g, &snapshot(&[grant()]), 10), Err(Expired));
        assert_eq!(send(&mut g, &snapshot(&[short]), 8), Err(Expired));
        assert_eq!(send(&mut guard(), &snapshot(&[short]), 10), Err(Expired));
        assert_eq!(
            g.observe(&Snapshot {
                state: State::Revoked,
                ..snapshot(&[])
            }),
            Err(Revoked)
        );
    }

    #[test]
    fn an_unstamped_attempt_still_observes_a_shortened_grant() {
        let mut g = guard();
        assert_eq!(send(&mut g, &snapshot(&[grant()]), 1), Ok(()));
        let rows = [Grant {
            expires_at: 5,
            ..grant()
        }];
        let mut live = snapshot(&rows);
        live.audit_stamped = false;
        assert_eq!(send(&mut g, &live, 4), Err(AuditRequired));
        assert_eq!(send(&mut g, &snapshot(&[grant()]), 3), Err(InvalidTime));
        live.roster = None;
        assert_eq!(send(&mut g, &live, 5), Err(Expired));
        assert_eq!(send(&mut g, &snapshot(&[grant()]), 6), Err(Expired));
    }

    #[test]
    fn mailbox_cap_counts_only_active_distinct_delegates_and_reclaims_at_expiry() {
        let other = |id| Grant {
            binding: Binding {
                delegate_id: actor(id),
                ..binding()
            },
            ..grant()
        };
        let rows = [
            grant(),
            other(11),
            Grant {
                expires_at: 5,
                ..other(12)
            },
        ];
        let mut g = guard();
        assert_eq!(send(&mut g, &snapshot(&rows), 4), Err(MailboxLimit));
        assert_eq!(send(&mut g, &snapshot(&rows), 5), Ok(()));
        assert_eq!(
            send(&mut g, &snapshot(&[grant(), grant()]), 5),
            Err(Unavailable)
        );
        let too_many = vec![grant(); MAX_GRANTS + 1];
        assert_eq!(send(&mut g, &snapshot(&too_many), 5), Err(Unavailable));
        for bad in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(1).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            let rows = [
                grant(),
                Grant {
                    binding: bad,
                    ..grant()
                },
            ];
            assert_eq!(send(&mut g, &snapshot(&rows), 5), Err(Forbidden));
        }
    }

    #[test]
    fn only_the_direct_delegate_with_explicit_send_as_can_submit() {
        let b = binding();
        let user = session();
        let rights = MailboxAuthority::Delegated(BTreeSet::from([SendAs]));
        let check = |user: Session, id, mailbox, direct, auth: &MailboxAuthority| {
            user.require_delegate(b, id, mailbox, direct, auth)
        };
        for bad in [
            Session {
                direct: false,
                ..user
            },
            Session {
                domain: None,
                ..user
            },
            Session {
                domain: Some(8),
                ..user
            },
            Session {
                identity: (actor(3), b.generation),
                ..user
            },
            Session {
                identity: (b.delegate_id, Generation(0)),
                ..user
            },
            Session {
                identity: (b.delegate_id, Generation(5)),
                ..user
            },
        ] {
            assert_eq!(
                check(bad, bad.identity, b.mailbox_id, true, &rights),
                Err(Forbidden)
            );
        }
        for wrong in [
            MailboxAuthority::Owner,
            MailboxAuthority::Delegated(BTreeSet::from([FullAccess, SendOnBehalf])),
        ] {
            assert_eq!(
                check(user, user.identity, b.mailbox_id, true, &wrong),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(user, user.identity, b.mailbox_id, false, &rights),
            Err(Forbidden)
        );
        assert_eq!(
            check(
                user,
                user.identity,
                MailboxId::new(2).unwrap(),
                true,
                &rights
            ),
            Err(Forbidden)
        );
        assert_eq!(
            check(user, (actor(1), b.generation), b.mailbox_id, true, &rights),
            Err(Forbidden)
        );
    }

    #[test]
    fn exact_security_permissions_match_the_canonical_catalog() {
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
    fn revocation_requires_independent_scoped_security_authority() {
        let b = binding();
        let user = Session {
            identity: (actor(1), Generation(3)),
            ..session()
        };
        let security = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let valid = Revoker {
            identity: user.identity,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &permissions,
        };
        let check = |admin: &Revoker<'_>, user| admin.authorize(user, b, |_| unreachable!());
        assert_eq!(check(&valid, user), Ok(()));
        assert_eq!(
            check(
                &Revoker {
                    identity: session().identity,
                    ..valid
                },
                session()
            ),
            Err(Forbidden)
        );
        for denied in [
            Session {
                identity: (actor(1), Generation(0)),
                ..user
            },
            Session {
                direct: false,
                ..user
            },
            Session {
                domain: Some(8),
                ..user
            },
            Session {
                domain: None,
                ..user
            },
        ] {
            assert_eq!(
                check(
                    &Revoker {
                        identity: denied.identity,
                        ..valid
                    },
                    denied
                ),
                Err(Forbidden)
            );
        }
        for denied in [
            Revoker {
                identity: (actor(1), Generation(5)),
                ..valid
            },
            Revoker {
                admin_scope: Some(8),
                ..valid
            },
            Revoker {
                unconfined: false,
                ..valid
            },
            Revoker { roles: 0, ..valid },
            Revoker {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(check(&denied, user), Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(
                check(
                    &Revoker {
                        classes: Some(&classes),
                        ..valid
                    },
                    user
                ),
                Err(Forbidden)
            );
        }
        for names in [
            ["sharing.read", "users.read"],
            [MANAGE, "users.impersonate"],
            [MANAGE, "sharing.manage.extra"],
            [MANAGE, "users.create"],
        ] {
            let permissions = BTreeSet::from(names.map(str::to_owned));
            assert_eq!(
                check(
                    &Revoker {
                        permissions: &permissions,
                        ..valid
                    },
                    user
                ),
                Err(Forbidden)
            );
        }
        for scoped in [
            Revoker { roles: 2, ..valid },
            Revoker {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(scoped.authorize(user, b, |_| false), Err(Forbidden));
            assert_eq!(
                scoped.authorize(user, b, |keys| keys == ["sharing.manage"]),
                Ok(())
            );
        }
    }

    #[test]
    fn rejected_revocation_does_not_close_or_advance_the_binding() {
        let mut g = guard();
        let rows = [grant()];
        let live = snapshot(&rows);
        let removal = Snapshot {
            roster: None,
            audit_stamped: false,
            ..live
        };
        assert_eq!(
            g.revoke_with(&removal, 90, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(send(&mut g, &live, 10), Ok(()));
        assert_eq!(
            g.revoke_with(&removal, 9, |_| unreachable!()),
            Err(InvalidTime)
        );
        assert_eq!(g.revoke_with(&removal, 11, |_| Ok(())), Ok(()));
        assert_eq!(send(&mut g, &live, 12), Err(Revoked));
        let next = Binding {
            generation: Generation(11),
            ..binding()
        };
        let mut fresh = MailboxSendAsAuditGuard::new(next, 2).unwrap();
        assert_eq!(
            fresh.observe(&Snapshot {
                state: State::Revoked,
                ..live
            }),
            Err(InvalidScope)
        );
        assert_eq!(
            fresh.observe(&Snapshot {
                binding: next,
                ..live
            }),
            Ok(())
        );
    }
}
