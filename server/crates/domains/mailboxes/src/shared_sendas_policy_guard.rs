//! Shared mailbox send ACL preflight. Keep one guard per server-pinned
//! grant instance across attempts. Reissue with a fresh UUID after closure.
//! Supply trusted directory rows and fresh principals under the submission
//! lock. The reducer owns durable revocation and final handoff. Never cache
//! an allow or rebuild a guard from a queued item's claims.
//!
//! Administrative checks confer no send rights. For an admitted send, use
//! the same grant and mode with `shared_sendas_policy` for originators and
//! Sent copies. No address, display name or message data enters this guard.
#![forbid(unsafe_code)]

use crate::delegate_send_policy::{DelegateSend, SendMode};
use crate::delegation_drift_diff::{Grantee, Mailbox};
use crate::shared_sendas_policy::{LiveGrant, Right};
use setjoin_authz::principals::{
    AdminPrincipal, DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};

/// Unix seconds through the last second of year 9999.
const MAX_TIME: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidTime,
    Revoked,
    Expired,
}

#[derive(Clone, Copy)]
pub struct Delegate {
    pub account: Grantee,
    pub guest: bool,
    pub agent: bool,
}

/// One effective ACL row joined to the delegate and shared mailbox.
/// A disabled account, mailbox or delegation closes this instance.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub grant: LiveGrant<'a>,
    pub delegate: Delegate,
    pub mailbox_enabled: bool,
    pub delegation_enabled: bool,
}

#[derive(Clone, Copy)]
struct Session {
    identity: (ActorId, Generation),
    domain_id: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Session {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            identity: (user.user(), user.generation()),
            domain_id: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Session {
    fn require_direct_user(
        self,
        tenant_id: i64,
        authority: (ActorId, Generation),
    ) -> Result<(), Denial> {
        if tenant_id <= 0
            || self.domain_id != Some(tenant_id)
            || self.identity != authority
            || authority.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum AdminAction {
    /// General mailbox settings only. Never authorizes delegate ACL writes.
    ChangeMailboxPolicy,
    Grant(Delegate, SendMode),
    Revoke(Grantee, SendMode),
}

impl AdminAction {
    fn requirement(
        self,
        tenant: i64,
        actor: ActorId,
    ) -> Result<(&'static str, &'static str), Denial> {
        let target = match self {
            Self::ChangeMailboxPolicy => {
                let [permission] = crate::USERS_CREATE;
                return Ok((permission, "system"));
            }
            Self::Grant(delegate, _) => {
                if !delegate.account.active || delegate.guest || delegate.agent {
                    return Err(Denial::Forbidden);
                }
                delegate.account
            }
            // Removal must remain possible after account deactivation.
            Self::Revoke(account, _) => account,
        };
        if target.tenant_id != tenant || target.actor_id == actor {
            return Err(Denial::Forbidden);
        }
        Ok(("sharing.manage", "security"))
    }
}

fn require_scope(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: impl FnOnce() -> bool,
) -> Result<(), Denial> {
    // The permission union loses the OU restriction of individual roles.
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || ((roles > 1 || admin_scope.is_none()) && !global())
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Check the exact administrative action on a directory-resolved shared
/// mailbox. Recheck target reach and apply only this mode in the reducer.
pub fn authorize_admin(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    mailbox: Mailbox,
    action: AdminAction,
) -> Result<(), Denial> {
    let tenant = mailbox.tenant_id;
    Session::from(user).require_direct_user(tenant, (admin.actor(), admin.generation()))?;
    let (permission, class) = action.requirement(tenant, user.user())?;
    require_scope(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        || admin.global_any(&[permission]),
    )?;
    let proof = admin
        .require_permission(permission)
        .map_err(|_| Denial::Forbidden)?;
    if proof.sod_enforced() && !admin.active_sod_classes().contains(class) {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

pub struct SharedSendAsPolicyGuard {
    mailbox: Mailbox,
    actor: ActorId,
    mode: SendMode,
    instance: String,
    terminal: Option<Denial>,
}

fn instance(value: &str) -> Result<String, Denial> {
    // Longest spelling accepted by the contracts parser is a UUID URN.
    if value.len() > 45 {
        return Err(Denial::Forbidden);
    }
    parse_nonzero_uuid(value).ok_or(Denial::Forbidden)
}

impl SharedSendAsPolicyGuard {
    pub fn new(mailbox: Mailbox, pinned: DelegateSend<'_>) -> Result<Self, Denial> {
        if mailbox.tenant_id <= 0 || mailbox.mailbox_id != pinned.mailbox_id {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            mailbox,
            actor: pinned.actor_id,
            mode: pinned.mode,
            instance: instance(pinned.grant_instance)?,
            terminal: None,
        })
    }

    /// Check the original selection on every attempt. Pass None for missing,
    /// ambiguous or incomplete evidence. Use observe when revocation prevents
    /// minting a mailbox principal.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        requested: SendMode,
        live: Option<Snapshot<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        if let Some(snapshot) = live {
            self.apply_fence(snapshot)?;
        }
        Session::from(user).require_direct_user(
            self.mailbox.tenant_id,
            (mailbox.actor(), mailbox.generation()),
        )?;
        if mailbox.actor() != self.actor
            || mailbox.mailbox() != self.mailbox.mailbox_id
            || mailbox.impersonator().is_some()
            || mailbox.agent_grant_id().is_some()
            || requested != self.mode
        {
            return Err(Denial::Forbidden);
        }
        self.check(mailbox.authority(), live, now)
    }

    /// Accept trusted lifecycle evidence even without a session or clock.
    /// This entry point never authorizes a send or discloses the latch.
    pub fn observe(&mut self, live: Snapshot<'_>) {
        let _ = self.apply_fence(live);
    }

    fn apply_fence(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        let grant = live.grant;
        let account = live.delegate.account;
        let right = match self.mode {
            SendMode::SendAs => Right::SendAs,
            SendMode::SendOnBehalf => Right::SendOnBehalfOf,
        };
        if grant.tenant_id != self.mailbox.tenant_id
            || grant.mailbox_id != self.mailbox.mailbox_id
            || grant.actor_id != self.actor
            || account.tenant_id != self.mailbox.tenant_id
            || account.actor_id != self.actor
            || grant.right != right
            || instance(grant.instance)? != self.instance
        {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if grant.revoked || !live.delegation_enabled || !live.mailbox_enabled || !account.active {
            self.terminal = Some(Denial::Revoked);
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    fn check(
        &mut self,
        authority: &MailboxAuthority,
        live: Option<Snapshot<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        let live = live.ok_or(Denial::Forbidden)?;
        self.apply_fence(live)?;
        if !(0..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if let Some(end) = live.grant.expires_at {
            if !(0..=MAX_TIME).contains(&end) {
                return Err(Denial::InvalidTime);
            }
            if now >= end {
                self.terminal = Some(Denial::Expired);
                return Err(Denial::Expired);
            }
        }
        if live.delegate.guest || live.delegate.agent {
            return Err(Denial::Forbidden);
        }
        // A submission proof alone does not establish the selected delegation mode.
        let permission = match self.mode {
            SendMode::SendAs => DelegatePermission::SendAs,
            SendMode::SendOnBehalf => DelegatePermission::SendOnBehalf,
        };
        if !matches!(authority, MailboxAuthority::Delegated(rights) if rights.contains(&permission))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::SendMode::{SendAs, SendOnBehalf};
    use super::*;
    use setjoin_contracts::ids::MailboxId;

    const INSTANCE: &str = "aaaaaaaa-1111-4222-8333-444444444444";

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).expect("positive fixture ID")
    }

    fn fixture(mode: SendMode) -> (SharedSendAsPolicyGuard, Snapshot<'static>) {
        let mailbox = Mailbox {
            tenant_id: 1,
            mailbox_id: MailboxId::new(17).expect("mailbox"),
        };
        let pinned = DelegateSend {
            actor_id: actor(3),
            mailbox_id: mailbox.mailbox_id,
            mode,
            grant_instance: INSTANCE,
        };
        let live = Snapshot {
            grant: LiveGrant {
                tenant_id: 1,
                actor_id: actor(3),
                mailbox_id: mailbox.mailbox_id,
                right: match mode {
                    SendAs => Right::SendAs,
                    SendOnBehalf => Right::SendOnBehalfOf,
                },
                instance: INSTANCE,
                revoked: false,
                expires_at: Some(100),
            },
            delegate: Delegate {
                account: Grantee {
                    tenant_id: 1,
                    actor_id: actor(3),
                    active: true,
                },
                guest: false,
                agent: false,
            },
            mailbox_enabled: true,
            delegation_enabled: true,
        };
        (
            SharedSendAsPolicyGuard::new(mailbox, pinned).expect("guard"),
            live,
        )
    }

    fn delegated(right: DelegatePermission) -> MailboxAuthority {
        MailboxAuthority::Delegated([right].into())
    }

    #[test]
    fn direct_session_binds_positive_tenant_actor_and_generation() {
        let id = (actor(3), Generation(4));
        let session = Session {
            identity: id,
            domain_id: Some(1),
            guest: false,
            impersonated: false,
            agent: false,
        };
        assert_eq!(session.require_direct_user(1, id), Ok(()));
        for bad in [
            Session {
                domain_id: None,
                ..session
            },
            Session {
                domain_id: Some(2),
                ..session
            },
            Session {
                guest: true,
                ..session
            },
            Session {
                impersonated: true,
                ..session
            },
            Session {
                agent: true,
                ..session
            },
        ] {
            assert_eq!(bad.require_direct_user(1, id), Err(Forbidden));
        }
        for other in [(actor(4), id.1), (id.0, Generation(5))] {
            assert_eq!(session.require_direct_user(1, other), Err(Forbidden));
        }
        let zero = Session {
            identity: (id.0, Generation(0)),
            ..session
        };
        assert_eq!(zero.require_direct_user(1, zero.identity), Err(Forbidden));
        let invalid = Session {
            domain_id: Some(0),
            ..session
        };
        assert_eq!(invalid.require_direct_user(0, id), Err(Forbidden));
    }

    #[test]
    fn admin_permissions_and_classes_are_operation_specific() {
        use AdminAction::*;
        let (_, live) = fixture(SendAs);
        let delegate = live.delegate;
        let admin = actor(4);
        assert_eq!(
            ChangeMailboxPolicy.requirement(1, admin),
            Ok(("users.create", "system"))
        );
        for mode in [SendAs, SendOnBehalf] {
            let grant = Grant(delegate, mode);
            assert_eq!(
                grant.requirement(1, admin),
                Ok(("sharing.manage", "security"))
            );
            assert_eq!(grant.requirement(2, admin), Err(Forbidden));
            assert_eq!(
                grant.requirement(1, delegate.account.actor_id),
                Err(Forbidden)
            );
            let inactive = Grantee {
                active: false,
                ..delegate.account
            };
            for bad in [
                Delegate {
                    guest: true,
                    ..delegate
                },
                Delegate {
                    agent: true,
                    ..delegate
                },
                Delegate {
                    account: inactive,
                    ..delegate
                },
            ] {
                assert_eq!(Grant(bad, mode).requirement(1, admin), Err(Forbidden));
            }
            let revoke = Revoke(inactive, mode);
            assert_eq!(
                revoke.requirement(1, admin),
                Ok(("sharing.manage", "security"))
            );
            assert_eq!(revoke.requirement(2, admin), Err(Forbidden));
        }
    }

    #[test]
    fn unrelated_roles_cannot_widen_scope() {
        let local = Some(1);
        let no_lookup = || unreachable!("scope already decisive");
        assert_eq!(require_scope(1, local, 1, true, no_lookup), Ok(()));
        assert_eq!(require_scope(1, local, 2, true, || true), Ok(()));
        assert_eq!(require_scope(1, None, 1, true, || true), Ok(()));
        for denied in [
            require_scope(1, Some(2), 2, true, no_lookup),
            require_scope(1, local, 0, true, no_lookup),
            require_scope(1, local, 1, false, no_lookup),
            require_scope(1, local, 2, true, || false),
            require_scope(1, None, 1, true, || false),
        ] {
            assert_eq!(denied, Err(Forbidden));
        }
    }

    #[test]
    fn invalid_pins_are_refused_without_echoing_input() {
        let (guard, live) = fixture(SendAs);
        let mailbox = guard.mailbox;
        let pinned = DelegateSend {
            actor_id: live.grant.actor_id,
            mailbox_id: mailbox.mailbox_id,
            mode: SendAs,
            grant_instance: INSTANCE,
        };
        for value in [
            "",
            "00000000-0000-0000-0000-000000000000",
            "Private Name <hidden@example.test>",
        ] {
            let bad = DelegateSend {
                grant_instance: value,
                ..pinned
            };
            let err = SharedSendAsPolicyGuard::new(mailbox, bad).err();
            assert_eq!(format!("{err:?}"), "Some(Forbidden)");
        }
        for wrong in [
            Mailbox {
                tenant_id: 0,
                ..mailbox
            },
            Mailbox {
                mailbox_id: MailboxId::new(18).expect("other"),
                ..mailbox
            },
        ] {
            assert_eq!(
                SharedSendAsPolicyGuard::new(wrong, pinned).err(),
                Some(Forbidden)
            );
        }
    }

    #[test]
    fn both_the_principal_and_live_row_must_have_the_selected_right() {
        use DelegatePermission as P;
        for (mode, required, other) in [
            (SendAs, P::SendAs, Right::SendOnBehalfOf),
            (SendOnBehalf, P::SendOnBehalf, Right::SendAs),
        ] {
            let (mut guard, live) = fixture(mode);
            for permission in [
                P::SendAs,
                P::SendOnBehalf,
                P::FullAccess,
                P::Read,
                P::ManageCalendar,
            ] {
                let expected = if permission == required {
                    Ok(())
                } else {
                    Err(Forbidden)
                };
                assert_eq!(
                    guard.check(&delegated(permission), Some(live), 99),
                    expected
                );
            }
            let both = MailboxAuthority::Delegated([P::SendAs, P::SendOnBehalf].into());
            assert_eq!(
                guard.check(&MailboxAuthority::Owner, Some(live), 99),
                Err(Forbidden)
            );
            assert_eq!(guard.check(&both, None, 99), Err(Forbidden));
            for right in [other, Right::FullAccess] {
                let mut wrong = live;
                wrong.grant.right = right;
                assert_eq!(guard.check(&both, Some(wrong), 99), Err(Forbidden));
            }
            assert_eq!(guard.check(&both, Some(live), 99), Ok(()));
        }
    }

    #[test]
    fn mismatches_neither_poison_nor_reveal_a_latch() {
        let authority = delegated(DelegatePermission::SendAs);
        let changes: &[fn(&mut Snapshot<'static>)] = &[
            |s| s.grant.tenant_id = 2,
            |s| s.grant.actor_id = actor(4),
            |s| s.grant.mailbox_id = MailboxId::new(18).expect("other mailbox"),
            |s| s.delegate.account.tenant_id = 2,
            |s| s.delegate.account.actor_id = actor(4),
            |s| s.grant.right = Right::SendOnBehalfOf,
            |s| s.grant.instance = "bbbbbbbb-1111-4222-8333-444444444444",
            |s| s.grant.instance = "00000000-0000-0000-0000-000000000000",
            |s| s.grant.instance = "aaaaaaaa-1111-4222-8333-444444444444-too-long!",
        ];
        for change in changes {
            let (mut guard, live) = fixture(SendAs);
            let mut wrong = live;
            change(&mut wrong);
            wrong.grant.revoked = true;
            assert_eq!(guard.check(&authority, Some(wrong), -1), Err(Forbidden));
            assert_eq!(guard.check(&authority, Some(live), 99), Ok(()));
            let mut revoked = live;
            revoked.grant.revoked = true;
            guard.observe(revoked);
            assert_eq!(guard.check(&authority, Some(wrong), 99), Err(Forbidden));
            assert_eq!(guard.check(&authority, Some(live), 99), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_survives_invalid_clocks_policy_and_stale_retries() {
        let changes: &[fn(&mut Snapshot<'static>)] = &[
            |s| s.grant.revoked = true,
            |s| s.delegation_enabled = false,
            |s| s.mailbox_enabled = false,
            |s| s.delegate.account.active = false,
        ];
        let authority = delegated(DelegatePermission::SendOnBehalf);
        for change in changes {
            for now in [-1, 100, i64::MAX] {
                let (mut guard, live) = fixture(SendOnBehalf);
                let mut closed = live;
                change(&mut closed);
                closed.grant.instance = "AAAAAAAA111142228333444444444444";
                closed.grant.expires_at = Some(-1);
                closed.delegate.guest = true;
                assert_eq!(
                    guard.check(&MailboxAuthority::Owner, Some(closed), now),
                    Err(Revoked)
                );
                assert_eq!(guard.check(&authority, Some(live), 0), Err(Revoked));
                assert_eq!(
                    guard.check(&MailboxAuthority::Owner, Some(live), -1),
                    Err(Revoked)
                );
            }
        }
    }

    #[test]
    fn only_valid_time_can_expire_and_first_terminal_outcome_wins() {
        let (mut guard, mut live) = fixture(SendAs);
        let authority = delegated(DelegatePermission::SendAs);
        for time in [-1, i64::MAX] {
            assert_eq!(guard.check(&authority, Some(live), time), Err(InvalidTime));
            let mut bad = live;
            bad.grant.expires_at = Some(time);
            assert_eq!(guard.check(&authority, Some(bad), 99), Err(InvalidTime));
        }
        for (guest, agent) in [(true, false), (false, true)] {
            let mut bad = live;
            bad.delegate.guest = guest;
            bad.delegate.agent = agent;
            assert_eq!(guard.check(&authority, Some(bad), 99), Err(Forbidden));
        }
        assert_eq!(guard.check(&authority, Some(live), 99), Ok(()));
        assert_eq!(guard.check(&authority, Some(live), 100), Err(Expired));
        live.grant.revoked = true;
        assert_eq!(guard.check(&authority, Some(live), -1), Err(Expired));
        live.grant.revoked = false;
        live.grant.expires_at = None;
        assert_eq!(guard.check(&authority, Some(live), 0), Err(Expired));
    }
}
