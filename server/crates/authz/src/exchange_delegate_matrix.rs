//! Exchange delegate preflight for one operation (#1553, #1562).
//!
//! Whole-mailbox access requires FullAccess. Each send mode requires its
//! own grant, even when both are present. ActiveSync supports opening a
//! shared mailbox and sending as it, subject to tenant and device policy.
//! A revoked permission overrides the matching grant only. Revoking the
//! delegation blocks all operations, including retries.
//!
//! Supply fresh sealed principals and complete server-side evidence under the
//! same revocation lock as dispatch. Never reuse a decision on retry. Owner
//! operations, folder ACLs, device provisioning and final submission checks
//! remain with their respective guards.
#![forbid(unsafe_code)]

use crate::principals::{DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Select one explicit operation. Never infer a sender mode from the grants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Open the whole mailbox, including mobile shared-mailbox sync.
    OpenMailbox,
    SendAs,
    SendOnBehalf,
}

impl Operation {
    fn required(self) -> DelegatePermission {
        match self {
            Self::OpenMailbox => DelegatePermission::FullAccess,
            Self::SendAs => DelegatePermission::SendAs,
            Self::SendOnBehalf => DelegatePermission::SendOnBehalf,
        }
    }
}

/// Independently resolved tenant, grantee and represented mailbox.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub mailbox: MailboxId,
    pub generation: Generation,
}

/// Selected by the host. ActiveSync requires the current authenticated
/// device's partnership, including its policy and wipe clearance.
#[derive(Clone, Copy)]
pub enum Channel {
    Exchange,
    ActiveSync {
        partnership: Binding,
        device_allowed: bool,
        revoked: bool,
    },
}

/// Live restrictions can only narrow the sealed mailbox grants. The snapshot
/// is valid on `[valid_from_utc, expires_at_utc)` in UTC Unix seconds.
pub struct Delegation {
    pub binding: Binding,
    pub valid_from_utc: i64,
    pub expires_at_utc: i64,
    pub revoked: bool,
    pub revoked_permissions: BTreeSet<DelegatePermission>,
    pub shared_mailbox: bool,
    pub mobile_enabled: bool,
}

/// Internal outcomes. Return a uniform refusal to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Revoked,
    InvalidTime,
    MobileDenied,
    MissingPermission,
}

impl Delegation {
    /// Check a direct delegate only. The authenticated domain must match
    /// the tenant of the represented mailbox.
    pub fn authorize(
        &self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        channel: Channel,
        operation: Operation,
        now_utc: i64,
    ) -> Result<(), Denial> {
        let target = self.binding;
        if target.tenant_id <= 0
            || user.domain_id() != Some(target.tenant_id)
            || target.generation == Generation(0)
            || user.generation() != target.generation
            || mailbox.generation() != target.generation
            || user.user() != target.actor
            || mailbox.actor() != target.actor
            || mailbox.mailbox() != target.mailbox
        {
            return Err(Denial::BindingMismatch);
        }
        if user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || mailbox.impersonator().is_some()
            || mailbox.agent_grant_id().is_some()
        {
            return Err(Denial::Forbidden);
        }
        let MailboxAuthority::Delegated(grants) = mailbox.authority() else {
            return Err(Denial::Forbidden);
        };

        let required = operation.required();
        if self.revoked || self.revoked_permissions.contains(&required) {
            return Err(Denial::Revoked);
        }
        if let Channel::ActiveSync {
            partnership,
            device_allowed,
            revoked,
        } = channel
        {
            if partnership != target {
                return Err(Denial::BindingMismatch);
            }
            if revoked {
                return Err(Denial::Revoked);
            }
            // ComposeMail sends as the mailbox and cannot preserve an
            // on-behalf-of sender. Never convert one mode to the other.
            if !self.shared_mailbox
                || !self.mobile_enabled
                || !device_allowed
                || operation == Operation::SendOnBehalf
            {
                return Err(Denial::MobileDenied);
            }
        }
        if self.valid_from_utc < 0
            || self.expires_at_utc > MAX_UNIX_SECONDS
            || !(self.valid_from_utc..self.expires_at_utc).contains(&now_utc)
        {
            return Err(Denial::InvalidTime);
        }
        if !grants.contains(&required) {
            return Err(Denial::MissingPermission);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::GroupMembership;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::InvalidId;
    use std::sync::Arc;
    use DelegatePermission::{FullAccess, ManageCalendar, Read, SendAs, SendOnBehalf};
    use Operation::OpenMailbox;

    const NOW: i64 = 1_800_000_000;

    fn binding() -> Result<Binding, InvalidId> {
        Ok(Binding {
            tenant_id: 7,
            actor: ActorId::new(11)?,
            mailbox: MailboxId::new(21)?,
            generation: Generation(3),
        })
    }

    fn delegation(binding: Binding) -> Delegation {
        Delegation {
            binding,
            valid_from_utc: NOW,
            expires_at_utc: NOW + 60,
            revoked: false,
            revoked_permissions: BTreeSet::new(),
            shared_mailbox: true,
            mobile_enabled: true,
        }
    }

    fn user(target: Binding, guest: bool, impersonator: Option<ActorId>) -> UserPrincipal {
        UserPrincipal::new(
            target.actor,
            guest,
            Some(target.tenant_id),
            Arc::new(GroupMembership::default()),
            BTreeSet::new(),
            target.generation,
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    fn mailbox(target: Binding, authority: MailboxAuthority) -> MailboxPrincipal {
        MailboxPrincipal::new(
            target.actor,
            target.mailbox,
            authority,
            target.generation,
            Arc::new(GroupMembership::default()),
            None,
            AuditMeta::new("", ""),
            None,
        )
    }

    fn delegate(target: Binding, permissions: &[DelegatePermission]) -> MailboxPrincipal {
        mailbox(
            target,
            MailboxAuthority::Delegated(permissions.iter().copied().collect()),
        )
    }

    fn mobile(partnership: Binding) -> Channel {
        Channel::ActiveSync {
            partnership,
            device_allowed: true,
            revoked: false,
        }
    }

    #[test]
    fn every_grant_and_revoke_subset_is_independent_and_repeatable() -> Result<(), InvalidId> {
        let target = binding()?;
        let actor = user(target, false, None);
        let operations = [OpenMailbox, Operation::SendAs, Operation::SendOnBehalf];
        let cases: &[(&[DelegatePermission], [bool; 3])] = &[
            (&[], [false, false, false]),
            (&[FullAccess], [true, false, false]),
            (&[SendAs], [false, true, false]),
            (&[SendOnBehalf], [false, false, true]),
            (&[FullAccess, SendAs], [true, true, false]),
            (&[FullAccess, SendOnBehalf], [true, false, true]),
            (&[SendAs, SendOnBehalf], [false, true, true]),
            (&[FullAccess, SendAs, SendOnBehalf], [true, true, true]),
            (&[Read, ManageCalendar], [false, false, false]),
        ];
        for &(grants, allowed) in cases {
            let principal = delegate(target, grants);
            for &(revokes, blocked) in cases {
                let mut live = delegation(target);
                live.revoked_permissions.extend(revokes.iter().copied());
                for (index, op) in operations.into_iter().enumerate() {
                    for channel in [Channel::Exchange, mobile(target)] {
                        let is_mobile = matches!(channel, Channel::ActiveSync { .. });
                        let expected = if blocked[index] {
                            Err(Denial::Revoked)
                        } else if is_mobile && op == Operation::SendOnBehalf {
                            Err(Denial::MobileDenied)
                        } else if allowed[index] {
                            Ok(())
                        } else {
                            Err(Denial::MissingPermission)
                        };
                        let check = || live.authorize(&actor, &principal, channel, op, NOW);
                        assert_eq!(
                            check(),
                            expected,
                            "{grants:?} {revokes:?} {op:?} mobile={is_mobile}"
                        );
                        assert_eq!(check(), expected);
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn global_revoke_wins_even_with_all_grants_and_expired_evidence() -> Result<(), InvalidId> {
        let target = binding()?;
        let actor = user(target, false, None);
        let principal = delegate(target, &[FullAccess, SendAs, SendOnBehalf]);
        let mut live = delegation(target);
        live.revoked = true;
        for channel in [Channel::Exchange, mobile(target)] {
            for op in [OpenMailbox, Operation::SendAs, Operation::SendOnBehalf] {
                for now in [NOW, live.expires_at_utc] {
                    assert_eq!(
                        live.authorize(&actor, &principal, channel, op, now),
                        Err(Denial::Revoked)
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn mobile_needs_shared_target_policy_and_live_device_clearance() -> Result<(), InvalidId> {
        let target = binding()?;
        let actor = user(target, false, None);
        let principal = delegate(target, &[FullAccess, SendAs]);
        let blocked = Channel::ActiveSync {
            partnership: target,
            device_allowed: false,
            revoked: false,
        };
        let revoked = Channel::ActiveSync {
            partnership: target,
            device_allowed: true,
            revoked: true,
        };
        for op in [OpenMailbox, Operation::SendAs] {
            let mut live = delegation(target);
            let check = |snapshot: &Delegation, channel| {
                snapshot.authorize(&actor, &principal, channel, op, NOW)
            };
            assert_eq!(check(&live, revoked), Err(Denial::Revoked));
            assert_eq!(check(&live, blocked), Err(Denial::MobileDenied));
            live.mobile_enabled = false;
            assert_eq!(check(&live, mobile(target)), Err(Denial::MobileDenied));
            assert_eq!(check(&live, Channel::Exchange), Ok(()));
            live.mobile_enabled = true;
            live.shared_mailbox = false;
            assert_eq!(check(&live, mobile(target)), Err(Denial::MobileDenied));
            assert_eq!(check(&live, Channel::Exchange), Ok(()));
        }
        Ok(())
    }

    #[test]
    fn reject_cross_tenant_or_stale_authority_and_partnerships() -> Result<(), InvalidId> {
        let target = binding()?;
        let live = delegation(target);
        let actor = user(target, false, None);
        let principal = delegate(target, &[FullAccess]);
        for other in [
            Binding {
                tenant_id: 8,
                ..target
            },
            Binding {
                actor: ActorId::new(12)?,
                ..target
            },
            Binding {
                mailbox: MailboxId::new(22)?,
                ..target
            },
            Binding {
                generation: Generation(4),
                ..target
            },
        ] {
            assert_eq!(
                delegation(other).authorize(
                    &actor,
                    &principal,
                    Channel::Exchange,
                    OpenMailbox,
                    NOW
                ),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                live.authorize(&actor, &principal, mobile(other), OpenMailbox, NOW),
                Err(Denial::BindingMismatch)
            );
        }
        for invalid in [
            Binding {
                tenant_id: 0,
                ..target
            },
            Binding {
                tenant_id: -1,
                ..target
            },
            Binding {
                generation: Generation(0),
                ..target
            },
        ] {
            assert_eq!(
                delegation(invalid).authorize(
                    &user(invalid, false, None),
                    &delegate(invalid, &[FullAccess]),
                    mobile(invalid),
                    OpenMailbox,
                    NOW
                ),
                Err(Denial::BindingMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn both_principals_must_match_the_actor_and_generation() -> Result<(), InvalidId> {
        let target = binding()?;
        let live = delegation(target);
        let actor = user(target, false, None);
        let principal = delegate(target, &[FullAccess]);
        let check = |user: &UserPrincipal, mailbox: &MailboxPrincipal| {
            live.authorize(user, mailbox, Channel::Exchange, OpenMailbox, NOW)
        };
        for other in [
            Binding {
                actor: ActorId::new(12)?,
                ..target
            },
            Binding {
                generation: Generation(4),
                ..target
            },
        ] {
            assert_eq!(
                check(&user(other, false, None), &principal),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                check(&actor, &delegate(other, &[FullAccess])),
                Err(Denial::BindingMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn owner_and_indirect_actors_cannot_use_delegate_path() -> Result<(), InvalidId> {
        let target = binding()?;
        let live = delegation(target);
        let actor = user(target, false, None);
        let principal = delegate(target, &[SendAs]);
        let check = |user: &UserPrincipal, mailbox: &MailboxPrincipal| {
            live.authorize(user, mailbox, Channel::Exchange, Operation::SendAs, NOW)
        };
        assert_eq!(
            check(&actor, &mailbox(target, MailboxAuthority::Owner)),
            Err(Denial::Forbidden)
        );
        for indirect in [
            user(target, true, None),
            user(target, false, Some(ActorId::new(12)?)),
            actor.with_agent_grant_id(Some("agent".into())),
        ] {
            assert_eq!(check(&indirect, &principal), Err(Denial::Forbidden));
        }
        Ok(())
    }

    #[test]
    fn validity_is_half_open_and_rejects_malformed_or_extreme_times() -> Result<(), InvalidId> {
        let target = binding()?;
        let actor = user(target, false, None);
        let principal = delegate(target, &[FullAccess]);
        let check = |start, end, now| {
            let mut live = delegation(target);
            live.valid_from_utc = start;
            live.expires_at_utc = end;
            live.authorize(&actor, &principal, Channel::Exchange, OpenMailbox, now)
        };
        assert_eq!(check(0, 1, 0), Ok(()));
        assert_eq!(check(NOW, MAX_UNIX_SECONDS, MAX_UNIX_SECONDS - 1), Ok(()));
        for (start, end, now) in [
            (NOW, NOW + 1, NOW - 1),
            (NOW, NOW + 1, NOW + 1),
            (NOW, NOW, NOW),
            (NOW, NOW - 1, NOW),
            (-1, NOW, 0),
            (0, MAX_UNIX_SECONDS + 1, NOW),
            (0, i64::MAX, NOW),
            (0, NOW, i64::MIN),
            (0, NOW, i64::MAX),
        ] {
            assert_eq!(check(start, end, now), Err(Denial::InvalidTime));
        }
        Ok(())
    }
}
