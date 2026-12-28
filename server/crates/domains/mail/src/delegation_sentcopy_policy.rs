//! EX13-05 delegated access and Sent placement preflight. The caller resolves
//! identities and supplies fresh authority. The submission reducer owns handoff.

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    FullAccess,
    SendAs,
    SendOnBehalfOf,
}

/// Bind one operation to the authenticated actor and the original grant UUID.
/// Replacing a grant rotates its instance even if the permission is unchanged.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GrantBinding {
    pub target: Target,
    pub actor_id: i64,
    pub permission: Permission,
    pub grant_instance: u128,
}

#[derive(Clone, Copy)]
pub struct CurrentGrant {
    pub binding: GrantBinding,
    pub actor_enabled: bool,
    pub mailbox_enabled: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Both,
    DelegateOnly,
    SharedOnly,
}

impl Placement {
    fn with_shared_copy(self, enabled: Option<bool>) -> Result<Self, Denial> {
        match (enabled, self) {
            (None, _) => Err(Denial::InvalidPolicy),
            (Some(true), _) => Ok(self),
            (Some(false), Self::Both | Self::DelegateOnly) => Ok(Self::DelegateOnly),
            (Some(false), Self::SharedOnly) => Err(Denial::NoDestination),
        }
    }
}

/// Current mailbox settings, independent of the grant's lifetime.
#[derive(Clone, Copy)]
pub struct SentCopyPolicy {
    pub target: Target,
    pub placement: Placement,
    pub message_copy_for_sent_as_enabled: Option<bool>,
    pub message_copy_for_send_on_behalf_enabled: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Mailbox management only.
    FullAccess,
    /// The target is From, without a delegate Sender header.
    SendAs(Placement),
    /// The target is From and the delegate is Sender.
    SendOnBehalfOf(Placement),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    NoDestination,
}

/// Check the exact permission on every attempt, including deferred sends.
/// Supply no grant for missing authority and no policy for unknown placement.
pub fn evaluate(
    requested: GrantBinding,
    current: Option<&CurrentGrant>,
    policy: Option<&SentCopyPolicy>,
) -> Result<Decision, Denial> {
    let grant = current.ok_or(Denial::Forbidden)?;
    let target = requested.target;
    if target.tenant_id <= 0
        || target.company_id <= 0
        || target.mailbox_id <= 0
        || requested.actor_id <= 0
        || requested.grant_instance == 0
        || grant.binding != requested
        || grant.revoked
        || !grant.actor_enabled
        || !grant.mailbox_enabled
    {
        return Err(Denial::Forbidden);
    }

    let sent_policy = || {
        let policy = policy.ok_or(Denial::InvalidPolicy)?;
        if policy.target != target {
            return Err(Denial::Forbidden);
        }
        Ok(policy)
    };
    match requested.permission {
        Permission::FullAccess => Ok(Decision::FullAccess),
        Permission::SendAs => {
            let policy = sent_policy()?;
            policy
                .placement
                .with_shared_copy(policy.message_copy_for_sent_as_enabled)
                .map(Decision::SendAs)
        }
        Permission::SendOnBehalfOf => {
            let policy = sent_policy()?;
            policy
                .placement
                .with_shared_copy(policy.message_copy_for_send_on_behalf_enabled)
                .map(Decision::SendOnBehalfOf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::{Forbidden, InvalidPolicy, NoDestination};
    use super::Permission::{FullAccess, SendAs, SendOnBehalfOf};
    use super::Placement::{Both, DelegateOnly, SharedOnly};
    use super::*;

    const TARGET: Target = Target {
        tenant_id: 1,
        company_id: 2,
        mailbox_id: 3,
    };
    const POLICY: SentCopyPolicy = SentCopyPolicy {
        target: TARGET,
        placement: Both,
        message_copy_for_sent_as_enabled: Some(true),
        message_copy_for_send_on_behalf_enabled: Some(true),
    };
    const RIGHTS: [Permission; 3] = [FullAccess, SendAs, SendOnBehalfOf];

    fn binding(permission: Permission) -> GrantBinding {
        GrantBinding {
            target: TARGET,
            actor_id: 4,
            permission,
            grant_instance: 5,
        }
    }

    fn active(binding: GrantBinding) -> CurrentGrant {
        CurrentGrant {
            binding,
            actor_enabled: true,
            mailbox_enabled: true,
            revoked: false,
        }
    }

    fn check(permission: Permission, policy: Option<&SentCopyPolicy>) -> Result<Decision, Denial> {
        let request = binding(permission);
        evaluate(request, Some(&active(request)), policy)
    }

    #[test]
    fn only_the_requested_permission_can_authorize_an_operation() {
        for granted in RIGHTS {
            let grant = active(binding(granted));
            for (requested, allowed) in [
                (FullAccess, Decision::FullAccess),
                (SendAs, Decision::SendAs(Both)),
                (SendOnBehalfOf, Decision::SendOnBehalfOf(Both)),
            ] {
                let expected = if granted == requested {
                    Ok(allowed)
                } else {
                    Err(Forbidden)
                };
                assert_eq!(
                    evaluate(binding(requested), Some(&grant), Some(&POLICY)),
                    expected
                );
            }
        }
        assert_eq!(check(FullAccess, None), Ok(Decision::FullAccess));
    }

    #[test]
    fn flags_are_independent_and_only_the_selected_flag_is_required() {
        for (as_flag, behalf_flag, as_result, behalf_result) in [
            (Some(true), Some(true), Ok(Both), Ok(Both)),
            (Some(true), Some(false), Ok(Both), Ok(DelegateOnly)),
            (Some(false), Some(true), Ok(DelegateOnly), Ok(Both)),
            (Some(false), Some(false), Ok(DelegateOnly), Ok(DelegateOnly)),
            (None, Some(true), Err(InvalidPolicy), Ok(Both)),
            (Some(true), None, Ok(Both), Err(InvalidPolicy)),
        ] {
            let policy = SentCopyPolicy {
                message_copy_for_sent_as_enabled: as_flag,
                message_copy_for_send_on_behalf_enabled: behalf_flag,
                ..POLICY
            };
            assert_eq!(
                check(SendAs, Some(&policy)),
                as_result.map(Decision::SendAs)
            );
            assert_eq!(
                check(SendOnBehalfOf, Some(&policy)),
                behalf_result.map(Decision::SendOnBehalfOf)
            );
        }
        for permission in [SendAs, SendOnBehalfOf] {
            assert_eq!(check(permission, None), Err(InvalidPolicy));
        }
    }

    #[test]
    fn flags_cannot_add_a_forbidden_destination_or_discard_the_only_copy() {
        for (placement, flag, expected) in [
            (DelegateOnly, Some(true), Ok(DelegateOnly)),
            (DelegateOnly, Some(false), Ok(DelegateOnly)),
            (DelegateOnly, None, Err(InvalidPolicy)),
            (SharedOnly, Some(true), Ok(SharedOnly)),
            (SharedOnly, Some(false), Err(NoDestination)),
            (SharedOnly, None, Err(InvalidPolicy)),
        ] {
            let policy = SentCopyPolicy {
                placement,
                message_copy_for_sent_as_enabled: flag,
                message_copy_for_send_on_behalf_enabled: flag,
                ..POLICY
            };
            assert_eq!(check(SendAs, Some(&policy)), expected.map(Decision::SendAs));
            assert_eq!(
                check(SendOnBehalfOf, Some(&policy)),
                expected.map(Decision::SendOnBehalfOf)
            );
        }
    }

    #[test]
    fn missing_revoked_disabled_or_replaced_grants_deny_before_policy_lookup() {
        for permission in RIGHTS {
            let request = binding(permission);
            let grant = active(request);
            assert!(evaluate(request, Some(&grant), Some(&POLICY)).is_ok());
            assert_eq!(evaluate(request, None, Some(&POLICY)), Err(Forbidden));
            for current in [
                CurrentGrant {
                    revoked: true,
                    ..grant
                },
                CurrentGrant {
                    actor_enabled: false,
                    ..grant
                },
                CurrentGrant {
                    mailbox_enabled: false,
                    ..grant
                },
                active(GrantBinding {
                    grant_instance: 6,
                    ..request
                }),
                active(GrantBinding {
                    actor_id: 9,
                    ..request
                }),
            ] {
                for policy in [Some(&POLICY), None] {
                    assert_eq!(evaluate(request, Some(&current), policy), Err(Forbidden));
                }
            }
        }
    }

    fn altered_targets(id: i64) -> [Target; 3] {
        [
            Target {
                tenant_id: id,
                ..TARGET
            },
            Target {
                company_id: id,
                ..TARGET
            },
            Target {
                mailbox_id: id,
                ..TARGET
            },
        ]
    }

    #[test]
    fn grant_and_policy_must_each_match_the_entire_target() {
        for target in altered_targets(9) {
            let foreign = SentCopyPolicy { target, ..POLICY };
            for permission in RIGHTS {
                let request = binding(permission);
                let grant = active(GrantBinding { target, ..request });
                assert_eq!(
                    evaluate(request, Some(&grant), Some(&POLICY)),
                    Err(Forbidden)
                );
            }
            for permission in [SendAs, SendOnBehalfOf] {
                assert_eq!(check(permission, Some(&foreign)), Err(Forbidden));
            }
        }
    }

    #[test]
    fn matching_invalid_identifiers_never_authorize() {
        let valid = binding(FullAccess);
        for id in [0, -1] {
            for target in altered_targets(id) {
                let request = GrantBinding { target, ..valid };
                assert_eq!(
                    evaluate(request, Some(&active(request)), None),
                    Err(Forbidden)
                );
            }
            let request = GrantBinding {
                actor_id: id,
                ..valid
            };
            assert_eq!(
                evaluate(request, Some(&active(request)), None),
                Err(Forbidden)
            );
        }
        let nil = GrantBinding {
            grant_instance: 0,
            ..valid
        };
        assert_eq!(evaluate(nil, Some(&active(nil)), None), Err(Forbidden));
    }
}
