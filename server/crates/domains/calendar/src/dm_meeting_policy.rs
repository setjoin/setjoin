//! Participants-only admission for meetings started in a DM (G09).
//!
//! Resolve the meeting, authenticated actor and current DM membership on the
//! server for every operation, including redemption of an issued token. A link
//! only identifies the target. Check each recipient separately before delivery.
//! Serialize the check and its use with revocation. Never cache an allow result.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub dm_thread_id: i64,
    pub meeting_id: i64,
}

/// Authoritative meeting record, resolved independently of the requested scope.
#[derive(Clone, Copy)]
pub struct DmMeeting {
    pub scope: Scope,
    pub organizer_id: i64,
}

/// Verified principal of the person who would receive access.
#[derive(Clone, Copy)]
pub struct Actor {
    pub tenant_id: i64,
    pub user_id: i64,
    pub guest: bool,
}

/// Current effective membership in the originating DM. Supply `None` for a
/// missing, ambiguous or unavailable lookup.
#[derive(Clone, Copy)]
pub struct Membership {
    pub tenant_id: i64,
    pub dm_thread_id: i64,
    pub user_id: i64,
    pub active: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audience {
    Channel { channel_id: i64 },
    External,
}

/// Server-verified explicit approval for this specific policy change.
/// Never construct this from a request flag or a forwarded invitation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OrganizerApproval {
    pub scope: Scope,
    pub approver_id: i64,
    pub audience: Audience,
}

#[derive(Clone, Copy)]
pub enum Action {
    Join,
    ReceiveJoinUrl,
    ReceiveJoinToken,
    ViewMetadata,
    /// Authorizes only the change. Broader access requires a separately
    /// committed policy and cannot be granted through this DM check.
    ChangePolicy {
        audience: Audience,
        approval: Option<OrganizerApproval>,
    },
}

/// The same public failure for absent resources and all authorization failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

impl Denied {
    pub const fn code(self) -> &'static str {
        "notFound"
    }
}

/// Check one operation against current server facts. Even the organizer must
/// still belong to the DM to approve a change.
pub fn authorize(
    target: Scope,
    meeting: Option<DmMeeting>,
    actor: Actor,
    membership: Option<Membership>,
    action: Action,
) -> Result<(), Denied> {
    let meeting = meeting.ok_or(Denied)?;
    let member = membership.ok_or(Denied)?;
    if target != meeting.scope
        || target.tenant_id <= 0
        || target.dm_thread_id <= 0
        || target.meeting_id <= 0
        || meeting.organizer_id <= 0
        || actor.tenant_id != target.tenant_id
        || actor.user_id <= 0
        || actor.guest
        || member.tenant_id != target.tenant_id
        || member.dm_thread_id != target.dm_thread_id
        || member.user_id != actor.user_id
        || !member.active
    {
        return Err(Denied);
    }

    match action {
        Action::Join | Action::ReceiveJoinUrl | Action::ReceiveJoinToken | Action::ViewMetadata => {
            Ok(())
        }
        Action::ChangePolicy { audience, approval } => {
            let required = OrganizerApproval {
                scope: target,
                approver_id: meeting.organizer_id,
                audience,
            };
            if actor.user_id != meeting.organizer_id
                || matches!(audience, Audience::Channel { channel_id } if channel_id <= 0)
                || approval != Some(required)
            {
                return Err(Denied);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        dm_thread_id: 2,
        meeting_id: 3,
    };
    const MEETING: DmMeeting = DmMeeting {
        scope: SCOPE,
        organizer_id: 4,
    };
    const USER: Actor = Actor {
        tenant_id: SCOPE.tenant_id,
        user_id: 5,
        guest: false,
    };
    const MEMBER: Membership = Membership {
        tenant_id: SCOPE.tenant_id,
        dm_thread_id: SCOPE.dm_thread_id,
        user_id: USER.user_id,
        active: true,
    };
    const ACCESS: [Action; 4] = [
        Action::Join,
        Action::ReceiveJoinUrl,
        Action::ReceiveJoinToken,
        Action::ViewMetadata,
    ];

    fn check(actor: Actor, member: Option<Membership>, action: Action) -> Result<(), Denied> {
        authorize(SCOPE, Some(MEETING), actor, member, action)
    }

    #[test]
    fn active_member_loses_all_access_immediately_on_removal() {
        let removed = Membership {
            active: false,
            ..MEMBER
        };
        for action in ACCESS {
            assert_eq!(check(USER, Some(MEMBER), action), Ok(()));
            assert_eq!(check(USER, Some(removed), action), Err(Denied));
            assert_eq!(check(USER, None, action), Err(Denied));
        }
    }

    #[test]
    fn forwarded_link_and_senders_membership_cannot_admit_an_outsider() {
        let outsider = Actor { user_id: 6, ..USER };
        for action in ACCESS {
            assert_eq!(check(outsider, None, action), Err(Denied));
            assert_eq!(check(outsider, Some(MEMBER), action), Err(Denied));
        }
    }

    #[test]
    fn guest_and_cross_tenant_id_collisions_are_denied() {
        let guest = Actor {
            guest: true,
            ..USER
        };
        let foreign = Actor {
            tenant_id: 7,
            ..USER
        };
        let other_tenant = Membership {
            tenant_id: 7,
            ..MEMBER
        };
        let other_dm = Membership {
            dm_thread_id: 8,
            ..MEMBER
        };
        for action in ACCESS {
            assert_eq!(check(guest, Some(MEMBER), action), Err(Denied));
            assert_eq!(check(foreign, Some(MEMBER), action), Err(Denied));
            assert_eq!(check(foreign, Some(other_tenant), action), Err(Denied));
            assert_eq!(check(USER, Some(other_tenant), action), Err(Denied));
            assert_eq!(check(USER, Some(other_dm), action), Err(Denied));
        }
    }

    #[test]
    fn every_part_of_the_meeting_binding_must_match() {
        for scope in [
            Scope {
                tenant_id: 7,
                ..SCOPE
            },
            Scope {
                dm_thread_id: 8,
                ..SCOPE
            },
            Scope {
                meeting_id: 9,
                ..SCOPE
            },
        ] {
            let other = DmMeeting { scope, ..MEETING };
            for action in ACCESS {
                assert_eq!(
                    authorize(SCOPE, Some(other), USER, Some(MEMBER), action),
                    Err(Denied)
                );
            }
        }
    }

    #[test]
    fn matching_placeholder_ids_cannot_establish_authority() {
        for (tenant_id, dm_thread_id, meeting_id, user_id, organizer_id) in [
            (0, 2, 3, 5, 4),
            (1, -1, 3, 5, 4),
            (1, 2, 0, 5, 4),
            (1, 2, 3, 0, 4),
            (1, 2, 3, 5, 0),
        ] {
            let scope = Scope {
                tenant_id,
                dm_thread_id,
                meeting_id,
            };
            let meeting = DmMeeting {
                scope,
                organizer_id,
            };
            let actor = Actor {
                tenant_id,
                user_id,
                ..USER
            };
            let member = Membership {
                tenant_id,
                dm_thread_id,
                user_id,
                ..MEMBER
            };
            assert_eq!(
                authorize(scope, Some(meeting), actor, Some(member), Action::Join),
                Err(Denied)
            );
        }
    }

    #[test]
    fn escalation_requires_the_active_organizer_and_exact_explicit_approval() {
        let organizer = Actor {
            user_id: MEETING.organizer_id,
            ..USER
        };
        let membership = Membership {
            user_id: organizer.user_id,
            ..MEMBER
        };
        let consent = |audience| OrganizerApproval {
            scope: SCOPE,
            approver_id: organizer.user_id,
            audience,
        };
        let invalid_channel = Audience::Channel { channel_id: 0 };
        let invalid_change = Action::ChangePolicy {
            audience: invalid_channel,
            approval: Some(consent(invalid_channel)),
        };
        assert_eq!(
            check(organizer, Some(membership), invalid_change),
            Err(Denied)
        );

        for audience in [Audience::Channel { channel_id: 10 }, Audience::External] {
            let approval = consent(audience);
            let change = |approval| Action::ChangePolicy { audience, approval };
            let approved = change(Some(approval));
            assert_eq!(check(organizer, Some(membership), approved), Ok(()));
            assert_eq!(check(USER, Some(MEMBER), approved), Err(Denied));
            assert_eq!(check(organizer, None, approved), Err(Denied));
            let removed = Membership {
                active: false,
                ..membership
            };
            assert_eq!(check(organizer, Some(removed), approved), Err(Denied));
            for invalid in [
                None,
                Some(OrganizerApproval {
                    approver_id: USER.user_id,
                    ..approval
                }),
                Some(OrganizerApproval {
                    scope: Scope {
                        meeting_id: 9,
                        ..SCOPE
                    },
                    ..approval
                }),
                Some(OrganizerApproval {
                    audience: Audience::Channel { channel_id: 11 },
                    ..approval
                }),
            ] {
                assert_eq!(
                    check(organizer, Some(membership), change(invalid)),
                    Err(Denied)
                );
            }
            assert_eq!(check(USER, None, Action::Join), Err(Denied));
        }
    }

    #[test]
    fn missing_meeting_and_denials_have_one_public_code() {
        let guest = Actor {
            guest: true,
            ..USER
        };
        for action in ACCESS {
            for result in [
                authorize(SCOPE, None, USER, Some(MEMBER), action),
                check(USER, None, action),
                check(guest, Some(MEMBER), action),
                check(
                    USER,
                    Some(Membership {
                        active: false,
                        ..MEMBER
                    }),
                    action,
                ),
            ] {
                assert_eq!(result.map_err(Denied::code), Err("notFound"));
            }
        }
    }
}
