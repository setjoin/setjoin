//! Read-only role checks for channel-scheduled meetings (#1179).
//! Resolve the authenticated actor and any target from fresh, server-side
//! membership and meeting records. Recheck before committing an action.
//! These decisions grant no channel access or media credentials.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub channel_id: i64,
    pub meeting_id: i64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct GuestPolicy {
    pub tenant_allows_guests: bool,
    pub meeting_allows_guests: bool,
}

pub struct Meeting {
    pub scope: Scope,
    pub guests: GuestPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Organizer,
    CoOrganizer,
    Presenter,
    Attendee,
    Removed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Membership {
    Member,
    /// Active external or guest membership in the host tenant's channel.
    Guest,
    NonMember,
    Removed,
}

/// The scope binds the current channel membership and the assigned meeting role.
#[derive(Clone, Copy, Debug)]
pub struct Participant {
    pub scope: Scope,
    pub user_id: i64,
    pub membership: Membership,
    pub role: Role,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "only Direct permits entry without lobby admission"]
pub enum JoinPath {
    Direct,
    /// May request entry only. Admission requires a separate moderator decision.
    Lobby,
}

#[derive(Clone, Copy, Debug)]
pub enum Action {
    Present,
    AdmitLobby(Participant),
    ChangeRole { target: Participant, role: Role },
    LockMeeting,
    EndMeeting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    NotChannelMember,
    Removed,
    GuestsDisabled,
    Forbidden,
}

impl Meeting {
    /// Check current eligibility before deciding whether the lobby is required.
    pub fn join_path(&self, participant: Participant) -> Result<JoinPath, Denial> {
        if self.scope.tenant_id <= 0
            || self.scope.channel_id <= 0
            || self.scope.meeting_id <= 0
            || participant.scope != self.scope
            || participant.user_id <= 0
        {
            return Err(Denial::InvalidScope);
        }
        match (participant.membership, participant.role) {
            (Membership::Removed, _) | (_, Role::Removed) => Err(Denial::Removed),
            (Membership::NonMember, _) => Err(Denial::NotChannelMember),
            (Membership::Member, Role::Organizer | Role::CoOrganizer) => Ok(JoinPath::Direct),
            (Membership::Member, Role::Presenter | Role::Attendee) => Ok(JoinPath::Lobby),
            (Membership::Guest, role) => {
                if !self.guests.tenant_allows_guests || !self.guests.meeting_allows_guests {
                    return Err(Denial::GuestsDisabled);
                }
                if role != Role::Attendee {
                    return Err(Denial::Forbidden);
                }
                Ok(JoinPath::Lobby)
            }
        }
    }

    /// Check an admitted actor's role. For admission, supply the participant
    /// from the pending lobby request. Meeting lifecycle checks stay with the caller.
    pub fn authorize(&self, actor: Participant, action: Action) -> Result<(), Denial> {
        // The actor has already been admitted. Recheck eligibility on every action.
        let _ = self.join_path(actor)?;
        match (actor.role, action) {
            (Role::Organizer | Role::CoOrganizer, _) | (Role::Presenter, Action::Present) => {}
            _ => return Err(Denial::Forbidden),
        }
        match action {
            Action::Present | Action::LockMeeting | Action::EndMeeting => Ok(()),
            Action::AdmitLobby(target) => {
                if actor.user_id == target.user_id || self.join_path(target)? != JoinPath::Lobby {
                    return Err(Denial::Forbidden);
                }
                Ok(())
            }
            Action::ChangeRole { target, role } => {
                // A role change grants no admission, regardless of the target's path.
                let _ = self.join_path(target)?;
                // The scheduling organizer is fixed. Removal cannot be undone here.
                if actor.user_id == target.user_id
                    || target.role == Role::Organizer
                    || role == Role::Organizer
                    || (target.membership == Membership::Guest && role != Role::Removed)
                {
                    return Err(Denial::Forbidden);
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        channel_id: 2,
        meeting_id: 3,
    };

    fn meeting() -> Meeting {
        Meeting {
            scope: SCOPE,
            guests: GuestPolicy::default(),
        }
    }

    fn member(user_id: i64, role: Role) -> Participant {
        Participant {
            scope: SCOPE,
            user_id,
            membership: Membership::Member,
            role,
        }
    }

    fn moderation_actions(target: Participant) -> [Action; 4] {
        [
            Action::AdmitLobby(target),
            Action::ChangeRole {
                target,
                role: Role::CoOrganizer,
            },
            Action::LockMeeting,
            Action::EndMeeting,
        ]
    }

    #[test]
    fn role_permission_matrix() {
        let meeting = meeting();
        let target = member(20, Role::Attendee);
        let forbidden = Err(Denial::Forbidden);
        for (role, path, present, moderate) in [
            (Role::Organizer, Ok(JoinPath::Direct), Ok(()), Ok(())),
            (Role::CoOrganizer, Ok(JoinPath::Direct), Ok(()), Ok(())),
            (Role::Presenter, Ok(JoinPath::Lobby), Ok(()), forbidden),
            (Role::Attendee, Ok(JoinPath::Lobby), forbidden, forbidden),
            (
                Role::Removed,
                Err(Denial::Removed),
                Err(Denial::Removed),
                Err(Denial::Removed),
            ),
        ] {
            let actor = member(10, role);
            assert_eq!(meeting.join_path(actor), path, "{role:?}");
            assert_eq!(
                meeting.authorize(actor, Action::Present),
                present,
                "{role:?}"
            );
            for action in moderation_actions(target) {
                assert_eq!(
                    meeting.authorize(actor, action),
                    moderate,
                    "{role:?} {action:?}"
                );
            }
        }
    }

    // An old role must confer neither actor authority nor target eligibility.
    fn assert_denied(meeting: &Meeting, subject: Participant, reason: Denial) {
        let organizer = member(10, Role::Organizer);
        let target = member(20, Role::Attendee);
        assert_eq!(meeting.join_path(subject), Err(reason));
        assert_eq!(meeting.authorize(subject, Action::Present), Err(reason));
        for action in moderation_actions(target) {
            assert_eq!(meeting.authorize(subject, action), Err(reason));
        }
        for action in [
            Action::AdmitLobby(subject),
            Action::ChangeRole {
                target: subject,
                role: Role::CoOrganizer,
            },
        ] {
            assert_eq!(meeting.authorize(organizer, action), Err(reason));
        }
    }

    #[test]
    fn channel_and_meeting_removal_independently_override_old_grants() {
        let meeting = Meeting {
            scope: SCOPE,
            guests: GuestPolicy {
                tenant_allows_guests: true,
                meeting_allows_guests: true,
            },
        };
        for role in [
            Role::Organizer,
            Role::CoOrganizer,
            Role::Presenter,
            Role::Attendee,
        ] {
            let mut subject = member(30, role);
            subject.membership = Membership::Removed;
            assert_denied(&meeting, subject, Denial::Removed);
            subject.membership = Membership::NonMember;
            assert_denied(&meeting, subject, Denial::NotChannelMember);
        }
        assert_denied(&meeting, member(30, Role::Removed), Denial::Removed);
    }

    #[test]
    fn scope_must_match_for_actor_and_target() {
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                channel_id: 9,
                ..SCOPE
            },
            Scope {
                meeting_id: 9,
                ..SCOPE
            },
        ] {
            let mut subject = member(30, Role::CoOrganizer);
            subject.scope = scope;
            assert_denied(&meeting(), subject, Denial::InvalidScope);
        }
        assert_denied(&meeting(), member(0, Role::Organizer), Denial::InvalidScope);
    }

    #[test]
    fn matching_invalid_ids_do_not_establish_scope() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                channel_id: -1,
                ..SCOPE
            },
            Scope {
                meeting_id: 0,
                ..SCOPE
            },
        ] {
            let meeting = Meeting { scope, ..meeting() };
            let actor = Participant {
                scope,
                ..member(10, Role::Organizer)
            };
            assert_eq!(meeting.join_path(actor), Err(Denial::InvalidScope));
            assert_eq!(
                meeting.authorize(actor, Action::EndMeeting),
                Err(Denial::InvalidScope)
            );
        }
    }

    #[test]
    fn no_self_admission_or_self_promotion_even_with_a_different_target_role() {
        let meeting = meeting();
        for role in [
            Role::Attendee,
            Role::Presenter,
            Role::CoOrganizer,
            Role::Organizer,
        ] {
            let actor = member(10, role);
            let target = member(10, Role::Attendee);
            assert_eq!(
                meeting.authorize(actor, Action::AdmitLobby(target)),
                Err(Denial::Forbidden)
            );
            for role in [Role::Presenter, Role::CoOrganizer, Role::Organizer] {
                let change = Action::ChangeRole { target, role };
                assert_eq!(meeting.authorize(actor, change), Err(Denial::Forbidden));
            }
        }
    }

    #[test]
    fn role_changes_preserve_the_scheduling_organizer() {
        let meeting = meeting();
        let actor = member(10, Role::CoOrganizer);
        let target = member(20, Role::Attendee);
        for role in [Role::Presenter, Role::CoOrganizer, Role::Removed] {
            assert_eq!(
                meeting.authorize(actor, Action::ChangeRole { target, role }),
                Ok(())
            );
        }
        for (target, role) in [
            (target, Role::Organizer),
            (member(20, Role::Organizer), Role::Attendee),
            (member(20, Role::Organizer), Role::Removed),
        ] {
            assert_eq!(
                meeting.authorize(actor, Action::ChangeRole { target, role }),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn external_guests_need_both_opt_ins_and_still_wait_for_admission() {
        let mut meeting = meeting();
        let guest = Participant {
            membership: Membership::Guest,
            ..member(30, Role::Attendee)
        };
        assert_denied(&meeting, guest, Denial::GuestsDisabled);
        meeting.guests.tenant_allows_guests = true;
        assert_denied(&meeting, guest, Denial::GuestsDisabled);
        meeting.guests.tenant_allows_guests = false;
        meeting.guests.meeting_allows_guests = true;
        assert_denied(&meeting, guest, Denial::GuestsDisabled);

        meeting.guests.tenant_allows_guests = true;
        let organizer = member(10, Role::Organizer);
        assert_eq!(meeting.join_path(guest), Ok(JoinPath::Lobby));
        assert_eq!(
            meeting.authorize(organizer, Action::AdmitLobby(guest)),
            Ok(())
        );
        for role in [Role::Presenter, Role::CoOrganizer, Role::Organizer] {
            let change = Action::ChangeRole {
                target: guest,
                role,
            };
            assert_eq!(meeting.authorize(organizer, change), Err(Denial::Forbidden));
            assert_denied(&meeting, Participant { role, ..guest }, Denial::Forbidden);
        }
        let foreign = Participant {
            scope: Scope {
                tenant_id: 9,
                ..SCOPE
            },
            ..guest
        };
        assert_denied(&meeting, foreign, Denial::InvalidScope);
    }
}
