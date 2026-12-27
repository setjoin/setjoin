//! Meeting artifact access (#1194). Resolve the authenticated scope and current
//! session facts independently of the stored grants. Use committed authority
//! only, never client or sidecar claims. Recheck at delivery, including each
//! caption update, serialized with revocation. Never cache a successful check.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub principal_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Artifact {
    Recording,
    Transcript,
    LiveCaptions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    View,
    Download,
    Export,
}

/// Guest and external identity take precedence over any meeting title.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Host,
    Organizer,
    /// Requires verified attendance. An invitation alone is insufficient.
    Attendee,
    Guest,
    External,
}

/// Only an active authorization session permits access. Preservation for
/// compliance never gives a participant permission to read retained data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    Active,
    Revoked,
    Deleted,
    OnHold,
    RetentionExpired,
}

/// Current authority for the authenticated principal and target meeting.
#[derive(Debug)]
pub struct Session {
    pub scope: Scope,
    pub role: Role,
    pub state: SessionState,
    /// True only for explicit, current tenant consent for this meeting.
    pub tenant_recording_consent: bool,
    /// Leaving the room ends live delivery without revoking archived access.
    pub live_participant: bool,
}

/// Each flag authorizes exactly one operation within the bound scope.
#[derive(Clone, Copy, Debug, Default)]
pub struct Permissions {
    pub recording_view: bool,
    pub recording_download: bool,
    pub transcript_view: bool,
    pub transcript_export: bool,
    pub live_captions_view: bool,
}

#[derive(Debug)]
pub struct Grant {
    pub scope: Scope,
    pub permissions: Permissions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InactiveSession,
    Forbidden,
    ConsentRequired,
    NotLive,
}

impl Session {
    /// Roles limit which explicit permissions can be exercised. Even a host
    /// needs the exact grant, and a view never implies a download or export.
    pub fn authorize(
        &self,
        grant: &Grant,
        artifact: Artifact,
        action: Action,
    ) -> Result<(), Denial> {
        if self.scope != grant.scope
            || self.scope.tenant_id <= 0
            || self.scope.meeting_id <= 0
            || self.scope.principal_id <= 0
        {
            return Err(Denial::InvalidScope);
        }
        if self.state != SessionState::Active {
            return Err(Denial::InactiveSession);
        }
        match self.role {
            Role::Host | Role::Organizer => {}
            Role::Attendee if action == Action::View => {}
            Role::Attendee | Role::Guest | Role::External => return Err(Denial::Forbidden),
        }

        let permissions = grant.permissions;
        let granted = match (artifact, action) {
            (Artifact::Recording, Action::View) => permissions.recording_view,
            (Artifact::Recording, Action::Download) => permissions.recording_download,
            (Artifact::Transcript, Action::View) => permissions.transcript_view,
            (Artifact::Transcript, Action::Export) => permissions.transcript_export,
            (Artifact::LiveCaptions, Action::View) => permissions.live_captions_view,
            _ => false,
        };
        if !granted {
            return Err(Denial::Forbidden);
        }
        match artifact {
            Artifact::Recording if !self.tenant_recording_consent => Err(Denial::ConsentRequired),
            Artifact::LiveCaptions if !self.live_participant => Err(Denial::NotLive),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Action::{Download, Export, View};
    use super::Artifact::{LiveCaptions, Recording, Transcript};
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 11,
        meeting_id: 22,
        principal_id: 33,
    };
    const OPERATIONS: [(Artifact, Action); 5] = [
        (Recording, View),
        (Recording, Download),
        (Transcript, View),
        (Transcript, Export),
        (LiveCaptions, View),
    ];

    fn session(role: Role) -> Session {
        Session {
            scope: SCOPE,
            role,
            state: SessionState::Active,
            tenant_recording_consent: true,
            live_participant: true,
        }
    }

    fn full_grant() -> Grant {
        Grant {
            scope: SCOPE,
            permissions: Permissions {
                recording_view: true,
                recording_download: true,
                transcript_view: true,
                transcript_export: true,
                live_captions_view: true,
            },
        }
    }

    fn assert_denied(session: &Session, grant: &Grant, reason: Denial) {
        for (artifact, action) in OPERATIONS {
            assert_eq!(
                session.authorize(grant, artifact, action),
                Err(reason),
                "{session:?} {grant:?} {artifact:?} {action:?}"
            );
        }
    }

    #[test]
    fn every_permission_combination_grants_only_the_exact_operations() {
        for mask in 0..32 {
            let grant = Grant {
                scope: SCOPE,
                permissions: Permissions {
                    recording_view: mask & 1 != 0,
                    recording_download: mask & 2 != 0,
                    transcript_view: mask & 4 != 0,
                    transcript_export: mask & 8 != 0,
                    live_captions_view: mask & 16 != 0,
                },
            };
            for role in [Role::Host, Role::Organizer, Role::Attendee] {
                let current = session(role);
                for (index, (artifact, action)) in OPERATIONS.into_iter().enumerate() {
                    let expected =
                        if mask & (1 << index) != 0 && (role != Role::Attendee || action == View) {
                            Ok(())
                        } else {
                            Err(Denial::Forbidden)
                        };
                    assert_eq!(
                        current.authorize(&grant, artifact, action),
                        expected,
                        "{role:?} {artifact:?} {action:?} {mask:05b}"
                    );
                }
            }
        }
    }

    #[test]
    fn no_role_or_consent_supplies_a_missing_grant() {
        let grant = Grant {
            scope: SCOPE,
            permissions: Permissions::default(),
        };
        for role in [Role::Host, Role::Organizer, Role::Attendee] {
            assert_denied(&session(role), &grant, Denial::Forbidden);
        }
    }

    #[test]
    fn unsupported_operations_fail_even_with_every_grant() {
        for (artifact, action) in [
            (Recording, Export),
            (Transcript, Download),
            (LiveCaptions, Download),
            (LiveCaptions, Export),
        ] {
            assert_eq!(
                session(Role::Host).authorize(&full_grant(), artifact, action),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn guests_and_external_principals_cannot_use_any_grant() {
        for role in [Role::Guest, Role::External] {
            assert_denied(&session(role), &full_grant(), Denial::Forbidden);
        }
    }

    #[test]
    fn all_three_ids_must_match_and_be_positive() {
        for id in [44, 0, -1] {
            for scope in [
                Scope {
                    tenant_id: id,
                    ..SCOPE
                },
                Scope {
                    meeting_id: id,
                    ..SCOPE
                },
                Scope {
                    principal_id: id,
                    ..SCOPE
                },
            ] {
                let mut current = session(Role::Host);
                current.scope = scope;
                let mut grant = full_grant();
                assert_denied(&current, &grant, Denial::InvalidScope);
                if id <= 0 {
                    grant.scope = scope;
                    assert_denied(&current, &grant, Denial::InvalidScope);
                }
            }
        }
    }

    #[test]
    fn session_barriers_immediately_override_existing_grants() {
        let grant = full_grant();
        for state in [
            SessionState::Revoked,
            SessionState::Deleted,
            SessionState::OnHold,
            SessionState::RetentionExpired,
        ] {
            let mut current = session(Role::Organizer);
            for (artifact, action) in OPERATIONS {
                assert_eq!(current.authorize(&grant, artifact, action), Ok(()));
            }
            current.state = state;
            assert_denied(&current, &grant, Denial::InactiveSession);
        }
    }

    #[test]
    fn withdrawal_of_tenant_consent_blocks_only_recording() {
        let mut current = session(Role::Host);
        let grant = full_grant();
        assert_eq!(current.authorize(&grant, Recording, Download), Ok(()));
        current.tenant_recording_consent = false;
        for action in [View, Download] {
            assert_eq!(
                current.authorize(&grant, Recording, action),
                Err(Denial::ConsentRequired)
            );
        }
        assert_eq!(current.authorize(&grant, Transcript, View), Ok(()));
        assert_eq!(current.authorize(&grant, Transcript, Export), Ok(()));
        assert_eq!(current.authorize(&grant, LiveCaptions, View), Ok(()));
    }

    #[test]
    fn leaving_stops_captions_but_preserves_granted_archive_views() {
        let mut current = session(Role::Attendee);
        let grant = full_grant();
        assert_eq!(current.authorize(&grant, LiveCaptions, View), Ok(()));
        current.live_participant = false;
        assert_eq!(
            current.authorize(&grant, LiveCaptions, View),
            Err(Denial::NotLive)
        );
        assert_eq!(current.authorize(&grant, Recording, View), Ok(()));
        assert_eq!(current.authorize(&grant, Transcript, View), Ok(()));
    }
}
