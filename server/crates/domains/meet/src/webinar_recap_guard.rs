//! Stage B (#1198, #1194). Compare the verified token with independent, current
//! server facts. Serialize the check with admission or delivery and revocation.
//! Never reuse a decision for a retry, another source or another search hit.
//! No token parsing, seat reservation, media grants, indexing or feature switch.
#![forbid(unsafe_code)]

use crate::artifact_authz::{self as artifact, Permissions, SessionState};
use crate::host_transfer_guard::Membership;
use crate::participant_role_cap::MAX_PRESENTERS;
use std::fmt;

/// Generation changes invalidate prior grants, including after ownership transfer.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub owner_id: i64,
    pub generation: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Attendee,
    Presenter,
    Organizer,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub scope: Scope,
    pub principal_id: i64,
    pub role: Role,
}

/// Authenticated user and current assignment. Presenter requires an explicit
/// organizer assignment. An invitation alone does not establish attendance.
pub struct Principal {
    pub binding: Binding,
    pub membership: Membership,
    pub state: SessionState,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Source {
    Recording(i64),
    Transcript(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadAction {
    Recap,
    Search,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
    Admission,
    Read(ReadAction, Source),
}

/// Verified claims plus a fresh server-side revocation lookup. Never accept
/// the revocation status from the bearer. Times use the same server clock.
pub struct Token {
    pub binding: Binding,
    pub purpose: Purpose,
    pub revoked: bool,
    pub issued_at_secs: i64,
    pub expires_at_secs: i64,
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    InvalidToken,
    InvalidCapacity,
    Full,
}

impl Principal {
    fn check(
        &self,
        target: Scope,
        token: &Token,
        purpose: Purpose,
        now_secs: i64,
    ) -> Result<(), Denial> {
        let actor = self.binding;
        if target.tenant_id <= 0
            || target.meeting_id <= 0
            || target.owner_id <= 0
            || target.generation <= 0
            || actor.principal_id <= 0
            || actor.scope != target
            || token.binding != actor
        {
            return Err(Denial::InvalidScope);
        }
        if self.membership != Membership::TenantMember
            || self.state != SessionState::Active
            || (actor.role == Role::Organizer) != (actor.principal_id == target.owner_id)
        {
            return Err(Denial::Forbidden);
        }
        if token.revoked
            || token.purpose != purpose
            || token.issued_at_secs <= 0
            || !(token.issued_at_secs..token.expires_at_secs).contains(&now_secs)
        {
            return Err(Denial::InvalidToken);
        }
        Ok(())
    }
}

/// Committed occupancy before a new join. Stage A registration, lobby,
/// recording notice and duplicate checks still apply. The sole organizer
/// sits outside both pools, as in webinar_policy.
pub struct Webinar {
    pub scope: Scope,
    pub open: bool,
    pub max_attendees: usize,
    pub max_presenters: usize,
    pub attendees: usize,
    pub presenters: usize,
    pub organizer_present: bool,
}

impl Webinar {
    pub fn authorize_admission(
        &self,
        principal: &Principal,
        token: &Token,
        requested: Role,
        now_secs: i64,
    ) -> Result<(), Denial> {
        principal.check(self.scope, token, Purpose::Admission, now_secs)?;
        if !self.open || requested != principal.binding.role {
            return Err(Denial::Forbidden);
        }
        if self.max_attendees == 0
            || !(1..=MAX_PRESENTERS).contains(&self.max_presenters)
            || self.attendees > self.max_attendees
            || self.presenters > self.max_presenters
        {
            return Err(Denial::InvalidCapacity);
        }
        let available = match requested {
            Role::Attendee => self.attendees < self.max_attendees,
            Role::Presenter => self.presenters < self.max_presenters,
            Role::Organizer => !self.organizer_present,
        };
        available.then_some(()).ok_or(Denial::Full)
    }
}

/// Resolve independently for the exact source of each result, including
/// snippets and counts. Mixed results require a successful check per source.
pub struct RecapGrant {
    pub binding: Binding,
    pub source: Source,
    pub active: bool,
    pub permissions: Permissions,
    pub recap: bool,
    pub search: bool,
}

impl fmt::Debug for RecapGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecapGrant([redacted])")
    }
}

/// Current source metadata resolved independently of the grant and search index.
pub struct ArchiveItem {
    pub scope: Scope,
    pub source: Source,
    pub state: SessionState,
    pub tenant_recording_consent: bool,
}

impl ArchiveItem {
    pub fn authorize(
        &self,
        principal: &Principal,
        token: &Token,
        grant: &RecapGrant,
        action: ReadAction,
        now_secs: i64,
    ) -> Result<(), Denial> {
        principal.check(
            self.scope,
            token,
            Purpose::Read(action, self.source),
            now_secs,
        )?;
        if grant.binding != principal.binding || grant.source != self.source {
            return Err(Denial::InvalidScope);
        }
        let allowed = match action {
            ReadAction::Recap => grant.recap,
            ReadAction::Search => grant.search,
        };
        if !grant.active || !allowed {
            return Err(Denial::Forbidden);
        }
        let kind = match self.source {
            Source::Recording(1..) => artifact::Artifact::Recording,
            Source::Transcript(1..) => artifact::Artifact::Transcript,
            _ => return Err(Denial::InvalidScope),
        };
        // Presenting confers no extra archive privileges.
        let role = match principal.binding.role {
            Role::Organizer => artifact::Role::Organizer,
            Role::Attendee | Role::Presenter => artifact::Role::Attendee,
        };
        let session = artifact::Session {
            scope: artifact::Scope {
                tenant_id: self.scope.tenant_id,
                meeting_id: self.scope.meeting_id,
                principal_id: principal.binding.principal_id,
            },
            role,
            state: self.state,
            tenant_recording_consent: self.tenant_recording_consent,
            live_participant: false,
        };
        let view = artifact::Grant {
            scope: artifact::Scope {
                tenant_id: grant.binding.scope.tenant_id,
                meeting_id: grant.binding.scope.meeting_id,
                principal_id: grant.binding.principal_id,
            },
            permissions: grant.permissions,
        };
        session
            .authorize(&view, kind, artifact::Action::View)
            .map_err(|_| Denial::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::{Forbidden, Full, InvalidCapacity, InvalidScope, InvalidToken};
    use ReadAction::{Recap, Search};
    use Role::{Attendee, Organizer, Presenter};
    use Source::{Recording, Transcript};

    const ROLES: [Role; 3] = [Attendee, Presenter, Organizer];
    const SCOPE: Scope = Scope {
        tenant_id: 11,
        meeting_id: 22,
        owner_id: 33,
        generation: 44,
    };
    const MEMBER: Binding = Binding {
        scope: SCOPE,
        principal_id: 55,
        role: Attendee,
    };
    const ACTOR: Principal = Principal {
        binding: MEMBER,
        membership: Membership::TenantMember,
        state: SessionState::Active,
    };
    const EVENT: Webinar = Webinar {
        scope: SCOPE,
        open: true,
        max_attendees: 10_000,
        max_presenters: MAX_PRESENTERS,
        attendees: 9_999,
        presenters: MAX_PRESENTERS - 1,
        organizer_present: false,
    };
    const JOIN: Token = Token {
        binding: MEMBER,
        purpose: Purpose::Admission,
        revoked: false,
        issued_at_secs: 100,
        expires_at_secs: 200,
    };
    const ITEM: ArchiveItem = ArchiveItem {
        scope: SCOPE,
        source: Transcript(66),
        state: SessionState::Active,
        tenant_recording_consent: true,
    };
    const READ: Token = Token {
        purpose: Purpose::Read(Search, ITEM.source),
        ..JOIN
    };
    const GRANT: RecapGrant = RecapGrant {
        binding: MEMBER,
        source: ITEM.source,
        active: true,
        permissions: Permissions {
            recording_view: true,
            transcript_view: true,
            recording_download: false,
            transcript_export: false,
            live_captions_view: false,
        },
        recap: true,
        search: true,
    };

    fn assigned(role: Role) -> Binding {
        Binding {
            role,
            principal_id: if role == Organizer {
                SCOPE.owner_id
            } else {
                MEMBER.principal_id
            },
            ..MEMBER
        }
    }

    fn admit(event: &Webinar, role: Role) -> Result<(), Denial> {
        let binding = assigned(role);
        let actor = Principal { binding, ..ACTOR };
        event.authorize_admission(&actor, &Token { binding, ..JOIN }, role, 100)
    }

    #[test]
    fn last_seats_and_organizer_are_independent() {
        for attendees_full in [false, true] {
            for presenters_full in [false, true] {
                for organizer_present in [false, true] {
                    let event = Webinar {
                        attendees: EVENT.attendees + usize::from(attendees_full),
                        presenters: EVENT.presenters + usize::from(presenters_full),
                        organizer_present,
                        ..EVENT
                    };
                    for (role, full) in [
                        (Attendee, attendees_full),
                        (Presenter, presenters_full),
                        (Organizer, organizer_present),
                    ] {
                        assert_eq!(admit(&event, role), if full { Err(Full) } else { Ok(()) });
                    }
                }
            }
        }
    }

    #[test]
    fn malformed_capacity_fails_for_every_role_without_overflow() {
        let empty = Webinar {
            attendees: 0,
            presenters: 0,
            ..EVENT
        };
        for event in [
            Webinar {
                max_attendees: 0,
                ..empty
            },
            Webinar {
                max_presenters: 0,
                ..empty
            },
            Webinar {
                max_presenters: MAX_PRESENTERS + 1,
                ..empty
            },
            Webinar {
                attendees: usize::MAX,
                ..EVENT
            },
            Webinar {
                presenters: MAX_PRESENTERS + 1,
                ..EVENT
            },
        ] {
            for role in ROLES {
                assert_eq!(admit(&event, role), Err(InvalidCapacity));
            }
        }
        let full = Webinar {
            max_attendees: usize::MAX,
            attendees: usize::MAX,
            ..EVENT
        };
        assert_eq!(admit(&full, Attendee), Err(Full));
    }

    #[test]
    fn only_the_assigned_role_can_enter_an_open_event() {
        for role in ROLES {
            let binding = assigned(role);
            let actor = Principal { binding, ..ACTOR };
            let token = Token { binding, ..JOIN };
            for requested in ROLES {
                let result = EVENT.authorize_admission(&actor, &token, requested, 100);
                assert_eq!(
                    result,
                    if role == requested {
                        Ok(())
                    } else {
                        Err(Forbidden)
                    }
                );
            }
            assert_eq!(
                admit(
                    &Webinar {
                        open: false,
                        ..EVENT
                    },
                    role
                ),
                Err(Forbidden)
            );
        }
    }

    fn check_both(actor: &Principal, token: Token, now: i64, expected: Result<(), Denial>) {
        let binding = actor.binding;
        let event = Webinar {
            scope: binding.scope,
            ..EVENT
        };
        assert_eq!(
            event.authorize_admission(actor, &token, binding.role, now),
            expected
        );
        let item = ArchiveItem {
            scope: binding.scope,
            ..ITEM
        };
        let read = Token {
            purpose: READ.purpose,
            ..token
        };
        let grant = RecapGrant { binding, ..GRANT };
        assert_eq!(item.authorize(actor, &read, &grant, Search, now), expected);
    }

    fn changed_bindings(id: i64) -> [Binding; 5] {
        [
            Binding {
                scope: Scope {
                    tenant_id: id,
                    ..SCOPE
                },
                ..MEMBER
            },
            Binding {
                scope: Scope {
                    meeting_id: id,
                    ..SCOPE
                },
                ..MEMBER
            },
            Binding {
                scope: Scope {
                    owner_id: id,
                    ..SCOPE
                },
                ..MEMBER
            },
            Binding {
                scope: Scope {
                    generation: id,
                    ..SCOPE
                },
                ..MEMBER
            },
            Binding {
                principal_id: id,
                ..MEMBER
            },
        ]
    }

    #[test]
    fn matching_nonpositive_ids_and_generations_are_invalid() {
        for id in [0, -1, i64::MIN] {
            for binding in changed_bindings(id) {
                let actor = Principal { binding, ..ACTOR };
                check_both(&actor, Token { binding, ..JOIN }, 100, Err(InvalidScope));
            }
            for source in [Recording(id), Transcript(id)] {
                let item = ArchiveItem { source, ..ITEM };
                let read = Token {
                    purpose: Purpose::Read(Search, source),
                    ..READ
                };
                let grant = RecapGrant { source, ..GRANT };
                assert_eq!(
                    item.authorize(&ACTOR, &read, &grant, Search, 100),
                    Err(InvalidScope)
                );
            }
        }
    }

    #[test]
    fn token_grant_and_target_must_each_match_live_authority() {
        for id in [43, 45] {
            for binding in changed_bindings(id)
                .into_iter()
                .chain([assigned(Presenter)])
            {
                check_both(&ACTOR, Token { binding, ..JOIN }, 100, Err(InvalidScope));
                let grant = RecapGrant { binding, ..GRANT };
                assert_eq!(
                    ITEM.authorize(&ACTOR, &READ, &grant, Search, 100),
                    Err(InvalidScope)
                );
                if binding.scope != SCOPE {
                    let event = Webinar {
                        scope: binding.scope,
                        ..EVENT
                    };
                    let item = ArchiveItem {
                        scope: binding.scope,
                        ..ITEM
                    };
                    assert_eq!(
                        event.authorize_admission(&ACTOR, &JOIN, Attendee, 100),
                        Err(InvalidScope)
                    );
                    assert_eq!(
                        item.authorize(&ACTOR, &READ, &GRANT, Search, 100),
                        Err(InvalidScope)
                    );
                }
            }
        }
    }

    #[test]
    fn owner_and_organizer_must_coincide_even_with_matching_grants() {
        for binding in [
            Binding {
                role: Organizer,
                ..MEMBER
            },
            Binding {
                principal_id: SCOPE.owner_id,
                ..MEMBER
            },
            Binding {
                role: Presenter,
                ..assigned(Organizer)
            },
        ] {
            let actor = Principal { binding, ..ACTOR };
            check_both(&actor, Token { binding, ..JOIN }, 100, Err(Forbidden));
        }
    }

    #[test]
    fn revoked_or_out_of_window_tokens_never_authorize() {
        for now in [i64::MIN, 0, 99, 200, i64::MAX] {
            check_both(&ACTOR, JOIN, now, Err(InvalidToken));
        }
        for now in [100, 199] {
            check_both(&ACTOR, JOIN, now, Ok(()));
            check_both(
                &ACTOR,
                Token {
                    revoked: true,
                    ..JOIN
                },
                now,
                Err(InvalidToken),
            );
        }
        for token in [
            Token {
                issued_at_secs: 0,
                ..JOIN
            },
            Token {
                issued_at_secs: -1,
                ..JOIN
            },
            Token {
                expires_at_secs: 100,
                ..JOIN
            },
            Token {
                expires_at_secs: 99,
                ..JOIN
            },
        ] {
            check_both(&ACTOR, token, 100, Err(InvalidToken));
        }
    }

    #[test]
    fn membership_session_and_retention_barriers_override_grants() {
        for membership in [
            Membership::GuestAccount,
            Membership::External,
            Membership::Unverified,
        ] {
            check_both(
                &Principal {
                    membership,
                    ..ACTOR
                },
                JOIN,
                100,
                Err(Forbidden),
            );
        }
        for state in [
            SessionState::Revoked,
            SessionState::Deleted,
            SessionState::OnHold,
            SessionState::RetentionExpired,
        ] {
            check_both(&Principal { state, ..ACTOR }, JOIN, 100, Err(Forbidden));
            let item = ArchiveItem { state, ..ITEM };
            assert_eq!(
                item.authorize(&ACTOR, &READ, &GRANT, Search, 100),
                Err(Forbidden)
            );
        }
        let revoked = RecapGrant {
            active: false,
            ..GRANT
        };
        assert_eq!(
            ITEM.authorize(&ACTOR, &READ, &revoked, Search, 100),
            Err(Forbidden)
        );
    }

    #[test]
    fn no_replay_across_operations_sources_or_artifact_ids() {
        assert_eq!(
            EVENT.authorize_admission(&ACTOR, &READ, Attendee, 100),
            Err(InvalidToken)
        );
        assert_eq!(
            ITEM.authorize(&ACTOR, &JOIN, &GRANT, Search, 100),
            Err(InvalidToken)
        );
        assert_eq!(
            ITEM.authorize(&ACTOR, &READ, &GRANT, Recap, 100),
            Err(InvalidToken)
        );
        for source in [Recording(66), Transcript(67)] {
            let read = Token {
                purpose: Purpose::Read(Search, source),
                ..READ
            };
            let grant = RecapGrant { source, ..GRANT };
            assert_eq!(
                ITEM.authorize(&ACTOR, &read, &GRANT, Search, 100),
                Err(InvalidToken)
            );
            assert_eq!(
                ITEM.authorize(&ACTOR, &READ, &grant, Search, 100),
                Err(InvalidScope)
            );
        }
    }

    #[test]
    fn each_use_needs_its_own_grant_and_source_view_even_for_the_owner() {
        for role in ROLES {
            let binding = assigned(role);
            let actor = Principal { binding, ..ACTOR };
            for source in [Recording(66), Transcript(66)] {
                for action in [Recap, Search] {
                    let token = Token {
                        binding,
                        purpose: Purpose::Read(action, source),
                        ..READ
                    };
                    for bits in 0..32 {
                        let item = ArchiveItem {
                            source,
                            tenant_recording_consent: bits & 16 != 0,
                            ..ITEM
                        };
                        let grant = RecapGrant {
                            binding,
                            source,
                            active: true,
                            recap: bits & 1 != 0,
                            search: bits & 2 != 0,
                            permissions: Permissions {
                                recording_view: bits & 4 != 0,
                                transcript_view: bits & 8 != 0,
                                recording_download: true,
                                transcript_export: true,
                                live_captions_view: true,
                            },
                        };
                        let required = match (action, source) {
                            (Recap, Recording(_)) => 1 | 4 | 16,
                            (Search, Recording(_)) => 2 | 4 | 16,
                            (Recap, Transcript(_)) => 1 | 8,
                            (Search, Transcript(_)) => 2 | 8,
                        };
                        let expected = if bits & required == required {
                            Ok(())
                        } else {
                            Err(Forbidden)
                        };
                        assert_eq!(
                            item.authorize(&actor, &token, &grant, action, 100),
                            expected
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn debug_omits_token_and_acl_details() {
        assert_eq!(format!("{READ:?}"), "Token([redacted])");
        assert_eq!(format!("{GRANT:?}"), "RecapGrant([redacted])");
    }
}
