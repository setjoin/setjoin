//! G19 Stage A. Serialize decisions for one webinar using verified Meet
//! participants and current server-side notice acknowledgements. Keep one
//! registration per participant. On an admission class change, depart the old
//! participant and register again. Drop the policy on host, scope or config
//! changes. No persistence, RTC grants or feature switch.
#![forbid(unsafe_code)]

use super::participant_role_cap::{Participant, Scope, MAX_PRESENTERS};
use super::rtc_session_policy::{Identity, Role as AdmissionRole};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct WebinarConfig {
    pub scope: Scope,
    pub max_attendees: usize,
    pub max_presenters: usize,
    pub registration_mode: RegistrationMode,
    pub qa_moderated: bool,
    pub lobby_required_for_external: bool,
    pub recording_notice_required: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationMode {
    Open,
    ApprovalRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationState {
    Pending,
    Approved,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Attendee,
    Presenter,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaAction {
    Unmute,
    ShareScreen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QaState {
    Submitted,
    Approved,
    Dismissed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Moderation {
    Approve,
    Dismiss,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidConfig,
    WrongScope,
    Forbidden,
    RegistrationRequired,
    LobbyRequired,
    RecordingNoticeRequired,
    AlreadyActive,
    Inactive,
    Capacity(Role),
    AlreadyDecided,
}

/// Registration and lobby approval are independent. The private handle binds
/// both decisions to one participant and one instance of the webinar.
pub struct Registration {
    webinar: Arc<WebinarConfig>,
    participant: Participant,
    state: RegistrationState,
    lobby_admitted: bool,
}

impl Registration {
    pub fn state(&self) -> RegistrationState {
        self.state
    }
}

/// Keep one handle per question. Only Approved questions may be published.
pub struct Question {
    webinar: Arc<WebinarConfig>,
    state: QaState,
}

impl Question {
    pub fn state(&self) -> QaState {
        self.state
    }
}

/// The verified host manages the event outside both seat pools.
pub struct WebinarPolicy {
    config: Arc<WebinarConfig>,
    host: Identity,
    attendees: BTreeMap<Identity, AdmissionRole>,
    presenters: BTreeMap<Identity, AdmissionRole>,
}

impl WebinarPolicy {
    pub fn new(config: WebinarConfig, host: Participant) -> Result<Self, Denial> {
        if config.scope.tenant_id <= 0
            || config.scope.meeting_id <= 0
            || config.max_attendees == 0
            || !(1..=MAX_PRESENTERS).contains(&config.max_presenters)
        {
            return Err(Denial::InvalidConfig);
        }
        let policy = Self {
            config: Arc::new(config),
            host: host.identity,
            attendees: BTreeMap::new(),
            presenters: BTreeMap::new(),
        };
        policy.require_host(host)?;
        Ok(policy)
    }

    fn require_host(&self, actor: Participant) -> Result<(), Denial> {
        if actor.scope != self.config.scope {
            return Err(Denial::WrongScope);
        }
        if actor.identity != self.host
            || !matches!(actor.identity, Identity::User(1..))
            || actor.admission != AdmissionRole::Host
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn check_participant(&self, participant: Participant) -> Result<Identity, Denial> {
        if participant.scope != self.config.scope {
            return Err(Denial::WrongScope);
        }
        if participant.identity == self.host {
            return Err(Denial::Forbidden);
        }
        match (participant.identity, participant.admission) {
            (Identity::User(1..), AdmissionRole::Member | AdmissionRole::GuestAccount)
            | (Identity::Guest(1..), AdmissionRole::PublicGuest) => Ok(participant.identity),
            _ => Err(Denial::Forbidden),
        }
    }

    fn check_webinar(&self, webinar: &Arc<WebinarConfig>) -> Result<(), Denial> {
        if !Arc::ptr_eq(&self.config, webinar) {
            return Err(Denial::WrongScope);
        }
        Ok(())
    }

    pub fn register(&self, participant: Participant) -> Result<Registration, Denial> {
        self.check_participant(participant)?;
        Ok(Registration {
            webinar: Arc::clone(&self.config),
            participant,
            state: match self.config.registration_mode {
                RegistrationMode::Open => RegistrationState::Approved,
                RegistrationMode::ApprovalRequired => RegistrationState::Pending,
            },
            lobby_admitted: false,
        })
    }

    pub fn review_registration(
        &self,
        actor: Participant,
        registration: &mut Registration,
        approve: bool,
    ) -> Result<(), Denial> {
        self.require_host(actor)?;
        self.check_webinar(&registration.webinar)?;
        if registration.state != RegistrationState::Pending {
            return Err(Denial::AlreadyDecided);
        }
        registration.state = if approve {
            RegistrationState::Approved
        } else {
            RegistrationState::Rejected
        };
        Ok(())
    }

    /// Apply a fresh, verified lobby admission for this registration only.
    pub fn admit_from_lobby(
        &self,
        actor: Participant,
        registration: &mut Registration,
    ) -> Result<(), Denial> {
        self.require_host(actor)?;
        self.check_webinar(&registration.webinar)?;
        if registration.state != RegistrationState::Approved {
            return Err(Denial::RegistrationRequired);
        }
        self.require_inactive(registration.participant.identity)?;
        registration.lobby_admitted = true;
        Ok(())
    }

    fn require_inactive(&self, id: Identity) -> Result<(), Denial> {
        if self.attendees.contains_key(&id) || self.presenters.contains_key(&id) {
            return Err(Denial::AlreadyActive);
        }
        Ok(())
    }

    fn check_capacity(&self, role: Role) -> Result<(), Denial> {
        let available = match role {
            Role::Attendee => self.attendees.len() < self.config.max_attendees,
            Role::Presenter => self.presenters.len() < self.config.max_presenters,
        };
        available.then_some(()).ok_or(Denial::Capacity(role))
    }

    fn seats(&mut self, role: Role) -> &mut BTreeMap<Identity, AdmissionRole> {
        match role {
            Role::Attendee => &mut self.attendees,
            Role::Presenter => &mut self.presenters,
        }
    }

    /// Self-service admission is attendee-only. A host may seat a presenter
    /// directly even when all attendee seats are occupied. Neither path waives
    /// the registrant's lobby or recording notice requirements.
    pub fn join(
        &mut self,
        actor: Participant,
        registration: &mut Registration,
        role: Role,
        recording_notice_acknowledged: bool,
    ) -> Result<(), Denial> {
        self.check_webinar(&registration.webinar)?;
        let target = registration.participant;
        if actor.identity == target.identity {
            self.check_participant(actor)?;
            if role != Role::Attendee || actor.admission != target.admission {
                return Err(Denial::Forbidden);
            }
        } else {
            self.require_host(actor)?;
        }
        if registration.state != RegistrationState::Approved {
            return Err(Denial::RegistrationRequired);
        }
        // The public guest lobby is mandatory even if the webinar permits
        // authenticated external accounts to enter directly.
        let needs_lobby = target.admission == AdmissionRole::PublicGuest
            || (target.admission == AdmissionRole::GuestAccount
                && self.config.lobby_required_for_external);
        if needs_lobby && !registration.lobby_admitted {
            return Err(Denial::LobbyRequired);
        }
        if self.config.recording_notice_required && !recording_notice_acknowledged {
            return Err(Denial::RecordingNoticeRequired);
        }
        self.require_inactive(target.identity)?;
        self.check_capacity(role)?;
        self.seats(role).insert(target.identity, target.admission);
        registration.lobby_admitted = false;
        Ok(())
    }

    pub fn role(&self, participant: Participant) -> Result<Role, Denial> {
        let id = self.check_participant(participant)?;
        if self.attendees.get(&id) == Some(&participant.admission) {
            Ok(Role::Attendee)
        } else if self.presenters.get(&id) == Some(&participant.admission) {
            Ok(Role::Presenter)
        } else {
            Err(Denial::Inactive)
        }
    }

    pub fn set_role(
        &mut self,
        actor: Participant,
        target: Participant,
        role: Role,
    ) -> Result<(), Denial> {
        self.require_host(actor)?;
        let current = self.role(target)?;
        if current != role {
            self.check_capacity(role)?;
            self.seats(current).remove(&target.identity);
            self.seats(role).insert(target.identity, target.admission);
        }
        Ok(())
    }

    pub fn depart(&mut self, participant: Participant) -> Result<(), Denial> {
        let role = self.role(participant)?;
        self.seats(role).remove(&participant.identity);
        Ok(())
    }

    pub fn authorize_media(&self, actor: Participant, action: MediaAction) -> Result<(), Denial> {
        match (self.role(actor)?, action) {
            (Role::Presenter, MediaAction::Unmute | MediaAction::ShareScreen) => Ok(()),
            (Role::Attendee, _) => Err(Denial::Forbidden),
        }
    }

    pub fn submit_question(&self, actor: Participant) -> Result<Question, Denial> {
        self.role(actor)?;
        Ok(Question {
            webinar: Arc::clone(&self.config),
            state: if self.config.qa_moderated {
                QaState::Submitted
            } else {
                QaState::Approved
            },
        })
    }

    pub fn moderate(
        &self,
        actor: Participant,
        question: &mut Question,
        decision: Moderation,
    ) -> Result<(), Denial> {
        self.require_host(actor)?;
        self.check_webinar(&question.webinar)?;
        if question.state != QaState::Submitted {
            return Err(Denial::AlreadyDecided);
        }
        question.state = match decision {
            Moderation::Approve => QaState::Approved,
            Moderation::Dismiss => QaState::Dismissed,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Role::{Attendee, Presenter};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        meeting_id: 21,
    };
    const HOST: Participant = Participant {
        scope: SCOPE,
        identity: Identity::User(1),
        admission: AdmissionRole::Host,
    };
    const ALICE: Participant = Participant {
        identity: Identity::User(2),
        admission: AdmissionRole::Member,
        ..HOST
    };
    const BOB: Participant = Participant {
        identity: Identity::User(3),
        ..ALICE
    };
    const EXTERNAL: Participant = Participant {
        admission: AdmissionRole::GuestAccount,
        identity: Identity::User(4),
        ..ALICE
    };
    const PUBLIC: Participant = Participant {
        admission: AdmissionRole::PublicGuest,
        identity: Identity::Guest(4),
        ..ALICE
    };
    const CONFIG: WebinarConfig = WebinarConfig {
        scope: SCOPE,
        max_attendees: 1,
        max_presenters: 1,
        registration_mode: RegistrationMode::Open,
        qa_moderated: true,
        lobby_required_for_external: true,
        recording_notice_required: true,
    };

    #[test]
    fn invalid_scope_limits_or_host_fail_closed() {
        for config in [
            WebinarConfig {
                max_attendees: 0,
                ..CONFIG
            },
            WebinarConfig {
                max_presenters: 0,
                ..CONFIG
            },
            WebinarConfig {
                max_presenters: MAX_PRESENTERS + 1,
                ..CONFIG
            },
            WebinarConfig {
                scope: Scope {
                    tenant_id: 0,
                    ..SCOPE
                },
                ..CONFIG
            },
            WebinarConfig {
                scope: Scope {
                    meeting_id: -1,
                    ..SCOPE
                },
                ..CONFIG
            },
        ] {
            assert!(matches!(
                WebinarPolicy::new(config, HOST),
                Err(Denial::InvalidConfig)
            ));
        }
        for host in [
            ALICE,
            Participant {
                identity: Identity::Guest(1),
                ..HOST
            },
        ] {
            assert!(matches!(
                WebinarPolicy::new(CONFIG, host),
                Err(Denial::Forbidden)
            ));
        }
    }

    #[test]
    fn approval_is_host_only_and_rejection_is_final() -> Result<(), Denial> {
        let config = WebinarConfig {
            registration_mode: RegistrationMode::ApprovalRequired,
            ..CONFIG
        };
        let mut policy = WebinarPolicy::new(config, HOST)?;
        let mut alice = policy.register(ALICE)?;
        assert_eq!(alice.state(), RegistrationState::Pending);
        assert_eq!(
            policy.review_registration(ALICE, &mut alice, true),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            policy.join(ALICE, &mut alice, Attendee, true),
            Err(Denial::RegistrationRequired)
        );
        assert_eq!(
            policy.join(HOST, &mut alice, Presenter, true),
            Err(Denial::RegistrationRequired)
        );
        policy.review_registration(HOST, &mut alice, false)?;
        assert_eq!(alice.state(), RegistrationState::Rejected);
        assert_eq!(
            policy.review_registration(HOST, &mut alice, true),
            Err(Denial::AlreadyDecided)
        );
        assert_eq!(
            policy.join(ALICE, &mut alice, Attendee, true),
            Err(Denial::RegistrationRequired)
        );

        let mut bob = policy.register(BOB)?;
        policy.review_registration(HOST, &mut bob, true)?;
        assert_eq!(bob.state(), RegistrationState::Approved);
        policy.join(BOB, &mut bob, Attendee, true)
    }

    #[test]
    fn caps_are_independent_and_failed_moves_preserve_both_seats() -> Result<(), Denial> {
        let mut policy = WebinarPolicy::new(CONFIG, HOST)?;
        let mut alice = policy.register(ALICE)?;
        let mut bob = policy.register(BOB)?;
        policy.join(ALICE, &mut alice, Attendee, true)?;
        assert_eq!(
            policy.join(BOB, &mut bob, Attendee, true),
            Err(Denial::Capacity(Attendee))
        );
        assert_eq!(
            policy.join(HOST, &mut alice, Presenter, true),
            Err(Denial::AlreadyActive)
        );
        policy.join(HOST, &mut bob, Presenter, true)?;
        assert_eq!(
            policy.set_role(HOST, ALICE, Presenter),
            Err(Denial::Capacity(Presenter))
        );
        assert_eq!(
            policy.set_role(HOST, BOB, Attendee),
            Err(Denial::Capacity(Attendee))
        );
        assert_eq!(policy.role(ALICE), Ok(Attendee));
        assert_eq!(policy.role(BOB), Ok(Presenter));

        policy.depart(ALICE)?;
        assert_eq!(
            policy.join(HOST, &mut alice, Presenter, true),
            Err(Denial::Capacity(Presenter))
        );
        policy.set_role(HOST, BOB, Attendee)?;
        policy.join(HOST, &mut alice, Presenter, true)
    }

    #[test]
    fn a_larger_audience_does_not_raise_the_presenter_limit() -> Result<(), Denial> {
        let config = WebinarConfig {
            max_attendees: 2,
            ..CONFIG
        };
        let mut policy = WebinarPolicy::new(config, HOST)?;
        policy.join(ALICE, &mut policy.register(ALICE)?, Attendee, true)?;
        policy.join(BOB, &mut policy.register(BOB)?, Attendee, true)?;
        policy.set_role(HOST, ALICE, Presenter)?;
        assert_eq!(
            policy.set_role(HOST, BOB, Presenter),
            Err(Denial::Capacity(Presenter))
        );
        assert_eq!(policy.role(BOB), Ok(Attendee));
        Ok(())
    }

    #[test]
    fn only_host_can_promote_and_media_tracks_the_live_role() -> Result<(), Denial> {
        let mut policy = WebinarPolicy::new(CONFIG, HOST)?;
        let mut alice = policy.register(ALICE)?;
        assert_eq!(
            policy.join(ALICE, &mut alice, Presenter, true),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            policy.join(BOB, &mut alice, Attendee, true),
            Err(Denial::Forbidden)
        );
        policy.join(ALICE, &mut alice, Attendee, true)?;
        assert_eq!(
            policy.set_role(ALICE, ALICE, Presenter),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            policy.set_role(BOB, ALICE, Presenter),
            Err(Denial::Forbidden)
        );
        for action in [MediaAction::Unmute, MediaAction::ShareScreen] {
            assert_eq!(
                policy.authorize_media(ALICE, action),
                Err(Denial::Forbidden)
            );
            policy.set_role(HOST, ALICE, Presenter)?;
            assert_eq!(policy.authorize_media(ALICE, action), Ok(()));
            policy.set_role(HOST, ALICE, Attendee)?;
            assert_eq!(
                policy.authorize_media(ALICE, action),
                Err(Denial::Forbidden)
            );
        }
        policy.set_role(HOST, ALICE, Presenter)?;
        policy.depart(ALICE)?;
        assert_eq!(
            policy.authorize_media(ALICE, MediaAction::Unmute),
            Err(Denial::Inactive)
        );
        policy.join(ALICE, &mut alice, Attendee, true)?;
        assert_eq!(policy.role(ALICE), Ok(Attendee));
        Ok(())
    }

    #[test]
    fn changed_admission_class_cannot_reuse_a_presenter_grant() -> Result<(), Denial> {
        let mut policy = WebinarPolicy::new(CONFIG, HOST)?;
        let guest = Participant {
            admission: AdmissionRole::GuestAccount,
            ..ALICE
        };
        let mut member_registration = policy.register(ALICE)?;
        assert_eq!(
            policy.join(guest, &mut member_registration, Attendee, true),
            Err(Denial::Forbidden)
        );
        policy.join(HOST, &mut member_registration, Presenter, true)?;
        assert_eq!(
            policy.authorize_media(guest, MediaAction::ShareScreen),
            Err(Denial::Inactive)
        );
        policy.depart(ALICE)?;
        let mut guest_registration = policy.register(guest)?;
        assert_eq!(
            policy.join(guest, &mut guest_registration, Attendee, true),
            Err(Denial::LobbyRequired)
        );
        Ok(())
    }

    #[test]
    fn approval_and_presenter_assignment_never_bypass_external_lobby() -> Result<(), Denial> {
        let config = WebinarConfig {
            registration_mode: RegistrationMode::ApprovalRequired,
            ..CONFIG
        };
        for guest in [EXTERNAL, PUBLIC] {
            let mut policy = WebinarPolicy::new(config, HOST)?;
            let mut registration = policy.register(guest)?;
            assert_eq!(
                policy.admit_from_lobby(HOST, &mut registration),
                Err(Denial::RegistrationRequired)
            );
            policy.review_registration(HOST, &mut registration, true)?;
            assert_eq!(
                policy.admit_from_lobby(guest, &mut registration),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                policy.join(guest, &mut registration, Attendee, true),
                Err(Denial::LobbyRequired)
            );
            assert_eq!(
                policy.join(HOST, &mut registration, Presenter, true),
                Err(Denial::LobbyRequired)
            );
            policy.admit_from_lobby(HOST, &mut registration)?;
            policy.join(HOST, &mut registration, Presenter, true)?;
            assert_eq!(
                policy.admit_from_lobby(HOST, &mut registration),
                Err(Denial::AlreadyActive)
            );
            policy.depart(guest)?;
            assert_eq!(
                policy.join(guest, &mut registration, Attendee, true),
                Err(Denial::LobbyRequired)
            );
            policy.admit_from_lobby(HOST, &mut registration)?;
            policy.join(guest, &mut registration, Attendee, true)?;
        }
        Ok(())
    }

    #[test]
    fn optional_lobby_does_not_waive_public_guest_admission() -> Result<(), Denial> {
        let config = WebinarConfig {
            lobby_required_for_external: false,
            recording_notice_required: false,
            ..CONFIG
        };
        let mut policy = WebinarPolicy::new(config, HOST)?;
        let mut public = policy.register(PUBLIC)?;
        assert_eq!(
            policy.join(PUBLIC, &mut public, Attendee, false),
            Err(Denial::LobbyRequired)
        );
        let mut external = policy.register(EXTERNAL)?;
        policy.join(EXTERNAL, &mut external, Attendee, false)
    }

    #[test]
    fn notice_required_for_both_roles_even_with_open_registration() -> Result<(), Denial> {
        let mut policy = WebinarPolicy::new(CONFIG, HOST)?;
        let mut alice = policy.register(ALICE)?;
        assert_eq!(alice.state(), RegistrationState::Approved);
        for (actor, role) in [(ALICE, Attendee), (HOST, Presenter)] {
            assert_eq!(
                policy.join(actor, &mut alice, role, false),
                Err(Denial::RecordingNoticeRequired)
            );
            assert_eq!(policy.role(ALICE), Err(Denial::Inactive));
        }
        policy.join(ALICE, &mut alice, Attendee, true)
    }

    #[test]
    fn moderated_questions_require_one_host_decision() -> Result<(), Denial> {
        let mut policy = WebinarPolicy::new(CONFIG, HOST)?;
        assert!(matches!(
            policy.submit_question(ALICE),
            Err(Denial::Inactive)
        ));
        policy.join(ALICE, &mut policy.register(ALICE)?, Attendee, true)?;
        policy.join(HOST, &mut policy.register(BOB)?, Presenter, true)?;
        for (decision, expected) in [
            (Moderation::Approve, QaState::Approved),
            (Moderation::Dismiss, QaState::Dismissed),
        ] {
            let mut question = policy.submit_question(ALICE)?;
            for actor in [ALICE, BOB] {
                assert_eq!(
                    policy.moderate(actor, &mut question, decision),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(question.state(), QaState::Submitted);
            policy.moderate(HOST, &mut question, decision)?;
            for next in [Moderation::Approve, Moderation::Dismiss] {
                assert_eq!(
                    policy.moderate(HOST, &mut question, next),
                    Err(Denial::AlreadyDecided)
                );
                assert_eq!(question.state(), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn unmoderated_questions_are_approved_immediately() -> Result<(), Denial> {
        let config = WebinarConfig {
            qa_moderated: false,
            ..CONFIG
        };
        let mut policy = WebinarPolicy::new(config, HOST)?;
        policy.join(ALICE, &mut policy.register(ALICE)?, Attendee, true)?;
        let mut question = policy.submit_question(ALICE)?;
        assert_eq!(question.state(), QaState::Approved);
        assert_eq!(
            policy.moderate(HOST, &mut question, Moderation::Dismiss),
            Err(Denial::AlreadyDecided)
        );
        Ok(())
    }

    #[test]
    fn matching_user_ids_cannot_cross_tenants_or_meetings() -> Result<(), Denial> {
        let mut policy = WebinarPolicy::new(CONFIG, HOST)?;
        let mut alice = policy.register(ALICE)?;
        policy.join(ALICE, &mut alice, Attendee, true)?;
        let mut question = policy.submit_question(ALICE)?;
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                meeting_id: 22,
                ..SCOPE
            },
        ] {
            let host = Participant { scope, ..HOST };
            let user = Participant { scope, ..ALICE };
            let mut other = WebinarPolicy::new(WebinarConfig { scope, ..CONFIG }, host)?;
            assert!(matches!(policy.register(user), Err(Denial::WrongScope)));
            assert_eq!(
                policy.set_role(host, ALICE, Presenter),
                Err(Denial::WrongScope)
            );
            assert_eq!(
                policy.set_role(HOST, user, Presenter),
                Err(Denial::WrongScope)
            );
            assert_eq!(policy.depart(user), Err(Denial::WrongScope));
            assert_eq!(
                policy.authorize_media(user, MediaAction::Unmute),
                Err(Denial::WrongScope)
            );
            assert_eq!(
                other.review_registration(host, &mut alice, true),
                Err(Denial::WrongScope)
            );
            assert_eq!(
                other.admit_from_lobby(host, &mut alice),
                Err(Denial::WrongScope)
            );
            assert_eq!(
                other.join(user, &mut alice, Attendee, true),
                Err(Denial::WrongScope)
            );
            assert_eq!(
                policy.moderate(host, &mut question, Moderation::Approve),
                Err(Denial::WrongScope)
            );
            assert_eq!(
                other.moderate(host, &mut question, Moderation::Approve),
                Err(Denial::WrongScope)
            );
            other.join(user, &mut other.register(user)?, Attendee, true)?;
        }
        assert_eq!(question.state(), QaState::Submitted);
        assert_eq!(policy.role(ALICE), Ok(Attendee));
        Ok(())
    }
}
