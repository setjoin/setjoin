//! One serialized guard per live tenant, meeting and room. Supply committed
//! policy and fresh facts for the verified connection, never client claims.
//! Resolve rooms lazily through the scoped lookup. Drive the recording gate
//! with the complete roster and honor pending stops before delivering media.
//! Recheck queued publications and revoke on departure or authority loss.
//! This projection performs no I/O and does not grant transport access.
#![forbid(unsafe_code)]

pub use super::participant_role_cap::MAX_PRESENTERS as MAX_STREAMS;
pub use super::recording_consent_gate::Scope;
use super::recording_consent_gate::{RecordingConsentGate, Round, State};
use super::rtc_session_policy::{Consent, Identity, Role};
use std::sync::Arc;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PresenterMode {
    HostOnly,
    AllMembers,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub scope: Scope,
    pub host_user_id: i64,
    pub presenters: PresenterMode,
    /// Only a guest account with an explicit sharing grant can use an unlocked
    /// AllMembers room. Public lobby guests are never members.
    pub guests_disabled: bool,
    pub max_streams: usize,
    pub allow_host_takeover: bool,
    pub watermark_required: bool,
}

/// Live admission, publishing entitlement and consent for this connection.
/// A reconnect must get a new nonzero session ID and fresh consent evidence.
#[derive(Clone, Copy)]
pub struct Actor {
    pub scope: Scope,
    pub identity: Identity,
    pub session_id: u64,
    pub role: Role,
    pub active: bool,
    pub can_share: bool,
    pub recording_consent: Option<Round>,
    pub watermark_consent: Option<Consent>,
    pub watermarked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    RecordingConsentRequired,
    WatermarkRequired,
    AlreadySharing,
    StreamLimit,
    StaleStream,
    Capacity,
}

impl Policy {
    fn authorize(self, actor: Actor, intent: Intent<'_>) -> Result<(), Denial> {
        if self.scope.tenant_id <= 0
            || self.scope.meeting_id <= 0
            || self.scope.room == 0
            || actor.scope != self.scope
            || actor.session_id == 0
            || !actor.active
            || !actor.can_share
            || self.host_user_id <= 0
        {
            return Err(Denial::Forbidden);
        }
        let Identity::User(id @ 1..) = actor.identity else {
            return Err(Denial::Forbidden);
        };
        let eligible = match actor.role {
            Role::Host => id == self.host_user_id,
            Role::Member | Role::GuestAccount => {
                id != self.host_user_id
                    && self.presenters == PresenterMode::AllMembers
                    && (actor.role == Role::Member || !self.guests_disabled)
            }
            Role::PublicGuest => false,
        };
        if !eligible {
            return Err(Denial::Forbidden);
        }
        if let Intent::TakeOver(target) = intent {
            if actor.role != Role::Host
                || !self.allow_host_takeover
                || target.0.scope != self.scope
                || target.0.identity == actor.identity
            {
                return Err(Denial::Forbidden);
            }
        }
        if !(1..=MAX_STREAMS).contains(&self.max_streams) {
            return Err(Denial::InvalidPolicy);
        }
        if self.watermark_required
            && (actor.watermark_consent != Some(Consent::Granted) || !actor.watermarked)
        {
            return Err(Denial::WatermarkRequired);
        }
        if actor
            .recording_consent
            .is_some_and(|round| round.scope != self.scope || round.generation == 0)
        {
            return Err(Denial::RecordingConsentRequired);
        }
        Ok(())
    }
}

struct Publication {
    scope: Scope,
    identity: Identity,
    session_id: u64,
    role: Role,
    recording: Option<Round>,
    watermark_required: bool,
}

/// Opaque server handle. Even a restart with identical facts cannot reuse it.
#[must_use = "retain the handle for delivery and revocation"]
pub struct Stream(Arc<Publication>);

#[derive(Clone, Copy)]
pub enum Intent<'a> {
    Start,
    /// Replace exactly this live stream, never an arbitrary current occupant.
    TakeOver(&'a Stream),
}

pub struct ScreenSharePolicyGuard {
    scope: Scope,
    recording: RecordingConsentGate,
    active: Vec<Arc<Publication>>,
}

impl ScreenSharePolicyGuard {
    /// Restore the recording generation only after draining prior jobs.
    pub fn new(scope: Scope, last_recording_generation: u64) -> Result<Self, Denial> {
        let recording = RecordingConsentGate::new(scope, last_recording_generation)
            .map_err(|_| Denial::Forbidden)?;
        Ok(Self {
            scope,
            recording,
            active: Vec::new(),
        })
    }

    /// Apply authoritative recording transitions to this room's live gate.
    pub fn recording(&mut self) -> &mut RecordingConsentGate {
        &mut self.recording
    }

    fn check_recording(&self, consent: Option<Round>) -> Result<(), Denial> {
        if self.recording.pending_stop().is_some() {
            return Err(Denial::RecordingConsentRequired);
        }
        match consent {
            None if self.recording.state() == State::Stopped => Ok(()),
            Some(round) => self
                .recording
                .authorize_capture(round)
                .map_err(|_| Denial::RecordingConsentRequired),
            None => Err(Denial::RecordingConsentRequired),
        }
    }

    /// Serialize the check and replacement under one exclusive borrow. Evict
    /// the named target before enabling a successful takeover on the transport.
    pub fn start<'a>(
        policy: Policy,
        actor: Actor,
        intent: Intent<'_>,
        lookup: impl FnOnce(Scope) -> Option<&'a mut Self>,
    ) -> Result<Stream, Denial> {
        policy.authorize(actor, intent)?;
        let room = lookup(policy.scope)
            .filter(|room| room.scope == policy.scope)
            .ok_or(Denial::Forbidden)?;
        room.check_recording(actor.recording_consent)?;
        if room.active.iter().any(|s| s.identity == actor.identity) {
            return Err(Denial::AlreadySharing);
        }
        if room.active.len() > policy.max_streams {
            return Err(Denial::StreamLimit);
        }
        let replacement = match intent {
            Intent::Start => {
                if room.active.len() == policy.max_streams {
                    return Err(Denial::StreamLimit);
                }
                room.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
                None
            }
            Intent::TakeOver(target) => Some(
                room.active
                    .iter_mut()
                    .find(|s| Arc::ptr_eq(s, &target.0))
                    .ok_or(Denial::StaleStream)?,
            ),
        };
        let stream = Arc::new(Publication {
            scope: policy.scope,
            identity: actor.identity,
            session_id: actor.session_id,
            role: actor.role,
            recording: actor.recording_consent,
            watermark_required: policy.watermark_required,
        });
        if let Some(slot) = replacement {
            *slot = Arc::clone(&stream);
        } else {
            room.active.push(Arc::clone(&stream));
        }
        Ok(Stream(stream))
    }

    /// Changes to role, recording round or watermark policy require a new stream.
    pub fn permits<'a>(
        policy: Policy,
        actor: Actor,
        stream: &Stream,
        lookup: impl FnOnce(Scope) -> Option<&'a Self>,
    ) -> bool {
        policy.authorize(actor, Intent::Start).is_ok()
            && stream.0.scope == policy.scope
            && stream.0.identity == actor.identity
            && stream.0.session_id == actor.session_id
            && stream.0.role == actor.role
            && stream.0.recording == actor.recording_consent
            && stream.0.watermark_required == policy.watermark_required
            && lookup(policy.scope).is_some_and(|room| {
                room.scope == policy.scope
                    && room.active.len() <= policy.max_streams
                    && room.check_recording(actor.recording_consent).is_ok()
                    && room.active.iter().any(|s| Arc::ptr_eq(s, &stream.0))
            })
    }

    /// Trusted drain, even after a lock or withdrawal. Late stops are harmless.
    pub fn revoke(&mut self, stream: &Stream) {
        self.active.retain(|s| !Arc::ptr_eq(s, &stream.0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recording_consent_gate::{self as recording, Authority, Participant};
    use crate::rtc_session_policy::RecordingAccess;
    use ScreenSharePolicyGuard as Guard;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        meeting_id: 2,
        room: 3,
    };
    const POLICY: Policy = Policy {
        scope: SCOPE,
        host_user_id: 11,
        presenters: PresenterMode::AllMembers,
        guests_disabled: true,
        max_streams: 2,
        allow_host_takeover: true,
        watermark_required: false,
    };
    const HOST: Actor = Actor {
        scope: SCOPE,
        identity: Identity::User(11),
        session_id: 1,
        role: Role::Host,
        active: true,
        can_share: true,
        recording_consent: None,
        watermark_consent: None,
        watermarked: false,
    };
    const MEMBER: Actor = Actor {
        identity: Identity::User(12),
        session_id: 2,
        role: Role::Member,
        ..HOST
    };
    const OTHER: Actor = Actor {
        identity: Identity::User(13),
        session_id: 3,
        ..MEMBER
    };

    fn start(room: &mut Guard, actor: Actor) -> Result<Stream, Denial> {
        Guard::start(POLICY, actor, Intent::Start, |_| Some(room))
    }

    fn denied_before_lookup(policy: Policy, actor: Actor, intent: Intent<'_>, expected: Denial) {
        let result = Guard::start(policy, actor, intent, |_| panic!("unexpected lookup"));
        assert_eq!(result.err(), Some(expected));
    }

    #[test]
    fn scope_and_eligibility_precede_room_access() -> Result<(), Denial> {
        let mut room = Guard::new(SCOPE, 0)?;
        let stream = start(&mut room, MEMBER)?;
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                meeting_id: 9,
                ..SCOPE
            },
            Scope { room: 9, ..SCOPE },
        ] {
            let actor = Actor { scope, ..MEMBER };
            denied_before_lookup(POLICY, actor, Intent::Start, Denial::Forbidden);
            assert!(!Guard::permits(POLICY, actor, &stream, |_| panic!(
                "unexpected lookup"
            )));
            let policy = Policy { scope, ..POLICY };
            assert_eq!(
                Guard::start(policy, actor, Intent::Start, |_| Some(&mut room)).err(),
                Some(Denial::Forbidden)
            );
        }
        for actor in [
            Actor {
                active: false,
                ..MEMBER
            },
            Actor {
                can_share: false,
                ..MEMBER
            },
            Actor {
                session_id: 0,
                ..MEMBER
            },
            Actor {
                identity: Identity::User(0),
                ..MEMBER
            },
            Actor {
                identity: Identity::Guest(11),
                ..HOST
            },
            Actor {
                role: Role::Host,
                ..MEMBER
            },
            Actor {
                role: Role::Member,
                ..HOST
            },
            Actor {
                role: Role::PublicGuest,
                ..MEMBER
            },
        ] {
            denied_before_lookup(POLICY, actor, Intent::Start, Denial::Forbidden);
            assert!(!Guard::permits(POLICY, actor, &stream, |_| panic!(
                "unexpected lookup"
            )));
        }
        assert_eq!(
            Guard::start(POLICY, MEMBER, Intent::Start, |_| None).err(),
            Some(Denial::Forbidden)
        );
        assert!(Guard::permits(POLICY, MEMBER, &stream, |_| Some(&room)));
        Ok(())
    }

    #[test]
    fn host_only_and_guest_lock_are_independent() -> Result<(), Denial> {
        let mut room = Guard::new(SCOPE, 0)?;
        let guest = Actor {
            role: Role::GuestAccount,
            ..MEMBER
        };
        let public = Actor {
            identity: Identity::Guest(12),
            role: Role::PublicGuest,
            ..MEMBER
        };
        let open = Policy {
            guests_disabled: false,
            ..POLICY
        };
        let restricted = Policy {
            presenters: PresenterMode::HostOnly,
            ..open
        };
        for actor in [MEMBER, guest, public] {
            denied_before_lookup(restricted, actor, Intent::Start, Denial::Forbidden);
        }
        denied_before_lookup(POLICY, guest, Intent::Start, Denial::Forbidden);
        denied_before_lookup(open, public, Intent::Start, Denial::Forbidden);
        let host = Guard::start(restricted, HOST, Intent::Start, |_| Some(&mut room))?;
        let share = Guard::start(open, guest, Intent::Start, |_| Some(&mut room))?;
        assert!(Guard::permits(open, guest, &share, |_| Some(&room)));
        assert!(!Guard::permits(POLICY, MEMBER, &share, |_| panic!(
            "role changed"
        )));
        assert!(!Guard::permits(POLICY, guest, &share, |_| panic!(
            "guest lock"
        )));
        assert!(Guard::permits(restricted, HOST, &host, |_| Some(&room)));
        Ok(())
    }

    #[test]
    fn limits_are_bounded_and_local_to_the_verified_scope() -> Result<(), Denial> {
        for scope in [
            Scope {
                tenant_id: -1,
                ..SCOPE
            },
            Scope {
                meeting_id: 0,
                ..SCOPE
            },
            Scope { room: 0, ..SCOPE },
        ] {
            assert_eq!(Guard::new(scope, 0).err(), Some(Denial::Forbidden));
            denied_before_lookup(
                Policy { scope, ..POLICY },
                Actor { scope, ..HOST },
                Intent::Start,
                Denial::Forbidden,
            );
        }
        for max_streams in [0, MAX_STREAMS + 1, usize::MAX] {
            denied_before_lookup(
                Policy {
                    max_streams,
                    ..POLICY
                },
                MEMBER,
                Intent::Start,
                Denial::InvalidPolicy,
            );
        }
        let mut room = Guard::new(SCOPE, 0)?;
        let first = start(&mut room, MEMBER)?;
        let second = start(&mut room, OTHER)?;
        let reconnect = Actor {
            session_id: 9,
            ..MEMBER
        };
        assert_eq!(
            start(&mut room, reconnect).err(),
            Some(Denial::AlreadySharing)
        );
        assert!(!Guard::permits(POLICY, reconnect, &first, |_| panic!(
            "wrong session"
        )));
        assert_eq!(start(&mut room, HOST).err(), Some(Denial::StreamLimit));
        let reduced = Policy {
            max_streams: 1,
            ..POLICY
        };
        assert!(!Guard::permits(reduced, OTHER, &second, |_| Some(&room)));
        assert_eq!(
            Guard::start(reduced, HOST, Intent::TakeOver(&first), |_| Some(&mut room)).err(),
            Some(Denial::StreamLimit)
        );
        let scope = Scope {
            tenant_id: 8,
            ..SCOPE
        };
        let mut foreign = Guard::new(scope, 0)?;
        let _independent = Guard::start(
            Policy { scope, ..POLICY },
            Actor { scope, ..MEMBER },
            Intent::Start,
            |_| Some(&mut foreign),
        )?;
        room.revoke(&first);
        assert!(Guard::permits(reduced, OTHER, &second, |_| Some(&room)));
        let replacement = start(&mut room, reconnect)?;
        room.revoke(&first);
        assert!(Guard::permits(POLICY, reconnect, &replacement, |_| Some(
            &room
        )));
        Ok(())
    }

    #[test]
    fn only_an_enabled_host_can_replace_the_exact_live_stream() -> Result<(), Denial> {
        let mut room = Guard::new(SCOPE, 0)?;
        let first = start(&mut room, MEMBER)?;
        let second = start(&mut room, OTHER)?;
        denied_before_lookup(POLICY, OTHER, Intent::TakeOver(&first), Denial::Forbidden);
        denied_before_lookup(
            Policy {
                watermark_required: true,
                ..POLICY
            },
            OTHER,
            Intent::TakeOver(&first),
            Denial::Forbidden,
        );
        denied_before_lookup(
            Policy {
                allow_host_takeover: false,
                ..POLICY
            },
            HOST,
            Intent::TakeOver(&first),
            Denial::Forbidden,
        );
        let mut prior = Guard::new(SCOPE, 0)?;
        let stale = start(&mut prior, MEMBER)?;
        assert_eq!(
            Guard::start(POLICY, HOST, Intent::TakeOver(&stale), |_| Some(&mut room)).err(),
            Some(Denial::StaleStream)
        );
        assert!(Guard::permits(POLICY, MEMBER, &first, |_| Some(&room)));
        let next = Guard::start(POLICY, HOST, Intent::TakeOver(&first), |_| Some(&mut room))?;
        room.revoke(&first);
        assert!(!Guard::permits(POLICY, MEMBER, &first, |_| Some(&room)));
        assert!(Guard::permits(POLICY, OTHER, &second, |_| Some(&room)));
        assert!(Guard::permits(POLICY, HOST, &next, |_| Some(&room)));
        denied_before_lookup(POLICY, HOST, Intent::TakeOver(&next), Denial::Forbidden);
        assert_eq!(start(&mut room, MEMBER).err(), Some(Denial::StreamLimit));
        Ok(())
    }

    #[test]
    fn watermark_requires_consent_and_application_even_for_takeover() -> Result<(), Denial> {
        let mut room = Guard::new(SCOPE, 0)?;
        let first = start(&mut room, MEMBER)?;
        let required = Policy {
            watermark_required: true,
            ..POLICY
        };
        let approved = Actor {
            watermark_consent: Some(Consent::Granted),
            watermarked: true,
            ..HOST
        };
        let blocked = [
            Actor {
                watermark_consent: None,
                ..approved
            },
            Actor {
                watermark_consent: Some(Consent::Declined),
                ..approved
            },
            Actor {
                watermark_consent: Some(Consent::Withdrawn),
                ..approved
            },
            Actor {
                watermarked: false,
                ..approved
            },
        ];
        for actor in blocked {
            denied_before_lookup(
                required,
                actor,
                Intent::TakeOver(&first),
                Denial::WatermarkRequired,
            );
        }
        assert!(Guard::permits(POLICY, MEMBER, &first, |_| Some(&room)));
        let share = Guard::start(required, approved, Intent::TakeOver(&first), |_| {
            Some(&mut room)
        })?;
        assert!(Guard::permits(required, approved, &share, |_| Some(&room)));
        for actor in blocked {
            assert!(!Guard::permits(required, actor, &share, |_| panic!(
                "no consent"
            )));
        }
        Ok(())
    }

    #[test]
    fn recording_requires_the_live_round_and_blocks_pending_stop() {
        let mut room = Guard::new(SCOPE, 0).unwrap();
        let first = start(&mut room, MEMBER).unwrap();
        let authority = Authority {
            scope: SCOPE,
            host: HOST.identity,
            access: RecordingAccess {
                room: SCOPE.room,
                live_parent: true,
                recording_enabled: true,
                drive_enabled: true,
                egress_ready: true,
            },
        };
        let roster = [HOST, MEMBER].map(|a| Participant {
            actor: recording::Actor {
                scope: SCOPE,
                identity: a.identity,
            },
            role: a.role,
        });
        let [host, member] = roster;
        let round = room
            .recording()
            .request(host.actor, authority, &roster)
            .unwrap();
        assert!(!Guard::permits(POLICY, MEMBER, &first, |_| Some(&room)));
        let approved = Actor {
            recording_consent: Some(round),
            ..HOST
        };
        assert_eq!(
            Guard::start(POLICY, approved, Intent::TakeOver(&first), |_| Some(
                &mut room
            ))
            .err(),
            Some(Denial::RecordingConsentRequired)
        );
        for seat in roster {
            room.recording()
                .consent(round, seat.actor, Consent::Granted)
                .unwrap();
        }
        room.recording()
            .start_or_resume(round, host.actor, authority)
            .unwrap();
        let foreign = Round {
            scope: Scope {
                tenant_id: 9,
                ..SCOPE
            },
            ..round
        };
        denied_before_lookup(
            POLICY,
            Actor {
                recording_consent: Some(foreign),
                ..HOST
            },
            Intent::Start,
            Denial::RecordingConsentRequired,
        );
        for recording_consent in [
            None,
            Some(Round {
                generation: 2,
                ..round
            }),
        ] {
            let actor = Actor {
                recording_consent,
                ..HOST
            };
            assert_eq!(
                start(&mut room, actor).err(),
                Some(Denial::RecordingConsentRequired)
            );
        }
        let current = start(&mut room, approved).unwrap();
        assert!(Guard::permits(POLICY, approved, &current, |_| Some(&room)));
        room.recording()
            .consent(round, member.actor, Consent::Withdrawn)
            .unwrap();
        assert!(!Guard::permits(POLICY, approved, &current, |_| Some(&room)));
        assert!(!Guard::permits(POLICY, MEMBER, &first, |_| Some(&room)));
        assert_eq!(
            start(&mut room, OTHER).err(),
            Some(Denial::RecordingConsentRequired)
        );
        room.recording().confirm_stopped(round).unwrap();
        assert!(!Guard::permits(POLICY, HOST, &current, |_| Some(&room)));
        room.revoke(&current);
        let _resumed = start(&mut room, HOST).unwrap();
    }
}
