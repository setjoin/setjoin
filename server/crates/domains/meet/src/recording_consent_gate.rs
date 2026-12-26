//! Tenant-scoped recording decisions over the Meet recording quorum.
//! Serialize committed membership and consent facts with media admission.
//! Use verified actors, a complete active roster and fresh host authority.
//! Revoke on departure, role or permission changes, meeting end or lost authority.
//!
//! Check `pending_stop` after every transition, including errors. Immediately
//! discard queued media and stop that exact Egress job, even during startup.
//! Only acknowledge confirmed termination. This gate performs no I/O.
#![forbid(unsafe_code)]

use super::record_quorum_gate as quorum;
pub use super::record_quorum_gate::{Refusal, State, MAX_GUESTS, MAX_PARTICIPANTS};
use super::rtc_session_policy::{Consent, Identity, RecordingAccess, Role, RoomId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub room: RoomId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Round {
    pub scope: Scope,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Actor {
    pub scope: Scope,
    pub identity: Identity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Participant {
    pub actor: Actor,
    pub role: Role,
}

/// The current host and recording checks come from meeting authority,
/// independently of the caller and the roster at the time of the request.
#[derive(Clone, Copy, Debug)]
pub struct Authority {
    pub scope: Scope,
    pub host: Identity,
    pub access: RecordingAccess,
}

pub struct RecordingConsentGate {
    scope: Scope,
    quorum: quorum::RecordQuorumGate,
}

impl RecordingConsentGate {
    /// Restore the last issued generation after draining prior jobs. Use zero
    /// only when this meeting and room have never issued a recording round.
    pub fn new(scope: Scope, last_generation: u64) -> Result<Self, Refusal> {
        if scope.tenant_id <= 0 {
            return Err(Refusal::WrongScope);
        }
        Ok(Self {
            scope,
            quorum: quorum::RecordQuorumGate::new(scope.meeting_id, scope.room, last_generation)?,
        })
    }

    fn check_scope(&self, scope: Scope) -> Result<(), Refusal> {
        if scope != self.scope {
            return Err(Refusal::WrongScope);
        }
        Ok(())
    }

    fn check_host(&self, actor: Actor, authority: Authority) -> Result<(), Refusal> {
        self.check_scope(actor.scope)?;
        self.check_scope(authority.scope)?;
        if authority.access.room != self.scope.room {
            return Err(Refusal::WrongScope);
        }
        if actor.identity != authority.host || !matches!(actor.identity, Identity::User(1..)) {
            return Err(Refusal::Forbidden);
        }
        Ok(())
    }

    fn seat(&self, participant: Participant) -> Result<quorum::Participant, Refusal> {
        self.check_scope(participant.actor.scope)?;
        Ok(quorum::Participant {
            room: self.scope.room,
            identity: participant.actor.identity,
            role: participant.role,
        })
    }

    fn round(&self, issued: quorum::Scope) -> Round {
        Round {
            scope: self.scope,
            generation: issued.generation,
        }
    }

    fn checked_round(&self, round: Round) -> Result<quorum::Scope, Refusal> {
        self.check_scope(round.scope)?;
        Ok(quorum::Scope {
            meeting_id: self.scope.meeting_id,
            room: self.scope.room,
            generation: round.generation,
        })
    }

    pub fn state(&self) -> State {
        self.quorum.state()
    }

    /// Open voting without casting a vote. The quorum requires a seated host
    /// and at least one other participant. Authenticated guests must vote,
    /// public guests exclude recording, and guest-only rosters have no host.
    pub fn request(
        &mut self,
        actor: Actor,
        authority: Authority,
        active: &[Participant],
    ) -> Result<Round, Refusal> {
        self.check_host(actor, authority)?;
        if active.len() > MAX_PARTICIPANTS {
            return Err(Refusal::Capacity);
        }
        let mut seats = Vec::new();
        seats
            .try_reserve_exact(active.len())
            .map_err(|_| Refusal::Capacity)?;
        for &participant in active {
            seats.push(self.seat(participant)?);
        }
        let issued = self
            .quorum
            .request(actor.identity, authority.access, &seats)?;
        Ok(self.round(issued))
    }

    /// A decline or withdrawal ends the round. Recording again requires a
    /// new request and fresh consent from everyone, including the host.
    pub fn consent(
        &mut self,
        round: Round,
        actor: Actor,
        decision: Consent,
    ) -> Result<State, Refusal> {
        self.check_scope(actor.scope)?;
        let current = self.checked_round(round)?;
        self.quorum.consent(current, actor.identity, decision)
    }

    /// Apply before admitting the joiner's media. Every join invalidates all
    /// votes and fences the old job until it has stopped.
    pub fn joined(&mut self, round: Round, participant: Participant) -> Result<Round, Refusal> {
        let current = self.checked_round(round)?;
        let seat = self.seat(participant)?;
        let issued = self.quorum.joined(current, seat)?;
        Ok(self.round(issued))
    }

    /// Recheck both live authority and the host seated in this unanimous round.
    pub fn start_or_resume(
        &mut self,
        round: Round,
        actor: Actor,
        authority: Authority,
    ) -> Result<(), Refusal> {
        let current = self.checked_round(round)?;
        self.check_host(actor, authority)?;
        self.quorum
            .start_or_resume(current, actor.identity, authority.access)
    }

    /// Check the job's original round before each capture or delivery.
    pub fn authorize_capture(&self, round: Round) -> Result<(), Refusal> {
        self.quorum.authorize_capture(self.checked_round(round)?)
    }

    /// Drain this meeting even if its recording features are now disabled.
    pub fn revoke(&mut self, scope: Scope) -> Result<(), Refusal> {
        self.check_scope(scope)?;
        self.quorum.revoke();
        Ok(())
    }

    pub fn pending_stop(&self) -> Option<Round> {
        self.quorum.pending_stop().map(|job| self.round(job))
    }

    pub fn confirm_stopped(&mut self, job: Round) -> Result<(), Refusal> {
        let stopped = self.checked_round(job)?;
        self.quorum.confirm_stopped(stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        meeting_id: 2,
        room: 3,
    };
    const HOST: Participant = user(1, Role::Host);
    const MEMBER: Participant = user(2, Role::Member);
    const GUEST: Participant = user(3, Role::GuestAccount);
    const PUBLIC: Participant = Participant {
        actor: Actor {
            scope: SCOPE,
            identity: Identity::Guest(1),
        },
        role: Role::PublicGuest,
    };
    const ROSTER: [Participant; 3] = [HOST, MEMBER, GUEST];
    const AUTH: Authority = Authority {
        scope: SCOPE,
        host: HOST.actor.identity,
        access: RecordingAccess {
            room: SCOPE.room,
            live_parent: true,
            recording_enabled: true,
            drive_enabled: true,
            egress_ready: true,
        },
    };

    const fn user(id: i64, role: Role) -> Participant {
        Participant {
            actor: Actor {
                scope: SCOPE,
                identity: Identity::User(id),
            },
            role,
        }
    }

    fn grant(
        gate: &mut RecordingConsentGate,
        round: Round,
        roster: &[Participant],
    ) -> Result<(), Refusal> {
        for participant in roster {
            gate.consent(round, participant.actor, Consent::Granted)?;
        }
        Ok(())
    }

    fn recording(roster: &[Participant]) -> Result<(RecordingConsentGate, Round), Refusal> {
        let mut gate = RecordingConsentGate::new(SCOPE, 0)?;
        let job = gate.request(HOST.actor, AUTH, roster)?;
        grant(&mut gate, job, roster)?;
        gate.start_or_resume(job, HOST.actor, AUTH)?;
        gate.authorize_capture(job)?;
        Ok((gate, job))
    }

    fn voting(resume: bool) -> Result<(RecordingConsentGate, Round), Refusal> {
        if resume {
            let (mut gate, job) = recording(&[HOST, MEMBER])?;
            let next = gate.joined(job, GUEST)?;
            gate.confirm_stopped(job)?;
            assert_eq!(gate.state(), State::Paused);
            Ok((gate, next))
        } else {
            let mut gate = RecordingConsentGate::new(SCOPE, 0)?;
            let round = gate.request(HOST.actor, AUTH, &ROSTER)?;
            assert_eq!(gate.state(), State::AwaitingConsent);
            Ok((gate, round))
        }
    }

    #[test]
    fn start_and_resume_require_every_explicit_vote_and_the_current_host() -> Result<(), Refusal> {
        for resume in [false, true] {
            for votes in 0..8 {
                let (mut gate, round) = voting(resume)?;
                for (bit, voter) in [1, 2, 4].into_iter().zip(ROSTER) {
                    if votes & bit != 0 {
                        grant(&mut gate, round, &[voter, voter])?;
                    }
                }
                assert!(gate.authorize_capture(round).is_err());
                if votes != 7 {
                    assert_eq!(
                        gate.start_or_resume(round, HOST.actor, AUTH),
                        Err(Refusal::ConsentRequired)
                    );
                    assert!(gate.authorize_capture(round).is_err());
                    continue;
                }
                for other in [MEMBER, GUEST, PUBLIC, user(4, Role::Member)] {
                    let changed = Authority {
                        host: other.actor.identity,
                        ..AUTH
                    };
                    for (actor, authority) in [
                        (other.actor, AUTH),
                        (HOST.actor, changed),
                        (other.actor, changed),
                    ] {
                        assert_eq!(
                            gate.start_or_resume(round, actor, authority),
                            Err(Refusal::Forbidden)
                        );
                    }
                }
                gate.start_or_resume(round, HOST.actor, AUTH)?;
                gate.authorize_capture(round)?;
                assert_eq!(
                    gate.start_or_resume(round, HOST.actor, AUTH),
                    Err(Refusal::WrongState)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn guest_only_public_and_invalid_rosters_cannot_open_voting() -> Result<(), Refusal> {
        let mut gate = RecordingConsentGate::new(SCOPE, 0)?;
        let guests = [GUEST, user(4, Role::GuestAccount)];
        for actor in [GUEST.actor, PUBLIC.actor, MEMBER.actor] {
            assert_eq!(gate.request(actor, AUTH, &ROSTER), Err(Refusal::Forbidden));
        }
        let guest_host = Authority {
            host: GUEST.actor.identity,
            ..AUTH
        };
        assert_eq!(
            gate.request(GUEST.actor, guest_host, &guests),
            Err(Refusal::Forbidden)
        );
        for roster in [
            &[][..],
            &[HOST],
            &guests,
            &[HOST, PUBLIC],
            &[HOST, HOST],
            &[HOST, user(0, Role::Member)],
            &[HOST, user(2, Role::Host)],
            &[HOST, MEMBER, user(2, Role::GuestAccount)],
        ] {
            assert!(gate.request(HOST.actor, AUTH, roster).is_err());
        }
        assert_eq!(
            gate.request(HOST.actor, AUTH, &[HOST; MAX_PARTICIPANTS + 1]),
            Err(Refusal::Capacity)
        );
        assert_eq!(gate.state(), State::Stopped);
        let (gate, job) = recording(&[HOST, GUEST])?;
        gate.authorize_capture(job)
    }

    #[test]
    fn live_policy_is_required_for_request_start_and_resume() -> Result<(), Refusal> {
        for access in [
            RecordingAccess {
                room: 4,
                ..AUTH.access
            },
            RecordingAccess {
                live_parent: false,
                ..AUTH.access
            },
            RecordingAccess {
                recording_enabled: false,
                ..AUTH.access
            },
            RecordingAccess {
                drive_enabled: false,
                ..AUTH.access
            },
            RecordingAccess {
                egress_ready: false,
                ..AUTH.access
            },
        ] {
            let authority = Authority { access, ..AUTH };
            let mut gate = RecordingConsentGate::new(SCOPE, 0)?;
            assert!(gate.request(HOST.actor, authority, &ROSTER).is_err());
            for resume in [false, true] {
                let (mut gate, round) = voting(resume)?;
                grant(&mut gate, round, &ROSTER)?;
                assert!(gate.start_or_resume(round, HOST.actor, authority).is_err());
                assert!(gate.authorize_capture(round).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn any_negative_vote_requires_a_confirmed_stop_and_fresh_votes() -> Result<(), Refusal> {
        for voter in ROSTER {
            for decision in [Consent::Withdrawn, Consent::Declined] {
                let (mut gate, job) = recording(&ROSTER)?;
                assert_eq!(gate.consent(job, voter.actor, decision)?, State::Stopped);
                assert!(gate.authorize_capture(job).is_err());
                assert!(gate.consent(job, voter.actor, Consent::Granted).is_err());
                gate.revoke(SCOPE)?;
                assert_eq!(gate.pending_stop(), Some(job));
                assert_eq!(
                    gate.request(HOST.actor, AUTH, &ROSTER),
                    Err(Refusal::StopPending)
                );
                gate.confirm_stopped(job)?;
                let next = gate.request(HOST.actor, AUTH, &ROSTER)?;
                assert_ne!(job, next);
                assert_eq!(grant(&mut gate, job, &ROSTER), Err(Refusal::WrongScope));
                assert_eq!(
                    gate.start_or_resume(next, HOST.actor, AUTH),
                    Err(Refusal::ConsentRequired)
                );
                assert_eq!(gate.consent(next, voter.actor, decision)?, State::Stopped);
                assert_eq!(gate.pending_stop(), None);
            }
        }
        Ok(())
    }

    #[test]
    fn joins_and_withdrawal_while_paused_preserve_the_original_stop() -> Result<(), Refusal> {
        let (mut gate, job) = recording(&[HOST, MEMBER])?;
        let next = gate.joined(job, GUEST)?;
        assert_eq!(gate.pending_stop(), Some(job));
        assert!(gate.authorize_capture(job).is_err());
        grant(&mut gate, next, &ROSTER)?;
        assert_eq!(
            gate.start_or_resume(next, HOST.actor, AUTH),
            Err(Refusal::StopPending)
        );
        let latest = gate.joined(next, user(4, Role::Member))?;
        assert_eq!(gate.confirm_stopped(next), Err(Refusal::WrongScope));
        gate.consent(latest, MEMBER.actor, Consent::Withdrawn)?;
        assert_eq!(gate.pending_stop(), Some(job));
        gate.confirm_stopped(job)?;
        assert!(gate.start_or_resume(latest, HOST.actor, AUTH).is_err());
        Ok(())
    }

    #[test]
    fn resume_rejects_old_capture_and_stop_acknowledgments() -> Result<(), Refusal> {
        let (mut gate, old) = recording(&[HOST, MEMBER])?;
        let resumed = gate.joined(old, GUEST)?;
        assert_eq!(grant(&mut gate, old, &ROSTER), Err(Refusal::WrongScope));
        gate.confirm_stopped(old)?;
        grant(&mut gate, resumed, &ROSTER)?;
        gate.start_or_resume(resumed, HOST.actor, AUTH)?;
        assert_eq!(gate.authorize_capture(old), Err(Refusal::WrongScope));
        gate.authorize_capture(resumed)?;
        gate.consent(resumed, GUEST.actor, Consent::Withdrawn)?;
        assert_eq!(gate.confirm_stopped(old), Err(Refusal::WrongScope));
        assert_eq!(gate.pending_stop(), Some(resumed));
        assert!(gate.authorize_capture(resumed).is_err());
        gate.confirm_stopped(resumed)
    }

    #[test]
    fn failed_joins_never_leave_capture_running() -> Result<(), Refusal> {
        for invalid in [PUBLIC, MEMBER, user(0, Role::Member)] {
            let (mut gate, job) = recording(&ROSTER)?;
            assert!(gate.joined(job, invalid).is_err());
            assert_eq!(gate.pending_stop(), Some(job));
            assert!(gate.authorize_capture(job).is_err());
        }
        let mut gate = RecordingConsentGate::new(SCOPE, u64::MAX - 1)?;
        let job = gate.request(HOST.actor, AUTH, &ROSTER)?;
        grant(&mut gate, job, &ROSTER)?;
        gate.start_or_resume(job, HOST.actor, AUTH)?;
        assert_eq!(
            gate.joined(job, user(4, Role::Member)),
            Err(Refusal::GenerationExhausted)
        );
        assert_eq!(gate.pending_stop(), Some(job));
        assert!(gate.authorize_capture(job).is_err());
        Ok(())
    }

    #[test]
    fn scope_must_match_on_every_input_even_when_identities_collide() -> Result<(), Refusal> {
        for invalid in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                meeting_id: -1,
                ..SCOPE
            },
            Scope { room: 0, ..SCOPE },
        ] {
            assert!(RecordingConsentGate::new(invalid, 0).is_err());
        }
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
            let mut gate = RecordingConsentGate::new(SCOPE, 0)?;
            let foreign = Actor {
                scope,
                ..HOST.actor
            };
            let authority = Authority { scope, ..AUTH };
            let participant = Participant {
                actor: Actor {
                    scope,
                    ..GUEST.actor
                },
                ..GUEST
            };
            assert_eq!(
                gate.request(foreign, AUTH, &ROSTER),
                Err(Refusal::WrongScope)
            );
            assert_eq!(
                gate.request(HOST.actor, authority, &ROSTER),
                Err(Refusal::WrongScope)
            );
            assert_eq!(
                gate.request(HOST.actor, AUTH, &[HOST, participant]),
                Err(Refusal::WrongScope)
            );
            let job = gate.request(HOST.actor, AUTH, &ROSTER)?;
            let other = Round { scope, ..job };
            assert_eq!(
                gate.consent(job, foreign, Consent::Granted),
                Err(Refusal::WrongScope)
            );
            assert_eq!(grant(&mut gate, other, &ROSTER), Err(Refusal::WrongScope));
            grant(&mut gate, job, &ROSTER)?;
            for (round, actor, facts) in [
                (other, HOST.actor, AUTH),
                (job, foreign, AUTH),
                (job, HOST.actor, authority),
            ] {
                assert_eq!(
                    gate.start_or_resume(round, actor, facts),
                    Err(Refusal::WrongScope)
                );
            }
            gate.start_or_resume(job, HOST.actor, AUTH)?;
            assert_eq!(gate.authorize_capture(other), Err(Refusal::WrongScope));
            assert_eq!(gate.joined(other, GUEST), Err(Refusal::WrongScope));
            assert_eq!(gate.joined(job, participant), Err(Refusal::WrongScope));
            assert_eq!(gate.revoke(scope), Err(Refusal::WrongScope));
            assert_eq!(
                gate.consent(job, foreign, Consent::Withdrawn),
                Err(Refusal::WrongScope)
            );
            gate.authorize_capture(job)?;
            gate.revoke(SCOPE)?;
            assert_eq!(gate.confirm_stopped(other), Err(Refusal::WrongScope));
            assert_eq!(gate.pending_stop(), Some(job));
            gate.confirm_stopped(job)?;
        }
        Ok(())
    }
}
