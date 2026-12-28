//! Stage B consent fence for one verified Meet session, purpose and generation.
//! Supply the complete eligible roster and ordered consent events from meeting
//! authority. Never infer consent or identity from a track or an ASR result.
//! Serialize changes with capture and delivery. Cancel the session on roster,
//! owner or policy changes, or loss of authority. Discard queued work on stop.
//! Restart only with a fresh generation and fresh grants.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;
use tokio_util::sync::CancellationToken;

// Same roster bound as Meet's recording and live caption policies.
const MAX_PARTICIPANTS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Recording,
    Transcription,
}

/// Keep this original binding with each job, including queued results.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub room_id: u128,
    pub owner_id: i64,
    pub generation: u64,
    pub purpose: Purpose,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Consent {
    Granted,
    Missing,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongScope,
    InvalidRoster,
    UnknownParticipant,
    ConsentRequired,
    Stopped,
}

pub struct ConsentGate {
    scope: Scope,
    participants: BTreeSet<i64>,
    pending: BTreeSet<i64>,
    stop: CancellationToken,
}

impl fmt::Debug for ConsentGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsentGate([redacted])")
    }
}

impl ConsentGate {
    /// Bind to the live session's cancellation token before starting any work.
    /// The owner must be present and must grant consent like everyone else.
    pub fn new(scope: Scope, roster: &[i64], session: &CancellationToken) -> Result<Self, Denial> {
        if scope.tenant_id <= 0
            || scope.meeting_id <= 0
            || scope.room_id == 0
            || scope.owner_id <= 0
            || scope.generation == 0
        {
            return Err(Denial::WrongScope);
        }
        let minimum = match scope.purpose {
            Purpose::Recording => 2,
            Purpose::Transcription => 1,
        };
        if !(minimum..=MAX_PARTICIPANTS).contains(&roster.len()) {
            return Err(Denial::InvalidRoster);
        }
        let mut participants = BTreeSet::new();
        for &id in roster {
            if id <= 0 || !participants.insert(id) {
                return Err(Denial::InvalidRoster);
            }
        }
        if !participants.contains(&scope.owner_id) {
            return Err(Denial::InvalidRoster);
        }
        let stop = session.child_token();
        if stop.is_cancelled() {
            return Err(Denial::Stopped);
        }
        Ok(Self {
            scope,
            pending: participants.clone(),
            participants,
            stop,
        })
    }

    fn check_scope(&self, scope: Scope) -> Result<(), Denial> {
        if self.scope != scope {
            return Err(Denial::WrongScope);
        }
        Ok(())
    }

    fn check_participant(&self, scope: Scope, participant_id: i64) -> Result<(), Denial> {
        self.check_scope(scope)?;
        if self.stop.is_cancelled() {
            return Err(Denial::Stopped);
        }
        if !self.participants.contains(&participant_id) {
            return Err(Denial::UnknownParticipant);
        }
        Ok(())
    }

    /// Unreported votes block admission. An explicit loss of consent or
    /// withdrawal stops the whole round, including work already in flight.
    pub fn set_consent(
        &mut self,
        scope: Scope,
        participant_id: i64,
        consent: Consent,
    ) -> Result<(), Denial> {
        self.check_participant(scope, participant_id)?;
        match consent {
            Consent::Granted => {
                self.pending.remove(&participant_id);
            }
            Consent::Missing | Consent::Revoked => self.stop.cancel(),
        }
        Ok(())
    }

    /// Check immediately before each capture, ASR submission and publication.
    /// Use the verified speaker and the job's original scope on every retry.
    pub fn authorize(&self, scope: Scope, speaker_id: i64) -> Result<(), Denial> {
        self.check_participant(scope, speaker_id)?;
        if !self.pending.is_empty() {
            return Err(Denial::ConsentRequired);
        }
        Ok(())
    }

    /// A worker can stop itself without cancelling siblings. Session cancellation
    /// propagates to every worker without waiting for another authorization check.
    pub fn worker_token(&self, scope: Scope, speaker_id: i64) -> Result<CancellationToken, Denial> {
        self.authorize(scope, speaker_id)?;
        Ok(self.stop.child_token())
    }

    /// Idempotent even if the parent session has already stopped.
    pub fn revoke_session(&self, scope: Scope) -> Result<(), Denial> {
        self.check_scope(scope)?;
        self.stop.cancel();
        Ok(())
    }
}

impl Drop for ConsentGate {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 11,
        meeting_id: 22,
        room_id: 33,
        owner_id: 44,
        generation: 55,
        purpose: Purpose::Transcription,
    };
    const ROSTER: [i64; 3] = [SCOPE.owner_id, 66, 77];

    fn live(session: &CancellationToken) -> Result<ConsentGate, Denial> {
        let mut gate = ConsentGate::new(SCOPE, &ROSTER, session)?;
        for id in ROSTER {
            gate.set_consent(SCOPE, id, Consent::Granted)?;
        }
        gate.authorize(SCOPE, SCOPE.owner_id)?;
        Ok(gate)
    }

    #[test]
    fn every_subset_except_unanimity_blocks_every_speaker() -> Result<(), Denial> {
        let session = CancellationToken::new();
        for purpose in [Purpose::Recording, Purpose::Transcription] {
            let scope = Scope { purpose, ..SCOPE };
            for votes in 0..8 {
                let mut gate = ConsentGate::new(scope, &ROSTER, &session)?;
                for (bit, id) in [1, 2, 4].into_iter().zip(ROSTER) {
                    if votes & bit != 0 {
                        gate.set_consent(scope, id, Consent::Granted)?;
                        gate.set_consent(scope, id, Consent::Granted)?;
                    }
                }
                for id in ROSTER {
                    if votes == 7 {
                        gate.authorize(scope, id)?;
                        assert!(!gate.worker_token(scope, id)?.is_cancelled());
                    } else {
                        assert_eq!(gate.authorize(scope, id), Err(Denial::ConsentRequired));
                        assert_eq!(
                            gate.worker_token(scope, id).err(),
                            Some(Denial::ConsentRequired)
                        );
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn nonpositive_identifiers_are_rejected_before_admission() {
        let session = CancellationToken::new();
        for invalid in [i64::MIN, -1, 0] {
            for scope in [
                Scope {
                    tenant_id: invalid,
                    ..SCOPE
                },
                Scope {
                    meeting_id: invalid,
                    ..SCOPE
                },
                Scope {
                    owner_id: invalid,
                    ..SCOPE
                },
                Scope {
                    room_id: 0,
                    ..SCOPE
                },
                Scope {
                    generation: 0,
                    ..SCOPE
                },
            ] {
                assert_eq!(
                    ConsentGate::new(scope, &ROSTER, &session).err(),
                    Some(Denial::WrongScope)
                );
            }
            assert_eq!(
                ConsentGate::new(SCOPE, &[SCOPE.owner_id, invalid], &session).err(),
                Some(Denial::InvalidRoster)
            );
        }
    }

    #[test]
    fn roster_must_be_unique_bounded_and_include_the_owner() -> Result<(), Denial> {
        let session = CancellationToken::new();
        for roster in [&[][..], &[66, 77], &[44, 44], &[44, 66, 66]] {
            assert_eq!(
                ConsentGate::new(SCOPE, roster, &session).err(),
                Some(Denial::InvalidRoster)
            );
        }
        let recording = Scope {
            purpose: Purpose::Recording,
            ..SCOPE
        };
        assert_eq!(
            ConsentGate::new(recording, &[44], &session).err(),
            Some(Denial::InvalidRoster)
        );
        let mut solo = ConsentGate::new(SCOPE, &[44], &session)?;
        solo.set_consent(SCOPE, 44, Consent::Granted)?;
        solo.authorize(SCOPE, 44)?;

        let mut roster: Vec<_> = (1..=MAX_PARTICIPANTS as i64).collect();
        let mut gate = ConsentGate::new(recording, &roster, &session)?;
        for &id in &roster {
            gate.set_consent(recording, id, Consent::Granted)?;
        }
        gate.authorize(recording, 1)?;
        roster.push(i64::MAX);
        assert_eq!(
            ConsentGate::new(recording, &roster, &session).err(),
            Some(Denial::InvalidRoster)
        );
        Ok(())
    }

    #[test]
    fn positive_extremes_are_preserved_without_narrowing() -> Result<(), Denial> {
        for scope in [
            Scope {
                tenant_id: 1,
                meeting_id: 1,
                room_id: 1,
                owner_id: 1,
                generation: 1,
                ..SCOPE
            },
            Scope {
                tenant_id: i64::MAX,
                meeting_id: i64::MAX,
                room_id: u128::MAX,
                owner_id: i64::MAX,
                generation: u64::MAX,
                ..SCOPE
            },
        ] {
            let mut gate = ConsentGate::new(scope, &[scope.owner_id], &CancellationToken::new())?;
            gate.set_consent(scope, scope.owner_id, Consent::Granted)?;
            gate.authorize(scope, scope.owner_id)?;
        }
        Ok(())
    }

    #[test]
    fn other_scopes_cannot_vote_process_or_stop_this_round() -> Result<(), Denial> {
        let session = CancellationToken::new();
        let mut gate = ConsentGate::new(SCOPE, &ROSTER, &session)?;
        let others = [
            Scope {
                tenant_id: 12,
                ..SCOPE
            },
            Scope {
                meeting_id: 23,
                ..SCOPE
            },
            Scope {
                room_id: 34,
                ..SCOPE
            },
            Scope {
                owner_id: 66,
                ..SCOPE
            },
            Scope {
                generation: 54,
                ..SCOPE
            },
            Scope {
                generation: 56,
                ..SCOPE
            },
            Scope {
                purpose: Purpose::Recording,
                ..SCOPE
            },
        ];
        for id in [44, 66] {
            gate.set_consent(SCOPE, id, Consent::Granted)?;
        }
        for scope in others {
            assert_eq!(
                gate.set_consent(scope, 77, Consent::Granted),
                Err(Denial::WrongScope)
            );
            assert_eq!(gate.authorize(SCOPE, 44), Err(Denial::ConsentRequired));
        }
        gate.set_consent(SCOPE, 77, Consent::Granted)?;
        let worker = gate.worker_token(SCOPE, 44)?;
        for scope in others {
            assert_eq!(gate.authorize(scope, 44), Err(Denial::WrongScope));
            assert_eq!(gate.worker_token(scope, 44).err(), Some(Denial::WrongScope));
            assert_eq!(
                gate.set_consent(scope, 77, Consent::Revoked),
                Err(Denial::WrongScope)
            );
            assert_eq!(gate.revoke_session(scope), Err(Denial::WrongScope));
            assert!(!worker.is_cancelled());
            gate.authorize(SCOPE, 44)?;
        }
        Ok(())
    }

    #[test]
    fn unverified_speakers_cannot_join_by_voting() -> Result<(), Denial> {
        let mut gate = live(&CancellationToken::new())?;
        for id in [i64::MIN, -1, 0, 88] {
            assert_eq!(
                gate.set_consent(SCOPE, id, Consent::Granted),
                Err(Denial::UnknownParticipant)
            );
            assert_eq!(gate.authorize(SCOPE, id), Err(Denial::UnknownParticipant));
            assert_eq!(
                gate.worker_token(SCOPE, id).err(),
                Some(Denial::UnknownParticipant)
            );
        }
        Ok(())
    }

    #[test]
    fn consent_loss_is_terminal_before_and_after_start() -> Result<(), Denial> {
        let session = CancellationToken::new();
        for loss in [Consent::Missing, Consent::Revoked] {
            for id in ROSTER {
                let mut waiting = ConsentGate::new(SCOPE, &ROSTER, &session)?;
                waiting.set_consent(SCOPE, id, loss)?;
                assert_eq!(
                    waiting.set_consent(SCOPE, id, Consent::Granted),
                    Err(Denial::Stopped)
                );

                let mut gate = live(&session)?;
                let owner = gate.worker_token(SCOPE, 44)?;
                let peer = gate.worker_token(SCOPE, 66)?;
                gate.set_consent(SCOPE, id, loss)?;
                assert!(owner.is_cancelled());
                assert!(peer.is_cancelled());
                assert!(!session.is_cancelled());
                assert_eq!(
                    gate.set_consent(SCOPE, id, Consent::Granted),
                    Err(Denial::Stopped)
                );
                assert_eq!(gate.authorize(SCOPE, 44), Err(Denial::Stopped));
                assert_eq!(gate.worker_token(SCOPE, 77).err(), Some(Denial::Stopped));
            }
        }
        Ok(())
    }

    #[test]
    fn session_stop_reaches_in_flight_work_without_another_check() -> Result<(), Denial> {
        for parent_stop in [false, true] {
            let session = CancellationToken::new();
            let mut gate = live(&session)?;
            let first = gate.worker_token(SCOPE, 44)?;
            let second = gate.worker_token(SCOPE, 66)?;
            first.cancel();
            assert!(!second.is_cancelled());
            let retry = gate.worker_token(SCOPE, 44)?;
            if parent_stop {
                session.cancel();
            } else {
                gate.revoke_session(SCOPE)?;
            }
            assert!(second.is_cancelled());
            assert!(retry.is_cancelled());
            assert_eq!(gate.authorize(SCOPE, 44), Err(Denial::Stopped));
            assert_eq!(
                gate.set_consent(SCOPE, 66, Consent::Granted),
                Err(Denial::Stopped)
            );
            gate.revoke_session(SCOPE)?;
            assert_eq!(session.is_cancelled(), parent_stop);
        }
        Ok(())
    }

    #[test]
    fn fresh_generation_requires_new_votes_and_rejects_queued_results() -> Result<(), Denial> {
        let session = CancellationToken::new();
        let previous = live(&session)?;
        let worker = previous.worker_token(SCOPE, 66)?;
        previous.revoke_session(SCOPE)?;

        let next = Scope {
            generation: SCOPE.generation + 1,
            ..SCOPE
        };
        let mut gate = ConsentGate::new(next, &ROSTER, &session)?;
        assert_eq!(gate.authorize(next, 66), Err(Denial::ConsentRequired));
        for id in ROSTER {
            gate.set_consent(next, id, Consent::Granted)?;
        }
        gate.authorize(next, 66)?;
        assert_eq!(gate.authorize(SCOPE, 66), Err(Denial::WrongScope));
        assert_eq!(previous.authorize(SCOPE, 66), Err(Denial::Stopped));
        assert!(worker.is_cancelled());
        Ok(())
    }

    #[test]
    fn lost_gate_and_previously_revoked_session_cannot_leave_live_work() -> Result<(), Denial> {
        let session = CancellationToken::new();
        let gate = live(&session)?;
        let worker = gate.worker_token(SCOPE, 77)?;
        drop(gate);
        assert!(worker.is_cancelled());
        session.cancel();
        assert_eq!(
            ConsentGate::new(SCOPE, &ROSTER, &session).err(),
            Some(Denial::Stopped)
        );
        Ok(())
    }

    #[test]
    fn debug_is_constant_even_for_live_and_revoked_sessions() -> Result<(), Denial> {
        let gate = live(&CancellationToken::new())?;
        assert_eq!(format!("{SCOPE:?}"), "Scope([redacted])");
        assert_eq!(format!("{SCOPE:#?}"), "Scope([redacted])");
        assert_eq!(format!("{gate:?}"), "ConsentGate([redacted])");
        gate.revoke_session(SCOPE)?;
        assert_eq!(format!("{gate:#?}"), "ConsentGate([redacted])");
        Ok(())
    }
}
