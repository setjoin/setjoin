//! One recording gate per meeting and parent room. Serialize committed facts
//! with media admission. Use verified identities and the complete active roster.
//! Authenticated guests must vote. A public guest precludes recording.
//! Revoke on departure, role or permission change, meeting end or lost authority.
//!
//! Check pending_stop after every transition, including errors. Stop that
//! generation's Egress job immediately (even for an in-flight start), discard
//! queued media and keep new media out until confirmed. This gate performs no I/O.
#![forbid(unsafe_code)]

pub use super::live_caption_policy::{Participant, MAX_GUESTS, MAX_PARTICIPANTS};
use super::rtc_session_policy::{Consent, Identity, RecordingAccess, Role, RoomId};

/// Recording generations are independent of caption consent rounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub meeting_id: i64,
    pub room: RoomId,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Stopped,
    AwaitingConsent,
    Recording,
    Paused,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    WrongScope,
    Disabled,
    InvalidRoster,
    Forbidden,
    Capacity,
    GenerationExhausted,
    WrongState,
    ConsentRequired,
    StopPending,
}

struct Seat {
    identity: Identity,
    role: Role,
    consented: bool,
}

pub struct RecordQuorumGate {
    scope: Scope,
    state: State,
    seats: Vec<Seat>,
    pending_stop: Option<Scope>,
}

impl RecordQuorumGate {
    /// Restore the last issued generation from authority after draining any
    /// previous job. Use zero only for a room that has never issued a round.
    pub fn new(meeting_id: i64, room: RoomId, last_generation: u64) -> Result<Self, Refusal> {
        if meeting_id <= 0 || room == 0 {
            return Err(Refusal::WrongScope);
        }
        Ok(Self {
            scope: Scope {
                meeting_id,
                room,
                generation: last_generation,
            },
            state: State::Stopped,
            seats: Vec::new(),
            pending_stop: None,
        })
    }

    pub(crate) fn meeting_id(&self) -> i64 {
        self.scope.meeting_id
    }

    pub(crate) fn room(&self) -> RoomId {
        self.scope.room
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Host initiation opens voting. It never casts the host's vote.
    pub fn request(
        &mut self,
        host: Identity,
        access: RecordingAccess,
        roster: &[Participant],
    ) -> Result<Scope, Refusal> {
        if self.state != State::Stopped {
            return Err(Refusal::WrongState);
        }
        self.check_access(access)?;
        if roster.len() > MAX_PARTICIPANTS {
            return Err(Refusal::Capacity);
        }
        if roster.len() < 2 {
            return Err(Refusal::InvalidRoster);
        }
        let mut seats = Vec::new();
        for &participant in roster {
            Self::add_seat(&mut seats, self.scope.room, participant)?;
        }
        Self::require_host(&seats, host)?;
        self.advance()?;
        self.seats = seats;
        self.state = State::AwaitingConsent;
        Ok(self.scope)
    }

    fn require_host(seats: &[Seat], actor: Identity) -> Result<(), Refusal> {
        if seats
            .iter()
            .any(|s| s.identity == actor && s.role == Role::Host)
        {
            Ok(())
        } else {
            Err(Refusal::Forbidden)
        }
    }

    fn add_seat(
        seats: &mut Vec<Seat>,
        room: RoomId,
        participant: Participant,
    ) -> Result<(), Refusal> {
        if participant.room != room {
            return Err(Refusal::WrongScope);
        }
        if seats.len() >= MAX_PARTICIPANTS {
            return Err(Refusal::Capacity);
        }
        let Participant { identity, role, .. } = participant;
        match (identity, role) {
            (Identity::User(1..), Role::Host) if !seats.iter().any(|s| s.role == Role::Host) => {}
            (Identity::User(1..), Role::Member) => {}
            (Identity::User(1..), Role::GuestAccount) => {
                if seats
                    .iter()
                    .filter(|s| s.role == Role::GuestAccount)
                    .count()
                    >= MAX_GUESTS
                {
                    return Err(Refusal::Capacity);
                }
            }
            (Identity::Guest(1..), Role::PublicGuest) => return Err(Refusal::Forbidden),
            _ => return Err(Refusal::InvalidRoster),
        }
        if seats.iter().any(|s| s.identity == identity) {
            return Err(Refusal::InvalidRoster);
        }
        seats.try_reserve(1).map_err(|_| Refusal::Capacity)?;
        seats.push(Seat {
            identity,
            role,
            consented: false,
        });
        Ok(())
    }

    fn advance(&mut self) -> Result<(), Refusal> {
        self.scope.generation = self
            .scope
            .generation
            .checked_add(1)
            .ok_or(Refusal::GenerationExhausted)?;
        Ok(())
    }

    fn check_access(&self, access: RecordingAccess) -> Result<(), Refusal> {
        if self.pending_stop.is_some() {
            return Err(Refusal::StopPending);
        }
        if access.room != self.scope.room {
            return Err(Refusal::WrongScope);
        }
        if !access.live_parent
            || !access.recording_enabled
            || !access.drive_enabled
            || !access.egress_ready
        {
            return Err(Refusal::Disabled);
        }
        Ok(())
    }

    fn check_round(&self, scope: Scope) -> Result<(), Refusal> {
        if scope != self.scope {
            return Err(Refusal::WrongScope);
        }
        if self.state == State::Stopped {
            return Err(Refusal::WrongState);
        }
        Ok(())
    }

    /// Apply each admission before allowing the joiner's media. Even while
    /// voting, a join invalidates every vote. An unrecordable roster or an
    /// exhausted counter closes the round without losing the stop obligation.
    pub fn joined(&mut self, scope: Scope, participant: Participant) -> Result<Scope, Refusal> {
        self.check_round(scope)?;
        if self.state == State::Recording {
            self.pending_stop = Some(scope);
            self.state = State::Paused;
        }
        if let Err(reason) =
            Self::add_seat(&mut self.seats, scope.room, participant).and_then(|()| self.advance())
        {
            self.revoke();
            return Err(reason);
        }
        for seat in &mut self.seats {
            seat.consented = false;
        }
        Ok(self.scope)
    }

    /// A negative decision ends this round, including after capture starts.
    /// A new host request and all new votes are required to record again.
    pub fn consent(
        &mut self,
        scope: Scope,
        actor: Identity,
        decision: Consent,
    ) -> Result<State, Refusal> {
        self.check_round(scope)?;
        let seat = self
            .seats
            .iter_mut()
            .find(|s| s.identity == actor)
            .ok_or(Refusal::Forbidden)?;
        if decision != Consent::Granted {
            self.revoke();
        } else if self.state == State::Recording {
            return Err(Refusal::WrongState);
        } else {
            seat.consented = true;
        }
        Ok(self.state)
    }

    /// Recheck live authority at the committed start or resume. Unanimity
    /// alone never enables capture.
    pub fn start_or_resume(
        &mut self,
        scope: Scope,
        host: Identity,
        access: RecordingAccess,
    ) -> Result<(), Refusal> {
        self.check_round(scope)?;
        if self.state == State::Recording {
            return Err(Refusal::WrongState);
        }
        Self::require_host(&self.seats, host)?;
        self.check_access(access)?;
        if !self.seats.iter().all(|s| s.consented) {
            return Err(Refusal::ConsentRequired);
        }
        self.state = State::Recording;
        Ok(())
    }

    /// Check the bound job's scope at each capture or delivery boundary.
    pub fn authorize_capture(&self, scope: Scope) -> Result<(), Refusal> {
        self.check_round(scope)?;
        if self.state != State::Recording {
            return Err(Refusal::WrongState);
        }
        Ok(())
    }

    /// Unconditional, idempotent drain, including when features are disabled.
    pub fn revoke(&mut self) {
        if self.state == State::Recording {
            self.pending_stop = Some(self.scope);
        }
        self.state = State::Stopped;
        self.seats.clear();
    }

    pub fn pending_stop(&self) -> Option<Scope> {
        self.pending_stop
    }

    /// Only confirmed termination of the exact old job releases the fence.
    pub fn confirm_stopped(&mut self, scope: Scope) -> Result<(), Refusal> {
        if self.pending_stop != Some(scope) {
            return Err(Refusal::WrongScope);
        }
        self.pending_stop = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS: RecordingAccess = RecordingAccess {
        room: 7,
        live_parent: true,
        recording_enabled: true,
        drive_enabled: true,
        egress_ready: true,
    };
    const HOST: Participant = seat(1, Role::Host);
    const MEMBER: Participant = seat(2, Role::Member);
    const GUEST: Participant = seat(3, Role::GuestAccount);
    const PUBLIC: Participant = Participant {
        identity: Identity::Guest(1),
        role: Role::PublicGuest,
        room: ACCESS.room,
    };
    const PAIR: [Participant; 2] = [HOST, MEMBER];

    const fn seat(id: i64, role: Role) -> Participant {
        Participant {
            room: ACCESS.room,
            identity: Identity::User(id),
            role,
        }
    }

    fn grant(
        gate: &mut RecordQuorumGate,
        scope: Scope,
        roster: &[Participant],
    ) -> Result<(), Refusal> {
        for seat in roster {
            gate.consent(scope, seat.identity, Consent::Granted)?;
        }
        Ok(())
    }

    fn recording(last: u64, roster: &[Participant]) -> Result<(RecordQuorumGate, Scope), Refusal> {
        let mut gate = RecordQuorumGate::new(5, ACCESS.room, last)?;
        let scope = gate.request(HOST.identity, ACCESS, roster)?;
        grant(&mut gate, scope, roster)?;
        gate.start_or_resume(scope, HOST.identity, ACCESS)?;
        gate.authorize_capture(scope)?;
        Ok((gate, scope))
    }

    #[test]
    fn only_host_can_request_and_start_after_every_explicit_vote() -> Result<(), Refusal> {
        let mut gate = RecordQuorumGate::new(5, ACCESS.room, 0)?;
        let roster = [HOST, MEMBER, GUEST];
        for actor in [
            MEMBER.identity,
            GUEST.identity,
            PUBLIC.identity,
            Identity::User(9),
        ] {
            assert_eq!(
                gate.request(actor, ACCESS, &roster),
                Err(Refusal::Forbidden)
            );
        }
        let scope = gate.request(HOST.identity, ACCESS, &roster)?;
        assert_eq!(scope.generation, 1);
        assert_eq!(gate.state(), State::AwaitingConsent);
        assert_eq!(
            gate.consent(scope, PUBLIC.identity, Consent::Granted),
            Err(Refusal::Forbidden)
        );
        for voter in [MEMBER, MEMBER, GUEST] {
            grant(&mut gate, scope, &[voter])?;
            assert_eq!(
                gate.start_or_resume(scope, HOST.identity, ACCESS),
                Err(Refusal::ConsentRequired)
            );
        }
        grant(&mut gate, scope, &[HOST])?;
        assert!(gate.authorize_capture(scope).is_err());
        for actor in [MEMBER.identity, GUEST.identity] {
            assert_eq!(
                gate.start_or_resume(scope, actor, ACCESS),
                Err(Refusal::Forbidden)
            );
        }
        gate.start_or_resume(scope, HOST.identity, ACCESS)?;
        assert_eq!(
            gate.start_or_resume(scope, HOST.identity, ACCESS),
            Err(Refusal::WrongState)
        );
        assert_eq!(
            gate.request(HOST.identity, ACCESS, &roster),
            Err(Refusal::WrongState)
        );
        gate.authorize_capture(scope)
    }

    #[test]
    fn rechecks_all_recording_gates_at_request_and_capture_start() -> Result<(), Refusal> {
        for access in [
            RecordingAccess { room: 8, ..ACCESS },
            RecordingAccess {
                live_parent: false,
                ..ACCESS
            },
            RecordingAccess {
                recording_enabled: false,
                ..ACCESS
            },
            RecordingAccess {
                drive_enabled: false,
                ..ACCESS
            },
            RecordingAccess {
                egress_ready: false,
                ..ACCESS
            },
        ] {
            let mut gate = RecordQuorumGate::new(5, ACCESS.room, 0)?;
            assert!(gate.request(HOST.identity, access, &PAIR).is_err());
            let scope = gate.request(HOST.identity, ACCESS, &PAIR)?;
            grant(&mut gate, scope, &PAIR)?;
            assert!(gate.start_or_resume(scope, HOST.identity, access).is_err());
            assert!(gate.authorize_capture(scope).is_err());
        }
        Ok(())
    }

    #[test]
    fn joins_reset_all_votes_and_fence_old_egress_until_confirmed() -> Result<(), Refusal> {
        let (mut gate, first) = recording(40, &PAIR)?;
        let second = gate.joined(first, GUEST)?;
        assert_eq!(second.generation, 42);
        assert_eq!(gate.state(), State::Paused);
        assert_eq!(gate.pending_stop(), Some(first));
        assert_eq!(gate.authorize_capture(first), Err(Refusal::WrongScope));
        assert!(gate.authorize_capture(second).is_err());
        grant(&mut gate, second, &[HOST, MEMBER, GUEST])?;
        assert_eq!(
            gate.start_or_resume(second, HOST.identity, ACCESS),
            Err(Refusal::StopPending)
        );

        let late = seat(4, Role::Member);
        let third = gate.joined(second, late)?;
        assert_eq!(third.generation, 43);
        assert_eq!(gate.confirm_stopped(second), Err(Refusal::WrongScope));
        assert_eq!(gate.pending_stop(), Some(first));
        gate.confirm_stopped(first)?;
        assert!(gate.authorize_capture(third).is_err());
        for voter in [late, HOST, MEMBER] {
            grant(&mut gate, third, &[voter])?;
            assert_eq!(
                gate.start_or_resume(third, HOST.identity, ACCESS),
                Err(Refusal::ConsentRequired)
            );
        }
        grant(&mut gate, third, &[GUEST])?;
        assert_eq!(
            gate.start_or_resume(third, GUEST.identity, ACCESS),
            Err(Refusal::Forbidden)
        );
        assert!(gate.authorize_capture(third).is_err());
        gate.start_or_resume(third, HOST.identity, ACCESS)?;
        gate.authorize_capture(third)?;
        assert_eq!(gate.authorize_capture(first), Err(Refusal::WrongScope));
        gate.revoke();
        gate.revoke();
        assert_eq!(gate.confirm_stopped(first), Err(Refusal::WrongScope));
        assert_eq!(gate.pending_stop(), Some(third));
        Ok(())
    }

    #[test]
    fn join_during_voting_invalidates_even_unanimous_consent() -> Result<(), Refusal> {
        let mut gate = RecordQuorumGate::new(5, ACCESS.room, 0)?;
        let first = gate.request(HOST.identity, ACCESS, &PAIR)?;
        grant(&mut gate, first, &PAIR)?;
        let next = gate.joined(first, GUEST)?;
        assert_eq!(gate.pending_stop(), None);
        assert_eq!(grant(&mut gate, first, &PAIR), Err(Refusal::WrongScope));
        assert_eq!(
            gate.start_or_resume(first, HOST.identity, ACCESS),
            Err(Refusal::WrongScope)
        );
        grant(&mut gate, next, &[GUEST])?;
        for voter in PAIR {
            assert_eq!(
                gate.start_or_resume(next, HOST.identity, ACCESS),
                Err(Refusal::ConsentRequired)
            );
            grant(&mut gate, next, &[voter])?;
        }
        gate.start_or_resume(next, HOST.identity, ACCESS)
    }

    #[test]
    fn withdrawal_while_paused_preserves_the_original_stop() -> Result<(), Refusal> {
        let (mut gate, active) = recording(0, &PAIR)?;
        let paused = gate.joined(active, GUEST)?;
        grant(&mut gate, paused, &[HOST, MEMBER, GUEST])?;
        assert_eq!(
            gate.consent(paused, GUEST.identity, Consent::Withdrawn)?,
            State::Stopped
        );
        assert_eq!(gate.pending_stop(), Some(active));
        gate.confirm_stopped(active)?;
        assert_eq!(
            gate.start_or_resume(paused, HOST.identity, ACCESS),
            Err(Refusal::WrongState)
        );
        Ok(())
    }

    #[test]
    fn negative_vote_by_any_participant_ends_round_and_cannot_be_undone() -> Result<(), Refusal> {
        let roster = [HOST, MEMBER, GUEST];
        for voter in roster {
            for vote in [Consent::Declined, Consent::Withdrawn] {
                let (mut gate, scope) = recording(0, &roster)?;
                assert_eq!(gate.consent(scope, voter.identity, vote)?, State::Stopped);
                assert!(gate.authorize_capture(scope).is_err());
                assert!(gate
                    .consent(scope, voter.identity, Consent::Granted)
                    .is_err());
                assert!(gate.start_or_resume(scope, HOST.identity, ACCESS).is_err());
                assert_eq!(
                    gate.request(HOST.identity, ACCESS, &roster),
                    Err(Refusal::StopPending)
                );
                assert_eq!(gate.pending_stop(), Some(scope));
                gate.confirm_stopped(scope)?;
                let next = gate.request(HOST.identity, ACCESS, &roster)?;
                assert!(next.generation > scope.generation);
                assert_eq!(
                    gate.start_or_resume(next, HOST.identity, ACCESS),
                    Err(Refusal::ConsentRequired)
                );
                assert_eq!(gate.consent(next, voter.identity, vote)?, State::Stopped);
                assert_eq!(gate.pending_stop(), None);
            }
        }
        Ok(())
    }

    #[test]
    fn wrong_scope_and_outsiders_cannot_change_a_live_round() -> Result<(), Refusal> {
        let (mut gate, scope) = recording(2, &PAIR)?;
        for wrong in [
            Scope {
                meeting_id: 6,
                ..scope
            },
            Scope { room: 8, ..scope },
            Scope {
                generation: 2,
                ..scope
            },
            Scope {
                generation: 4,
                ..scope
            },
        ] {
            assert_eq!(gate.authorize_capture(wrong), Err(Refusal::WrongScope));
            assert_eq!(gate.joined(wrong, GUEST), Err(Refusal::WrongScope));
            assert_eq!(
                gate.consent(wrong, HOST.identity, Consent::Withdrawn),
                Err(Refusal::WrongScope)
            );
        }
        assert_eq!(
            gate.consent(scope, GUEST.identity, Consent::Declined),
            Err(Refusal::Forbidden)
        );
        gate.authorize_capture(scope)
    }

    #[test]
    fn invalid_rosters_and_public_guests_fail_closed_even_on_late_join() -> Result<(), Refusal> {
        assert!(RecordQuorumGate::new(0, ACCESS.room, 0).is_err());
        assert!(RecordQuorumGate::new(5, 0, 0).is_err());
        let mut gate = RecordQuorumGate::new(5, ACCESS.room, 0)?;
        for roster in [&[][..], &[HOST], &[MEMBER, GUEST]] {
            assert!(gate.request(HOST.identity, ACCESS, roster).is_err());
        }
        for invalid in [
            PUBLIC,
            MEMBER,
            seat(4, Role::Host),
            seat(0, Role::Member),
            seat(-1, Role::GuestAccount),
            seat(5, Role::PublicGuest),
            Participant {
                role: Role::Member,
                ..PUBLIC
            },
            Participant { room: 8, ..GUEST },
        ] {
            assert!(gate
                .request(HOST.identity, ACCESS, &[HOST, MEMBER, invalid])
                .is_err());
            let (mut live, scope) = recording(0, &PAIR)?;
            assert!(live.joined(scope, invalid).is_err());
            assert_eq!(live.state(), State::Stopped);
            assert_eq!(live.pending_stop(), Some(scope));
            assert!(live.authorize_capture(scope).is_err());
        }
        Ok(())
    }

    #[test]
    fn roster_and_guest_limits_apply_at_request_and_on_join() -> Result<(), Refusal> {
        for (role, count) in [
            (Role::Member, MAX_PARTICIPANTS - 1),
            (Role::GuestAccount, MAX_GUESTS),
        ] {
            let mut roster = vec![HOST];
            roster.extend((2_i64..).take(count).map(|id| seat(id, role)));
            let (mut gate, scope) = recording(0, &roster)?;
            let extra = seat(i64::MAX, role);
            assert_eq!(gate.joined(scope, extra), Err(Refusal::Capacity));
            assert_eq!(gate.pending_stop(), Some(scope));
            gate.confirm_stopped(scope)?;
            roster.push(extra);
            assert_eq!(
                gate.request(HOST.identity, ACCESS, &roster),
                Err(Refusal::Capacity)
            );
        }
        Ok(())
    }

    #[test]
    fn exhausted_generation_stops_capture_and_never_wraps() -> Result<(), Refusal> {
        let (mut gate, last) = recording(u64::MAX - 1, &PAIR)?;
        assert_eq!(last.generation, u64::MAX);
        assert_eq!(gate.joined(last, GUEST), Err(Refusal::GenerationExhausted));
        assert!(gate.authorize_capture(last).is_err());
        assert_eq!(gate.pending_stop(), Some(last));
        gate.confirm_stopped(last)?;
        assert_eq!(
            gate.request(HOST.identity, ACCESS, &PAIR),
            Err(Refusal::GenerationExhausted)
        );
        assert_eq!(gate.state(), State::Stopped);
        Ok(())
    }
}
