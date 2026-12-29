//! Bounded projection of committed Meet decisions (DES-011). Feed verified reducer
//! facts in commit order, never request fields, JWT contents or SFU webhooks.
//! Keep one policy across parent and breakout rooms. Session handles and consent
//! rounds are local to its lifetime. Rebuild from authority before serving again.
//!
//! The caller must dispatch stop and eviction actions immediately, retaining failed
//! work for reconciliation. Token expiry cannot disconnect a LiveKit participant.
//! This module performs no I/O and neither mints grants nor enables features.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_ROOMS: usize = 256;
const MAX_SEATS: usize = 256;
const MAX_REVOCATIONS: usize = 4096;
const LOBBY_WINDOW_SECS: u64 = 15 * 60;
const MAX_PAGES: u16 = 500;

/// The assigned LiveKit room UUID, including the child UUID for a breakout.
pub type RoomId = u128;

/// Authenticated guest accounts also use User. Guest is the public lobby request.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Identity {
    User(i64),
    Guest(i64),
}

impl Identity {
    fn valid(self) -> bool {
        match self {
            Self::User(id) | Self::Guest(id) => id > 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Host,
    Member,
    GuestAccount,
    PublicGuest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lobby {
    Direct,
    Pending,
    Denied,
    Expired,
    /// From the secret-bound poll. The first mint is immutable across reconnects.
    Admitted {
        room: RoomId,
        identity: Identity,
        first_mint_secs: u64,
    },
}

/// Fresh meeting_join or lobby result. A positive grant requires enabled Meet,
/// live entitlement, guest lifecycle/scope checks and the identity mint fence.
/// The public guest switches are independent of authenticated member knocks.
#[derive(Clone, Copy, Debug)]
pub struct Admission {
    pub room: RoomId,
    pub identity: Identity,
    pub role: Role,
    pub granted: bool,
    pub ended: bool,
    pub banned: bool,
    pub locked: bool,
    pub existing_participant: bool,
    pub guest_access: bool,
    pub guest_allowed: bool,
    pub lobby: Lobby,
    pub recording_active: bool,
}

impl Admission {
    fn check(self, now_secs: u64) -> Result<(), Refusal> {
        if self.room == 0 || !self.identity.valid() {
            return Err(Refusal::Invalid);
        }
        if !self.granted || self.ended || self.banned {
            return Err(Refusal::Denied);
        }
        if self.recording_active {
            return Err(Refusal::RecordingInProgress);
        }
        match (self.identity, self.role) {
            (Identity::Guest(_), Role::PublicGuest) if self.guest_access && self.guest_allowed => {}
            (Identity::User(_), Role::Host | Role::Member | Role::GuestAccount) => {}
            _ => return Err(Refusal::Denied),
        }
        let admitted = match self.lobby {
            Lobby::Direct => {
                self.role != Role::PublicGuest && (!self.locked || self.existing_participant)
            }
            Lobby::Admitted {
                room,
                identity,
                first_mint_secs,
            } => {
                room == self.room
                    && identity == self.identity
                    && first_mint_secs > 0
                    && now_secs
                        .checked_sub(first_mint_secs)
                        .is_some_and(|age| age < LOBBY_WINDOW_SECS)
            }
            Lobby::Pending | Lobby::Denied | Lobby::Expired => false,
        };
        admitted.then_some(()).ok_or(Refusal::LobbyClosed)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Invalid,
    Denied,
    LobbyClosed,
    Revoked,
    Capacity,
    AlreadyAdmitted,
    Inactive,
    RecordingInProgress,
    ConsentRequired,
    StaleRound,
}

/// Opaque handle for one admission. A fresh join never inherits activity or consent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Session {
    room: RoomId,
    identity: Identity,
    serial: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Round(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Consent {
    Granted,
    Declined,
    Withdrawn,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Recording {
    #[default]
    Off,
    AwaitingConsent(Round),
    Active(Round),
    /// Capture permission has ended. Fence admission until stop is confirmed.
    Stopping(Round),
}

/// Resolve the round to its bound Egress job even if the start is still in flight.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    StopEgress { room: RoomId, round: Round },
    RemoveParticipant { room: RoomId, identity: Identity },
}

/// Current positive checks for the parent room's recording start.
#[derive(Clone, Copy, Debug, Default)]
pub struct RecordingAccess {
    pub room: RoomId,
    pub live_parent: bool,
    pub recording_enabled: bool,
    pub drive_enabled: bool,
    pub egress_ready: bool,
}

/// Current, version-pinned authorization for one viewer and one checkpoint.
#[derive(Clone, Copy, Debug, Default)]
pub struct OfficeDeck {
    pub room: RoomId,
    pub presentation_enabled: bool,
    pub drive_enabled: bool,
    /// Only populate after verifying this session's preview right for the version.
    pub preview_for: Option<Session>,
    pub manifest_ready: bool,
    pub version_id: i64,
    pub page_count: u16,
    pub page_index: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresentationMode {
    /// Synchronize the rendered page and annotation references only. No screen
    /// video or original file bytes, including on a degraded or missing preview.
    PageAndAnnotationSync { version_id: i64, page_index: u16 },
}

struct Seat {
    session: Session,
    role: Role,
    active: bool,
    consent: Option<Round>,
}

#[derive(Default)]
struct Room {
    seats: BTreeMap<Identity, Seat>,
    recording: Recording,
}

impl Room {
    fn active(&self, session: Session) -> Result<&Seat, Refusal> {
        self.seats
            .get(&session.identity)
            .filter(|seat| seat.session == session && seat.active)
            .ok_or(Refusal::Inactive)
    }

    fn require_host(&self, session: Session) -> Result<(), Refusal> {
        if self.active(session)?.role != Role::Host {
            return Err(Refusal::Denied);
        }
        Ok(())
    }

    fn stop(&mut self, room: RoomId) -> Option<Action> {
        match self.recording {
            Recording::Active(round) | Recording::Stopping(round) => {
                self.recording = Recording::Stopping(round);
                Some(Action::StopEgress { room, round })
            }
            Recording::AwaitingConsent(_) | Recording::Off => {
                self.recording = Recording::Off;
                None
            }
        }
    }

    fn retained(&self) -> bool {
        !self.seats.is_empty() || self.recording != Recording::Off
    }
}

pub struct RtcSessionPolicy {
    rooms: BTreeMap<RoomId, Room>,
    revoked: BTreeSet<Identity>,
    admission_closed: bool,
    serial: &'static AtomicU64,
}

impl Default for RtcSessionPolicy {
    fn default() -> Self {
        // Delayed departures and stop confirmations can outlive a policy rebuild.
        static LAST_SERIAL: AtomicU64 = AtomicU64::new(0);
        Self {
            rooms: BTreeMap::new(),
            revoked: BTreeSet::new(),
            admission_closed: false,
            serial: &LAST_SERIAL,
        }
    }
}

impl RtcSessionPolicy {
    fn next_serial(&self) -> Result<u64, Refusal> {
        self.serial
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map(|previous| previous + 1)
            .map_err(|_| Refusal::Capacity)
    }

    fn room(&self, session: Session) -> Result<&Room, Refusal> {
        self.rooms.get(&session.room).ok_or(Refusal::Inactive)
    }

    fn room_mut(&mut self, session: Session) -> Result<&mut Room, Refusal> {
        self.rooms.get_mut(&session.room).ok_or(Refusal::Inactive)
    }

    /// Reserve a seat before media starts. Freeze the roster throughout a
    /// recording round so even a late or reconnecting user cannot bypass consent.
    pub fn admit(&mut self, grant: Admission, now_secs: u64) -> Result<Session, Refusal> {
        if self.admission_closed || self.revoked.contains(&grant.identity) {
            return Err(Refusal::Revoked);
        }
        grant.check(now_secs)?;
        if let Some(room) = self.rooms.get(&grant.room) {
            if room.recording != Recording::Off {
                return Err(Refusal::RecordingInProgress);
            }
            if room.seats.contains_key(&grant.identity) {
                return Err(Refusal::AlreadyAdmitted);
            }
            if room.seats.len() >= MAX_SEATS {
                return Err(Refusal::Capacity);
            }
            if grant.role == Role::Host && room.seats.values().any(|s| s.role == Role::Host) {
                return Err(Refusal::Denied);
            }
        } else if self.rooms.len() >= MAX_ROOMS {
            return Err(Refusal::Capacity);
        }

        let session = Session {
            room: grant.room,
            identity: grant.identity,
            serial: self.next_serial()?,
        };
        self.rooms.entry(grant.room).or_default().seats.insert(
            grant.identity,
            Seat {
                session,
                role: grant.role,
                active: false,
                consent: None,
            },
        );
        Ok(session)
    }

    /// Confirm current participation from authority. Admission alone is not presence.
    pub fn activate(&mut self, session: Session) -> Result<(), Refusal> {
        let seat = self
            .room_mut(session)?
            .seats
            .get_mut(&session.identity)
            .filter(|seat| seat.session == session)
            .ok_or(Refusal::Inactive)?;
        seat.active = true;
        Ok(())
    }

    /// R5 low-bandwidth mode. Recheck the viewer and Drive preview on every
    /// checkpoint. Denial must never trigger an automatic video fallback.
    pub fn presentation(
        &self,
        viewer: Session,
        deck: OfficeDeck,
    ) -> Result<PresentationMode, Refusal> {
        self.room(viewer)?.active(viewer)?;
        if deck.room != viewer.room
            || !deck.presentation_enabled
            || !deck.drive_enabled
            || deck.preview_for != Some(viewer)
            || !deck.manifest_ready
        {
            return Err(Refusal::Denied);
        }
        if deck.version_id <= 0 || deck.page_count > MAX_PAGES || deck.page_index >= deck.page_count
        {
            return Err(Refusal::Invalid);
        }
        Ok(PresentationMode::PageAndAnnotationSync {
            version_id: deck.version_id,
            page_index: deck.page_index,
        })
    }

    pub fn recording(&self, room: RoomId) -> Option<Recording> {
        self.rooms.get(&room).map(|r| r.recording)
    }

    /// Requesting a round does not imply even the host's consent. Public guests
    /// exclude recording from admission onward, including before activation.
    pub fn request_recording(&mut self, host: Session) -> Result<Round, Refusal> {
        let room = self.room(host)?;
        room.require_host(host)?;
        if room.recording != Recording::Off {
            return Err(Refusal::RecordingInProgress);
        }
        if room.seats.len() < 2
            || room
                .seats
                .values()
                .any(|s| !s.active || s.role == Role::PublicGuest)
        {
            return Err(Refusal::Denied);
        }
        let round = Round(self.next_serial()?);
        self.room_mut(host)?.recording = Recording::AwaitingConsent(round);
        Ok(round)
    }

    pub fn consent(
        &mut self,
        session: Session,
        round: Round,
        decision: Consent,
    ) -> Result<Option<Action>, Refusal> {
        let room = self.room_mut(session)?;
        room.active(session)?;
        match room.recording {
            Recording::AwaitingConsent(current) if current == round => {}
            Recording::Active(current) if current == round && decision != Consent::Granted => {}
            _ => return Err(Refusal::StaleRound),
        }
        if decision != Consent::Granted {
            return Ok(room.stop(session.room));
        }
        let seat = room
            .seats
            .get_mut(&session.identity)
            .ok_or(Refusal::Inactive)?;
        seat.consent = Some(round);
        Ok(None)
    }

    /// Apply the committed start only after a final unanimous consent check.
    pub fn start_recording(
        &mut self,
        host: Session,
        round: Round,
        access: RecordingAccess,
    ) -> Result<(), Refusal> {
        let room = self.room_mut(host)?;
        room.require_host(host)?;
        if room.recording != Recording::AwaitingConsent(round) {
            return Err(Refusal::StaleRound);
        }
        if access.room != host.room
            || !access.live_parent
            || !access.recording_enabled
            || !access.drive_enabled
            || !access.egress_ready
        {
            return Err(Refusal::Denied);
        }
        if !room
            .seats
            .values()
            .all(|s| s.active && s.consent == Some(round))
        {
            return Err(Refusal::ConsentRequired);
        }
        room.recording = Recording::Active(round);
        Ok(())
    }

    /// Drain even if optional features are now disabled.
    pub fn stop_recording(
        &mut self,
        host: Session,
        round: Round,
    ) -> Result<Option<Action>, Refusal> {
        let room = self.room_mut(host)?;
        room.require_host(host)?;
        match room.recording {
            Recording::AwaitingConsent(r) | Recording::Active(r) | Recording::Stopping(r)
                if r == round =>
            {
                Ok(room.stop(host.room))
            }
            _ => Err(Refusal::StaleRound),
        }
    }

    pub fn confirm_stopped(&mut self, id: RoomId, round: Round) -> Result<(), Refusal> {
        let room = self.rooms.get_mut(&id).ok_or(Refusal::StaleRound)?;
        if room.recording != Recording::Stopping(round) {
            return Err(Refusal::StaleRound);
        }
        room.recording = Recording::Off;
        if !room.retained() {
            self.rooms.remove(&id);
        }
        Ok(())
    }

    /// Apply a confirmed departure or loss of role. A stale disconnect cannot
    /// affect a new admission of the same identity.
    pub fn leave(&mut self, session: Session) -> Result<Option<Action>, Refusal> {
        let room = self.room_mut(session)?;
        if !room
            .seats
            .get(&session.identity)
            .is_some_and(|s| s.session == session)
        {
            return Err(Refusal::Inactive);
        }
        room.seats.remove(&session.identity);
        let stop = room.stop(session.room);
        if !room.retained() {
            self.rooms.remove(&session.room);
        }
        Ok(stop)
    }

    /// Fence first, then remove every matching seat across all rooms, including
    /// admitted seats still connecting. At capacity close new admissions without
    /// disconnecting unrelated participants or forgetting earlier revocations.
    pub fn revoke_global(&mut self, identity: Identity) -> Result<Vec<Action>, Refusal> {
        if !identity.valid() {
            return Err(Refusal::Invalid);
        }
        if self.revoked.contains(&identity) {
            return Ok(Vec::new());
        }
        if self.revoked.len() >= MAX_REVOCATIONS {
            self.admission_closed = true;
        } else {
            self.revoked.insert(identity);
        }
        let mut actions = Vec::new();
        self.rooms.retain(|&id, room| {
            if room.seats.remove(&identity).is_some() {
                actions.extend(room.stop(id));
                actions.push(Action::RemoveParticipant { room: id, identity });
            }
            room.retained()
        });
        Ok(actions)
    }

    /// Terminal global drain across all identities and rooms.
    #[must_use]
    pub fn shutdown(&mut self) -> Vec<Action> {
        self.admission_closed = true;
        let mut actions = Vec::new();
        self.rooms.retain(|&id, room| {
            actions.extend(room.stop(id));
            for &identity in room.seats.keys() {
                actions.push(Action::RemoveParticipant { room: id, identity });
            }
            room.seats.clear();
            room.retained()
        });
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS: RecordingAccess = RecordingAccess {
        room: 1,
        live_parent: true,
        recording_enabled: true,
        drive_enabled: true,
        egress_ready: true,
    };
    const DECK: OfficeDeck = OfficeDeck {
        room: 1,
        presentation_enabled: true,
        drive_enabled: true,
        preview_for: None,
        manifest_ready: true,
        version_id: 42,
        page_count: 500,
        page_index: 499,
    };

    fn deck_for(viewer: Session) -> OfficeDeck {
        OfficeDeck {
            preview_for: Some(viewer),
            ..DECK
        }
    }

    fn member(id: i64) -> Admission {
        Admission {
            room: 1,
            identity: Identity::User(id),
            role: Role::Member,
            granted: true,
            ended: false,
            banned: false,
            locked: false,
            existing_participant: false,
            guest_access: false,
            guest_allowed: false,
            lobby: Lobby::Direct,
            recording_active: false,
        }
    }

    fn approved(identity: Identity) -> Lobby {
        Lobby::Admitted {
            room: 1,
            identity,
            first_mint_secs: 100,
        }
    }

    fn guest() -> Admission {
        let identity = Identity::Guest(2);
        Admission {
            identity,
            role: Role::PublicGuest,
            guest_access: true,
            guest_allowed: true,
            lobby: approved(identity),
            ..member(2)
        }
    }

    fn join(policy: &mut RtcSessionPolicy, grant: Admission) -> Result<Session, Refusal> {
        let session = policy.admit(grant, 100)?;
        policy.activate(session)?;
        Ok(session)
    }

    fn pair(policy: &mut RtcSessionPolicy) -> Result<(Session, Session), Refusal> {
        let host = join(
            policy,
            Admission {
                role: Role::Host,
                ..member(1)
            },
        )?;
        let peer = join(policy, member(2))?;
        Ok((host, peer))
    }

    fn record(
        policy: &mut RtcSessionPolicy,
        host: Session,
        peer: Session,
    ) -> Result<Round, Refusal> {
        let round = policy.request_recording(host)?;
        assert_eq!(policy.consent(host, round, Consent::Granted)?, None);
        assert_eq!(policy.consent(peer, round, Consent::Granted)?, None);
        policy.start_recording(host, round, ACCESS)?;
        Ok(round)
    }

    #[test]
    fn guest_poll_requires_both_switches_and_exact_unexpired_approval() -> Result<(), Refusal> {
        let mut policy = RtcSessionPolicy::default();
        let g = guest();
        for lobby in [
            Lobby::Direct,
            Lobby::Pending,
            Lobby::Denied,
            Lobby::Expired,
            approved(Identity::Guest(3)),
            approved(Identity::User(2)),
        ] {
            assert_eq!(
                policy.admit(Admission { lobby, ..g }, 100),
                Err(Refusal::LobbyClosed)
            );
        }
        for grant in [
            Admission {
                guest_access: false,
                ..g
            },
            Admission {
                guest_allowed: false,
                ..g
            },
            Admission {
                role: Role::Host,
                ..g
            },
            Admission { room: 2, ..g },
            Admission { banned: true, ..g },
            Admission { ended: true, ..g },
            Admission {
                granted: false,
                ..g
            },
            Admission {
                recording_active: true,
                ..g
            },
        ] {
            assert!(policy.admit(grant, 100).is_err());
        }
        assert_eq!(policy.admit(g, 99), Err(Refusal::LobbyClosed));
        let session = policy.admit(g, 999)?;
        assert_eq!(policy.leave(session)?, None);
        assert_eq!(policy.admit(g, 1000), Err(Refusal::LobbyClosed));
        assert_eq!(policy.admit(g, u64::MAX), Err(Refusal::LobbyClosed));
        Ok(())
    }

    #[test]
    fn member_knock_and_reconnect_fence_old_handles() -> Result<(), Refusal> {
        let mut policy = RtcSessionPolicy::default();
        let locked = Admission {
            locked: true,
            ..member(2)
        };
        assert_eq!(policy.admit(locked, 100), Err(Refusal::LobbyClosed));
        let first = join(
            &mut policy,
            Admission {
                lobby: approved(locked.identity),
                ..locked
            },
        )?;
        let rejoin = Admission {
            existing_participant: true,
            ..locked
        };
        assert_eq!(policy.admit(rejoin, 100), Err(Refusal::AlreadyAdmitted));
        assert_eq!(policy.leave(first)?, None);
        assert_eq!(
            policy.admit(
                Admission {
                    banned: true,
                    ..rejoin
                },
                100
            ),
            Err(Refusal::Denied)
        );
        let second = join(&mut policy, rejoin)?;
        assert_eq!(policy.activate(first), Err(Refusal::Inactive));
        assert_eq!(policy.leave(first), Err(Refusal::Inactive));
        assert_eq!(
            policy.presentation(second, deck_for(first)),
            Err(Refusal::Denied)
        );
        assert!(policy.presentation(second, deck_for(second)).is_ok());
        Ok(())
    }

    #[test]
    fn office_deck_only_syncs_authorized_bounded_pages() -> Result<(), Refusal> {
        let mut policy = RtcSessionPolicy::default();
        let viewer = policy.admit(guest(), 100)?;
        let deck = deck_for(viewer);
        assert_eq!(policy.presentation(viewer, deck), Err(Refusal::Inactive));
        policy.activate(viewer)?;
        assert_eq!(
            policy.presentation(viewer, deck)?,
            PresentationMode::PageAndAnnotationSync {
                version_id: 42,
                page_index: 499
            }
        );
        for denied in [
            DECK,
            OfficeDeck { room: 2, ..deck },
            OfficeDeck {
                manifest_ready: false,
                ..deck
            },
            OfficeDeck {
                drive_enabled: false,
                ..deck
            },
            OfficeDeck {
                presentation_enabled: false,
                ..deck
            },
        ] {
            assert_eq!(policy.presentation(viewer, denied), Err(Refusal::Denied));
        }
        for invalid in [
            OfficeDeck {
                version_id: 0,
                ..deck
            },
            OfficeDeck {
                page_count: 501,
                ..deck
            },
            OfficeDeck {
                page_index: 500,
                ..deck
            },
        ] {
            assert_eq!(policy.presentation(viewer, invalid), Err(Refusal::Invalid));
        }
        Ok(())
    }

    #[test]
    fn only_live_host_and_unanimous_current_round_can_record() -> Result<(), Refusal> {
        let mut p = RtcSessionPolicy::default();
        let host = p.admit(
            Admission {
                role: Role::Host,
                ..member(1)
            },
            100,
        )?;
        assert_eq!(p.request_recording(host), Err(Refusal::Inactive));
        p.activate(host)?;
        assert_eq!(p.request_recording(host), Err(Refusal::Denied));
        let peer = join(&mut p, member(2))?;
        let other = join(
            &mut p,
            Admission {
                role: Role::GuestAccount,
                ..member(3)
            },
        )?;
        assert_eq!(p.request_recording(peer), Err(Refusal::Denied));
        let public = p.admit(guest(), 100)?;
        assert_eq!(p.request_recording(host), Err(Refusal::Denied));
        p.activate(public)?;
        assert_eq!(p.request_recording(host), Err(Refusal::Denied));
        assert_eq!(p.leave(public)?, None);

        let first = p.request_recording(host)?;
        assert_eq!(p.consent(host, first, Consent::Granted)?, None);
        assert_eq!(p.consent(peer, first, Consent::Declined)?, None);
        assert_eq!(p.recording(1), Some(Recording::Off));
        let round = p.request_recording(host)?;
        assert_eq!(
            p.consent(peer, first, Consent::Granted),
            Err(Refusal::StaleRound)
        );
        assert_eq!(p.consent(peer, round, Consent::Granted)?, None);
        assert_eq!(
            p.start_recording(host, round, ACCESS),
            Err(Refusal::ConsentRequired)
        );
        assert_eq!(p.consent(other, round, Consent::Granted)?, None);
        assert_eq!(
            p.start_recording(host, round, ACCESS),
            Err(Refusal::ConsentRequired)
        );
        assert_eq!(p.consent(host, round, Consent::Granted)?, None);
        assert_eq!(p.start_recording(peer, round, ACCESS), Err(Refusal::Denied));
        for access in [
            RecordingAccess { room: 2, ..ACCESS },
            RecordingAccess {
                live_parent: false,
                ..ACCESS
            },
            RecordingAccess {
                egress_ready: false,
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
        ] {
            assert_eq!(p.start_recording(host, round, access), Err(Refusal::Denied));
        }
        assert_eq!(p.recording(1), Some(Recording::AwaitingConsent(round)));
        p.start_recording(host, round, ACCESS)?;
        assert_eq!(p.recording(1), Some(Recording::Active(round)));
        assert_eq!(p.admit(guest(), 100), Err(Refusal::RecordingInProgress));
        assert_eq!(p.admit(member(4), 100), Err(Refusal::RecordingInProgress));
        assert_eq!(
            p.consent(other, round, Consent::Withdrawn)?,
            Some(Action::StopEgress { room: 1, round })
        );
        assert_eq!(p.recording(1), Some(Recording::Stopping(round)));
        assert_eq!(p.confirm_stopped(1, first), Err(Refusal::StaleRound));
        assert_eq!(p.admit(guest(), 100), Err(Refusal::RecordingInProgress));
        p.confirm_stopped(1, round)?;
        assert_eq!(p.recording(1), Some(Recording::Off));
        join(&mut p, guest())?;
        Ok(())
    }

    #[test]
    fn departures_cancel_votes_and_stop_capture() -> Result<(), Refusal> {
        let mut p = RtcSessionPolicy::default();
        let (host, peer) = pair(&mut p)?;
        let pending = p.request_recording(host)?;
        assert_eq!(p.leave(peer)?, None);
        let replacement = join(&mut p, member(2))?;
        assert_eq!(
            p.consent(peer, pending, Consent::Granted),
            Err(Refusal::Inactive)
        );
        assert_eq!(
            p.start_recording(host, pending, ACCESS),
            Err(Refusal::StaleRound)
        );
        let round = record(&mut p, host, replacement)?;
        assert_eq!(
            p.stop_recording(host, round)?,
            Some(Action::StopEgress { room: 1, round })
        );
        p.confirm_stopped(1, round)?;
        let next = record(&mut p, host, replacement)?;
        assert_eq!(
            p.leave(host)?,
            Some(Action::StopEgress {
                room: 1,
                round: next
            })
        );
        assert_eq!(p.recording(1), Some(Recording::Stopping(next)));
        Ok(())
    }

    #[test]
    fn rebuilt_policy_rejects_old_sessions_votes_and_stop_confirmations() -> Result<(), Refusal> {
        let mut old = RtcSessionPolicy::default();
        let (host, departed) = pair(&mut old)?;
        let previous = record(&mut old, host, departed)?;
        assert_eq!(
            old.stop_recording(host, previous)?,
            Some(Action::StopEgress {
                room: 1,
                round: previous
            })
        );
        old.confirm_stopped(1, previous)?;

        let mut current = RtcSessionPolicy::default();
        let (host, peer) = pair(&mut current)?;
        let round = current.request_recording(host)?;
        assert_eq!(current.leave(departed), Err(Refusal::Inactive));
        assert_eq!(
            current.consent(departed, round, Consent::Granted),
            Err(Refusal::Inactive)
        );
        assert_eq!(
            current.consent(peer, previous, Consent::Granted),
            Err(Refusal::StaleRound)
        );
        assert_eq!(current.consent(host, round, Consent::Granted)?, None);
        assert_eq!(
            current.start_recording(host, round, ACCESS),
            Err(Refusal::ConsentRequired)
        );
        assert_eq!(current.consent(peer, round, Consent::Granted)?, None);
        current.start_recording(host, round, ACCESS)?;
        assert_eq!(
            current.stop_recording(host, round)?,
            Some(Action::StopEgress { room: 1, round })
        );
        assert_eq!(
            current.confirm_stopped(1, previous),
            Err(Refusal::StaleRound)
        );
        assert_eq!(current.recording(1), Some(Recording::Stopping(round)));
        current.confirm_stopped(1, round)
    }

    #[test]
    fn global_revocation_evicts_active_and_connecting_seats() -> Result<(), Refusal> {
        let mut p = RtcSessionPolicy::default();
        let (host, peer) = pair(&mut p)?;
        let round = record(&mut p, host, peer)?;
        let child = p.admit(
            Admission {
                room: 2,
                ..member(2)
            },
            100,
        )?;
        let identity = Identity::User(2);
        assert_eq!(
            p.revoke_global(identity)?,
            [
                Action::StopEgress { room: 1, round },
                Action::RemoveParticipant { room: 1, identity },
                Action::RemoveParticipant { room: 2, identity },
            ]
        );
        assert_eq!(p.activate(child), Err(Refusal::Inactive));
        assert_eq!(p.presentation(peer, deck_for(peer)), Err(Refusal::Inactive));
        assert!(p.presentation(host, deck_for(host)).is_ok());
        assert!(p.revoke_global(identity)?.is_empty());
        assert_eq!(
            p.admit(
                Admission {
                    room: 3,
                    ..member(2)
                },
                100
            ),
            Err(Refusal::Revoked)
        );
        p.confirm_stopped(1, round)?;
        join(&mut p, guest())?;
        assert_eq!(
            p.shutdown(),
            [
                Action::RemoveParticipant {
                    room: 1,
                    identity: Identity::User(1)
                },
                Action::RemoveParticipant {
                    room: 1,
                    identity: Identity::Guest(2)
                },
            ]
        );
        assert_eq!(p.admit(member(5), 100), Err(Refusal::Revoked));
        Ok(())
    }

    #[test]
    fn host_revocation_fences_recording_until_confirmed_stop() -> Result<(), Refusal> {
        let mut p = RtcSessionPolicy::default();
        let (host, peer) = pair(&mut p)?;
        let round = record(&mut p, host, peer)?;
        let identity = Identity::User(1);
        assert_eq!(
            p.revoke_global(identity)?,
            [
                Action::StopEgress { room: 1, round },
                Action::RemoveParticipant { room: 1, identity },
            ]
        );
        assert_eq!(p.request_recording(host), Err(Refusal::Inactive));
        assert_eq!(p.recording(1), Some(Recording::Stopping(round)));
        assert_eq!(p.leave(peer)?, Some(Action::StopEgress { room: 1, round }));
        assert_eq!(p.admit(member(3), 100), Err(Refusal::RecordingInProgress));
        p.confirm_stopped(1, round)?;
        assert_eq!(p.recording(1), None);
        assert_eq!(p.admit(member(1), 100), Err(Refusal::Revoked));
        join(&mut p, member(3))?;
        Ok(())
    }

    #[test]
    fn bounded_roster_releases_capacity_on_departure() -> Result<(), Refusal> {
        let mut p = RtcSessionPolicy::default();
        for room in (1..).take(MAX_ROOMS) {
            p.admit(Admission { room, ..member(1) }, 100)?;
        }
        let extra = Admission {
            room: u128::MAX,
            ..member(1)
        };
        assert_eq!(p.admit(extra, 100), Err(Refusal::Capacity));
        let peer = p.admit(member(2), 100)?;
        for id in (3..).take(MAX_SEATS - 2) {
            p.admit(member(id), 100)?;
        }
        assert_eq!(p.admit(member(i64::MAX), 100), Err(Refusal::Capacity));
        assert_eq!(p.leave(peer)?, None);
        join(&mut p, member(i64::MAX))?;
        assert_eq!(p.revoke_global(Identity::User(1))?.len(), MAX_ROOMS);
        join(
            &mut p,
            Admission {
                identity: Identity::User(2),
                ..extra
            },
        )?;
        Ok(())
    }

    #[test]
    fn exhaustion_never_wraps_or_drops_a_revocation() -> Result<(), Refusal> {
        let mut p = RtcSessionPolicy::default();
        assert_eq!(p.admit(member(0), 0), Err(Refusal::Invalid));
        assert_eq!(p.revoke_global(Identity::Guest(-1)), Err(Refusal::Invalid));
        let (host, peer) = pair(&mut p)?;
        static EXHAUSTED: AtomicU64 = AtomicU64::new(u64::MAX);
        p.serial = &EXHAUSTED;
        assert_eq!(p.request_recording(host), Err(Refusal::Capacity));
        assert_eq!(p.admit(member(3), 100), Err(Refusal::Capacity));
        for id in (10..).take(MAX_REVOCATIONS) {
            assert!(p.revoke_global(Identity::User(id))?.is_empty());
        }
        assert_eq!(
            p.revoke_global(Identity::User(2))?,
            [Action::RemoveParticipant {
                room: 1,
                identity: Identity::User(2)
            }]
        );
        assert_eq!(p.activate(peer), Err(Refusal::Inactive));
        assert!(p.presentation(host, deck_for(host)).is_ok());
        assert_eq!(p.admit(member(2), 100), Err(Refusal::Revoked));
        Ok(())
    }
}
