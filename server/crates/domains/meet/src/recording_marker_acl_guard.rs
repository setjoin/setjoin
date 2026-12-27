//! Serialize marker admission with committed recording, consent and ACL changes.
//! Keep one guard per tenant across all meetings, recording jobs and reconnects.
//! Only Marker comes from the client. Resolve the current job and its original
//! consent round independently, and use the same monotonic clock for start and now.
//! Apply a successful marker immediately as plain text. Retries need fresh checks.
//! This guard charges admissions, performs no I/O and never retains labels.
#![forbid(unsafe_code)]

pub use super::breakout_allocator::Role;
use super::recording_consent_gate::{RecordingConsentGate, Round};
use super::rtc_session_policy::Identity;
use std::collections::HashMap;

pub const MAX_LABEL_BYTES: usize = 256;
pub const MAX_MARKERS_PER_MEETING: usize = 256;
pub const MAX_MARKERS_PER_ACTOR: usize = 6;
pub const WINDOW_MS: i64 = 60_000;
pub const MAX_ACTORS_PER_TENANT: usize = 1024;
pub const MAX_MEETINGS_PER_TENANT: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub recording_id: i64,
}

/// Live, verified membership and delegation for this exact target.
#[derive(Clone, Copy)]
pub struct Actor {
    pub scope: Scope,
    pub identity: Identity,
    pub role: Role,
    /// Current admission and entitlement, with no revocation.
    pub active: bool,
    /// Explicit marker permission for an ordinary member.
    pub can_mark: bool,
}

/// Committed facts for the current job. The media position excludes pauses.
#[derive(Clone, Copy)]
pub struct Recording {
    pub scope: Scope,
    pub round: Round,
    pub host_user_id: i64,
    /// Both the meeting and this recording are live.
    pub active: bool,
    pub started_at_ms: i64,
    pub recorded_ms: i64,
    /// Total across all recording jobs, including markers before guard startup.
    pub meeting_markers: usize,
}

#[derive(Clone, Copy)]
pub struct Marker<'a> {
    pub scope: Scope,
    pub offset_ms: i64,
    pub label: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    RecordingInactive,
    ConsentInactive,
    InvalidTime,
    InvalidOffset,
    InvalidLabel,
    MeetingFull,
    RateLimited,
    Capacity,
}

type Window = [Option<i64>; MAX_MARKERS_PER_ACTOR];

pub struct RecordingMarkerAclGuard {
    tenant_id: i64,
    last_ms: i64,
    meetings: HashMap<i64, usize>,
    actors: HashMap<i64, Window>,
}

impl RecordingMarkerAclGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            tenant_id,
            last_ms: 0,
            meetings: HashMap::new(),
            actors: HashMap::new(),
        })
    }

    /// Release a meeting only on committed meeting end. Actor limits survive it.
    pub fn meeting_ended(&mut self, tenant_id: i64, meeting_id: i64) -> Result<(), Denial> {
        if tenant_id != self.tenant_id || meeting_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        self.meetings.remove(&meeting_id);
        Ok(())
    }

    /// Accept offsets from zero through the current media position, inclusive.
    /// A successful admission consumes budget even if later persistence fails.
    pub fn admit(
        &mut self,
        recording: Recording,
        consent: &RecordingConsentGate,
        actor: Actor,
        marker: Marker<'_>,
        now_ms: i64,
    ) -> Result<(), Denial> {
        let scope = recording.scope;
        let round = recording.round;
        if scope.tenant_id != self.tenant_id
            || scope.meeting_id <= 0
            || scope.recording_id <= 0
            || actor.scope != scope
            || marker.scope != scope
            || round.scope.tenant_id != scope.tenant_id
            || round.scope.meeting_id != scope.meeting_id
        {
            return Err(Denial::InvalidScope);
        }
        let Identity::User(id @ 1..) = actor.identity else {
            return Err(Denial::Forbidden);
        };
        let host = recording.host_user_id;
        let allowed = match actor.role {
            Role::Host => id == host,
            Role::CoHost => id != host,
            Role::Member => id != host && actor.can_mark,
            Role::GuestAccount | Role::PublicGuest => false,
        };
        if !actor.active || host <= 0 || !allowed {
            return Err(Denial::Forbidden);
        }
        if !recording.active {
            return Err(Denial::RecordingInactive);
        }
        consent
            .authorize_capture(round)
            .map_err(|_| Denial::ConsentInactive)?;

        if now_ms < 0 || now_ms < self.last_ms || recording.started_at_ms < 0 {
            return Err(Denial::InvalidTime);
        }
        let elapsed = now_ms
            .checked_sub(recording.started_at_ms)
            .ok_or(Denial::InvalidTime)?;
        if !(0..=elapsed).contains(&recording.recorded_ms) {
            return Err(Denial::InvalidTime);
        }
        if !(0..=recording.recorded_ms).contains(&marker.offset_ms) {
            return Err(Denial::InvalidOffset);
        }
        if marker.label.len() > MAX_LABEL_BYTES
            || marker.label.trim().is_empty()
            || marker.label.chars().any(forbidden)
        {
            return Err(Denial::InvalidLabel);
        }
        self.charge(recording, id, now_ms)
    }

    fn charge(&mut self, recording: Recording, id: i64, now_ms: i64) -> Result<(), Denial> {
        let meeting = recording.scope.meeting_id;
        let previous = self.meetings.get(&meeting).copied();
        let next = previous
            .unwrap_or(0)
            .max(recording.meeting_markers)
            .checked_add(1)
            .filter(|&n| n <= MAX_MARKERS_PER_MEETING)
            .ok_or(Denial::MeetingFull)?;

        // Stage the rolling window locally. An event exactly one window old
        // expires. Neither a refusal nor a clock regression can evict a charge.
        let cutoff = now_ms.checked_sub(WINDOW_MS).ok_or(Denial::InvalidTime)?;
        let existing = self.actors.get(&id);
        let mut window = existing.copied().unwrap_or([None; MAX_MARKERS_PER_ACTOR]);
        let slot = window
            .iter_mut()
            .find(|slot| slot.is_none_or(|at| at <= cutoff))
            .ok_or(Denial::RateLimited)?;
        *slot = Some(now_ms);

        if previous.is_none() {
            if self.meetings.len() >= MAX_MEETINGS_PER_TENANT {
                return Err(Denial::Capacity);
            }
            self.meetings.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        if existing.is_none() {
            self.actors.try_reserve(1).map_err(|_| Denial::Capacity)?;
            if self.actors.len() >= MAX_ACTORS_PER_TENANT {
                self.actors
                    .retain(|_, times| times.iter().flatten().any(|&at| at > cutoff));
                if self.actors.len() >= MAX_ACTORS_PER_TENANT {
                    return Err(Denial::Capacity);
                }
            }
        }
        self.actors.insert(id, window);
        self.meetings.insert(meeting, next);
        self.last_ms = now_ms;
        Ok(())
    }
}

// Format controls, default ignorables, line separators and blank fillers.
fn forbidden(ch: char) -> bool {
    ch.is_control()
        || matches!(ch,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recording_consent_gate as consent;
    use crate::rtc_session_policy::{Consent, RecordingAccess, Role as Seat};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        meeting_id: 2,
        recording_id: 3,
    };
    const HOST: Actor = Actor {
        scope: SCOPE,
        identity: Identity::User(10),
        role: Role::Host,
        active: true,
        can_mark: false,
    };
    const COHOST: Actor = Actor {
        identity: Identity::User(11),
        role: Role::CoHost,
        ..HOST
    };
    const MEMBER: Actor = Actor {
        identity: Identity::User(12),
        role: Role::Member,
        can_mark: true,
        ..HOST
    };
    const MARK: Marker<'static> = Marker {
        scope: SCOPE,
        offset_ms: 50,
        label: "決定",
    };
    const NOW: i64 = 200;

    fn live(scope: Scope) -> (RecordingConsentGate, Recording) {
        let room = consent::Scope {
            tenant_id: scope.tenant_id,
            meeting_id: scope.meeting_id,
            room: 4,
        };
        let mut gate = RecordingConsentGate::new(room, 0).unwrap();
        let roster = [HOST, COHOST, MEMBER].map(|actor| consent::Participant {
            actor: consent::Actor {
                scope: room,
                identity: actor.identity,
            },
            role: if actor.role == Role::Host {
                Seat::Host
            } else {
                Seat::Member
            },
        });
        let host = roster[0].actor;
        let authority = consent::Authority {
            scope: room,
            host: host.identity,
            access: RecordingAccess {
                room: room.room,
                live_parent: true,
                recording_enabled: true,
                drive_enabled: true,
                egress_ready: true,
            },
        };
        let round = gate.request(host, authority, &roster).unwrap();
        for participant in roster {
            gate.consent(round, participant.actor, Consent::Granted)
                .unwrap();
        }
        gate.start_or_resume(round, host, authority).unwrap();
        let recording = Recording {
            scope,
            round,
            host_user_id: 10,
            active: true,
            started_at_ms: 100,
            recorded_ms: 50,
            meeting_markers: 0,
        };
        (gate, recording)
    }

    #[test]
    fn all_scopes_must_match_before_acl_or_content() -> Result<(), Denial> {
        for tenant in [-1, 0] {
            assert!(matches!(
                RecordingMarkerAclGuard::new(tenant),
                Err(Denial::InvalidScope)
            ));
        }
        let mut guard = RecordingMarkerAclGuard::new(SCOPE.tenant_id)?;
        let (gate, job) = live(SCOPE);
        for recording_id in [-1, 0] {
            let scope = Scope {
                recording_id,
                ..SCOPE
            };
            let invalid = Recording { scope, ..job };
            let actor = Actor { scope, ..HOST };
            let marker = Marker { scope, ..MARK };
            assert_eq!(
                guard.admit(invalid, &gate, actor, marker, NOW),
                Err(Denial::InvalidScope)
            );
        }
        for scope in [
            Scope {
                tenant_id: 2,
                ..SCOPE
            },
            Scope {
                meeting_id: 3,
                ..SCOPE
            },
            Scope {
                recording_id: 4,
                ..SCOPE
            },
        ] {
            let actor = Actor {
                scope,
                active: false,
                ..HOST
            };
            let request = Marker {
                scope,
                offset_ms: -1,
                ..MARK
            };
            assert_eq!(
                guard.admit(job, &gate, actor, MARK, -1),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                guard.admit(job, &gate, HOST, request, -1),
                Err(Denial::InvalidScope)
            );
        }
        let (foreign, other) = live(Scope {
            meeting_id: 9,
            ..SCOPE
        });
        let mismatched = Recording {
            round: other.round,
            ..job
        };
        assert_eq!(
            guard.admit(mismatched, &foreign, HOST, MARK, NOW),
            Err(Denial::InvalidScope)
        );
        assert_eq!(
            guard.admit(job, &foreign, HOST, MARK, NOW),
            Err(Denial::ConsentInactive)
        );
        assert!(guard.meetings.is_empty() && guard.actors.is_empty());
        Ok(())
    }

    #[test]
    fn acl_precedes_recording_state_and_rejects_guests_and_stale_roles() -> Result<(), Denial> {
        let mut guard = RecordingMarkerAclGuard::new(SCOPE.tenant_id)?;
        let (gate, job) = live(SCOPE);
        for actor in [HOST, COHOST, MEMBER] {
            guard.admit(job, &gate, actor, MARK, NOW)?;
        }
        let inactive = Recording {
            active: false,
            ..job
        };
        for actor in [
            Actor {
                active: false,
                ..HOST
            },
            Actor {
                identity: Identity::User(0),
                ..COHOST
            },
            Actor {
                identity: Identity::Guest(11),
                ..COHOST
            },
            Actor {
                role: Role::Host,
                ..MEMBER
            },
            Actor {
                role: Role::CoHost,
                ..HOST
            },
            Actor {
                can_mark: false,
                ..MEMBER
            },
            Actor {
                role: Role::GuestAccount,
                ..MEMBER
            },
            Actor {
                role: Role::PublicGuest,
                identity: Identity::Guest(12),
                ..MEMBER
            },
        ] {
            assert_eq!(
                guard.admit(inactive, &gate, actor, MARK, -1),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.admit(inactive, &gate, HOST, MARK, NOW),
            Err(Denial::RecordingInactive)
        );
        assert_eq!(guard.meetings.get(&SCOPE.meeting_id), Some(&3));
        Ok(())
    }

    #[test]
    fn stale_round_withdrawal_and_pause_stop_markers() -> Result<(), Denial> {
        let mut guard = RecordingMarkerAclGuard::new(SCOPE.tenant_id)?;
        let (mut gate, job) = live(SCOPE);
        guard.admit(job, &gate, HOST, MARK, NOW)?;
        let mut stale = job;
        stale.round.generation += 1;
        assert_eq!(
            guard.admit(stale, &gate, HOST, MARK, NOW),
            Err(Denial::ConsentInactive)
        );
        let voter = consent::Actor {
            scope: job.round.scope,
            identity: MEMBER.identity,
        };
        gate.consent(job.round, voter, Consent::Withdrawn).unwrap();
        assert_eq!(
            guard.admit(job, &gate, HOST, MARK, NOW),
            Err(Denial::ConsentInactive)
        );

        let (mut gate, mut paused) = live(SCOPE);
        paused.round = gate
            .joined(
                paused.round,
                consent::Participant {
                    actor: consent::Actor {
                        identity: Identity::User(13),
                        ..voter
                    },
                    role: Seat::Member,
                },
            )
            .unwrap();
        assert_eq!(
            guard.admit(paused, &gate, HOST, MARK, NOW),
            Err(Denial::ConsentInactive)
        );
        assert_eq!(guard.meetings.get(&SCOPE.meeting_id), Some(&1));
        Ok(())
    }

    #[test]
    fn offsets_stop_at_media_position_and_bad_clocks_do_not_charge() -> Result<(), Denial> {
        let mut guard = RecordingMarkerAclGuard::new(SCOPE.tenant_id)?;
        let (gate, job) = live(SCOPE);
        for now in [i64::MIN, -1, 99, 149] {
            assert_eq!(
                guard.admit(job, &gate, HOST, MARK, now),
                Err(Denial::InvalidTime)
            );
        }
        for bad in [
            Recording {
                started_at_ms: -1,
                ..job
            },
            Recording {
                recorded_ms: -1,
                ..job
            },
            Recording {
                recorded_ms: i64::MAX,
                ..job
            },
        ] {
            assert_eq!(
                guard.admit(bad, &gate, HOST, MARK, i64::MAX),
                Err(Denial::InvalidTime)
            );
        }
        for offset_ms in [i64::MIN, -1, 51, i64::MAX] {
            let marker = Marker { offset_ms, ..MARK };
            assert_eq!(
                guard.admit(job, &gate, HOST, marker, NOW),
                Err(Denial::InvalidOffset)
            );
        }
        guard.admit(
            job,
            &gate,
            HOST,
            Marker {
                offset_ms: 0,
                ..MARK
            },
            NOW,
        )?;
        assert_eq!(
            guard.admit(job, &gate, HOST, MARK, NOW - 1),
            Err(Denial::InvalidTime)
        );
        guard.admit(job, &gate, HOST, MARK, i64::MAX)?;
        assert_eq!(guard.meetings.get(&SCOPE.meeting_id), Some(&2));
        Ok(())
    }

    #[test]
    fn labels_are_bounded_single_line_and_denials_do_not_echo_text() -> Result<(), Denial> {
        let mut guard = RecordingMarkerAclGuard::new(SCOPE.tenant_id)?;
        let (gate, job) = live(SCOPE);
        let full = "é".repeat(MAX_LABEL_BYTES / 2);
        for label in ["", " \u{3000}", &format!("{full}x")] {
            assert_eq!(
                guard.admit(job, &gate, HOST, Marker { label, ..MARK }, NOW),
                Err(Denial::InvalidLabel)
            );
        }
        let forbidden = "\0\t\r\n\u{85}\u{ad}\u{34f}\u{61c}\u{180e}\u{200b}\u{200d}\
                         \u{2028}\u{2029}\u{202e}\u{2067}\u{2800}\u{fe0f}\u{feff}\u{e0061}\u{e0100}";
        for ch in forbidden.chars() {
            let label = format!("private{ch}note");
            let marker = Marker {
                label: &label,
                ..MARK
            };
            let error = guard.admit(job, &gate, HOST, marker, NOW).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidLabel");
        }
        guard.admit(
            job,
            &gate,
            HOST,
            Marker {
                label: &full,
                ..MARK
            },
            NOW,
        )?;
        assert_eq!(guard.meetings.get(&SCOPE.meeting_id), Some(&1));
        Ok(())
    }

    #[test]
    fn rolling_actor_window_survives_meeting_end() -> Result<(), Denial> {
        let mut guard = RecordingMarkerAclGuard::new(SCOPE.tenant_id)?;
        let (gate, job) = live(SCOPE);
        guard.admit(job, &gate, HOST, MARK, NOW)?;
        for _ in 1..MAX_MARKERS_PER_ACTOR {
            guard.admit(job, &gate, HOST, MARK, NOW + 1)?;
        }
        guard.admit(job, &gate, COHOST, MARK, NOW + 1)?;
        guard.meeting_ended(SCOPE.tenant_id, SCOPE.meeting_id)?;
        let scope = Scope {
            meeting_id: 20,
            ..SCOPE
        };
        let (other_gate, other) = live(scope);
        let mut attempt = |now| {
            guard.admit(
                other,
                &other_gate,
                Actor { scope, ..HOST },
                Marker { scope, ..MARK },
                now,
            )
        };
        assert_eq!(attempt(NOW + WINDOW_MS - 1), Err(Denial::RateLimited));
        attempt(NOW + WINDOW_MS)?;
        assert_eq!(attempt(NOW + WINDOW_MS), Err(Denial::RateLimited));
        attempt(NOW + WINDOW_MS + 1)?;
        Ok(())
    }

    #[test]
    fn meeting_limit_counts_prior_and_replacement_recordings() -> Result<(), Denial> {
        let mut guard = RecordingMarkerAclGuard::new(SCOPE.tenant_id)?;
        let (gate, mut job) = live(SCOPE);
        job.meeting_markers = usize::MAX;
        assert_eq!(
            guard.admit(job, &gate, HOST, MARK, i64::MAX),
            Err(Denial::MeetingFull)
        );
        job.meeting_markers = MAX_MARKERS_PER_MEETING - 1;
        guard.admit(job, &gate, HOST, MARK, NOW)?;
        assert_eq!(
            guard.meeting_ended(2, SCOPE.meeting_id),
            Err(Denial::InvalidScope)
        );
        let scope = Scope {
            recording_id: 9,
            ..SCOPE
        };
        let (replacement, job) = live(scope);
        let actor = Actor { scope, ..MEMBER };
        let marker = Marker { scope, ..MARK };
        assert_eq!(
            guard.admit(job, &replacement, actor, marker, NOW),
            Err(Denial::MeetingFull)
        );
        assert_eq!(guard.actors.len(), 1);
        Ok(())
    }

    #[test]
    fn full_tenant_cannot_evict_live_buckets_or_block_another_tenant() -> Result<(), Denial> {
        let mut guard = RecordingMarkerAclGuard::new(SCOPE.tenant_id)?;
        let (gate, job) = live(SCOPE);
        for id in (100..).take(MAX_ACTORS_PER_TENANT) {
            guard.actors.insert(id, [Some(NOW); MAX_MARKERS_PER_ACTOR]);
        }
        let overflow = Recording {
            meeting_markers: usize::MAX,
            ..job
        };
        assert_eq!(
            guard.admit(overflow, &gate, HOST, MARK, i64::MAX),
            Err(Denial::MeetingFull)
        );
        assert_eq!(
            guard.admit(job, &gate, HOST, MARK, NOW),
            Err(Denial::Capacity)
        );
        assert!(guard.meetings.is_empty());
        let scope = Scope {
            tenant_id: 2,
            ..SCOPE
        };
        let (second_gate, second) = live(scope);
        let actor = Actor { scope, ..HOST };
        let marker = Marker { scope, ..MARK };
        assert_eq!(
            guard.admit(second, &second_gate, actor, marker, i64::MAX),
            Err(Denial::InvalidScope)
        );
        RecordingMarkerAclGuard::new(2)?.admit(second, &second_gate, actor, marker, NOW)?;

        for id in (100..).take(MAX_MEETINGS_PER_TENANT) {
            guard.meetings.insert(id, 1);
        }
        assert_eq!(
            guard.admit(job, &gate, HOST, MARK, i64::MAX),
            Err(Denial::Capacity)
        );
        assert_eq!(guard.actors.len(), MAX_ACTORS_PER_TENANT);
        guard.meeting_ended(SCOPE.tenant_id, 100)?;
        guard.admit(job, &gate, HOST, MARK, NOW + WINDOW_MS)?;
        assert_eq!(guard.actors.len(), 1);
        assert_eq!(guard.meetings.len(), MAX_MEETINGS_PER_TENANT);
        Ok(())
    }
}
