//! One consent round for a single Meet room. Supply verified, committed facts,
//! the complete active roster and server monotonic time. Never infer authority
//! from an SFU identity, ASR result or request body.
//!
//! Serialize events with audio capture and delivery. On any change of roster,
//! permissions, settings or meeting lifetime, revoke before admitting more media.
//! Stop the bot and translation work on Stopped, discard queued results and use
//! a fresh generation and fresh consent to restart. This policy performs no I/O
//! and stores neither caption text nor a transcript.

#![forbid(unsafe_code)]

use super::rtc_session_policy::{Identity, Role, RoomId};
use std::collections::{BTreeMap, VecDeque};

pub const MAX_PARTICIPANTS: usize = 256;
pub const MAX_GUESTS: usize = 16;
pub const MAX_LINE_BYTES: usize = 1024;
pub const MAX_LINES_PER_SPEAKER_PER_SECOND: usize = 8;
pub const MAX_LINES_PER_SECOND: usize = 32;
pub const MAX_RETENTION_DAYS: u16 = 365;

/// The authority must never reuse a generation within a meeting and room.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub meeting_id: i64,
    pub room: RoomId,
    pub generation: u64,
}

/// Positive checks from the meeting authority, including the live feature gates.
#[derive(Clone, Copy, Debug)]
pub struct MeetingGrant {
    pub scope: Scope,
    pub feature_enabled: bool,
    pub meeting_enabled: bool,
    pub allow_translation: bool,
    pub allow_transcript: bool,
    pub allow_guest_viewing: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Participant {
    pub room: RoomId,
    pub identity: Identity,
    pub role: Role,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Retention {
    #[default]
    Ephemeral,
    Transcript {
        days: u16,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Options {
    pub translate: bool,
    pub retention: Retention,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Consent {
    Grant(Options),
    Decline,
    Withdraw,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    AwaitingConsent,
    Live,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Disabled,
    WrongScope,
    InvalidRoster,
    Capacity,
    Forbidden,
    InvalidRetention,
    ConsentRequired,
    Stopped,
    InvalidLine,
    ClockRegression,
    RateLimited,
    UnknownHold,
}

/// Only a cleared final can issue a permit. Keep it with the translation
/// request and consume it on completion, even if the result is refused.
pub struct TranslationPermit {
    scope: Scope,
    speaker: Identity,
}

pub enum Kind {
    Partial,
    Final,
    Translation(TranslationPermit),
}

/// A trusted content review applies separately to each source and translation.
/// Missing review masks the entire line, including the stored version.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Redaction {
    #[default]
    Mask,
    Cleared,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LegalHold {
    #[default]
    Unknown,
    Clear,
    Active,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    ExpireAfter { days: u16 },
    PreserveUntilReleased { original_days: u16 },
}

/// Only the authorized transcript writer may consume this projection. Recheck
/// the hold at commit and again before deletion. Release restores the original
/// schedule, without restarting the retention clock.
pub struct Transcript<'a> {
    pub text: &'a str,
    pub disposition: Disposition,
}

struct Seat {
    role: Role,
    consented: bool,
}

pub struct LiveCaptionPolicy {
    scope: Scope,
    options: Options,
    state: State,
    seats: BTreeMap<Identity, Seat>,
    recent: VecDeque<(u64, Identity)>,
    last_ms: u64,
}

impl LiveCaptionPolicy {
    /// The host requests a round but must also consent explicitly. Guest accounts
    /// and public guests may only view live originals, never supply audio or
    /// participate in a round with translation or storage.
    pub fn enable(
        grant: MeetingGrant,
        host: Identity,
        options: Options,
        roster: &[Participant],
    ) -> Result<Self, Refusal> {
        let scope = grant.scope;
        if scope.meeting_id <= 0 || scope.room == 0 || scope.generation == 0 {
            return Err(Refusal::WrongScope);
        }
        if !grant.feature_enabled || !grant.meeting_enabled {
            return Err(Refusal::Disabled);
        }
        if options.translate && !grant.allow_translation {
            return Err(Refusal::Forbidden);
        }
        if let Retention::Transcript { days } = options.retention {
            if !grant.allow_transcript {
                return Err(Refusal::Forbidden);
            }
            if !(1..=MAX_RETENTION_DAYS).contains(&days) {
                return Err(Refusal::InvalidRetention);
            }
        }
        if roster.len() > MAX_PARTICIPANTS {
            return Err(Refusal::Capacity);
        }
        let mut seats = BTreeMap::new();
        let mut guests = 0usize;
        for &Participant {
            room,
            identity,
            role,
        } in roster
        {
            if room != scope.room {
                return Err(Refusal::WrongScope);
            }
            match (identity, role) {
                (Identity::User(1..), Role::Host) if identity == host => {}
                (Identity::User(1..), Role::Member) => {}
                (Identity::User(1..), Role::GuestAccount)
                | (Identity::Guest(1..), Role::PublicGuest) => {
                    if !grant.allow_guest_viewing
                        || options.translate
                        || options.retention != Retention::Ephemeral
                    {
                        return Err(Refusal::Forbidden);
                    }
                    guests = guests.checked_add(1).ok_or(Refusal::Capacity)?;
                    if guests > MAX_GUESTS {
                        return Err(Refusal::Capacity);
                    }
                }
                _ => return Err(Refusal::InvalidRoster),
            }
            let seat = Seat {
                role,
                consented: false,
            };
            if seats.insert(identity, seat).is_some() {
                return Err(Refusal::InvalidRoster);
            }
        }
        if !seats.get(&host).is_some_and(|seat| seat.role == Role::Host) {
            return Err(Refusal::Forbidden);
        }
        Ok(Self {
            scope,
            options,
            state: State::AwaitingConsent,
            seats,
            recent: VecDeque::new(),
            last_ms: 0,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    fn check_round(&self, scope: Scope) -> Result<(), Refusal> {
        if scope != self.scope {
            return Err(Refusal::WrongScope);
        }
        if self.state == State::Stopped {
            return Err(Refusal::Stopped);
        }
        Ok(())
    }

    /// A narrower grant is a refusal for this round. Even a unanimous previous
    /// round cannot authorize a different use of participants' speech.
    pub fn consent(
        &mut self,
        scope: Scope,
        actor: Identity,
        decision: Consent,
    ) -> Result<State, Refusal> {
        self.check_round(scope)?;
        let seat = self.seats.get_mut(&actor).ok_or(Refusal::Forbidden)?;
        if decision != Consent::Grant(self.options) {
            return Ok(self.revoke());
        }
        seat.consented = true;
        if self.seats.values().all(|s| s.consented) {
            self.state = State::Live;
        }
        Ok(self.state)
    }

    /// Terminal and idempotent. Apply immediately on participant revocation,
    /// departure, late join, lost authority or host stop, even with features off.
    #[must_use]
    pub fn revoke(&mut self) -> State {
        self.state = State::Stopped;
        self.seats.clear();
        self.recent.clear();
        self.state
    }

    /// Check before sending any audio to ASR, including after a reconnect.
    pub fn authorize_audio(&self, scope: Scope, speaker: Identity) -> Result<(), Refusal> {
        self.check_round(scope)?;
        if self.state != State::Live {
            return Err(Refusal::ConsentRequired);
        }
        match self.seats.get(&speaker).map(|seat| seat.role) {
            Some(Role::Host | Role::Member) => Ok(()),
            _ => Err(Refusal::Forbidden),
        }
    }

    /// Admit once per attested result, before fan-out. Originals, revisions and
    /// translations share both sliding one-second limits. Only timestamps and
    /// speaker IDs survive delivery.
    pub fn line<'a>(
        &'a mut self,
        scope: Scope,
        speaker: Identity,
        kind: Kind,
        text: &'a str,
        review: Redaction,
        now_ms: u64,
    ) -> Result<Publication<'a>, Refusal> {
        self.authorize_audio(scope, speaker)?;
        let final_source = match kind {
            Kind::Partial => false,
            Kind::Final => true,
            Kind::Translation(permit) => {
                if permit.scope != scope {
                    return Err(Refusal::WrongScope);
                }
                if !self.options.translate || permit.speaker != speaker {
                    return Err(Refusal::Forbidden);
                }
                false
            }
        };
        if text.len() > MAX_LINE_BYTES
            || !crate::has_visible_text(text)
            || text.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{061c}'
                            | '\u{200b}'..='\u{200f}'
                            | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{2069}'
                            | '\u{feff}'
                    )
            })
        {
            return Err(Refusal::InvalidLine);
        }
        self.charge(speaker, now_ms)?;
        let masked = review == Redaction::Mask || sensitive(text);
        let translation = (final_source && self.options.translate && !masked)
            .then_some(TranslationPermit { scope, speaker });
        Ok(Publication {
            policy: self,
            final_source,
            text: if masked { "[redacted]" } else { text },
            translation,
        })
    }

    fn charge(&mut self, speaker: Identity, now_ms: u64) -> Result<(), Refusal> {
        if now_ms < self.last_ms {
            return Err(Refusal::ClockRegression);
        }
        self.last_ms = now_ms;
        while self
            .recent
            .front()
            .is_some_and(|&(at, _)| now_ms.checked_sub(at).is_some_and(|age| age >= 1000))
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= MAX_LINES_PER_SECOND
            || self.recent.iter().filter(|(_, id)| *id == speaker).count()
                >= MAX_LINES_PER_SPEAKER_PER_SECOND
        {
            return Err(Refusal::RateLimited);
        }
        self.recent.push_back((now_ms, speaker));
        Ok(())
    }
}

/// Additional conservative masking for common contact, link and token markers.
/// This bounded check supplements the trusted review and cannot replace it.
fn sensitive(text: &str) -> bool {
    text.contains('@')
        || text.contains("://")
        || text.contains("eyJ")
        || text.chars().filter(char::is_ascii_digit).nth(6).is_some()
        || text
            .as_bytes()
            .windows(7)
            .any(|part| part.eq_ignore_ascii_case(b"bearer "))
}

/// Short-lived, already filtered output. Deliberately omit Debug and Clone
/// from all text-bearing types. Deliver synchronously and never log the text.
pub struct Publication<'a> {
    policy: &'a LiveCaptionPolicy,
    final_source: bool,
    text: &'a str,
    translation: Option<TranslationPermit>,
}

impl Publication<'_> {
    pub fn for_viewer(&self, viewer: Identity) -> Result<&str, Refusal> {
        self.policy
            .seats
            .get(&viewer)
            .map(|_| self.text)
            .ok_or(Refusal::Forbidden)
    }

    /// Never pass an unreviewed original or a translation back to the translator.
    pub fn take_translation(&mut self) -> Option<(&str, TranslationPermit)> {
        self.translation.take().map(|permit| (self.text, permit))
    }

    /// A hold changes deletion rules only. It cannot create permission to store.
    pub fn transcript(&self, hold: LegalHold) -> Result<Option<Transcript<'_>>, Refusal> {
        let Retention::Transcript { days } = self.policy.options.retention else {
            return Ok(None);
        };
        if !self.final_source {
            return Ok(None);
        }
        let disposition = match hold {
            LegalHold::Unknown => return Err(Refusal::UnknownHold),
            LegalHold::Clear => Disposition::ExpireAfter { days },
            LegalHold::Active => Disposition::PreserveUntilReleased {
                original_days: days,
            },
        };
        Ok(Some(Transcript {
            text: self.text,
            disposition,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        meeting_id: 12,
        room: 7,
        generation: 2,
    };
    const GRANT: MeetingGrant = MeetingGrant {
        scope: SCOPE,
        feature_enabled: true,
        meeting_enabled: true,
        allow_translation: true,
        allow_transcript: true,
        allow_guest_viewing: true,
    };
    const HOST: Identity = Identity::User(1);
    const MEMBER: Identity = Identity::User(2);
    const BOTH: Options = Options {
        translate: true,
        retention: Retention::Transcript { days: 30 },
    };
    const HOST_SEAT: Participant = Participant {
        room: SCOPE.room,
        identity: HOST,
        role: Role::Host,
    };
    const MEMBER_SEAT: Participant = Participant {
        room: SCOPE.room,
        identity: MEMBER,
        role: Role::Member,
    };
    const ROSTER: [Participant; 2] = [HOST_SEAT, MEMBER_SEAT];

    fn live(options: Options, roster: &[Participant]) -> LiveCaptionPolicy {
        let mut policy = LiveCaptionPolicy::enable(GRANT, HOST, options, roster).unwrap();
        for participant in roster {
            policy
                .consent(SCOPE, participant.identity, Consent::Grant(options))
                .unwrap();
        }
        assert_eq!(policy.state(), State::Live);
        policy
    }

    fn emit(
        policy: &mut LiveCaptionPolicy,
        speaker: Identity,
        kind: Kind,
        at: u64,
    ) -> Result<(), Refusal> {
        policy
            .line(SCOPE, speaker, kind, "hello", Redaction::Cleared, at)
            .map(|_| ())
    }

    fn translation(policy: &mut LiveCaptionPolicy, speaker: Identity, at: u64) -> Kind {
        let mut line = policy
            .line(SCOPE, speaker, Kind::Final, "hello", Redaction::Cleared, at)
            .unwrap();
        let (text, permit) = line.take_translation().unwrap();
        assert_eq!(text, "hello");
        assert!(line.take_translation().is_none());
        Kind::Translation(permit)
    }

    #[test]
    fn requires_committed_gates_host_and_bounded_retention() {
        for grant in [
            MeetingGrant {
                feature_enabled: false,
                ..GRANT
            },
            MeetingGrant {
                meeting_enabled: false,
                ..GRANT
            },
        ] {
            assert_eq!(
                LiveCaptionPolicy::enable(grant, HOST, BOTH, &ROSTER).err(),
                Some(Refusal::Disabled)
            );
        }
        for grant in [
            MeetingGrant {
                allow_translation: false,
                ..GRANT
            },
            MeetingGrant {
                allow_transcript: false,
                ..GRANT
            },
        ] {
            assert_eq!(
                LiveCaptionPolicy::enable(grant, HOST, BOTH, &ROSTER).err(),
                Some(Refusal::Forbidden)
            );
        }
        assert!(LiveCaptionPolicy::enable(GRANT, MEMBER, BOTH, &ROSTER).is_err());
        for days in [0, MAX_RETENTION_DAYS + 1] {
            let options = Options {
                retention: Retention::Transcript { days },
                ..BOTH
            };
            assert_eq!(
                LiveCaptionPolicy::enable(GRANT, HOST, options, &ROSTER).err(),
                Some(Refusal::InvalidRetention)
            );
        }
    }

    #[test]
    fn rejects_missing_duplicate_malformed_and_cross_room_participants() {
        let enable = |seats: &[Participant]| LiveCaptionPolicy::enable(GRANT, HOST, BOTH, seats);
        assert!(enable(&[]).is_err());
        assert!(enable(&[MEMBER_SEAT]).is_err());
        assert_eq!(
            enable(&[HOST_SEAT; MAX_PARTICIPANTS + 1]).err(),
            Some(Refusal::Capacity)
        );
        for invalid in [
            HOST_SEAT,
            Participant {
                room: 8,
                ..MEMBER_SEAT
            },
            Participant {
                role: Role::Host,
                ..MEMBER_SEAT
            },
            Participant {
                identity: Identity::User(0),
                ..MEMBER_SEAT
            },
            Participant {
                identity: Identity::Guest(2),
                ..MEMBER_SEAT
            },
        ] {
            assert!(enable(&[HOST_SEAT, invalid]).is_err());
        }
    }

    #[test]
    fn unanimity_includes_host_and_is_bound_to_exact_scope() {
        let mut policy = LiveCaptionPolicy::enable(GRANT, HOST, BOTH, &ROSTER).unwrap();
        let yes = Consent::Grant(BOTH);
        for scope in [
            Scope {
                meeting_id: 13,
                ..SCOPE
            },
            Scope { room: 8, ..SCOPE },
            Scope {
                generation: 1,
                ..SCOPE
            },
        ] {
            assert_eq!(policy.consent(scope, HOST, yes), Err(Refusal::WrongScope));
        }
        assert_eq!(
            policy.consent(SCOPE, Identity::User(3), yes),
            Err(Refusal::Forbidden)
        );
        for _ in 0..2 {
            assert_eq!(
                policy.consent(SCOPE, MEMBER, yes),
                Ok(State::AwaitingConsent)
            );
        }
        assert_eq!(
            policy.authorize_audio(SCOPE, MEMBER),
            Err(Refusal::ConsentRequired)
        );
        assert_eq!(
            emit(&mut policy, MEMBER, Kind::Final, 0),
            Err(Refusal::ConsentRequired)
        );
        assert_eq!(policy.consent(SCOPE, HOST, yes), Ok(State::Live));
        let old = Scope {
            generation: 1,
            ..SCOPE
        };
        assert_eq!(
            policy
                .line(old, HOST, Kind::Final, "old", Redaction::Cleared, 1)
                .err(),
            Some(Refusal::WrongScope)
        );
        assert_eq!(
            emit(&mut policy, Identity::User(3), Kind::Final, 0),
            Err(Refusal::Forbidden)
        );
    }

    #[test]
    fn decline_or_partial_permission_ends_round() {
        for decision in [
            Consent::Decline,
            Consent::Grant(Options {
                translate: false,
                ..BOTH
            }),
            Consent::Grant(Options {
                retention: Retention::Ephemeral,
                ..BOTH
            }),
        ] {
            let mut policy = LiveCaptionPolicy::enable(GRANT, HOST, BOTH, &ROSTER).unwrap();
            assert_eq!(policy.consent(SCOPE, MEMBER, decision), Ok(State::Stopped));
            assert_eq!(
                policy.consent(SCOPE, MEMBER, Consent::Grant(BOTH)),
                Err(Refusal::Stopped)
            );
        }
    }

    #[test]
    fn withdrawal_and_revocation_stop_all_speakers_and_in_flight_results() {
        for withdraw in [true, false] {
            let mut policy = live(BOTH, &ROSTER);
            let pending = translation(&mut policy, HOST, 0);
            if withdraw {
                assert_eq!(
                    policy.consent(SCOPE, MEMBER, Consent::Withdraw),
                    Ok(State::Stopped)
                );
            } else {
                assert_eq!(policy.revoke(), State::Stopped);
            }
            assert_eq!(policy.authorize_audio(SCOPE, HOST), Err(Refusal::Stopped));
            for kind in [Kind::Partial, Kind::Final, pending] {
                assert_eq!(emit(&mut policy, HOST, kind, 1), Err(Refusal::Stopped));
            }
            assert_eq!(
                policy.consent(SCOPE, MEMBER, Consent::Grant(BOTH)),
                Err(Refusal::Stopped)
            );
            assert_eq!(policy.revoke(), State::Stopped);
        }
    }

    #[test]
    fn guest_classes_are_opt_in_consenting_live_viewers_only() {
        let options = Options::default();
        let mut roster = vec![HOST_SEAT];
        for (identity, role) in [
            (Identity::Guest(1), Role::PublicGuest),
            (Identity::User(2), Role::GuestAccount),
        ] {
            let guest = Participant {
                identity,
                role,
                room: SCOPE.room,
            };
            let pair = [HOST_SEAT, guest];
            let closed = MeetingGrant {
                allow_guest_viewing: false,
                ..GRANT
            };
            assert!(LiveCaptionPolicy::enable(closed, HOST, options, &pair).is_err());
            assert!(LiveCaptionPolicy::enable(GRANT, identity, options, &pair).is_err());
            for restricted in [
                Options {
                    translate: true,
                    ..options
                },
                Options {
                    retention: BOTH.retention,
                    ..options
                },
            ] {
                assert!(LiveCaptionPolicy::enable(GRANT, HOST, restricted, &pair).is_err());
            }
            let mut policy = LiveCaptionPolicy::enable(GRANT, HOST, options, &pair).unwrap();
            assert_eq!(
                policy.consent(SCOPE, HOST, Consent::Grant(options)),
                Ok(State::AwaitingConsent)
            );
            policy
                .consent(SCOPE, identity, Consent::Grant(options))
                .unwrap();
            assert_eq!(
                policy.authorize_audio(SCOPE, identity),
                Err(Refusal::Forbidden)
            );
            let mut line = policy
                .line(SCOPE, HOST, Kind::Final, "hello", Redaction::Cleared, 0)
                .unwrap();
            assert_eq!(line.for_viewer(identity), Ok("hello"));
            assert_eq!(line.for_viewer(Identity::Guest(9)), Err(Refusal::Forbidden));
            assert!(line.transcript(LegalHold::Active).unwrap().is_none());
            assert!(line.take_translation().is_none());
            roster.push(guest);
        }
        for id in 2..=MAX_GUESTS {
            roster.push(Participant {
                identity: Identity::Guest(i64::try_from(id).unwrap()),
                role: Role::PublicGuest,
                room: SCOPE.room,
            });
        }
        assert_eq!(
            LiveCaptionPolicy::enable(GRANT, HOST, options, &roster).err(),
            Some(Refusal::Capacity)
        );
        roster.pop();
        assert!(LiveCaptionPolicy::enable(GRANT, HOST, options, &roster).is_ok());
    }

    #[test]
    fn translation_requires_the_original_speaker_and_round() {
        let mut policy = live(BOTH, &ROSTER);
        let wrong_speaker = translation(&mut policy, HOST, 1);
        assert_eq!(
            emit(&mut policy, MEMBER, wrong_speaker, 2),
            Err(Refusal::Forbidden)
        );

        let stale = translation(&mut policy, HOST, 3);
        assert_eq!(policy.revoke(), State::Stopped);
        let scope = Scope {
            generation: 3,
            ..SCOPE
        };
        let mut next =
            LiveCaptionPolicy::enable(MeetingGrant { scope, ..GRANT }, HOST, BOTH, &ROSTER)
                .unwrap();
        for actor in [HOST, MEMBER] {
            next.consent(scope, actor, Consent::Grant(BOTH)).unwrap();
        }
        assert_eq!(
            next.line(scope, HOST, stale, "late", Redaction::Cleared, 4)
                .err(),
            Some(Refusal::WrongScope)
        );
    }

    #[test]
    fn only_finals_can_be_translated_or_persisted_and_hold_blocks_expiry() {
        let mut policy = live(BOTH, &ROSTER);
        for kind in [Kind::Partial, translation(&mut policy, MEMBER, 0)] {
            let mut line = policy
                .line(SCOPE, MEMBER, kind, "bonjour", Redaction::Cleared, 1)
                .unwrap();
            assert_eq!(line.for_viewer(HOST), Ok("bonjour"));
            assert!(line.transcript(LegalHold::Active).unwrap().is_none());
            assert!(line.take_translation().is_none());
        }
        let line = policy
            .line(SCOPE, MEMBER, Kind::Final, "hello", Redaction::Cleared, 2)
            .unwrap();
        assert_eq!(
            line.transcript(LegalHold::default()).err(),
            Some(Refusal::UnknownHold)
        );
        let normal = line.transcript(LegalHold::Clear).unwrap().unwrap();
        assert_eq!(normal.text, "hello");
        assert_eq!(normal.disposition, Disposition::ExpireAfter { days: 30 });
        let held = line.transcript(LegalHold::Active).unwrap().unwrap();
        assert_eq!(
            held.disposition,
            Disposition::PreserveUntilReleased { original_days: 30 }
        );
    }

    #[test]
    fn masking_precedes_every_destination() {
        let mut policy = live(BOTH, &ROSTER);
        for (text, review) in [
            ("private", Redaction::default()),
            ("name@example.test", Redaction::Cleared),
            ("123 4567", Redaction::Cleared),
            ("BEARER value", Redaction::Cleared),
        ] {
            let mut line = policy
                .line(SCOPE, HOST, Kind::Final, text, review, 0)
                .unwrap();
            assert_eq!(line.for_viewer(MEMBER), Ok("[redacted]"));
            assert!(line.take_translation().is_none());
            assert_eq!(
                line.transcript(LegalHold::Active).unwrap().unwrap().text,
                "[redacted]"
            );
        }
        let pending = translation(&mut policy, HOST, 0);
        let translated = policy
            .line(SCOPE, HOST, pending, "private", Redaction::Mask, 1)
            .unwrap();
        assert_eq!(translated.for_viewer(MEMBER), Ok("[redacted]"));
    }

    #[test]
    fn enforces_utf8_byte_ceiling_and_single_line_before_charging() {
        let mut policy = live(Options::default(), &ROSTER);
        let full = "é".repeat(MAX_LINE_BYTES / 2);
        for text in [
            "",
            " ",
            "\0",
            "\u{fe0f}",
            "a\nb",
            "a\rb",
            "a\u{2028}b",
            "a\u{202e}b",
            &format!("{full}x"),
        ] {
            assert_eq!(
                policy
                    .line(SCOPE, HOST, Kind::Final, text, Redaction::Mask, 1)
                    .err(),
                Some(Refusal::InvalidLine)
            );
        }
        let line = policy
            .line(SCOPE, HOST, Kind::Final, &full, Redaction::Cleared, 1)
            .unwrap();
        assert_eq!(line.for_viewer(HOST), Ok(full.as_str()));
        assert!(line.transcript(LegalHold::Clear).unwrap().is_none());
    }

    #[test]
    fn invisible_formatting_is_rejected_before_charging_or_translation() {
        let mut policy = live(BOTH, &ROSTER);
        for ch in ['\u{061c}', '\u{feff}']
            .into_iter()
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2060}'..='\u{2069}')
        {
            let text = format!("a{ch}b");
            assert_eq!(
                policy
                    .line(SCOPE, HOST, Kind::Final, &text, Redaction::Cleared, 1)
                    .err(),
                Some(Refusal::InvalidLine),
                "{ch:?}"
            );
        }
        let permit = translation(&mut policy, HOST, 1);
        assert_eq!(
            policy
                .line(SCOPE, HOST, permit, "a\u{200b}b", Redaction::Cleared, 1)
                .err(),
            Some(Refusal::InvalidLine)
        );
    }

    #[test]
    fn rate_limited_line_cannot_reopen_another_speakers_expired_window() {
        let mut policy = live(BOTH, &ROSTER);
        for (speaker, at) in [(HOST, 0), (MEMBER, 1)] {
            for _ in 0..MAX_LINES_PER_SPEAKER_PER_SECOND {
                assert_eq!(emit(&mut policy, speaker, Kind::Final, at), Ok(()));
            }
        }
        assert_eq!(
            emit(&mut policy, MEMBER, Kind::Final, 1000),
            Err(Refusal::RateLimited)
        );
        assert_eq!(
            emit(&mut policy, HOST, Kind::Final, 999),
            Err(Refusal::ClockRegression)
        );
        assert_eq!(emit(&mut policy, HOST, Kind::Final, 1000), Ok(()));
    }

    #[test]
    fn sliding_limits_are_shared_and_clock_arithmetic_does_not_wrap() {
        let roster: Vec<_> = (1..=5)
            .map(|id| Participant {
                identity: Identity::User(id),
                role: if id == 1 { Role::Host } else { Role::Member },
                room: SCOPE.room,
            })
            .collect();
        let mut policy = live(BOTH, &roster);
        for seat in roster.iter().take(4) {
            let pending = translation(&mut policy, seat.identity, 900);
            for _ in 1..MAX_LINES_PER_SPEAKER_PER_SECOND {
                emit(&mut policy, seat.identity, Kind::Partial, 900).unwrap();
            }
            assert_eq!(
                emit(&mut policy, seat.identity, pending, 900),
                Err(Refusal::RateLimited)
            );
        }
        assert_eq!(
            emit(&mut policy, Identity::User(5), Kind::Final, 1899),
            Err(Refusal::RateLimited)
        );
        assert_eq!(
            emit(&mut policy, HOST, Kind::Final, 899),
            Err(Refusal::ClockRegression)
        );
        emit(&mut policy, HOST, Kind::Final, 1900).unwrap();
        emit(&mut policy, HOST, Kind::Final, u64::MAX).unwrap();
        assert_eq!(
            emit(&mut policy, HOST, Kind::Final, 0),
            Err(Refusal::ClockRegression)
        );
    }
}
