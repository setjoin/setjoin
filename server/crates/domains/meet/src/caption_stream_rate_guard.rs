//! Keep one guard per verified tenant, caption round and speaker. Share it
//! across tracks, retries and reconnects. Discard it when the round ends.
//! Serialize admission with consent changes and use the tenant's current
//! policy and server clock. Never derive authority from the ASR payload.
//!
//! Check each single-line chunk once before LiveCaptionPolicy::line. Admission
//! charges the stream even if later publication fails. Viewer authorization,
//! redaction and the room-wide budget still belong to the publication policy.
#![forbid(unsafe_code)]

use super::live_caption_policy::{
    LiveCaptionPolicy, Refusal, Scope as Round, MAX_LINES_PER_SPEAKER_PER_SECOND, MAX_LINE_BYTES,
};
use super::rtc_session_policy::Identity;

const WINDOW_MS: u64 = 1_000;
/// At most one second's worth of forward progress, including from initial zero.
pub const MAX_SEQUENCE_STEP: u64 = 8;
/// Four full-sized lines or up to eight shorter chunks in a rolling second.
pub const MAX_BYTES_PER_SECOND: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    /// Includes meeting ID, room and consent generation.
    pub round: Round,
    pub speaker: Identity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Consent(Refusal),
    InvalidTime,
    InvalidSequence,
    SequenceGap,
    InvalidText,
    ChunkTooLarge,
    RateLimited,
    ByteLimit,
}

#[derive(Clone, Copy)]
struct Charge {
    at_ms: u64,
    bytes: usize,
}

pub struct CaptionStreamRateGuard {
    scope: Scope,
    last_sequence: u64,
    recent: [Option<Charge>; MAX_LINES_PER_SPEAKER_PER_SECOND],
}

impl CaptionStreamRateGuard {
    /// Bind to the authenticated speaker, independently of incoming chunks.
    pub fn new(scope: Scope) -> Result<Self, Denial> {
        if scope.tenant_id <= 0
            || scope.round.meeting_id <= 0
            || scope.round.room == 0
            || scope.round.generation == 0
            || !matches!(scope.speaker, Identity::User(1..))
        {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            scope,
            last_sequence: 0,
            recent: [None; MAX_LINES_PER_SPEAKER_PER_SECOND],
        })
    }

    /// Sequences are positive and never reset on window expiry. Use the same
    /// sequence for a retry after refusal. No caption text survives this call.
    pub fn admit(
        &mut self,
        policy: &LiveCaptionPolicy,
        scope: Scope,
        sequence: u64,
        text: &str,
        now_ms: i64,
    ) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        policy
            .authorize_audio(scope.round, scope.speaker)
            .map_err(Denial::Consent)?;
        let now_ms = u64::try_from(now_ms).map_err(|_| Denial::InvalidTime)?;
        match sequence.checked_sub(self.last_sequence) {
            None | Some(0) => return Err(Denial::InvalidSequence),
            Some(step) if step > MAX_SEQUENCE_STEP => return Err(Denial::SequenceGap),
            _ => {}
        }
        if text.len() > MAX_LINE_BYTES {
            return Err(Denial::ChunkTooLarge);
        }
        if !crate::has_visible_text(text) || text.chars().any(forbidden) {
            return Err(Denial::InvalidText);
        }

        // One slot per accepted chunk in (now - 1000 ms, now]. Check every
        // resident timestamp before replacing even an expired slot.
        let mut available = None;
        let mut bytes = text.len();
        for slot in &mut self.recent {
            if let Some(charge) = slot {
                let age = now_ms
                    .checked_sub(charge.at_ms)
                    .ok_or(Denial::InvalidTime)?;
                if age < WINDOW_MS {
                    bytes = bytes.checked_add(charge.bytes).ok_or(Denial::ByteLimit)?;
                    continue;
                }
            }
            available = Some(slot);
        }
        let slot = available.ok_or(Denial::RateLimited)?;
        if bytes > MAX_BYTES_PER_SECOND {
            return Err(Denial::ByteLimit);
        }
        *slot = Some(Charge {
            at_ms: now_ms,
            bytes: text.len(),
        });
        self.last_sequence = sequence;
        Ok(())
    }
}

fn forbidden(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_caption_policy::{Consent, MeetingGrant, Options, Participant, State};
    use crate::rtc_session_policy::Role;

    const HOST: Identity = Identity::User(1);
    const MEMBER: Identity = Identity::User(2);
    const GUEST: Identity = Identity::User(3);
    const ROUND: Round = Round {
        meeting_id: 7,
        room: 11,
        generation: 2,
    };
    const SCOPE: Scope = Scope {
        tenant_id: 9,
        round: ROUND,
        speaker: HOST,
    };

    fn pending() -> Result<LiveCaptionPolicy, Denial> {
        let grant = MeetingGrant {
            scope: ROUND,
            feature_enabled: true,
            meeting_enabled: true,
            allow_translation: false,
            allow_transcript: false,
            allow_guest_viewing: true,
        };
        let roster = [
            (HOST, Role::Host),
            (MEMBER, Role::Member),
            (GUEST, Role::GuestAccount),
        ]
        .map(|(identity, role)| Participant {
            room: ROUND.room,
            identity,
            role,
        });
        LiveCaptionPolicy::enable(grant, HOST, Options::default(), &roster).map_err(Denial::Consent)
    }

    fn activate(policy: &mut LiveCaptionPolicy) -> Result<(), Denial> {
        for actor in [HOST, MEMBER, GUEST] {
            policy
                .consent(ROUND, actor, Consent::Grant(Options::default()))
                .map_err(Denial::Consent)?;
        }
        assert_eq!(policy.state(), State::Live);
        Ok(())
    }

    fn live() -> Result<LiveCaptionPolicy, Denial> {
        let mut policy = pending()?;
        activate(&mut policy)?;
        Ok(policy)
    }

    #[test]
    fn checks_current_consent_before_inspecting_every_chunk() -> Result<(), Denial> {
        let mut policy = pending()?;
        let mut guard = CaptionStreamRateGuard::new(SCOPE)?;
        assert_eq!(
            guard.admit(&policy, SCOPE, 1, "", 0),
            Err(Denial::Consent(Refusal::ConsentRequired))
        );
        activate(&mut policy)?;
        guard.admit(&policy, SCOPE, 1, "ok", 0)?;
        policy
            .consent(ROUND, MEMBER, Consent::Withdraw)
            .map_err(Denial::Consent)?;
        assert_eq!(
            guard.admit(&policy, SCOPE, 2, "ok", 1),
            Err(Denial::Consent(Refusal::Stopped))
        );
        assert_eq!(guard.last_sequence, 1);
        Ok(())
    }

    #[test]
    fn rejects_invalid_bindings_and_unauthorized_speakers() -> Result<(), Denial> {
        for id in [-1, 0] {
            for scope in [
                Scope {
                    tenant_id: id,
                    ..SCOPE
                },
                Scope {
                    round: Round {
                        meeting_id: id,
                        ..ROUND
                    },
                    ..SCOPE
                },
                Scope {
                    speaker: Identity::User(id),
                    ..SCOPE
                },
            ] {
                assert_eq!(
                    CaptionStreamRateGuard::new(scope).err(),
                    Some(Denial::InvalidScope)
                );
            }
        }
        for scope in [
            Scope {
                round: Round { room: 0, ..ROUND },
                ..SCOPE
            },
            Scope {
                round: Round {
                    generation: 0,
                    ..ROUND
                },
                ..SCOPE
            },
            Scope {
                speaker: Identity::Guest(1),
                ..SCOPE
            },
        ] {
            assert_eq!(
                CaptionStreamRateGuard::new(scope).err(),
                Some(Denial::InvalidScope)
            );
        }
        let policy = live()?;
        for speaker in [GUEST, Identity::User(4)] {
            let scope = Scope { speaker, ..SCOPE };
            let mut guard = CaptionStreamRateGuard::new(scope)?;
            assert_eq!(
                guard.admit(&policy, scope, 1, "ok", 0),
                Err(Denial::Consent(Refusal::Forbidden))
            );
        }
        Ok(())
    }

    #[test]
    fn binds_the_track_and_the_live_policy_to_the_exact_round() -> Result<(), Denial> {
        let policy = live()?;
        let mut guard = CaptionStreamRateGuard::new(SCOPE)?;
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                speaker: MEMBER,
                ..SCOPE
            },
        ] {
            assert_eq!(
                guard.admit(&policy, scope, 1, "ok", 0),
                Err(Denial::InvalidScope)
            );
        }
        for round in [
            Round {
                meeting_id: 8,
                ..ROUND
            },
            Round { room: 10, ..ROUND },
            Round {
                generation: 1,
                ..ROUND
            },
        ] {
            let scope = Scope { round, ..SCOPE };
            assert_eq!(
                guard.admit(&policy, scope, 1, "ok", 0),
                Err(Denial::InvalidScope)
            );
            let mut other = CaptionStreamRateGuard::new(scope)?;
            assert_eq!(
                other.admit(&policy, scope, 1, "ok", 0),
                Err(Denial::Consent(Refusal::WrongScope))
            );
        }
        guard.admit(&policy, SCOPE, 1, "ok", 0)
    }

    #[test]
    fn bounds_first_and_later_steps_and_never_wraps_or_resets() -> Result<(), Denial> {
        let policy = live()?;
        let mut guard = CaptionStreamRateGuard::new(SCOPE)?;
        let mut send = |seq, at| guard.admit(&policy, SCOPE, seq, "ok", at);
        assert_eq!(send(0, 0), Err(Denial::InvalidSequence));
        assert_eq!(send(MAX_SEQUENCE_STEP + 1, 0), Err(Denial::SequenceGap));
        send(MAX_SEQUENCE_STEP, 0)?;
        for seq in [1, MAX_SEQUENCE_STEP] {
            assert_eq!(send(seq, 5_000), Err(Denial::InvalidSequence));
        }
        assert_eq!(send(MAX_SEQUENCE_STEP * 2 + 1, 1), Err(Denial::SequenceGap));
        assert_eq!(send(u64::MAX, 1), Err(Denial::SequenceGap));
        send(MAX_SEQUENCE_STEP * 2, 1)?;
        guard.last_sequence = u64::MAX - 1;
        guard.admit(&policy, SCOPE, u64::MAX, "ok", 2)?;
        assert_eq!(
            guard.admit(&policy, SCOPE, 1, "ok", 3),
            Err(Denial::InvalidSequence)
        );
        Ok(())
    }

    #[test]
    fn rolling_slots_expire_individually_and_speakers_are_independent() -> Result<(), Denial> {
        let policy = live()?;
        let mut guard = CaptionStreamRateGuard::new(SCOPE)?;
        guard.admit(&policy, SCOPE, 1, "ok", 900)?;
        for seq in 2..=8 {
            guard.admit(&policy, SCOPE, seq, "ok", 950)?;
        }
        let member = Scope {
            speaker: MEMBER,
            ..SCOPE
        };
        let mut second = CaptionStreamRateGuard::new(member)?;
        second.admit(&policy, member, 1, "ok", 950)?;
        assert_eq!(
            guard.admit(&policy, SCOPE, 9, "ok", 1_899),
            Err(Denial::RateLimited)
        );
        guard.admit(&policy, SCOPE, 9, "ok", 1_900)?;
        assert_eq!(
            guard.admit(&policy, SCOPE, 10, "ok", 1_949),
            Err(Denial::RateLimited)
        );
        guard.admit(&policy, SCOPE, 10, "ok", 1_950)
    }

    #[test]
    fn measures_original_utf8_bytes_per_chunk_and_rolling_second() -> Result<(), Denial> {
        let policy = live()?;
        let mut guard = CaptionStreamRateGuard::new(SCOPE)?;
        let full = "🦀".repeat(MAX_LINE_BYTES / 4);
        assert_eq!(
            guard.admit(&policy, SCOPE, 1, &format!("{full} "), 0),
            Err(Denial::ChunkTooLarge)
        );
        guard.admit(&policy, SCOPE, 1, &full, 0)?;
        for seq in 2..=4 {
            guard.admit(&policy, SCOPE, seq, &full, 1)?;
        }
        assert_eq!(
            guard.admit(&policy, SCOPE, 5, "a", 999),
            Err(Denial::ByteLimit)
        );
        guard.admit(&policy, SCOPE, 5, &full, 1_000)?;
        assert_eq!(
            guard.admit(&policy, SCOPE, 6, "a", 1_000),
            Err(Denial::ByteLimit)
        );
        guard.admit(&policy, SCOPE, 6, "é", 1_001)
    }

    #[test]
    fn over_budget_attempt_cannot_expire_an_earlier_charge() -> Result<(), Denial> {
        let policy = live()?;
        let mut guard = CaptionStreamRateGuard::new(SCOPE)?;
        guard.admit(&policy, SCOPE, 1, "a", 0)?;
        let almost_full = "a".repeat(MAX_LINE_BYTES - 1);
        for seq in 2..=5 {
            guard.admit(&policy, SCOPE, seq, &almost_full, 1)?;
        }
        // At 1000 ms there are four bytes free. At 999 ms there are three.
        // A refusal must advance neither the clock nor the window.
        for (at, text) in [(1_000, "12345"), (999, "1234")] {
            assert_eq!(
                guard.admit(&policy, SCOPE, 6, text, at),
                Err(Denial::ByteLimit)
            );
        }
        guard.admit(&policy, SCOPE, 6, "123", 999)
    }

    #[test]
    fn rejects_blank_lines_controls_and_bidi_without_echoing_or_charging() -> Result<(), Denial> {
        let policy = live()?;
        let mut guard = CaptionStreamRateGuard::new(SCOPE)?;
        for text in ["", " \u{3000} ", "\u{fe0f}"] {
            assert_eq!(
                guard.admit(&policy, SCOPE, 1, text, 0),
                Err(Denial::InvalidText)
            );
        }
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{061c}', '\u{feff}'])
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
        {
            let text = format!("private{ch}line");
            let result = guard.admit(&policy, SCOPE, 1, &text, 0);
            assert!(!format!("{result:?}").contains("private"));
            assert_eq!(result, Err(Denial::InvalidText));
        }
        assert!(guard.recent.iter().all(Option::is_none));
        guard.admit(&policy, SCOPE, 1, "你好 مرحبا", 0)
    }

    #[test]
    fn time_checks_precede_replacement_and_work_at_clock_ceiling() -> Result<(), Denial> {
        let policy = live()?;
        let mut guard = CaptionStreamRateGuard::new(SCOPE)?;
        let mut send = |seq, at| guard.admit(&policy, SCOPE, seq, "ok", at);
        assert_eq!(send(1, -1), Err(Denial::InvalidTime));
        send(1, 0)?;
        send(2, 500)?;
        assert_eq!(send(3, 499), Err(Denial::InvalidTime));
        send(3, i64::MAX)?;
        assert_eq!(send(4, i64::MAX - 1), Err(Denial::InvalidTime));
        send(4, i64::MAX)
    }
}
