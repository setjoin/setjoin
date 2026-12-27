//! D05 playback planning for one slide. All timestamps use the caller's
//! monotonic millisecond clock. No package I/O, audio playback or timers.
#![forbid(unsafe_code)]

use setjoin_presentation_format::media::{Codec, MAX_MEDIA_PART_BYTES};
use setjoin_presentation_format::{SlideTransition, SoundAction, TransitionError};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlaybackPreferences {
    pub mute: bool,
    pub reduced_motion: bool,
}

/// The host resolves the relationship on this slide only. Supply the codec
/// from media preflight of these exact bytes, never from the declared MIME.
#[derive(Debug, Clone, Copy)]
pub enum SoundSource<'a> {
    Embedded { bytes: &'a [u8], codec: Codec },
    External,
}

#[derive(Debug, Clone, Copy)]
pub struct SoundBinding<'a> {
    pub rel_id: &'a str,
    pub sha256: &'a str,
    pub mime: &'a str,
    pub source: SoundSource<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoundCue<'a> {
    None,
    StopPrevious,
    /// Replaces any previous sound. Cancellation, slide exit and show exit
    /// always stop playback, including on slides without an advance timer.
    Start {
        sha256: &'a str,
        mime: &'a str,
        loop_until_exit: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    UnknownTransition,
    InvalidTransition(TransitionError),
    InvalidSoundBinding,
    ExternalSound,
    InvalidSoundMime,
    InvalidSoundDigest,
    TimeOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaybackPlan<'a> {
    pub ready_at_ms: u64,
    pub advance_on_click: bool,
    pub auto_advance_at_ms: Option<u64>,
    pub sound: SoundCue<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advance {
    Click(u64),
    Timer(u64),
}

impl PlaybackPlan<'_> {
    /// Resolve one slide's first eligible click and timer. A click during
    /// the effect belongs to transition cancellation. Click wins exact ties.
    /// Discard the plan on advance, cancellation or exit.
    pub fn advance_due(&self, now_ms: u64, click_at_ms: Option<u64>) -> Option<Advance> {
        let timer = self.auto_advance_at_ms.filter(|&at| at <= now_ms);
        let click = click_at_ms
            .filter(|&at| self.advance_on_click && at >= self.ready_at_ms && at <= now_ms);
        match (click, timer) {
            (Some(at), Some(deadline)) if deadline < at => Some(Advance::Timer(deadline)),
            (Some(at), _) => Some(Advance::Click(at)),
            (None, deadline) => deadline.map(Advance::Timer),
        }
    }
}

/// Validate author settings even when playback preferences suppress them.
/// D05 validates the unsigned delay through 86,400,000 ms inclusive. Both
/// triggers disabled means hold the slide until explicit navigation.
pub fn validate<'a>(
    transition: &SlideTransition,
    binding: Option<SoundBinding<'a>>,
    preferences: PlaybackPreferences,
    started_at_ms: u64,
) -> Result<PlaybackPlan<'a>, Error> {
    if transition.is_unknown() {
        return Err(Error::UnknownTransition);
    }
    transition.validate().map_err(Error::InvalidTransition)?;
    let sound = validate_sound(&transition.sound, binding)?;
    let duration = if preferences.reduced_motion {
        0
    } else {
        transition.effective_duration_ms()
    };
    let ready_at_ms = started_at_ms
        .checked_add(u64::from(duration))
        .ok_or(Error::TimeOverflow)?;
    let auto_advance_at_ms = transition
        .advance_after_ms
        .map(|delay| {
            ready_at_ms
                .checked_add(u64::from(delay))
                .ok_or(Error::TimeOverflow)
        })
        .transpose()?;
    Ok(PlaybackPlan {
        ready_at_ms,
        advance_on_click: transition.advance_on_click,
        auto_advance_at_ms,
        sound: if preferences.mute {
            SoundCue::StopPrevious
        } else {
            sound
        },
    })
}

fn validate_sound<'a>(
    action: &SoundAction,
    binding: Option<SoundBinding<'a>>,
) -> Result<SoundCue<'a>, Error> {
    // Only StartSound can loop. An endSnd must never carry a payload.
    let Some(binding) = binding else {
        return match action {
            SoundAction::None => Ok(SoundCue::None),
            SoundAction::StopPreviousSound => Ok(SoundCue::StopPrevious),
            SoundAction::StartSound { .. } => Err(Error::InvalidSoundBinding),
        };
    };
    let SoundAction::StartSound {
        rel_id,
        name,
        loop_sound,
    } = action
    else {
        return Err(Error::InvalidSoundBinding);
    };
    let SoundSource::Embedded { bytes, codec } = binding.source else {
        return Err(Error::ExternalSound);
    };
    if rel_id.contains([':', '/', '\\'])
        || name.as_ref().is_some_and(|s| s.contains([':', '/', '\\']))
    {
        return Err(Error::ExternalSound);
    }
    if rel_id != binding.rel_id || bytes.is_empty() || bytes.len() > MAX_MEDIA_PART_BYTES {
        return Err(Error::InvalidSoundBinding);
    }
    if !matches!(
        (binding.mime, codec),
        ("audio/wav" | "audio/x-wav" | "audio/wave", Codec::PcmWav) | ("audio/mp4", Codec::AacLc)
    ) {
        return Err(Error::InvalidSoundMime);
    }
    if binding.sha256.len() != 64 || binding.sha256 != crate::token_hash_bytes(bytes) {
        return Err(Error::InvalidSoundDigest);
    }
    Ok(SoundCue::Start {
        sha256: binding.sha256,
        mime: binding.mime,
        loop_until_exit: *loop_sound,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_presentation_format::{TransitionEffect, MAX_ADVANCE_AFTER_MS};

    const DEFAULT: PlaybackPreferences = PlaybackPreferences {
        mute: false,
        reduced_motion: false,
    };
    // One millisecond of mono PCM silence at 8 kHz.
    const WAV: &[u8] = b"RIFF\x2c\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\
        \x40\x1f\0\0\x40\x1f\0\0\x01\0\x08\0data\x08\0\0\0\
        \x80\x80\x80\x80\x80\x80\x80\x80";
    const SOUND: SoundBinding<'static> = SoundBinding {
        rel_id: "rId2",
        sha256: "08662970568d4e2cf49988067bee006f7e8ded8c4cd93f4aa6ef4211b891d8af",
        mime: "audio/wav",
        source: SoundSource::Embedded {
            bytes: WAV,
            codec: Codec::PcmWav,
        },
    };

    fn start(loop_sound: bool) -> SlideTransition {
        SlideTransition::new(TransitionEffect::Dissolve)
            .with_duration_ms(50)
            .with_sound(SoundAction::StartSound {
                rel_id: SOUND.rel_id.into(),
                name: Some("chime.wav".into()),
                loop_sound,
            })
    }

    #[test]
    fn click_only_and_hold_never_invent_a_deadline() -> Result<(), Error> {
        let slide = SlideTransition::none();
        let plan = validate(&slide, None, DEFAULT, 20)?;
        assert_eq!(plan.auto_advance_at_ms, None);
        assert_eq!(plan.advance_due(u64::MAX, None), None);
        assert_eq!(plan.advance_due(20, Some(20)), Some(Advance::Click(20)));
        let hold = validate(&slide.with_advance_on_click(false), None, DEFAULT, 20)?;
        assert_eq!(hold.advance_due(u64::MAX, Some(20)), None);
        Ok(())
    }

    #[test]
    fn timer_only_includes_zero_and_one_day() -> Result<(), Error> {
        let slide = SlideTransition::none().with_advance_on_click(false);
        for delay in [0, 86_400_000] {
            let timed = slide.clone().with_advance_after_ms(delay);
            let plan = validate(&timed, None, DEFAULT, 1)?;
            let due = 1 + u64::from(delay);
            assert_eq!(plan.auto_advance_at_ms, Some(due));
            assert_eq!(plan.advance_due(due - 1, Some(1)), None);
            assert_eq!(plan.advance_due(due, Some(1)), Some(Advance::Timer(due)));
        }
        for delay in [MAX_ADVANCE_AFTER_MS + 1, u32::MAX] {
            let timed = slide.clone().with_advance_after_ms(delay);
            assert_eq!(
                validate(&timed, None, DEFAULT, 0),
                Err(Error::InvalidTransition(
                    TransitionError::InvalidAdvanceAfterMs(delay)
                ))
            );
        }
        Ok(())
    }

    #[test]
    fn earliest_eligible_trigger_wins_even_on_late_poll() -> Result<(), Error> {
        let slide = SlideTransition::new(TransitionEffect::Dissolve)
            .with_duration_ms(50)
            .with_advance_after_ms(10);
        let plan = validate(&slide, None, DEFAULT, 100)?;
        assert_eq!(plan.ready_at_ms, 150);
        assert_eq!(plan.auto_advance_at_ms, Some(160));
        assert_eq!(plan.advance_due(159, Some(149)), None);
        assert_eq!(plan.advance_due(159, Some(160)), None);
        assert_eq!(plan.advance_due(200, Some(150)), Some(Advance::Click(150)));
        assert_eq!(plan.advance_due(200, Some(160)), Some(Advance::Click(160)));
        assert_eq!(plan.advance_due(200, Some(161)), Some(Advance::Timer(160)));
        assert_eq!(plan.advance_due(160, None), Some(Advance::Timer(160)));
        Ok(())
    }

    #[test]
    fn checks_both_clock_additions() -> Result<(), Error> {
        let slide = SlideTransition::none()
            .with_duration_ms(1)
            .with_advance_after_ms(1);
        for start in [u64::MAX, u64::MAX - 1] {
            assert_eq!(
                validate(&slide, None, DEFAULT, start),
                Err(Error::TimeOverflow)
            );
        }
        let plan = validate(&slide, None, DEFAULT, u64::MAX - 2)?;
        assert_eq!(plan.auto_advance_at_ms, Some(u64::MAX));
        Ok(())
    }

    #[test]
    fn only_a_bound_start_can_loop() -> Result<(), Error> {
        for looping in [false, true] {
            let slide = start(looping);
            assert_eq!(
                validate(&slide, None, DEFAULT, 0),
                Err(Error::InvalidSoundBinding)
            );
            assert_eq!(
                validate(&slide, Some(SOUND), DEFAULT, 0)?.sound,
                SoundCue::Start {
                    sha256: SOUND.sha256,
                    mime: SOUND.mime,
                    loop_until_exit: looping,
                }
            );
        }
        let stop = SlideTransition::none().with_sound(SoundAction::StopPreviousSound);
        assert_eq!(
            validate(&stop, None, DEFAULT, 0)?.sound,
            SoundCue::StopPrevious
        );
        for slide in [stop, SlideTransition::none()] {
            assert_eq!(
                validate(&slide, Some(SOUND), DEFAULT, 0),
                Err(Error::InvalidSoundBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_substitution_and_external_sources_even_when_muted() {
        fn reject(bad: SoundBinding<'_>, error: Error) {
            let muted = PlaybackPreferences {
                mute: true,
                ..DEFAULT
            };
            assert_eq!(validate(&start(true), Some(bad), muted, 0), Err(error));
        }

        reject(
            SoundBinding {
                rel_id: "rId3",
                ..SOUND
            },
            Error::InvalidSoundBinding,
        );
        for sha256 in ["abc", &"a".repeat(64), &SOUND.sha256.to_ascii_uppercase()] {
            reject(SoundBinding { sha256, ..SOUND }, Error::InvalidSoundDigest);
        }
        for mime in ["audio/mp4", "video/mp4", "audio/wav;url=https://host"] {
            reject(SoundBinding { mime, ..SOUND }, Error::InvalidSoundMime);
        }
        reject(
            SoundBinding {
                source: SoundSource::External,
                ..SOUND
            },
            Error::ExternalSound,
        );
    }

    #[test]
    fn rejects_urls_in_relationship_ids_and_sound_names() {
        for url in [
            "https://host/a.wav",
            "//host/a",
            "file:///a",
            "data:audio/wav,abc",
        ] {
            let linked = SlideTransition::none().with_sound(SoundAction::StartSound {
                rel_id: url.into(),
                name: None,
                loop_sound: false,
            });
            let bad = SoundBinding {
                rel_id: url,
                ..SOUND
            };
            assert_eq!(
                validate(&linked, Some(bad), DEFAULT, 0),
                Err(Error::ExternalSound)
            );
            let named = SlideTransition::none().with_sound(SoundAction::StartSound {
                rel_id: SOUND.rel_id.into(),
                name: Some(url.into()),
                loop_sound: false,
            });
            assert_eq!(
                validate(&named, Some(SOUND), DEFAULT, 0),
                Err(Error::ExternalSound)
            );
        }
    }

    #[test]
    fn reduced_motion_still_validates_the_original_effect() {
        let prefs = PlaybackPreferences {
            reduced_motion: true,
            ..DEFAULT
        };
        let invalid = SlideTransition::none().with_duration_ms(0);
        assert_eq!(
            validate(&invalid, None, prefs, 0),
            Err(Error::InvalidTransition(
                TransitionError::InvalidDurationMs(0)
            ))
        );
        let opaque = SlideTransition::new(TransitionEffect::Unknown {
            raw_xml: "<p:transition/>".into(),
            namespace_hints: Vec::new(),
        });
        assert_eq!(
            validate(&opaque, None, prefs, 0),
            Err(Error::UnknownTransition)
        );
    }

    #[test]
    fn preferences_are_independent_and_leave_author_settings_intact() -> Result<(), Error> {
        let slide = start(true).with_advance_after_ms(25);
        let original = slide.clone();
        for mute in [false, true] {
            for reduced_motion in [false, true] {
                let prefs = PlaybackPreferences {
                    mute,
                    reduced_motion,
                };
                let plan = validate(&slide, Some(SOUND), prefs, 100)?;
                assert_eq!(
                    plan.auto_advance_at_ms,
                    Some(if reduced_motion { 125 } else { 175 })
                );
                assert_eq!(plan.sound == SoundCue::StopPrevious, mute);
                assert_eq!(slide, original);
            }
        }
        Ok(())
    }
}
