//! In-memory admission for single-speaker tracks. Keep one guard for the
//! entire meeting, including all recordings and reconnects. Supply the trusted
//! roster, measured encoder settings and actual encoded byte counts. Serialize
//! consent changes with admission and hold the live grant through each write.
//! Only a successful admission permits that chunk. The caller owns media I/O,
//! including stopping capture and discarding queued audio on withdrawal.
#![forbid(unsafe_code)]

use crate::transcript_retention_plan::{Consent, MAX_PARTICIPANTS};
use setjoin_contracts::ids::{ActorId, MeetingId, RecordingId};

pub const MAX_TRACKS: usize = MAX_PARTICIPANTS;

#[derive(Clone, Copy)]
pub struct MeetingPolicy {
    pub tenant_id: i64,
    pub meeting: MeetingId,
    /// Lifetime count of distinct (recording, track ID) pairs, 1..=MAX_TRACKS.
    pub max_tracks: usize,
    /// Positive BIGINT limit on cumulative encoded audio across all tracks.
    pub max_bytes: u64,
}

/// One authenticated participant's recording-specific consent scope.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub tenant_id: i64,
    pub meeting: MeetingId,
    pub recording: RecordingId,
    pub actor: ActorId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Opus,
    AacLc,
}

impl TryFrom<&str> for Codec {
    type Error = GuardError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        name.parse()
    }
}

impl std::str::FromStr for Codec {
    type Err = GuardError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "opus" => Ok(Self::Opus),
            "aac-lc" => Ok(Self::AacLc),
            _ => Err(GuardError::UnsupportedCodec),
        }
    }
}

/// Mono or stereo. Opus allows 16/24/48 kHz from 16 kbps per channel.
/// AAC-LC allows 44.1/48 kHz from 32 kbps per channel. Both cap at
/// 256 kbps per channel. Bitrate is the encoder target for the whole track.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioFormat {
    pub codec: Codec,
    pub channels: u8,
    pub sample_rate_hz: u32,
    pub bitrate_bps: u32,
}

impl AudioFormat {
    pub fn validate(self) -> Result<(), GuardError> {
        if !matches!(self.channels, 1 | 2) {
            return Err(GuardError::InvalidChannels);
        }
        let floor: u32 = match (self.codec, self.sample_rate_hz) {
            (Codec::Opus, 16_000 | 24_000 | 48_000) => 16_000,
            (Codec::AacLc, 44_100 | 48_000) => 32_000,
            _ => return Err(GuardError::InvalidSampleRate),
        };
        let channels = u32::from(self.channels);
        let min = floor
            .checked_mul(channels)
            .ok_or(GuardError::InvalidBitrate)?;
        let max = 256_000_u32
            .checked_mul(channels)
            .ok_or(GuardError::InvalidBitrate)?;
        if !(min..=max).contains(&self.bitrate_bps) {
            return Err(GuardError::InvalidBitrate);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AudioTrack {
    pub source: Source,
    /// Positive, stable and unique within this recording.
    pub track_id: i64,
    pub format: AudioFormat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardError {
    InvalidPolicy,
    InvalidRoster,
    InvalidScope,
    AllocationFailed,
    UnsupportedCodec,
    InvalidChannels,
    InvalidSampleRate,
    InvalidBitrate,
    InvalidTrackId,
    TrackChanged,
    UnknownConsent,
    ConsentWithdrawn,
    EmptyChunk,
    TrackLimit,
    ByteLimit,
}

struct Participant {
    source: Source,
    withdrawn: bool,
}

pub struct AudioTrackGuard {
    policy: MeetingPolicy,
    participants: Vec<Participant>,
    tracks: Vec<AudioTrack>,
    bytes: u64,
}

impl AudioTrackGuard {
    /// Bind up to MAX_PARTICIPANTS distinct recording/actor pairs. Inclusion
    /// establishes membership only. Every chunk still needs live consent.
    pub fn new(policy: MeetingPolicy, roster: &[Source]) -> Result<Self, GuardError> {
        if policy.tenant_id <= 0
            || !(1..=MAX_TRACKS).contains(&policy.max_tracks)
            || policy.max_bytes == 0
            || i64::try_from(policy.max_bytes).is_err()
        {
            return Err(GuardError::InvalidPolicy);
        }
        if !(1..=MAX_PARTICIPANTS).contains(&roster.len()) {
            return Err(GuardError::InvalidRoster);
        }
        let mut participants: Vec<Participant> = Vec::new();
        participants
            .try_reserve_exact(roster.len())
            .map_err(|_| GuardError::AllocationFailed)?;
        for &source in roster {
            if source.tenant_id != policy.tenant_id || source.meeting != policy.meeting {
                return Err(GuardError::InvalidScope);
            }
            if participants.iter().any(|p| p.source == source) {
                return Err(GuardError::InvalidRoster);
            }
            participants.push(Participant {
                source,
                withdrawn: false,
            });
        }
        let mut tracks = Vec::new();
        tracks
            .try_reserve_exact(policy.max_tracks)
            .map_err(|_| GuardError::AllocationFailed)?;
        Ok(Self {
            policy,
            participants,
            tracks,
            bytes: 0,
        })
    }

    fn participant(&mut self, source: Source) -> Result<&mut Participant, GuardError> {
        self.participants
            .iter_mut()
            .find(|p| p.source == source)
            .ok_or(GuardError::InvalidScope)
    }

    /// Apply a trusted withdrawal immediately, even before the first chunk or
    /// at capacity. Mute every returned track and drop its pending audio.
    /// Repeating the event returns the same targets. No quota is refunded.
    pub fn withdraw_consent(
        &mut self,
        source: Source,
    ) -> Result<impl Iterator<Item = AudioTrack> + '_, GuardError> {
        self.participant(source)?.withdrawn = true;
        Ok(self
            .tracks
            .iter()
            .filter(move |track| track.source == source)
            .copied())
    }

    /// Check the exact track's current ownership, grant and consent in the
    /// callback. Return Unknown if these cannot be verified. A withdrawal
    /// permanently blocks all tracks for that source, even on malformed input.
    /// On ConsentWithdrawn use withdraw_consent to enumerate mute targets.
    pub fn admit_chunk(
        &mut self,
        track: AudioTrack,
        encoded_bytes: u64,
        current_consent: impl FnOnce(AudioTrack) -> Consent,
    ) -> Result<(), GuardError> {
        let participant = self.participant(track.source)?;
        if participant.withdrawn {
            return Err(GuardError::ConsentWithdrawn);
        }
        match current_consent(track) {
            Consent::Unknown => return Err(GuardError::UnknownConsent),
            Consent::Withdrawn => {
                participant.withdrawn = true;
                return Err(GuardError::ConsentWithdrawn);
            }
            Consent::Granted => {}
        }
        if track.track_id <= 0 {
            return Err(GuardError::InvalidTrackId);
        }
        track.format.validate()?;
        if encoded_bytes == 0 {
            return Err(GuardError::EmptyChunk);
        }
        let total = self
            .bytes
            .checked_add(encoded_bytes)
            .filter(|&bytes| bytes <= self.policy.max_bytes)
            .ok_or(GuardError::ByteLimit)?;
        let existing = self
            .tracks
            .iter()
            .find(|t| t.source.recording == track.source.recording && t.track_id == track.track_id);
        match existing {
            Some(original) if *original != track => return Err(GuardError::TrackChanged),
            Some(_) => {}
            None if self.tracks.len() >= self.policy.max_tracks => {
                return Err(GuardError::TrackLimit)
            }
            None => self.tracks.push(track),
        }
        self.bytes = total;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Consent::{Granted, Unknown, Withdrawn};

    const OPUS: AudioFormat = AudioFormat {
        codec: Codec::Opus,
        channels: 1,
        sample_rate_hz: 48_000,
        bitrate_bps: 16_000,
    };

    fn policy() -> MeetingPolicy {
        MeetingPolicy {
            tenant_id: 1,
            meeting: MeetingId::new(2).unwrap(),
            max_tracks: 2,
            max_bytes: 10,
        }
    }

    fn source(recording: i64, actor: i64) -> Source {
        Source {
            tenant_id: policy().tenant_id,
            meeting: policy().meeting,
            recording: RecordingId::new(recording).unwrap(),
            actor: ActorId::new(actor).unwrap(),
        }
    }

    fn track(source: Source, track_id: i64) -> AudioTrack {
        AudioTrack {
            source,
            track_id,
            format: OPUS,
        }
    }

    #[test]
    fn only_exact_codec_names_are_accepted() {
        assert_eq!(Codec::try_from("opus"), Ok(Codec::Opus));
        assert_eq!(Codec::try_from("aac-lc"), Ok(Codec::AacLc));
        for name in [
            "",
            "mp3",
            "aac",
            "OPUS",
            " opus",
            "opus\0",
            "opus\n",
            "opus\u{202e}",
            "aac\u{2066}-lc",
            "opus\u{2028}",
            "opus\u{2029}",
            &"a".repeat(4096),
        ] {
            assert_eq!(Codec::try_from(name), Err(GuardError::UnsupportedCodec));
        }
    }

    #[test]
    fn rates_and_bitrate_bounds_are_codec_and_channel_specific() {
        for (codec, rates, floor) in [
            (Codec::Opus, &[16_000, 24_000, 48_000][..], 16_000),
            (Codec::AacLc, &[44_100, 48_000][..], 32_000),
        ] {
            for channels in [1, 2] {
                let min = floor * u32::from(channels);
                let max = 256_000 * u32::from(channels);
                for &sample_rate_hz in rates {
                    let check = |bitrate_bps| {
                        AudioFormat {
                            codec,
                            channels,
                            sample_rate_hz,
                            bitrate_bps,
                        }
                        .validate()
                    };
                    assert_eq!(check(min), Ok(()));
                    assert_eq!(check(max), Ok(()));
                    for bad in [0, min - 1, max + 1, u32::MAX] {
                        assert_eq!(check(bad), Err(GuardError::InvalidBitrate));
                    }
                }
            }
            for sample_rate_hz in [0, 8_000, 16_000, 24_000, 44_100, 47_999, 96_000, u32::MAX] {
                if !rates.contains(&sample_rate_hz) {
                    let format = AudioFormat {
                        codec,
                        sample_rate_hz,
                        bitrate_bps: floor,
                        ..OPUS
                    };
                    assert_eq!(format.validate(), Err(GuardError::InvalidSampleRate));
                }
            }
        }
        for channels in [0, 3, u8::MAX] {
            assert_eq!(
                AudioFormat { channels, ..OPUS }.validate(),
                Err(GuardError::InvalidChannels)
            );
        }
    }

    #[test]
    fn invalid_policy_and_ambiguous_roster_fail_before_capture() {
        let p = policy();
        let a = source(3, 4);
        for invalid in [
            MeetingPolicy { tenant_id: 0, ..p },
            MeetingPolicy { tenant_id: -1, ..p },
            MeetingPolicy { max_tracks: 0, ..p },
            MeetingPolicy {
                max_tracks: MAX_TRACKS + 1,
                ..p
            },
            MeetingPolicy { max_bytes: 0, ..p },
            MeetingPolicy {
                max_bytes: u64::MAX,
                ..p
            },
        ] {
            assert_eq!(
                AudioTrackGuard::new(invalid, &[]).err(),
                Some(GuardError::InvalidPolicy)
            );
        }
        for roster in [&[][..], &[a, a], &[a; MAX_PARTICIPANTS + 1]] {
            assert_eq!(
                AudioTrackGuard::new(p, roster).err(),
                Some(GuardError::InvalidRoster)
            );
        }
        for foreign in [
            Source { tenant_id: 5, ..a },
            Source {
                meeting: MeetingId::new(5).unwrap(),
                ..a
            },
        ] {
            assert_eq!(
                AudioTrackGuard::new(p, &[a, foreign]).err(),
                Some(GuardError::InvalidScope)
            );
        }
    }

    #[test]
    fn every_operation_checks_the_exact_source_before_consent() -> Result<(), GuardError> {
        let a = source(3, 4);
        let mut guard = AudioTrackGuard::new(policy(), &[a])?;
        for foreign in [
            Source { tenant_id: 5, ..a },
            Source {
                meeting: MeetingId::new(5).unwrap(),
                ..a
            },
            source(5, 4),
            source(3, 5),
        ] {
            assert_eq!(
                guard.withdraw_consent(foreign).err(),
                Some(GuardError::InvalidScope)
            );
            assert_eq!(
                guard.admit_chunk(track(foreign, 1), 0, |_| unreachable!()),
                Err(GuardError::InvalidScope)
            );
        }
        guard.admit_chunk(track(a, 1), 10, |_| Granted)
    }

    #[test]
    fn quotas_span_recordings_and_failed_chunks_spend_nothing() -> Result<(), GuardError> {
        let a = source(3, 4);
        let b = source(5, 4);
        let mut guard = AudioTrackGuard::new(policy(), &[a, b])?;
        let mut admit = |t, bytes| guard.admit_chunk(t, bytes, |_| Granted);
        admit(track(a, 1), 3)?;
        assert_eq!(admit(track(a, 2), u64::MAX), Err(GuardError::ByteLimit));
        assert_eq!(admit(track(b, 2), 8), Err(GuardError::ByteLimit));
        admit(track(b, 1), 6)?;
        assert_eq!(admit(track(a, 2), 1), Err(GuardError::TrackLimit));
        admit(track(a, 1), 1)?;
        assert_eq!(admit(track(b, 1), 1), Err(GuardError::ByteLimit));
        assert_eq!(guard.withdraw_consent(a)?.count(), 1);
        assert_eq!(
            guard.admit_chunk(track(b, 1), 1, |_| Granted),
            Err(GuardError::ByteLimit)
        );
        Ok(())
    }

    #[test]
    fn a_track_cannot_change_owner_or_format() -> Result<(), GuardError> {
        let a = source(3, 4);
        let b = source(3, 5);
        let mut guard = AudioTrackGuard::new(policy(), &[a, b])?;
        let mut admit = |t| guard.admit_chunk(t, 1, |_| Granted);
        for id in [i64::MIN, -1, 0] {
            assert_eq!(admit(track(a, id)), Err(GuardError::InvalidTrackId));
        }
        let mut changed = track(a, 2);
        changed.format.bitrate_bps = 1;
        assert_eq!(admit(changed), Err(GuardError::InvalidBitrate));
        admit(track(a, 2))?;
        changed.format.bitrate_bps = 64_000;
        assert_eq!(admit(changed), Err(GuardError::TrackChanged));
        assert_eq!(admit(track(b, 2)), Err(GuardError::TrackChanged));
        assert_eq!(guard.bytes, 1);
        assert_eq!(guard.tracks.len(), 1);
        Ok(())
    }

    #[test]
    fn live_withdrawal_survives_bad_input_and_stale_grants() -> Result<(), GuardError> {
        let a = source(3, 4);
        let mut guard = AudioTrackGuard::new(policy(), &[a])?;
        let t = track(a, 1);
        assert_eq!(
            guard.admit_chunk(t, 0, |_| Granted),
            Err(GuardError::EmptyChunk)
        );
        guard.admit_chunk(t, 1, |_| Granted)?;
        assert_eq!(
            guard.admit_chunk(t, 1, |_| Unknown),
            Err(GuardError::UnknownConsent)
        );
        assert_eq!(
            guard.admit_chunk(t, 0, |_| Withdrawn),
            Err(GuardError::ConsentWithdrawn)
        );
        for id in [1, 2] {
            assert_eq!(
                guard.admit_chunk(track(a, id), 1, |_| Granted),
                Err(GuardError::ConsentWithdrawn)
            );
        }
        assert!(guard.withdraw_consent(a)?.eq([t]));
        assert_eq!(guard.bytes, 1);
        Ok(())
    }

    #[test]
    fn withdrawal_mutes_all_tracks_for_one_actor_and_recording() -> Result<(), GuardError> {
        let a = source(3, 4);
        let b = source(3, 5);
        let c = source(6, 4);
        let d = source(6, 5);
        let mut guard = AudioTrackGuard::new(
            MeetingPolicy {
                max_tracks: 4,
                ..policy()
            },
            &[a, b, c, d],
        )?;
        assert_eq!(guard.withdraw_consent(d)?.count(), 0);
        assert_eq!(
            guard.admit_chunk(track(d, 2), 1, |_| Granted),
            Err(GuardError::ConsentWithdrawn)
        );
        for t in [track(a, 1), track(b, 2), track(a, 3), track(c, 1)] {
            guard.admit_chunk(t, 1, |_| Granted)?;
        }
        for _ in 0..2 {
            assert!(guard.withdraw_consent(a)?.eq([track(a, 1), track(a, 3)]));
        }
        for id in [1, 3, 4] {
            assert_eq!(
                guard.admit_chunk(track(a, id), 1, |_| Granted),
                Err(GuardError::ConsentWithdrawn)
            );
        }
        assert_eq!(
            guard.admit_chunk(track(b, 4), 1, |_| Granted),
            Err(GuardError::TrackLimit)
        );
        guard.admit_chunk(track(b, 2), 3, |_| Granted)?;
        guard.admit_chunk(track(c, 1), 3, |_| Granted)
    }
}
