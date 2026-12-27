//! D13 Stage A checks one slide clip in memory. The presentation inspector
//! owns package, codec and duration discovery. No URLs are fetched here.
#![forbid(unsafe_code)]

use setjoin_presentation_format::media::MAX_MEDIA_PART_BYTES;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Audio,
    Video,
}

#[derive(Clone, Copy)]
pub enum MediaSource<'a> {
    Embedded {
        mime: &'a str,
        /// Expected digest of the decompressed media part.
        sha256: [u8; 32],
        bytes: &'a [u8],
    },
    External {
        url: &'a str,
    },
}

/// Supplied by the host independently of the presentation. Only online
/// playback can use external media, with exact, prevalidated HTTPS URLs.
#[derive(Clone, Copy)]
pub enum PlaybackPolicy<'a> {
    Offline,
    Sandboxed,
    Online { approved_urls: &'a [&'a str] },
}

#[derive(Clone, Copy)]
pub struct SlideMedia<'a> {
    pub kind: MediaKind,
    pub source: MediaSource<'a>,
    pub duration_ms: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub fade_in_ms: u64,
    pub fade_out_ms: u64,
    pub volume: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaError {
    UnsupportedMime,
    InvalidPayloadSize,
    InvalidDigest,
    ExternalMediaBlocked,
    InvalidTrim,
    InvalidFade,
    InvalidVolume,
}

impl SlideMedia<'_> {
    /// Returns the playable length in milliseconds. A clip can use the
    /// entire source, and the two fades may meet exactly within the trim.
    pub fn validate(&self, policy: PlaybackPolicy<'_>) -> Result<u64, MediaError> {
        let length = self
            .end_ms
            .checked_sub(self.start_ms)
            .filter(|&ms| ms > 0 && self.end_ms <= self.duration_ms)
            .ok_or(MediaError::InvalidTrim)?;
        if self
            .fade_in_ms
            .checked_add(self.fade_out_ms)
            .is_none_or(|sum| sum > length)
        {
            return Err(MediaError::InvalidFade);
        }
        if !self.volume.is_finite() || !(0.0..=1.0).contains(&self.volume) {
            return Err(MediaError::InvalidVolume);
        }

        match self.source {
            MediaSource::Embedded {
                mime,
                sha256,
                bytes,
            } => {
                let allowed: &[&str] = match self.kind {
                    MediaKind::Audio => &["audio/wav", "audio/x-wav", "audio/wave", "audio/mp4"],
                    MediaKind::Video => &["video/mp4"],
                };
                if !allowed.iter().any(|ty| mime.eq_ignore_ascii_case(ty)) {
                    return Err(MediaError::UnsupportedMime);
                }
                if bytes.is_empty() || bytes.len() > MAX_MEDIA_PART_BYTES {
                    return Err(MediaError::InvalidPayloadSize);
                }
                if sha256 == [0; 32] || <[u8; 32]>::from(Sha256::digest(bytes)) != sha256 {
                    return Err(MediaError::InvalidDigest);
                }
            }
            MediaSource::External { url } => {
                let PlaybackPolicy::Online { approved_urls } = policy else {
                    return Err(MediaError::ExternalMediaBlocked);
                };
                if !url.starts_with("https://") || !approved_urls.contains(&url) {
                    return Err(MediaError::ExternalMediaBlocked);
                }
            }
        }
        Ok(length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PlaybackPolicy::{Offline, Online, Sandboxed};

    const PAYLOAD: &[u8] = b"synthetic media part";

    fn clip(kind: MediaKind, mime: &str) -> SlideMedia<'_> {
        SlideMedia {
            kind,
            source: MediaSource::Embedded {
                mime,
                sha256: Sha256::digest(PAYLOAD).into(),
                bytes: PAYLOAD,
            },
            duration_ms: 1_000,
            start_ms: 0,
            end_ms: 1_000,
            fade_in_ms: 0,
            fade_out_ms: 0,
            volume: 0.5,
        }
    }

    #[test]
    fn embedded_mime_must_match_the_kind_and_inspector_allowlist() {
        for mime in ["audio/wav", "audio/x-wav", "audio/wave", "Audio/MP4"] {
            assert_eq!(clip(MediaKind::Audio, mime).validate(Offline), Ok(1_000));
        }
        assert_eq!(
            clip(MediaKind::Video, "video/mp4").validate(Sandboxed),
            Ok(1_000)
        );
        for (kind, mime) in [
            (MediaKind::Video, "audio/mp4"),
            (MediaKind::Audio, "video/mp4"),
            (MediaKind::Audio, "audio/unknown"),
            (MediaKind::Video, "video/mp4; other"),
            (MediaKind::Video, "text/html"),
        ] {
            assert_eq!(
                clip(kind, mime).validate(Offline),
                Err(MediaError::UnsupportedMime)
            );
        }
    }

    #[test]
    fn digest_must_be_nonzero_and_bind_the_exact_part() {
        let mut media = clip(MediaKind::Audio, "audio/wav");
        let expected: [u8; 32] = Sha256::digest(PAYLOAD).into();
        for (sha256, bytes, error) in [
            ([0; 32], PAYLOAD, MediaError::InvalidDigest),
            (expected, b"changed".as_slice(), MediaError::InvalidDigest),
            (expected, b"".as_slice(), MediaError::InvalidPayloadSize),
        ] {
            media.source = MediaSource::Embedded {
                mime: "audio/wav",
                sha256,
                bytes,
            };
            assert_eq!(media.validate(Offline), Err(error));
        }
    }

    #[test]
    fn rejects_oversized_parts_before_hashing() {
        let bytes = vec![0; MAX_MEDIA_PART_BYTES + 1];
        let mut media = clip(MediaKind::Audio, "audio/wav");
        media.source = MediaSource::Embedded {
            mime: "audio/wav",
            sha256: [1; 32],
            bytes: &bytes,
        };
        assert_eq!(media.validate(Offline), Err(MediaError::InvalidPayloadSize));
    }

    #[test]
    fn trim_requires_a_nonempty_window_within_the_source() {
        let mut media = clip(MediaKind::Video, "video/mp4");
        for (start, end, duration) in [(0, 0, 0), (5, 5, 10), (8, 7, 10), (2, 11, 10)] {
            media.start_ms = start;
            media.end_ms = end;
            media.duration_ms = duration;
            assert_eq!(media.validate(Offline), Err(MediaError::InvalidTrim));
        }
        media.start_ms = u64::MAX - 1;
        media.end_ms = u64::MAX;
        media.duration_ms = u64::MAX;
        assert_eq!(media.validate(Offline), Ok(1));
    }

    #[test]
    fn fades_use_the_trimmed_length_and_cannot_wrap() {
        let mut media = clip(MediaKind::Audio, "audio/mp4");
        media.start_ms = 300;
        media.end_ms = 800;
        media.fade_in_ms = 200;
        media.fade_out_ms = 300;
        assert_eq!(media.validate(Offline), Ok(500));
        media.fade_out_ms = 301;
        assert_eq!(media.validate(Offline), Err(MediaError::InvalidFade));
        media.fade_out_ms = u64::MAX;
        assert_eq!(media.validate(Offline), Err(MediaError::InvalidFade));
    }

    #[test]
    fn volume_includes_both_endpoints_and_rejects_nonfinite_values() {
        let mut media = clip(MediaKind::Audio, "audio/wav");
        for volume in [0.0, 1.0] {
            media.volume = volume;
            assert_eq!(media.validate(Offline), Ok(1_000));
        }
        for volume in [-0.01, 1.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            media.volume = volume;
            assert_eq!(media.validate(Offline), Err(MediaError::InvalidVolume));
        }
    }

    #[test]
    fn external_media_requires_online_mode_and_exact_host_approval() {
        let mut media = clip(MediaKind::Video, "video/mp4");
        let url = "https://media.example/clip.mp4";
        media.source = MediaSource::External { url };
        let online = Online {
            approved_urls: &[url],
        };
        assert_eq!(media.validate(online), Ok(1_000));
        for policy in [Offline, Sandboxed, Online { approved_urls: &[] }] {
            assert_eq!(
                media.validate(policy),
                Err(MediaError::ExternalMediaBlocked)
            );
        }
        media.source = MediaSource::External {
            url: "https://media.example/clip.mp4?other",
        };
        assert_eq!(
            media.validate(online),
            Err(MediaError::ExternalMediaBlocked)
        );
        let insecure = "http://media.example/clip.mp4";
        media.source = MediaSource::External { url: insecure };
        assert_eq!(
            media.validate(Online {
                approved_urls: &[insecure]
            }),
            Err(MediaError::ExternalMediaBlocked)
        );
    }
}
