//! Owner-only preflight for one embedded recording. Load access and policy
//! independently of the upload. A plan grants no playback rights and reserves
//! no space. Recheck the section, grants and quotas atomically at publication.
//!
//! Accept bare audio MIME types only. The header subset covers RIFF/WAVE
//! with a leading fmt chunk, Ogg Opus or Vorbis, MP4 with a leading ftyp box,
//! and WebM with a short EBML header and explicit webm DocType.
#![forbid(unsafe_code)]

use crate::attach_quota_guard::{plan_attachments, Attachment, Limits as StorageLimits, Usage};
use crate::canonical::NotesError;
use crate::hierarchy_cycle_guard::{Id, OwnerScope};
use crate::recovery::Protection;
use crate::sharing::FileFacts;

/// Current containing section and usage for the same page. Include all
/// attachments in the totals, even when several references share a blob.
#[derive(Clone, Copy)]
pub struct Access {
    pub usage: Usage,
    pub section_id: Id,
    pub protection: Protection,
}

/// Inclusive policy ceilings. Zero closes admission.
#[derive(Clone, Copy)]
pub struct Limits {
    pub clip_bytes: u64,
    pub clip_duration_ms: u64,
    pub storage: StorageLimits,
}

#[derive(Clone, Copy)]
pub struct AudioClip<'a> {
    pub section_id: Id,
    pub file: Attachment<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Wav,
    Ogg,
    Mp4,
    WebM,
}

impl Format {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Wav => "audio/wav",
            Self::Ogg => "audio/ogg",
            Self::Mp4 => "audio/mp4",
            Self::WebM => "audio/webm",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeasuredAudio {
    pub format: Format,
    pub duration_ms: u64,
}

pub struct AudioClipPlan {
    pub after: Usage,
    pub section_id: Id,
    /// Keep the attachment guard's download-only content type separate from
    /// the audio format verified for the Notes player.
    pub file: FileFacts,
    pub audio: MeasuredAudio,
}

/// Supply a trusted, bounded probe of the exact payload. Return None on
/// malformed, mixed/video or unsupported streams and unknown duration. Round
/// measured playback time up to milliseconds. Never use client timing claims.
pub fn plan_audio_clip(
    actor: OwnerScope,
    access: Access,
    limits: Limits,
    clip: AudioClip<'_>,
    probe: impl FnOnce(&[u8]) -> Option<MeasuredAudio>,
) -> Result<AudioClipPlan, NotesError> {
    let file = clip.file;
    if access.section_id == [0; 16]
        || access.section_id != clip.section_id
        || (access.protection != Protection::Open
            && access.protection != Protection::UnlockedFor(actor.owner))
    {
        return Err(NotesError::NotFound);
    }

    // Restrict the remaining page budget to one clip before hashing. If the
    // sum overflows, every representable page total fits the clip budget.
    let mut storage = limits.storage;
    if let Some(cap) = access.usage.page_bytes.checked_add(limits.clip_bytes) {
        storage.page_bytes = storage.page_bytes.min(cap);
    }
    // Checks the verified tenant/owner and page scope first, then file count,
    // upload and storage ceilings, and exact lowercase SHA-256.
    let mut plan = plan_attachments(actor, access.usage, storage, &[file])?;
    if limits.clip_duration_ms == 0 {
        return Err(NotesError::DocumentTooLarge);
    }
    let format = signature(file.bytes).ok_or(NotesError::InvalidRequest)?;
    if !file
        .content_type
        .eq_ignore_ascii_case(format.content_type())
    {
        return Err(NotesError::InvalidRequest);
    }
    let audio = probe(file.bytes).ok_or(NotesError::InvalidRequest)?;
    if audio.format != format || audio.duration_ms == 0 {
        return Err(NotesError::InvalidRequest);
    }
    if audio.duration_ms > limits.clip_duration_ms {
        return Err(NotesError::DocumentTooLarge);
    }
    Ok(AudioClipPlan {
        after: plan.after,
        section_id: access.section_id,
        file: plan.files.pop().ok_or(NotesError::InvalidRequest)?,
        audio,
    })
}

// Only recognize framing at its defined offset. Container magic alone cannot
// distinguish an audio-only recording from a video or measure playback time.
fn signature(bytes: &[u8]) -> Option<Format> {
    match bytes.first_chunk::<4>()? {
        b"RIFF" => {
            let size = u32::from_le_bytes(*bytes.get(4..)?.first_chunk()?);
            let body = bytes.get(8..)?;
            (body.len() == usize::try_from(size).ok()?
                && body.len() > 36
                && body.starts_with(b"WAVEfmt "))
            .then_some(Format::Wav)
        }
        b"OggS" => {
            // Version zero, beginning of stream, one complete identification packet.
            if bytes.get(4..6)? != [0, 2] || bytes.get(26)? != &1 {
                return None;
            }
            let size = *bytes.get(27)?;
            let packet = bytes.get(28..)?.get(..usize::from(size))?;
            ((size == 19 && packet.starts_with(b"OpusHead"))
                || (size == 30 && packet.starts_with(b"\x01vorbis")))
            .then_some(Format::Ogg)
        }
        b"\x1a\x45\xdf\xa3" => webm(bytes.get(4..)?),
        size => {
            let size = usize::try_from(u32::from_be_bytes(*size)).ok()?;
            let (header, rest) = bytes.split_at_checked(size)?;
            (size >= 16
                && size.is_multiple_of(4)
                && header.get(4..8)? == b"ftyp"
                && matches!(
                    header.get(8..12)?,
                    b"M4A " | b"isom" | b"iso2" | b"mp41" | b"mp42"
                )
                && rest.len() >= 8)
                .then_some(Format::Mp4)
        }
    }
}

// WebM subset with single-byte EBML sizes and two-byte header element IDs.
// Reject unknown lengths, duplicate DocTypes and Matroska with embedded "webm".
fn ebml_element(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&size, rest) = bytes.split_first()?;
    if !(0x80..0xff).contains(&size) {
        return None;
    }
    rest.split_at_checked(usize::from(size & 0x7f))
}

fn webm(bytes: &[u8]) -> Option<Format> {
    let (mut header, segment) = ebml_element(bytes)?;
    let mut found = false;
    while !header.is_empty() {
        let (id, rest) = header.split_at_checked(2)?;
        let (value, next) = ebml_element(rest)?;
        match id {
            b"\x42\x82" if !found && value == b"webm" => found = true,
            b"\x42\x86" | b"\x42\xf7" | b"\x42\xf2" | b"\x42\xf3" | b"\x42\x87" | b"\x42\x85" => {}
            _ => return None,
        }
        header = next;
    }
    (found && segment.starts_with(b"\x18\x53\x80\x67") && segment.len() > 5).then_some(Format::WebM)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attach_quota_guard::Scope;
    use crate::canonical::FILES_MAX;
    use sha2::{Digest, Sha256};
    use NotesError::{DocumentTooLarge, InvalidRequest, NotFound};

    const OWNER: OwnerScope = OwnerScope {
        tenant: 1,
        owner: 2,
    };
    const PAGE: Scope = Scope {
        owner: OWNER,
        notebook_id: [3; 16],
        page_id: [4; 16],
    };
    const ACCESS: Access = Access {
        usage: Usage {
            scope: PAGE,
            page_files: 1,
            page_bytes: 4,
            notebook_bytes: 14,
        },
        section_id: [5; 16],
        protection: Protection::Open,
    };
    const LIMITS: Limits = Limits {
        clip_bytes: 46,
        clip_duration_ms: 1,
        storage: StorageLimits {
            page_bytes: 50,
            notebook_bytes: 60,
        },
    };
    // One mono PCM sample at 8 kHz, rounded up to one millisecond.
    const WAV: &[u8] = b"RIFF\x26\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\
        \x80\x3e\0\0\x02\0\x10\0data\x02\0\0\0\0\0";
    const CLIP: AudioClip<'static> = AudioClip {
        section_id: ACCESS.section_id,
        file: Attachment {
            scope: PAGE,
            filename: "clip.wav",
            content_type: "audio/wav",
            sha256: "4aebda3a657a0d8f532d11ceacb1679081d7bdf7d7d301a53f1096af3580be91",
            bytes: WAV,
        },
    };
    const AUDIO: MeasuredAudio = MeasuredAudio {
        format: Format::Wav,
        duration_ms: 1,
    };

    // Synthetic container headers for the magic check. The probe is independent.
    const HEADERS: [(Format, &[u8]); 4] = [
        (Format::Wav, WAV),
        (
            Format::Ogg,
            b"OggS\0\x02\0\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\
            \x01\x13OpusHead\x01\x01\0\0\x80\xbb\0\0\0\0\0",
        ),
        (Format::Mp4, b"\0\0\0\x10ftypM4A \0\0\0\0\0\0\0\x08moov"),
        (
            Format::WebM,
            b"\x1a\x45\xdf\xa3\x8b\x42\x86\x81\x01\x42\x82\x84webm\x18\x53\x80\x67\x81\0",
        ),
    ];

    fn before_probe(
        actor: OwnerScope,
        access: Access,
        limits: Limits,
        clip: AudioClip<'_>,
    ) -> NotesError {
        plan_audio_clip(actor, access, limits, clip, |_| panic!("unexpected probe"))
            .err()
            .unwrap()
    }

    #[test]
    fn all_formats_require_matching_bare_mime_and_measured_audio() {
        let limits = Limits {
            clip_bytes: 100,
            storage: StorageLimits {
                page_bytes: 110,
                notebook_bytes: 120,
            },
            ..LIMITS
        };
        for (format, bytes) in HEADERS {
            let sha256 = format!("{:x}", Sha256::digest(bytes));
            for (declared, _) in HEADERS {
                let mime = declared.content_type().to_ascii_uppercase();
                let file = Attachment {
                    content_type: &mime,
                    sha256: &sha256,
                    bytes,
                    ..CLIP.file
                };
                let clip = AudioClip { file, ..CLIP };
                if declared != format {
                    assert_eq!(before_probe(OWNER, ACCESS, limits, clip), InvalidRequest);
                    continue;
                }
                let audio = MeasuredAudio { format, ..AUDIO };
                let plan = plan_audio_clip(OWNER, ACCESS, limits, clip, |input| {
                    assert_eq!(input, bytes);
                    Some(audio)
                })
                .unwrap();
                assert_eq!(plan.audio, audio);
                assert_eq!(plan.file.content_type, "application/octet-stream");
                assert_eq!(plan.file.sha256, sha256);
            }
            for end in 0..bytes.len() {
                assert_eq!(signature(&bytes[..end]), None);
            }
        }
    }

    #[test]
    fn rejects_ambiguous_types_and_disguised_headers() {
        for content_type in [
            "audio/wav ",
            "audio/wav;codec=pcm",
            "video/mp4",
            "audio/wav\0",
            "text/html",
        ] {
            let file = Attachment {
                content_type,
                ..CLIP.file
            };
            assert_eq!(
                before_probe(OWNER, ACCESS, LIMITS, AudioClip { file, ..CLIP }),
                InvalidRequest
            );
        }
        for (index, offset) in [
            (0, 4),
            (0, 8),
            (1, 5),
            (1, 28),
            (2, 3),
            (2, 8),
            (3, 4),
            (3, 12),
            (3, 16),
        ] {
            let mut bytes = HEADERS[index].1.to_vec();
            bytes[offset] = 0xff;
            assert_eq!(signature(&bytes), None);
        }
        assert_eq!(signature(b"<html>OggS\0\x02OpusHead"), None);
        assert_eq!(
            signature(b"\x1a\x45\xdf\xa3\x8b\x42\x82\x88matroska\x18\x53\x80\x67\x84webm"),
            None
        );
    }

    #[test]
    fn exact_digest_covers_the_entire_payload_before_probing() {
        let mut altered = WAV.to_vec();
        *altered.last_mut().unwrap() = 1;
        for file in [
            Attachment {
                bytes: &altered,
                ..CLIP.file
            },
            Attachment {
                sha256: &CLIP.file.sha256.to_ascii_uppercase(),
                ..CLIP.file
            },
            Attachment {
                sha256: &"g".repeat(64),
                ..CLIP.file
            },
            Attachment {
                sha256: "",
                ..CLIP.file
            },
        ] {
            assert_eq!(
                before_probe(OWNER, ACCESS, LIMITS, AudioClip { file, ..CLIP }),
                InvalidRequest
            );
        }
    }

    #[test]
    fn locked_and_foreign_targets_hide_even_invalid_inputs() {
        let mut clip = CLIP;
        clip.file.sha256 = "";
        for protection in [Protection::Locked, Protection::UnlockedFor(9)] {
            assert_eq!(
                before_probe(
                    OWNER,
                    Access {
                        protection,
                        ..ACCESS
                    },
                    LIMITS,
                    clip
                ),
                NotFound
            );
        }
        for section_id in [[0; 16], [9; 16]] {
            assert_eq!(
                before_probe(OWNER, ACCESS, LIMITS, AudioClip { section_id, ..clip }),
                NotFound
            );
        }
        for actor in [
            OwnerScope { tenant: 9, ..OWNER },
            OwnerScope { owner: 9, ..OWNER },
        ] {
            assert_eq!(before_probe(actor, ACCESS, LIMITS, clip), NotFound);
        }
        for scope in [
            Scope {
                notebook_id: [9; 16],
                ..PAGE
            },
            Scope {
                page_id: [9; 16],
                ..PAGE
            },
        ] {
            clip.file.scope = scope;
            assert_eq!(before_probe(OWNER, ACCESS, LIMITS, clip), NotFound);
        }
    }

    #[test]
    fn missing_inconsistent_and_excessive_measurements_fail_closed() {
        for result in [
            None,
            Some(MeasuredAudio {
                duration_ms: 0,
                ..AUDIO
            }),
            Some(MeasuredAudio {
                format: Format::Mp4,
                ..AUDIO
            }),
        ] {
            assert_eq!(
                plan_audio_clip(OWNER, ACCESS, LIMITS, CLIP, |_| result).err(),
                Some(InvalidRequest)
            );
        }
        for duration_ms in [2, u64::MAX] {
            assert_eq!(
                plan_audio_clip(OWNER, ACCESS, LIMITS, CLIP, |_| Some(MeasuredAudio {
                    duration_ms,
                    ..AUDIO
                }))
                .err(),
                Some(DocumentTooLarge)
            );
        }
    }

    #[test]
    fn closed_policy_or_missing_payload_never_reaches_probe() {
        for limits in [
            Limits {
                clip_bytes: 0,
                ..LIMITS
            },
            Limits {
                clip_duration_ms: 0,
                ..LIMITS
            },
        ] {
            assert_eq!(before_probe(OWNER, ACCESS, limits, CLIP), DocumentTooLarge);
        }
        let mut empty = CLIP;
        empty.file.bytes = b"";
        empty.file.sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(before_probe(OWNER, ACCESS, LIMITS, empty), InvalidRequest);
    }

    #[test]
    fn exact_limits_charge_each_reference_and_never_wrap() {
        let access = Access {
            protection: Protection::UnlockedFor(OWNER.owner),
            ..ACCESS
        };
        let plan = plan_audio_clip(OWNER, access, LIMITS, CLIP, |_| Some(AUDIO)).unwrap();
        assert_eq!(
            plan.after,
            Usage {
                page_files: 2,
                page_bytes: 50,
                notebook_bytes: 60,
                ..ACCESS.usage
            }
        );
        assert_eq!(plan.section_id, ACCESS.section_id);
        assert_eq!(plan.file.size_bytes, 46);
        for (clip_bytes, page_bytes, notebook_bytes) in [(45, 50, 60), (46, 49, 60), (46, 50, 59)] {
            let limits = Limits {
                clip_bytes,
                storage: StorageLimits {
                    page_bytes,
                    notebook_bytes,
                },
                ..LIMITS
            };
            assert_eq!(before_probe(OWNER, access, limits, CLIP), DocumentTooLarge);
        }
        let full = Access {
            usage: plan.after,
            ..access
        };
        assert_eq!(before_probe(OWNER, full, LIMITS, CLIP), DocumentTooLarge);
        let limits = Limits {
            storage: StorageLimits {
                page_bytes: u64::MAX,
                notebook_bytes: u64::MAX,
            },
            ..LIMITS
        };
        for usage in [
            Usage {
                page_files: FILES_MAX,
                ..ACCESS.usage
            },
            Usage {
                page_bytes: u64::MAX,
                notebook_bytes: u64::MAX,
                ..ACCESS.usage
            },
            Usage {
                notebook_bytes: u64::MAX,
                ..ACCESS.usage
            },
        ] {
            assert_eq!(
                before_probe(OWNER, Access { usage, ..access }, limits, CLIP),
                DocumentTooLarge
            );
        }
    }
}
