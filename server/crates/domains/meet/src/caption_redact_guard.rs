//! One in-memory guard per room and caption stream. Apply committed membership
//! and consent changes in order, before delivering frames or exporting. Bind
//! speakers to verified tracks and readers to authenticated sessions. Neither
//! ASR payloads nor request fields supply identities or permissions.
//!
//! This filters finalized segments only. The caller owns feature, capture and
//! retention authorization and must discard the guard on loss of authority.
//! No I/O, transcript logging or persistent storage.
#![forbid(unsafe_code)]

use crate::rtc_session_policy::{Consent, Identity, Role, RoomId};
use std::borrow::Cow;

const MAX_PARTICIPANTS: usize = 256;
pub const MAX_SEGMENTS: usize = 4096;
pub const MAX_SEGMENT_BYTES: usize = 4096;
pub const MAX_SEGMENT_MS: u64 = 60_000;
pub const MAX_STREAM_MS: u64 = 86_400_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Participant {
    pub room: RoomId,
    pub identity: Identity,
}

/// Current server-side facts. Consent to speak is independent of permission
/// to read an export. Even a host needs an explicit export grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permissions {
    pub role: Role,
    pub live_captions: Option<Consent>,
    pub transcription: Option<Consent>,
    /// Room PTS at the start of the current continuous grant. Use the
    /// later start when both live captions and transcription are granted.
    pub consent_from_ms: u64,
    pub may_export: bool,
}

impl Permissions {
    fn allows_live(self, start_ms: u64) -> bool {
        self.live_captions == Some(Consent::Granted) && start_ms >= self.consent_from_ms
    }

    fn allows_retention(self, start_ms: u64) -> bool {
        self.allows_live(start_ms) && self.transcription == Some(Consent::Granted)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidRoom,
    Forbidden,
    ConsentRequired,
    InvalidWindow,
    TextTooLong,
    EmptyText,
    Capacity,
}

/// Sanitized plain text. Deliberately omit Debug on all text-bearing types.
#[derive(Clone)]
pub struct Caption {
    pub speaker: Participant,
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

/// Borrow the buffered caption when retention is allowed. Otherwise the
/// frame owns the only sanitized copy and drops it after live delivery.
pub struct LiveCaption<'a> {
    guard: &'a CaptionGuard,
    caption: Cow<'a, Caption>,
}

impl LiveCaption<'_> {
    pub fn for_viewer(&self, viewer: Participant) -> Result<&Caption, Denial> {
        self.guard.permissions(viewer)?;
        Ok(self.caption.as_ref())
    }
}

pub struct CaptionGuard {
    room: RoomId,
    members: Vec<(Participant, Permissions)>,
    transcript: Vec<Caption>,
    last_end_ms: u64,
}

impl CaptionGuard {
    pub fn new(room: RoomId) -> Result<Self, Denial> {
        if room == 0 {
            return Err(Denial::InvalidRoom);
        }
        Ok(Self {
            room,
            members: Vec::new(),
            transcript: Vec::new(),
            last_end_ms: 0,
        })
    }

    /// Replace a participant's facts. Pass None on removal or revocation.
    /// Purge before returning, even for a downgrade to a guest account.
    /// Re-granting consent can only authorize new speech.
    pub fn update(
        &mut self,
        participant: Participant,
        permissions: Option<Permissions>,
    ) -> Result<(), Denial> {
        if participant.room != self.room
            || !matches!(participant.identity, Identity::User(id) if id > 0)
        {
            return Err(Denial::Forbidden);
        }
        let allowed = permissions.filter(|p| matches!(p.role, Role::Host | Role::Member));
        self.transcript.retain(|c| {
            c.speaker != participant || allowed.is_some_and(|p| p.allows_retention(c.start_ms))
        });
        let Some(facts) = allowed else {
            self.members.retain(|(id, _)| *id != participant);
            return Ok(());
        };
        if let Some((_, current)) = self.members.iter_mut().find(|(id, _)| *id == participant) {
            *current = facts;
        } else {
            if self.members.len() >= MAX_PARTICIPANTS {
                return Err(Denial::Capacity);
            }
            self.members.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.members.push((participant, facts));
        }
        Ok(())
    }

    fn permissions(&self, participant: Participant) -> Result<Permissions, Denial> {
        self.members
            .iter()
            .find(|(id, _)| *id == participant)
            .map(|(_, facts)| *facts)
            .ok_or(Denial::Forbidden)
    }

    /// Validate a half-open room-relative PTS window. Adjacent segments and
    /// gaps are valid. Rejection never consumes a window or publishes a prefix.
    pub fn push(
        &mut self,
        speaker: Participant,
        start_ms: u64,
        end_ms: u64,
        text: &str,
    ) -> Result<LiveCaption<'_>, Denial> {
        let facts = self.permissions(speaker)?;
        if !facts.allows_live(start_ms) {
            return Err(Denial::ConsentRequired);
        }
        if start_ms < self.last_end_ms
            || end_ms > MAX_STREAM_MS
            || !end_ms
                .checked_sub(start_ms)
                .is_some_and(|ms| (1..=MAX_SEGMENT_MS).contains(&ms))
        {
            return Err(Denial::InvalidWindow);
        }
        let retain = facts.allows_retention(start_ms);
        if retain && self.transcript.len() >= MAX_SEGMENTS {
            return Err(Denial::Capacity);
        }
        let caption = Caption {
            speaker,
            start_ms,
            end_ms,
            text: sanitize(text)?,
        };
        let caption = if retain {
            self.transcript
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
            self.transcript.push(caption);
            Cow::Borrowed(self.transcript.last().ok_or(Denial::Capacity)?)
        } else {
            Cow::Owned(caption)
        };
        self.last_end_ms = end_ms;
        Ok(LiveCaption {
            guard: self,
            caption,
        })
    }

    /// Hosts may see the retained room transcript. Members may see only
    /// their own entries. Allocate solely for visible rows so even capacity
    /// conveys no hidden segment count. Never emit placeholders or totals.
    pub fn export(&self, reader: Participant) -> Result<Vec<&Caption>, Denial> {
        let facts = self.permissions(reader)?;
        if !facts.may_export {
            return Err(Denial::Forbidden);
        }
        let mut visible = Vec::new();
        for caption in &self.transcript {
            if facts.role == Role::Host || caption.speaker == reader {
                visible.try_reserve(1).map_err(|_| Denial::Capacity)?;
                visible.push(caption);
            }
        }
        Ok(visible)
    }
}

fn sanitize(text: &str) -> Result<String, Denial> {
    if text.len() > MAX_SEGMENT_BYTES {
        return Err(Denial::TextTooLong);
    }
    let mut clean = String::new();
    clean
        .try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    for ch in text.chars() {
        // Strip Cc, Bidi_Control, line/paragraph separators, zero-width space
        // and BOM. Preserve joiners used by scripts and emoji.
        if !ch.is_control()
            && !matches!(
                ch,
                '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}' | '\u{feff}'
            )
        {
            clean.push(ch);
        }
    }
    if !crate::has_visible_text(&clean) {
        return Err(Denial::EmptyText);
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Participant = user(1);
    const MEMBER: Participant = user(2);
    const GRANTED: Permissions = Permissions {
        role: Role::Member,
        live_captions: Some(Consent::Granted),
        transcription: Some(Consent::Granted),
        consent_from_ms: 0,
        may_export: true,
    };

    const fn user(id: i64) -> Participant {
        Participant {
            room: 7,
            identity: Identity::User(id),
        }
    }

    fn room() -> Result<CaptionGuard, Denial> {
        let mut guard = CaptionGuard::new(HOST.room)?;
        guard.update(
            HOST,
            Some(Permissions {
                role: Role::Host,
                ..GRANTED
            }),
        )?;
        guard.update(MEMBER, Some(GRANTED))?;
        Ok(guard)
    }

    #[test]
    fn live_and_export_strip_all_cc_and_bidi_controls_preserving_scripts() -> Result<(), Denial> {
        let mut guard = room()?;
        let controls: String = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').collect();
        let bidi = "\u{061c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}";
        let separators = "\u{2028}\u{2029}\u{200b}\u{feff}";
        let raw = format!("你好{controls}سلام{bidi}{separators}👩\u{200d}💻");
        let expected = "你好سلام👩\u{200d}💻";
        let frame = guard.push(MEMBER, 0, 10, &raw)?;
        assert_eq!(frame.for_viewer(HOST)?.text, expected);
        let rows = guard.export(HOST)?;
        assert_eq!(rows.len(), 1);
        let row = rows.first().ok_or(Denial::Forbidden)?;
        assert_eq!(row.text, expected);
        assert_eq!((row.speaker, row.start_ms, row.end_ms), (MEMBER, 0, 10));
        Ok(())
    }

    #[test]
    fn withdrawal_erases_every_row_and_regrant_never_restores_it() -> Result<(), Denial> {
        for live_captions in [None, Some(Consent::Declined), Some(Consent::Withdrawn)] {
            let mut guard = room()?;
            guard.push(MEMBER, 0, 5, "a")?;
            guard.push(HOST, 5, 8, "visible")?;
            guard.push(MEMBER, 9, 30, "several more words")?;
            guard.update(
                MEMBER,
                Some(Permissions {
                    live_captions,
                    ..GRANTED
                }),
            )?;
            assert!(guard.export(MEMBER)?.is_empty());
            let rows = guard.export(HOST)?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows.first().map(|row| row.text.as_str()), Some("visible"));
            for text in ["", "x", &"x".repeat(MAX_SEGMENT_BYTES + 1)] {
                assert_eq!(
                    guard.push(MEMBER, 30, 31, text).err(),
                    Some(Denial::ConsentRequired)
                );
            }
            guard.update(MEMBER, Some(GRANTED))?;
            assert_eq!(
                guard.push(MEMBER, 9, 30, "replay").err(),
                Some(Denial::InvalidWindow)
            );
            guard.push(MEMBER, 30, 31, "new")?;
            assert_eq!(guard.export(HOST)?.len(), 2);
            let own = guard.export(MEMBER)?;
            assert_eq!(own.len(), 1);
            assert_eq!(own.first().map(|row| row.text.as_str()), Some("new"));
        }
        Ok(())
    }

    #[test]
    fn renewed_consent_excludes_late_and_straddling_audio() -> Result<(), Denial> {
        let mut guard = room()?;
        guard.push(MEMBER, 0, 5, "prior grant")?;
        guard.update(
            MEMBER,
            Some(Permissions {
                consent_from_ms: 20,
                ..GRANTED
            }),
        )?;
        assert!(guard.export(HOST)?.is_empty());
        for (start, end) in [(5, 10), (19, 21)] {
            assert_eq!(
                guard.push(MEMBER, start, end, "delayed").err(),
                Some(Denial::ConsentRequired)
            );
        }
        guard.push(MEMBER, 20, 21, "current")?;
        assert_eq!(guard.export(HOST)?.len(), 1);
        Ok(())
    }

    #[test]
    fn live_only_consent_cannot_create_or_recover_a_transcript() -> Result<(), Denial> {
        for transcription in [None, Some(Consent::Declined), Some(Consent::Withdrawn)] {
            let mut guard = room()?;
            guard.push(MEMBER, 0, 1, "old")?;
            guard.update(
                MEMBER,
                Some(Permissions {
                    transcription,
                    ..GRANTED
                }),
            )?;
            let frame = guard.push(MEMBER, 1, 2, "live\nonly")?;
            assert_eq!(frame.for_viewer(HOST)?.text, "liveonly");
            assert!(guard.export(HOST)?.is_empty());
            guard.update(MEMBER, Some(GRANTED))?;
            assert!(guard.export(HOST)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn role_and_export_permission_are_both_current_at_read_time() -> Result<(), Denial> {
        let mut guard = room()?;
        guard.push(MEMBER, 0, 5, "member")?;
        guard.push(HOST, 5, 10, "host")?;
        assert_eq!(guard.export(HOST)?.len(), 2);
        guard.update(HOST, Some(GRANTED))?;
        let rows = guard.export(HOST)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.first().map(|row| row.speaker), Some(HOST));
        for role in [Role::Host, Role::Member] {
            guard.update(
                HOST,
                Some(Permissions {
                    role,
                    may_export: false,
                    ..GRANTED
                }),
            )?;
            assert_eq!(guard.export(HOST).err(), Some(Denial::Forbidden));
        }
        guard.update(MEMBER, None)?;
        assert_eq!(guard.export(MEMBER).err(), Some(Denial::Forbidden));
        guard.update(MEMBER, Some(GRANTED))?;
        assert!(guard.export(MEMBER)?.is_empty());
        Ok(())
    }

    #[test]
    fn guest_downgrade_and_foreign_or_forged_identities_fail_closed() -> Result<(), Denial> {
        assert!(matches!(CaptionGuard::new(0), Err(Denial::InvalidRoom)));
        let mut guard = room()?;
        guard.push(MEMBER, 0, 1, "purge on downgrade")?;
        guard.update(
            MEMBER,
            Some(Permissions {
                role: Role::GuestAccount,
                ..GRANTED
            }),
        )?;
        assert!(guard.export(HOST)?.is_empty());
        let public = Participant {
            identity: Identity::Guest(1),
            ..HOST
        };
        let foreign = Participant { room: 8, ..HOST };
        for invalid in [public, foreign, user(0), user(-1)] {
            assert_eq!(guard.update(invalid, Some(GRANTED)), Err(Denial::Forbidden));
        }
        let denied = [public, foreign, MEMBER, user(3)];
        for id in denied {
            assert_eq!(
                guard.push(id, 1, 2, "hidden").err(),
                Some(Denial::Forbidden)
            );
            assert_eq!(guard.export(id).err(), Some(Denial::Forbidden));
        }
        let frame = guard.push(HOST, 1, 2, "internal")?;
        for id in denied {
            assert_eq!(frame.for_viewer(id).err(), Some(Denial::Forbidden));
        }
        assert_eq!(frame.for_viewer(HOST)?.text, "internal");
        Ok(())
    }

    #[test]
    fn pts_is_monotonic_across_speakers_and_rejections_are_atomic() -> Result<(), Denial> {
        let mut guard = room()?;
        guard.push(HOST, 0, 10, "first")?;
        for (start, end) in [
            (0, 10),
            (9, 12),
            (10, 10),
            (11, 10),
            (10, MAX_SEGMENT_MS + 11),
            (MAX_STREAM_MS, MAX_STREAM_MS + 1),
            (u64::MAX, 0),
            (u64::MAX - 1, u64::MAX),
        ] {
            assert_eq!(
                guard.push(MEMBER, start, end, "bad").err(),
                Some(Denial::InvalidWindow)
            );
        }
        guard.push(MEMBER, 10, 10 + MAX_SEGMENT_MS, "adjacent")?;
        guard.push(HOST, MAX_STREAM_MS - 1, MAX_STREAM_MS, "last")?;
        assert_eq!(guard.export(HOST)?.len(), 3);
        Ok(())
    }

    #[test]
    fn raw_byte_limit_precedes_stripping_and_blank_results_are_rejected() -> Result<(), Denial> {
        let mut guard = room()?;
        for raw in [
            "",
            "  \u{3000}",
            "\u{2067}\t\u{202c}\0",
            "\u{200b}\u{feff}",
            "\u{200d}",
            "\u{fe0f}",
        ] {
            assert_eq!(guard.push(HOST, 0, 1, raw).err(), Some(Denial::EmptyText));
        }
        let full = "é".repeat(MAX_SEGMENT_BYTES / 2);
        assert_eq!(
            guard.push(HOST, 0, 1, &format!("{full}\0")).err(),
            Some(Denial::TextTooLong)
        );
        guard.push(HOST, 0, 1, &full)?;
        assert_eq!(guard.export(HOST)?.len(), 1);
        Ok(())
    }

    #[test]
    fn full_buffers_never_block_revocation() -> Result<(), Denial> {
        let mut guard = room()?;
        for id in 3..=MAX_PARTICIPANTS as i64 {
            guard.update(user(id), Some(GRANTED))?;
        }
        assert_eq!(
            guard.update(user(i64::MAX), Some(GRANTED)),
            Err(Denial::Capacity)
        );
        for start in 0..MAX_SEGMENTS as u64 {
            guard.push(MEMBER, start, start + 1, "x")?;
        }
        let end = MAX_SEGMENTS as u64;
        assert_eq!(
            guard.push(HOST, end, end + 1, "extra").err(),
            Some(Denial::Capacity)
        );
        assert_eq!(guard.export(HOST)?.len(), MAX_SEGMENTS);
        guard.update(MEMBER, None)?;
        assert!(guard.export(HOST)?.is_empty());
        guard.push(HOST, end, end + 1, "next")?;
        Ok(())
    }
}
