//! Plan one thumbnail or an ordered sprite sheet for an authenticated viewer.
//! Keep one guard per viewer and rendition across requests. Read current grants,
//! the complete withdrawal spans and the exact frame inventory under one fence.
//! Hold it through rendering and signing, and recheck access at delivery.
//! Only sign the rendered derivative for this viewer. Never expose the source
//! sheet, even when the client would crop or hide the withdrawn tiles.
#![forbid(unsafe_code)]

use crate::dvr_seek_window::{PlaybackSnapshot, MAX_CONSENT_GAPS};
use crate::hls_segment_manifest::{MAX_SEGMENT_DURATION_US, MAX_TOTAL_DURATION_US};
use crate::transcript_retention_plan::{Consent, LegalHold};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::RecordingId,
};
use std::ops::Range;

/// Count every source tile, including the ones that need masking.
pub const MAX_FRAMES: usize = 10_000;
pub const MAX_INTERVAL_US: u64 = MAX_SEGMENT_DURATION_US;
pub const MAX_SIGNED_TTL_SECS: i64 = 300;

/// The entire source interval contributing pixels, on the absolute PTS clock.
#[derive(Clone, Copy)]
pub struct ThumbnailFrame {
    pub pts_us: i64,
    pub duration_us: i64,
}

/// Trusted facts for one rendition. Include every unavailable video interval
/// in playback.consent_gaps, even when no transcript speech was withdrawn.
pub struct ThumbnailSnapshot<'a> {
    pub playback: PlaybackSnapshot<'a>,
    pub allow_thumbnails: bool,
    /// Tenant ceiling in seconds. A nonpositive value disables signing.
    pub max_ttl_secs: i64,
    /// Exclusive Unix deadline for this viewer's effective grant.
    pub grant_expires_at_secs: i64,
    /// One frame for a thumbnail, or every tile in row-major sprite order.
    /// Intervals must be ordered and disjoint. Gaps between tiles are allowed.
    pub frames: &'a [ThumbnailFrame],
}

/// All refusals have the same shape, including missing or malformed media.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tile {
    /// Replace the entire tile with an opaque placeholder without reading it.
    Masked,
    /// Zero-based index in the fenced source inventory.
    Visible { frame_index: usize },
}

#[must_use = "apply every mask before signing the derivative"]
pub struct ThumbnailPlan {
    tiles: Vec<Tile>,
    expires_at_secs: Option<i64>,
}

impl ThumbnailPlan {
    pub fn tiles(&self) -> &[Tile] {
        &self.tiles
    }

    /// Exclusive Unix deadline. Never restart the TTL at signing time.
    /// A fully masked result needs only local placeholders and gets no URL.
    pub fn expires_at_secs(&self) -> Option<i64> {
        self.expires_at_secs
    }
}

pub struct ThumbnailAclGuard {
    tenant_id: i64,
    recording: RecordingId,
    authority: AuthorityKey,
    last_now_secs: i64,
    window: Range<u64>,
    withdrawals: Vec<Range<u64>>,
}

impl ThumbnailAclGuard {
    pub fn new(
        tenant_id: i64,
        recording: RecordingId,
        authority: AuthorityKey,
    ) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !matches!(authority.scope, ResourceScope::Meeting(_))
            || !(1..=i64::MAX as u64).contains(&authority.generation.0)
        {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            recording,
            authority,
            last_now_secs: 0,
            window: 0..0,
            withdrawals: Vec::new(),
        })
    }

    /// Use the server clock, including on denied attempts. The callback must
    /// return None if any current grant, policy or consent evidence is missing.
    pub fn evaluate<'a>(
        &mut self,
        now_secs: i64,
        requested_ttl_secs: i64,
        authorize: impl FnOnce(RecordingId) -> Option<ThumbnailSnapshot<'a>>,
    ) -> Result<ThumbnailPlan, Denied> {
        let regressed = now_secs < self.last_now_secs;
        self.last_now_secs = self.last_now_secs.max(now_secs);
        let current = authorize(self.recording).ok_or(Denied)?;
        let playback = &current.playback;
        if playback.tenant_id != self.tenant_id
            || playback.fence.recording != self.recording
            || self
                .authority
                .check_current(playback.fence.authority)
                .is_err()
            || playback.participant.actor != self.authority.actor
        {
            return Err(Denied);
        }

        // Retain valid withdrawals even when thumbnail delivery is denied.
        self.advance(playback)?;
        if regressed
            || playback.fence.hold != LegalHold::Clear
            || !playback.participant.may_view
            || playback.participant.consent != Consent::Granted
            || !current.allow_thumbnails
        {
            return Err(Denied);
        }

        let remaining = current
            .grant_expires_at_secs
            .checked_sub(now_secs)
            .ok_or(Denied)?;
        let ttl = requested_ttl_secs
            .min(current.max_ttl_secs)
            .min(MAX_SIGNED_TTL_SECS)
            .min(remaining);
        if ttl <= 0 {
            return Err(Denied);
        }
        let deadline = now_secs.checked_add(ttl).ok_or(Denied)?;
        self.plan_tiles(current.frames, deadline)
    }

    fn advance(&mut self, playback: &PlaybackSnapshot<'_>) -> Result<(), Denied> {
        let window = &playback.window_us;
        let duration = window.end.checked_sub(window.start).ok_or(Denied)?;
        if !(1..=MAX_TOTAL_DURATION_US).contains(&duration)
            || window.start < self.window.start
            || window.end < self.window.end
            || playback.consent_gaps.len() > MAX_CONSENT_GAPS
        {
            return Err(Denied);
        }
        // Validate even the gaps after the last tile before emitting any result.
        let mut cursor = window.start;
        for gap in playback.consent_gaps {
            if gap.is_empty() || gap.start < cursor || gap.end > window.end {
                return Err(Denied);
            }
            cursor = gap.end;
        }

        // A newer snapshot may split or merge gaps, but it cannot reopen
        // withdrawn pixels still inside the published window.
        let mut incoming = playback.consent_gaps.iter().peekable();
        for old in &self.withdrawals {
            let mut start = old.start.max(window.start);
            while start < old.end {
                while incoming.next_if(|gap| gap.end <= start).is_some() {}
                let gap = incoming.peek().ok_or(Denied)?;
                if gap.start > start {
                    return Err(Denied);
                }
                start = gap.end;
            }
        }
        if self.withdrawals != playback.consent_gaps {
            let additional = playback
                .consent_gaps
                .len()
                .saturating_sub(self.withdrawals.len());
            self.withdrawals
                .try_reserve_exact(additional)
                .map_err(|_| Denied)?;
            self.withdrawals.clear();
            self.withdrawals.extend_from_slice(playback.consent_gaps);
        }
        self.window = window.clone();
        Ok(())
    }

    fn plan_tiles(
        &self,
        frames: &[ThumbnailFrame],
        deadline: i64,
    ) -> Result<ThumbnailPlan, Denied> {
        if !(1..=MAX_FRAMES).contains(&frames.len()) {
            return Err(Denied);
        }
        let mut tiles = Vec::new();
        tiles.try_reserve_exact(frames.len()).map_err(|_| Denied)?;
        let mut expires_at_secs = None;
        let mut gaps = self.withdrawals.iter().peekable();
        let mut previous_end = self.window.start;
        for (frame_index, frame) in frames.iter().enumerate() {
            let start = u64::try_from(frame.pts_us).map_err(|_| Denied)?;
            let duration = u64::try_from(frame.duration_us).map_err(|_| Denied)?;
            if start < previous_end || !(1..=MAX_INTERVAL_US).contains(&duration) {
                return Err(Denied);
            }
            let end = start.checked_add(duration).ok_or(Denied)?;
            if end > self.window.end || i64::try_from(end).is_err() {
                return Err(Denied);
            }
            previous_end = end;

            // Half-open intervals. Keep a spanning gap for subsequent tiles.
            while gaps.next_if(|gap| gap.end <= start).is_some() {}
            if gaps.peek().is_some_and(|gap| gap.start < end) {
                tiles.push(Tile::Masked);
            } else {
                expires_at_secs = Some(deadline);
                tiles.push(Tile::Visible { frame_index });
            }
        }
        Ok(ThumbnailPlan {
            tiles,
            expires_at_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hls_segment_manifest::ManifestFence;
    use crate::transcript_retention_plan::Participant;
    use setjoin_contracts::ids::{ActorId, Generation, MeetingId};
    use std::slice::from_ref;
    use Tile::{Masked, Visible};

    const fn frame(pts_us: i64, duration_us: i64) -> ThumbnailFrame {
        ThumbnailFrame {
            pts_us,
            duration_us,
        }
    }

    const SINGLE: &[ThumbnailFrame] = &[frame(10, 10)];

    fn snapshot<'a>(frames: &'a [ThumbnailFrame], gaps: &'a [Range<u64>]) -> ThumbnailSnapshot<'a> {
        let actor = ActorId::new(2).unwrap();
        ThumbnailSnapshot {
            playback: PlaybackSnapshot {
                tenant_id: 1,
                fence: ManifestFence {
                    recording: RecordingId::new(3).unwrap(),
                    authority: AuthorityKey {
                        actor,
                        scope: ResourceScope::Meeting(MeetingId::new(4).unwrap()),
                        generation: Generation(5),
                    },
                    hold: LegalHold::Clear,
                },
                participant: Participant {
                    actor,
                    consent: Consent::Granted,
                    may_view: true,
                },
                window_us: 10..100,
                consent_gaps: gaps,
            },
            allow_thumbnails: true,
            max_ttl_secs: 60,
            grant_expires_at_secs: 1_000,
            frames,
        }
    }

    fn guard() -> ThumbnailAclGuard {
        let p = snapshot(SINGLE, &[]).playback;
        ThumbnailAclGuard::new(p.tenant_id, p.fence.recording, p.fence.authority).unwrap()
    }

    #[test]
    fn rejects_invalid_scope_before_use() {
        let p = snapshot(SINGLE, &[]).playback;
        let key = p.fence.authority;
        let new = |tenant, authority| ThumbnailAclGuard::new(tenant, p.fence.recording, authority);
        for tenant in [-1, 0] {
            assert!(new(tenant, key).is_err());
        }
        for generation in [Generation(0), Generation(i64::MAX as u64 + 1)] {
            assert!(new(1, AuthorityKey { generation, ..key }).is_err());
        }
        let scope = ResourceScope::User(key.actor);
        assert!(new(1, AuthorityKey { scope, ..key }).is_err());
    }

    #[test]
    fn rechecks_every_grant_and_returns_only_opaque_denials() -> Result<(), Denied> {
        let mut guard = guard();
        let plan = guard.evaluate(0, 1, |id| {
            assert_eq!(id, RecordingId::new(3).unwrap());
            Some(snapshot(SINGLE, &[]))
        })?;
        assert_eq!(plan.tiles(), &[Visible { frame_index: 0 }]);
        assert_eq!(guard.evaluate(0, 1, |_| None).err(), Some(Denied));

        let mut deny = |change: fn(&mut ThumbnailSnapshot<'_>)| {
            let mut s = snapshot(SINGLE, &[]);
            change(&mut s);
            assert_eq!(guard.evaluate(0, 1, |_| Some(s)).err(), Some(Denied));
        };
        deny(|s| s.playback.tenant_id = 9);
        deny(|s| s.playback.fence.recording = RecordingId::new(9).unwrap());
        deny(|s| s.playback.fence.authority.actor = ActorId::new(9).unwrap());
        deny(|s| {
            s.playback.fence.authority.scope = ResourceScope::Meeting(MeetingId::new(9).unwrap())
        });
        deny(|s| s.playback.fence.authority.generation = Generation(6));
        deny(|s| s.playback.fence.hold = LegalHold::Unknown);
        deny(|s| s.playback.fence.hold = LegalHold::Active);
        deny(|s| s.playback.participant.actor = ActorId::new(9).unwrap());
        deny(|s| s.playback.participant.may_view = false);
        deny(|s| s.playback.participant.consent = Consent::Unknown);
        deny(|s| s.playback.participant.consent = Consent::Withdrawn);
        deny(|s| s.allow_thumbnails = false);
        Ok(())
    }

    #[test]
    fn masks_any_overlap_and_preserves_sprite_positions() -> Result<(), Denied> {
        let frames = [
            frame(10, 10),
            frame(20, 10),
            frame(30, 10),
            frame(40, 10),
            frame(50, 10),
        ];
        let gaps = [20..21, 22..23, 29..41, 45..50, 60..61];
        let plan = guard().evaluate(1, 10, |_| Some(snapshot(&frames, &gaps)))?;
        assert_eq!(
            plan.tiles(),
            &[
                Visible { frame_index: 0 },
                Masked,
                Masked,
                Masked,
                Visible { frame_index: 4 }
            ]
        );
        assert_eq!(plan.expires_at_secs(), Some(11));
        Ok(())
    }

    #[test]
    fn withdrawal_replaces_a_previously_visible_thumbnail_without_a_url() -> Result<(), Denied> {
        let mut guard = guard();
        let first = guard.evaluate(1, 1, |_| Some(snapshot(SINGLE, &[])))?;
        assert_eq!(first.expires_at_secs(), Some(2));
        for gap in [19..20, 12..20, 10..100] {
            let plan = guard.evaluate(1, 1, |_| Some(snapshot(SINGLE, from_ref(&gap))))?;
            assert_eq!(plan.tiles(), &[Masked]);
            assert_eq!(plan.expires_at_secs(), None);
        }
        Ok(())
    }

    #[test]
    fn disabled_thumbnails_still_record_withdrawals() -> Result<(), Denied> {
        let mut guard = guard();
        let gap = 12..14;
        let mut disabled = snapshot(SINGLE, from_ref(&gap));
        disabled.allow_thumbnails = false;
        assert!(guard.evaluate(1, 1, |_| Some(disabled)).is_err());
        assert!(guard
            .evaluate(2, 1, |_| Some(snapshot(SINGLE, &[])))
            .is_err());
        let plan = guard.evaluate(3, 1, |_| Some(snapshot(SINGLE, from_ref(&gap))))?;
        assert_eq!(plan.tiles(), &[Masked]);
        assert_eq!(plan.expires_at_secs(), None);
        Ok(())
    }

    #[test]
    fn stale_snapshots_cannot_restore_withdrawn_pixels() -> Result<(), Denied> {
        let mut guard = guard();
        let mut evaluate = |window, gaps: &[Range<u64>], frames: &[ThumbnailFrame]| {
            let mut s = snapshot(frames, gaps);
            s.playback.window_us = window;
            guard
                .evaluate(1, 1, |_| Some(s))
                .map(|p| p.expires_at_secs())
        };
        let gap = 12..19;
        assert!(evaluate(10..100, from_ref(&gap), &[]).is_err());
        assert!(evaluate(10..100, &[], SINGLE).is_err());
        assert!(evaluate(10..100, &[12..15, 16..19], SINGLE).is_err());
        assert_eq!(evaluate(10..100, &[12..15, 15..19], SINGLE)?, None);
        assert_eq!(evaluate(10..100, from_ref(&gap), SINGLE)?, None);
        assert!(evaluate(9..100, from_ref(&gap), SINGLE).is_err());
        assert!(evaluate(10..99, from_ref(&gap), SINGLE).is_err());
        assert_eq!(evaluate(19..100, &[], &[frame(19, 1)])?, Some(2));
        assert!(evaluate(10..100, &[], SINGLE).is_err());
        Ok(())
    }

    #[test]
    fn shortest_positive_lifetime_wins_without_overflow() -> Result<(), Denied> {
        let expiry = |now, request, policy, grant| {
            let mut s = snapshot(SINGLE, &[]);
            s.max_ttl_secs = policy;
            s.grant_expires_at_secs = grant;
            guard()
                .evaluate(now, request, |_| Some(s))
                .map(|p| p.expires_at_secs())
        };
        assert_eq!(expiry(10, 3, 60, 100)?, Some(13));
        assert_eq!(expiry(10, 80, 60, 100)?, Some(70));
        assert_eq!(expiry(10, 80, 60, 11)?, Some(11));
        let max = i64::MAX;
        assert_eq!(expiry(10, max, max, max)?, Some(10 + MAX_SIGNED_TTL_SECS));
        assert_eq!(expiry(max - 1, max, max, max)?, Some(max));
        for invalid in [i64::MIN, -1, 0] {
            assert_eq!(expiry(10, invalid, 60, 100), Err(Denied));
            assert_eq!(expiry(10, 60, invalid, 100), Err(Denied));
            assert_eq!(expiry(10, 60, 60, invalid), Err(Denied));
        }
        for expired in [9, 10] {
            assert_eq!(expiry(10, 60, 60, expired), Err(Denied));
        }
        Ok(())
    }

    #[test]
    fn clock_rollback_cannot_hide_a_thumbnail_withdrawal() -> Result<(), Denied> {
        let mut guard = guard();
        let gap = 19..20;
        let clear = |_| Some(snapshot(SINGLE, &[]));
        let withdrawn = |_| Some(snapshot(SINGLE, from_ref(&gap)));
        assert!(guard.evaluate(10, 1, clear)?.expires_at_secs().is_some());
        assert!(guard.evaluate(8, 1, withdrawn).is_err());
        assert!(guard.evaluate(9, 1, withdrawn).is_err());
        assert!(guard.evaluate(10, 1, clear).is_err());
        let plan = guard.evaluate(10, 1, withdrawn)?;
        assert_eq!(plan.tiles(), &[Masked]);
        assert_eq!(plan.expires_at_secs(), None);
        Ok(())
    }

    #[test]
    fn rejects_clock_rollback_even_after_denial() {
        let mut guard = guard();
        let allow = |_| Some(snapshot(SINGLE, &[]));
        assert!(guard.evaluate(-1, 1, allow).is_err());
        assert!(guard.evaluate(10, 1, allow).is_ok());
        assert!(guard.evaluate(9, 1, allow).is_err());
        assert!(guard.evaluate(12, 1, |_| None).is_err());
        assert!(guard.evaluate(11, 1, allow).is_err());
        assert!(guard.evaluate(12, 1, allow).is_ok());
    }

    #[test]
    fn malformed_frames_never_release_partial_results() {
        let check = |frames: &[ThumbnailFrame]| {
            assert_eq!(
                guard()
                    .evaluate(0, 1, |_| Some(snapshot(frames, &[])))
                    .err(),
                Some(Denied)
            );
        };
        check(&[]);
        for bad in [
            frame(-1, 20),
            frame(9, 1),
            frame(20, 0),
            frame(20, -1),
            frame(99, 2),
            frame(100, 1),
            frame(20, i64::MAX),
        ] {
            check(from_ref(&bad));
        }
        for bad in [frame(20, 10), frame(10, 10), frame(29, 2)] {
            check(&[frame(20, 10), bad]);
        }
        let gap = 10..100;
        let frames = [frame(10, 1), frame(12, 0)];
        assert!(guard()
            .evaluate(0, 1, |_| Some(snapshot(&frames, from_ref(&gap))))
            .is_err());
    }

    #[test]
    fn enforces_duration_and_signed_pts_limits() {
        let evaluate = |start, duration| {
            let frames = [frame(start, duration)];
            let mut s = snapshot(&frames, &[]);
            let origin = start as u64;
            s.playback.window_us = origin..origin + MAX_TOTAL_DURATION_US;
            guard().evaluate(1, 1, |_| Some(s))
        };
        assert!(evaluate(0, MAX_INTERVAL_US as i64).is_ok());
        assert!(evaluate(0, MAX_INTERVAL_US as i64 + 1).is_err());
        assert!(evaluate(i64::MAX - 1, 1).is_ok());
        assert!(evaluate(i64::MAX - 1, 2).is_err());
    }

    #[test]
    fn validates_entire_window_and_withdrawal_list() {
        let check = |window, gaps: &[Range<u64>]| {
            let mut s = snapshot(SINGLE, gaps);
            s.playback.window_us = window;
            assert!(guard().evaluate(0, 1, |_| Some(s)).is_err());
        };
        for (start, end) in [(10, 10), (11, 10), (0, MAX_TOTAL_DURATION_US + 1)] {
            check(start..end, &[]);
        }
        for (start, end) in [(9, 10), (20, 20), (30, 29), (99, 101)] {
            check(10..100, from_ref(&(start..end)));
        }
        check(10..100, &[30..40, 20..25]);
        check(10..100, &[30..40, 39..50]);
        check(10..100, &[10..11, 90..101]);
    }

    #[test]
    fn budgets_count_masked_frames_and_unreferenced_gaps() -> Result<(), Denied> {
        let frames: Vec<_> = (0..=MAX_FRAMES).map(|n| frame(n as i64, 1)).collect();
        let gaps: Vec<_> = (0..=MAX_CONSENT_GAPS as u64).map(|n| n..n + 1).collect();
        let evaluate = |frames: &[ThumbnailFrame], gaps: &[Range<u64>]| {
            let mut s = snapshot(frames, gaps);
            s.playback.window_us = 0..MAX_TOTAL_DURATION_US;
            guard().evaluate(0, 1, |_| Some(s))
        };
        let plan = evaluate(&frames[..MAX_FRAMES], &gaps[..MAX_CONSENT_GAPS])?;
        assert_eq!(plan.tiles().len(), MAX_FRAMES);
        assert!(plan.tiles().iter().all(|tile| *tile == Masked));
        assert_eq!(plan.expires_at_secs(), None);
        assert!(evaluate(&frames, &[]).is_err());
        assert!(evaluate(SINGLE, &gaps).is_err());
        Ok(())
    }
}
