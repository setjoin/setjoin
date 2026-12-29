//! HLS and DASH fragment admission for one authenticated session and rendition.
//! Serialize checks and revocation through the same guard. Resolve the current
//! playlist, playback rights and complete withdrawal spans under one fence and
//! hold it through delivery. Stop delivery on revocation or expiry.
//!
//! The cache holds one verified immutable fragment identity, never bytes or
//! reusable permission. Serve only the exact version identified by the digest.
#![forbid(unsafe_code)]

use crate::dvr_seek_window::{DvrSeekWindow, PlaybackSnapshot, SeekError, SeekTarget};
use crate::hls_segment_manifest::{ManifestEntry, Segment, SegmentManifest};
use crate::playback_token_guard::{PlaybackGrant, PlaybackPolicy};
use crate::watermark_burn_policy::Scope;
use setjoin_contracts::{
    authority::AuthorityKey,
    ids::{Digest, Generation},
};
use std::sync::Arc;

/// Trusted live facts for the authenticated viewer. The playlist must be
/// resolved in this tenant and recording, independently of the requested name.
/// Within a rendition, sequence numbers are immutable and both edges of the
/// playlist move only forward. A discontinuity requires a fresh session.
pub struct SegmentSnapshot<'a> {
    pub policy: PlaybackPolicy,
    pub session_generation: Generation,
    pub playback: PlaybackSnapshot<'a>,
    pub playlist: &'a SegmentManifest,
}

/// All refusals look alike, including absent media and verification failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

#[derive(Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct SegmentAdmission {
    pub scope: Scope,
    pub sequence: u64,
    pub sha256: Digest,
    /// Exclusive Unix deadline of the original session, even on a cache hit.
    pub expires_at_secs: i64,
}

pub struct HlsSegmentAclGuard {
    scope: Scope,
    authority: AuthorityKey,
    session_generation: Generation,
    live: Option<LiveSession>,
}

struct LiveSession {
    grant: PlaybackGrant,
    window: DvrSeekWindow,
    playlist: Option<Arc<[ManifestEntry]>>,
    cached: Option<Segment>,
}

// SegmentManifest generates unique, sorted seg-<20 digits>.m4s basenames.
// Exact byte equality excludes traversal, URL encoding and alternate spellings.
fn lookup<'a>(playlist: &'a SegmentManifest, name: &str) -> Option<&'a ManifestEntry> {
    if name.len() != "seg-00000000000000000000.m4s".len() {
        return None;
    }
    let rows = playlist.entries();
    let index = rows
        .binary_search_by(|row| row.filename.as_str().cmp(name))
        .ok()?;
    rows.get(index)
}

impl HlsSegmentAclGuard {
    /// Issue once from authenticated facts. PlaybackGrant validates the
    /// policy, caps the TTL and checks UTC addition before any state exists.
    pub fn issue(
        policy: PlaybackPolicy,
        authority: AuthorityKey,
        session_generation: Generation,
        now_secs: i64,
        ttl_secs: i64,
    ) -> Result<Self, Denied> {
        let scope = policy.binding.scope;
        if scope.viewer != authority.actor || !(1..=i64::MAX as u64).contains(&session_generation.0)
        {
            return Err(Denied);
        }
        let window =
            DvrSeekWindow::new(scope.tenant_id, scope.recording, authority).map_err(|_| Denied)?;
        let grant = PlaybackGrant::issue(policy, now_secs, ttl_secs).map_err(|_| Denied)?;
        Ok(Self {
            scope,
            authority,
            session_generation,
            live: Some(LiveSession {
                grant,
                window,
                playlist: None,
                cached: None,
            }),
        })
    }

    /// Called by the trusted revocation listener for this exact session.
    /// Reauthorization requires issuing a new guard.
    pub fn revoke(&mut self) {
        self.live = None;
    }

    /// Pass the raw relative name before URL decoding or path normalization.
    /// Return None from authorize on any missing evidence. On a cache miss,
    /// independently measure the immutable media under the supplied scope
    /// and manifest basename. Never open a request-supplied path.
    pub fn admit<'a>(
        &mut self,
        name: &str,
        now_secs: i64,
        authorize: impl FnOnce(Scope) -> Option<SegmentSnapshot<'a>>,
        read_sha256: impl FnOnce(Scope, &str) -> Option<Digest>,
    ) -> Result<SegmentAdmission, Denied> {
        if now_secs < 0 {
            return Err(Denied);
        }
        let live = self.live.as_mut().ok_or(Denied)?;
        let Some(current) = authorize(self.scope) else {
            self.revoke();
            return Err(Denied);
        };
        let playback = current.playback;
        let fence = playback.fence;
        // A different principal or recording cannot invalidate this session.
        if current.policy.binding.scope != self.scope
            || playback.tenant_id != self.scope.tenant_id
            || fence.recording != self.scope.recording
            || current.playlist.recording() != self.scope.recording
            || current.playlist.meeting_scope() != self.authority.scope
            || fence.authority.actor != self.scope.viewer
            || fence.authority.scope != self.authority.scope
            || playback.participant.actor != self.scope.viewer
        {
            return Err(Denied);
        }
        let entry = lookup(current.playlist, name);
        if let (Some(previous), Some(row)) = (&live.cached, entry) {
            if previous.sequence == row.segment.sequence && previous != &row.segment {
                self.revoke();
                return Err(Denied);
            }
        }
        let start = entry.map_or(playback.window_us.start, |row| row.segment.pts_us);
        let duration = entry.map_or(0, |row| row.segment.duration_us);
        let end = start.checked_add(duration).ok_or(Denied)?;
        if current.session_generation != self.session_generation
            || self.authority.check_current(fence.authority).is_err()
            || current.playlist.legal_hold_pinned()
            || live.grant.validate(current.policy, now_secs).is_err()
        {
            self.revoke();
            return Err(Denied);
        }
        // Even a miss must observe withdrawals and advance the live window.
        let seek = live
            .window
            .evaluate(SeekTarget::PtsUs(start), |_| Some(playback));
        let cached = live.cached.take();
        match seek {
            Ok(_) | Err(SeekError::ConsentGap | SeekError::OutsideWindow) => {}
            Err(SeekError::Unauthorized) => {
                self.revoke();
                return Err(Denied);
            }
            Err(_) => return Err(Denied),
        }
        // Playlist membership may narrow independently of the DVR clock.
        // Preserve its new floor even when the requested segment just aged out.
        let rows = current.playlist.shared_entries();
        if let Some(previous) = &live.playlist {
            let first = rows.first().ok_or(Denied)?.segment.sequence;
            let last = rows.last().ok_or(Denied)?.segment.sequence;
            if first < previous.first().ok_or(Denied)?.segment.sequence
                || last < previous.last().ok_or(Denied)?.segment.sequence
            {
                return Err(Denied);
            }
            // A withdrawal can evict the cache, but never the sequence bindings.
            if !Arc::ptr_eq(previous, &rows) {
                let offset = previous.partition_point(|row| row.segment.sequence < first);
                if !rows.starts_with(&previous[offset..]) {
                    self.revoke();
                    return Err(Denied);
                }
            }
        }
        live.playlist = Some(rows);
        let decision = seek.map_err(|_| Denied)?;
        let entry = entry.ok_or(Denied)?;
        let segment = &entry.segment;
        if end > decision.play_until_pts_us {
            return Err(Denied);
        }
        let admission = SegmentAdmission {
            scope: self.scope,
            sequence: segment.sequence,
            sha256: Digest::from_hex(&segment.sha256).map_err(|_| Denied)?,
            expires_at_secs: live.grant.expires_at_secs(),
        };
        if cached.as_ref() == Some(segment) {
            live.cached = cached;
        } else {
            if read_sha256(self.scope, &entry.filename) != Some(admission.sha256) {
                return Err(Denied);
            }
            live.cached = Some(segment.clone());
        }
        Ok(admission)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hls_segment_manifest::{build_segment_manifest, ManifestError, ManifestFence};
    use crate::playback_token_guard::{PlaybackBinding, MAX_TTL};
    use crate::transcript_retention_plan::{Consent, LegalHold, Participant};
    use setjoin_contracts::{
        authority::ResourceScope,
        ids::{ActorId, MeetingId, RecordingId},
    };
    use std::ops::Range;

    const FIRST: &str = "seg-00000000000000000007.m4s";
    const SECOND: &str = "seg-00000000000000000008.m4s";
    const SESSION: Generation = Generation(6);

    fn fence() -> ManifestFence {
        ManifestFence {
            recording: RecordingId::new(2).unwrap(),
            authority: AuthorityKey {
                actor: ActorId::new(3).unwrap(),
                scope: ResourceScope::Meeting(MeetingId::new(4).unwrap()),
                generation: Generation(5),
            },
            hold: LegalHold::Clear,
        }
    }

    fn policy() -> PlaybackPolicy {
        PlaybackPolicy {
            binding: PlaybackBinding {
                scope: Scope {
                    tenant_id: 1,
                    recording: fence().recording,
                    viewer: fence().authority.actor,
                },
                revocation_epoch: 7,
                consent_epoch: 8,
                watermark_epoch: 9,
            },
            may_play: true,
            consent: Consent::Granted,
            revoked_through_secs: None,
        }
    }

    fn playlist() -> SegmentManifest {
        let segments = [(7, 10, "ab"), (8, 20, "cd")].map(|(sequence, pts_us, hex)| Segment {
            sequence,
            pts_us,
            duration_us: 10,
            sha256: hex.repeat(32),
        });
        build_segment_manifest(fence().recording, fence().authority, &segments, |_| {
            Some(fence())
        })
        .unwrap()
    }

    fn snapshot<'a>(playlist: &'a SegmentManifest, gaps: &'a [Range<u64>]) -> SegmentSnapshot<'a> {
        SegmentSnapshot {
            policy: policy(),
            session_generation: SESSION,
            playback: PlaybackSnapshot {
                tenant_id: 1,
                fence: fence(),
                participant: Participant {
                    actor: fence().authority.actor,
                    consent: Consent::Granted,
                    may_view: true,
                },
                window_us: 10..30,
                consent_gaps: gaps,
            },
            playlist,
        }
    }

    fn guard() -> HlsSegmentAclGuard {
        HlsSegmentAclGuard::issue(policy(), fence().authority, SESSION, 0, 60).unwrap()
    }

    fn measure(scope: Scope, name: &str) -> Option<Digest> {
        assert!(scope == policy().binding.scope);
        match name {
            FIRST => Some(Digest([0xab; 32])),
            SECOND => Some(Digest([0xcd; 32])),
            _ => None,
        }
    }

    fn no_read(_: Scope, _: &str) -> Option<Digest> {
        panic!("unexpected media read")
    }

    fn warm(guard: &mut HlsSegmentAclGuard, list: &SegmentManifest) {
        let first = guard
            .admit(FIRST, 1, |_| Some(snapshot(list, &[])), measure)
            .unwrap();
        assert_eq!(first.sequence, 7);
        assert_eq!(first.sha256, Digest([0xab; 32]));
        assert_eq!(first.expires_at_secs, 60);
    }

    #[test]
    fn cache_is_one_fragment_and_never_caches_permission() -> Result<(), Denied> {
        let list = playlist();
        let mut guard = guard();
        warm(&mut guard, &list);
        let mut checked = false;
        let retry = guard.admit(
            FIRST,
            2,
            |scope| {
                checked = true;
                assert!(scope == policy().binding.scope);
                Some(snapshot(&list, &[]))
            },
            no_read,
        )?;
        assert!(checked);
        assert_eq!(retry.expires_at_secs, 60);
        let next = guard.admit(SECOND, 3, |_| Some(snapshot(&list, &[])), measure)?;
        assert_eq!(next.sequence, 8);
        assert!(guard
            .admit(FIRST, 4, |_| Some(snapshot(&list, &[])), |_, _| None)
            .is_err());
        assert!(guard.live.as_ref().unwrap().cached.is_none());
        assert!(guard
            .admit(
                FIRST,
                5,
                |_| Some(snapshot(&list, &[])),
                |_, _| Some(next.sha256)
            )
            .is_err());
        assert!(guard.live.as_ref().unwrap().cached.is_none());
        Ok(())
    }

    #[test]
    fn revocation_evicts_and_stale_policy_cannot_restore_the_session() {
        let list = playlist();
        for case in 0..11 {
            let mut guard = guard();
            warm(&mut guard, &list);
            let mut live = snapshot(&list, &[]);
            match case {
                0 => live.session_generation = Generation(7),
                1 => live.policy.binding.revocation_epoch += 1,
                2 => live.policy.revoked_through_secs = Some(0),
                3 => live.policy.may_play = false,
                4 => live.playback.fence.authority.generation = Generation(6),
                5 => live.playback.participant.may_view = false,
                6 => live.playback.participant.consent = Consent::Withdrawn,
                7 => live.policy.consent = Consent::Unknown,
                8 => live.playback.fence.hold = LegalHold::Active,
                9 => live.playback.fence.hold = LegalHold::Unknown,
                _ => guard.revoke(),
            }
            assert!(guard.admit(FIRST, 2, |_| Some(live), no_read).is_err());
            assert!(guard.live.is_none());
            assert!(guard
                .admit(FIRST, 3, |_| Some(snapshot(&list, &[])), no_read)
                .is_err());
        }
        let mut guard = guard();
        warm(&mut guard, &list);
        assert!(guard.admit(FIRST, 2, |_| None, no_read).is_err());
        assert!(guard.live.is_none());
    }

    #[test]
    fn foreign_scope_and_negative_time_cannot_poison_a_warm_session() {
        let list = playlist();
        let mut guard = guard();
        warm(&mut guard, &list);
        let other = ActorId::new(99).unwrap();
        for case in 0..8 {
            let mut live = snapshot(&list, &[]);
            match case {
                0 => live.policy.binding.scope.tenant_id = 0,
                1 => live.policy.binding.scope.recording = RecordingId::new(99).unwrap(),
                2 => live.policy.binding.scope.viewer = other,
                3 => live.playback.tenant_id = 2,
                4 => live.playback.fence.recording = RecordingId::new(99).unwrap(),
                5 => live.playback.fence.authority.actor = other,
                6 => live.playback.fence.authority.scope = ResourceScope::User(other),
                _ => live.playback.participant.actor = other,
            }
            assert!(guard
                .admit(FIRST, i64::MAX, |_| Some(live), no_read)
                .is_err());
        }
        assert!(guard.admit(FIRST, -1, |_| None, no_read).is_err());
        assert!(guard
            .admit(FIRST, 2, |_| Some(snapshot(&list, &[])), no_read)
            .is_ok());
    }

    #[test]
    fn playlist_must_match_the_recording_even_on_a_cache_hit() {
        assert_foreign_playlist_denied(ManifestFence {
            recording: RecordingId::new(99).unwrap(),
            ..fence()
        });
    }

    #[test]
    fn playlist_must_match_the_meeting_even_on_a_cache_hit() {
        let mut other = fence();
        other.authority.scope = ResourceScope::Meeting(MeetingId::new(99).unwrap());
        assert_foreign_playlist_denied(other);
    }

    fn assert_foreign_playlist_denied(other: ManifestFence) {
        let list = playlist();
        let segments: Vec<_> = list.entries().iter().map(|e| e.segment.clone()).collect();
        let foreign =
            build_segment_manifest(other.recording, other.authority, &segments, |_| Some(other))
                .unwrap();
        let mut guard = guard();
        warm(&mut guard, &list);
        for name in [FIRST, SECOND] {
            assert!(guard
                .admit(name, 2, |_| Some(snapshot(&foreign, &[])), no_read)
                .is_err());
        }
        assert!(guard
            .admit(FIRST, 3, |_| Some(snapshot(&list, &[])), no_read)
            .is_ok());
    }

    #[test]
    fn raw_names_must_equal_a_published_basename() {
        let list = playlist();
        let mut guard = guard();
        let long = "x".repeat(4096);
        for name in [
            "",
            ".",
            "..",
            "../seg-00000000000000000007.m4s",
            r"..\seg-00000000000000000007.m4s",
            "/seg-00000000000000000007.m4s",
            "https://example.invalid/seg-00000000000000000007.m4s",
            "%2e%2e%2fseg-00000000000000000007.m4s",
            "seg-00000000000000000007.m4s?x",
            "seg-00000000000000000007.m4s#x",
            "seg-00000000000000000007.m4s\0",
            "seg-00000000000000000007.m4s\n",
            "seg-00000000000000000007.M4S",
            "seg-00000000000000000007.m4\u{ad}",
            "seg-00000000000000000009.m4s",
            "seg-7.m4s",
            "seg-0000000000000000000/.m4s",
            &long,
        ] {
            let result = guard.admit(name, 1, |_| Some(snapshot(&list, &[])), no_read);
            assert_eq!(format!("{:?}", result.err()), "Some(Denied)");
        }
    }

    #[test]
    fn partial_withdrawal_evicts_and_cannot_be_undone_by_a_stale_snapshot() {
        let list = playlist();
        for gap in [10..11, 14..15, 19..20] {
            let mut guard = guard();
            warm(&mut guard, &list);
            let gaps = [gap];
            let current = || Some(snapshot(&list, &gaps));
            assert!(guard.admit(FIRST, 2, |_| current(), no_read).is_err());
            assert!(guard.live.as_ref().unwrap().cached.is_none());
            assert!(guard
                .admit(FIRST, 3, |_| Some(snapshot(&list, &[])), no_read)
                .is_err());
            assert!(guard.admit(SECOND, 4, |_| current(), measure).is_ok());
        }
    }

    #[test]
    fn a_playlist_miss_retires_old_sequences_even_if_the_dvr_window_is_unchanged() {
        let list = playlist();
        let remaining = &list.entries().last().unwrap().segment;
        let advanced = build_segment_manifest(
            fence().recording,
            fence().authority,
            std::slice::from_ref(remaining),
            |_| Some(fence()),
        )
        .unwrap();
        let mut guard = guard();
        warm(&mut guard, &list);
        assert!(guard
            .admit(FIRST, 2, |_| Some(snapshot(&advanced, &[])), no_read)
            .is_err());
        assert!(guard
            .admit(FIRST, 3, |_| Some(snapshot(&list, &[])), no_read)
            .is_err());
        assert!(guard
            .admit(SECOND, 4, |_| Some(snapshot(&advanced, &[])), measure)
            .is_ok());
    }

    #[test]
    fn cached_fragment_cannot_move_out_of_a_withdrawal_on_retry() -> Result<(), ManifestError> {
        let list = playlist();
        let f = fence();
        for (start, duration, gap) in [(10, 9, 19..20), (11, 10, 10..11)] {
            let mut guard = guard();
            warm(&mut guard, &list);
            let mut segments: Vec<_> = list.entries().iter().map(|e| e.segment.clone()).collect();
            segments[0].pts_us = start;
            segments[0].duration_us = duration;
            segments[1].pts_us = start + duration;
            segments[1].duration_us = 30 - segments[1].pts_us;
            let changed = build_segment_manifest(f.recording, f.authority, &segments, |_| Some(f))?;
            let gaps = [gap];
            assert!(guard
                .admit(FIRST, 2, |_| Some(snapshot(&changed, &gaps)), no_read)
                .is_err());
            assert!(guard.live.is_none());
        }
        Ok(())
    }

    #[test]
    fn withdrawal_keeps_sequence_timing_after_cache_eviction() -> Result<(), ManifestError> {
        let list = playlist();
        let f = fence();
        let mut segments: Vec<_> = list.entries().iter().map(|e| e.segment.clone()).collect();
        segments[0].pts_us = 11;
        segments[0].duration_us = 9;
        let shifted = build_segment_manifest(f.recording, f.authority, &segments, |_| Some(f))?;
        let gap = 10..11;
        let gaps = std::slice::from_ref(&gap);
        let mut guard = guard();
        warm(&mut guard, &list);
        assert!(guard
            .admit(FIRST, 2, |_| Some(snapshot(&list, gaps)), no_read)
            .is_err());
        assert!(guard
            .admit(SECOND, 3, |_| Some(snapshot(&list, gaps)), measure)
            .is_ok());
        assert!(guard
            .admit(FIRST, 4, |_| Some(snapshot(&shifted, gaps)), no_read)
            .is_err());
        assert!(guard.live.is_none());
        Ok(())
    }

    #[test]
    fn full_fragment_must_fit_the_current_window_even_on_retry() {
        let list = playlist();
        let mut guard = guard();
        let at = |window| {
            let mut live = snapshot(&list, &[]);
            live.playback.window_us = window;
            Some(live)
        };
        assert!(guard.admit(FIRST, 0, |_| at(10..19), no_read).is_err());
        assert!(guard.admit(FIRST, 1, |_| at(10..20), measure).is_ok());
        assert!(guard.admit(FIRST, 2, |_| at(11..30), no_read).is_err());
        assert!(guard.admit(FIRST, 3, |_| at(10..30), no_read).is_err());
        assert!(guard.admit(SECOND, 4, |_| at(20..30), measure).is_ok());
    }

    #[test]
    fn invalid_issuance_and_exclusive_deadline() {
        let issue = |session, now, ttl| {
            HlsSegmentAclGuard::issue(policy(), fence().authority, Generation(session), now, ttl)
        };
        for args in [
            (0, 0, 1),
            (u64::MAX, 0, 1),
            (6, -1, 1),
            (6, 0, 0),
            (6, 0, -1),
            (6, i64::MAX, 1),
        ] {
            assert!(issue(args.0, args.1, args.2).is_err());
        }
        let mut invalid = policy();
        invalid.binding.scope.tenant_id = -1;
        assert!(HlsSegmentAclGuard::issue(invalid, fence().authority, SESSION, 0, 60).is_err());
        let list = playlist();
        let mut guard = issue(6, i64::MAX - MAX_TTL, i64::MAX).unwrap();
        let live = |_| Some(snapshot(&list, &[]));
        let last = guard.admit(FIRST, i64::MAX - 1, live, measure).unwrap();
        assert_eq!(last.expires_at_secs, i64::MAX);
        assert!(guard.admit(FIRST, i64::MAX, live, no_read).is_err());
        assert!(guard.live.is_none());
        assert!(guard.admit(FIRST, i64::MAX - 1, live, no_read).is_err());
    }
}
