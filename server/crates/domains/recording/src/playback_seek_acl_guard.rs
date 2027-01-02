//! Serialize seeks and range requests through one guard per playback token.
//! Resolve live rights and the immutable watermarked rendition under the same
//! fence. Hold it through delivery and stop on expiry or revocation. A seek
//! permits navigation only. Check every byte request separately, even preroll.
#![forbid(unsafe_code)]

use crate::hls_segment_manifest::{MAX_SEGMENTS, MAX_TOTAL_DURATION_US};
use crate::playback_token_guard::{PlaybackBinding, PlaybackGrant, PlaybackPolicy, MAX_TTL};
use crate::transcript_retention_plan::{Consent, LegalHold};
use crate::watermark_burn_policy::Scope;
use setjoin_contracts::ids::Digest;
use std::ops::Range;

pub const MAX_RANGE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RANGE_HEADER_BYTES: usize = 64;

/// One opaque refusal for missing, unauthorized, malformed and unavailable media.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    DirectUser,
    Guest,
    Impersonation,
    Agent,
}

/// Trusted renderer evidence for this exact viewer, policy and media version.
/// Supply None on revocation, failed verification or an inactive watermark.
#[derive(Clone, Copy)]
pub struct WatermarkAttestation {
    pub binding: PlaybackBinding,
    pub rendition_sha256: Digest,
    pub valid_from_secs: i64,
    pub expires_at_secs: i64,
}

/// Fresh server facts. Neither the origin nor the review permission may come
/// from a client. Advance the consent epoch on any segment policy change.
#[derive(Clone, Copy)]
pub struct PlaybackAccess {
    pub policy: PlaybackPolicy,
    pub hold: LegalHold,
    pub origin: Origin,
    /// Explicit administrative permission to review restricted material in
    /// this recording. Registry access or meeting ownership is insufficient.
    pub may_review_restricted: bool,
    pub watermark: Option<WatermarkAttestation>,
    pub max_range_bytes: u64,
}

impl PlaybackAccess {
    fn require_direct_user(&self) -> Result<(), Denied> {
        if self.origin != Origin::DirectUser {
            return Err(Denied);
        }
        Ok(())
    }

    fn attestation(&self, now_secs: i64) -> Result<WatermarkAttestation, Denied> {
        let mark = self.watermark.ok_or(Denied)?;
        if mark.binding != self.policy.binding
            || mark.rendition_sha256.0 == [0; 32]
            || mark.valid_from_secs < 0
            || !(mark.valid_from_secs..mark.expires_at_secs).contains(&now_secs)
        {
            return Err(Denied);
        }
        Ok(mark)
    }
}

/// Half-open intervals from the trusted media index. Classify the entire
/// segment as restricted if any sample or decoding dependency is restricted.
pub struct Segment {
    pub time_us: Range<u64>,
    pub bytes: Range<u64>,
    pub redacted: bool,
    pub trimmed: bool,
    pub consent: Consent,
}

impl Segment {
    fn visible(&self, review: bool) -> bool {
        review || (!self.redacted && !self.trimmed && self.consent == Consent::Granted)
    }
}

/// Complete, ordered partition of the original timeline and the exact
/// watermarked representation. Never estimate offsets from average bitrate.
pub struct Media<'a> {
    pub binding: PlaybackBinding,
    pub rendition_sha256: Digest,
    pub duration_us: u64,
    pub size_bytes: u64,
    pub segments: &'a [Segment],
}

#[derive(Clone, Copy)]
pub enum Request<'a> {
    SeekUs(u64),
    /// All raw Range field values. Exactly one single-range field is required.
    ByteRange(&'a [&'a str]),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Seek {
        /// Stop at this exclusive endpoint. Seek again to resume after a gap.
        playable_us: Range<u64>,
        resume_at_us: Option<u64>,
    },
    /// Exact half-open interval to serve. Never fall back to a full response.
    Bytes(Range<u64>),
}

#[must_use]
pub struct Admission {
    pub rendition_sha256: Digest,
    pub expires_at_secs: i64,
    pub decision: Decision,
}

pub struct PlaybackSeekAclGuard {
    scope: Scope,
    grant: Option<PlaybackGrant>,
    last_now_secs: i64,
}

impl PlaybackSeekAclGuard {
    pub fn issue(policy: PlaybackPolicy, now_secs: i64, ttl_secs: i64) -> Result<Self, Denied> {
        if !(1..=MAX_TTL).contains(&ttl_secs) {
            return Err(Denied);
        }
        let grant = PlaybackGrant::issue(policy, now_secs, ttl_secs).map_err(|_| Denied)?;
        Ok(Self {
            scope: policy.binding.scope,
            grant: Some(grant),
            last_now_secs: now_secs,
        })
    }

    /// Bind the authenticated tenant and viewer to the requested recording
    /// before either lookup. Return None for missing or denied live access.
    /// Resolve the index only after authorization, using the attested digest.
    pub fn admit<'a>(
        &mut self,
        scope: Scope,
        now_secs: i64,
        request: Request<'_>,
        authorize: impl FnOnce(Scope) -> Option<PlaybackAccess>,
        media: impl FnOnce(PlaybackBinding, Digest) -> Option<Media<'a>>,
    ) -> Result<Admission, Denied> {
        if scope != self.scope || now_secs < self.last_now_secs {
            return Err(Denied);
        }
        // Expiry is terminal even when the range itself is malformed.
        let grant = self.grant.as_mut().ok_or(Denied)?;
        if now_secs >= grant.expires_at_secs() {
            self.grant = None;
            return Err(Denied);
        }
        // Reject malformed input and arithmetic overflow without a lookup.
        // Only an authorized request can resolve a target against media bounds.
        let Ok(target) = parse_target(request) else {
            self.last_now_secs = now_secs;
            return Err(Denied);
        };
        let Some(access) = authorize(scope) else {
            self.grant = None;
            return Err(Denied);
        };
        if access.policy.binding.scope != scope {
            return Err(Denied);
        }
        // Observe same-scope withdrawals even if review is independently denied.
        self.last_now_secs = now_secs;
        grant
            .validate(access.policy, now_secs)
            .map_err(|_| Denied)?;
        if access.may_review_restricted {
            access.require_direct_user()?;
        }
        if access.hold != LegalHold::Clear
            || !(1..=MAX_RANGE_BYTES).contains(&access.max_range_bytes)
        {
            return Err(Denied);
        }
        let mark = access.attestation(now_secs)?;
        let index = media(mark.binding, mark.rendition_sha256).ok_or(Denied)?;
        index.validate(mark)?;
        Ok(Admission {
            rendition_sha256: mark.rendition_sha256,
            expires_at_secs: grant.expires_at_secs().min(mark.expires_at_secs),
            decision: index.resolve(
                target,
                access.may_review_restricted,
                access.max_range_bytes,
            )?,
        })
    }
}

impl Media<'_> {
    fn validate(&self, mark: WatermarkAttestation) -> Result<(), Denied> {
        if self.binding != mark.binding
            || self.rendition_sha256 != mark.rendition_sha256
            || !(1..=MAX_TOTAL_DURATION_US).contains(&self.duration_us)
            || !(1..=i64::MAX as u64).contains(&self.size_bytes)
            || !(1..=MAX_SEGMENTS).contains(&self.segments.len())
        {
            return Err(Denied);
        }
        let mut cursor = (0, 0);
        for segment in self.segments {
            if (segment.time_us.start, segment.bytes.start) != cursor
                || segment.time_us.is_empty()
                || segment.bytes.is_empty()
                || segment.consent == Consent::Unknown
            {
                return Err(Denied);
            }
            cursor = (segment.time_us.end, segment.bytes.end);
        }
        if cursor != (self.duration_us, self.size_bytes) {
            return Err(Denied);
        }
        Ok(())
    }

    fn resolve(&self, target: Target, review: bool, limit: u64) -> Result<Decision, Denied> {
        let bytes = match target {
            Target::SeekUs(time) => return self.seek(time, review),
            Target::Bytes(range) => range,
            Target::From(start) => start..self.size_bytes,
            Target::Suffix(count) => {
                self.size_bytes.checked_sub(count).ok_or(Denied)?..self.size_bytes
            }
        };
        let length = bytes.end.checked_sub(bytes.start).ok_or(Denied)?;
        if bytes.end > self.size_bytes
            || !(1..=limit).contains(&length)
            || self.segments.iter().any(|s| {
                s.bytes.start < bytes.end && bytes.start < s.bytes.end && !s.visible(review)
            })
        {
            return Err(Denied);
        }
        Ok(Decision::Bytes(bytes))
    }

    fn seek(&self, target: u64, review: bool) -> Result<Decision, Denied> {
        let mut remaining = self.segments.iter();
        let segment = remaining
            .find(|s| s.time_us.contains(&target))
            .ok_or(Denied)?;
        if !segment.visible(review) {
            return Err(Denied);
        }
        let stop = remaining.find(|s| !s.visible(review));
        let resume = remaining.find(|s| s.visible(review));
        Ok(Decision::Seek {
            playable_us: target..stop.map_or(self.duration_us, |s| s.time_us.start),
            resume_at_us: resume.map(|s| s.time_us.start),
        })
    }
}

enum Target {
    SeekUs(u64),
    Bytes(Range<u64>),
    From(u64),
    Suffix(u64),
}

fn parse_target(request: Request<'_>) -> Result<Target, Denied> {
    let fields = match request {
        Request::SeekUs(time) => return Ok(Target::SeekUs(time)),
        Request::ByteRange(fields) => fields,
    };
    let [field] = fields else { return Err(Denied) };
    if field.len() > MAX_RANGE_HEADER_BYTES {
        return Err(Denied);
    }
    let (unit, spec) = field.split_once('=').ok_or(Denied)?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return Err(Denied);
    }
    let (first, last) = spec.split_once('-').ok_or(Denied)?;
    let decimal = |s: &str| {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denied);
        }
        s.parse::<u64>().map_err(|_| Denied)
    };
    match (first, last) {
        ("", suffix) => match decimal(suffix)? {
            0 => Err(Denied),
            count => Ok(Target::Suffix(count)),
        },
        (start, "") => Ok(Target::From(decimal(start)?)),
        (start, end) => {
            let start = decimal(start)?;
            let end = decimal(end)?.checked_add(1).ok_or(Denied)?;
            if start >= end {
                return Err(Denied);
            }
            Ok(Target::Bytes(start..end))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, RecordingId};
    use Request::{ByteRange, SeekUs};

    const SHA: Digest = Digest([7; 32]);

    fn access() -> PlaybackAccess {
        let binding = PlaybackBinding {
            scope: Scope {
                tenant_id: 1,
                recording: RecordingId::new(2).unwrap(),
                viewer: ActorId::new(3).unwrap(),
            },
            watermark_epoch: 4,
            revocation_epoch: 5,
            consent_epoch: 6,
        };
        PlaybackAccess {
            policy: PlaybackPolicy {
                binding,
                may_play: true,
                consent: Consent::Granted,
                revoked_through_secs: None,
            },
            hold: LegalHold::Clear,
            origin: Origin::DirectUser,
            may_review_restricted: false,
            watermark: Some(WatermarkAttestation {
                binding,
                rendition_sha256: SHA,
                valid_from_secs: 10,
                expires_at_secs: 20,
            }),
            max_range_bytes: 100,
        }
    }

    fn guard() -> PlaybackSeekAclGuard {
        PlaybackSeekAclGuard::issue(access().policy, 10, 15).unwrap()
    }

    // Unequal byte lengths ensure that estimating time from offsets fails.
    fn segments() -> [Segment; 5] {
        let mut rows = [
            (0..10, 0..5),
            (10..20, 5..7),
            (20..30, 7..12),
            (30..40, 12..90),
            (40..50, 90..100),
        ]
        .map(|(time_us, bytes)| Segment {
            time_us,
            bytes,
            redacted: false,
            trimmed: false,
            consent: Consent::Granted,
        });
        rows[1].redacted = true;
        rows[2].trimmed = true;
        rows[3].consent = Consent::Withdrawn;
        rows
    }

    fn media(segments: &[Segment]) -> Media<'_> {
        Media {
            binding: access().policy.binding,
            rendition_sha256: SHA,
            duration_us: 50,
            size_bytes: 100,
            segments,
        }
    }

    fn check(current: PlaybackAccess, request: Request<'_>) -> Result<Decision, Denied> {
        let rows = segments();
        guard()
            .admit(
                access().policy.binding.scope,
                10,
                request,
                |_| Some(current),
                |_, _| Some(media(&rows)),
            )
            .map(|result| result.decision)
    }

    #[test]
    fn wrong_scope_or_clock_never_looks_up_or_retires_the_grant() {
        let mut session = guard();
        let scope = access().policy.binding.scope;
        let other = [
            Scope {
                tenant_id: 2,
                ..scope
            },
            Scope {
                recording: RecordingId::new(7).unwrap(),
                ..scope
            },
            Scope {
                viewer: ActorId::new(8).unwrap(),
                ..scope
            },
        ];
        for wrong in other {
            assert!(session
                .admit(wrong, 30, SeekUs(0), |_| panic!(), |_, _| panic!())
                .is_err());
            let mut current = access();
            current.policy.binding.scope = wrong;
            assert!(session
                .admit(scope, 19, SeekUs(0), |_| Some(current), |_, _| panic!())
                .is_err());
        }
        for now in [-1, 9] {
            assert!(session
                .admit(scope, now, SeekUs(0), |_| panic!(), |_, _| panic!())
                .is_err());
        }
        let rows = segments();
        let result = session
            .admit(
                scope,
                10,
                SeekUs(0),
                |_| Some(access()),
                |binding, sha| {
                    assert!(binding == access().policy.binding);
                    assert_eq!(sha, SHA);
                    Some(media(&rows))
                },
            )
            .unwrap();
        assert_eq!(result.expires_at_secs, 20);
        assert_eq!(result.rendition_sha256, SHA);
    }

    #[test]
    fn issuance_and_expiry_fail_closed() {
        let mut policy = access().policy;
        for (now, ttl) in [(-1, 1), (0, 0), (10, MAX_TTL + 1), (i64::MAX, 1)] {
            assert!(PlaybackSeekAclGuard::issue(policy, now, ttl).is_err());
        }
        policy.binding.scope.tenant_id = 0;
        assert!(PlaybackSeekAclGuard::issue(policy, 10, 1).is_err());
        let scope = access().policy.binding.scope;
        let mut session = guard();
        for now in [25, 11] {
            assert!(session
                .admit(scope, now, SeekUs(0), |_| panic!(), |_, _| panic!())
                .is_err());
        }
    }

    #[test]
    fn malformed_range_at_expiry_retires_the_grant_before_clock_rollback() {
        let mut session = guard();
        let scope = access().policy.binding.scope;
        for (now, request) in [(25, ByteRange(&["bytes=-"])), (11, SeekUs(0))] {
            assert!(session
                .admit(scope, now, request, |_| panic!(), |_, _| panic!())
                .is_err());
        }
    }

    #[test]
    fn malformed_range_at_watermark_expiry_blocks_clock_rollback() -> Result<(), Denied> {
        let mut session = guard();
        let mut current = access();
        let scope = current.policy.binding.scope;
        let rows = segments();
        let mut admit = |now, request, live| {
            session.admit(
                scope,
                now,
                request,
                |_| Some(live),
                |_, _| Some(media(&rows)),
            )
        };
        assert_eq!(admit(19, SeekUs(0), current)?.expires_at_secs, 20);
        assert!(admit(20, ByteRange(&["bytes=-"]), current).is_err());
        assert!(admit(19, SeekUs(0), current).is_err());
        if let Some(mark) = &mut current.watermark {
            mark.expires_at_secs = 30;
        }
        assert_eq!(admit(20, SeekUs(0), current)?.expires_at_secs, 25);
        Ok(())
    }

    #[test]
    fn refreshed_watermark_cannot_extend_the_grant_or_replay_an_older_clock() {
        let mut session = guard();
        let mut current = access();
        let scope = current.policy.binding.scope;
        let rows = segments();
        let request = ByteRange(&["bytes=-1"]);
        assert!(session
            .admit(scope, 20, request, |_| Some(current), |_, _| panic!())
            .is_err());
        assert!(session
            .admit(scope, 19, request, |_| panic!(), |_, _| panic!())
            .is_err());
        current.watermark.as_mut().unwrap().expires_at_secs = 30;
        let result = session
            .admit(
                scope,
                21,
                request,
                |_| Some(current),
                |_, _| Some(media(&rows)),
            )
            .unwrap();
        assert_eq!(result.expires_at_secs, 25);
        assert_eq!(result.decision, Decision::Bytes(99..100));
    }

    #[test]
    fn rechecks_live_access_before_bounds_and_does_not_reopen_revoked_tokens() {
        let scope = access().policy.binding.scope;
        let rows = segments();
        for case in 0..7 {
            let mut current = access();
            let mut session = guard();
            assert!(session
                .admit(
                    scope,
                    10,
                    ByteRange(&["bytes=0-0"]),
                    |_| Some(current),
                    |_, _| Some(media(&rows))
                )
                .is_ok());
            match case {
                0 => current.policy.may_play = false,
                1 => current.policy.consent = Consent::Withdrawn,
                2 => current.policy.revoked_through_secs = Some(10),
                3 => current.policy.binding.watermark_epoch += 1,
                4 => current.policy.binding.consent_epoch += 1,
                5 => current.policy.binding.revocation_epoch += 1,
                _ => {}
            }
            assert!(session
                .admit(
                    scope,
                    11,
                    SeekUs(u64::MAX),
                    |_| (case != 6).then_some(current),
                    |_, _| panic!()
                )
                .is_err());
            assert!(session
                .admit(scope, 12, SeekUs(0), |_| Some(access()), |_, _| panic!())
                .is_err());
        }
    }

    #[test]
    fn denied_review_still_records_a_same_scope_withdrawal() {
        let mut session = guard();
        let mut current = access();
        let scope = current.policy.binding.scope;
        current.origin = Origin::Impersonation;
        current.may_review_restricted = true;
        current.policy.consent = Consent::Withdrawn;
        for live in [current, access()] {
            assert!(session
                .admit(scope, 11, SeekUs(0), |_| Some(live), |_, _| panic!())
                .is_err());
        }
    }

    #[test]
    fn even_review_requires_a_live_bound_watermark_clear_hold_and_valid_limit() {
        for case in 0..12 {
            let mut current = access();
            current.may_review_restricted = true;
            let mark = current.watermark.as_mut().unwrap();
            match case {
                0 => mark.valid_from_secs = -1,
                1 => mark.valid_from_secs = 11,
                2 => mark.expires_at_secs = 10,
                3 => mark.binding.scope.tenant_id += 1,
                4 => mark.binding.scope.viewer = ActorId::new(4).unwrap(),
                5 => mark.binding.watermark_epoch += 1,
                6 => mark.rendition_sha256 = Digest([0; 32]),
                7 => current.watermark = None,
                8 => current.hold = LegalHold::Active,
                9 => current.hold = LegalHold::Unknown,
                10 => current.max_range_bytes = 0,
                _ => current.max_range_bytes = MAX_RANGE_BYTES + 1,
            }
            assert!(guard()
                .admit(
                    current.policy.binding.scope,
                    10,
                    ByteRange(&["bytes=101-102"]),
                    |_| Some(current),
                    |_, _| panic!()
                )
                .is_err());
        }
    }

    #[test]
    fn seek_stops_before_restricted_run_and_resumes_only_on_a_new_request() {
        assert_eq!(
            check(access(), SeekUs(9)),
            Ok(Decision::Seek {
                playable_us: 9..10,
                resume_at_us: Some(40),
            })
        );
        for target in [10, 19, 20, 29, 30, 39, 50, u64::MAX] {
            assert_eq!(check(access(), SeekUs(target)), Err(Denied));
        }
        assert_eq!(
            check(access(), SeekUs(40)),
            Ok(Decision::Seek {
                playable_us: 40..50,
                resume_at_us: None,
            })
        );
    }

    #[test]
    fn byte_access_checks_every_intersection_including_hidden_interior() {
        for start in 0..100 {
            for end in start..100 {
                let field = format!("bytes={start}-{end}");
                let expected = if end < 5 || start >= 90 {
                    Ok(Decision::Bytes(start..end + 1))
                } else {
                    Err(Denied)
                };
                assert_eq!(check(access(), ByteRange(&[&field])), expected);
            }
        }
    }

    #[test]
    fn direct_review_only_relaxes_segment_restrictions() {
        let mut current = access();
        current.may_review_restricted = true;
        assert_eq!(
            check(current, SeekUs(10)),
            Ok(Decision::Seek {
                playable_us: 10..50,
                resume_at_us: None,
            })
        );
        assert_eq!(
            check(current, ByteRange(&["bytes=0-99"])),
            Ok(Decision::Bytes(0..100))
        );
        assert_eq!(check(current, SeekUs(50)), Err(Denied));
        current.max_range_bytes = 99;
        assert_eq!(check(current, ByteRange(&["bytes=0-99"])), Err(Denied));
        for origin in [Origin::Guest, Origin::Agent, Origin::Impersonation] {
            current.origin = origin;
            assert_eq!(check(current, SeekUs(10)), Err(Denied));
        }
    }

    #[test]
    fn range_limits_include_the_last_byte_and_never_clip() {
        let mut current = access();
        current.max_range_bytes = 4;
        for field in ["bytes=96-99", "BYTES=96-", "bytes=-4"] {
            assert_eq!(
                check(current, ByteRange(&[field])),
                Ok(Decision::Bytes(96..100))
            );
        }
        for field in [
            "bytes=0-4",
            "bytes=95-",
            "bytes=-5",
            "bytes=99-100",
            "bytes=100-",
            "bytes=-101",
            "bytes=18446744073709551615-",
        ] {
            assert_eq!(check(current, ByteRange(&[field])), Err(Denied));
        }
    }

    #[test]
    fn malformed_duplicate_and_overflowing_ranges_fail_without_lookups() {
        let long = format!("bytes={}-1", "0".repeat(MAX_RANGE_HEADER_BYTES));
        for field in [
            "",
            "bytes=",
            "items=0-1",
            "bytes=-",
            "bytes=-0",
            "bytes=4-3",
            "bytes=4-1",
            "bytes=+1-2",
            "bytes=0--1",
            "bytes= 0-1",
            "bytes=0-1\r\n",
            "bytes=0-1,3-4",
            "bytes=０-1",
            "bytes=0-18446744073709551615",
            "bytes=18446744073709551616-",
            &long,
        ] {
            assert!(guard()
                .admit(
                    access().policy.binding.scope,
                    10,
                    ByteRange(&[field]),
                    |_| panic!(),
                    |_, _| panic!()
                )
                .is_err());
        }
        assert_eq!(check(access(), ByteRange(&[])), Err(Denied));
        assert_eq!(
            check(access(), ByteRange(&["bytes=0-1", "bytes=2-3"])),
            Err(Denied)
        );
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn rejects_incomplete_ambiguous_and_substituted_indexes_before_any_release() {
        for case in 0..12 {
            let mut rows = segments();
            match case {
                0 => rows[4].time_us.start += 1,
                1 => rows[4].bytes.start -= 1,
                2 => rows[4].consent = Consent::Unknown,
                3 => rows[4].bytes.end = 90,
                4 => rows[4].time_us.end = 40,
                _ => {}
            }
            let mut index = media(&rows);
            match case {
                5 => index.binding.scope.recording = RecordingId::new(9).unwrap(),
                6 => index.binding.consent_epoch += 1,
                7 => index.rendition_sha256 = Digest([8; 32]),
                8 => index.duration_us += 1,
                9 => index.size_bytes -= 1,
                10 => index.duration_us = MAX_TOTAL_DURATION_US + 1,
                11 => index.segments = &[],
                _ => {}
            }
            assert!(guard()
                .admit(
                    access().policy.binding.scope,
                    10,
                    SeekUs(0),
                    |_| Some(access()),
                    |_, _| Some(index)
                )
                .is_err());
        }
    }
}
