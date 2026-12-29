//! Final check for a single audio derivative. Keep one guard per export job
//! through retries. Fence the authenticated grant, source, review and exact
//! inspected output together through audit and delivery. Never release the
//! source on failure. This module does no rendering or media I/O.
#![forbid(unsafe_code)]

use crate::dvr_seek_window::MAX_CONSENT_GAPS;
use crate::hls_segment_manifest::MAX_TOTAL_DURATION_US;
use crate::transcript_retention_plan::{Consent, LegalHold};
use setjoin_contracts::ids::{ActorId, RecordingId};
use std::ops::Range;

/// Eight channels of 48 kHz, 32-bit PCM equivalent.
pub const MAX_BITRATE_BPS: u64 = 8 * 48_000 * 32;
const BIT_US_PER_BYTE: u64 = 8 * 1_000_000;
pub const MAX_EXPORT_BYTES: u64 = MAX_TOTAL_DURATION_US * MAX_BITRATE_BPS / BIT_US_PER_BYTE;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExportScope {
    pub tenant_id: i64,
    pub recording_id: RecordingId,
    pub actor_id: ActorId,
}

#[derive(Clone, Copy)]
pub struct ExportLimits {
    pub max_duration_us: u64,
    pub max_bitrate_bps: u64,
    pub max_bytes: u64,
}

/// Trusted live facts for this tenant and authenticated actor. Only an
/// explicit audio export ACL qualifies. Consent covers all required parties.
#[derive(Clone, Copy)]
pub struct ExportAccess {
    pub scope: ExportScope,
    pub may_export: bool,
    pub expires_at_secs: i64,
    pub consent: Consent,
    pub hold: LegalHold,
    pub limits: ExportLimits,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioFormat {
    Opus,
    Flac,
    Wav,
    M4a,
}

/// Verified on every channel of the derivative, in original source time.
pub enum AppliedEdit {
    Muted(Range<u64>),
    Excised(Range<u64>),
}

impl AppliedEdit {
    fn span(&self) -> &Range<u64> {
        match self {
            Self::Muted(span) | Self::Excised(span) => span,
        }
    }
}

/// Trusted inspection of the complete file, including its container. Both
/// lists use sorted, disjoint half-open microsecond offsets from source start.
#[derive(Clone, Copy)]
pub struct AudioReview<'a> {
    pub scope: ExportScope,
    pub audio_only: bool,
    pub format: &'a str,
    pub source_duration_us: u64,
    pub output_duration_us: u64,
    /// Upper bound on the packaged bitrate, including framing.
    pub bitrate_bps: u64,
    pub measured_bytes: u64,
    /// None means incomplete review. Only Some(&[]) certifies no redactions.
    pub redactions: Option<&'a [Range<u64>]>,
    pub applied: &'a [AppliedEdit],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportError {
    Denied,
    InvalidPolicy,
    UnverifiedAudio,
    UnsupportedFormat,
    InvalidDuration,
    InvalidBitrate,
    InvalidSize,
    InvalidRedactions,
    UnprotectedRange,
    AuditUnavailable,
}

/// Aggregate facts only. No identities, paths, raw format strings or offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportSummary {
    pub format: AudioFormat,
    pub duration_us: u64,
    pub bitrate_bps: u64,
    pub bytes: u64,
    pub redacted_ranges: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditDescriptor {
    pub hold: LegalHold,
    pub decision: Result<ExportSummary, ExportError>,
}

pub struct AudioOnlyExportGuard {
    scope: ExportScope,
    last_now_secs: i64,
    revoked: bool,
}

impl AudioOnlyExportGuard {
    /// Bind the requested recording to the authenticated tenant and actor.
    pub fn new(scope: ExportScope) -> Result<Self, ExportError> {
        if scope.tenant_id <= 0 {
            return Err(ExportError::Denied);
        }
        Ok(Self {
            scope,
            last_now_secs: 0,
            revoked: false,
        })
    }

    /// Supply current access independently of the request. Inspect media only
    /// after authorization. For every live ACL, including a blocked hold,
    /// return true from audit only after durable append under the same fence.
    /// Missing or ambiguous acknowledgement withholds the derivative.
    pub fn approve<'a>(
        &mut self,
        access: ExportAccess,
        now_secs: i64,
        inspect: impl FnOnce(ExportScope) -> Option<AudioReview<'a>>,
        audit: impl FnOnce(AuditDescriptor) -> bool,
    ) -> Result<ExportSummary, ExportError> {
        if access.scope != self.scope {
            return Err(ExportError::Denied);
        }
        // A matching revocation retires this job even on a bad clock,
        // expired grant, invalid policy or failed audit.
        if !access.may_export || access.consent == Consent::Withdrawn {
            self.revoked = true;
        }
        if !access.may_export || now_secs < self.last_now_secs {
            return Err(ExportError::Denied);
        }
        self.last_now_secs = now_secs;
        if now_secs >= access.expires_at_secs {
            return Err(ExportError::Denied);
        }
        let decision = if self.revoked
            || access.consent != Consent::Granted
            || access.hold != LegalHold::Clear
        {
            Err(ExportError::Denied)
        } else {
            access.limits.check(self.scope, inspect)
        };
        if !audit(AuditDescriptor {
            hold: access.hold,
            decision,
        }) {
            return Err(ExportError::AuditUnavailable);
        }
        decision
    }
}

impl ExportLimits {
    fn check<'a>(
        self,
        scope: ExportScope,
        inspect: impl FnOnce(ExportScope) -> Option<AudioReview<'a>>,
    ) -> Result<ExportSummary, ExportError> {
        if !(1..=MAX_TOTAL_DURATION_US).contains(&self.max_duration_us)
            || !(1..=MAX_BITRATE_BPS).contains(&self.max_bitrate_bps)
            || !(1..=MAX_EXPORT_BYTES).contains(&self.max_bytes)
        {
            return Err(ExportError::InvalidPolicy);
        }
        let review = inspect(scope).ok_or(ExportError::UnverifiedAudio)?;
        if review.scope != scope {
            return Err(ExportError::Denied);
        }
        if !review.audio_only {
            return Err(ExportError::UnverifiedAudio);
        }
        let format = match review.format {
            "opus" => AudioFormat::Opus,
            "flac" => AudioFormat::Flac,
            "wav" => AudioFormat::Wav,
            "m4a" => AudioFormat::M4a,
            _ => return Err(ExportError::UnsupportedFormat),
        };
        if !(1..=self.max_duration_us).contains(&review.source_duration_us)
            || !(1..=review.source_duration_us).contains(&review.output_duration_us)
        {
            return Err(ExportError::InvalidDuration);
        }
        if !(1..=self.max_bitrate_bps).contains(&review.bitrate_bps) {
            return Err(ExportError::InvalidBitrate);
        }
        // Charge fractional bytes in full. Reject a measured file larger
        // than its claimed bound, even if the tenant has budget remaining.
        let bound = review
            .output_duration_us
            .checked_mul(review.bitrate_bps)
            .ok_or(ExportError::InvalidSize)?
            .div_ceil(BIT_US_PER_BYTE);
        if bound > self.max_bytes || !(1..=bound).contains(&review.measured_bytes) {
            return Err(ExportError::InvalidSize);
        }
        let redacted_ranges = review.check_redactions()?;
        Ok(ExportSummary {
            format,
            duration_us: review.output_duration_us,
            bitrate_bps: review.bitrate_bps,
            bytes: review.measured_bytes,
            redacted_ranges,
        })
    }
}

impl AudioReview<'_> {
    fn check_redactions(&self) -> Result<usize, ExportError> {
        let required = self.redactions.ok_or(ExportError::InvalidRedactions)?;
        if required.len() > MAX_CONSENT_GAPS || self.applied.len() > MAX_CONSENT_GAPS {
            return Err(ExportError::InvalidRedactions);
        }
        let mut previous_end = 0;
        let mut remaining = self.source_duration_us;
        for edit in self.applied {
            let span = edit.span();
            if span.is_empty() || span.start < previous_end || span.end > self.source_duration_us {
                return Err(ExportError::InvalidRedactions);
            }
            if matches!(edit, AppliedEdit::Excised(_)) {
                remaining = span
                    .end
                    .checked_sub(span.start)
                    .and_then(|length| remaining.checked_sub(length))
                    .ok_or(ExportError::InvalidDuration)?;
            }
            previous_end = span.end;
        }
        if remaining != self.output_duration_us {
            return Err(ExportError::InvalidDuration);
        }

        // Sweep both lists once. A long edit may cover several redactions,
        // and adjacent mutes and cuts can protect a single redaction together.
        let mut edits = self.applied.iter();
        let mut covered_until = 0;
        previous_end = 0;
        for span in required {
            if span.is_empty() || span.start < previous_end || span.end > self.source_duration_us {
                return Err(ExportError::InvalidRedactions);
            }
            covered_until = covered_until.max(span.start);
            while covered_until < span.end {
                let edit = edits.next().ok_or(ExportError::UnprotectedRange)?.span();
                if edit.start > covered_until {
                    return Err(ExportError::UnprotectedRange);
                }
                covered_until = covered_until.max(edit.end);
            }
            previous_end = span.end;
        }
        Ok(required.len())
    }
}

#[cfg(test)]
mod tests {
    use super::AppliedEdit::{Excised, Muted};
    use super::*;

    fn scope() -> ExportScope {
        ExportScope {
            tenant_id: 11,
            recording_id: RecordingId::new(22).unwrap(),
            actor_id: ActorId::new(33).unwrap(),
        }
    }

    fn access() -> ExportAccess {
        ExportAccess {
            scope: scope(),
            may_export: true,
            expires_at_secs: 100,
            consent: Consent::Granted,
            hold: LegalHold::Clear,
            limits: ExportLimits {
                max_duration_us: 1_000_000,
                max_bitrate_bps: 80_000,
                max_bytes: 10_000,
            },
        }
    }

    fn review() -> AudioReview<'static> {
        AudioReview {
            scope: scope(),
            audio_only: true,
            format: "opus",
            source_duration_us: 1_000_000,
            output_duration_us: 1_000_000,
            bitrate_bps: 80_000,
            measured_bytes: 10_000,
            redactions: Some(&[]),
            applied: &[],
        }
    }

    fn check(media: AudioReview<'_>) -> Result<ExportSummary, ExportError> {
        AudioOnlyExportGuard::new(scope())?.approve(access(), 99, |_| Some(media), |_| true)
    }

    #[test]
    fn checks_each_binding_and_acl_before_inspection_or_audit() {
        let original = scope();
        let mut guard = AudioOnlyExportGuard::new(original).unwrap();
        for tenant_id in [0, -1] {
            assert!(AudioOnlyExportGuard::new(ExportScope {
                tenant_id,
                ..original
            })
            .is_err());
        }
        for other in [
            ExportScope {
                tenant_id: 12,
                ..original
            },
            ExportScope {
                recording_id: RecordingId::new(23).unwrap(),
                ..original
            },
            ExportScope {
                actor_id: ActorId::new(34).unwrap(),
                ..original
            },
        ] {
            let wrong = ExportAccess {
                scope: other,
                may_export: false,
                ..access()
            };
            for facts in [
                wrong,
                ExportAccess {
                    may_export: true,
                    ..wrong
                },
            ] {
                assert_eq!(
                    guard.approve(facts, 99, |_| unreachable!(), |_| unreachable!()),
                    Err(ExportError::Denied)
                );
            }
            assert_eq!(
                check(AudioReview {
                    scope: other,
                    format: "bad",
                    ..review()
                }),
                Err(ExportError::Denied)
            );
        }
        for now in [-1, 100, i64::MAX] {
            let mut guard = AudioOnlyExportGuard::new(original).unwrap();
            assert_eq!(
                guard.approve(access(), now, |_| unreachable!(), |_| unreachable!()),
                Err(ExportError::Denied)
            );
        }
        // A mismatched denial cannot retire another actor's job.
        assert!(guard
            .approve(access(), 1, |_| Some(review()), |_| true)
            .is_ok());
        let denied = ExportAccess {
            may_export: false,
            ..access()
        };
        assert_eq!(
            guard.approve(denied, 1, |_| unreachable!(), |_| unreachable!()),
            Err(ExportError::Denied)
        );
    }

    #[test]
    fn expired_export_cannot_reopen_on_clock_rollback() {
        let mut guard = AudioOnlyExportGuard::new(scope()).unwrap();
        let mut live = access();
        for now in [100, 99] {
            assert_eq!(
                guard.approve(live, now, |_| unreachable!(), |_| unreachable!()),
                Err(ExportError::Denied)
            );
        }
        live.expires_at_secs = 101;
        assert!(guard
            .approve(live, 100, |_| Some(review()), |_| true)
            .is_ok());
    }

    #[test]
    fn matching_revocation_survives_clock_and_policy_failures() {
        for facts in [
            ExportAccess {
                consent: Consent::Withdrawn,
                ..access()
            },
            ExportAccess {
                may_export: false,
                ..access()
            },
        ] {
            for now in [-1, 1, 100] {
                let mut guard = AudioOnlyExportGuard::new(scope()).unwrap();
                let mut revoked = facts;
                revoked.limits.max_bytes = 0;
                assert!(guard
                    .approve(revoked, now, |_| unreachable!(), |_| false)
                    .is_err());
                let renewed = ExportAccess {
                    expires_at_secs: 101,
                    ..access()
                };
                assert_eq!(
                    guard.approve(renewed, 100, |_| unreachable!(), |_| true),
                    Err(ExportError::Denied)
                );
            }
        }
    }

    #[test]
    fn holds_and_missing_consent_are_audited_without_media_access() {
        for (hold, consent) in [
            (LegalHold::Unknown, Consent::Granted),
            (LegalHold::Active, Consent::Granted),
            (LegalHold::Clear, Consent::Unknown),
            (LegalHold::Clear, Consent::Withdrawn),
        ] {
            for committed in [false, true] {
                let mut guard = AudioOnlyExportGuard::new(scope()).unwrap();
                let mut recorded = None;
                let result = guard.approve(
                    ExportAccess {
                        hold,
                        consent,
                        ..access()
                    },
                    0,
                    |_| unreachable!(),
                    |event| {
                        recorded = Some(event);
                        committed
                    },
                );
                assert_eq!(
                    recorded,
                    Some(AuditDescriptor {
                        hold,
                        decision: Err(ExportError::Denied)
                    })
                );
                assert_eq!(
                    result,
                    Err(if committed {
                        ExportError::Denied
                    } else {
                        ExportError::AuditUnavailable
                    })
                );
            }
        }
    }

    #[test]
    fn successful_inspection_still_requires_durable_audit() {
        let mut guard = AudioOnlyExportGuard::new(scope()).unwrap();
        let mut recorded = None;
        let result = guard.approve(
            access(),
            0,
            |key| {
                assert!(key == scope());
                Some(review())
            },
            |event| {
                recorded = Some(event);
                false
            },
        );
        assert_eq!(result, Err(ExportError::AuditUnavailable));
        assert_eq!(
            recorded,
            Some(AuditDescriptor {
                hold: LegalHold::Clear,
                decision: Ok(ExportSummary {
                    format: AudioFormat::Opus,
                    duration_us: 1_000_000,
                    bitrate_bps: 80_000,
                    bytes: 10_000,
                    redacted_ranges: 0,
                }),
            })
        );
        assert_eq!(
            guard.approve(access(), 1, |_| None, |_| true),
            Err(ExportError::UnverifiedAudio)
        );
    }

    #[test]
    fn only_exact_audio_formats_and_verified_audio_only_files_pass() {
        for (format, expected) in [
            ("opus", AudioFormat::Opus),
            ("flac", AudioFormat::Flac),
            ("wav", AudioFormat::Wav),
            ("m4a", AudioFormat::M4a),
        ] {
            assert_eq!(
                check(AudioReview { format, ..review() }).unwrap().format,
                expected
            );
            assert_eq!(
                check(AudioReview {
                    format,
                    audio_only: false,
                    ..review()
                }),
                Err(ExportError::UnverifiedAudio)
            );
        }
        for format in [
            "",
            "mp4",
            "M4A",
            "wav ",
            "opus\n",
            "flac\u{034f}",
            "audio/opus",
        ] {
            assert_eq!(
                check(AudioReview { format, ..review() }),
                Err(ExportError::UnsupportedFormat)
            );
        }
    }

    #[test]
    fn adjacent_edits_cover_multiple_ranges_on_the_source_clock() {
        let required = [10..20, 25..100_010, 100_010..100_020];
        let mut media = AudioReview {
            redactions: Some(&required),
            applied: &[Muted(0..30), Excised(30..100_030)],
            output_duration_us: 900_000,
            measured_bytes: 9_000,
            ..review()
        };
        assert_eq!(check(media).unwrap().redacted_ranges, 3);
        for edits in [
            [Muted(11..30), Excised(30..100_030)],
            [Muted(0..29), Excised(30..100_030)],
            [Muted(0..19), Excised(19..100_019)],
        ] {
            assert_eq!(
                check(AudioReview {
                    applied: &edits,
                    ..media
                }),
                Err(ExportError::UnprotectedRange)
            );
        }
        media.output_duration_us = 1_000_000;
        assert_eq!(check(media), Err(ExportError::InvalidDuration));
        media.applied = &[];
        assert_eq!(check(media), Err(ExportError::UnprotectedRange));
    }

    #[test]
    fn rejects_incomplete_malformed_or_oversized_lists_even_after_coverage() {
        let invalid = Err(ExportError::InvalidRedactions);
        assert_eq!(
            check(AudioReview {
                redactions: None,
                ..review()
            }),
            invalid
        );
        for tail in [
            20..20,
            Range { start: 22, end: 21 },
            19..30,
            0..5,
            20..1_000_001,
        ] {
            let edits = [Muted(10..20), Muted(tail.clone())];
            let required = [10..20, tail];
            assert_eq!(
                check(AudioReview {
                    applied: &edits,
                    ..review()
                }),
                invalid
            );
            assert_eq!(
                check(AudioReview {
                    redactions: Some(&required),
                    applied: &[Muted(0..1_000_000)],
                    ..review()
                }),
                invalid
            );
        }
        let ranges: Vec<_> = (0..=MAX_CONSENT_GAPS as u64).map(|i| i..i + 1).collect();
        let edits: Vec<_> = ranges.iter().cloned().map(Muted).collect();
        assert_eq!(
            check(AudioReview {
                redactions: Some(&ranges),
                ..review()
            }),
            invalid
        );
        assert_eq!(
            check(AudioReview {
                applied: &edits,
                ..review()
            }),
            invalid
        );
    }

    #[test]
    fn rejects_out_of_range_policy_before_inspection() {
        let limits = access().limits;
        for bad in [0, u64::MAX] {
            for limits in [
                ExportLimits {
                    max_duration_us: bad,
                    ..limits
                },
                ExportLimits {
                    max_bitrate_bps: bad,
                    ..limits
                },
                ExportLimits {
                    max_bytes: bad,
                    ..limits
                },
            ] {
                let mut guard = AudioOnlyExportGuard::new(scope()).unwrap();
                assert_eq!(
                    guard.approve(
                        ExportAccess { limits, ..access() },
                        0,
                        |_| unreachable!(),
                        |_| true
                    ),
                    Err(ExportError::InvalidPolicy)
                );
            }
        }
    }

    #[test]
    fn excision_cannot_bypass_source_duration_or_bitrate_limits() {
        let mut media = AudioReview {
            source_duration_us: 1_000_001,
            output_duration_us: 500_000,
            measured_bytes: 5_000,
            applied: &[Excised(0..500_001)],
            ..review()
        };
        assert_eq!(check(media), Err(ExportError::InvalidDuration));
        media.source_duration_us = 1_000_000;
        media.applied = &[Excised(0..500_000)];
        assert!(check(media).is_ok());
        media.bitrate_bps = 80_001;
        assert_eq!(check(media), Err(ExportError::InvalidBitrate));
    }

    #[test]
    fn checks_source_and_output_caps_and_rounds_up_partial_bytes() {
        for bad in [0, u64::MAX] {
            assert_eq!(
                check(AudioReview {
                    source_duration_us: bad,
                    ..review()
                }),
                Err(ExportError::InvalidDuration)
            );
            assert_eq!(
                check(AudioReview {
                    output_duration_us: bad,
                    ..review()
                }),
                Err(ExportError::InvalidDuration)
            );
            assert_eq!(
                check(AudioReview {
                    bitrate_bps: bad,
                    ..review()
                }),
                Err(ExportError::InvalidBitrate)
            );
            assert_eq!(
                check(AudioReview {
                    measured_bytes: bad,
                    ..review()
                }),
                Err(ExportError::InvalidSize)
            );
        }
        assert_eq!(
            check(AudioReview {
                measured_bytes: 10_001,
                ..review()
            }),
            Err(ExportError::InvalidSize)
        );
        let media = AudioReview {
            source_duration_us: 101,
            output_duration_us: 101,
            measured_bytes: 2,
            ..review()
        };
        assert!(check(media).is_ok());
        assert_eq!(
            check(AudioReview {
                measured_bytes: 3,
                ..media
            }),
            Err(ExportError::InvalidSize)
        );
        let mut facts = access();
        facts.limits.max_bytes = 1;
        let mut guard = AudioOnlyExportGuard::new(scope()).unwrap();
        assert_eq!(
            guard.approve(
                facts,
                0,
                |_| Some(AudioReview {
                    measured_bytes: 1,
                    ..media
                }),
                |_| true
            ),
            Err(ExportError::InvalidSize)
        );
    }
}
