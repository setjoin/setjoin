//! In-memory preflight for a Meet recording's HLS/DASH rendition ladder.
//! The caller supplies trusted tenant limits, recording timing and playback
//! demand. Validation neither authorizes playback nor reserves capacity.

#![forbid(unsafe_code)]

use crate::hls_segment_manifest::{MAX_SEGMENTS, MAX_SEGMENT_DURATION_US, MAX_TOTAL_DURATION_US};

pub const MAX_RENDITIONS: usize = 16;
pub const MAX_DIMENSION: u32 = 8192;
pub const MAX_FPS: f64 = 120.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rendition<'a> {
    pub width: u32,
    pub height: u32,
    /// Peak bits per second for the complete packaged rendition.
    pub bitrate_bps: u32,
    /// Canonical encoder name: "h264", "hevc" or "av1".
    pub codec: &'a str,
    /// Exact frames per second for the shared GOP duration. Supply fractional
    /// rates as ratios (e.g. `30_000.0 / 1001.0`) without decimal rounding.
    pub frame_rate_fps: f64,
    pub gop_frames: u32,
}

/// All renditions start on a keyframe at the same presentation time.
/// Only the final segment may end before a complete GOP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LadderPlan {
    pub duration_us: u64,
    pub segment_duration_us: u32,
    pub gop_duration_us: u32,
    /// Number of full recording playbacks to provision.
    pub playbacks: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantLimits {
    pub max_bitrate_bps: u32,
    pub max_storage_bytes: u64,
    pub max_packager_egress_bps: u64,
    pub max_playback_egress_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LadderBudget {
    pub storage_bytes: u64,
    pub packager_egress_bps: u64,
    pub playback_egress_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LadderError {
    InvalidRenditionCount,
    InvalidDuration,
    InvalidSegmentDuration,
    InvalidGopDuration,
    InvalidPlaybackCount,
    InvalidResolution { index: usize },
    NonIncreasingResolution { index: usize },
    InvalidBitrate { index: usize },
    NonIncreasingBitrate { index: usize },
    TenantBitrateExceeded { index: usize },
    UnsupportedCodec { index: usize },
    InvalidFrameRate { index: usize },
    MisalignedGop { index: usize },
    ArithmeticOverflow,
    StorageExceeded,
    PackagerEgressExceeded,
    PlaybackEgressExceeded,
}

impl LadderPlan {
    fn validate(self) -> Result<(), LadderError> {
        if !(1..=MAX_TOTAL_DURATION_US).contains(&self.duration_us) {
            return Err(LadderError::InvalidDuration);
        }
        let segment_us = u64::from(self.segment_duration_us);
        if !(1..=MAX_SEGMENT_DURATION_US).contains(&segment_us)
            || self.duration_us.div_ceil(segment_us) > MAX_SEGMENTS as u64
        {
            return Err(LadderError::InvalidSegmentDuration);
        }
        if self.gop_duration_us == 0
            || !self
                .segment_duration_us
                .is_multiple_of(self.gop_duration_us)
        {
            return Err(LadderError::InvalidGopDuration);
        }
        if self.playbacks == 0 {
            return Err(LadderError::InvalidPlaybackCount);
        }
        Ok(())
    }
}

impl Rendition<'_> {
    fn validate(self, index: usize, gop_us: u32, max_bitrate_bps: u32) -> Result<(), LadderError> {
        if !(1..=MAX_DIMENSION).contains(&self.width) || !(1..=MAX_DIMENSION).contains(&self.height)
        {
            return Err(LadderError::InvalidResolution { index });
        }
        if self.bitrate_bps == 0 {
            return Err(LadderError::InvalidBitrate { index });
        }
        if self.bitrate_bps > max_bitrate_bps {
            return Err(LadderError::TenantBitrateExceeded { index });
        }
        if !matches!(self.codec, "h264" | "hevc" | "av1") {
            return Err(LadderError::UnsupportedCodec { index });
        }
        if !self.frame_rate_fps.is_finite() || !(1.0..=MAX_FPS).contains(&self.frame_rate_fps) {
            return Err(LadderError::InvalidFrameRate { index });
        }
        // The scaled u32 numerator is exact in f64. Require the canonical
        // quotient so even a small persistent cadence error cannot accumulate.
        let expected_fps = f64::from(self.gop_frames) * 1_000_000.0 / f64::from(gop_us);
        if self.gop_frames == 0 || self.frame_rate_fps != expected_fps {
            return Err(LadderError::MisalignedGop { index });
        }
        Ok(())
    }
}

/// Validate 2 to [`MAX_RENDITIONS`] tiers in ascending input order. Both dimensions
/// and the bitrate must increase at each step. The packager emits every tier, while a viewer can
/// spend the entire recording on the highest tier. Round each rendition up
/// to whole bytes before summing storage or multiplying by playback count.
pub fn validate_abr_ladder(
    renditions: &[Rendition<'_>],
    plan: LadderPlan,
    limits: TenantLimits,
) -> Result<LadderBudget, LadderError> {
    if !(2..=MAX_RENDITIONS).contains(&renditions.len()) {
        return Err(LadderError::InvalidRenditionCount);
    }
    plan.validate()?;

    let mut previous: Option<&Rendition<'_>> = None;
    let mut storage_bytes = 0_u64;
    let mut packager_egress_bps = 0_u64;
    let mut peak_bytes = 0_u64;
    for (index, tier) in renditions.iter().enumerate() {
        tier.validate(index, plan.gop_duration_us, limits.max_bitrate_bps)?;
        if let Some(lower) = previous {
            if tier.bitrate_bps <= lower.bitrate_bps {
                return Err(LadderError::NonIncreasingBitrate { index });
            }
            if tier.width <= lower.width || tier.height <= lower.height {
                return Err(LadderError::NonIncreasingResolution { index });
            }
        }
        previous = Some(tier);

        let bit_micros = u128::from(tier.bitrate_bps)
            .checked_mul(u128::from(plan.duration_us))
            .ok_or(LadderError::ArithmeticOverflow)?;
        peak_bytes = u64::try_from(bit_micros.div_ceil(8_000_000))
            .map_err(|_| LadderError::ArithmeticOverflow)?;
        storage_bytes = storage_bytes
            .checked_add(peak_bytes)
            .ok_or(LadderError::ArithmeticOverflow)?;
        packager_egress_bps = packager_egress_bps
            .checked_add(u64::from(tier.bitrate_bps))
            .ok_or(LadderError::ArithmeticOverflow)?;
    }
    if storage_bytes > limits.max_storage_bytes {
        return Err(LadderError::StorageExceeded);
    }
    if packager_egress_bps > limits.max_packager_egress_bps {
        return Err(LadderError::PackagerEgressExceeded);
    }
    let playback_egress_bytes = peak_bytes
        .checked_mul(u64::from(plan.playbacks))
        .ok_or(LadderError::ArithmeticOverflow)?;
    if playback_egress_bytes > limits.max_playback_egress_bytes {
        return Err(LadderError::PlaybackEgressExceeded);
    }
    Ok(LadderBudget {
        storage_bytes,
        packager_egress_bps,
        playback_egress_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOW: Rendition<'static> = Rendition {
        width: 640,
        height: 360,
        bitrate_bps: 800_000,
        codec: "h264",
        frame_rate_fps: 30.0,
        gop_frames: 60,
    };
    const HIGH: Rendition<'static> = Rendition {
        width: 1280,
        height: 720,
        bitrate_bps: 2_400_000,
        frame_rate_fps: 60.0,
        gop_frames: 120,
        ..LOW
    };
    const PLAN: LadderPlan = LadderPlan {
        duration_us: 10_000_000,
        segment_duration_us: 4_000_000,
        gop_duration_us: 2_000_000,
        playbacks: 3,
    };
    const LIMITS: TenantLimits = TenantLimits {
        max_bitrate_bps: 2_400_000,
        max_storage_bytes: 4_000_000,
        max_packager_egress_bps: 3_200_000,
        max_playback_egress_bytes: 9_000_000,
    };

    fn check(high: Rendition<'_>) -> Result<LadderBudget, LadderError> {
        validate_abr_ladder(&[LOW, high], PLAN, LIMITS)
    }

    #[test]
    fn accepts_exact_caps_and_rejects_each_excess_independently() {
        assert_eq!(
            check(HIGH),
            Ok(LadderBudget {
                storage_bytes: 4_000_000,
                packager_egress_bps: 3_200_000,
                playback_egress_bytes: 9_000_000,
            })
        );
        let validate = |limits| validate_abr_ladder(&[LOW, HIGH], PLAN, limits);
        assert_eq!(
            validate(TenantLimits {
                max_bitrate_bps: 2_399_999,
                ..LIMITS
            }),
            Err(LadderError::TenantBitrateExceeded { index: 1 })
        );
        assert_eq!(
            validate(TenantLimits {
                max_bitrate_bps: 0,
                ..LIMITS
            }),
            Err(LadderError::TenantBitrateExceeded { index: 0 })
        );
        assert_eq!(
            validate(TenantLimits {
                max_storage_bytes: 3_999_999,
                ..LIMITS
            }),
            Err(LadderError::StorageExceeded)
        );
        assert_eq!(
            validate(TenantLimits {
                max_packager_egress_bps: 3_199_999,
                ..LIMITS
            }),
            Err(LadderError::PackagerEgressExceeded)
        );
        assert_eq!(
            validate(TenantLimits {
                max_playback_egress_bytes: 8_999_999,
                ..LIMITS
            }),
            Err(LadderError::PlaybackEgressExceeded)
        );
    }

    #[test]
    fn rounds_partial_bytes_per_tier_and_per_playback() {
        let plan = LadderPlan {
            duration_us: 1,
            ..PLAN
        };
        assert_eq!(
            validate_abr_ladder(&[LOW, HIGH], plan, LIMITS),
            Ok(LadderBudget {
                storage_bytes: 2,
                packager_egress_bps: 3_200_000,
                playback_egress_bytes: 3,
            })
        );
    }

    #[test]
    fn bounds_count_before_inspecting_any_tier() {
        let invalid = Rendition {
            bitrate_bps: 0,
            ..LOW
        };
        let validate = |tiers: &[Rendition<'_>]| validate_abr_ladder(tiers, PLAN, LIMITS);
        assert_eq!(validate(&[]), Err(LadderError::InvalidRenditionCount));
        assert_eq!(
            validate(&[invalid]),
            Err(LadderError::InvalidRenditionCount)
        );
        assert_eq!(
            validate(&[invalid; MAX_RENDITIONS + 1]),
            Err(LadderError::InvalidRenditionCount)
        );
        let tiers: Vec<_> = (1..=MAX_RENDITIONS as u32)
            .map(|i| Rendition {
                width: i * 32,
                height: i * 18,
                bitrate_bps: i * 10_000,
                ..LOW
            })
            .collect();
        assert!(validate(&tiers).is_ok());
    }

    #[test]
    fn rejects_duplicate_or_regressing_bitrate_and_either_dimension() {
        assert_eq!(
            check(Rendition {
                bitrate_bps: 0,
                ..HIGH
            }),
            Err(LadderError::InvalidBitrate { index: 1 })
        );
        for bitrate_bps in [LOW.bitrate_bps, LOW.bitrate_bps - 1] {
            assert_eq!(
                check(Rendition {
                    bitrate_bps,
                    ..HIGH
                }),
                Err(LadderError::NonIncreasingBitrate { index: 1 })
            );
        }
        for (width, height) in [(640, 360), (640, 720), (1280, 360), (639, 720), (1280, 359)] {
            assert_eq!(
                check(Rendition {
                    width,
                    height,
                    ..HIGH
                }),
                Err(LadderError::NonIncreasingResolution { index: 1 })
            );
        }
        for (width, height) in [
            (0, 720),
            (1280, 0),
            (MAX_DIMENSION + 1, 720),
            (1280, u32::MAX),
        ] {
            assert_eq!(
                check(Rendition {
                    width,
                    height,
                    ..HIGH
                }),
                Err(LadderError::InvalidResolution { index: 1 })
            );
        }
    }

    #[test]
    fn compares_each_tier_to_its_immediate_predecessor() {
        let middle = Rendition {
            width: 960,
            height: 540,
            bitrate_bps: 1_600_000,
            ..LOW
        };
        let last = Rendition { width: 900, ..HIGH };
        assert_eq!(
            validate_abr_ladder(&[LOW, middle, last], PLAN, LIMITS),
            Err(LadderError::NonIncreasingResolution { index: 2 })
        );
        let last = Rendition {
            bitrate_bps: 1_500_000,
            ..HIGH
        };
        assert_eq!(
            validate_abr_ladder(&[LOW, middle, last], PLAN, LIMITS),
            Err(LadderError::NonIncreasingBitrate { index: 2 })
        );
    }

    #[test]
    fn codec_names_must_match_exactly() {
        for codec in ["h264", "hevc", "av1"] {
            assert!(check(Rendition { codec, ..HIGH }).is_ok());
        }
        for codec in ["", "H264", "h264 ", "av1\0", "vp8", &"x".repeat(4096)] {
            assert_eq!(
                check(Rendition { codec, ..HIGH }),
                Err(LadderError::UnsupportedCodec { index: 1 })
            );
        }
    }

    #[test]
    fn requires_finite_rates_and_matching_keyframe_times() {
        for frame_rate_fps in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            0.0,
            0.5,
            MAX_FPS + 1.0,
        ] {
            assert_eq!(
                check(Rendition {
                    frame_rate_fps,
                    ..HIGH
                }),
                Err(LadderError::InvalidFrameRate { index: 1 })
            );
        }
        for gop_frames in [0, LOW.gop_frames, 119, 121, u32::MAX] {
            assert_eq!(
                check(Rendition { gop_frames, ..HIGH }),
                Err(LadderError::MisalignedGop { index: 1 })
            );
        }
        assert!(check(Rendition {
            frame_rate_fps: MAX_FPS,
            gop_frames: 240,
            ..HIGH
        })
        .is_ok());
    }

    #[test]
    fn exact_fractional_rates_align_but_rounded_rates_drift() {
        let plan = LadderPlan {
            segment_duration_us: 4_004_000,
            gop_duration_us: 2_002_000,
            ..PLAN
        };
        let low = Rendition {
            frame_rate_fps: 30_000.0 / 1001.0,
            ..LOW
        };
        let high = Rendition {
            frame_rate_fps: 60_000.0 / 1001.0,
            ..HIGH
        };
        assert!(validate_abr_ladder(&[low, high], plan, LIMITS).is_ok());
        let rounded = Rendition {
            frame_rate_fps: 29.97,
            ..low
        };
        assert_eq!(
            validate_abr_ladder(&[rounded, high], plan, LIMITS),
            Err(LadderError::MisalignedGop { index: 0 })
        );
    }

    #[test]
    fn enforces_manifest_bounds_and_whole_gops_per_segment() {
        let validate = |plan| validate_abr_ladder(&[LOW, HIGH], plan, LIMITS);
        for duration_us in [0, MAX_TOTAL_DURATION_US + 1, u64::MAX] {
            assert_eq!(
                validate(LadderPlan {
                    duration_us,
                    ..PLAN
                }),
                Err(LadderError::InvalidDuration)
            );
        }
        for segment_duration_us in [0, 1, MAX_SEGMENT_DURATION_US as u32 + 1] {
            assert_eq!(
                validate(LadderPlan {
                    segment_duration_us,
                    ..PLAN
                }),
                Err(LadderError::InvalidSegmentDuration)
            );
        }
        for gop_duration_us in [0, 1_500_000, 4_000_001] {
            assert_eq!(
                validate(LadderPlan {
                    gop_duration_us,
                    ..PLAN
                }),
                Err(LadderError::InvalidGopDuration)
            );
        }
        assert_eq!(
            validate(LadderPlan {
                playbacks: 0,
                ..PLAN
            }),
            Err(LadderError::InvalidPlaybackCount)
        );
    }

    #[test]
    fn wide_intermediate_costs_and_playback_overflow_fail_closed() {
        let high = Rendition {
            bitrate_bps: u32::MAX,
            ..HIGH
        };
        let plan = LadderPlan {
            duration_us: MAX_TOTAL_DURATION_US,
            playbacks: 1,
            ..PLAN
        };
        let limits = TenantLimits {
            max_bitrate_bps: u32::MAX,
            max_storage_bytes: u64::MAX,
            max_packager_egress_bps: u64::MAX,
            max_playback_egress_bytes: u64::MAX,
        };
        let peak_bytes = u64::from(u32::MAX) * 10_800;
        assert_eq!(
            validate_abr_ladder(&[LOW, high], plan, limits),
            Ok(LadderBudget {
                storage_bytes: peak_bytes + 8_640_000_000,
                packager_egress_bps: 4_295_767_295,
                playback_egress_bytes: peak_bytes,
            })
        );
        assert_eq!(
            validate_abr_ladder(
                &[LOW, high],
                LadderPlan {
                    playbacks: u32::MAX,
                    ..plan
                },
                limits
            ),
            Err(LadderError::ArithmeticOverflow)
        );
    }
}
