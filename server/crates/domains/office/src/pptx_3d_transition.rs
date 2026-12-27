//! D08 Stage A validates host-supplied geometry for Dynamic Content and 3D effects.
#![forbid(unsafe_code)]

use setjoin_presentation_format::{SlideTransition, SpatialTransition, TransitionEffect};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TransitionSpec {
    /// The preset determines whether the background stays fixed.
    pub effect: SpatialTransition,
    /// Camera distance in pixels, 1 through 10,000.
    pub perspective_px: f64,
    /// Signed rotation of at most one full turn.
    pub angle_deg: f64,
    /// Nonzero direction with each of x, y and z in [-1, 1].
    pub axis: [f64; 3],
    /// Zero requests an instant change. The maximum is one minute.
    pub duration_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    Perspective,
    Angle,
    Axis,
    Duration,
}

impl TransitionSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        // Inclusive ranges with finite endpoints also reject NaN and both infinities.
        if !(1.0..=10_000.0).contains(&self.perspective_px) {
            return Err(ValidationError::Perspective);
        }
        if !(-360.0..=360.0).contains(&self.angle_deg) {
            return Err(ValidationError::Angle);
        }
        if self.axis == [0.0; 3] || !self.axis.iter().all(|v| (-1.0..=1.0).contains(v)) {
            return Err(ValidationError::Axis);
        }
        if self.duration_ms > 60_000 {
            return Err(ValidationError::Duration);
        }
        Ok(())
    }

    /// Resolve the preset and timing without modifying the authored geometry.
    /// Geometry stays on the host spec. PPTX presets carry no custom projection.
    pub fn for_playback(&self, reduced_motion: bool) -> Result<SlideTransition, ValidationError> {
        self.validate()?;
        // The format requires positive explicit durations, even for a cut.
        if reduced_motion || self.duration_ms == 0 {
            return Ok(SlideTransition::none());
        }
        Ok(SlideTransition::new(TransitionEffect::Spatial(self.effect))
            .with_duration_ms(self.duration_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_presentation_format::{spatial_transition_variant_catalog, CardinalDirection};

    const SPEC: TransitionSpec = TransitionSpec {
        effect: SpatialTransition::Pan(CardinalDirection::Left),
        perspective_px: 800.0,
        angle_deg: 90.0,
        axis: [0.0, 1.0, 0.0],
        duration_ms: 750,
    };

    #[test]
    fn dynamic_and_whole_slide_presets_keep_their_identity_unless_motion_is_reduced() {
        for variant in spatial_transition_variant_catalog() {
            let TransitionEffect::Spatial(effect) = variant.effect else {
                panic!("unexpected non-spatial preset");
            };
            let spec = TransitionSpec { effect, ..SPEC };
            assert_eq!(spec.for_playback(true), Ok(SlideTransition::none()));
            let playback = spec.for_playback(false).expect("valid spatial preset");
            assert_eq!(playback.effect, TransitionEffect::Spatial(effect));
            assert_eq!(playback.effective_duration_ms(), SPEC.duration_ms);
            assert_eq!(playback.validate(), Ok(()));
        }
    }

    #[test]
    fn duration_includes_zero_and_one_minute() {
        let mut spec = TransitionSpec {
            duration_ms: 0,
            ..SPEC
        };
        assert_eq!(spec.for_playback(false), Ok(SlideTransition::none()));
        spec.duration_ms = 60_000;
        let playback = spec.for_playback(false).expect("one minute is valid");
        assert_eq!(playback.duration_ms, Some(60_000));
        assert_eq!(playback.validate(), Ok(()));
        for duration_ms in [60_001, u32::MAX] {
            spec.duration_ms = duration_ms;
            assert_eq!(spec.for_playback(true), Err(ValidationError::Duration));
        }
    }

    #[test]
    fn geometry_limits_are_inclusive() {
        for (perspective_px, angle_deg) in [(1.0, -360.0), (10_000.0, 360.0)] {
            let spec = TransitionSpec {
                perspective_px,
                angle_deg,
                axis: [-1.0, 0.5, 1.0],
                ..SPEC
            };
            assert_eq!(spec.validate(), Ok(()));
        }
        for perspective_px in [0.0, 0.99, 10_000.01] {
            let spec = TransitionSpec {
                perspective_px,
                ..SPEC
            };
            assert_eq!(spec.validate(), Err(ValidationError::Perspective));
        }
        for angle_deg in [-360.01, 360.01] {
            let spec = TransitionSpec { angle_deg, ..SPEC };
            assert_eq!(spec.validate(), Err(ValidationError::Angle));
        }
    }

    #[test]
    fn zero_and_out_of_range_axes_are_invalid() {
        for axis in [[0.0, -0.0, 0.0], [-1.01, 0.0, 0.0], [0.0, 0.0, 1.01]] {
            let spec = TransitionSpec { axis, ..SPEC };
            assert_eq!(spec.validate(), Err(ValidationError::Axis));
        }
    }

    #[test]
    fn neither_fallback_bypasses_finite_geometry_checks() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let spec = TransitionSpec {
                perspective_px: value,
                ..SPEC
            };
            assert_eq!(spec.for_playback(true), Err(ValidationError::Perspective));
            let spec = TransitionSpec {
                angle_deg: value,
                duration_ms: 0,
                ..SPEC
            };
            assert_eq!(spec.for_playback(false), Err(ValidationError::Angle));
            for axis in [[value, 1.0, 0.0], [1.0, value, 0.0], [0.0, 1.0, value]] {
                let spec = TransitionSpec { axis, ..SPEC };
                assert_eq!(spec.for_playback(true), Err(ValidationError::Axis));
            }
        }
    }
}
