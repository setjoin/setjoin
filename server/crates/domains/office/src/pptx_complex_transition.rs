//! D09 Stage A admission for a single slide. The parameters describe local
//! playback resources and do not change the preset's OOXML representation.
#![forbid(unsafe_code)]

use setjoin_presentation_format::{ComplexTransition, SlideTransition, TransitionEffect};

pub const MAX_DURATION_MS: u32 = 60_000;
pub const MAX_PARTICLES: u32 = 4_096;
pub const MAX_GRID_SIDE: u32 = 256;
pub const MAX_GRID_CELLS: u32 = 16_384;
pub const MAX_REDUCED_FADE_MS: u32 = 200;

/// Spread, strength and intensity are normalized fractions in 0..=1.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TransitionParameters {
    /// Shred, glitter, honeycomb and fracture.
    Particle { count: u32, spread: f64 },
    /// Ripple, vortex and warp. Dimensions count cells, not vertices.
    Warp {
        columns: u32,
        rows: u32,
        strength: f64,
    },
    /// Other D09 presets use a fixed resource budget.
    Complex { intensity: f64 },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ComplexTransitionSpec {
    pub effect: ComplexTransition,
    pub duration_ms: u32,
    pub parameters: TransitionParameters,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    Duration,
    ParameterMismatch,
    ParticleCount,
    GridDimensions,
    GridCellCount,
    NonFinite,
    FractionOutOfRange,
}

impl ComplexTransitionSpec {
    /// Check the original effect even for instant or reduced-motion playback.
    pub fn validate(&self) -> Result<(), ValidationError> {
        use ComplexTransition::*;
        use ValidationError::*;

        if self.duration_ms > MAX_DURATION_MS {
            return Err(Duration);
        }
        let fraction = match (self.effect, self.parameters) {
            (
                Shred { .. } | Glitter { .. } | Honeycomb | Fracture,
                TransitionParameters::Particle { count, spread },
            ) => {
                if !(1..=MAX_PARTICLES).contains(&count) {
                    return Err(ParticleCount);
                }
                spread
            }
            (
                Ripple { .. } | Vortex { .. } | Warp { .. },
                TransitionParameters::Warp {
                    columns,
                    rows,
                    strength,
                },
            ) => {
                let sides = 1..=MAX_GRID_SIDE;
                if !sides.contains(&columns) || !sides.contains(&rows) {
                    return Err(GridDimensions);
                }
                if u64::from(columns) * u64::from(rows) > u64::from(MAX_GRID_CELLS) {
                    return Err(GridCellCount);
                }
                strength
            }
            (
                Crush | FallOver | Curtains | Wind | Flash | Newsflash | Random,
                TransitionParameters::Complex { intensity },
            ) => intensity,
            _ => return Err(ParameterMismatch),
        };
        if !fraction.is_finite() {
            return Err(NonFinite);
        }
        if !(0.0..=1.0).contains(&fraction) {
            return Err(FractionOutOfRange);
        }
        Ok(())
    }

    /// Return an instant cut or a short crossfade, never extending the
    /// requested duration. An instant cut omits the explicit OOXML duration.
    pub fn reduced_motion_fallback(&self) -> Result<SlideTransition, ValidationError> {
        self.validate()?;
        if self.duration_ms == 0 {
            return Ok(SlideTransition::new(TransitionEffect::Cut {
                thru_blk: false,
            }));
        }
        Ok(
            SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
                .with_duration_ms(self.duration_ms.min(MAX_REDUCED_FADE_MS)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_presentation_format::{complex_transition_variant_catalog, SplitDirection};
    use TransitionParameters::{Complex, Particle, Warp};
    use ValidationError::*;

    fn spec(parameters: TransitionParameters) -> ComplexTransitionSpec {
        let effect = match parameters {
            Particle { .. } => ComplexTransition::Fracture,
            Warp { .. } => ComplexTransition::Warp {
                dir: SplitDirection::Out,
            },
            Complex { .. } => ComplexTransition::Random,
        };
        ComplexTransitionSpec {
            effect,
            duration_ms: 500,
            parameters,
        }
    }

    fn grid(columns: u32, rows: u32) -> ComplexTransitionSpec {
        spec(Warp {
            columns,
            rows,
            strength: 0.5,
        })
    }

    #[test]
    fn every_catalog_variant_accepts_only_its_parameter_family() {
        let particle = Particle {
            count: 32,
            spread: 0.5,
        };
        let warp = grid(32, 14).parameters;
        let complex = Complex { intensity: 0.5 };
        let catalog = complex_transition_variant_catalog();
        assert_eq!(catalog.len(), 32);
        for variant in catalog {
            let expected = match variant.family {
                "shred" | "glitter" | "honeycomb" | "fracture" => particle,
                "ripple" | "vortex" | "warp" => warp,
                _ => complex,
            };
            for parameters in [particle, warp, complex] {
                let request = ComplexTransitionSpec {
                    effect: variant.effect.as_complex().expect("D09 catalog effect"),
                    duration_ms: 500,
                    parameters,
                };
                if parameters == expected {
                    assert_eq!(request.validate(), Ok(()), "{variant:?}");
                } else {
                    assert_eq!(request.validate(), Err(ParameterMismatch), "{variant:?}");
                }
            }
        }
    }

    #[test]
    fn particle_count_includes_both_limits() {
        let particles = |count| spec(Particle { count, spread: 1.0 });
        for count in [1, MAX_PARTICLES] {
            assert_eq!(particles(count).validate(), Ok(()));
        }
        for count in [0, MAX_PARTICLES + 1, u32::MAX] {
            assert_eq!(particles(count).validate(), Err(ParticleCount));
        }
    }

    #[test]
    fn warp_bounds_each_axis_and_total_cells() {
        assert_eq!(grid(1, 1).validate(), Ok(()));
        assert_eq!(grid(256, 64).validate(), Ok(()));
        assert_eq!(grid(64, 256).validate(), Ok(()));
        assert_eq!(grid(256, 65).validate(), Err(GridCellCount));
        for side in [0, MAX_GRID_SIDE + 1, u32::MAX] {
            assert_eq!(grid(side, 1).validate(), Err(GridDimensions));
            assert_eq!(grid(1, side).validate(), Err(GridDimensions));
        }
        assert_eq!(grid(u32::MAX, u32::MAX).validate(), Err(GridDimensions));
    }

    #[test]
    fn every_fraction_must_be_finite_and_normalized() {
        for (value, expected) in [
            (0.0, Ok(())),
            (1.0, Ok(())),
            (-0.01, Err(FractionOutOfRange)),
            (1.01, Err(FractionOutOfRange)),
            (f64::NAN, Err(NonFinite)),
            (f64::INFINITY, Err(NonFinite)),
            (f64::NEG_INFINITY, Err(NonFinite)),
        ] {
            for parameters in [
                Particle {
                    count: 1,
                    spread: value,
                },
                Warp {
                    columns: 2,
                    rows: 2,
                    strength: value,
                },
                Complex { intensity: value },
            ] {
                assert_eq!(spec(parameters).validate(), expected, "{parameters:?}");
            }
        }
    }

    #[test]
    fn reduced_motion_is_repeatable_and_never_lengthens_playback() {
        for mut request in [
            spec(Particle {
                count: 1,
                spread: 0.1,
            }),
            grid(8, 8),
            spec(Complex { intensity: 1.0 }),
        ] {
            for (duration, expected_ms) in [(0, None), (1, Some(1)), (60_000, Some(200))] {
                request.duration_ms = duration;
                let fallback = request.reduced_motion_fallback().expect("valid spec");
                assert!(fallback.validate().is_ok());
                assert_eq!(fallback.duration_ms, expected_ms);
                let effect = if duration == 0 {
                    TransitionEffect::Cut { thru_blk: false }
                } else {
                    TransitionEffect::Fade { thru_blk: false }
                };
                assert_eq!(fallback.effect, effect);
                assert_eq!(request.reduced_motion_fallback(), Ok(fallback));
            }
        }
    }

    #[test]
    fn fallback_cannot_bypass_validation() {
        let mut request = grid(1, 1);
        for duration in [60_001, u32::MAX] {
            request.duration_ms = duration;
            assert_eq!(request.validate(), Err(Duration));
            assert_eq!(request.reduced_motion_fallback(), Err(Duration));
        }
        let mut instant = grid(0, 1);
        instant.duration_ms = 0;
        assert_eq!(instant.reduced_motion_fallback(), Err(GridDimensions));
    }
}
