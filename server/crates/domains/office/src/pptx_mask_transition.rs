//! D07 Stage A validation for mask, pattern and texture slide transitions.
#![forbid(unsafe_code)]

use setjoin_presentation_format::{
    pattern_transition_variant_catalog, TransitionEffect, TransitionVariantDescriptor,
};
use std::sync::LazyLock;

// Share the presentation engine's exact shape/direction pairs across slides.
static VARIANTS: LazyLock<Vec<TransitionVariantDescriptor>> =
    LazyLock::new(pattern_transition_variant_catalog);

/// Matches the densest D07 compositor grid. Bounding both axes caps the
/// derived tile count at 16,384 without multiplying unchecked inputs.
pub const MAX_GRID_AXIS: u32 = 128;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MaskTransitionSpec<'a> {
    /// Canonical D07 family, e.g. `checker`, `circle` or `glitter`.
    pub family: &'a str,
    /// Family-specific catalog key, e.g. `horz`, `default` or `diamond-l`.
    pub variant_key: &'a str,
    pub rows: u32,
    pub columns: u32,
    pub feather: f64,
    pub softness: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskTransitionError {
    UnsupportedVariant,
    InvalidRows,
    InvalidColumns,
    InvalidFeather,
    InvalidSoftness,
}

impl MaskTransitionSpec<'_> {
    /// Validate the authored spec before resolving the playback preference.
    /// Reduced motion uses a cut without a black flash.
    pub fn validate(self, reduced_motion: bool) -> Result<TransitionEffect, MaskTransitionError> {
        if !(1..=MAX_GRID_AXIS).contains(&self.rows) {
            return Err(MaskTransitionError::InvalidRows);
        }
        if !(1..=MAX_GRID_AXIS).contains(&self.columns) {
            return Err(MaskTransitionError::InvalidColumns);
        }
        if !self.feather.is_finite() || !(0.0..=1.0).contains(&self.feather) {
            return Err(MaskTransitionError::InvalidFeather);
        }
        if !self.softness.is_finite() || !(0.0..=1.0).contains(&self.softness) {
            return Err(MaskTransitionError::InvalidSoftness);
        }
        let variant = VARIANTS
            .iter()
            .find(|v| v.family == self.family && v.variant_key == self.variant_key)
            .ok_or(MaskTransitionError::UnsupportedVariant)?;
        if reduced_motion {
            Ok(TransitionEffect::Cut { thru_blk: false })
        } else {
            Ok(variant.effect.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: MaskTransitionSpec<'static> = MaskTransitionSpec {
        family: "glitter",
        variant_key: "diamond-l",
        rows: 8,
        columns: 12,
        feather: 0.25,
        softness: 0.75,
    };

    #[test]
    fn resolves_every_d07_variant_and_cuts_only_for_reduced_motion() {
        for variant in pattern_transition_variant_catalog() {
            let spec = MaskTransitionSpec {
                family: variant.family,
                variant_key: variant.variant_key,
                ..SPEC
            };
            assert_eq!(
                spec.validate(true),
                Ok(TransitionEffect::Cut { thru_blk: false })
            );
            assert_eq!(spec.validate(false), Ok(variant.effect));
        }
    }

    fn assert_invalid(spec: MaskTransitionSpec<'_>, error: MaskTransitionError) {
        for reduced_motion in [false, true] {
            assert_eq!(spec.validate(reduced_motion), Err(error), "{spec:?}");
        }
    }

    #[test]
    fn rejects_unknown_and_mismatched_shapes_and_directions() {
        for (family, variant_key) in [
            ("unknown", "default"),
            ("push", "l"),
            ("circle", "horz"),
            ("checker", "lu"),
            ("strips", "l"),
            ("glitter", "rectangle-in"),
            ("glitter", "diamond-lu"),
            ("shred", "hexagon-in"),
            ("wheel", "0"),
            ("wheelReverse", "9"),
        ] {
            let spec = MaskTransitionSpec {
                family,
                variant_key,
                ..SPEC
            };
            assert_invalid(spec, MaskTransitionError::UnsupportedVariant);
        }
    }

    #[test]
    fn accepts_inclusive_grid_and_edge_limits() {
        for axis in [1, MAX_GRID_AXIS] {
            for edge in [0.0, 1.0] {
                let spec = MaskTransitionSpec {
                    rows: axis,
                    columns: axis,
                    feather: edge,
                    softness: edge,
                    ..SPEC
                };
                assert!(spec.validate(false).is_ok());
            }
        }
    }

    #[test]
    fn bounds_each_grid_axis_before_using_tile_counts() {
        for count in [0, MAX_GRID_AXIS + 1, u32::MAX] {
            let rows = MaskTransitionSpec {
                rows: count,
                ..SPEC
            };
            let columns = MaskTransitionSpec {
                columns: count,
                ..SPEC
            };
            assert_invalid(rows, MaskTransitionError::InvalidRows);
            assert_invalid(columns, MaskTransitionError::InvalidColumns);
        }
    }

    #[test]
    fn rejects_nonfinite_and_out_of_range_edges_without_clamping() {
        for value in [
            f64::NAN,
            f64::NEG_INFINITY,
            f64::INFINITY,
            -f64::EPSILON,
            1.0 + f64::EPSILON,
        ] {
            let feather = MaskTransitionSpec {
                feather: value,
                ..SPEC
            };
            let softness = MaskTransitionSpec {
                softness: value,
                ..SPEC
            };
            assert_invalid(feather, MaskTransitionError::InvalidFeather);
            assert_invalid(softness, MaskTransitionError::InvalidSoftness);
        }
    }
}
