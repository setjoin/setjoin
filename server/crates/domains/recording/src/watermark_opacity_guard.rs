//! Preflight for a single recording's burn-in settings. The caller supplies
//! the authorized recording and current organization policy independently of
//! the proposed config. Withhold the rendition if the renderer cannot fit the
//! complete literal text in every tile at the approved size and opacity.
#![forbid(unsafe_code)]

pub use crate::watermark_burn_policy::{Placement, MIN_OPACITY};
use setjoin_contracts::ids::RecordingId;

/// Minimum text height as a fraction of the full frame height.
pub const MIN_SCALE: f32 = 0.02;
pub const MAX_TEXT_BYTES: usize = 512;
pub const MAX_TILES: u16 = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub recording_id: RecordingId,
}

#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    pub min_opacity: f32,
    pub min_scale: f32,
}

/// A 1 by 1 grid places a single mark. Position is relative to the space
/// remaining in each tile after fitting the mark. Tiling must never rescale it.
#[derive(Clone, Copy)]
pub struct WatermarkConfig<'a> {
    pub scope: Scope,
    /// Sensitive single-line plain text. Use the renderer's literal text API.
    pub text: &'a str,
    pub placement: Placement,
    /// Text height divided by full frame height, independent of tile count.
    pub scale: f32,
    pub rows: u16,
    pub columns: u16,
}

/// Keep identities and overlay content out of all diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatermarkError {
    InvalidScope,
    InvalidPolicy,
    InvalidOpacity,
    InvalidScale,
    InvalidPosition,
    InvalidGrid,
    InvalidText,
}

/// Reject invalid floors instead of silently substituting weaker defaults.
/// Closed ranges exclude NaN and both infinities at each boundary.
pub fn validate_watermark_config(
    scope: Scope,
    policy: TenantPolicy,
    config: &WatermarkConfig<'_>,
) -> Result<(), WatermarkError> {
    if scope.tenant_id <= 0 || policy.tenant_id != scope.tenant_id || config.scope != scope {
        return Err(WatermarkError::InvalidScope);
    }
    if !(MIN_OPACITY..=1.0).contains(&policy.min_opacity)
        || !(MIN_SCALE..=1.0).contains(&policy.min_scale)
    {
        return Err(WatermarkError::InvalidPolicy);
    }

    let Placement { opacity, x, y } = config.placement;
    if !(policy.min_opacity..=1.0).contains(&opacity) {
        return Err(WatermarkError::InvalidOpacity);
    }
    if !(0.0..=1.0).contains(&x) || !(0.0..=1.0).contains(&y) {
        return Err(WatermarkError::InvalidPosition);
    }
    if config
        .rows
        .checked_mul(config.columns)
        .is_none_or(|count| !(1..=MAX_TILES).contains(&count))
    {
        return Err(WatermarkError::InvalidGrid);
    }
    // A valid grid has at least one row. Refuse to shrink text to fit.
    let row_height = 1.0 / f32::from(config.rows);
    if !(policy.min_scale..=row_height).contains(&config.scale) {
        return Err(WatermarkError::InvalidScale);
    }
    if config.text.len() > MAX_TEXT_BYTES
        || config.text.trim().is_empty()
        || config.text.chars().any(forbidden)
    {
        return Err(WatermarkError::InvalidText);
    }
    Ok(())
}

// Check the original scalars before any trimming or escaping. Reject format
// and bidi controls, default ignorables, blank fillers and noncharacters.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{effff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use WatermarkError::*;

    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: 7,
        min_opacity: 0.4,
        min_scale: 0.05,
    };

    fn config() -> WatermarkConfig<'static> {
        WatermarkConfig {
            scope: Scope {
                tenant_id: POLICY.tenant_id,
                recording_id: RecordingId::new(42).unwrap(),
            },
            text: "审阅 42",
            placement: Placement {
                opacity: POLICY.min_opacity,
                x: 0.0,
                y: 1.0,
            },
            scale: POLICY.min_scale,
            rows: 1,
            columns: 1,
        }
    }

    fn check(mark: &WatermarkConfig<'_>) -> Result<(), WatermarkError> {
        validate_watermark_config(config().scope, POLICY, mark)
    }

    #[test]
    fn requires_exact_recording_and_positive_matching_tenants_before_text() {
        let mut mark = config();
        mark.text = "";
        let scope = mark.scope;
        let denied = Err(InvalidScope);
        let other = TenantPolicy {
            tenant_id: 8,
            ..POLICY
        };
        assert_eq!(validate_watermark_config(scope, other, &mark), denied);
        mark.scope.recording_id = RecordingId::new(43).unwrap();
        assert_eq!(check(&mark), denied);
        mark.scope = scope;
        mark.scope.tenant_id = 8;
        assert_eq!(check(&mark), denied);
        for tenant_id in [0, -1, i64::MIN] {
            mark.scope.tenant_id = tenant_id;
            let policy = TenantPolicy {
                tenant_id,
                ..POLICY
            };
            assert_eq!(validate_watermark_config(mark.scope, policy, &mark), denied);
        }
    }

    #[test]
    fn validates_both_floors_even_for_a_stronger_mark() {
        let mut mark = config();
        mark.placement.opacity = 1.0;
        mark.scale = 1.0;
        let validate = |min_opacity, min_scale| {
            let policy = TenantPolicy {
                min_opacity,
                min_scale,
                ..POLICY
            };
            validate_watermark_config(mark.scope, policy, &mark)
        };
        assert_eq!(validate(1.0, 1.0), Ok(()));
        for bad in [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -1.0,
            0.0,
            1.0_f32.next_up(),
        ] {
            assert_eq!(validate(bad, MIN_SCALE), Err(InvalidPolicy));
            assert_eq!(validate(MIN_OPACITY, bad), Err(InvalidPolicy));
        }
        assert_eq!(
            validate(MIN_OPACITY.next_down(), MIN_SCALE),
            Err(InvalidPolicy)
        );
        assert_eq!(
            validate(MIN_OPACITY, MIN_SCALE.next_down()),
            Err(InvalidPolicy)
        );
    }

    #[test]
    fn permits_exact_floors_and_rejects_any_reduction() {
        let mut mark = config();
        assert_eq!(check(&mark), Ok(()));
        for opacity in [0.0, -0.0, f32::MIN_POSITIVE, POLICY.min_opacity.next_down()] {
            mark.placement.opacity = opacity;
            assert_eq!(check(&mark), Err(InvalidOpacity));
        }
        mark.placement.opacity = POLICY.min_opacity;
        for scale in [0.0, -0.0, f32::MIN_POSITIVE, POLICY.min_scale.next_down()] {
            mark.scale = scale;
            assert_eq!(check(&mark), Err(InvalidScale));
        }
        let policy = TenantPolicy {
            min_opacity: MIN_OPACITY,
            min_scale: MIN_SCALE,
            ..POLICY
        };
        mark.placement.opacity = MIN_OPACITY;
        mark.scale = MIN_SCALE;
        assert_eq!(validate_watermark_config(mark.scope, policy, &mark), Ok(()));
    }

    #[test]
    fn checks_every_float_including_both_position_axes() {
        for bad in [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -0.01,
            1.0_f32.next_up(),
        ] {
            let mut mark = config();
            mark.placement.opacity = bad;
            assert_eq!(check(&mark), Err(InvalidOpacity));
            mark = config();
            mark.scale = bad;
            assert_eq!(check(&mark), Err(InvalidScale));
            mark = config();
            mark.placement.x = bad;
            assert_eq!(check(&mark), Err(InvalidPosition));
            mark = config();
            mark.placement.y = bad;
            assert_eq!(check(&mark), Err(InvalidPosition));
        }
    }

    #[test]
    fn bounds_grid_product_and_preserves_full_frame_scale() {
        let mut mark = config();
        mark.rows = 8;
        mark.columns = 8;
        mark.scale = 0.125;
        assert_eq!(check(&mark), Ok(()));
        mark.scale = mark.scale.next_up();
        assert_eq!(check(&mark), Err(InvalidScale));
        mark.scale = POLICY.min_scale;
        for (rows, columns) in [(0, 1), (1, 0), (5, 13), (8, 9), (u16::MAX, u16::MAX)] {
            mark.rows = rows;
            mark.columns = columns;
            assert_eq!(check(&mark), Err(InvalidGrid));
        }
    }

    #[test]
    fn measures_original_utf8_bytes_including_spaces() {
        let validate = |text: &str| check(&WatermarkConfig { text, ..config() });
        let limit = "é".repeat(MAX_TEXT_BYTES / 2);
        assert_eq!(validate(&limit), Ok(()));
        assert_eq!(validate(&format!("{limit} ")), Err(InvalidText));
        for blank in ["", "   ", "\u{3000}", "\u{2800}"] {
            assert_eq!(validate(blank), Err(InvalidText));
        }
    }

    #[test]
    fn rejects_hidden_characters_without_echoing_sensitive_input() {
        let hidden = "\0\t\r\n\u{7f}\u{85}\u{ad}\u{34f}\u{61c}\u{115f}\u{180e}\u{200b}\
                      \u{200c}\u{200d}\u{200e}\u{200f}\u{2028}\u{2029}\u{202e}\u{2060}\
                      \u{2066}\u{2069}\u{3164}\u{fe0f}\u{feff}\u{ffff}\u{e0100}\u{effff}";
        for ch in hidden.chars().chain('\u{e0000}'..='\u{e007f}') {
            let text = format!("42{ch}@example.invalid");
            let result = check(&WatermarkConfig {
                text: &text,
                ..config()
            });
            assert_eq!(format!("{result:?}"), "Err(InvalidText)");
        }
    }
}
