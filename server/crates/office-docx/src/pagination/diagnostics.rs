//! Structured layout diagnostics.
//!
//! A missing requested font is always reported explicitly as [`MissingFont`].
//! The engine then measures that reference with a documented fallback so
//! pagination still completes deterministically; it never substitutes a
//! synthesized manual page break for a missing font.

use std::fmt;

use crate::pagination::font::FontSlot;

/// One requested font family that was absent from the supplied metric table.
///
/// Diagnostics are deduplicated per `(paragraph_index, run_index, slot, family)`
/// and emitted in deterministic paragraph/run/character encounter order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingFont {
    /// Zero-based index of the paragraph in the layout document.
    pub paragraph_index: usize,
    /// Zero-based index of the run within that paragraph.
    pub run_index: usize,
    /// Run font slot that selected the missing family.
    pub slot: FontSlot,
    /// Requested font family that was not present in the metric table.
    pub family: String,
    /// Explicit fallback that measured the characters instead: either the
    /// configured fallback family or the built-in synthetic label.
    pub fallback: String,
}

impl MissingFont {
    /// Stable machine-readable diagnostic code.
    pub fn code(&self) -> &'static str {
        "missing_font"
    }
}

impl fmt::Display for MissingFont {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "paragraph {} run {} slot {} requested font {:?} is missing; measured with {}",
            self.paragraph_index, self.run_index, self.slot, self.family, self.fallback
        )
    }
}

/// Structured diagnostic emitted while laying out a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutDiagnostic {
    /// A requested font family was absent from the metric table.
    MissingFont(MissingFont),
}

impl LayoutDiagnostic {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingFont(_) => "missing_font",
        }
    }

    /// Borrow the structured missing-font diagnostic, when this is one.
    pub fn missing_font(&self) -> Option<&MissingFont> {
        match self {
            Self::MissingFont(missing) => Some(missing),
        }
    }
}

impl fmt::Display for LayoutDiagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFont(missing) => missing.fmt(formatter),
        }
    }
}
