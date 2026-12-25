//! Editable formula semantics for the D03 object model slice.
//!
//! A formula always stays structured, editable math text (LaTeX- or
//! OMML-compatible) with an explicit display mode and an optional cached
//! preview string. There is deliberately no raster/image field and no
//! flattening operation: editing the formula text invalidates any cached
//! preview so a stale render can never be treated as the formula source.
use std::fmt;

use super::{Bounds, ObjectMeta};

/// How the structured formula text is represented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormulaSyntax {
    Latex,
    Omml,
}

/// Inline or display math mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormulaDisplayMode {
    Inline,
    Display,
}

/// Why a formula mutation or validation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormulaError {
    EmptyText,
}

impl fmt::Display for FormulaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyText => formatter.write_str("formula text must not be empty"),
        }
    }
}

impl std::error::Error for FormulaError {}

/// Editable structured formula object (never flattened to a raster image).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditableFormula {
    pub meta: ObjectMeta,
    pub bounds: Bounds,
    pub syntax: FormulaSyntax,
    pub text: String,
    pub display_mode: FormulaDisplayMode,
    pub cached_preview: Option<String>,
}

impl EditableFormula {
    /// Create a formula with validated non-empty structured math text.
    pub fn new(
        meta: ObjectMeta,
        bounds: Bounds,
        syntax: FormulaSyntax,
        text: impl Into<String>,
    ) -> Result<Self, FormulaError> {
        let formula = Self {
            meta,
            bounds,
            syntax,
            text: text.into(),
            display_mode: FormulaDisplayMode::Inline,
            cached_preview: None,
        };
        formula.validate()?;
        Ok(formula)
    }

    fn check_text(text: &str) -> Result<(), FormulaError> {
        if text.trim().is_empty() {
            return Err(FormulaError::EmptyText);
        }
        Ok(())
    }

    /// Replace the structured math text. The cached preview is cleared so it
    /// cannot become a stale fallback; the formula remains editable text.
    pub fn set_text(&mut self, text: impl Into<String>) -> Result<(), FormulaError> {
        let text = text.into();
        Self::check_text(&text)?;
        self.text = text;
        self.cached_preview = None;
        Ok(())
    }

    /// Set inline or display math mode.
    pub fn set_display_mode(&mut self, display_mode: FormulaDisplayMode) {
        self.display_mode = display_mode;
    }

    /// Switch the textual representation while keeping the formula editable.
    pub fn set_syntax(&mut self, syntax: FormulaSyntax) {
        self.syntax = syntax;
    }

    /// Set or clear the optional cached preview fallback.
    pub fn set_cached_preview(&mut self, preview: Option<String>) {
        self.cached_preview = preview;
    }

    /// Formulas in this slice are always editable structured text.
    pub const fn is_editable(&self) -> bool {
        true
    }

    /// Validate non-empty structured text.
    pub fn validate(&self) -> Result<(), FormulaError> {
        Self::check_text(&self.text)
    }
}
