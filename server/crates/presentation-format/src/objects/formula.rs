//! Editable formula semantics for the D03 object model slice.
//!
//! A formula always stays structured, editable math text (LaTeX- or
//! OMML-compatible) with an explicit display mode and an optional cached
//! preview string. There is deliberately no raster/image field and no
//! flattening operation: editing the formula text invalidates any cached
//! preview so a stale render can never be treated as the formula source.
use std::fmt;

use super::{Bounds, ObjectMeta};
use crate::ooxml::{has_non_whitespace_text, parse_xml, MAX_XML_BYTES};

const MATH_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/math";
const STRICT_MATH_NS: &str = "http://purl.oclc.org/ooxml/officeDocument/math";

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
    InvalidOmml,
}

impl fmt::Display for FormulaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyText => formatter.write_str("formula text must not be empty"),
            Self::InvalidOmml => formatter.write_str("invalid or unsupported Office Math markup"),
        }
    }
}

impl std::error::Error for FormulaError {}

/// The editable OMML subset contains runs and nested fractions, optionally
/// grouped in a math paragraph. Check every parent/child relationship so a
/// math wrapper cannot hide raw LaTeX or an incomplete fraction.
fn valid_omml(text: &str) -> bool {
    let Ok(doc) = parse_xml("formula", text) else {
        return false;
    };
    let root = doc.root_element();
    let namespace = root.tag_name().namespace();
    if !matches!(namespace, Some(MATH_NS | STRICT_MATH_NS))
        || !matches!(root.tag_name().name(), "oMath" | "oMathPara")
    {
        return false;
    }
    root.descendants()
        .filter(|node| node.is_element())
        .all(|node| {
            if node.tag_name().namespace() != namespace {
                return false;
            }
            let mut names = node
                .children()
                .filter(|child| child.is_element())
                .map(|child| child.tag_name().name())
                .peekable();
            if node.tag_name().name() == "t" {
                return names.peek().is_none()
                    && node.text().is_some_and(|text| !text.trim().is_empty());
            }
            if names.peek().is_none() || has_non_whitespace_text(node) {
                return false;
            }
            match node.tag_name().name() {
                "oMathPara" => names.all(|name| name == "oMath"),
                "oMath" | "num" | "den" => names.all(|name| matches!(name, "r" | "f")),
                "f" => names.eq(["num", "den"]),
                "r" => names.all(|name| name == "t"),
                _ => false,
            }
        })
}

/// Only convert a whole fraction with literal operands. Restricting the
/// alphabet also keeps XML metacharacters out of the generated text nodes.
fn fraction_to_omml(text: &str) -> Option<String> {
    let text = text.trim();
    if text.len() > MAX_XML_BYTES {
        return None;
    }
    let (num, den) = text
        .strip_prefix(r"\frac{")?
        .strip_suffix('}')?
        .split_once("}{")?;
    if [num, den]
        .iter()
        .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    {
        return None;
    }
    Some(format!(
        "<m:oMath xmlns:m=\"{MATH_NS}\"><m:f>\
         <m:num><m:r><m:t>{num}</m:t></m:r></m:num>\
         <m:den><m:r><m:t>{den}</m:t></m:r></m:den>\
         </m:f></m:oMath>"
    ))
}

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

    fn check_text(syntax: FormulaSyntax, text: &str) -> Result<(), FormulaError> {
        if text.trim().is_empty() {
            return Err(FormulaError::EmptyText);
        }
        if syntax == FormulaSyntax::Omml && !valid_omml(text) {
            return Err(FormulaError::InvalidOmml);
        }
        Ok(())
    }

    /// Replace the structured math text. The cached preview is cleared so it
    /// cannot become a stale fallback; the formula remains editable text.
    pub fn set_text(&mut self, text: impl Into<String>) -> Result<(), FormulaError> {
        let text = text.into();
        Self::check_text(self.syntax, &text)?;
        self.text = text;
        self.cached_preview = None;
        Ok(())
    }

    /// Set inline or display math mode.
    pub fn set_display_mode(&mut self, display_mode: FormulaDisplayMode) {
        self.display_mode = display_mode;
    }

    /// Convert a standalone LaTeX fraction with ASCII alphanumeric operands
    /// to OMML. Return true if the requested representation is ready.
    /// Unsupported conversions leave the text, syntax and preview intact.
    pub fn set_syntax(&mut self, syntax: FormulaSyntax) -> bool {
        if self.syntax == syntax {
            return self.is_editable();
        }
        let (FormulaSyntax::Latex, FormulaSyntax::Omml) = (self.syntax, syntax) else {
            return false;
        };
        let Some(text) = fraction_to_omml(&self.text) else {
            return false;
        };
        if Self::check_text(syntax, &text).is_err() {
            return false;
        }
        self.text = text;
        self.syntax = syntax;
        self.cached_preview = None;
        true
    }

    /// Set or clear the optional cached preview fallback.
    pub fn set_cached_preview(&mut self, preview: Option<String>) {
        self.cached_preview = preview;
    }

    /// Public fields may have been changed outside the checked setters.
    pub fn is_editable(&self) -> bool {
        self.validate().is_ok()
    }

    /// Validate the current representation before editing or copying it.
    pub fn validate(&self) -> Result<(), FormulaError> {
        Self::check_text(self.syntax, &self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::ObjectId;
    use crate::ooxml::child;

    fn formula(syntax: FormulaSyntax, text: &str) -> Result<EditableFormula, FormulaError> {
        EditableFormula::new(
            ObjectMeta::new(ObjectId(2), "Equation"),
            Bounds::new(0, 0, 200, 80).expect("valid bounds"),
            syntax,
            text,
        )
    }

    #[test]
    fn switching_a_fraction_builds_office_math_and_invalidates_the_preview() {
        let mut math = formula(FormulaSyntax::Latex, r"\frac{1}{2}").expect("fraction");
        math.set_display_mode(FormulaDisplayMode::Display);
        math.set_cached_preview(Some("cached".into()));
        assert!(math.set_syntax(FormulaSyntax::Omml));
        assert_eq!(math.syntax, FormulaSyntax::Omml);
        assert_eq!(math.display_mode, FormulaDisplayMode::Display);
        assert_eq!(math.cached_preview, None);
        assert!(math.is_editable());

        let doc = parse_xml("fraction", &math.text).expect("well-formed XML");
        let root = doc.root_element();
        assert!(root.has_tag_name((MATH_NS, "oMath")));
        let fraction = child(root, MATH_NS, "f").expect("fraction");
        for (part, value) in [("num", "1"), ("den", "2")] {
            let operand = child(fraction, MATH_NS, part).expect("operand");
            let run = child(operand, MATH_NS, "r").expect("run");
            assert_eq!(child(run, MATH_NS, "t").expect("text").text(), Some(value));
        }
    }

    #[test]
    fn unsupported_switches_and_same_syntax_preserve_the_formula() {
        for text in [
            r"x^2",
            r"\frac{1}{2}+3",
            r"\frac{\sqrt{x}}{y}",
            r"\frac{a&b}{c}",
        ] {
            let mut math = formula(FormulaSyntax::Latex, text).expect("LaTeX");
            math.set_cached_preview(Some("cached".into()));
            let before = math.clone();
            assert!(math.set_syntax(FormulaSyntax::Latex));
            assert!(!math.set_syntax(FormulaSyntax::Omml));
            assert_eq!(math, before);
        }
    }

    #[test]
    fn omml_is_checked_on_creation_edit_and_after_direct_field_changes() {
        let valid = format!(
            r#"<oMathPara xmlns="{STRICT_MATH_NS}"><oMath><r><t>x</t></r></oMath></oMathPara>"#
        );
        let mut math = formula(FormulaSyntax::Omml, &valid).expect("math paragraph");
        math.set_cached_preview(Some("cached".into()));
        let before = math.clone();
        assert!(!math.set_syntax(FormulaSyntax::Latex));
        assert_eq!(math, before);

        for invalid in [
            r"\frac{1}{2}".to_owned(),
            format!(r#"<m:oMath xmlns:m="{MATH_NS}">"#),
            valid.replace(STRICT_MATH_NS, "urn:other"),
            valid.replace("<t>x</t>", "<t>&#160;</t>"),
            format!(r#"<oMath xmlns="{MATH_NS}">\frac{{1}}{{2}}</oMath>"#),
            format!(r#"<oMath xmlns="{MATH_NS}"><f><num><r><t>1</t></r></num></f></oMath>"#),
        ] {
            assert_eq!(
                formula(FormulaSyntax::Omml, &invalid),
                Err(FormulaError::InvalidOmml)
            );
            assert_eq!(math.set_text(invalid), Err(FormulaError::InvalidOmml));
            assert_eq!(math, before);
        }

        math.text = r"\frac{1}{2}".into();
        assert_eq!(math.validate(), Err(FormulaError::InvalidOmml));
        assert!(!math.is_editable());
        math.set_text(valid).expect("repair OMML");
        assert_eq!(math.cached_preview, None);
        assert!(math.is_editable());
    }
}
