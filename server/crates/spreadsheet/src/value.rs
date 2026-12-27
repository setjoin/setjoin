//! Cell values in the supported narrow slice.

use crate::date::ExcelDate;
use crate::error::{Error, Result};

/// Native Excel error literals this slice is willing to carry, copy and write
/// back. Internal engine states such as circular-dependency detection are
/// never added here; they map to a native literal before they enter the model.
pub(crate) const ERROR_LITERALS: &[&str] = &[
    "#NULL!",
    "#DIV/0!",
    "#VALUE!",
    "#REF!",
    "#NAME?",
    "#NUM!",
    "#N/A",
    "#GETTING_DATA",
    "#SPILL!",
    "#CALC!",
    "#FIELD!",
    "#BLOCKED!",
    "#UNKNOWN!",
    "#CONNECT!",
    "#BUSY!",
];

/// Maximum cell text length in UTF-16 code units (the Excel cell limit).
pub const MAX_TEXT_UNITS: usize = 32_767;

/// True for an error literal that can appear in a cell or formula.
pub fn is_supported_error(literal: &str) -> bool {
    ERROR_LITERALS.contains(&literal)
}

fn is_xml_char(character: char) -> bool {
    matches!(character, '\u{9}' | '\u{A}' | '\u{D}')
        || matches!(character, '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

/// True when text can be represented in XML 1.0 without losing characters.
pub(crate) fn is_xml_safe_text(text: &str) -> bool {
    text.chars().all(is_xml_char)
}

/// Validate text for XML and the cell length limit.
pub(crate) fn validate_text(text: &str) -> Result<()> {
    if !is_xml_safe_text(text) {
        return Err(Error::Unsupported(
            "cell text contains a character that XML 1.0 cannot represent".to_owned(),
        ));
    }
    if text.encode_utf16().count() > MAX_TEXT_UNITS {
        return Err(Error::Unsupported(format!(
            "cell text exceeds {MAX_TEXT_UNITS} UTF-16 code units"
        )));
    }
    Ok(())
}

/// A supported cell value.
#[derive(Clone, Debug, PartialEq)]
pub enum CellValue {
    /// No value. An explicit blank cell still keeps its style and position.
    Empty,
    /// Plain text (including the empty string).
    Text(String),
    /// Finite IEEE-754 number.
    Number(f64),
    /// Raw date/time serial in the containing workbook's date system.
    Date(ExcelDate),
    /// Boolean literal.
    Boolean(bool),
    /// Supported Excel error literal.
    Error(String),
}

impl CellValue {
    /// Validate the value before it enters the model.
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::Empty | Self::Boolean(_) => Ok(()),
            Self::Number(number) => {
                if number.is_finite() {
                    Ok(())
                } else {
                    Err(Error::Invalid(format!(
                        "number must be finite, got {number}"
                    )))
                }
            }
            Self::Date(date) => {
                if date.serial().is_finite() {
                    Ok(())
                } else {
                    Err(Error::Invalid("date serial must be finite".to_owned()))
                }
            }
            Self::Text(text) => validate_text(text),
            Self::Error(literal) => {
                if is_supported_error(literal) {
                    Ok(())
                } else {
                    Err(Error::Unsupported(format!(
                        "error literal {literal:?} is outside the supported set"
                    )))
                }
            }
        }
    }

    /// True for an empty (absent) value.
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_accepts_supported_values_and_rejects_bad_ones() {
        assert!(CellValue::Empty.validate().is_ok());
        assert!(CellValue::Boolean(true).validate().is_ok());
        assert!(CellValue::Boolean(false).validate().is_ok());
        assert!(CellValue::Number(42.5).validate().is_ok());
        assert!(CellValue::Text("within limits".to_owned())
            .validate()
            .is_ok());
        assert!(CellValue::Error("#N/A".to_owned()).validate().is_ok());

        let number_error = CellValue::Number(f64::INFINITY)
            .validate()
            .expect_err("infinite number must be rejected");
        assert!(number_error.is_invalid());
        assert_eq!(
            number_error.to_string(),
            "invalid spreadsheet package: number must be finite, got inf"
        );
        let nan_error = CellValue::Number(f64::NAN)
            .validate()
            .expect_err("NaN must be rejected");
        assert!(nan_error.is_invalid());

        let literal_error = CellValue::Error("#BOGUS!".to_owned())
            .validate()
            .expect_err("unknown error literal must be rejected");
        assert!(literal_error.is_unsupported());
        assert_eq!(
            literal_error.to_string(),
            "unsupported spreadsheet content (keep the original): error literal \"#BOGUS!\" is outside the supported set"
        );
        assert!(!is_supported_error("#CYCLE!"));
        assert!(CellValue::Error("#CYCLE!".to_owned()).validate().is_err());

        let xml_unsafe = CellValue::Text("nul\u{0}".to_owned())
            .validate()
            .expect_err("XML-unsafe text must be rejected");
        assert!(xml_unsafe.is_unsupported());

        let overlong = CellValue::Text("x".repeat(MAX_TEXT_UNITS + 1))
            .validate()
            .expect_err("overlong text must be rejected");
        assert!(overlong.is_unsupported());
        assert_eq!(
            overlong.to_string(),
            "unsupported spreadsheet content (keep the original): cell text exceeds 32767 UTF-16 code units"
        );
    }

    #[test]
    fn is_empty_is_true_only_for_the_empty_variant() {
        assert!(CellValue::Empty.is_empty());
        assert!(!CellValue::Boolean(false).is_empty());
        assert!(!CellValue::Number(0.0).is_empty());
        assert!(!CellValue::Text(String::new()).is_empty());
        assert!(!CellValue::Error("#N/A".to_owned()).is_empty());
    }
}
