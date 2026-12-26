//! Preflight the stored and proposed data validations on one worksheet.
//! Supply decoded prompt attributes before import. No rules are installed,
//! ranges expanded or formulas evaluated. Check names, table contents and
//! other workbook dependencies separately before trusting their results.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::data_validation_guard::DataValidationLimits;
pub use crate::data_validation_guard::ValidationInput;
use crate::formula::{normalize_formula, skip_double_quoted};
use crate::formula_security_guard::scan_formula;
use crate::model::MAX_FORMULA_CHARS;
use crate::validation::{
    MAX_SQREF_RANGES_PER_RULE, MAX_SQREF_RANGES_PER_SHEET, MAX_VALIDATIONS_PER_SHEET,
};
use crate::value::is_xml_safe_text;
use crate::{
    scan_sheet_references, DataValidationRule, Error, LimitProfile, Limits, Result, ValidationType,
    Workbook,
};

const MAX_INLINE_LIST_UNITS: usize = 255;
const MAX_FORMULA_BYTES_PER_SHEET: usize = 16 * 1024 * 1024;

/// Inclusive limits. Each must be positive and no higher than its default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataValidationRuleCap {
    pub max_rules: usize,
    pub max_ranges_per_rule: usize,
    pub max_ranges_per_sheet: usize,
    pub max_sqref_cells: usize,
    /// UTF-8 bytes inside one list's quotes, including commas and doubled
    /// quotes. The independent 255 UTF-16 unit ceiling always applies.
    pub max_inline_list_bytes: usize,
}

impl Default for DataValidationRuleCap {
    fn default() -> Self {
        Self {
            max_rules: MAX_VALIDATIONS_PER_SHEET,
            max_ranges_per_rule: MAX_SQREF_RANGES_PER_RULE,
            max_ranges_per_sheet: MAX_SQREF_RANGES_PER_SHEET,
            max_sqref_cells: LimitProfile::EXCEL_LTSC_2024.max_cells,
            // A UTF-16 unit needs at most three UTF-8 bytes.
            max_inline_list_bytes: 3 * MAX_INLINE_LIST_UNITS,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataValidationUsage {
    pub rules: usize,
    pub ranges: usize,
    /// Sum of inclusive areas. Repeated and overlapping cells count each time.
    pub sqref_cells: usize,
}

fn without_prompt(rule: &DataValidationRule) -> ValidationInput<'_> {
    ValidationInput {
        rule,
        prompt_title: None,
        prompt: None,
    }
}

impl DataValidationRuleCap {
    /// Audit the zero-based worksheet plus proposed rules. Pass an empty
    /// slice for stored rules alone. The workbook does not retain prompts.
    pub fn check_sheet(
        self,
        book: &Workbook,
        sheet: usize,
        pending: &[DataValidationRule],
    ) -> Result<DataValidationUsage> {
        self.check(book, sheet, pending.iter().map(without_prompt))
    }

    /// Include decoded promptTitle and prompt for each proposed rule,
    /// even if the worksheet hides the input or error dialog.
    pub fn check_sheet_with_prompts(
        self,
        book: &Workbook,
        sheet: usize,
        pending: &[ValidationInput<'_>],
    ) -> Result<DataValidationUsage> {
        self.check(book, sheet, pending.iter().copied())
    }

    fn check<'a>(
        self,
        book: &'a Workbook,
        sheet: usize,
        pending: impl ExactSizeIterator<Item = ValidationInput<'a>>,
    ) -> Result<DataValidationUsage> {
        let hard = Self::default();
        if !(1..=hard.max_rules).contains(&self.max_rules)
            || !(1..=hard.max_ranges_per_rule).contains(&self.max_ranges_per_rule)
            || !(1..=hard.max_ranges_per_sheet).contains(&self.max_ranges_per_sheet)
            || !(1..=hard.max_sqref_cells).contains(&self.max_sqref_cells)
            || !(1..=hard.max_inline_list_bytes).contains(&self.max_inline_list_bytes)
        {
            return Err(Error::Invalid("data validation limits".into()));
        }
        if book.sheet(sheet).is_none() {
            return Err(Error::Conflict("unknown validation worksheet".into()));
        }
        if book.sheet_count() > Limits::default().max_sheets {
            return Err(limit("worksheet count"));
        }
        let stored = book.data_validations(sheet);
        let rules = stored
            .len()
            .checked_add(pending.len())
            .filter(|&n| n <= self.max_rules)
            .ok_or_else(|| limit("rule count"))?;
        let mut sheets = HashSet::new();
        sheets
            .try_reserve(book.sheet_count())
            .map_err(|_| limit("worksheet names"))?;
        for sheet in book.sheets() {
            check_text(sheet.name(), false)?;
            sheets.insert(sheet.name().to_lowercase());
        }

        let mut usage = DataValidationUsage {
            rules,
            ..Default::default()
        };
        let mut remaining = MAX_FORMULA_BYTES_PER_SHEET;
        for input in stored.iter().map(without_prompt).chain(pending) {
            let rule = input.rule;
            if rule.sqref.is_empty() {
                return Err(invalid_range());
            }
            if rule.sqref.len() > self.max_ranges_per_rule {
                return Err(limit("ranges per rule"));
            }
            usage.ranges = usage
                .ranges
                .checked_add(rule.sqref.len())
                .filter(|&n| n <= self.max_ranges_per_sheet)
                .ok_or_else(|| limit("ranges per sheet"))?;
            for &(start, end) in &rule.sqref {
                let rows = span(start.row(), end.row())?;
                let cols = span(start.column(), end.column())?;
                usage.sqref_cells = rows
                    .checked_mul(cols)
                    .and_then(|area| usage.sqref_cells.checked_add(area))
                    .filter(|&n| n <= self.max_sqref_cells)
                    .ok_or_else(|| limit("sqref cells"))?;
            }

            check_dialog(input)?;
            for (operand, is_list) in [
                (rule.formula1.as_deref(), rule.kind == ValidationType::List),
                (rule.formula2.as_deref(), false),
            ] {
                if let Some(text) = operand {
                    remaining = remaining
                        .checked_sub(text.len())
                        .ok_or_else(|| limit("formula bytes"))?;
                    check_formula(text, is_list.then_some(self.max_inline_list_bytes), &sheets)?;
                }
            }
            // Only hand bounded strings to model validation. Its diagnostics
            // can contain worksheet coordinates.
            rule.validate()
                .map_err(|_| Error::Invalid("invalid data validation rule".into()))?;
        }
        Ok(usage)
    }
}

fn limit(field: &'static str) -> Error {
    Error::LimitExceeded(format!("data validation {field}"))
}

fn invalid_range() -> Error {
    Error::Invalid("invalid data validation sqref".into())
}

fn span(first: u32, last: u32) -> Result<usize> {
    last.checked_sub(first)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(invalid_range)
}

fn check_dialog(input: ValidationInput<'_>) -> Result<()> {
    let limits = DataValidationLimits::default();
    for (value, units, multiline) in [
        (input.prompt_title, limits.max_title_units, false),
        (input.prompt, limits.max_prompt_units, true),
        (
            input.rule.error_title.as_deref(),
            limits.max_title_units,
            false,
        ),
        (
            input.rule.error_message.as_deref(),
            limits.max_error_units,
            true,
        ),
    ] {
        if let Some(text) = value {
            if text.encode_utf16().nth(units).is_some() {
                return Err(limit("dialog text"));
            }
            check_text(text, multiline)?;
        }
    }
    Ok(())
}

fn check_text(text: &str, multiline: bool) -> Result<()> {
    if !is_xml_safe_text(text)
        || text.chars().any(|c| {
            (c.is_control() && !(multiline && matches!(c, '\t' | '\r' | '\n')))
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
        })
    {
        return Err(Error::Invalid("unsafe data validation text".into()));
    }
    Ok(())
}

fn check_formula(text: &str, list_bytes: Option<usize>, sheets: &HashSet<String>) -> Result<()> {
    let blocked = || Error::Unsupported("unsafe or invalid data validation formula".into());
    if text.len() > 4 * MAX_FORMULA_CHARS + 1
        || text
            .strip_prefix('=')
            .unwrap_or(text)
            .chars()
            .nth(MAX_FORMULA_CHARS)
            .is_some()
    {
        return Err(limit("formula length"));
    }
    check_text(text, false)?;
    if let Some(bytes) = list_bytes {
        let body = normalize_formula(text).trim();
        if let Some(rest) = body.strip_prefix('"') {
            let inner = rest.strip_suffix('"').ok_or_else(blocked)?;
            if inner.len() > bytes || inner.encode_utf16().nth(MAX_INLINE_LIST_UNITS).is_some() {
                return Err(limit("inline list length"));
            }
            // Reject expressions masquerading as a single quoted list.
            if skip_double_quoted(body, 0).map_err(|_| blocked())? != body.len() {
                return Err(blocked());
            }
        }
    }
    // Inspect authored calls and both branches before any formula binding.
    scan_formula(text).map_err(|_| blocked())?;
    if text.contains('!') {
        for reference in scan_sheet_references(text).map_err(|_| blocked())? {
            if !sheets.contains(&reference.sheet.to_lowercase()) {
                return Err(blocked());
            }
        }
    }
    LimitProfile::EXCEL_LTSC_2024
        .check_formula(text)
        .map_err(|error| match Error::from(error) {
            limit @ Error::LimitExceeded(_) => limit,
            _ => blocked(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CellAddr, ValidationErrorStyle, ValidationOperator};

    fn rule(kind: ValidationType, formula: &str) -> Result<DataValidationRule> {
        let a1 = CellAddr::new(1, 1)?;
        Ok(DataValidationRule {
            sqref: vec![(a1, a1)],
            kind,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Warning,
            allow_blank: true,
            formula1: Some(formula.into()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: false,
        })
    }

    fn limited(result: Result<DataValidationUsage>) {
        assert!(matches!(result, Err(Error::LimitExceeded(_))));
    }

    #[test]
    fn empty_batch_still_checks_policy_and_scope() -> Result<()> {
        let book = Workbook::new();
        let cap = DataValidationRuleCap::default();
        assert_eq!(
            cap.check_sheet(&book, 0, &[])?,
            DataValidationUsage::default()
        );
        assert!(matches!(
            cap.check_sheet(&book, usize::MAX, &[]),
            Err(Error::Conflict(_))
        ));
        for bad in [0, usize::MAX] {
            for invalid in [
                DataValidationRuleCap {
                    max_rules: bad,
                    ..cap
                },
                DataValidationRuleCap {
                    max_ranges_per_rule: bad,
                    ..cap
                },
                DataValidationRuleCap {
                    max_ranges_per_sheet: bad,
                    ..cap
                },
                DataValidationRuleCap {
                    max_sqref_cells: bad,
                    ..cap
                },
                DataValidationRuleCap {
                    max_inline_list_bytes: bad,
                    ..cap
                },
            ] {
                assert!(matches!(
                    invalid.check_sheet_with_prompts(&book, 0, &[]),
                    Err(Error::Invalid(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn stored_and_proposed_rules_share_limits_without_mutation() -> Result<()> {
        let mut book = Workbook::new();
        book.insert_sheet(1, "Other")?;
        book.add_data_validation(0, rule(ValidationType::Whole, "1")?)?;
        let a1 = CellAddr::new(1, 1)?;
        let b3 = CellAddr::new(3, 2)?;
        let mut proposed = rule(ValidationType::CustomFormula, "A1>0")?;
        proposed.sqref = vec![(a1, b3), (a1, b3), (b3, b3)];
        let pending = [proposed];
        let cap = DataValidationRuleCap {
            max_rules: 2,
            max_ranges_per_rule: 3,
            max_ranges_per_sheet: 4,
            max_sqref_cells: 14,
            ..Default::default()
        };
        assert_eq!(
            cap.check_sheet(&book, 0, &pending)?,
            DataValidationUsage {
                rules: 2,
                ranges: 4,
                sqref_cells: 14
            }
        );
        for tight in [
            DataValidationRuleCap {
                max_rules: 1,
                ..cap
            },
            DataValidationRuleCap {
                max_ranges_per_rule: 2,
                ..cap
            },
            DataValidationRuleCap {
                max_ranges_per_sheet: 3,
                ..cap
            },
            DataValidationRuleCap {
                max_sqref_cells: 13,
                ..cap
            },
        ] {
            limited(tight.check_sheet(&book, 0, &pending));
        }
        assert_eq!(cap.check_sheet(&book, 1, &pending)?.sqref_cells, 13);
        assert_eq!(book.data_validations(0).len(), 1);
        assert!(book.data_validations(1).is_empty());
        Ok(())
    }

    #[test]
    fn rejects_missing_reversed_and_excessive_rectangles() -> Result<()> {
        let cap = DataValidationRuleCap::default();
        let book = Workbook::new();
        let mut entry = rule(ValidationType::Whole, "0")?;
        let a1 = CellAddr::new(1, 1)?;
        for ranges in [
            vec![],
            vec![(CellAddr::new(2, 1)?, a1)],
            vec![(CellAddr::new(1, 2)?, a1)],
        ] {
            entry.sqref = ranges;
            assert!(matches!(
                cap.check_sheet(&book, 0, std::slice::from_ref(&entry)),
                Err(Error::Invalid(_))
            ));
        }
        entry.sqref = vec![(a1, CellAddr::from_a1("A1000000")?)];
        cap.check_sheet(&book, 0, std::slice::from_ref(&entry))?;
        entry.sqref.push((a1, a1));
        limited(cap.check_sheet(&book, 0, std::slice::from_ref(&entry)));
        entry.sqref = vec![(a1, CellAddr::from_a1("XFD1048576")?)];
        limited(cap.check_sheet(&book, 0, &[entry]));
        Ok(())
    }

    #[test]
    fn list_bytes_and_utf16_units_have_independent_boundaries() -> Result<()> {
        let book = Workbook::new();
        let cap = DataValidationRuleCap::default();
        let list = |source: &str| rule(ValidationType::List, source);
        for payload in [
            "界".repeat(255),
            format!("{},", "😀".repeat(127)),
            "a".repeat(255),
        ] {
            for prefix in ["", "  = "] {
                cap.check_sheet(&book, 0, &[list(&format!("{prefix}\"{payload}\" "))?])?;
                limited(cap.check_sheet(&book, 0, &[list(&format!("{prefix}\"{payload}x\""))?]));
            }
        }
        let tight = DataValidationRuleCap {
            max_inline_list_bytes: 4,
            ..cap
        };
        tight.check_sheet(&book, 0, &[list(r#""é,x""#)?, list(r#""a""b""#)?])?;
        limited(tight.check_sheet(&book, 0, &[list(r#""é,é""#)?]));
        limited(tight.check_sheet(&book, 0, &[list(r#""a""bc""#)?]));
        for malformed in ["\"", "\"unclosed", r#""a"&"b""#, r#""a"&DDE(1,2,3)&"b""#] {
            assert!(cap.check_sheet(&book, 0, &[list(malformed)?]).is_err());
        }
        Ok(())
    }

    #[test]
    fn excel_argument_limit_applies_to_both_operands() -> Result<()> {
        let book = Workbook::new();
        let cap = DataValidationRuleCap::default();
        let at_limit = format!("SUM({}1)", "1,".repeat(254));
        let over = format!("SUM({}1)", "1,".repeat(255));
        let mut between = rule(ValidationType::Decimal, &at_limit)?;
        between.operator = ValidationOperator::Between;
        between.formula2 = Some(at_limit);
        cap.check_sheet(&book, 0, std::slice::from_ref(&between))?;
        between.formula2 = Some(over.clone());
        limited(cap.check_sheet(&book, 0, &[between]));
        limited(cap.check_sheet(&book, 0, &[rule(ValidationType::CustomFormula, &over)?]));
        Ok(())
    }

    #[test]
    fn distinguishes_local_sources_and_quoted_text_from_external_operands() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Q1 Data")?;
        let cap = DataValidationRuleCap::default();
        cap.check_sheet(
            &book,
            0,
            &[
                rule(ValidationType::List, "='Q1 data'!$A$1:$A$3")?,
                rule(ValidationType::List, "Sales[Amount]")?,
                rule(ValidationType::List, "Choices")?,
                rule(
                    ValidationType::CustomFormula,
                    r#"A1="service|topic!item [book]""#,
                )?,
            ],
        )?;
        for source in [
            "=[1]Data!A1",
            "='[Other.xlsx]Data'!A1",
            "=Other.xlsx!A1",
            r#"='\\host\share\[Other.xlsx]Data'!A1"#,
            r#"="\\host\share""#,
            "service|'topic'!item",
            "=IF(FALSE,_xlfn.dDe (1,2,3),0)",
            r#"INDIRECT("[1]Data!A1")"#,
        ] {
            let mut between = rule(ValidationType::Decimal, "1")?;
            between.operator = ValidationOperator::Between;
            between.formula2 = Some(source.into());
            for entry in [rule(ValidationType::List, source)?, between] {
                assert!(matches!(
                    cap.check_sheet(&book, 0, &[entry]),
                    Err(Error::Unsupported(_))
                ));
            }
        }
        book.add_data_validation(0, rule(ValidationType::CustomFormula, "=DDE(1,2,3)")?)?;
        assert!(cap.check_sheet(&book, 0, &[]).is_err());
        Ok(())
    }

    #[test]
    fn only_dialog_bodies_allow_xml_line_breaks_and_tabs() -> Result<()> {
        let book = Workbook::new();
        let cap = DataValidationRuleCap::default();
        let check = |entry: &DataValidationRule, title: &str, prompt: &str| {
            cap.check_sheet_with_prompts(
                &book,
                0,
                &[ValidationInput {
                    rule: entry,
                    prompt_title: Some(title),
                    prompt: Some(prompt),
                }],
            )
        };
        let base = rule(ValidationType::Whole, "0")?;
        for c in [
            '\t', '\r', '\n', '\0', '\u{7f}', '\u{85}', '\u{061c}', '\u{200e}', '\u{200f}',
            '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}', '\u{ffff}',
        ] {
            let text = format!("x{c}y");
            let multiline = matches!(c, '\t' | '\r' | '\n');
            let mut entry = base.clone();
            entry.error_message = Some(text.clone());
            assert_eq!(check(&entry, "", "").is_ok(), multiline);
            assert_eq!(check(&base, "", &text).is_ok(), multiline);
            assert!(check(&base, &text, "").is_err());
            entry.error_message = None;
            entry.error_title = Some(text.clone());
            assert!(check(&entry, "", "").is_err());
            let list = rule(ValidationType::List, &format!("\"{text}\""))?;
            assert!(check(&list, "", "").is_err());
            let trimmed = rule(ValidationType::Whole, &format!("{c}0"))?;
            assert!(check(&trimmed, "", "").is_err());
        }
        limited(check(&base, &"😀".repeat(17), ""));
        limited(check(&base, "", &"p".repeat(256)));
        Ok(())
    }

    #[test]
    fn model_errors_and_parser_diagnostics_do_not_echo_inputs() -> Result<()> {
        let book = Workbook::new();
        let cap = DataValidationRuleCap::default();
        let mut missing = rule(ValidationType::Decimal, "private_marker")?;
        missing.operator = ValidationOperator::NotBetween;
        let mut hidden = rule(ValidationType::Whole, "1")?;
        hidden.error_message = Some("private_marker\u{202e}".into());
        for entry in [
            missing,
            hidden,
            rule(ValidationType::CustomFormula, "=private_marker(")?,
            rule(ValidationType::List, "='[private_marker.xlsx]Data'!A1")?,
            rule(
                ValidationType::List,
                &format!("\"{}\"", "private_marker".repeat(30)),
            )?,
        ] {
            let error = cap.check_sheet(&book, 0, &[entry]).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("private_marker"));
        }
        Ok(())
    }
}
