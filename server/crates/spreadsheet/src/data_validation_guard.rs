//! Static admission for one worksheet's complete data validation inventory.
//! Check decoded prompts before import with [DataValidationLimits::check_with_prompts].
//! [DataValidationLimits::check_rules] covers only fields retained by the model.
//! Cells, names and table sources are never resolved or evaluated here.
//! Scan the rest of the workbook separately before trusting dependencies.

#![forbid(unsafe_code)]

use crate::eval::{parse_with_bindings, Expr};
use crate::formula::{normalize_formula, skip_double_quoted};
use crate::formula_audit::volatile_function;
use crate::formula_security_guard::scan_formula;
use crate::model::MAX_FORMULA_CHARS;
use crate::validation::{
    MAX_SQREF_RANGES_PER_RULE, MAX_SQREF_RANGES_PER_SHEET, MAX_VALIDATIONS_PER_SHEET,
};
use crate::value::is_xml_safe_text;
use crate::{DataValidationRule, Error, LimitProfile, Result, ValidationType};

const MAX_FORMULA_BYTES_PER_SHEET: usize = 16 * 1024 * 1024;

/// An existing rule and the two OOXML attributes absent from [DataValidationRule].
#[derive(Clone, Copy)]
pub struct ValidationInput<'a> {
    pub rule: &'a DataValidationRule,
    pub prompt_title: Option<&'a str>,
    pub prompt: Option<&'a str>,
}

/// Inclusive limits. Callers can tighten each default but cannot raise it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataValidationLimits {
    pub max_rules: usize,
    /// Repeated and overlapping rectangles count in full.
    pub max_expanded_cells: usize,
    /// UTF-8 bytes inside the quotes, including commas and doubled quotes.
    pub max_inline_list_bytes: usize,
    /// UTF-16 code units in each prompt or error title.
    pub max_title_units: usize,
    /// UTF-16 code units in one input message.
    pub max_prompt_units: usize,
    /// UTF-16 code units in one error message.
    pub max_error_units: usize,
}

impl Default for DataValidationLimits {
    fn default() -> Self {
        Self {
            max_rules: MAX_VALIDATIONS_PER_SHEET,
            max_expanded_cells: LimitProfile::EXCEL_LTSC_2024.max_cells,
            max_inline_list_bytes: 255,
            max_title_units: 32,
            max_prompt_units: 255,
            max_error_units: 225,
        }
    }
}

impl DataValidationLimits {
    /// Check the complete rule slice, including any proposed additions.
    pub fn check_rules(self, rules: &[DataValidationRule]) -> Result<()> {
        self.check(rules.iter().map(|rule| ValidationInput {
            rule,
            prompt_title: None,
            prompt: None,
        }))
    }

    /// Check all rules and their decoded prompts, even for hidden dialogs.
    pub fn check_with_prompts(self, inputs: &[ValidationInput<'_>]) -> Result<()> {
        self.check(inputs.iter().copied())
    }

    fn check<'a>(self, inputs: impl ExactSizeIterator<Item = ValidationInput<'a>>) -> Result<()> {
        let hard = Self::default();
        if inputs.len() > self.max_rules.min(hard.max_rules) {
            return Err(Error::LimitExceeded("data validation rule count".into()));
        }
        let mut ranges = MAX_SQREF_RANGES_PER_SHEET;
        let mut cells = self.max_expanded_cells.min(hard.max_expanded_cells);
        let mut bytes = MAX_FORMULA_BYTES_PER_SHEET;
        let title = self.max_title_units.min(hard.max_title_units);
        let prompt = self.max_prompt_units.min(hard.max_prompt_units);
        let error = self.max_error_units.min(hard.max_error_units);
        let list = self.max_inline_list_bytes.min(hard.max_inline_list_bytes);

        for input in inputs {
            let rule = input.rule;
            if rule.sqref.len() > MAX_SQREF_RANGES_PER_RULE {
                return Err(Error::LimitExceeded("data validation rule ranges".into()));
            }
            ranges = ranges
                .checked_sub(rule.sqref.len())
                .ok_or_else(|| Error::LimitExceeded("data validation sheet ranges".into()))?;
            for &(first, last) in &rule.sqref {
                let rows = span(first.row(), last.row())?;
                let columns = span(first.column(), last.column())?;
                cells = rows
                    .checked_mul(columns)
                    .and_then(|area| cells.checked_sub(area))
                    .ok_or_else(|| Error::LimitExceeded("data validation sqref cells".into()))?;
            }

            check_text(input.prompt_title, title)?;
            check_text(input.prompt, prompt)?;
            check_text(rule.error_title.as_deref(), title)?;
            check_text(rule.error_message.as_deref(), error)?;
            if let Some(text) = &rule.formula1 {
                check_formula(
                    text,
                    (rule.kind == ValidationType::List).then_some(list),
                    &mut bytes,
                )?;
            }
            if let Some(text) = &rule.formula2 {
                check_formula(text, None, &mut bytes)?;
            }
            // Only call the model's full-text checks after bounding both operands.
            rule.validate()
                .map_err(|_| Error::Invalid("invalid data validation rule".into()))?;
        }
        Ok(())
    }
}

fn span(first: u32, last: u32) -> Result<usize> {
    last.checked_sub(first)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| Error::Invalid("reversed data validation sqref".into()))
}

fn check_text(text: Option<&str>, limit: usize) -> Result<()> {
    if let Some(text) = text {
        if text.encode_utf16().nth(limit).is_some() {
            return Err(Error::LimitExceeded("data validation dialog text".into()));
        }
        if !is_xml_safe_text(text) {
            return Err(Error::Invalid("invalid data validation dialog text".into()));
        }
    }
    Ok(())
}

fn unsafe_formula() -> Error {
    Error::Unsupported("unsafe or invalid data validation formula".into())
}

fn check_formula(text: &str, inline_limit: Option<usize>, bytes: &mut usize) -> Result<()> {
    *bytes = bytes
        .checked_sub(text.len())
        .ok_or_else(|| Error::LimitExceeded("data validation formula bytes".into()))?;
    // Bound even the whitespace that normalization would discard.
    if text.len() > 4 * MAX_FORMULA_CHARS + 1
        || text
            .strip_prefix('=')
            .unwrap_or(text)
            .chars()
            .nth(MAX_FORMULA_CHARS)
            .is_some()
    {
        return Err(Error::LimitExceeded(
            "data validation formula length".into(),
        ));
    }
    if let Some(limit) = inline_limit {
        let body = normalize_formula(text).trim();
        if let Some(inner) = body.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            if inner.len() > limit {
                return Err(Error::LimitExceeded(
                    "data validation inline list bytes".into(),
                ));
            }
            // The model treats outer quotes as a literal. Refuse expressions
            // that close the string early and resume it after executable text.
            if skip_double_quoted(body, 0).map_err(|_| unsafe_formula())? != body.len() {
                return Err(unsafe_formula());
            }
        }
    }
    scan_formula(text).map_err(|_| unsafe_formula())?;

    // Inspect authored calls before binding. Bare names may be passed as
    // callbacks, and whitespace before '(' produces an Invoke node.
    let root = parse_with_bindings(text, false).map_err(|_| unsafe_formula())?;
    let profile = LimitProfile::EXCEL_LTSC_2024;
    let mut pending = vec![(&root, profile.max_nesting_depth)];
    while let Some((node, depth)) = pending.pop() {
        match node {
            Expr::Call { name, .. } | Expr::Name(name) if volatile_function(name).is_some() => {
                return Err(Error::Unsupported(
                    "volatile data validation formula".into(),
                ));
            }
            Expr::Call { args, .. } | Expr::Invoke { args, .. } => {
                let next = depth
                    .checked_sub(1)
                    .filter(|_| args.len() <= profile.max_arguments)
                    .ok_or_else(|| Error::LimitExceeded("data validation formula call".into()))?;
                if let Expr::Invoke { callee, .. } = node {
                    pending.push((callee.as_ref(), next));
                }
                pending.extend(args.iter().map(|arg| (arg, next)));
            }
            Expr::Array { values, .. } => pending.extend(values.iter().map(|v| (v, depth))),
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => {
                pending.push((operand.as_ref(), depth));
            }
            Expr::Binary { left, right, .. } => {
                pending.push((left.as_ref(), depth));
                pending.push((right.as_ref(), depth));
            }
            Expr::Number(_)
            | Expr::Text(_)
            | Expr::Bool(_)
            | Expr::Error(_)
            | Expr::Missing
            | Expr::Reference(_)
            | Expr::SpillRef { .. }
            | Expr::StructuredRef(_)
            | Expr::Name(_) => {}
        }
    }
    Ok(())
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

    fn limited(result: Result<()>) {
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
    }

    #[test]
    fn charges_inclusive_rectangles_duplicates_and_overlaps_across_rules() -> Result<()> {
        let mut first = rule(ValidationType::Whole, "1")?;
        let a1 = CellAddr::new(1, 1)?;
        let b3 = CellAddr::new(3, 2)?;
        first.sqref = vec![(a1, b3), (b3, b3), (b3, b3)];
        let rules = [first, rule(ValidationType::CustomFormula, "=A1>0")?];
        let exact = DataValidationLimits {
            max_rules: 2,
            max_expanded_cells: 9,
            ..Default::default()
        };
        exact.check_rules(&rules)?;
        limited(
            DataValidationLimits {
                max_rules: 1,
                ..exact
            }
            .check_rules(&rules),
        );
        limited(
            DataValidationLimits {
                max_expanded_cells: 8,
                ..exact
            }
            .check_rules(&rules),
        );
        Ok(())
    }

    #[test]
    fn cannot_raise_hard_caps_or_charge_a_reversed_span() -> Result<()> {
        let limits = DataValidationLimits {
            max_rules: usize::MAX,
            max_expanded_cells: usize::MAX,
            ..Default::default()
        };
        let mut entry = rule(ValidationType::None, "1")?;
        entry.formula1 = None;
        limits.check_rules(&[])?;
        limits.check_rules(&vec![entry.clone(); MAX_VALIDATIONS_PER_SHEET])?;
        limited(limits.check_rules(&vec![entry.clone(); MAX_VALIDATIONS_PER_SHEET + 1]));

        let a1 = CellAddr::new(1, 1)?;
        let corner = CellAddr::from_a1("XFD1048576")?;
        for ranges in [vec![], vec![(corner, a1)], vec![(CellAddr::new(1, 2)?, a1)]] {
            entry.sqref = ranges;
            assert!(matches!(
                limits.check_rules(std::slice::from_ref(&entry)),
                Err(Error::Invalid(_))
            ));
        }
        entry.sqref = vec![(a1, corner)];
        limited(limits.check_rules(std::slice::from_ref(&entry)));
        entry.sqref = vec![(a1, a1); MAX_SQREF_RANGES_PER_RULE + 1];
        limited(limits.check_rules(std::slice::from_ref(&entry)));
        entry.sqref.pop();
        let count = MAX_SQREF_RANGES_PER_SHEET / MAX_SQREF_RANGES_PER_RULE;
        limits.check_rules(&vec![entry.clone(); count])?;
        limited(limits.check_rules(&vec![entry; count + 1]));
        Ok(())
    }

    #[test]
    fn inline_budget_counts_bytes_and_separators_only_for_lists() -> Result<()> {
        let limits = DataValidationLimits {
            max_inline_list_bytes: usize::MAX,
            ..Default::default()
        };
        let exact = format!("{},é", "a".repeat(252));
        for prefix in ["", "= ", "  ="] {
            let check = |items: &str| {
                limits.check_rules(&[rule(
                    ValidationType::List,
                    &format!("{prefix}\"{items}\" "),
                )?])
            };
            check(&exact)?;
            limited(check(&format!("{exact}b")));
        }
        let tight = DataValidationLimits {
            max_inline_list_bytes: 3,
            ..limits
        };
        tight.check_rules(&[
            rule(ValidationType::List, "\"a,b\"")?,
            rule(ValidationType::List, "='Local Sheet'!$A$1:$A$5")?,
            rule(ValidationType::List, "Sales[Amount]")?,
            rule(ValidationType::CustomFormula, r#"A1="NOW()""DDE()""quote""#)?,
        ])?;
        limited(tight.check_rules(&[rule(ValidationType::List, r#""a""b""#)?]));
        for text in [r#""a"&RAND()&"b""#, "\"", "\"unterminated"] {
            assert!(limits
                .check_rules(&[rule(ValidationType::List, text)?])
                .is_err());
        }
        Ok(())
    }

    #[test]
    fn counts_utf16_units_in_all_dialog_fields_even_when_hidden() -> Result<()> {
        let limits = DataValidationLimits::default();
        let mut entry = rule(ValidationType::Whole, "0")?;
        let title = "💡".repeat(16);
        let prompt = "p".repeat(255);
        let error = "e".repeat(225);
        entry.error_title = Some(title.clone());
        entry.error_message = Some(error.clone());
        let input = ValidationInput {
            rule: &entry,
            prompt_title: Some(&title),
            prompt: Some(&prompt),
        };
        limits.check_with_prompts(&[input])?;
        limited(limits.check_with_prompts(&[ValidationInput {
            prompt_title: Some(&format!("{title}x")),
            ..input
        }]));
        limited(limits.check_with_prompts(&[ValidationInput {
            prompt: Some(&format!("{prompt}x")),
            ..input
        }]));
        assert!(matches!(
            limits.check_with_prompts(&[ValidationInput {
                prompt: Some("\0"),
                ..input
            }]),
            Err(Error::Invalid(_))
        ));
        entry.error_message = Some(format!("{error}x"));
        limited(limits.check_rules(std::slice::from_ref(&entry)));
        entry.error_message = None;
        entry.error_title = Some(format!("{title}x"));
        limited(limits.check_rules(&[entry]));
        Ok(())
    }

    #[test]
    fn rejects_unsafe_calls_and_references_in_either_operand() -> Result<()> {
        let limits = DataValidationLimits::default();
        for text in [
            "[1]Sheet!A1",
            "='[Other.xlsx]Data'!A1",
            "service|'topic'!item",
            "DDE(1,2,3)",
            "IF(FALSE,nOw (),0)",
            "TODAY()",
            "=-RAND()%",
            "RANDBETWEEN(1,2)",
            "_xlfn.RANDARRAY(2)",
            "OFFSET(A1,1,1)",
            "INDIRECT(\"A1\")",
            "INFO(\"osversion\")",
            "CELL(\"address\",A1)",
            "MAP(A1:A2,_xlfn.RAND)",
            "WEBSERVICE(A1)",
            "UNKNOWN(A1)",
            "SUM(",
        ] {
            let mut entry = rule(ValidationType::Decimal, "1")?;
            entry.operator = ValidationOperator::Between;
            entry.formula2 = Some(text.into());
            assert!(
                limits.check_rules(std::slice::from_ref(&entry)).is_err(),
                "{text}"
            );
            assert!(
                limits
                    .check_rules(&[rule(ValidationType::CustomFormula, text)?])
                    .is_err(),
                "{text}"
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_rules_and_exhausted_formula_budgets_fail_closed() -> Result<()> {
        let limits = DataValidationLimits::default();
        let mut entry = rule(ValidationType::Whole, "1")?;
        entry.operator = ValidationOperator::NotBetween;
        assert!(matches!(
            limits.check_rules(&[entry]),
            Err(Error::Invalid(_))
        ));
        let body = format!("=1{}", " ".repeat(MAX_FORMULA_CHARS - 1));
        limits.check_rules(&[rule(ValidationType::Whole, &body)?])?;
        limited(limits.check_rules(&[rule(ValidationType::Whole, &format!("{body} "))?]));
        let mut bytes = 2;
        check_formula("12", None, &mut bytes)?;
        limited(check_formula("1", None, &mut bytes));
        let args = vec!["1"; 256].join(",");
        limited(limits.check_rules(&[rule(ValidationType::Whole, &format!("SUM({args})"))?]));
        Ok(())
    }

    #[test]
    fn errors_never_include_source_text() -> Result<()> {
        for text in [
            "='[PRIVATE.xlsx]Data'!A1",
            "PRIVATE|topic!item",
            "PRIVATE+RAND()",
            "PRIVATE(",
        ] {
            let entry = rule(ValidationType::List, text)?;
            let err = DataValidationLimits::default()
                .check_rules(&[entry])
                .unwrap_err();
            assert!(!format!("{err} {err:?}").contains("PRIVATE"));
        }
        Ok(())
    }
}
