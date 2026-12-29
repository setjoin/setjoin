//! Data validation rules and structured rejection/diagnostic results (C05, #1077).
//!
//! Supports `Whole`, `Decimal`, `List`, `Date`, `TextLength` and `CustomFormula`
//! rules with `Stop`, `Warning` and `Information` error styles. With error alerts
//! enabled, `Stop` rejects invalid writes and the other styles allow the write
//! with a diagnostic. Rules with disabled alerts remain on the worksheet.

use roxmltree::Node;

use crate::address::CellAddr;
use crate::date::ExcelDate;
use crate::error::{Error, Result};
use crate::eval;
use crate::formula::{
    normalize_formula, shift_formula_references, skip_double_quoted, translate_formula_references,
};
use crate::grid::{shift_range_for_delete, shift_range_for_insert, GridEdit};
use crate::model::{Workbook, MAX_FORMULA_CHARS};
use crate::table::{format_range, parse_a1_range};
use crate::value::{is_xml_safe_text, CellValue};
use crate::xml::{attr_value, escape_attr, escape_text, leaf_text, MAIN_NS};

/// Maximum data validation rules stored per worksheet.
pub(crate) const MAX_VALIDATIONS_PER_SHEET: usize = 2_048;
/// Maximum `sqref` rectangles allowed in one rule (prevents unbounded scans/clones).
pub(crate) const MAX_SQREF_RANGES_PER_RULE: usize = 256;
/// Maximum total `sqref` rectangles allowed across all rules on one worksheet.
pub(crate) const MAX_SQREF_RANGES_PER_SHEET: usize = 8_192;

/// Parse an ECMA-376 boolean XML attribute strictly.
pub(crate) fn parse_xml_bool(value: &str, context: &str, attr: &str) -> Result<bool> {
    match value.trim() {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        other => Err(Error::Invalid(format!(
            "{context}: invalid boolean {attr}={other:?}"
        ))),
    }
}

/// Shift relative references inside a rule formula from its anchor cell to `target`.
pub(crate) fn shift_rule_formula_for_cell(
    formula: &str,
    anchor: CellAddr,
    target: CellAddr,
) -> String {
    let row_off = i64::from(target.row()) - i64::from(anchor.row());
    let col_off = i64::from(target.column()) - i64::from(anchor.column());
    if row_off == 0 && col_off == 0 {
        return formula.to_owned();
    }
    shift_formula_references(formula, row_off, col_off).unwrap_or_else(|_| formula.to_owned())
}

/// An inline list is one complete quoted literal. An expression such as
/// `"x"&A1&"y"` can also begin and end with quotes.
pub(crate) fn is_inline_list_literal(formula: &str) -> bool {
    let trimmed = formula.trim();
    trimmed.starts_with('"') && skip_double_quoted(trimmed, 0).is_ok_and(|end| end == trimmed.len())
}

/// Translate references inside a rule formula for a structural grid edit.
pub(crate) fn translate_rule_formula_for_grid_edit(
    formula: &str,
    formula_sheet: &str,
    edited_sheet: &str,
    edit: GridEdit,
) -> Result<String> {
    if is_inline_list_literal(formula) {
        return Ok(formula.to_owned());
    }
    let (translated, changed) =
        translate_formula_references(formula, Some(formula_sheet), edited_sheet, edit)?;
    if changed != 0
        && normalize_formula(&translated)
            .chars()
            .nth(MAX_FORMULA_CHARS)
            .is_some()
    {
        return Err(Error::Conflict(format!(
            "translated rule formula exceeds {MAX_FORMULA_CHARS} characters"
        )));
    }
    Ok(translated)
}

/// Shift a rule formula's relative references from `rule.sqref[0].start` to `addr`.
pub(crate) fn shift_for_rule_anchor(
    formula: &str,
    sqref: &[(CellAddr, CellAddr)],
    addr: CellAddr,
) -> String {
    let raw = formula.trim().trim_start_matches('=');
    match sqref.first() {
        Some(&(anchor, _)) => shift_rule_formula_for_cell(raw, anchor, addr),
        None => raw.to_owned(),
    }
}

/// OOXML data validation constraint category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationType {
    /// No restriction (informational prompt only).
    None,
    /// Whole integer number.
    Whole,
    /// Any finite decimal number.
    Decimal,
    /// Allowed value list (inline comma-separated or cell/range/name reference).
    List,
    /// Calendar date (workbook serial or ISO `YYYY-MM-DD`).
    Date,
    /// Text length in UTF-16 code units.
    TextLength,
    /// Custom boolean formula evaluated in the candidate cell's context.
    CustomFormula,
}

impl ValidationType {
    pub(crate) fn from_xml(value: &str) -> Result<Self> {
        match value {
            "none" => Ok(Self::None),
            "whole" => Ok(Self::Whole),
            "decimal" => Ok(Self::Decimal),
            "list" => Ok(Self::List),
            "date" => Ok(Self::Date),
            "textLength" => Ok(Self::TextLength),
            "custom" => Ok(Self::CustomFormula),
            other => Err(Error::Unsupported(format!(
                "unsupported dataValidation type {other:?}"
            ))),
        }
    }

    /// OOXML `type` attribute value.
    pub fn as_xml(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Whole => "whole",
            Self::Decimal => "decimal",
            Self::List => "list",
            Self::Date => "date",
            Self::TextLength => "textLength",
            Self::CustomFormula => "custom",
        }
    }
}

/// Comparison operator for numeric/date/textLength validations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ValidationOperator {
    #[default]
    Between,
    NotBetween,
    Equal,
    NotEqual,
    GreaterThan,
    LessThan,
    GreaterThanOrEqual,
    LessThanOrEqual,
}

impl ValidationOperator {
    pub(crate) fn from_xml(value: &str) -> Result<Self> {
        match value {
            "between" => Ok(Self::Between),
            "notBetween" => Ok(Self::NotBetween),
            "equal" => Ok(Self::Equal),
            "notEqual" => Ok(Self::NotEqual),
            "greaterThan" => Ok(Self::GreaterThan),
            "lessThan" => Ok(Self::LessThan),
            "greaterThanOrEqual" => Ok(Self::GreaterThanOrEqual),
            "lessThanOrEqual" => Ok(Self::LessThanOrEqual),
            other => Err(Error::Unsupported(format!(
                "unsupported dataValidation operator {other:?}"
            ))),
        }
    }

    /// OOXML `operator` attribute value.
    pub fn as_xml(self) -> &'static str {
        match self {
            Self::Between => "between",
            Self::NotBetween => "notBetween",
            Self::Equal => "equal",
            Self::NotEqual => "notEqual",
            Self::GreaterThan => "greaterThan",
            Self::LessThan => "lessThan",
            Self::GreaterThanOrEqual => "greaterThanOrEqual",
            Self::LessThanOrEqual => "lessThanOrEqual",
        }
    }

    fn matches(self, candidate: f64, bound1: f64, bound2: Option<f64>) -> bool {
        match self {
            Self::Between => bound2.is_some_and(|b2| {
                let (lo, hi) = if bound1 <= b2 {
                    (bound1, b2)
                } else {
                    (b2, bound1)
                };
                candidate >= lo && candidate <= hi
            }),
            Self::NotBetween => bound2.is_some_and(|b2| {
                let (lo, hi) = if bound1 <= b2 {
                    (bound1, b2)
                } else {
                    (b2, bound1)
                };
                candidate < lo || candidate > hi
            }),
            Self::Equal => (candidate - bound1).abs() <= 1e-12,
            Self::NotEqual => (candidate - bound1).abs() > 1e-12,
            Self::GreaterThan => candidate > bound1,
            Self::LessThan => candidate < bound1,
            Self::GreaterThanOrEqual => candidate >= bound1,
            Self::LessThanOrEqual => candidate <= bound1,
        }
    }
}

/// Enforcement mode when a cell violates a rule with error alerts enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ValidationErrorStyle {
    /// Rejects the write and keeps the previous cell value intact.
    #[default]
    Stop,
    /// Writes the value and returns a visible warning diagnostic.
    Warning,
    /// Writes the value and returns a visible informational diagnostic.
    Information,
}

impl ValidationErrorStyle {
    pub(crate) fn from_xml(value: &str) -> Result<Self> {
        match value {
            "stop" => Ok(Self::Stop),
            "warning" => Ok(Self::Warning),
            "information" => Ok(Self::Information),
            other => Err(Error::Unsupported(format!(
                "unsupported dataValidation errorStyle {other:?}"
            ))),
        }
    }

    /// OOXML `errorStyle` attribute value.
    pub fn as_xml(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Warning => "warning",
            Self::Information => "information",
        }
    }
}

/// One worksheet data validation rule covering one or more `sqref` ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataValidationRule {
    /// Covered rectangular ranges on the owning worksheet.
    pub sqref: Vec<(CellAddr, CellAddr)>,
    /// Validation rule type.
    pub kind: ValidationType,
    /// Comparison operator (used by `Whole`, `Decimal`, `Date`, `TextLength`).
    pub operator: ValidationOperator,
    /// Enforcement style when `show_error_message` is enabled.
    pub error_style: ValidationErrorStyle,
    /// Whether empty / empty-string inputs pass automatically.
    pub allow_blank: bool,
    /// First bound, list source, or custom formula (without leading `=`).
    pub formula1: Option<String>,
    /// Second bound for `Between` / `NotBetween`.
    pub formula2: Option<String>,
    /// Optional diagnostic title.
    pub error_title: Option<String>,
    /// Optional diagnostic message.
    pub error_message: Option<String>,
    /// Whether error dialog is shown on invalid input (OOXML `showErrorMessage`).
    pub show_error_message: bool,
}

impl DataValidationRule {
    /// True when `addr` lies in any rectangle of `self.sqref`.
    pub fn covers(&self, addr: CellAddr) -> bool {
        self.sqref.iter().any(|(start, end)| {
            addr.row() >= start.row()
                && addr.row() <= end.row()
                && addr.column() >= start.column()
                && addr.column() <= end.column()
        })
    }

    /// Validate internal invariants before inserting or saving.
    pub fn validate(&self) -> Result<()> {
        if self.sqref.is_empty() {
            return Err(Error::Invalid(
                "dataValidation must specify at least one sqref range".to_owned(),
            ));
        }
        if self.sqref.len() > MAX_SQREF_RANGES_PER_RULE {
            return Err(Error::LimitExceeded(format!(
                "dataValidation exceeds {MAX_SQREF_RANGES_PER_RULE} sqref ranges"
            )));
        }
        for (start, end) in &self.sqref {
            if start.row() > end.row() || start.column() > end.column() {
                return Err(Error::Invalid(format!(
                    "dataValidation sqref {} is reversed",
                    format_range(*start, *end)
                )));
            }
        }
        // The worksheet retains dialog attributes even when alerts are hidden.
        for (field, text) in [
            ("formula1", &self.formula1),
            ("formula2", &self.formula2),
            ("errorTitle", &self.error_title),
            ("error", &self.error_message),
        ] {
            if text.as_deref().is_some_and(|s| !is_xml_safe_text(s)) {
                return Err(Error::Unsupported(format!(
                    "dataValidation {field} contains XML-unsafe text"
                )));
            }
        }
        if self.kind != ValidationType::None
            && self
                .formula1
                .as_deref()
                .is_none_or(|text| text.trim().is_empty())
        {
            return Err(Error::Invalid(format!(
                "dataValidation type {:?} requires formula1",
                self.kind
            )));
        }
        if matches!(
            self.kind,
            ValidationType::Whole
                | ValidationType::Decimal
                | ValidationType::Date
                | ValidationType::TextLength
        ) && matches!(
            self.operator,
            ValidationOperator::Between | ValidationOperator::NotBetween
        ) && self
            .formula2
            .as_deref()
            .is_none_or(|text| text.trim().is_empty())
        {
            return Err(Error::Invalid(
                "between/notBetween dataValidation requires formula2".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Structured diagnostic returned when an input violates a validation rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationDiagnostic {
    /// Zero-based worksheet index.
    pub sheet_index: usize,
    /// Target cell address.
    pub address: CellAddr,
    /// Rule enforcement severity.
    pub error_style: ValidationErrorStyle,
    /// Rule type that failed.
    pub rule_kind: ValidationType,
    /// Optional rule title.
    pub title: Option<String>,
    /// Human-readable reason the input failed validation.
    pub message: String,
    /// True when the write was blocked (`ValidationErrorStyle::Stop`).
    pub blocked: bool,
}

/// Outcome of validating a candidate cell write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationResult {
    /// All applicable rules with error alerts enabled passed.
    Valid,
    /// A `Warning` rule failed; write is permitted with this diagnostic.
    Warning(ValidationDiagnostic),
    /// An `Information` rule failed; write is permitted with this diagnostic.
    Information(ValidationDiagnostic),
    /// A `Stop` rule failed; write is blocked and cell state is unchanged.
    Rejected(ValidationDiagnostic),
}

impl ValidationResult {
    /// True when the write is permitted (`Valid`, `Warning`, or `Information`).
    pub fn is_allowed(&self) -> bool {
        !matches!(self, Self::Rejected(_))
    }

    /// Diagnostic payload when a rule failed.
    pub fn diagnostic(&self) -> Option<&ValidationDiagnostic> {
        match self {
            Self::Valid => None,
            Self::Warning(diag) | Self::Information(diag) | Self::Rejected(diag) => Some(diag),
        }
    }
}

fn parse_iso_date_serial(text: &str, date1904: bool) -> Option<f64> {
    let trimmed = text.trim().trim_matches('"');
    let mut parts = trimmed.split('-');
    let year = parts.next()?.parse::<i32>().ok()?;
    let month = parts.next()?.parse::<u32>().ok()?;
    let day = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    ExcelDate::from_ymd(year, month, day)
        .ok()
        .map(|date| date.in_system(date1904).serial())
}

fn eval_bound_number(
    workbook: &Workbook,
    sheet_index: usize,
    addr: CellAddr,
    expr: &str,
    is_date: bool,
) -> Option<f64> {
    let trimmed = expr.trim().trim_start_matches('=');
    if is_date {
        if let Some(serial) = parse_iso_date_serial(trimmed, workbook.date1904()) {
            return Some(serial);
        }
    }
    if let Ok(number) = trimmed.parse::<f64>() {
        return number.is_finite().then_some(number);
    }
    match eval::evaluate_formula_text(workbook, sheet_index, Some(addr), trimmed) {
        Ok(CellValue::Number(n)) => n.is_finite().then_some(n),
        Ok(CellValue::Date(d)) => Some(d.in_system(workbook.date1904()).serial()),
        _ => None,
    }
}

fn value_as_list_text(value: &CellValue) -> String {
    match value {
        CellValue::Empty => String::new(),
        CellValue::Text(s) => s.clone(),
        CellValue::Number(n) => n.to_string(),
        CellValue::Date(d) => match d.to_ymd() {
            Some((y, m, day)) => format!("{y:04}-{m:02}-{day:02}"),
            None => d.serial().to_string(),
        },
        CellValue::Boolean(b) => if *b { "TRUE" } else { "FALSE" }.to_owned(),
        CellValue::Error(e) => e.clone(),
    }
}

fn resolve_list_items(
    workbook: &Workbook,
    sheet_index: usize,
    addr: CellAddr,
    formula1: &str,
) -> Result<Vec<String>> {
    let trimmed = formula1.trim();
    // Inline literal list: `"Open,Closed,Pending"`
    if is_inline_list_literal(trimmed) {
        let inner = &trimmed[1..trimmed.len() - 1];
        return Ok(inner
            .split(',')
            // Embedded double quotes are doubled in a formula string literal.
            .map(|item| item.trim().replace("\"\"", "\""))
            .collect());
    }
    // Cell range / defined name / structured reference.
    let expr = trimmed.strip_prefix('=').unwrap_or(trimmed);
    eval::evaluate_list_source(workbook, sheet_index, Some(addr), expr)
}

fn check_single_rule(
    workbook: &Workbook,
    sheet_index: usize,
    addr: CellAddr,
    value: &CellValue,
    rule: &DataValidationRule,
) -> Result<bool> {
    if rule.allow_blank && (value.is_empty() || matches!(value, CellValue::Text(s) if s.is_empty()))
    {
        return Ok(true);
    }
    match rule.kind {
        ValidationType::None => Ok(true),
        ValidationType::Whole | ValidationType::Decimal => {
            let number = match value {
                CellValue::Number(n) if n.is_finite() => *n,
                CellValue::Date(d) => d.serial(),
                _ => return Ok(false),
            };
            if rule.kind == ValidationType::Whole && number.fract() != 0.0 {
                return Ok(false);
            }
            let Some(f1) = rule.formula1.as_deref() else {
                return Ok(false);
            };
            let f1_shifted = shift_for_rule_anchor(f1, &rule.sqref, addr);
            let Some(b1) = eval_bound_number(workbook, sheet_index, addr, &f1_shifted, false)
            else {
                return Ok(false);
            };
            let b2 = rule.formula2.as_deref().and_then(|f| {
                let shifted = shift_for_rule_anchor(f, &rule.sqref, addr);
                eval_bound_number(workbook, sheet_index, addr, &shifted, false)
            });
            Ok(rule.operator.matches(number, b1, b2))
        }
        ValidationType::Date => {
            let serial = match value {
                CellValue::Date(d) => d.serial(),
                CellValue::Number(n) if n.is_finite() => *n,
                CellValue::Text(s) => match parse_iso_date_serial(s, workbook.date1904()) {
                    Some(v) => v,
                    None => return Ok(false),
                },
                _ => return Ok(false),
            };
            let Some(f1) = rule.formula1.as_deref() else {
                return Ok(false);
            };
            let f1_shifted = shift_for_rule_anchor(f1, &rule.sqref, addr);
            let Some(b1) = eval_bound_number(workbook, sheet_index, addr, &f1_shifted, true) else {
                return Ok(false);
            };
            let b2 = rule.formula2.as_deref().and_then(|f| {
                let shifted = shift_for_rule_anchor(f, &rule.sqref, addr);
                eval_bound_number(workbook, sheet_index, addr, &shifted, true)
            });
            Ok(rule.operator.matches(serial, b1, b2))
        }
        ValidationType::TextLength => {
            let length = value_as_list_text(value).encode_utf16().count() as f64;
            let Some(f1) = rule.formula1.as_deref() else {
                return Ok(false);
            };
            let f1_shifted = shift_for_rule_anchor(f1, &rule.sqref, addr);
            let Some(b1) = eval_bound_number(workbook, sheet_index, addr, &f1_shifted, false)
            else {
                return Ok(false);
            };
            let b2 = rule.formula2.as_deref().and_then(|f| {
                let shifted = shift_for_rule_anchor(f, &rule.sqref, addr);
                eval_bound_number(workbook, sheet_index, addr, &shifted, false)
            });
            Ok(rule.operator.matches(length, b1, b2))
        }
        ValidationType::List => {
            let Some(f1) = rule.formula1.as_deref() else {
                return Ok(false);
            };
            let trimmed = f1.trim();
            let inline = is_inline_list_literal(trimmed);
            let list_source = if inline {
                trimmed.to_owned()
            } else {
                shift_for_rule_anchor(trimmed, &rule.sqref, addr)
            };
            let allowed = resolve_list_items(workbook, sheet_index, addr, &list_source)?;
            // Evaluated sources expose dates as numbers. Use the evaluator's
            // own serial formatting, including the fractional time of day.
            let candidate = match value {
                CellValue::Date(date) if !inline => eval::Value::Number(date.serial())
                    .coerce_text()
                    .map_err(Error::Invalid)?,
                _ => value_as_list_text(value).to_lowercase(),
            };
            Ok(allowed.iter().any(|item| item.to_lowercase() == candidate))
        }
        ValidationType::CustomFormula => {
            let Some(f1) = rule.formula1.as_deref() else {
                return Ok(false);
            };
            let raw = f1.trim().trim_start_matches('=');
            let shifted = match rule.sqref.first() {
                Some(&(anchor, _)) => shift_rule_formula_for_cell(raw, anchor, addr),
                None => raw.to_owned(),
            };
            let mut probe = workbook.clone_without_undo();
            probe.set_cell_value_unchecked(sheet_index, addr, value.clone())?;
            let result = eval::evaluate_formula_text(&probe, sheet_index, Some(addr), &shifted)?;
            Ok(match result {
                CellValue::Boolean(b) => b,
                CellValue::Number(n) => n != 0.0,
                CellValue::Date(d) => d.serial() != 0.0,
                _ => false,
            })
        }
    }
}

/// Evaluate rules covering `addr` with error alerts enabled.
/// Returns the highest-severity failing diagnostic (`Stop` > `Warning` > `Information`).
pub(crate) fn validate_cell_input(
    workbook: &Workbook,
    sheet_index: usize,
    addr: CellAddr,
    value: &CellValue,
) -> Result<ValidationResult> {
    let Some(rules) = workbook.data_validations.get(sheet_index) else {
        return Ok(ValidationResult::Valid);
    };
    // Compare the same serial that stage_cell_value will store. Raw serials
    // bind to this epoch, while calendar dates convert to it.
    let bound;
    let value = if let CellValue::Date(date) = value {
        bound = CellValue::Date(date.in_system(workbook.date1904()));
        &bound
    } else {
        value
    };
    let mut first_warning: Option<ValidationDiagnostic> = None;
    let mut first_info: Option<ValidationDiagnostic> = None;
    for rule in rules {
        if !rule.show_error_message || !rule.covers(addr) {
            continue;
        }
        if !check_single_rule(workbook, sheet_index, addr, value, rule)? {
            let default_message = match rule.kind {
                ValidationType::Whole => "value must be a valid whole number",
                ValidationType::Decimal => "value must be a valid decimal number",
                ValidationType::List => "value is not in the allowed list",
                ValidationType::Date => "value must be a valid date in range",
                ValidationType::TextLength => "text length is outside the allowed range",
                ValidationType::CustomFormula => "value failed custom validation formula",
                ValidationType::None => "validation failed",
            };
            let diag = ValidationDiagnostic {
                sheet_index,
                address: addr,
                error_style: rule.error_style,
                rule_kind: rule.kind,
                title: rule.error_title.clone(),
                message: rule
                    .error_message
                    .clone()
                    .unwrap_or_else(|| default_message.to_owned()),
                blocked: rule.error_style == ValidationErrorStyle::Stop,
            };
            match rule.error_style {
                ValidationErrorStyle::Stop => return Ok(ValidationResult::Rejected(diag)),
                ValidationErrorStyle::Warning => {
                    if first_warning.is_none() {
                        first_warning = Some(diag);
                    }
                }
                ValidationErrorStyle::Information => {
                    if first_info.is_none() {
                        first_info = Some(diag);
                    }
                }
            }
        }
    }
    if let Some(warning) = first_warning {
        Ok(ValidationResult::Warning(warning))
    } else if let Some(info) = first_info {
        Ok(ValidationResult::Information(info))
    } else {
        Ok(ValidationResult::Valid)
    }
}

/// Parse a space-separated OOXML `sqref` attribute into bounded rectangles.
pub(crate) fn parse_sqref(text: &str, context: &str) -> Result<Vec<(CellAddr, CellAddr)>> {
    let mut ranges = Vec::new();
    for token in text.split_whitespace() {
        if ranges.len() >= MAX_SQREF_RANGES_PER_RULE {
            return Err(Error::LimitExceeded(format!(
                "{context}: sqref exceeds {MAX_SQREF_RANGES_PER_RULE} ranges"
            )));
        }
        ranges.push(parse_a1_range(token, context)?);
    }
    if ranges.is_empty() {
        return Err(Error::Invalid(format!("{context}: empty sqref")));
    }
    Ok(ranges)
}

/// Format rectangles back into an OOXML `sqref` attribute value.
pub(crate) fn format_sqref(ranges: &[(CellAddr, CellAddr)]) -> String {
    ranges
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_a1()
            } else {
                format_range(*start, *end)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parse a worksheet `<dataValidations>` element strictly.
pub(crate) fn parse_data_validations(
    container: Node<'_, '_>,
    part: &str,
) -> Result<Vec<DataValidationRule>> {
    let mut rules = Vec::new();
    let mut total_sqref = 0usize;
    for child in container.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(MAIN_NS)
            || child.tag_name().name() != "dataValidation"
        {
            return Err(Error::Unsupported(format!(
                "{part}: unsupported dataValidations child <{}>",
                child.tag_name().name()
            )));
        }
        if rules.len() >= MAX_VALIDATIONS_PER_SHEET {
            return Err(Error::LimitExceeded(format!(
                "{part}: exceeds {MAX_VALIDATIONS_PER_SHEET} data validation rules"
            )));
        }
        let kind = match attr_value(child, "type") {
            Some(v) => ValidationType::from_xml(v)?,
            None => ValidationType::None,
        };
        let operator = match attr_value(child, "operator") {
            Some(v) => ValidationOperator::from_xml(v)?,
            None => ValidationOperator::Between,
        };
        let error_style = match attr_value(child, "errorStyle") {
            Some(v) => ValidationErrorStyle::from_xml(v)?,
            None => ValidationErrorStyle::Stop,
        };
        // Per ECMA-376 §18.3.1.32, omitted allowBlank defaults to false.
        let allow_blank = match attr_value(child, "allowBlank") {
            Some(v) => parse_xml_bool(v, part, "allowBlank")?,
            None => false,
        };
        let show_error_message = match attr_value(child, "showErrorMessage") {
            Some(v) => parse_xml_bool(v, part, "showErrorMessage")?,
            None => false,
        };
        let sqref_text = attr_value(child, "sqref").ok_or_else(|| {
            Error::Invalid(format!("{part}: dataValidation missing sqref attribute"))
        })?;
        let sqref = parse_sqref(sqref_text, part)?;
        total_sqref = total_sqref.saturating_add(sqref.len());
        if total_sqref > MAX_SQREF_RANGES_PER_SHEET {
            return Err(Error::LimitExceeded(format!(
                "{part}: dataValidations exceed {MAX_SQREF_RANGES_PER_SHEET} total sqref ranges"
            )));
        }
        let error_title = attr_value(child, "errorTitle").map(str::to_owned);
        let error_message = attr_value(child, "error").map(str::to_owned);
        let mut formula1 = None;
        let mut formula2 = None;
        for fnode in child.children().filter(Node::is_element) {
            match fnode.tag_name().name() {
                "formula1" => formula1 = Some(leaf_text(fnode, part)?),
                "formula2" => formula2 = Some(leaf_text(fnode, part)?),
                other => {
                    return Err(Error::Unsupported(format!(
                        "{part}: unsupported dataValidation child <{other}>"
                    )));
                }
            }
        }
        let rule = DataValidationRule {
            sqref,
            kind,
            operator,
            error_style,
            allow_blank,
            formula1,
            formula2,
            error_title,
            error_message,
            show_error_message,
        };
        rule.validate()?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Serialize a worksheet's data validation rules into `<dataValidations>`.
pub(crate) fn serialize_data_validations(rules: &[DataValidationRule]) -> Option<String> {
    if rules.is_empty() {
        return None;
    }
    let mut out = format!("<dataValidations count=\"{}\">", rules.len());
    for rule in rules {
        out.push_str(&format!(
            "<dataValidation type=\"{}\" errorStyle=\"{}\" operator=\"{}\" allowBlank=\"{}\" showErrorMessage=\"{}\" sqref=\"{}\"",
            rule.kind.as_xml(),
            rule.error_style.as_xml(),
            rule.operator.as_xml(),
            if rule.allow_blank { "1" } else { "0" },
            if rule.show_error_message { "1" } else { "0" },
            escape_attr(&format_sqref(&rule.sqref))
        ));
        if let Some(title) = &rule.error_title {
            out.push_str(&format!(" errorTitle=\"{}\"", escape_attr(title)));
        }
        if let Some(message) = &rule.error_message {
            out.push_str(&format!(" error=\"{}\"", escape_attr(message)));
        }
        if rule.formula1.is_none() && rule.formula2.is_none() {
            out.push_str("/>");
        } else {
            out.push('>');
            if let Some(f1) = &rule.formula1 {
                out.push_str("<formula1>");
                out.push_str(&escape_text(f1));
                out.push_str("</formula1>");
            }
            if let Some(f2) = &rule.formula2 {
                out.push_str("<formula2>");
                out.push_str(&escape_text(f2));
                out.push_str("</formula2>");
            }
            out.push_str("</dataValidation>");
        }
    }
    out.push_str("</dataValidations>");
    Some(out)
}

/// Copy relative operands to the first surviving target in the original
/// coordinates. The normal grid translation then moves that target and its
/// references together. A deletion may remove whole leading rectangles.
pub(crate) fn rebase_rule_for_deletion<'a>(
    ranges: &[(CellAddr, CellAddr)],
    edit: GridEdit,
    formulas: impl IntoIterator<Item = &'a mut String>,
) -> Result<()> {
    let Some(&(anchor, _)) = ranges.first() else {
        return Ok(());
    };
    let deleted = edit.at()..=edit.end();
    let first_survivor = |start, end| {
        if !deleted.contains(&start) {
            return Some(start);
        }
        (end > edit.end()).then_some(edit.end() + 1)
    };
    let target = match edit {
        GridEdit::DeleteRows { .. } if deleted.contains(&anchor.row()) => {
            ranges.iter().find_map(|&(start, end)| {
                Some((first_survivor(start.row(), end.row())?, start.column()))
            })
        }
        GridEdit::DeleteColumns { .. } if deleted.contains(&anchor.column()) => {
            ranges.iter().find_map(|&(start, end)| {
                Some((start.row(), first_survivor(start.column(), end.column())?))
            })
        }
        _ => return Ok(()),
    };
    let Some((row, col)) = target else {
        return Ok(());
    };
    let rows = i64::from(row) - i64::from(anchor.row());
    let cols = i64::from(col) - i64::from(anchor.column());
    for formula in formulas {
        if !is_inline_list_literal(formula) {
            *formula = shift_formula_references(formula, rows, cols)?;
        }
    }
    Ok(())
}

/// Translate `sqref` rectangles for a structural grid edit.
pub(crate) fn apply_grid_edit_to_sqref(
    ranges: &[(CellAddr, CellAddr)],
    edit: GridEdit,
) -> Result<Vec<(CellAddr, CellAddr)>> {
    let mut out = Vec::with_capacity(ranges.len());
    for &(start, end) in ranges {
        match edit {
            GridEdit::InsertRows { at, count } => {
                let (ns, ne) = shift_range_for_insert(
                    start.row(),
                    end.row(),
                    at,
                    count,
                    CellAddr::MAX_ROW,
                    "rows",
                )?;
                out.push((
                    CellAddr::new(ns, start.column())?,
                    CellAddr::new(ne, end.column())?,
                ));
            }
            GridEdit::DeleteRows { at, count } => {
                if let Some((ns, ne)) = shift_range_for_delete(start.row(), end.row(), at, count) {
                    out.push((
                        CellAddr::new(ns, start.column())?,
                        CellAddr::new(ne, end.column())?,
                    ));
                }
            }
            GridEdit::InsertColumns { at, count } => {
                let (ns, ne) = shift_range_for_insert(
                    start.column(),
                    end.column(),
                    at,
                    count,
                    CellAddr::MAX_COLUMN,
                    "columns",
                )?;
                out.push((
                    CellAddr::new(start.row(), ns)?,
                    CellAddr::new(end.row(), ne)?,
                ));
            }
            GridEdit::DeleteColumns { at, count } => {
                if let Some((ns, ne)) =
                    shift_range_for_delete(start.column(), end.column(), at, count)
                {
                    out.push((
                        CellAddr::new(start.row(), ns)?,
                        CellAddr::new(end.row(), ne)?,
                    ));
                }
            }
        }
    }
    Ok(out)
}

/// Update validation rules on `formula_sheet` for a structural grid edit on
/// `edited_sheet`. Only the edited sheet translates `sqref`, while every sheet
/// translates rule formulas targeting `edited_sheet`.
pub(crate) fn apply_grid_edit_to_validations(
    rules: &mut Vec<DataValidationRule>,
    formula_sheet: &str,
    edited_sheet: &str,
    is_edited_sheet: bool,
    edit: GridEdit,
) -> Result<()> {
    let mut keep = Vec::with_capacity(rules.len());
    for mut rule in std::mem::take(rules) {
        if is_edited_sheet {
            rebase_rule_for_deletion(
                &rule.sqref,
                edit,
                rule.formula1.iter_mut().chain(&mut rule.formula2),
            )?;
            rule.sqref = apply_grid_edit_to_sqref(&rule.sqref, edit)?;
        }
        if !rule.sqref.is_empty() {
            for formula in rule.formula1.iter_mut().chain(&mut rule.formula2) {
                *formula = translate_rule_formula_for_grid_edit(
                    formula,
                    formula_sheet,
                    edited_sheet,
                    edit,
                )?;
            }
            keep.push(rule);
        }
    }
    *rules = keep;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::parse_xml;

    fn a1(text: &str) -> CellAddr {
        CellAddr::from_a1(text).expect("addr")
    }

    fn stop_rule(kind: ValidationType, formula: &str) -> DataValidationRule {
        DataValidationRule {
            sqref: vec![(a1("B1"), a1("B1"))],
            kind,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some(formula.into()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        }
    }

    #[test]
    fn date_validation_uses_the_stored_epoch_for_bounds_and_candidates() -> Result<()> {
        let mut book = Workbook::new();
        book.set_date_1904(true)?;
        let addr = a1("B1");
        book.add_data_validation(0, stop_rule(ValidationType::Date, "\"1904-01-01\""))?;
        for value in [
            CellValue::Number(0.0),
            CellValue::Date(ExcelDate::from_serial(0.0)?),
            CellValue::Date(ExcelDate::from_workbook_serial(0.0, true)?),
        ] {
            assert_eq!(
                book.validate_cell_input(0, addr, &value)?,
                ValidationResult::Valid
            );
        }
        assert!(matches!(
            book.validate_cell_input(0, addr, &CellValue::Number(1462.0))?,
            ValidationResult::Rejected(_)
        ));
        book.clear_data_validations(0)?;
        book.add_data_validation(0, stop_rule(ValidationType::Date, "0"))?;
        let text = CellValue::Text("1904-01-01".into());
        assert!(book.validate_cell_input(0, addr, &text)?.is_allowed());
        let calendar = CellValue::Date(ExcelDate::from_ymd(1904, 1, 1)?);
        assert_eq!(
            book.set_cell_value_validated(0, addr, calendar)?,
            ValidationResult::Valid
        );
        assert_eq!(
            book.effective_value(0, addr),
            Some(&CellValue::Date(ExcelDate::from_workbook_serial(
                0.0, true
            )?))
        );
        Ok(())
    }

    #[test]
    fn inserted_list_cells_match_quoted_labels_and_conditional_styles() -> Result<()> {
        use crate::{CfRuleKind, CfStyle, ConditionalFormatRule};

        let mut book = Workbook::new();
        let choices = r#""12"" panel,B3""#;
        let mut list = stop_rule(ValidationType::List, choices);
        list.sqref = vec![(a1("B2"), a1("B3"))];
        book.add_conditional_format(
            0,
            ConditionalFormatRule::new(
                list.sqref.clone(),
                1,
                false,
                CfRuleKind::Expression {
                    formula: r#"B2="12"" panel""#.into(),
                },
                CfStyle {
                    bold: Some(true),
                    ..CfStyle::default()
                },
            ),
        )?;
        book.add_data_validation(0, list)?;
        book.insert_rows(0, 3, 1)?;
        book.insert_columns(0, 2, 1)?;

        let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
        let target = a1("C3");
        let label = CellValue::Text(r#"12" panel"#.into());
        assert_eq!(
            book.set_cell_value_validated(0, target, label.clone())?,
            ValidationResult::Valid
        );
        for invalid in [CellValue::Empty, CellValue::Text(r#"12"" panel"#.into())] {
            assert!(matches!(
                book.set_cell_value_validated(0, target, invalid)?,
                ValidationResult::Rejected(diag) if diag.blocked && diag.address == target
            ));
        }
        // The second choice looks like a reference but remains literal.
        assert_eq!(
            book.set_cell_value_validated(0, a1("C4"), CellValue::Text("B3".into()))?,
            ValidationResult::Valid
        );

        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        let range = [(a1("C2"), a1("C4"))];
        let list = &reopened.data_validations(0)[0];
        assert_eq!(list.sqref, range);
        assert_eq!(list.formula1.as_deref(), Some(choices));
        assert_eq!(reopened.conditional_formats(0)[0].sqref, range);
        assert_eq!(reopened.effective_value(0, target), Some(&label));
        for (cell, bold) in [("C3", Some(true)), ("C4", None)] {
            let format = reopened.evaluate_conditional_formatting(0, a1(cell))?;
            assert_eq!(format.resolved_style.bold, bold, "{cell}");
        }
        Ok(())
    }

    #[test]
    fn inserted_list_cells_exclude_labels_from_inactive_formula_branches() -> Result<()> {
        let mut book = Workbook::new();
        book.set_cell_value(0, a1("A1"), CellValue::Boolean(false))?;
        let source = r#""Small,"&IF($A$1,"Medium,12"" panel,Large","Medium")&",XL""#;
        let mut list = stop_rule(ValidationType::List, source);
        list.sqref = vec![(a1("B2"), a1("B3"))];
        book.add_data_validation(0, list)?;
        book.insert_rows(0, 3, 1)?;

        let target = a1("B3");
        let previous = CellValue::Text("Small,Medium,XL".into());
        book.set_cell_value(0, target, previous.clone())?;
        for label in [r#"12" panel"#, r#"12"" panel"#] {
            let input = CellValue::Text(label.into());
            assert!(matches!(
                book.set_cell_value_validated(0, target, input)?,
                ValidationResult::Rejected(diag) if diag.blocked && diag.address == target
            ));
            assert_eq!(book.effective_value(0, target), Some(&previous));
        }

        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(reopened.effective_value(0, target), Some(&previous));
        let inactive = CellValue::Text(r#"12" panel"#.into());
        assert!(matches!(
            reopened.validate_cell_input(0, target, &inactive)?,
            ValidationResult::Rejected(_)
        ));
        // The formula produces one text value, including its commas.
        assert_eq!(
            reopened.validate_cell_input(0, target, &previous)?,
            ValidationResult::Valid
        );
        Ok(())
    }

    #[test]
    fn range_lists_match_date_serials_with_time_in_both_epochs() -> Result<()> {
        for date1904 in [false, true] {
            let mut book = Workbook::new();
            book.set_date_1904(date1904)?;
            let date = ExcelDate::from_ymd_hms(2024, 6, 15, 12, 34, 56)?;
            book.set_cell_value(0, a1("A1"), CellValue::Date(date))?;
            book.add_data_validation(0, stop_rule(ValidationType::List, "$A$1:$A$2"))?;
            for candidate in [date, date.in_system(date1904)] {
                assert_eq!(
                    book.validate_cell_input(0, a1("B1"), &CellValue::Date(candidate))?,
                    ValidationResult::Valid
                );
            }
            let midnight = CellValue::Date(ExcelDate::from_ymd(2024, 6, 15)?);
            assert!(matches!(
                book.validate_cell_input(0, a1("B1"), &midnight)?,
                ValidationResult::Rejected(_)
            ));
            book.clear_data_validations(0)?;
            book.add_data_validation(0, stop_rule(ValidationType::List, "\"2024-06-15\""))?;
            assert!(book
                .validate_cell_input(0, a1("B1"), &midnight)?
                .is_allowed());
        }
        Ok(())
    }

    #[test]
    fn dialog_attributes_must_be_xml_safe_even_with_alerts_disabled() -> Result<()> {
        for enabled in [false, true] {
            let mut book = Workbook::new();
            let mut rule = stop_rule(ValidationType::Whole, "1");
            rule.show_error_message = enabled;
            rule.error_title = Some("Été <\"1\"> & 2".into());
            rule.error_message = Some("First\trow\r\nSecond & last".into());
            book.add_data_validation(0, rule.clone())?;
            let before = book.to_bytes()?;
            for control in ['\0', '\u{b}', '\u{1f}', '\u{fffe}', '\u{ffff}'] {
                for title in [false, true] {
                    let mut invalid = rule.clone();
                    let field = if title {
                        &mut invalid.error_title
                    } else {
                        &mut invalid.error_message
                    };
                    *field = Some(format!("before{control}after"));
                    assert!(matches!(invalid.validate(), Err(Error::Unsupported(_))));
                    assert!(matches!(
                        book.add_data_validation(0, invalid),
                        Err(Error::Unsupported(_))
                    ));
                }
            }
            assert_eq!(book.to_bytes()?, before);
            let reopened = Workbook::from_bytes(&before)?;
            assert_eq!(reopened.data_validations(0), &[rule]);
        }
        Ok(())
    }

    #[test]
    fn rule_translation_preserves_literals_and_refuses_unrepresentable_rewrites() -> Result<()> {
        let translate = |formula: &str| {
            translate_rule_formula_for_grid_edit(
                formula,
                "Data",
                "Data",
                GridEdit::InsertRows { at: 1, count: 1 },
            )
        };
        let literal = "\"A9,\"\"B2\"\"\"";
        assert_eq!(translate(literal)?, literal);
        assert_eq!(translate(r#""A9"&A9&"B2""#)?, r#""A9"&A10&"B2""#);
        assert!(matches!(
            translate("SUM(A1:B2#)"),
            Err(Error::Unsupported(_))
        ));
        let fits = format!("=A9+\"{}\"", "x".repeat(MAX_FORMULA_CHARS - 5));
        assert!(matches!(translate(&fits), Err(Error::Conflict(_))));
        Ok(())
    }

    #[test]
    fn validation_bound_overflow_rolls_back_every_staged_change() -> Result<()> {
        for (sheet, low, high) in [
            (0, "=$XFD$1", "2"),
            (1, "='O''Brien'!A1", "'o''brien'!A1048576"),
        ] {
            let mut book = Workbook::with_sheet_name("O'Brien")?;
            book.add_sheet("Rules")?;
            book.set_cell_value(0, a1("A1"), CellValue::Number(5.0))?;
            book.add_data_validation(0, stop_rule(ValidationType::Whole, "A1"))?;
            let mut rule = stop_rule(ValidationType::Whole, low);
            rule.sqref = vec![(a1("B2"), a1("B2"))];
            rule.operator = ValidationOperator::Between;
            rule.formula2 = Some(high.into());
            book.add_data_validation(sheet, rule)?;
            let mut list = stop_rule(ValidationType::List, "\"XFD1,A1048576\"");
            list.sqref = vec![(a1("B3"), a1("B3"))];
            book.add_data_validation(sheet, list)?;
            book.save_undo_point("before edit");
            let before = book.to_bytes()?;
            for _ in 0..2 {
                let result = if sheet == 0 {
                    book.insert_columns(0, 1, 1)
                } else {
                    book.insert_rows(0, 1, 1)
                };
                assert!(matches!(result, Err(Error::Conflict(_))));
                assert_eq!(book.to_bytes()?, before);
                assert_eq!(book.undo_depth(), 1);
            }
            book.delete_rows(0, 1, 1)?;
            let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
            let surviving = &reopened.data_validations(sheet)[0];
            assert_eq!(surviving.formula1.as_deref(), Some("=#REF!"));
            assert_eq!(
                reopened.data_validations(sheet)[1].formula1.as_deref(),
                Some("\"XFD1,A1048576\"")
            );
            if sheet == 1 {
                assert_eq!(surviving.formula2.as_deref(), Some("'o''brien'!A1048575"));
            }
        }
        Ok(())
    }

    #[test]
    fn disabled_stop_alert_allows_input_and_preserves_the_rule() -> Result<()> {
        let xml = format!(
            r#"<dataValidations xmlns="{MAIN_NS}">
                <dataValidation type="whole" sqref="A1" showErrorMessage="0">
                    <formula1>1</formula1><formula2>10</formula2>
                </dataValidation>
            </dataValidations>"#
        );
        let doc = parse_xml(&xml, "test")?;
        let rules = parse_data_validations(doc.root_element(), "test")?;
        let mut book = Workbook::new();
        book.add_data_validation(0, rules[0].clone())?;
        let addr = a1("A1");
        let value = CellValue::Number(11.0);
        assert_eq!(
            book.set_cell_value_validated(0, addr, value.clone())?,
            ValidationResult::Valid
        );
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(reopened.data_validations(0), rules.as_slice());
        assert_eq!(reopened.effective_value(0, addr), Some(&value));

        // A disabled rule must not mask an overlapping enabled rule.
        let mut enabled = rules[0].clone();
        enabled.show_error_message = true;
        reopened.add_data_validation(0, enabled)?;
        assert!(matches!(
            reopened.set_cell_value_validated(0, addr, CellValue::Number(12.0))?,
            ValidationResult::Rejected(diag) if diag.blocked
        ));
        assert_eq!(reopened.effective_value(0, addr), Some(&value));
        Ok(())
    }

    #[test]
    fn disabled_advisory_alerts_produce_no_diagnostic() -> Result<()> {
        let xml = format!(
            r#"<dataValidations xmlns="{MAIN_NS}">
                <dataValidation type="list" sqref="A1" errorStyle="warning" showErrorMessage="false">
                    <formula1>"Yes,No"</formula1>
                </dataValidation>
                <dataValidation type="list" sqref="A1" errorStyle="information">
                    <formula1>"Yes,No"</formula1>
                </dataValidation>
            </dataValidations>"#
        );
        let doc = parse_xml(&xml, "test")?;
        let mut book = Workbook::new();
        for rule in parse_data_validations(doc.root_element(), "test")? {
            book.add_data_validation(0, rule)?;
        }
        assert_eq!(
            book.validate_cell_input(0, a1("A1"), &CellValue::Text("Maybe".into()))?,
            ValidationResult::Valid
        );
        Ok(())
    }

    #[test]
    fn data_validation_xml_round_trip_and_grid_edit() {
        let rule = DataValidationRule {
            sqref: vec![(a1("B2"), a1("B5"))],
            kind: ValidationType::Whole,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("1".to_owned()),
            formula2: Some("100".to_owned()),
            error_title: Some("Range".to_owned()),
            error_message: Some("Must be 1..100".to_owned()),
            show_error_message: true,
        };
        let xml = serialize_data_validations(std::slice::from_ref(&rule)).expect("xml");
        let wrapped = format!("<root xmlns=\"{MAIN_NS}\">{xml}</root>");
        let doc = parse_xml(&wrapped, "test").expect("parse");
        let dv_node = doc
            .root_element()
            .first_element_child()
            .expect("dataValidations");
        let parsed = parse_data_validations(dv_node, "test").expect("rules");
        assert_eq!(parsed, vec![rule]);

        let mut rules = parsed;
        apply_grid_edit_to_validations(
            &mut rules,
            "S1",
            "S1",
            true,
            GridEdit::InsertRows { at: 3, count: 2 },
        )
        .expect("insert");
        assert_eq!(rules[0].sqref, vec![(a1("B2"), a1("B7"))]);
        apply_grid_edit_to_validations(
            &mut rules,
            "S1",
            "S1",
            true,
            GridEdit::DeleteRows { at: 2, count: 6 },
        )
        .expect("delete all");
        assert!(rules.is_empty());
    }

    #[test]
    fn validation_operators_and_iso_dates() {
        assert!(ValidationOperator::Between.matches(5.0, 1.0, Some(10.0)));
        assert!(!ValidationOperator::Between.matches(11.0, 1.0, Some(10.0)));
        assert!(ValidationOperator::NotBetween.matches(11.0, 1.0, Some(10.0)));
        assert!(ValidationOperator::Equal.matches(3.0, 3.0, None));
        assert!(ValidationOperator::NotEqual.matches(4.0, 3.0, None));
        assert!(ValidationOperator::GreaterThan.matches(5.0, 3.0, None));
        assert!(ValidationOperator::LessThan.matches(2.0, 3.0, None));
        assert!(ValidationOperator::GreaterThanOrEqual.matches(3.0, 3.0, None));
        assert!(ValidationOperator::LessThanOrEqual.matches(3.0, 3.0, None));
        assert!(parse_iso_date_serial("2024-06-15", false).is_some());
        assert!(parse_iso_date_serial("not-a-date", false).is_none());
    }
}
