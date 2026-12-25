//! Conditional formatting rules with priority ordering and `stopIfTrue` (C05, #1077).
//!
//! Rules evaluate deterministically in ascending `(priority, id)` order against
//! the cell's effective value. Higher-priority rules win per style facet, and a
//! matching rule with `stop_if_true = true` halts evaluation of lower-priority
//! rules while recording `stopped_at_rule` for inspection.

use roxmltree::Node;

use crate::address::CellAddr;
use crate::error::{Error, Result};
use crate::eval;
use crate::format::{CellFormat, Rgb};
use crate::model::Workbook;
use crate::validation::{
    apply_grid_edit_to_sqref, format_sqref, parse_sqref, parse_xml_bool, shift_for_rule_anchor,
    shift_rule_formula_for_cell, translate_rule_formula_for_grid_edit, MAX_SQREF_RANGES_PER_RULE,
    MAX_SQREF_RANGES_PER_SHEET,
};
use crate::value::{is_xml_safe_text, CellValue};
use crate::xml::{attr_value, escape_attr, escape_text, leaf_text, MAIN_NS};

/// Maximum conditional formatting rules per worksheet.
pub(crate) const MAX_CF_RULES_PER_SHEET: usize = 2_048;

/// Comparison operator for `cellIs` conditional formatting rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfOperator {
    GreaterThan,
    GreaterThanOrEqual,
    LessThan,
    LessThanOrEqual,
    Equal,
    NotEqual,
    Between,
    NotBetween,
}

impl CfOperator {
    pub(crate) fn from_xml(value: &str) -> Result<Self> {
        match value {
            "greaterThan" => Ok(Self::GreaterThan),
            "greaterThanOrEqual" => Ok(Self::GreaterThanOrEqual),
            "lessThan" => Ok(Self::LessThan),
            "lessThanOrEqual" => Ok(Self::LessThanOrEqual),
            "equal" => Ok(Self::Equal),
            "notEqual" => Ok(Self::NotEqual),
            "between" => Ok(Self::Between),
            "notBetween" => Ok(Self::NotBetween),
            other => Err(Error::Unsupported(format!(
                "unsupported cfRule operator {other:?}"
            ))),
        }
    }

    /// OOXML `operator` attribute value.
    pub fn as_xml(self) -> &'static str {
        match self {
            Self::GreaterThan => "greaterThan",
            Self::GreaterThanOrEqual => "greaterThanOrEqual",
            Self::LessThan => "lessThan",
            Self::LessThanOrEqual => "lessThanOrEqual",
            Self::Equal => "equal",
            Self::NotEqual => "notEqual",
            Self::Between => "between",
            Self::NotBetween => "notBetween",
        }
    }
}

/// Conditional formatting predicate variants supported by C05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CfRuleKind {
    /// Compare cell value using `operator` against 1 or 2 formulas/literals.
    CellIs {
        operator: CfOperator,
        formulas: Vec<String>,
    },
    /// Truthy custom formula evaluated in the cell's context.
    Expression { formula: String },
    /// Case-insensitive substring match against cell display text.
    ContainsText { text: String },
    /// Case-insensitive negated substring match.
    NotContainsText { text: String },
    /// Case-insensitive prefix match.
    BeginsWith { text: String },
    /// Case-insensitive suffix match.
    EndsWith { text: String },
}

/// Differential style facets applied by a matching conditional format rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CfStyle {
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub font_color: Option<Rgb>,
    pub fill_color: Option<Rgb>,
    pub number_format: Option<String>,
}

impl CfStyle {
    /// Overlay unset facets from a lower-priority rule (existing facets win).
    fn merge_lower_priority(&mut self, lower: &CfStyle) {
        if self.bold.is_none() {
            self.bold = lower.bold;
        }
        if self.italic.is_none() {
            self.italic = lower.italic;
        }
        if self.font_color.is_none() {
            self.font_color = lower.font_color;
        }
        if self.fill_color.is_none() {
            self.fill_color = lower.fill_color;
        }
        if self.number_format.is_none() {
            self.number_format = lower.number_format.clone();
        }
    }
}

/// One worksheet conditional formatting rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionalFormatRule {
    /// Stable tie-breaking identifier (unique within the worksheet).
    pub id: u32,
    /// Covered rectangular ranges on the owning worksheet.
    pub sqref: Vec<(CellAddr, CellAddr)>,
    /// Evaluation priority: lower numeric value runs first (Excel semantics).
    pub priority: u32,
    /// When true and this rule matches, lower-priority rules are skipped.
    pub stop_if_true: bool,
    /// Predicate definition.
    pub kind: CfRuleKind,
    /// Differential style facets applied when matched.
    pub style: CfStyle,
    /// Optional `<dxfs>` index if imported from OOXML.
    pub(crate) dxf_id: Option<u32>,
}

impl ConditionalFormatRule {
    /// Construct a new conditional formatting rule (id is assigned on insert).
    pub fn new(
        sqref: Vec<(CellAddr, CellAddr)>,
        priority: u32,
        stop_if_true: bool,
        kind: CfRuleKind,
        style: CfStyle,
    ) -> Self {
        Self {
            id: 0,
            sqref,
            priority,
            stop_if_true,
            kind,
            style,
            dxf_id: None,
        }
    }

    /// True when `addr` lies in any rectangle of `self.sqref`.
    pub fn covers(&self, addr: CellAddr) -> bool {
        self.sqref.iter().any(|(start, end)| {
            addr.row() >= start.row()
                && addr.row() <= end.row()
                && addr.column() >= start.column()
                && addr.column() <= end.column()
        })
    }

    /// Validate rule invariants.
    pub fn validate(&self) -> Result<()> {
        if self.sqref.is_empty() {
            return Err(Error::Invalid(
                "conditionalFormatting must specify at least one sqref range".to_owned(),
            ));
        }
        if self.sqref.len() > MAX_SQREF_RANGES_PER_RULE {
            return Err(Error::LimitExceeded(format!(
                "conditionalFormatting exceeds {MAX_SQREF_RANGES_PER_RULE} sqref ranges"
            )));
        }
        for (start, end) in &self.sqref {
            if start.row() > end.row() || start.column() > end.column() {
                return Err(Error::Invalid(
                    "conditionalFormatting sqref range is reversed".to_owned(),
                ));
            }
        }
        match &self.kind {
            CfRuleKind::CellIs { operator, formulas } => {
                if formulas.is_empty() {
                    return Err(Error::Invalid(
                        "cellIs conditional formatting requires at least one formula".to_owned(),
                    ));
                }
                let max_formulas =
                    if matches!(operator, CfOperator::Between | CfOperator::NotBetween) {
                        2
                    } else {
                        1
                    };
                if matches!(operator, CfOperator::Between | CfOperator::NotBetween)
                    && formulas.len() < 2
                {
                    return Err(Error::Invalid(
                        "between/notBetween conditional formatting requires two formulas"
                            .to_owned(),
                    ));
                }
                if formulas.len() > max_formulas {
                    return Err(Error::Invalid(format!(
                        "cellIs operator {operator:?} accepts at most {max_formulas} formula(s)"
                    )));
                }
                for f in formulas {
                    if !is_xml_safe_text(f) {
                        return Err(Error::Unsupported(
                            "cfRule formula contains XML-unsafe text".to_owned(),
                        ));
                    }
                }
            }
            CfRuleKind::Expression { formula } => {
                if formula.trim().is_empty() || !is_xml_safe_text(formula) {
                    return Err(Error::Invalid(
                        "expression conditional formatting requires a non-empty XML-safe formula"
                            .to_owned(),
                    ));
                }
            }
            CfRuleKind::ContainsText { text }
            | CfRuleKind::NotContainsText { text }
            | CfRuleKind::BeginsWith { text }
            | CfRuleKind::EndsWith { text } => {
                if !is_xml_safe_text(text) {
                    return Err(Error::Unsupported(
                        "cfRule text contains XML-unsafe characters".to_owned(),
                    ));
                }
            }
        }
        if let Some(code) = &self.style.number_format {
            if !is_xml_safe_text(code) {
                return Err(Error::Unsupported(
                    "conditional format number_format contains XML-unsafe text".to_owned(),
                ));
            }
            if code.len() > crate::styles::MAX_FORMAT_CODE_BYTES {
                return Err(Error::LimitExceeded(format!(
                    "conditional format number_format exceeds {} bytes",
                    crate::styles::MAX_FORMAT_CODE_BYTES
                )));
            }
        }
        Ok(())
    }
}

/// Summary of one matching rule in effective evaluation order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedCfRule {
    pub rule_id: u32,
    pub priority: u32,
    pub stop_if_true: bool,
    pub style: CfStyle,
}

/// Resolved effective formatting diagnostics for a single cell.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EffectiveFormat {
    /// Base static cell format from `xl/styles.xml`, if any.
    pub base_format: Option<CellFormat>,
    /// Effective merged conditional-formatting facets (highest priority wins).
    pub resolved_style: CfStyle,
    /// Matched rules in deterministic execution order.
    pub matched_rules: Vec<AppliedCfRule>,
    /// Rule id that halted further evaluation via `stop_if_true`.
    pub stopped_at_rule: Option<u32>,
}

fn value_as_text(value: &CellValue) -> String {
    match value {
        CellValue::Empty => String::new(),
        CellValue::Text(s) => s.clone(),
        CellValue::Number(n) => n.to_string(),
        CellValue::Date(d) => d.serial().to_string(),
        CellValue::Boolean(b) => if *b { "TRUE" } else { "FALSE" }.to_owned(),
        CellValue::Error(e) => e.clone(),
    }
}

fn eval_cf_number(
    workbook: &Workbook,
    sheet_index: usize,
    addr: CellAddr,
    formula: &str,
) -> Option<f64> {
    let trimmed = formula.trim().trim_start_matches('=');
    if let Ok(n) = trimmed.parse::<f64>() {
        return n.is_finite().then_some(n);
    }
    match eval::evaluate_formula_text(workbook, sheet_index, Some(addr), trimmed) {
        Ok(CellValue::Number(n)) => n.is_finite().then_some(n),
        Ok(CellValue::Date(d)) => Some(d.serial()),
        _ => None,
    }
}

fn cell_matches_rule(
    workbook: &Workbook,
    sheet_index: usize,
    addr: CellAddr,
    value: &CellValue,
    rule: &ConditionalFormatRule,
) -> Result<bool> {
    match &rule.kind {
        CfRuleKind::CellIs { operator, formulas } => {
            let candidate = match value {
                CellValue::Number(n) if n.is_finite() => *n,
                CellValue::Date(d) => d.serial(),
                _ => {
                    // Fallback to case-insensitive text equality for Equal/NotEqual,
                    // evaluating formula operands (shifted to candidate cell) first.
                    let first = match formulas.first() {
                        Some(raw) => {
                            let trimmed = raw.trim();
                            if trimmed.starts_with('=') {
                                let shifted = shift_for_rule_anchor(trimmed, &rule.sqref, addr);
                                match eval::evaluate_formula_text(
                                    workbook,
                                    sheet_index,
                                    Some(addr),
                                    &shifted,
                                )? {
                                    CellValue::Error(_) => return Ok(false),
                                    other => value_as_text(&other).to_lowercase(),
                                }
                            } else {
                                trimmed.trim_matches('"').to_lowercase()
                            }
                        }
                        None => String::new(),
                    };
                    let text = value_as_text(value).to_lowercase();
                    return Ok(match operator {
                        CfOperator::Equal => text == first,
                        CfOperator::NotEqual => text != first,
                        _ => false,
                    });
                }
            };
            let Some(b1) = formulas.first().and_then(|f| {
                let shifted = shift_for_rule_anchor(f, &rule.sqref, addr);
                eval_cf_number(workbook, sheet_index, addr, &shifted)
            }) else {
                return Ok(false);
            };
            let b2 = formulas.get(1).and_then(|f| {
                let shifted = shift_for_rule_anchor(f, &rule.sqref, addr);
                eval_cf_number(workbook, sheet_index, addr, &shifted)
            });
            Ok(match operator {
                CfOperator::GreaterThan => candidate > b1,
                CfOperator::GreaterThanOrEqual => candidate >= b1,
                CfOperator::LessThan => candidate < b1,
                CfOperator::LessThanOrEqual => candidate <= b1,
                CfOperator::Equal => (candidate - b1).abs() <= 1e-12,
                CfOperator::NotEqual => (candidate - b1).abs() > 1e-12,
                CfOperator::Between => b2.is_some_and(|hi| {
                    let (a, b) = if b1 <= hi { (b1, hi) } else { (hi, b1) };
                    candidate >= a && candidate <= b
                }),
                CfOperator::NotBetween => b2.is_some_and(|hi| {
                    let (a, b) = if b1 <= hi { (b1, hi) } else { (hi, b1) };
                    candidate < a || candidate > b
                }),
            })
        }
        CfRuleKind::Expression { formula } => {
            let raw = formula.trim().trim_start_matches('=');
            let shifted = match rule.sqref.first() {
                Some(&(anchor, _)) => shift_rule_formula_for_cell(raw, anchor, addr),
                None => raw.to_owned(),
            };
            let result = eval::evaluate_formula_text(workbook, sheet_index, Some(addr), &shifted)?;
            Ok(match result {
                CellValue::Boolean(b) => b,
                CellValue::Number(n) => n != 0.0,
                CellValue::Date(d) => d.serial() != 0.0,
                _ => false,
            })
        }
        CfRuleKind::ContainsText { text } => Ok(value_as_text(value)
            .to_lowercase()
            .contains(&text.to_lowercase())),
        CfRuleKind::NotContainsText { text } => Ok(!value_as_text(value)
            .to_lowercase()
            .contains(&text.to_lowercase())),
        CfRuleKind::BeginsWith { text } => Ok(value_as_text(value)
            .to_lowercase()
            .starts_with(&text.to_lowercase())),
        CfRuleKind::EndsWith { text } => Ok(value_as_text(value)
            .to_lowercase()
            .ends_with(&text.to_lowercase())),
    }
}

/// Evaluate all conditional formatting rules covering `(sheet_index, addr)`
/// in ascending `(priority, id)` order, respecting `stop_if_true`.
pub(crate) fn evaluate_conditional_formatting(
    workbook: &Workbook,
    sheet_index: usize,
    addr: CellAddr,
) -> Result<EffectiveFormat> {
    let base_format = workbook.cell_format(sheet_index, addr);
    let mut effective = EffectiveFormat {
        base_format,
        ..EffectiveFormat::default()
    };
    let Some(rules) = workbook.conditional_formats.get(sheet_index) else {
        return Ok(effective);
    };
    let mut matching: Vec<&ConditionalFormatRule> =
        rules.iter().filter(|rule| rule.covers(addr)).collect();
    if matching.is_empty() {
        return Ok(effective);
    }
    matching.sort_by_key(|rule| (rule.priority, rule.id));
    let effective_wb = eval::fresh_eval_workbook(workbook)?;
    let wb = effective_wb.as_ref();
    let value = wb
        .effective_value(sheet_index, addr)
        .cloned()
        .unwrap_or(CellValue::Empty);
    for rule in matching {
        if cell_matches_rule(wb, sheet_index, addr, &value, rule)? {
            effective.resolved_style.merge_lower_priority(&rule.style);
            effective.matched_rules.push(AppliedCfRule {
                rule_id: rule.id,
                priority: rule.priority,
                stop_if_true: rule.stop_if_true,
                style: rule.style.clone(),
            });
            if rule.stop_if_true {
                effective.stopped_at_rule = Some(rule.id);
                break;
            }
        }
    }
    Ok(effective)
}

/// Parse one `<conditionalFormatting sqref="...">` element, enforcing cumulative
/// per-sheet rule and `sqref` rectangle bounds.
pub(crate) fn parse_conditional_formatting(
    container: Node<'_, '_>,
    part: &str,
    next_id: &mut u32,
    existing_rules: usize,
    total_sqref: &mut usize,
) -> Result<Vec<ConditionalFormatRule>> {
    let sqref_text = attr_value(container, "sqref")
        .ok_or_else(|| Error::Invalid(format!("{part}: conditionalFormatting missing sqref")))?;
    let sqref = parse_sqref(sqref_text, part)?;
    let mut rules = Vec::new();
    for child in container.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(MAIN_NS) || child.tag_name().name() != "cfRule" {
            return Err(Error::Unsupported(format!(
                "{part}: unsupported conditionalFormatting child <{}>",
                child.tag_name().name()
            )));
        }
        if existing_rules.saturating_add(rules.len()) >= MAX_CF_RULES_PER_SHEET {
            return Err(Error::LimitExceeded(format!(
                "{part}: exceeds {MAX_CF_RULES_PER_SHEET} conditional formatting rules"
            )));
        }
        *total_sqref = total_sqref.saturating_add(sqref.len());
        if *total_sqref > MAX_SQREF_RANGES_PER_SHEET {
            return Err(Error::LimitExceeded(format!(
                "{part}: conditionalFormatting exceeds {MAX_SQREF_RANGES_PER_SHEET} total sqref ranges"
            )));
        }
        let kind_attr = attr_value(child, "type")
            .ok_or_else(|| Error::Invalid(format!("{part}: cfRule missing type attribute")))?;
        let priority = attr_value(child, "priority")
            .ok_or_else(|| Error::Invalid(format!("{part}: cfRule missing priority")))?
            .trim()
            .parse::<u32>()
            .map_err(|_| Error::Invalid(format!("{part}: invalid cfRule priority")))?;
        let stop_if_true = match attr_value(child, "stopIfTrue") {
            Some(v) => parse_xml_bool(v, part, "stopIfTrue")?,
            None => false,
        };
        let dxf_id = match attr_value(child, "dxfId") {
            Some(v) => Some(
                v.trim()
                    .parse::<u32>()
                    .map_err(|_| Error::Invalid(format!("{part}: invalid cfRule dxfId")))?,
            ),
            None => None,
        };
        let mut formulas = Vec::new();
        for fnode in child.children().filter(Node::is_element) {
            if fnode.tag_name().name() == "formula" {
                if formulas.len() >= 2 {
                    return Err(Error::Invalid(format!(
                        "{part}: cfRule contains more than 2 <formula> elements"
                    )));
                }
                formulas.push(leaf_text(fnode, part)?);
            } else {
                return Err(Error::Unsupported(format!(
                    "{part}: unsupported cfRule child <{}>",
                    fnode.tag_name().name()
                )));
            }
        }
        let kind = match kind_attr {
            "cellIs" => {
                let operator = match attr_value(child, "operator") {
                    Some(v) => CfOperator::from_xml(v)?,
                    None => {
                        return Err(Error::Invalid(format!(
                            "{part}: cellIs cfRule missing operator"
                        )));
                    }
                };
                let max_formulas =
                    if matches!(operator, CfOperator::Between | CfOperator::NotBetween) {
                        2
                    } else {
                        1
                    };
                if formulas.len() > max_formulas {
                    return Err(Error::Invalid(format!(
                        "{part}: cellIs operator {operator:?} accepts at most {max_formulas} <formula> element(s)"
                    )));
                }
                CfRuleKind::CellIs { operator, formulas }
            }
            "expression" => {
                if formulas.len() != 1 {
                    return Err(Error::Invalid(format!(
                        "{part}: expression cfRule requires exactly one <formula>"
                    )));
                }
                let formula = formulas.into_iter().next().ok_or_else(|| {
                    Error::Invalid(format!("{part}: expression cfRule missing <formula>"))
                })?;
                CfRuleKind::Expression { formula }
            }
            "containsText" => {
                if formulas.len() > 1 {
                    return Err(Error::Invalid(format!(
                        "{part}: containsText cfRule accepts at most 1 <formula>"
                    )));
                }
                CfRuleKind::ContainsText {
                    text: attr_value(child, "text").unwrap_or_default().to_owned(),
                }
            }
            "notContainsText" => {
                if formulas.len() > 1 {
                    return Err(Error::Invalid(format!(
                        "{part}: notContainsText cfRule accepts at most 1 <formula>"
                    )));
                }
                CfRuleKind::NotContainsText {
                    text: attr_value(child, "text").unwrap_or_default().to_owned(),
                }
            }
            "beginsWith" => {
                if formulas.len() > 1 {
                    return Err(Error::Invalid(format!(
                        "{part}: beginsWith cfRule accepts at most 1 <formula>"
                    )));
                }
                CfRuleKind::BeginsWith {
                    text: attr_value(child, "text").unwrap_or_default().to_owned(),
                }
            }
            "endsWith" => {
                if formulas.len() > 1 {
                    return Err(Error::Invalid(format!(
                        "{part}: endsWith cfRule accepts at most 1 <formula>"
                    )));
                }
                CfRuleKind::EndsWith {
                    text: attr_value(child, "text").unwrap_or_default().to_owned(),
                }
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{part}: unsupported cfRule type {other:?}"
                )));
            }
        };
        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        let rule = ConditionalFormatRule {
            id,
            sqref: sqref.clone(),
            priority,
            stop_if_true,
            kind,
            style: CfStyle::default(),
            dxf_id,
        };
        rule.validate()?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Serialize conditional formatting rules into `<conditionalFormatting>` elements.
pub(crate) fn serialize_conditional_formatting(rules: &[ConditionalFormatRule]) -> String {
    let mut out = String::new();
    for rule in rules {
        out.push_str(&format!(
            "<conditionalFormatting sqref=\"{}\">",
            escape_attr(&format_sqref(&rule.sqref))
        ));
        let (type_name, operator, text, formulas): (
            &str,
            Option<CfOperator>,
            Option<&str>,
            Vec<&str>,
        ) = match &rule.kind {
            CfRuleKind::CellIs { operator, formulas } => (
                "cellIs",
                Some(*operator),
                None,
                formulas.iter().map(String::as_str).collect(),
            ),
            CfRuleKind::Expression { formula } => {
                ("expression", None, None, vec![formula.as_str()])
            }
            CfRuleKind::ContainsText { text } => {
                ("containsText", None, Some(text.as_str()), vec![])
            }
            CfRuleKind::NotContainsText { text } => {
                ("notContainsText", None, Some(text.as_str()), vec![])
            }
            CfRuleKind::BeginsWith { text } => ("beginsWith", None, Some(text.as_str()), vec![]),
            CfRuleKind::EndsWith { text } => ("endsWith", None, Some(text.as_str()), vec![]),
        };
        out.push_str(&format!(
            "<cfRule type=\"{type_name}\" priority=\"{}\"",
            rule.priority
        ));
        if let Some(op) = operator {
            out.push_str(&format!(" operator=\"{}\"", op.as_xml()));
        }
        if rule.stop_if_true {
            out.push_str(" stopIfTrue=\"1\"");
        }
        if let Some(dxf) = rule.dxf_id {
            out.push_str(&format!(" dxfId=\"{dxf}\""));
        }
        if let Some(t) = text {
            out.push_str(&format!(" text=\"{}\"", escape_attr(t)));
        }
        if formulas.is_empty() {
            out.push_str("/>");
        } else {
            out.push('>');
            for formula in formulas {
                out.push_str("<formula>");
                out.push_str(&escape_text(formula));
                out.push_str("</formula>");
            }
            out.push_str("</cfRule>");
        }
        out.push_str("</conditionalFormatting>");
    }
    out
}

/// Update conditional formatting rules on `formula_sheet` for a structural
/// grid edit on `edited_sheet`. Only the edited sheet translates `sqref`,
/// while every sheet translates rule formulas targeting `edited_sheet`.
pub(crate) fn apply_grid_edit_to_cf(
    rules: &mut Vec<ConditionalFormatRule>,
    formula_sheet: &str,
    edited_sheet: &str,
    is_edited_sheet: bool,
    edit: crate::grid::GridEdit,
) -> Result<()> {
    let mut keep = Vec::with_capacity(rules.len());
    for mut rule in std::mem::take(rules) {
        if is_edited_sheet {
            rule.sqref = apply_grid_edit_to_sqref(&rule.sqref, edit)?;
        }
        if !rule.sqref.is_empty() {
            match &mut rule.kind {
                CfRuleKind::Expression { formula } => {
                    *formula = translate_rule_formula_for_grid_edit(
                        formula,
                        formula_sheet,
                        edited_sheet,
                        edit,
                    );
                }
                CfRuleKind::CellIs { formulas, .. } => {
                    for f in formulas.iter_mut() {
                        *f = translate_rule_formula_for_grid_edit(
                            f,
                            formula_sheet,
                            edited_sheet,
                            edit,
                        );
                    }
                }
                CfRuleKind::ContainsText { .. }
                | CfRuleKind::NotContainsText { .. }
                | CfRuleKind::BeginsWith { .. }
                | CfRuleKind::EndsWith { .. } => {}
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
    use crate::grid::GridEdit;
    use crate::xml::parse_xml;

    fn a1(text: &str) -> CellAddr {
        CellAddr::from_a1(text).expect("addr")
    }

    #[test]
    fn cf_xml_round_trip_and_grid_edit() {
        let rule = ConditionalFormatRule {
            id: 1,
            sqref: vec![(a1("C2"), a1("C5"))],
            priority: 1,
            stop_if_true: true,
            kind: CfRuleKind::CellIs {
                operator: CfOperator::GreaterThan,
                formulas: vec!["100".to_owned()],
            },
            style: CfStyle::default(),
            dxf_id: Some(0),
        };
        let xml = serialize_conditional_formatting(std::slice::from_ref(&rule));
        let wrapped = format!("<root xmlns=\"{MAIN_NS}\">{xml}</root>");
        let doc = parse_xml(&wrapped, "test").expect("parse");
        let node = doc.root_element().first_element_child().expect("cf");
        let mut next_id = 1;
        let mut total_sqref = 0usize;
        let parsed = parse_conditional_formatting(node, "test", &mut next_id, 0, &mut total_sqref)
            .expect("rules");
        assert_eq!(parsed, vec![rule]);

        let mut rules = parsed;
        apply_grid_edit_to_cf(
            &mut rules,
            "S1",
            "S1",
            true,
            GridEdit::InsertRows { at: 3, count: 1 },
        )
        .expect("insert");
        assert_eq!(rules[0].sqref, vec![(a1("C2"), a1("C6"))]);
    }
}
