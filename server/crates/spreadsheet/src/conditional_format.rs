//! Conditional formatting rules with priority ordering and `stopIfTrue` (C05, #1077).
//!
//! Rules evaluate deterministically in ascending `(priority, id)` order against
//! the cell's effective value. Higher-priority rules win per style facet, and a
//! matching rule with `stop_if_true = true` halts evaluation of lower-priority
//! rules while recording `stopped_at_rule` for inspection.
//!
//! [`Evaluator`] combines stored cell and formula rules with in-memory
//! [`RangeRule`]s. Reuse it across a sheet to share the recalculated snapshot
//! and range statistics. Extra rules are never written to the XLSX package.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::BTreeMap;

use roxmltree::Node;

use crate::address::CellAddr;
use crate::error::{Error, Result};
use crate::eval;
use crate::format::{CellFormat, Rgb};
use crate::model::Workbook;
use crate::sum::CompensatedSum;
use crate::validation::{
    apply_grid_edit_to_sqref, format_sqref, parse_sqref, parse_xml_bool, shift_for_rule_anchor,
    shift_rule_formula_for_cell, translate_rule_formula_for_grid_edit, MAX_SQREF_RANGES_PER_RULE,
    MAX_SQREF_RANGES_PER_SHEET,
};
use crate::value::{is_xml_safe_text, CellValue};
use crate::xml::{attr_value, escape_attr, escape_text, leaf_text, MAIN_NS};

/// Maximum conditional formatting rules per worksheet.
pub const MAX_CF_RULES_PER_SHEET: usize = 2_048;

/// Total cells in distinct rectangles supplied to an evaluator, including blanks.
pub const MAX_RANGE_CELLS: usize = 1_000_000;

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
    fn validate(&self) -> Result<()> {
        if let Some(code) = &self.number_format {
            if code.len() > crate::styles::MAX_FORMAT_CODE_BYTES {
                return Err(Error::LimitExceeded(format!(
                    "conditional format number_format exceeds {} bytes",
                    crate::styles::MAX_FORMAT_CODE_BYTES
                )));
            }
            if !is_xml_safe_text(code) {
                return Err(Error::Unsupported(
                    "conditional format number_format contains XML-unsafe text".to_owned(),
                ));
            }
        }
        Ok(())
    }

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
        self.style.validate()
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
    /// Highest-priority matching bar, independent of fill colour.
    pub data_bar: Option<DataBar>,
    /// Zero-based icon from the highest-priority matching set, lowest first.
    pub icon_index: Option<usize>,
    /// Matched rules in deterministic execution order.
    pub matched_rules: Vec<AppliedCfRule>,
    /// Rule id that halted further evaluation via `stop_if_true`.
    pub stopped_at_rule: Option<u32>,
}

/// Number of observations to select. Percentages round up to a whole cell.
/// Both modes include all ties at the cutoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rank {
    Count(usize),
    Percent(u8),
}

/// Numeric rules evaluated against one inclusive worksheet rectangle.
/// Omitted bounds use the finite minimum and maximum in that rectangle.
#[derive(Clone, Debug, PartialEq)]
pub enum RangeRuleKind {
    TopN(Rank),
    BottomN(Rank),
    AboveAverage,
    BelowAverage,
    /// Optional third colour at the arithmetic midpoint.
    ColorScale {
        low: Rgb,
        middle: Option<Rgb>,
        high: Rgb,
        bounds: Option<(f64, f64)>,
    },
    DataBar {
        color: Rgb,
        bounds: Option<(f64, f64)>,
    },
    /// Two to four strictly increasing numeric cutoffs for three to five
    /// icons. A value equal to a cutoff receives the higher icon.
    IconSet {
        thresholds: Vec<f64>,
    },
}

/// An additional rule for [`Evaluator`]. A colour scale supplies its own fill.
#[derive(Clone, Debug, PartialEq)]
pub struct RangeRule {
    pub range: (CellAddr, CellAddr),
    pub priority: u32,
    pub stop_if_true: bool,
    pub kind: RangeRuleKind,
    pub style: CfStyle,
}

/// A bar's length as a fraction of the available width.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DataBar {
    pub color: Rgb,
    pub ratio: f64,
}

impl RangeRule {
    fn validate(&self) -> Result<()> {
        self.style.validate()?;
        match &self.kind {
            RangeRuleKind::TopN(Rank::Count(0) | Rank::Percent(0 | 101..))
            | RangeRuleKind::BottomN(Rank::Count(0) | Rank::Percent(0 | 101..)) => {
                Err(Error::Invalid("invalid conditional format rank".into()))
            }
            RangeRuleKind::ColorScale {
                bounds: Some((lo, hi)),
                ..
            }
            | RangeRuleKind::DataBar {
                bounds: Some((lo, hi)),
                ..
            } if !lo.is_finite() || !hi.is_finite() || lo >= hi => {
                Err(Error::Invalid("invalid conditional format bounds".into()))
            }
            RangeRuleKind::IconSet { thresholds }
                if !(2..=4).contains(&thresholds.len())
                    || !thresholds.iter().all(|n| n.is_finite())
                    || !thresholds.is_sorted_by(|a, b| a < b) =>
            {
                Err(Error::Invalid("invalid icon thresholds".into()))
            }
            _ => Ok(()),
        }
    }
}

fn numeric(value: &CellValue) -> Option<f64> {
    let n = match value {
        CellValue::Number(n) => *n,
        CellValue::Date(date) => date.serial(),
        _ => return None,
    };
    n.is_finite().then_some(n)
}

/// Clamp to the endpoints before subtracting. Halving avoids overflow when
/// finite endpoints of opposite signs span more than f64::MAX.
fn normalized_ratio(value: f64, (low, high): (f64, f64)) -> f64 {
    if !value.is_finite() || !low.is_finite() || !high.is_finite() || low >= high || value <= low {
        return 0.0;
    }
    if value >= high {
        return 1.0;
    }
    let width = high - low;
    let ratio = if width.is_finite() {
        (value - low) / width
    } else {
        (value * 0.5 - low * 0.5) / (high * 0.5 - low * 0.5)
    };
    ratio.clamp(0.0, 1.0)
}

fn gradient(low: Rgb, middle: Option<Rgb>, high: Rgb, ratio: f64) -> Rgb {
    let (from, to, t) = match middle {
        Some(mid) if ratio <= 0.5 => (low, mid, ratio * 2.0),
        Some(mid) => (mid, high, (ratio - 0.5) * 2.0),
        None => (low, high, ratio),
    };
    let channel = |a: u8, b: u8| (f64::from(a) + (f64::from(b) - f64::from(a)) * t).round() as u8;
    let Rgb([r, g, b]) = from;
    let Rgb([red, green, blue]) = to;
    Rgb::new(channel(r, red), channel(g, green), channel(b, blue))
}

struct RangeStats {
    sorted: Vec<f64>,
    bounds: (f64, f64),
    mean: f64,
}

impl RangeStats {
    // Only called for a finite candidate inside this rectangle, so the
    // population always contains at least the candidate.
    fn read(wb: &Workbook, sheet: usize, (start, end): (CellAddr, CellAddr)) -> Result<Self> {
        let mut sorted = Vec::new();
        let mut sum = CompensatedSum::default();
        for row in start.row()..=end.row() {
            for col in start.column()..=end.column() {
                if let Some(n) = wb
                    .effective_value(sheet, CellAddr::new(row, col)?)
                    .and_then(numeric)
                {
                    sorted.push(n);
                    sum.add(n);
                }
            }
        }
        sorted.sort_unstable_by(f64::total_cmp);
        let (Some(&low), Some(&high)) = (sorted.first(), sorted.last()) else {
            return Err(Error::Invalid(
                "empty numeric conditional format range".into(),
            ));
        };
        let count = sorted.len() as f64;
        let mean = if low == high {
            low
        } else if sum.total().is_finite() {
            sum.total() / count
        } else {
            // An overflowing sum can still have a finite average.
            let scale = low.abs().max(high.abs());
            let mut scaled = CompensatedSum::default();
            for n in &sorted {
                scaled.add(n / scale);
            }
            (scaled.total() / count).clamp(-1.0, 1.0) * scale
        };
        Ok(Self {
            sorted,
            bounds: (low, high),
            mean,
        })
    }

    fn cutoff(&self, rank: Rank, top: bool) -> Option<f64> {
        let len = self.sorted.len();
        let count = match rank {
            Rank::Count(n) => n.min(len),
            Rank::Percent(p) => len.checked_mul(usize::from(p))?.div_ceil(100),
        };
        let index = if top {
            len.checked_sub(count)?
        } else {
            count.checked_sub(1)?
        };
        self.sorted.get(index).copied()
    }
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
    let value = eval::evaluate_formula_text(workbook, sheet_index, Some(addr), trimmed).ok()?;
    numeric(&value)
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
            let candidate = match numeric(value) {
                Some(n) => n,
                None if matches!(value, CellValue::Number(_) | CellValue::Date(_)) => {
                    return Ok(false)
                }
                None => {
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
                _ => numeric(&result).is_some_and(|n| n != 0.0),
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

enum RuleRef<'a> {
    Stored(&'a ConditionalFormatRule),
    Range(&'a RangeRule),
}

/// Evaluates worksheet rules and additional range rules together. Numeric
/// populations include date serials and fresh formula results, skipping blanks,
/// text, booleans, errors and non-finite numbers. Uniform ranges use the
/// low colour and zero bar length when bounds are automatic.
///
/// ```
/// use setjoin_spreadsheet::{CellAddr, CellValue, Rgb, Workbook};
/// use setjoin_spreadsheet::conditional_format::{Evaluator, RangeRule, RangeRuleKind};
///
/// let mut book = Workbook::new();
/// let start = CellAddr::from_a1("A1")?;
/// let end = CellAddr::from_a1("A2")?;
/// book.set_cell_value(0, start, CellValue::Number(5.0))?;
/// book.set_cell_value(0, end, CellValue::Number(10.0))?;
/// let rules = [RangeRule {
///     range: (start, end),
///     priority: 1,
///     stop_if_true: false,
///     kind: RangeRuleKind::DataBar { color: Rgb::new(0, 100, 200), bounds: None },
///     style: Default::default(),
/// }];
/// let mut evaluator = Evaluator::new(&book, 0, &rules)?;
/// assert_eq!(evaluator.evaluate(end)?.data_bar.map(|bar| bar.ratio), Some(1.0));
/// # Ok::<(), setjoin_spreadsheet::Error>(())
/// ```
pub struct Evaluator<'a> {
    workbook: Cow<'a, Workbook>,
    sheet: usize,
    rules: Vec<(u32, u32, RuleRef<'a>)>,
    ranges: BTreeMap<(CellAddr, CellAddr), Option<RangeStats>>,
}

impl<'a> Evaluator<'a> {
    /// Validate the combined budget before recalculation. Additional rules
    /// receive consecutive ids after the highest stored id, in input order.
    pub fn new(workbook: &'a Workbook, sheet: usize, extra: &'a [RangeRule]) -> Result<Self> {
        if workbook.sheet(sheet).is_none() {
            return Err(Error::Conflict(format!("unknown sheet index {sheet}")));
        }
        let stored = workbook.conditional_formats(sheet);
        if stored.len().saturating_add(extra.len()) > MAX_CF_RULES_PER_SHEET {
            return Err(Error::LimitExceeded(
                "too many conditional formatting rules".into(),
            ));
        }
        let mut rules = Vec::new();
        let mut id = 0u32;
        for rule in stored {
            id = id.max(rule.id);
            rules.push((rule.priority, rule.id, RuleRef::Stored(rule)));
        }
        let mut ranges = BTreeMap::new();
        let mut remaining = MAX_RANGE_CELLS;
        for rule in extra {
            rule.validate()?;
            if let std::collections::btree_map::Entry::Vacant(entry) = ranges.entry(rule.range) {
                let (start, end) = rule.range;
                let span = |first: u32, last: u32| {
                    last.checked_sub(first)
                        .and_then(|n| n.checked_add(1))
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(|| Error::Invalid("reversed conditional format range".into()))
                };
                let rows = span(start.row(), end.row())?;
                let cols = span(start.column(), end.column())?;
                remaining = rows
                    .checked_mul(cols)
                    .and_then(|cells| remaining.checked_sub(cells))
                    .ok_or_else(|| Error::LimitExceeded("conditional format range cells".into()))?;
                entry.insert(None);
            }
            id = id
                .checked_add(1)
                .ok_or_else(|| Error::LimitExceeded("conditional format rule id".into()))?;
            rules.push((rule.priority, id, RuleRef::Range(rule)));
        }
        rules.sort_unstable_by_key(|(priority, id, _)| (*priority, *id));
        Ok(Self {
            workbook: eval::fresh_eval_workbook(workbook)?,
            sheet,
            rules,
            ranges,
        })
    }

    /// Resolve a single address. Ranges are scanned only when a rule that
    /// needs their statistics is reached, and at most once per evaluator.
    pub fn evaluate(&mut self, addr: CellAddr) -> Result<EffectiveFormat> {
        let wb = self.workbook.as_ref();
        let mut effective = EffectiveFormat {
            base_format: wb.cell_format(self.sheet, addr),
            ..EffectiveFormat::default()
        };
        let value = wb
            .effective_value(self.sheet, addr)
            .unwrap_or(&CellValue::Empty);
        for &(priority, rule_id, ref source) in &self.rules {
            let (style, stop_if_true) = match source {
                RuleRef::Stored(rule) => {
                    if !rule.covers(addr) || !cell_matches_rule(wb, self.sheet, addr, value, rule)?
                    {
                        continue;
                    }
                    (rule.style.clone(), rule.stop_if_true)
                }
                RuleRef::Range(rule) => {
                    let (start, end) = rule.range;
                    if !(start.row()..=end.row()).contains(&addr.row())
                        || !(start.column()..=end.column()).contains(&addr.column())
                    {
                        continue;
                    }
                    let Some(n) = numeric(value) else { continue };
                    let sheet = self.sheet;
                    let slot = self.ranges.entry(rule.range).or_default();
                    let stats = move || -> Result<&RangeStats> {
                        let cache = slot;
                        Ok(match cache {
                            Some(cached) => cached,
                            None => cache.insert(RangeStats::read(wb, sheet, rule.range)?),
                        })
                    };
                    let Some(style) = rule.apply(n, stats, &mut effective)? else {
                        continue;
                    };
                    (style, rule.stop_if_true)
                }
            };
            effective.resolved_style.merge_lower_priority(&style);
            effective.matched_rules.push(AppliedCfRule {
                rule_id,
                priority,
                stop_if_true,
                style,
            });
            if stop_if_true {
                effective.stopped_at_rule = Some(rule_id);
                break;
            }
        }
        Ok(effective)
    }
}

impl RangeRule {
    fn apply<'a>(
        &self,
        n: f64,
        stats: impl FnOnce() -> Result<&'a RangeStats>,
        effective: &mut EffectiveFormat,
    ) -> Result<Option<CfStyle>> {
        let mut fill = None;
        let matched = match &self.kind {
            RangeRuleKind::TopN(rank) => stats()?.cutoff(*rank, true).is_some_and(|cut| n >= cut),
            RangeRuleKind::BottomN(rank) => {
                stats()?.cutoff(*rank, false).is_some_and(|cut| n <= cut)
            }
            RangeRuleKind::AboveAverage => n > stats()?.mean,
            RangeRuleKind::BelowAverage => n < stats()?.mean,
            RangeRuleKind::ColorScale {
                low,
                middle,
                high,
                bounds,
            } => {
                let limits = match bounds {
                    Some(b) => *b,
                    None => stats()?.bounds,
                };
                fill = Some(gradient(*low, *middle, *high, normalized_ratio(n, limits)));
                true
            }
            RangeRuleKind::DataBar { color, bounds } => {
                let limits = match bounds {
                    Some(b) => *b,
                    None => stats()?.bounds,
                };
                effective.data_bar.get_or_insert(DataBar {
                    color: *color,
                    ratio: normalized_ratio(n, limits),
                });
                true
            }
            RangeRuleKind::IconSet { thresholds } => {
                effective
                    .icon_index
                    .get_or_insert(thresholds.partition_point(|&t| n >= t));
                true
            }
        };
        Ok(matched.then(|| {
            let mut style = self.style.clone();
            style.fill_color = fill.or(style.fill_color);
            style
        }))
    }
}

pub(crate) fn evaluate_conditional_formatting(
    workbook: &Workbook,
    sheet_index: usize,
    addr: CellAddr,
) -> Result<EffectiveFormat> {
    if !workbook
        .conditional_formats(sheet_index)
        .iter()
        .any(|rule| rule.covers(addr))
    {
        return Ok(EffectiveFormat {
            base_format: workbook.cell_format(sheet_index, addr),
            ..EffectiveFormat::default()
        });
    }
    Evaluator::new(workbook, sheet_index, &[])?.evaluate(addr)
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

    fn range_rule(kind: RangeRuleKind) -> RangeRule {
        RangeRule {
            range: (a1("A1"), a1("A8")),
            priority: 2,
            stop_if_true: false,
            kind,
            style: CfStyle::default(),
        }
    }

    fn numbers(values: &[f64]) -> Result<Workbook> {
        let mut wb = Workbook::new();
        for (row, &value) in (1..=CellAddr::MAX_ROW).zip(values) {
            wb.set_cell_value(0, CellAddr::new(row, 1)?, CellValue::Number(value))?;
        }
        Ok(wb)
    }

    #[test]
    fn comparisons_use_inclusive_between_and_relative_operands() -> Result<()> {
        use CfOperator::*;
        let mut wb = numbers(&[1.0, 2.0, 3.0])?;
        wb.set_cell_value(0, a1("B2"), CellValue::Number(2.0))?;
        for (operator, expected) in [
            (LessThan, false),
            (LessThanOrEqual, true),
            (Equal, true),
            (NotEqual, false),
            (GreaterThanOrEqual, true),
            (GreaterThan, false),
            (Between, true),
            (NotBetween, false),
        ] {
            let mut formulas = vec!["=B1".to_owned()];
            if matches!(operator, Between | NotBetween) {
                formulas.push("1".to_owned());
            }
            wb.clear_conditional_formats(0)?;
            wb.add_conditional_format(
                0,
                ConditionalFormatRule::new(
                    vec![(a1("A1"), a1("A3"))],
                    1,
                    false,
                    CfRuleKind::CellIs { operator, formulas },
                    CfStyle::default(),
                ),
            )?;
            let format = wb.evaluate_conditional_formatting(0, a1("A2"))?;
            assert_eq!(!format.matched_rules.is_empty(), expected, "{operator:?}");
        }
        Ok(())
    }

    #[test]
    fn ranks_include_ties_and_only_count_finite_numeric_results() -> Result<()> {
        use RangeRuleKind::*;
        let mut wb = numbers(&[1.0, 1.0, 3.0, 4.0])?;
        wb.set_formula(0, a1("A5"), "=A4+1")?;
        wb.set_cell_value(0, a1("A6"), CellValue::Text("999".into()))?;
        wb.set_cell_value(0, a1("A7"), CellValue::Boolean(true))?;
        let rules = [
            range_rule(TopN(Rank::Count(1))),
            range_rule(BottomN(Rank::Count(1))),
            range_rule(TopN(Rank::Percent(21))),
            range_rule(BottomN(Rank::Percent(41))),
            range_rule(AboveAverage),
            range_rule(BelowAverage),
        ];
        let mut evaluator = Evaluator::new(&wb, 0, &rules)?;
        for (cell, expected) in [
            ("A1", vec![2, 4, 6]),
            ("A2", vec![2, 4, 6]),
            ("A3", vec![4, 5]),
            ("A4", vec![3, 5]),
            ("A5", vec![1, 3, 5]),
            ("A6", vec![]),
            ("A7", vec![]),
            ("A8", vec![]),
            ("B1", vec![]),
        ] {
            let format = evaluator.evaluate(a1(cell))?;
            let ids: Vec<_> = format.matched_rules.iter().map(|r| r.rule_id).collect();
            assert_eq!(ids, expected, "{cell}");
        }
        Ok(())
    }

    #[test]
    fn gradients_bars_and_icons_resolve_independent_facets() -> Result<()> {
        let wb = numbers(&[-10.0, -5.0, 0.0, 5.0, 10.0])?;
        let red = Rgb::new(255, 0, 0);
        let blue = Rgb::new(0, 0, 255);
        let green = Rgb::new(0, 255, 0);
        let rules = [
            range_rule(RangeRuleKind::ColorScale {
                low: red,
                middle: Some(green),
                high: blue,
                bounds: None,
            }),
            range_rule(RangeRuleKind::DataBar {
                color: red,
                bounds: Some((-5.0, 5.0)),
            }),
            range_rule(RangeRuleKind::IconSet {
                thresholds: vec![-5.0, 5.0],
            }),
            range_rule(RangeRuleKind::DataBar {
                color: blue,
                bounds: None,
            }),
            range_rule(RangeRuleKind::IconSet {
                thresholds: vec![1.0, 2.0],
            }),
        ];
        let mut evaluator = Evaluator::new(&wb, 0, &rules)?;
        for (cell, fill, ratio, icon) in [
            ("A1", red, 0.0, 0),
            ("A2", Rgb::new(128, 128, 0), 0.0, 1),
            ("A3", green, 0.5, 1),
            ("A4", Rgb::new(0, 128, 128), 1.0, 2),
            ("A5", blue, 1.0, 2),
        ] {
            let format = evaluator.evaluate(a1(cell))?;
            assert_eq!(format.resolved_style.fill_color, Some(fill));
            assert_eq!(format.data_bar, Some(DataBar { color: red, ratio }));
            assert_eq!(format.icon_index, Some(icon));
        }
        assert!(evaluator.evaluate(a1("A6"))?.matched_rules.is_empty());
        Ok(())
    }

    #[test]
    fn finite_extremes_and_uniform_ranges() -> Result<()> {
        let low = Rgb::new(255, 0, 0);
        let high = Rgb::new(0, 0, 255);
        let rules = [
            range_rule(RangeRuleKind::ColorScale {
                low,
                middle: None,
                high,
                bounds: None,
            }),
            range_rule(RangeRuleKind::DataBar {
                color: low,
                bounds: None,
            }),
            range_rule(RangeRuleKind::AboveAverage),
            range_rule(RangeRuleKind::BelowAverage),
        ];
        let wb = numbers(&[-f64::MAX, 0.0, f64::MAX])?;
        let center = Evaluator::new(&wb, 0, &rules)?.evaluate(a1("A2"))?;
        assert_eq!(
            center.resolved_style.fill_color,
            Some(Rgb::new(128, 0, 128))
        );
        assert_eq!(center.data_bar.map(|bar| bar.ratio), Some(0.5));
        assert_eq!(center.matched_rules.len(), 2);
        let wb = numbers(&[f64::MAX, f64::MAX, 0.0])?;
        let mut evaluator = Evaluator::new(&wb, 0, &rules)?;
        assert_eq!(
            evaluator
                .evaluate(a1("A1"))?
                .matched_rules
                .last()
                .map(|r| r.rule_id),
            Some(3)
        );
        assert_eq!(
            evaluator
                .evaluate(a1("A3"))?
                .matched_rules
                .last()
                .map(|r| r.rule_id),
            Some(4)
        );
        let wb = numbers(&[0.1, 0.1, 0.1])?;
        let flat = Evaluator::new(&wb, 0, &rules)?.evaluate(a1("A1"))?;
        assert_eq!(flat.matched_rules.len(), 2);
        assert_eq!(flat.data_bar.map(|bar| bar.ratio), Some(0.0));
        assert_eq!(flat.resolved_style.fill_color, Some(low));
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(numeric(&CellValue::Number(bad)), None);
            assert_eq!(normalized_ratio(bad, (0.0, 1.0)), 0.0);
            let invalid = range_rule(RangeRuleKind::ColorScale {
                low,
                middle: None,
                high,
                bounds: Some((0.0, bad)),
            });
            assert!(matches!(
                Evaluator::new(&wb, 0, &[invalid]),
                Err(Error::Invalid(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn formula_stop_skips_scans_and_range_stop_skips_lower_priority_rules() -> Result<()> {
        let mut wb = numbers(&[1.0, 2.0])?;
        for (priority, formula) in [(3, "=TRUE"), (1, "=A1=1")] {
            wb.add_conditional_format(
                0,
                ConditionalFormatRule::new(
                    vec![(a1("A1"), a1("A2"))],
                    priority,
                    true,
                    CfRuleKind::Expression {
                        formula: formula.into(),
                    },
                    CfStyle {
                        bold: Some(true),
                        ..CfStyle::default()
                    },
                ),
            )?;
        }
        let mut rule = range_rule(RangeRuleKind::TopN(Rank::Count(1)));
        rule.stop_if_true = true;
        rule.style.italic = Some(true);
        let rules = [rule];
        let mut evaluator = Evaluator::new(&wb, 0, &rules)?;
        let first = evaluator.evaluate(a1("A1"))?;
        assert_eq!(first.stopped_at_rule, Some(2));
        assert_eq!(first.resolved_style.bold, Some(true));
        assert!(evaluator.ranges.values().all(Option::is_none));
        let second = evaluator.evaluate(a1("A2"))?;
        assert_eq!(second.stopped_at_rule, Some(3));
        assert_eq!(second.resolved_style.italic, Some(true));
        assert_eq!(second.resolved_style.bold, None);
        Ok(())
    }

    #[test]
    fn invalid_rules_and_cumulative_limits_fail_before_scanning() {
        use RangeRuleKind::*;
        let wb = Workbook::new();
        for kind in [
            TopN(Rank::Percent(0)),
            BottomN(Rank::Percent(101)),
            TopN(Rank::Count(0)),
            IconSet {
                thresholds: vec![1.0, 1.0],
            },
            IconSet {
                thresholds: vec![2.0, 1.0],
            },
            IconSet {
                thresholds: vec![1.0, f64::INFINITY],
            },
            IconSet {
                thresholds: vec![0.0; 5],
            },
            DataBar {
                color: Rgb::new(0, 0, 0),
                bounds: Some((2.0, 1.0)),
            },
        ] {
            assert!(matches!(
                Evaluator::new(&wb, 0, &[range_rule(kind)]),
                Err(Error::Invalid(_))
            ));
        }
        let mut rule = range_rule(AboveAverage);
        let too_many = vec![rule.clone(); MAX_CF_RULES_PER_SHEET + 1];
        assert!(matches!(
            Evaluator::new(&wb, 0, &too_many),
            Err(Error::LimitExceeded(_))
        ));
        rule.range = (a1("A2"), a1("A1"));
        assert!(matches!(
            Evaluator::new(&wb, 0, &[rule.clone()]),
            Err(Error::Invalid(_))
        ));
        rule.range = (a1("A1"), a1("XFD1048576"));
        assert!(matches!(
            Evaluator::new(&wb, 0, &[rule.clone()]),
            Err(Error::LimitExceeded(_))
        ));
        rule.range = (a1("A1"), a1("A1000000"));
        assert!(Evaluator::new(&wb, 0, &[rule.clone(), rule.clone()]).is_ok());
        assert!(matches!(
            Evaluator::new(&wb, 0, &[rule, range_rule(BelowAverage)]),
            Err(Error::LimitExceeded(_))
        ));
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
