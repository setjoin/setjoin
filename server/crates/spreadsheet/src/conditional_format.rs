//! Conditional formatting rules with priority ordering and `stopIfTrue` (C05, #1077).
//!
//! Rules evaluate deterministically in ascending `(priority, id)` order against
//! the cell's effective value. Higher-priority rules win per style facet, and a
//! matching rule with `stop_if_true = true` halts evaluation of lower-priority
//! rules while recording `stopped_at_rule` for inspection.
//!
//! [`Evaluator`] combines stored cell, formula and visual rules with in-memory
//! [`RangeRule`]s. Reuse it across a sheet to share the recalculated snapshot
//! and range statistics. Extra rules are never written to the XLSX package.
//! SpreadsheetML visuals support two- and three-stop ARGB scales, ARGB bars
//! and built-in icon sets with numeric, percent, percentile or min/max stops.
//! Formula stops and extension markup are outside this profile.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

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

/// Total rectangle area in distinct range populations, including blanks.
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
    /// Predicate definition. Imported visual rules apply to numeric cells
    /// (`ISNUMBER` relative to the first range). See [`Self::visual_type`].
    pub kind: CfRuleKind,
    /// Differential style facets applied when matched.
    pub style: CfStyle,
    /// Optional `<dxfs>` index if imported from OOXML.
    pub(crate) dxf_id: Option<u32>,
    // Visuals are independent of differential styles. Only the bounded
    // SpreadsheetML parser constructs them, never from arbitrary XML strings.
    visual: Option<VisualFormat>,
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
            visual: None,
        }
    }

    /// SpreadsheetML visual type, if this rule draws a scale, bar or icon.
    pub fn visual_type(&self) -> Option<&'static str> {
        self.visual.as_ref().map(VisualFormat::xml_name)
    }

    fn numeric_predicate(anchor: CellAddr) -> CfRuleKind {
        CfRuleKind::Expression {
            formula: format!("ISNUMBER({anchor})"),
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
        if self.visual.is_some() && self.kind != Self::numeric_predicate(self.sqref[0].0) {
            return Err(Error::Invalid("inconsistent visual rule predicate".into()));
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

type Rectangle = (CellAddr, CellAddr);

struct RangeStats {
    sorted: Vec<f64>,
    bounds: (f64, f64),
    mean: f64,
}

impl RangeStats {
    fn cached<'a>(
        ranges: &'a mut BTreeMap<&[Rectangle], Option<Self>>,
        population: &[Rectangle],
        wb: &Workbook,
        sheet: usize,
    ) -> Result<&'a Self> {
        let slot = ranges
            .get_mut(population)
            .ok_or_else(|| Error::Invalid("unbudgeted conditional format range".into()))?;
        Ok(match slot {
            Some(cached) => cached,
            None => slot.insert(Self::read(wb, sheet, population)?),
        })
    }

    // Only called for a finite candidate inside these ranges, so the
    // population always contains at least the candidate.
    fn read(wb: &Workbook, sheet: usize, ranges: &[Rectangle]) -> Result<Self> {
        let mut sorted = Vec::new();
        let mut sum = CompensatedSum::default();
        // A multi-area sqref is one population, including each cell once.
        let mut seen = BTreeSet::new();
        for &(start, end) in ranges {
            for row in start.row()..=end.row() {
                for col in start.column()..=end.column() {
                    let addr = CellAddr::new(row, col)?;
                    if ranges.len() > 1 && !seen.insert(addr) {
                        continue;
                    }
                    if let Some(n) = wb.effective_value(sheet, addr).and_then(numeric) {
                        sorted.push(n);
                        sum.add(n);
                    }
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
                    if !matches!(operator, CfOperator::Equal | CfOperator::NotEqual) {
                        return Ok(false);
                    }
                    let Some(raw) = formulas.first() else {
                        return Ok(false);
                    };
                    // OOXML omits '='. Recognize references before shifting so
                    // a shifted #REF! never becomes a literal for notEqual.
                    let trimmed = raw.trim();
                    let first = match eval::parse_formula(trimmed) {
                        Ok(eval::Expr::Text(ref literal)) => literal.to_lowercase(),
                        // Keep bare labels accepted by the in-memory API.
                        Ok(eval::Expr::Name(_)) if !trimmed.starts_with('=') => {
                            trimmed.to_lowercase()
                        }
                        Err(_) if trimmed.chars().all(|c| c.is_alphanumeric() || c == ' ') => {
                            trimmed.to_lowercase()
                        }
                        Err(_) | Ok(eval::Expr::Error(_)) => return Ok(false),
                        _ => {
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
                        }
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
    ranges: BTreeMap<&'a [Rectangle], Option<RangeStats>>,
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
        for rule in extra {
            rule.validate()?;
            id = id
                .checked_add(1)
                .ok_or_else(|| Error::LimitExceeded("conditional format rule id".into()))?;
            rules.push((rule.priority, id, RuleRef::Range(rule)));
        }
        let mut ranges = BTreeMap::new();
        let mut remaining = MAX_RANGE_CELLS;
        let populations = stored
            .iter()
            .filter(|r| r.visual.is_some())
            .map(|r| r.sqref.as_slice())
            .chain(extra.iter().map(|r| std::slice::from_ref(&r.range)));
        for population in populations {
            if ranges.insert(population, None).is_some() {
                continue;
            }
            for &(start, end) in population {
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
            }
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
                    if !rule.covers(addr) {
                        continue;
                    }
                    if let Some(visual) = &rule.visual {
                        // The snapshot already contains the numeric predicate's input.
                        let Some(n) = numeric(value) else { continue };
                        let stats =
                            RangeStats::cached(&mut self.ranges, &rule.sqref, wb, self.sheet)?;
                        let mut style = rule.style.clone();
                        visual.apply(n, stats, &mut style, &mut effective);
                        (style, rule.stop_if_true)
                    } else {
                        if !cell_matches_rule(wb, self.sheet, addr, value, rule)? {
                            continue;
                        }
                        (rule.style.clone(), rule.stop_if_true)
                    }
                }
                RuleRef::Range(rule) => {
                    let (start, end) = rule.range;
                    if !(start.row()..=end.row()).contains(&addr.row())
                        || !(start.column()..=end.column()).contains(&addr.column())
                    {
                        continue;
                    }
                    let Some(n) = numeric(value) else { continue };
                    let population = std::slice::from_ref(&rule.range);
                    let ranges = &mut self.ranges;
                    let sheet = self.sheet;
                    let stats = move || {
                        let cache = ranges;
                        RangeStats::cached(cache, population, wb, sheet)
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

// SpreadsheetML visual rules use numeric stops, not differential fills.
// Formula stops require dependency tracking and security checks in every
// formula consumer, so only finite, non-formula thresholds are admitted.
#[derive(Clone, Copy, Debug, PartialEq)]
enum StopValue {
    Min,
    Max,
    Number(f64),
    Percent(f64),
    Percentile(f64),
}

// The only constructor for numeric stops rejects non-finite values.
impl Eq for StopValue {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VisualStop {
    value: StopValue,
    inclusive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum VisualKind {
    ColorScale,
    DataBar {
        min_length: u8,
        max_length: u8,
        show_value: bool,
    },
    IconSet {
        name: &'static str,
        reverse: bool,
        percent: bool,
        show_value: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VisualFormat {
    kind: VisualKind,
    stops: Vec<VisualStop>,
    // Keep the original alpha byte, even though the evaluator uses RGB.
    colors: Vec<u32>,
}

fn invalid_visual() -> Error {
    Error::Invalid("invalid conditional formatting visual".into())
}

fn check_visual_node(node: Node<'_, '_>, allowed: &[&str]) -> Result<()> {
    if node.tag_name().namespace() != Some(MAIN_NS)
        || node
            .attributes()
            .any(|a| a.namespace().is_some() || !allowed.contains(&a.name()))
        || node
            .children()
            .any(|n| n.is_pi() || (n.is_text() && !n.text().unwrap_or_default().trim().is_empty()))
    {
        return Err(Error::Unsupported(
            "unsupported conditional formatting markup".into(),
        ));
    }
    Ok(())
}

fn visual_bool(node: Node<'_, '_>, name: &str, default: bool) -> Result<bool> {
    attr_value(node, name).map_or(Ok(default), |v| {
        parse_xml_bool(v, "conditional formatting", name)
    })
}

impl VisualStop {
    fn parse(node: Node<'_, '_>) -> Result<Self> {
        check_visual_node(node, &["type", "val", "gte"])?;
        let kind = attr_value(node, "type").ok_or_else(invalid_visual)?;
        let raw = attr_value(node, "val");
        let value = match kind {
            "min" | "max" if matches!(raw, None | Some("0")) => {
                if kind == "min" {
                    StopValue::Min
                } else {
                    StopValue::Max
                }
            }
            "num" | "percent" | "percentile" => {
                let n = raw
                    .filter(|s| s.len() <= 64)
                    .and_then(|s| s.parse::<f64>().ok())
                    .filter(|n| n.is_finite())
                    .ok_or_else(invalid_visual)?;
                if kind != "num" && !(0.0..=100.0).contains(&n) {
                    return Err(invalid_visual());
                }
                match kind {
                    "num" => StopValue::Number(n),
                    "percent" => StopValue::Percent(n),
                    _ => StopValue::Percentile(n),
                }
            }
            _ => {
                return Err(Error::Unsupported(
                    "unsupported conditional formatting threshold".into(),
                ))
            }
        };
        Ok(Self {
            value,
            inclusive: visual_bool(node, "gte", true)?,
        })
    }

    fn resolve(self, stats: &RangeStats) -> f64 {
        let (lo, hi) = stats.bounds;
        let interpolate = |a: f64, b: f64, t: f64| {
            if (b - a).is_finite() {
                a + (b - a) * t
            } else {
                a * (1.0 - t) + b * t
            }
        };
        match self.value {
            StopValue::Min => lo,
            StopValue::Max => hi,
            StopValue::Number(n) => n,
            StopValue::Percent(p) => interpolate(lo, hi, p / 100.0),
            StopValue::Percentile(p) => {
                let pos = (stats.sorted.len() - 1) as f64 * (p / 100.0);
                interpolate(
                    stats.sorted[pos.floor() as usize],
                    stats.sorted[pos.ceil() as usize],
                    pos.fract(),
                )
            }
        }
    }

    fn write(self, out: &mut String) {
        let (kind, value) = match self.value {
            StopValue::Min => ("min", None),
            StopValue::Max => ("max", None),
            StopValue::Number(n) => ("num", Some(n)),
            StopValue::Percent(p) => ("percent", Some(p)),
            StopValue::Percentile(p) => ("percentile", Some(p)),
        };
        out.push_str(&format!(r#"<cfvo type="{kind}""#));
        if let Some(n) = value {
            // Keep very small or large values within the import length bound.
            let decimal = n.to_string();
            if decimal.len() > 64 {
                out.push_str(&format!(r#" val="{n:e}""#));
            } else {
                out.push_str(&format!(r#" val="{decimal}""#));
            }
        }
        if !self.inclusive {
            out.push_str(r#" gte="0""#);
        }
        out.push_str("/>");
    }
}

impl VisualFormat {
    fn xml_name(&self) -> &'static str {
        match self.kind {
            VisualKind::ColorScale => "colorScale",
            VisualKind::DataBar { .. } => "dataBar",
            VisualKind::IconSet { .. } => "iconSet",
        }
    }

    fn parse(rule: Node<'_, '_>, name: &str) -> Result<Self> {
        check_visual_node(rule, &["type", "priority", "stopIfTrue", "dxfId"])?;
        let mut children = rule.children().filter(Node::is_element);
        let node = children.next().ok_or_else(|| {
            Error::Unsupported(format!(
                "unsupported cfRule type {name:?} without visual content"
            ))
        })?;
        if !node.has_tag_name((MAIN_NS, name)) || children.next().is_some() {
            return Err(invalid_visual());
        }
        let kind = Self::parse_kind(node)?;
        let mut stops = Vec::new();
        let mut colors = Vec::new();
        for item in node.children().filter(Node::is_element) {
            if item.children().any(|n| n.is_element()) {
                return Err(invalid_visual());
            }
            match item.tag_name().name() {
                "cfvo" if colors.is_empty() && stops.len() < 5 => {
                    stops.push(VisualStop::parse(item)?)
                }
                "color" if colors.len() < 3 => {
                    check_visual_node(item, &["rgb"])?;
                    let hex = attr_value(item, "rgb")
                        .filter(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .ok_or_else(invalid_visual)?;
                    colors.push(u32::from_str_radix(hex, 16).map_err(|_| invalid_visual())?);
                }
                _ => return Err(invalid_visual()),
            }
        }
        let valid = match &kind {
            VisualKind::ColorScale => (2..=3).contains(&stops.len()) && colors.len() == stops.len(),
            VisualKind::DataBar { .. } => stops.len() == 2 && colors.len() == 1,
            VisualKind::IconSet { name, .. } => {
                colors.is_empty() && stops.len() == usize::from(name.as_bytes()[0] - b'0')
            }
        };
        if !valid
            || stops
                .windows(2)
                .any(|pair| match (pair[0].value, pair[1].value) {
                    (StopValue::Max, _) | (_, StopValue::Min) => true,
                    (StopValue::Number(a), StopValue::Number(b))
                    | (StopValue::Percent(a), StopValue::Percent(b))
                    | (StopValue::Percentile(a), StopValue::Percentile(b)) => a >= b,
                    _ => false,
                })
        {
            return Err(invalid_visual());
        }
        Ok(Self {
            kind,
            stops,
            colors,
        })
    }

    fn parse_kind(node: Node<'_, '_>) -> Result<VisualKind> {
        Ok(match node.tag_name().name() {
            "colorScale" => {
                check_visual_node(node, &[])?;
                VisualKind::ColorScale
            }
            "dataBar" => {
                check_visual_node(node, &["minLength", "maxLength", "showValue"])?;
                let length = |attr, default| {
                    attr_value(node, attr).map_or(Ok(default), |s| {
                        s.parse::<u8>()
                            .ok()
                            .filter(|&n| n <= 100)
                            .ok_or_else(invalid_visual)
                    })
                };
                let min_length = length("minLength", 10)?;
                let max_length = length("maxLength", 90)?;
                if min_length > max_length {
                    return Err(invalid_visual());
                }
                VisualKind::DataBar {
                    min_length,
                    max_length,
                    show_value: visual_bool(node, "showValue", true)?,
                }
            }
            "iconSet" => {
                check_visual_node(node, &["iconSet", "showValue", "percent", "reverse"])?;
                let name = attr_value(node, "iconSet").unwrap_or("3TrafficLights1");
                const ICON_SETS: &[&str] = &[
                    "3Arrows",
                    "3ArrowsGray",
                    "3Flags",
                    "3TrafficLights1",
                    "3TrafficLights2",
                    "3Signs",
                    "3Symbols",
                    "3Symbols2",
                    "4Arrows",
                    "4ArrowsGray",
                    "4RedToBlack",
                    "4Rating",
                    "4TrafficLights",
                    "5Arrows",
                    "5ArrowsGray",
                    "5Rating",
                    "5Quarters",
                ];
                let name = ICON_SETS
                    .iter()
                    .copied()
                    .find(|&s| s == name)
                    .ok_or_else(|| {
                        Error::Unsupported("unsupported conditional formatting icon set".into())
                    })?;
                VisualKind::IconSet {
                    name,
                    reverse: visual_bool(node, "reverse", false)?,
                    percent: visual_bool(node, "percent", true)?,
                    show_value: visual_bool(node, "showValue", true)?,
                }
            }
            _ => return Err(invalid_visual()),
        })
    }

    fn write(&self, out: &mut String) {
        let tag = self.xml_name();
        out.push_str(&format!("<{tag}"));
        match &self.kind {
            VisualKind::ColorScale => {}
            VisualKind::DataBar {
                min_length,
                max_length,
                show_value,
            } => out.push_str(&format!(
                r#" minLength="{min_length}" maxLength="{max_length}" showValue="{}""#,
                u8::from(*show_value)
            )),
            VisualKind::IconSet {
                name,
                reverse,
                percent,
                show_value,
            } => out.push_str(&format!(
                r#" iconSet="{name}" reverse="{}" percent="{}" showValue="{}""#,
                u8::from(*reverse),
                u8::from(*percent),
                u8::from(*show_value)
            )),
        }
        out.push('>');
        for stop in &self.stops {
            stop.write(out);
        }
        for color in &self.colors {
            out.push_str(&format!(r#"<color rgb="{color:08X}"/>"#));
        }
        out.push_str(&format!("</{tag}>"));
    }

    fn apply(
        &self,
        n: f64,
        stats: &RangeStats,
        style: &mut CfStyle,
        effective: &mut EffectiveFormat,
    ) {
        let color = |i: usize| {
            let [_, r, g, b] = self.colors[i].to_be_bytes();
            Rgb::new(r, g, b)
        };
        let stop = |i: usize| self.stops[i].resolve(stats);
        match self.kind {
            VisualKind::ColorScale => {
                let i = usize::from(self.stops.len() == 3 && n > stop(1));
                let ratio = normalized_ratio(n, (stop(i), stop(i + 1)));
                style.fill_color = Some(gradient(color(i), None, color(i + 1), ratio));
            }
            VisualKind::DataBar {
                min_length,
                max_length,
                ..
            } => {
                let fraction = normalized_ratio(n, (stop(0), stop(1)));
                let ratio =
                    (f64::from(min_length) + fraction * f64::from(max_length - min_length)) / 100.0;
                effective.data_bar.get_or_insert(DataBar {
                    color: color(0),
                    ratio,
                });
            }
            VisualKind::IconSet { reverse, .. } => {
                let cutoffs = &self.stops[1..];
                let index = cutoffs
                    .iter()
                    .take_while(|s| {
                        let cutoff = s.resolve(stats);
                        n > cutoff || (s.inclusive && n == cutoff)
                    })
                    .count();
                effective.icon_index.get_or_insert(if reverse {
                    cutoffs.len() - index
                } else {
                    index
                });
            }
        }
    }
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
        let visual = match kind_attr {
            "colorScale" | "dataBar" | "iconSet" => Some(VisualFormat::parse(child, kind_attr)?),
            _ => None,
        };
        let mut formulas = Vec::new();
        if visual.is_none() {
            for fnode in child.children().filter(Node::is_element) {
                if !fnode.has_tag_name((MAIN_NS, "formula")) {
                    return Err(Error::Unsupported(format!(
                        "{part}: unsupported cfRule child <{}>",
                        fnode.tag_name().name()
                    )));
                }
                if formulas.len() >= 2 {
                    return Err(Error::Invalid(format!(
                        "{part}: cfRule contains more than 2 <formula> elements"
                    )));
                }
                formulas.push(leaf_text(fnode, part)?);
            }
        }
        let kind = match kind_attr {
            _ if visual.is_some() => ConditionalFormatRule::numeric_predicate(sqref[0].0),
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
            visual,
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
            CfRuleKind::Expression { formula } => match rule.visual_type() {
                Some(name) => (name, None, None, vec![]),
                None => ("expression", None, None, vec![formula.as_str()]),
            },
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
        if let Some(visual) = &rule.visual {
            out.push('>');
            visual.write(&mut out);
            out.push_str("</cfRule>");
        } else if formulas.is_empty() {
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
                kind if rule.visual.is_some() => {
                    *kind = ConditionalFormatRule::numeric_predicate(rule.sqref[0].0);
                }
                CfRuleKind::Expression { formula } => {
                    *formula = translate_rule_formula_for_grid_edit(
                        formula,
                        formula_sheet,
                        edited_sheet,
                        edit,
                    )?;
                }
                CfRuleKind::CellIs { formulas, .. } => {
                    for f in formulas.iter_mut() {
                        *f = translate_rule_formula_for_grid_edit(
                            f,
                            formula_sheet,
                            edited_sheet,
                            edit,
                        )?;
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

    fn imported(sqref: &str, body: &str) -> Result<Vec<ConditionalFormatRule>> {
        let xml = format!(
            r#"<conditionalFormatting xmlns="{MAIN_NS}" sqref="{sqref}">{body}</conditionalFormatting>"#
        );
        let doc = parse_xml(&xml, "test")?;
        parse_conditional_formatting(doc.root_element(), "test", &mut 1, 0, &mut 0)
    }

    #[test]
    fn grid_edits_propagate_expression_and_cell_is_translation_failures() -> Result<()> {
        let expression = |text: &str| CfRuleKind::Expression {
            formula: text.into(),
        };
        let between = |low: &str, high: &str| CfRuleKind::CellIs {
            operator: CfOperator::Between,
            formulas: vec![low.into(), high.into()],
        };
        for (sheet, kind, after_deletion) in [
            (0, expression("=$A$1048576>0"), expression("=#REF!>0")),
            (
                1,
                between("=Data!B2", "data!$XFD$4"),
                between("=Data!B2", "#REF!"),
            ),
        ] {
            let mut book = Workbook::with_sheet_name("Data")?;
            book.add_sheet("Rules")?;
            book.set_cell_value(0, a1("A1"), CellValue::Number(5.0))?;
            for (owner, priority, predicate) in [(0, 1, expression("A1>0")), (sheet, 2, kind)] {
                book.add_conditional_format(
                    owner,
                    ConditionalFormatRule::new(
                        vec![(a1("B2"), a1("C4"))],
                        priority,
                        false,
                        predicate,
                        CfStyle::default(),
                    ),
                )?;
            }
            let before = book.to_bytes()?;
            let result = if sheet == 0 {
                book.insert_rows(0, 1, 1)
            } else {
                book.insert_columns(0, 1, 1)
            };
            assert!(matches!(result, Err(Error::Conflict(_))));
            assert_eq!(book.to_bytes()?, before);
            if sheet == 0 {
                book.delete_rows(0, CellAddr::MAX_ROW, 1)?;
            } else {
                book.delete_columns(0, CellAddr::MAX_COLUMN, 1)?;
            }
            let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
            let rule = reopened.conditional_formats(sheet).last().expect("rule");
            assert_eq!(rule.kind, after_deletion);
            assert_eq!(rule.sqref, [(a1("B2"), a1("C4"))]);
        }
        Ok(())
    }

    #[test]
    fn imported_text_operands_shift_references_but_keep_quoted_literals() -> Result<()> {
        let mut wb = Workbook::new();
        for (cell, text) in [
            ("A1", "Approved"),
            ("B1", "approved"),
            ("A2", "Approved"),
            ("B2", "Pending"),
            ("A3", "$B$1"),
        ] {
            wb.set_cell_value(0, a1(cell), CellValue::Text(text.into()))?;
        }
        wb.set_formula(0, a1("C1"), "=1/0")?;
        for (formula, operator, matched) in [
            ("$B$1", "equal", [true, true, false]),
            ("B1", "equal", [true, false, false]),
            ("$B1", "notEqual", [false, true, true]),
            ("=B1", "equal", [true, false, false]),
            (r#""$B$1""#, "equal", [false, false, true]),
            ("$C$1", "notEqual", [false; 3]),
        ] {
            wb.clear_conditional_formats(0)?;
            let body = format!(
                r#"<cfRule type="cellIs" priority="1" operator="{operator}"><formula>{formula}</formula></cfRule>"#
            );
            for mut rule in imported("A1:A3", &body)? {
                rule.style.bold = Some(true);
                wb.add_conditional_format(0, rule)?;
            }
            let reopened = Workbook::from_bytes(&wb.to_bytes()?)?;
            for (cell, expected) in ["A1", "A2", "A3"].into_iter().zip(matched) {
                let result = reopened.evaluate_conditional_formatting(0, a1(cell))?;
                assert_eq!(
                    result.resolved_style.bold,
                    expected.then_some(true),
                    "{formula} at {cell}"
                );
            }
        }
        Ok(())
    }

    const SCALE: &str = r#"<cfRule type="colorScale" priority="1"><colorScale>
        <cfvo type="min" val="0"/><cfvo type="max"/>
        <color rgb="FFFF0000"/><color rgb="000000FF"/>
    </colorScale></cfRule>"#;

    #[test]
    fn visual_rules_survive_xlsx_and_share_a_numeric_population() -> Result<()> {
        let mut wb = numbers(&[0.0, 5.0, 10.0])?;
        let body = format!(
            r#"{SCALE}
            <cfRule type="dataBar" priority="2"><dataBar showValue="0" minLength="0" maxLength="80">
                <cfvo type="num" val="0"/><cfvo type="max"/><color rgb="FF00FF00"/>
            </dataBar></cfRule>
            <cfRule type="iconSet" priority="3"><iconSet iconSet="3Arrows" reverse="1">
                <cfvo type="percent" val="0"/><cfvo type="percent" val="50" gte="0"/>
                <cfvo type="percent" val="75"/>
            </iconSet></cfRule>"#
        );
        for rule in imported("A1:A10", &body)? {
            wb.add_conditional_format(0, rule)?;
        }
        wb.insert_rows(0, 1, 1)?;
        let reopened = Workbook::from_bytes(&wb.to_bytes()?)?;
        let rules = reopened.conditional_formats(0);
        assert_eq!(rules, wb.conditional_formats(0));
        assert_eq!(rules[0].sqref, [(a1("A2"), a1("A11"))]);
        let xml = serialize_conditional_formatting(rules);
        assert!(xml.contains(r#"<color rgb="000000FF"/>"#));
        assert!(xml.contains(r#"iconSet="3Arrows""#));
        assert!(!xml.contains("<formula>"));
        let mut evaluator = Evaluator::new(&reopened, 0, &[])?;
        assert_eq!(evaluator.ranges.len(), 1);
        let mid = evaluator.evaluate(a1("A3"))?;
        assert_eq!(mid.resolved_style.fill_color, Some(Rgb::new(128, 0, 128)));
        assert_eq!(
            mid.data_bar,
            Some(DataBar {
                color: Rgb::new(0, 255, 0),
                ratio: 0.4
            })
        );
        assert_eq!(mid.icon_index, Some(2));
        assert_eq!(evaluator.evaluate(a1("A4"))?.icon_index, Some(0));
        assert!(evaluator.evaluate(a1("A5"))?.matched_rules.is_empty());
        Ok(())
    }

    #[test]
    fn overlapping_areas_count_once_for_percentiles_and_charge_the_scan_budget() -> Result<()> {
        let mut wb = numbers(&[0.0, 1.0, 10.0])?;
        let scale = SCALE
            .replace(
                r#"<cfvo type="max"/>"#,
                r#"<cfvo type="percentile" val="50"/><cfvo type="max"/>"#,
            )
            .replace(
                r#"<color rgb="000000FF"/>"#,
                r#"<color rgb="FF00FF00"/><color rgb="000000FF"/>"#,
            );
        for rule in imported("A1:A3 A3", &scale)? {
            wb.add_conditional_format(0, rule)?;
        }
        let middle = wb.evaluate_conditional_formatting(0, a1("A2"))?;
        assert_eq!(middle.resolved_style.fill_color, Some(Rgb::new(0, 255, 0)));
        let mut extra = range_rule(RangeRuleKind::AboveAverage);
        extra.range = (a1("B1"), a1("B1000000"));
        assert!(matches!(
            Evaluator::new(&wb, 0, &[extra]),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn malformed_or_unsupported_visual_rules_are_never_dropped() {
        for body in [
            r#"<cfRule type="colorScale" priority="1"/>"#.to_owned(),
            SCALE.replace("<colorScale>", r#"<colorScale xmlns="other">"#),
            SCALE.replace("type=\"colorScale\"", "type=\"dataBar\""),
            SCALE.replace("FFFF0000", "XXFF0000"),
            SCALE.replace("<cfvo type=\"max\"/>", ""),
            SCALE.replace("type=\"min\"", "type=\"formula\""),
            SCALE.replace("type=\"min\" val=\"0\"", "type=\"num\" val=\"NaN\""),
            SCALE.replace("</cfRule>", "<formula>1</formula></cfRule>"),
            SCALE.replace("</colorScale>", "<extLst/></colorScale>"),
            r#"<cfRule type="iconSet" priority="1"><iconSet><cfvo type="num" val="1"/></iconSet></cfRule>"#.to_owned(),
        ] {
            assert!(imported("A1:A10", &body).is_err(), "{body}");
        }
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
            visual: None,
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
