//! Editable worksheet charts. Category/date X axes produce line charts,
//! numeric X axes produce XY plots. The vertical axis is always a value axis.
pub(crate) mod package;
mod project;

use crate::formula::{
    parse_cell_ref_at, parse_qualifier_after_colon, render_column, sheet_names_equal,
};
use crate::grid::GridEdit;
use crate::recalc::{self, RecalcMode};
use crate::{
    quote_sheet_name, validate_sheet_name, CellAddr, Error, RecalcReport, Result, Workbook,
};
use std::sync::Arc;

pub const MAX_CHARTS: usize = 32;
pub const MAX_SERIES: usize = 64;
/// Count source positions before applying visibility or blank policies.
pub const MAX_POINTS: usize = 32_768;
pub const MAX_LABEL_BYTES: usize = 1024;
pub const MAX_XML_BYTES: usize = 8 * 1024 * 1024;
const MAX_BOOK_POINTS: usize = 131_072;
pub(crate) const MAX_BOOK_XML: usize = 32 * 1024 * 1024;

fn invalid(reason: &str) -> Error {
    Error::Invalid(format!("chart: {reason}"))
}

fn bound(n: usize, limit: usize, what: &str) -> Result<()> {
    if n > limit {
        return Err(Error::LimitExceeded(format!(
            "chart {what} exceeds {limit}"
        )));
    }
    Ok(())
}

fn label(text: &str) -> Result<()> {
    bound(text.len(), MAX_LABEL_BYTES, "label bytes")?;
    crate::value::validate_text(text)
}

/// Inclusive horizontal or vertical reference within this workbook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChartRange {
    pub sheet: String,
    pub start: CellAddr,
    pub end: CellAddr,
}

impl ChartRange {
    pub fn parse(formula: &str) -> Result<Self> {
        bound(formula.len(), 512, "range bytes")?;
        let (sheet, pos) = parse_qualifier_after_colon(formula, 0)?;
        let sheet = sheet.ok_or_else(|| invalid("missing sheet qualifier"))?;
        validate_sheet_name(&sheet)?;
        let address = |text: &str| {
            let token = parse_cell_ref_at(text, 0)
                .filter(|t| {
                    t.end == text.len() && t.render(t.column, t.row).eq_ignore_ascii_case(text)
                })
                .ok_or_else(|| invalid("invalid A1 reference"))?;
            CellAddr::new(token.row, token.column)
        };
        let range = &formula[pos..];
        let (first, last) = range.split_once(':').unwrap_or((range, range));
        let result = Self {
            sheet,
            start: address(first)?,
            end: address(last)?,
        };
        result.count()?;
        Ok(result)
    }

    pub fn formula(&self) -> String {
        let abs = |a: CellAddr| format!("${}${}", render_column(a.column()), a.row());
        let mut out = format!("{}!{}", quote_sheet_name(&self.sheet), abs(self.start));
        if self.start != self.end {
            out.push(':');
            out.push_str(&abs(self.end));
        }
        out
    }

    fn count(&self) -> Result<usize> {
        let a = self.start;
        let b = self.end;
        if a.row() > b.row()
            || a.column() > b.column()
            || (a.row() != b.row() && a.column() != b.column())
        {
            return Err(invalid("expected ascending row or column"));
        }
        let count = (b.row() - a.row() + b.column() - a.column() + 1) as usize;
        bound(count, MAX_POINTS, "range length")?;
        Ok(count)
    }

    fn at(&self, i: usize) -> Result<CellAddr> {
        let offset = i as u32;
        if self.start.column() == self.end.column() {
            CellAddr::new(self.start.row() + offset, self.start.column())
        } else {
            CellAddr::new(self.start.row(), self.start.column() + offset)
        }
    }

    fn shift(&mut self, sheet: &str, edit: GridEdit) -> Result<()> {
        if sheet_names_equal(sheet, &self.sheet) {
            let (a, b) = (self.start, self.end);
            let shift = |x, y| {
                crate::pivot::shift(x, y, edit)?
                    .ok_or_else(|| Error::Conflict("deleted chart reference".into()))
            };
            (self.start, self.end) = if edit.is_rows() {
                let (lo, hi) = shift(a.row(), b.row())?;
                (
                    CellAddr::new(lo, a.column())?,
                    CellAddr::new(hi, b.column())?,
                )
            } else {
                let (lo, hi) = shift(a.column(), b.column())?;
                (CellAddr::new(a.row(), lo)?, CellAddr::new(b.row(), hi)?)
            };
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeriesName {
    Literal(String),
    Cell(ChartRange),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChartSeries {
    pub name: SeriesName,
    pub categories: ChartRange,
    pub values: ChartRange,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChartSource {
    Ranges(Vec<ChartSeries>),
    Pivot(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AxisType {
    Category,
    Date,
    Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Legend {
    Hidden,
    Right,
    Left,
    Top,
    Bottom,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataLabels {
    pub series: bool,
    pub category: bool,
    pub value: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyCells {
    Gap,
    Zero,
    Connect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChartDefinition {
    pub name: String,
    pub sheet: String,
    pub anchor: CellAddr,
    pub source: ChartSource,
    pub x_axis: AxisType,
    pub legend: Legend,
    pub labels: DataLabels,
    pub plot_visible_only: bool,
    pub empty_cells: EmptyCells,
}

impl ChartDefinition {
    pub fn new(name: &str, sheet: &str, anchor: CellAddr, source: ChartSource) -> Self {
        Self {
            name: name.into(),
            sheet: sheet.into(),
            anchor,
            source,
            x_axis: AxisType::Category,
            legend: Legend::Right,
            labels: DataLabels::default(),
            plot_visible_only: true,
            empty_cells: EmptyCells::Gap,
        }
    }

    fn validate(&self, book: &Workbook) -> Result<()> {
        label(&self.name)?;
        if self.name.trim().is_empty() || book.sheet_index(&self.sheet).is_none() {
            return Err(invalid("missing name or destination"));
        }
        match &self.source {
            ChartSource::Pivot(name) => {
                if book.pivot(name).is_none() {
                    return Err(invalid("unknown pivot"));
                }
                if self.x_axis == AxisType::Value {
                    return Err(Error::Unsupported("XY PivotChart".into()));
                }
            }
            ChartSource::Ranges(series) => {
                bound(series.len(), MAX_SERIES, "series")?;
                if series.is_empty() {
                    return Err(invalid("missing series"));
                }
                let count = |r: &ChartRange| {
                    if book.sheet_index(&r.sheet).is_none() {
                        return Err(invalid("unknown source sheet"));
                    }
                    r.count()
                };
                let mut total = 0;
                for s in series {
                    match &s.name {
                        SeriesName::Literal(text) => label(text)?,
                        SeriesName::Cell(r) => {
                            if count(r)? != 1 {
                                return Err(invalid("series title must be a cell"));
                            }
                        }
                    }
                    let n = count(&s.values)?;
                    if n != count(&s.categories)? {
                        return Err(invalid("unequal series lengths"));
                    }
                    total += n;
                    bound(total, MAX_POINTS, "points")?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum PlotValue {
    Number(f64),
    Gap,
    /// Skip the marker and span this position between adjacent values.
    Connect,
    Error(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChartPoint {
    /// Zero-based position in the original series, including hidden positions.
    pub index: usize,
    pub category: String,
    /// Raw date or numeric X coordinate, including any fractional day.
    pub x: Option<f64>,
    pub value: PlotValue,
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SeriesSnapshot {
    pub name: String,
    pub points: Vec<ChartPoint>,
    pub category_formula: String,
    pub value_formula: String,
    count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChartSnapshot {
    pub version: u64,
    pub series: Vec<SeriesSnapshot>,
}

#[derive(Clone, Debug)]
pub struct Chart {
    definition: ChartDefinition,
    snapshot: Option<Arc<ChartSnapshot>>,
}

impl Chart {
    pub fn definition(&self) -> &ChartDefinition {
        &self.definition
    }
    pub fn current(&self) -> Option<&ChartSnapshot> {
        self.snapshot.as_deref()
    }
    pub(crate) fn links_pivot(&self, name: &str) -> bool {
        matches!(&self.definition.source,ChartSource::Pivot(p) if sheet_names_equal(p,name))
    }
}

impl Workbook {
    pub fn charts(&self) -> &[Chart] {
        &self.meta.charts
    }
    pub fn chart(&self, name: &str) -> Option<&Chart> {
        self.charts()
            .iter()
            .find(|c| sheet_names_equal(&c.definition.name, name))
    }
    pub fn add_chart(&mut self, definition: ChartDefinition) -> Result<()> {
        bound(self.charts().len() + 1, MAX_CHARTS, "count")?;
        definition.validate(self)?;
        if self.chart(&definition.name).is_some() {
            return Err(Error::Conflict("duplicate chart name".into()));
        }
        self.meta.charts.push(Chart {
            definition,
            snapshot: None,
        });
        Ok(())
    }
    pub fn update_chart(&mut self, definition: ChartDefinition) -> Result<()> {
        definition.validate(self)?;
        let chart = self
            .meta
            .charts
            .iter_mut()
            .find(|c| sheet_names_equal(&c.definition.name, &definition.name))
            .ok_or_else(|| invalid("unknown chart"))?;
        *chart = Chart {
            definition,
            snapshot: None,
        };
        Ok(())
    }
    pub fn remove_chart(&mut self, name: &str) -> bool {
        let n = self.charts().len();
        self.meta
            .charts
            .retain(|c| !sheet_names_equal(&c.definition.name, name));
        n != self.charts().len()
    }

    /// XLSX stores manual hiding and materialized filter results on the row.
    pub fn set_row_hidden(&mut self, sheet: usize, row: u32, hidden: bool) -> Result<()> {
        if self.calculates_on_edit() {
            return self.automatic_edit(|book| book.set_row_hidden(sheet, row, hidden));
        }
        CellAddr::new(row, 1)?;
        let data = self
            .sheets
            .get_mut(sheet)
            .ok_or_else(|| invalid("unknown sheet"))?
            .rows
            .entry(row)
            .or_default();
        data.hidden = hidden;
        data.open = crate::xml::set_attr(&data.open, "hidden", if hidden { "1" } else { "0" });
        self.calc.dirty_all = true; // SUBTOTAL also observes visibility.
        self.drop_caches_on_save = true;
        self.full_calc_on_load = true;
        self.invalidate_pivots();
        Ok(())
    }

    pub(crate) fn invalidate_charts(&mut self) {
        for chart in &mut self.meta.charts {
            chart.snapshot = None;
        }
    }

    pub(crate) fn recalculate_charts(
        &mut self,
        mode: RecalcMode,
        requested: Option<usize>,
    ) -> Result<RecalcReport> {
        if self.charts().is_empty() {
            return recalc::recalculate(self, mode);
        }
        let linked: Vec<_> = self
            .pivot_tables()
            .iter()
            .enumerate()
            .filter(|(i, p)| {
                Some(*i) == requested
                    || self
                        .charts()
                        .iter()
                        .any(|c| c.links_pivot(&p.definition().name))
            })
            .map(|(i, _)| i)
            .collect();
        // Publish all three layers together. A failed projection must leave
        // the previous pivot and formula results unadvanced.
        let mut staged = self.clone_without_undo();
        let attempt = (|| {
            let report = recalc::recalculate(&mut staged, mode)?;
            let version = linked
                .iter()
                .fold(self.meta.chart_version, |v, &i| {
                    v.max(self.pivot_tables()[i].version())
                })
                .checked_add(1)
                .ok_or_else(|| invalid("revision overflow"))?;
            for &i in &linked {
                staged.publish_pivot(i, version)?;
            }
            staged.meta.chart_version = version;
            project::refresh(&mut staged)?;
            Ok(report)
        })();
        match attempt {
            Ok(report) => {
                staged.undo = std::mem::take(&mut self.undo);
                *self = staged;
                Ok(report)
            }
            Err(err) => {
                self.invalidate_charts();
                for i in linked {
                    self.fail_pivot(i, &err);
                }
                Err(err)
            }
        }
    }

    pub(crate) fn delete_sheet_charts(&mut self, sheet: &str) -> Result<()> {
        for c in self.charts() {
            if sheet_names_equal(&c.definition.sheet, sheet) {
                continue;
            }
            let refers = |r: &ChartRange| sheet_names_equal(&r.sheet, sheet);
            let used = match &c.definition.source {
                ChartSource::Pivot(name) => self
                    .pivot(name)
                    .is_some_and(|p| sheet_names_equal(&p.definition().sheet, sheet)),
                ChartSource::Ranges(series) => series.iter().any(|s| {
                    refers(&s.categories)
                        || refers(&s.values)
                        || matches!(&s.name,SeriesName::Cell(r) if refers(r))
                }),
            };
            if used {
                return Err(Error::Conflict("worksheet used by chart".into()));
            }
        }
        self.meta
            .charts
            .retain(|c| !sheet_names_equal(&c.definition.sheet, sheet));
        Ok(())
    }

    pub(crate) fn shift_charts(&mut self, sheet: &str, edit: GridEdit) -> Result<()> {
        for c in &mut self.meta.charts {
            let def = &mut c.definition;
            let mut anchor = ChartRange {
                sheet: def.sheet.clone(),
                start: def.anchor,
                end: def.anchor,
            };
            anchor.shift(sheet, edit)?;
            def.anchor = anchor.start;
            if let ChartSource::Ranges(series) = &mut def.source {
                for s in series {
                    s.categories.shift(sheet, edit)?;
                    s.values.shift(sheet, edit)?;
                    if let SeriesName::Cell(r) = &mut s.name {
                        r.shift(sheet, edit)?;
                    }
                }
            }
        }
        for c in self.charts() {
            c.definition.validate(self)?;
        }
        Ok(())
    }
}
