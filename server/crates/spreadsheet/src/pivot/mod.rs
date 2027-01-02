//! Internal worksheet pivots. A loaded cache is always unverified.
//! Only a successful full refresh publishes a current snapshot.

mod aggregate;
mod calculate;
pub(crate) mod display;
use crate::formula::sheet_names_equal;
pub(crate) mod package;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::grid::{shift_range_for_delete, shift_range_for_insert, GridEdit};
use crate::{CellAddr, CellValue, Error, ExcelDate, Result, TotalsRowFunction, Workbook};

pub const MAX_PIVOTS: usize = 32;
pub const MAX_RECORDS: usize = 100_000;
pub const MAX_FIELDS: usize = 128;
pub const MAX_ITEMS: usize = 32_768;
pub const MAX_BUCKETS: usize = 8192;
pub const MAX_XML_BYTES: usize = 16 * 1024 * 1024;
const MAX_CELLS: usize = 500_000;
const MAX_WORK: usize = 8_000_000;

fn bound(actual: usize, limit: usize, what: &str) -> Result<()> {
    if actual > limit {
        return Err(Error::LimitExceeded(format!(
            "pivot {what} exceeds {limit}"
        )));
    }
    Ok(())
}

fn invalid(reason: &str) -> Error {
    Error::Invalid(format!("pivot: {reason}"))
}

fn label(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > 1024 {
        return Err(invalid("empty or oversized name"));
    }
    crate::value::validate_text(name)
}

#[derive(Clone, Debug, PartialEq)]
pub enum PivotSource {
    /// Inclusive range. The first row contains unique text headers.
    Range {
        sheet: String,
        start: CellAddr,
        end: CellAddr,
    },
    Table(String),
    /// A structural edit removed the source header or entire range.
    Deleted,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Grouping {
    Year,
    Quarter,
    Month,
    Day,
    Hour,
    /// Half-open intervals, identified by the inclusive lower bound.
    Numeric {
        origin: f64,
        width: f64,
    },
}

/// Typed item identity keeps text "1", numeric 1 and errors distinct.
/// Data model keys require exact text. Worksheet pivots match the folded
/// part of the key and retain the first source spelling for display.
#[derive(Clone, Debug)]
pub struct Item(Arc<ItemValue>);

#[derive(Debug)]
struct ItemValue {
    value: CellValue,
    folded: Option<Box<str>>,
}

impl Item {
    pub fn new(value: CellValue) -> Result<Self> {
        value.validate()?;
        Ok(Self::raw(match value {
            CellValue::Text(ref s) if s.is_empty() => CellValue::Empty,
            other => other,
        }))
    }

    fn raw(value: CellValue) -> Self {
        // total_cmp distinguishes signed zeros. Normalize dictionary and axis keys alike.
        let value = match value {
            CellValue::Number(0.0) => CellValue::Number(0.0),
            CellValue::Date(d) if d.serial() == 0.0 => {
                CellValue::Date(ExcelDate::from_serial(0.0).unwrap_or(d))
            }
            other => other,
        };
        let folded = match &value {
            CellValue::Text(s) => Some(s.to_lowercase().into_boxed_str()),
            _ => None,
        };
        Self(Arc::new(ItemValue { value, folded }))
    }

    pub fn value(&self) -> &CellValue {
        &self.0.value
    }

    pub(crate) fn pivot_match<'a>(&self, set: &'a BTreeSet<Self>) -> Option<&'a Self> {
        let Some(folded) = &self.0.folded else {
            return set.get(self);
        };
        // The exact spelling breaks ties only within a folded text run.
        // If that run exists, it touches at least one side of the search key.
        let matches = |item: &&Self| item.0.folded.as_ref() == Some(folded);
        set.range(self..)
            .next()
            .filter(matches)
            .or_else(|| set.range(..self).next_back().filter(matches))
    }

    /// Remember the first spelling in this field, independently of other
    /// fields and of the filters applied to the record.
    pub(crate) fn canonical(self, captions: &mut BTreeSet<Self>) -> Self {
        if self.0.folded.is_some() {
            if let Some(first) = self.pivot_match(captions) {
                return first.clone();
            }
            captions.insert(self.clone());
        }
        self
    }

    pub fn caption(&self) -> String {
        match self.value() {
            CellValue::Empty => "(blank)".into(),
            CellValue::Text(s) | CellValue::Error(s) => s.clone(),
            CellValue::Boolean(b) => if *b { "TRUE" } else { "FALSE" }.into(),
            CellValue::Number(n) => n.to_string(),
            CellValue::Date(d) => d.serial().to_string(),
        }
    }

    fn rank(&self) -> u8 {
        match self.value() {
            CellValue::Number(_) => 0,
            CellValue::Date(_) => 1,
            CellValue::Text(_) => 2,
            CellValue::Boolean(_) => 3,
            CellValue::Error(_) => 4,
            CellValue::Empty => 5,
        }
    }
}
impl Ord for Item {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use CellValue::*;
        match (self.value(), other.value()) {
            (Number(a), Number(b)) => a.total_cmp(b),
            (Date(a), Date(b)) => a.serial().total_cmp(&b.serial()),
            (Text(a), Text(b)) => self.0.folded.cmp(&other.0.folded).then_with(|| a.cmp(b)),
            (Error(a), Error(b)) => a.cmp(b),
            (Boolean(a), Boolean(b)) => a.cmp(b),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}
impl PartialOrd for Item {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Item {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Item {}

#[derive(Clone, Debug, PartialEq)]
pub enum Selection {
    Include(BTreeSet<Item>),
    Exclude(BTreeSet<Item>),
}
impl Selection {
    pub(crate) fn allows(&self, item: &Item) -> bool {
        match self {
            Self::Include(set) => item.pivot_match(set).is_some(),
            Self::Exclude(set) => item.pivot_match(set).is_none(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CalculatedItem {
    pub field: String,
    pub name: String,
    pub formula: String,
}

/// Optional SpreadsheetML presentation. A number format ID refers to a
/// workbook number format, never a worksheet cell style index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PivotFieldFormat {
    pub caption: Option<String>,
    pub num_fmt_id: Option<u16>,
}

fn validate_caption(text: &str) -> Result<()> {
    label(text)?;
    // Match the pivot field preflight, including invisible controls and
    // SpreadsheetML character escapes that this reader does not decode.
    if text.chars().any(|c| {
        c.is_control()
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{fffe}' | '\u{ffff}' | '\u{e0000}'..='\u{e007f}')
    })
        || text.as_bytes().windows(7).any(|w| {
            matches!(w, [b'_', b'x' | b'X', digits @ .., b'_'] if digits.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(invalid("invalid field caption"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct PivotDefinition {
    pub name: String,
    pub source: PivotSource,
    pub sheet: String,
    pub anchor: CellAddr,
    pub rows: Vec<String>,
    pub columns: Vec<String>,
    pub pages: Vec<String>,
    pub values: Vec<(String, TotalsRowFunction)>,
    /// Cache defaults keyed by exact field name. Discrete group fields
    /// use the source name followed by " (group)".
    pub cache_fields: BTreeMap<String, PivotFieldFormat>,
    /// Layout overrides keyed like cache_fields, taking precedence per attribute.
    pub pivot_fields: BTreeMap<String, PivotFieldFormat>,
    /// Measure overrides by zero-based position. Reorder with the values.
    pub data_fields: BTreeMap<usize, PivotFieldFormat>,
    pub groups: BTreeMap<String, Grouping>,
    pub filters: BTreeMap<String, Selection>,
    pub slicers: BTreeMap<String, Selection>,
    pub calculated_fields: BTreeMap<String, String>,
    pub calculated_items: Vec<CalculatedItem>,
}

impl PivotDefinition {
    pub fn new(
        name: impl Into<String>,
        source: PivotSource,
        sheet: impl Into<String>,
        anchor: CellAddr,
    ) -> Self {
        Self {
            name: name.into(),
            source,
            sheet: sheet.into(),
            anchor,
            rows: vec![],
            columns: vec![],
            pages: vec![],
            values: vec![],
            cache_fields: BTreeMap::new(),
            pivot_fields: BTreeMap::new(),
            data_fields: BTreeMap::new(),
            groups: BTreeMap::new(),
            filters: BTreeMap::new(),
            slicers: BTreeMap::new(),
            calculated_fields: BTreeMap::new(),
            calculated_items: vec![],
        }
    }

    fn dimensions(&self) -> impl Iterator<Item = &String> {
        self.rows.iter().chain(&self.columns).chain(&self.pages)
    }

    fn formats(&self) -> impl Iterator<Item = &PivotFieldFormat> {
        self.cache_fields
            .values()
            .chain(self.pivot_fields.values())
            .chain(self.data_fields.values())
    }

    fn validate_formats(&self, fields: &[String]) -> Result<()> {
        bound(self.cache_fields.len(), MAX_FIELDS, "cache formats")?;
        bound(self.pivot_fields.len(), MAX_FIELDS, "field formats")?;
        bound(self.data_fields.len(), 32, "measure formats")?;
        for key in self.cache_fields.keys().chain(self.pivot_fields.keys()) {
            label(key)?;
            if !fields.contains(key)
                && !self.calculated_fields.contains_key(key)
                && !key
                    .strip_suffix(" (group)")
                    .is_some_and(|s| self.groups.contains_key(s))
            {
                return Err(invalid("unknown formatted field"));
            }
        }
        if self.data_fields.keys().any(|&i| i >= self.values.len()) {
            return Err(invalid("unknown formatted measure"));
        }
        for field in self.formats() {
            if let Some(text) = &field.caption {
                validate_caption(text)?;
            } else if field.num_fmt_id.is_none() {
                return Err(invalid("empty field format"));
            }
        }
        Ok(())
    }

    fn field_format(&self, name: &str, axis: bool) -> PivotFieldFormat {
        let mut result = PivotFieldFormat::default();
        let mut apply = |key: &str| {
            for format in self
                .cache_fields
                .get(key)
                .into_iter()
                .chain(self.pivot_fields.get(key))
            {
                if let Some(caption) = &format.caption {
                    result.caption = Some(caption.clone());
                }
                result.num_fmt_id = format.num_fmt_id.or(result.num_fmt_id);
            }
        };
        apply(name);
        if axis && self.groups.contains_key(name) {
            apply(&format!("{name} (group)"));
        }
        result
    }

    pub(crate) fn data_caption(&self, i: usize) -> String {
        if let Some(caption) = self.data_fields.get(&i).and_then(|f| f.caption.as_ref()) {
            return caption.clone();
        }
        let (name, function) = &self.values[i];
        let field = self.field_format(name, false);
        format!(
            "{} of {}",
            function.as_xml(),
            field.caption.as_deref().unwrap_or(name)
        )
    }

    fn allows(&self, name: &str, item: &Item) -> bool {
        [&self.filters, &self.slicers]
            .iter()
            .all(|map| map.get(name).is_none_or(|s| s.allows(item)))
    }
}

/// A key shorter than its axis is a subtotal. Empty keys are grand totals.
pub type PivotGrid = BTreeMap<(Vec<Item>, Vec<Item>), Vec<CellValue>>;

#[derive(Clone, Debug, PartialEq)]
pub struct PivotSnapshot {
    /// Placement and selections at this revision, even if a later edit fails.
    pub definition: PivotDefinition,
    pub version: u64,
    pub fingerprint: u64,
    pub fields: Vec<String>,
    pub records: Vec<Vec<CellValue>>,
    pub items: BTreeMap<String, BTreeSet<Item>>,
    /// Items available after applying all selections on other fields.
    pub available: BTreeMap<String, BTreeSet<Item>>,
    pub grid: PivotGrid,
    pub display: BTreeMap<CellAddr, CellValue>,
    formats: display::Formats,
    pub end: CellAddr,
}

#[derive(Clone, Debug)]
pub struct PivotTable {
    definition: PivotDefinition,
    version: u64,
    fingerprint: Option<u64>,
    headers: Vec<String>,
    snapshot: Option<Arc<PivotSnapshot>>,
    stale: bool,
    last_error: Option<String>,
    preserved: package::Preserved,
    imported_end: Option<CellAddr>,
    imported_display: BTreeMap<CellAddr, CellValue>,
}

impl PivotTable {
    /// Charge owned strings and collections before a scratch copy. Items
    /// and refreshed snapshots share Arc storage, but retained cache cells
    /// still count toward the logical work limit.
    pub(crate) fn charge_copy<E>(
        &self,
        mut charge: impl FnMut(usize) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let d = &self.definition;
        charge(1 + d.name.len() + d.sheet.len() + self.preserved.bytes())?;
        if let PivotSource::Range { sheet, .. } | PivotSource::Table(sheet) = &d.source {
            charge(sheet.len())?;
        }
        for name in d
            .dimensions()
            .chain(&self.headers)
            .chain(d.groups.keys())
            .chain(d.cache_fields.keys())
            .chain(d.pivot_fields.keys())
            .chain(d.values.iter().map(|(name, _)| name))
            .chain(&self.last_error)
        {
            charge(1 + name.len())?;
        }
        for field in d.formats() {
            charge(1 + field.caption.as_ref().map_or(0, String::len))?;
        }
        for (name, selection) in d.filters.iter().chain(&d.slicers) {
            let (Selection::Include(items) | Selection::Exclude(items)) = selection;
            charge(1 + name.len() + items.len())?;
        }
        for (name, formula) in &d.calculated_fields {
            charge(1 + name.len() + formula.len())?;
        }
        for item in &d.calculated_items {
            charge(1 + item.field.len() + item.name.len() + item.formula.len())?;
        }
        for cell in self.imported_display.values() {
            charge(
                1 + match cell {
                    CellValue::Text(s) | CellValue::Error(s) => s.len(),
                    _ => 0,
                },
            )?;
        }
        if let Some(snapshot) = self.previous() {
            charge(
                snapshot.records.len() * snapshot.fields.len()
                    + snapshot.display.len()
                    + snapshot.grid.len(),
            )?;
        }
        Ok(())
    }

    pub fn definition(&self) -> &PivotDefinition {
        &self.definition
    }
    pub(crate) fn imported_end(&self) -> Option<CellAddr> {
        self.imported_end
    }
    /// Untrusted cached worksheet values, for explicitly marked stale previews only.
    pub fn imported_display(&self) -> &BTreeMap<CellAddr, CellValue> {
        &self.imported_display
    }
    pub fn stale(&self) -> bool {
        self.stale
    }
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    pub fn fingerprint(&self) -> Option<u64> {
        self.fingerprint
    }
    pub fn current(&self) -> Option<&PivotSnapshot> {
        self.previous().filter(|_| !self.stale)
    }
    /// Includes stale in-memory results, for explicitly labelled history only.
    pub fn previous(&self) -> Option<&PivotSnapshot> {
        self.snapshot.as_deref()
    }
}

impl Workbook {
    pub fn date_1904(&self) -> bool {
        self.meta.date_1904
    }

    /// Change the interpretation of serials without changing stored numbers.
    pub fn set_date_1904(&mut self, enabled: bool) -> Result<()> {
        if self.calculates_on_edit() && enabled != self.date_1904() {
            return self.automatic_edit(|book| book.set_date_1904(enabled));
        }
        let raw = self.meta.workbook_pr.as_deref().unwrap_or("<workbookPr/>");
        let start = crate::xml::start_tag_slice(raw, 0).ok_or_else(|| invalid("workbookPr"))?;
        let mut tag = crate::xml::set_attr(start, "date1904", if enabled { "1" } else { "0" });
        tag.push_str(&raw[start.len()..]);
        self.meta.workbook_pr = Some(tag);
        if self.meta.date_1904 != enabled {
            self.meta.date_1904 = enabled;
            // Changing the epoch reinterprets existing serials, including dates used
            // by calendar formulas, coupon schedules and depreciation.
            for sheet in &mut self.sheets {
                for row in sheet.rows.values_mut() {
                    for cell in row.cells.values_mut() {
                        if let CellValue::Date(date) = &mut cell.value {
                            *date = ExcelDate::from_workbook_serial(date.serial(), enabled)?;
                        }
                    }
                }
            }
            self.calc.dirty_all = true;
            self.drop_caches_on_save = true;
            self.full_calc_on_load = true;
        }
        self.invalidate_pivots();
        Ok(())
    }

    /// Calendar conversion for serials in this workbook, including 1904 day zero.
    pub fn serial_day(&self, serial: f64) -> Result<(i32, u32, u32)> {
        let day = serial.floor();
        if day < 0.0 {
            return Err(invalid("negative date"));
        }
        if !self.date_1904() && day == 60.0 {
            return Ok((1900, 2, 29));
        }
        ExcelDate::from_serial(day + if self.date_1904() { 1462.0 } else { 0.0 })?
            .to_ymd()
            .ok_or_else(|| invalid("date out of range"))
    }

    pub fn pivot_tables(&self) -> &[PivotTable] {
        &self.meta.pivots
    }
    pub fn pivot(&self, name: &str) -> Option<&PivotTable> {
        self.meta
            .pivots
            .iter()
            .find(|p| sheet_names_equal(&p.definition.name, name))
    }

    pub fn add_pivot(&mut self, definition: PivotDefinition) -> Result<()> {
        bound(self.meta.pivots.len() + 1, MAX_PIVOTS, "count")?;
        label(&definition.name)?;
        if self.pivot(&definition.name).is_some() {
            return Err(Error::Conflict("duplicate pivot name".into()));
        }
        self.meta.pivots.push(PivotTable {
            definition,
            version: 0,
            fingerprint: None,
            headers: vec![],
            snapshot: None,
            stale: true,
            last_error: None,
            preserved: Default::default(),
            imported_end: None,
            imported_display: Default::default(),
        });
        Ok(())
    }

    pub fn remove_pivot(&mut self, name: &str) -> bool {
        if self.charts().iter().any(|c| c.links_pivot(name)) {
            return false;
        }
        let len = self.meta.pivots.len();
        self.meta
            .pivots
            .retain(|p| !sheet_names_equal(&p.definition.name, name));
        len != self.meta.pivots.len()
    }

    /// Changing a definition always requires refresh, even after an earlier failure.
    pub fn update_pivot(&mut self, definition: PivotDefinition) -> Result<()> {
        let p = self
            .meta
            .pivots
            .iter_mut()
            .find(|p| sheet_names_equal(&p.definition.name, &definition.name))
            .ok_or_else(|| invalid("unknown pivot"))?;
        if p.definition.source != definition.source {
            p.headers.clear();
        }
        p.definition = definition;
        p.stale = true;
        self.invalidate_charts();
        Ok(())
    }

    pub(crate) fn invalidate_pivots(&mut self) {
        self.invalidate_charts();
        for p in &mut self.meta.pivots {
            p.stale = true;
        }
    }

    // Volatile inputs and iteration settings can change results without a
    // cell edit. Compare pending values and spills before replacing the old ones.
    pub(crate) fn invalidate_recalculated_pivots(
        &mut self,
        assignments: &[((usize, CellAddr), CellValue)],
        spill: &crate::spill::SpillState,
    ) {
        for index in 0..self.meta.pivots.len() {
            let pivot = &self.meta.pivots[index];
            if pivot.stale {
                continue;
            }
            let display_blocked = self
                .sheet_index(&pivot.definition.sheet)
                .zip(pivot.current())
                .is_none_or(|(sheet, snapshot)| {
                    display::overlaps_spill(spill, sheet, pivot.definition.anchor, snapshot.end)
                });
            if display_blocked {
                self.meta.pivots[index].stale = true;
                continue;
            }
            let source = match &pivot.definition.source {
                PivotSource::Range { sheet, start, end } => {
                    self.sheet_index(sheet).map(|s| (s, *start, *end))
                }
                PivotSource::Table(name) => self
                    .table_by_name(name)
                    .map(|t| (t.sheet_index, t.start, t.end)),
                PivotSource::Deleted => None,
            };
            let Some((sheet, start, end)) = source else {
                self.meta.pivots[index].stale = true;
                continue;
            };
            let inside = |&(s, addr): &(usize, CellAddr)| {
                s == sheet
                    && (start.row()..=end.row()).contains(&addr.row())
                    && (start.column()..=end.column()).contains(&addr.column())
            };
            let old = &self.calc.spill.ghost_values;
            let new = &spill.ghost_values;
            let changed = assignments.iter().any(|(key, value)| {
                inside(key) && self.effective_value(key.0, key.1) != Some(value)
            }) || old
                .iter()
                .any(|(key, value)| inside(key) && new.get(key) != Some(value))
                || new.keys().any(|key| inside(key) && !old.contains_key(key));
            self.meta.pivots[index].stale = changed;
        }
    }

    pub fn refresh_pivot(&mut self, name: &str) -> Result<()> {
        let index = self
            .meta
            .pivots
            .iter()
            .position(|p| sheet_names_equal(&p.definition.name, name))
            .ok_or_else(|| invalid("unknown pivot"))?;
        if !self.charts().is_empty() {
            return self
                .recalculate_charts(crate::recalc::RecalcMode::Full, Some(index))
                .map(|_| ());
        }
        let result = self.recalculate().and_then(|_| {
            let version = self.meta.pivots[index]
                .version
                .checked_add(1)
                .ok_or_else(|| invalid("version overflow"))?;
            self.publish_pivot(index, version)
        });
        if let Err(err) = &result {
            self.fail_pivot(index, err);
        }
        result
    }

    pub(crate) fn fail_pivot(&mut self, index: usize, err: &Error) {
        let pivot = &mut self.meta.pivots[index];
        pivot.stale = true;
        pivot.last_error = Some(err.to_string());
    }

    /// Both callers have already calculated cells, including spill ghosts.
    pub(crate) fn publish_pivot(&mut self, index: usize, version: u64) -> Result<()> {
        let snapshot = self.build_pivot(index, version)?;
        let pivot = &mut self.meta.pivots[index];
        // PivotChart source and series formulas must agree with the worksheet
        // name recovered from its relationship on reopen.
        pivot
            .definition
            .sheet
            .clone_from(&snapshot.definition.sheet);
        pivot.version = snapshot.version;
        pivot.fingerprint = Some(snapshot.fingerprint);
        pivot.headers = snapshot.fields.clone();
        pivot.snapshot = Some(Arc::new(snapshot));
        pivot.last_error = None;
        pivot.imported_display.clear();
        pivot.stale = false;
        Ok(())
    }

    fn build_pivot(&self, index: usize, version: u64) -> Result<PivotSnapshot> {
        let pivot = &self.meta.pivots[index];
        let def = &pivot.definition;
        let destination = self
            .sheet_by_name(&def.sheet)
            .ok_or_else(|| invalid("missing report sheet"))?;
        let (sheet, start, end, headers, totals, table) = match &def.source {
            PivotSource::Deleted => return Err(invalid("deleted source")),
            PivotSource::Range { sheet, start, end } => {
                let index = self
                    .sheet_index(sheet)
                    .ok_or_else(|| invalid("missing source sheet"))?;
                (index, *start, *end, 1, 0, None)
            }
            PivotSource::Table(name) => {
                let table = self
                    .table_by_name(name)
                    .ok_or_else(|| invalid("missing table"))?;
                (
                    table.sheet_index,
                    table.start,
                    table.end,
                    table.header_row_count,
                    table.totals_row_count,
                    Some(table),
                )
            }
        };
        if end < start || end.column() < start.column() {
            return Err(invalid("reversed source"));
        }
        let width = (end.column() - start.column() + 1) as usize;
        let first = start.row() + headers;
        let last = end.row() - totals;
        let count = (last + 1).saturating_sub(first) as usize;
        bound(width, MAX_FIELDS, "fields")?;
        bound(count, MAX_RECORDS, "records")?;
        bound(count * width, MAX_CELLS, "cells")?;
        let retained = self
            .pivot_tables()
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != index)
            .filter_map(|(_, p)| p.previous())
            .map(|s| s.records.len() * s.fields.len() + s.display.len())
            .sum::<usize>();
        bound(retained + width * count, 2_000_000, "workbook cache cells")?;
        let mut fields = vec![];
        let mut unique = BTreeSet::new();
        for col in start.column()..=end.column() {
            let expected = table
                .and_then(|t| t.columns.get(fields.len()))
                .map(|c| c.name.as_str());
            let name = if headers == 0 {
                expected.ok_or_else(|| invalid("missing table column"))?
            } else {
                let Some(CellValue::Text(text)) =
                    self.effective_value(sheet, CellAddr::new(start.row(), col)?)
                else {
                    return Err(invalid("missing text header"));
                };
                if expected.is_some_and(|s| s != text.trim()) {
                    return Err(invalid("renamed table header"));
                }
                text.trim()
            };
            label(name)?;
            if !unique.insert(name.to_lowercase()) {
                return Err(invalid("duplicate header"));
            }
            fields.push(name.to_owned());
        }
        if !pivot.headers.is_empty() && fields != pivot.headers {
            return Err(invalid("source fields changed"));
        }
        def.validate_formats(&fields)?;
        let mut records = Vec::with_capacity(count);
        let mut bytes = 0;
        let mut fingerprint = Fingerprint::default();
        fingerprint.add(self.sheets[sheet].name().as_bytes());
        fingerprint.add(&[u8::from(self.date_1904())]);
        fingerprint.add(format!("{start}:{end}").as_bytes());
        fingerprint.add(table.map_or("", |t| t.name.as_str()).as_bytes());
        for field in &fields {
            fingerprint.add(field.as_bytes());
        }
        bound(def.dimensions().count(), 16, "axis fields")?;
        let mut categories = vec![None; width];
        for field in def.dimensions() {
            let i = fields
                .iter()
                .position(|name| name == field)
                .ok_or_else(|| invalid("missing field"))?;
            categories[i] = Some(BTreeSet::new());
        }
        let mut distinct = vec![BTreeSet::new(); width];
        let mut source_spellings = Vec::new();
        for row in first..=last {
            let mut record = Vec::with_capacity(width);
            for col in start.column()..=end.column() {
                let addr = CellAddr::new(row, col)?;
                let v = self
                    .effective_value(sheet, addr)
                    .unwrap_or(&CellValue::Empty);
                if let CellValue::Text(s) = v {
                    bytes += s.len();
                    bound(bytes, MAX_XML_BYTES, "source text")?;
                }
                let i = record.len();
                let item = Item::raw(v.clone());
                // The physical cache still stores exact source values.
                distinct[i].insert(item.clone());
                bound(distinct[i].len(), MAX_ITEMS, "field items")?;
                if let Some(formula) = self.cell(sheet, addr).and_then(|c| c.formula.as_ref()) {
                    fingerprint.add(formula.as_bytes());
                } else {
                    fingerprint.add(&[]);
                }
                fingerprint.value(v);
                // Feed one spelling per field to both the rollup and calculated
                // item formulas, which reference the displayed name exactly.
                if let (Some(set), CellValue::Text(_)) = (&mut categories[i], v) {
                    let caption = item.canonical(set);
                    if caption.value() != v {
                        source_spellings.push((records.len(), i, v));
                    }
                    record.push(caption.value().clone());
                } else {
                    record.push(v.clone());
                }
            }
            records.push(record);
        }
        // A calculated member must not shadow a source or another calculation.
        bound(def.calculated_items.len(), 32, "calculated items")?;
        for calc in &def.calculated_items {
            if let Some(i) = fields.iter().position(|f| f == &calc.field) {
                label(&calc.name)?;
                let item = Item::new(CellValue::Text(calc.name.clone()))?;
                if item.pivot_match(&distinct[i]).is_some() {
                    return Err(invalid("ambiguous calculated item"));
                }
                distinct[i].insert(item);
            }
        }
        drop(distinct);
        drop(categories);
        let mut result = PivotSnapshot {
            definition: PivotDefinition {
                sheet: destination.name().to_owned(),
                ..def.clone()
            },
            version,
            fingerprint: fingerprint.0,
            fields,
            records,
            items: BTreeMap::new(),
            available: BTreeMap::new(),
            grid: BTreeMap::new(),
            display: BTreeMap::new(),
            formats: display::Formats::default(),
            end: def.anchor,
        };
        aggregate::populate(self, def, &mut result)?;
        // Source stability checks compare records exactly across recalculations.
        for (row, col, original) in source_spellings {
            result.records[row][col] = original.clone();
        }
        display::render(self, index, &mut result)?;
        bound(
            retained + width * count + result.display.len(),
            2_000_000,
            "workbook cache cells",
        )?;
        package::check_size(self, pivot, &result)?;
        Ok(result)
    }

    pub(crate) fn shift_pivots(&mut self, index: usize, edit: GridEdit) -> Result<()> {
        let name = self.sheets[index].name();
        for pivot in &mut self.meta.pivots {
            let def = &mut pivot.definition;
            if sheet_names_equal(&def.sheet, name) {
                let a = def.anchor;
                let point = if edit.is_rows() { a.row() } else { a.column() };
                let (next, _) = shift(point, point, edit)?
                    .ok_or_else(|| Error::Conflict("deleted pivot anchor".into()))?;
                def.anchor = if edit.is_rows() {
                    CellAddr::new(next, a.column())?
                } else {
                    CellAddr::new(a.row(), next)?
                };
            }
            if let PivotSource::Range { sheet, start, end } = &mut def.source {
                if !sheet_names_equal(sheet, name) {
                    continue;
                }
                let (a, b) = if edit.is_rows() {
                    (start.row(), end.row())
                } else {
                    (start.column(), end.column())
                };
                if let Some((lo, hi)) = shift(a, b, edit)? {
                    if edit.is_rows() {
                        if matches!(edit, GridEdit::DeleteRows { .. })
                            && edit.at() <= a
                            && edit.end() >= a
                        {
                            def.source = PivotSource::Deleted;
                            continue;
                        }
                        *start = CellAddr::new(lo, start.column())?;
                        *end = CellAddr::new(hi, end.column())?;
                    } else {
                        *start = CellAddr::new(start.row(), lo)?;
                        *end = CellAddr::new(end.row(), hi)?;
                    }
                } else {
                    def.source = PivotSource::Deleted;
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn shift(a: u32, b: u32, edit: GridEdit) -> Result<Option<(u32, u32)>> {
    match edit {
        GridEdit::DeleteRows { .. } | GridEdit::DeleteColumns { .. } => {
            Ok(shift_range_for_delete(a, b, edit.at(), edit.count()))
        }
        _ => shift_range_for_insert(
            a,
            b,
            edit.at(),
            edit.count(),
            edit.limit(),
            edit.axis_name(),
        )
        .map(Some),
    }
}

/// FNV-1a over length-framed, typed inputs. Diagnostic only. Never a freshness gate.
struct Fingerprint(u64);
impl Default for Fingerprint {
    fn default() -> Self {
        Self(0xcbf29ce484222325)
    }
}
impl Fingerprint {
    fn value(&mut self, v: &CellValue) {
        match v {
            CellValue::Empty => self.add(b"m"),
            CellValue::Boolean(b) => self.add(&[b'b', u8::from(*b)]),
            CellValue::Number(n) => {
                self.add(b"n");
                self.add(&n.to_le_bytes());
            }
            CellValue::Date(d) => {
                self.add(b"d");
                self.add(&d.serial().to_le_bytes());
            }
            CellValue::Error(e) => {
                self.add(b"e");
                self.add(e.as_bytes());
            }
            CellValue::Text(s) => {
                self.add(b"s");
                self.add(s.as_bytes());
            }
        }
    }

    fn add(&mut self, value: &[u8]) {
        for byte in (value.len() as u64).to_le_bytes().iter().chain(value) {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charts::{ChartDefinition, ChartSnapshot, ChartSource, PlotValue};
    use CellValue::{Number, Text};

    fn current(book: &Workbook) -> Result<&PivotSnapshot> {
        book.pivot("Sales")
            .and_then(PivotTable::current)
            .ok_or_else(|| invalid("missing sales snapshot"))
    }

    fn sales() -> Result<(Workbook, PivotDefinition)> {
        let mut book = Workbook::with_sheet_name("Data")?;
        book.add_sheet("Report")?;
        for (row, region, amount) in [
            (1, "Region", Text("Amount".into())),
            (2, "East", Number(10.0)),
            (3, "EAST", Number(20.0)),
        ] {
            book.set_cell_value(0, CellAddr::new(row, 1)?, Text(region.into()))?;
            book.set_cell_value(0, CellAddr::new(row, 2)?, amount)?;
        }
        let source = PivotSource::Range {
            sheet: "Data".into(),
            start: CellAddr::new(1, 1)?,
            end: CellAddr::new(3, 2)?,
        };
        let mut def = PivotDefinition::new("Sales", source, "Report", CellAddr::new(1, 1)?);
        def.rows.push("Region".into());
        def.values.push(("Amount".into(), TotalsRowFunction::Sum));
        Ok((book, def))
    }

    fn charted_sales() -> Result<Workbook> {
        let (mut book, def) = sales()?;
        book.add_pivot(def)?;
        book.add_chart(ChartDefinition::new(
            "By region",
            "Report",
            CellAddr::from_a1("D1")?,
            ChartSource::Pivot("Sales".into()),
        ))?;
        Ok(book)
    }

    fn sales_chart(book: &Workbook) -> Result<&ChartSnapshot> {
        let chart = book.charts()[0]
            .current()
            .ok_or_else(|| invalid("missing sales chart"))?;
        assert_eq!(chart.version, current(book)?.version);
        Ok(chart)
    }

    #[test]
    fn iteration_change_withholds_unlinked_pivot_until_refresh() -> Result<()> {
        let mut book = charted_sales()?;
        let input = CellAddr::from_a1("B2")?;
        book.set_formula(0, input, "B2*0+5")?;
        let mut other = book.pivot("Sales").unwrap().definition().clone();
        other.name = "Unlinked".into();
        other.anchor = CellAddr::from_a1("A6")?;
        book.add_pivot(other)?;
        book.refresh_pivot("Unlinked")?;
        let first = book.pivot("Unlinked").unwrap().current().unwrap().clone();
        assert_eq!(first.records[0][1], CellValue::Error("#VALUE!".into()));

        book.set_iteration_settings(crate::IterationSettings {
            iterate: true,
            ..Default::default()
        })?;
        book.recalculate_incremental()?;
        assert_eq!(book.effective_value(0, input), Some(&Number(5.0)));
        assert_eq!(
            sales_chart(&book)?.series[0].points[0].value,
            PlotValue::Number(25.0)
        );
        let pivot = book.pivot("Unlinked").unwrap();
        assert!(pivot.stale() && pivot.current().is_none());
        assert_eq!(pivot.previous(), Some(&first));
        assert_eq!(pivot.version(), first.version);
        assert!(matches!(book.to_bytes(), Err(Error::Conflict(_))));

        book.refresh_pivot("Unlinked")?;
        let fresh = book.pivot("Unlinked").unwrap().current().unwrap();
        assert_eq!(fresh.grid[&(vec![], vec![])], [Number(25.0)]);
        assert_eq!(fresh.version, sales_chart(&book)?.version);
        book.to_bytes()?;
        Ok(())
    }

    #[test]
    fn chart_refresh_preserves_unlinked_pivot_until_explicit_refresh() -> Result<()> {
        let mut book = charted_sales()?;
        let mut other = book.pivot("Sales").unwrap().definition().clone();
        other.name = "Unlinked".into();
        other.anchor = CellAddr::from_a1("A6")?;
        book.add_pivot(other)?;
        book.refresh_pivot("Unlinked")?;
        let first = book.pivot("Unlinked").unwrap().current().unwrap().clone();
        book.recalculate()?;
        assert_eq!(book.pivot("Unlinked").unwrap().current(), Some(&first));
        assert!(sales_chart(&book)?.version > first.version);

        book.set_cell_value(0, CellAddr::from_a1("B2")?, Number(15.0))?;
        book.recalculate_incremental()?;
        let unlinked = book.pivot("Unlinked").unwrap();
        assert!(unlinked.stale() && unlinked.current().is_none());
        assert_eq!(unlinked.version(), first.version);
        assert_eq!(unlinked.previous(), Some(&first));
        assert_eq!(
            sales_chart(&book)?.series[0].points[0].value,
            PlotValue::Number(35.0)
        );
        assert!(matches!(book.to_bytes(), Err(Error::Conflict(_))));

        book.refresh_pivot("Unlinked")?;
        let fresh = book.pivot("Unlinked").unwrap().current().unwrap();
        assert_eq!(fresh.version, sales_chart(&book)?.version);
        assert_eq!(fresh.grid[&(vec![], vec![])], [Number(35.0)]);
        book.to_bytes()?;
        Ok(())
    }

    #[test]
    fn header_only_source_clears_chart_points_but_missing_header_fails_closed() -> Result<()> {
        let mut book = charted_sales()?;
        book.recalculate()?;
        assert_eq!(sales_chart(&book)?.series[0].points.len(), 1);
        book.delete_rows(0, 2, 2)?;
        book.recalculate_incremental()?;
        let empty = current(&book)?;
        assert!(empty.records.is_empty());
        assert_eq!(empty.grid.len(), 1);
        assert_eq!(empty.grid[&(vec![], vec![])], [Number(0.0)]);
        assert!(sales_chart(&book)?.series.is_empty());

        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        reopened.recalculate()?;
        assert!(sales_chart(&reopened)?.series.is_empty());
        let last_good = current(&reopened)?.clone();
        reopened.clear_cell(0, CellAddr::from_a1("B1")?)?;
        assert!(matches!(
            reopened.refresh_pivot("Sales"),
            Err(Error::Invalid(reason)) if reason == "pivot: missing text header"
        ));
        let failed = reopened.pivot("Sales").unwrap();
        assert!(failed.current().is_none());
        assert_eq!(failed.previous(), Some(&last_good));
        assert!(reopened.charts()[0].current().is_none());
        assert!(matches!(reopened.to_bytes(), Err(Error::Conflict(_))));
        Ok(())
    }

    #[test]
    fn chart_uses_decimal_ties_rounded_per_record_before_summing() -> Result<()> {
        let mut book = charted_sales()?;
        for cell in ["B2", "B3"] {
            book.set_formula(0, CellAddr::from_a1(cell)?, "ROUND(C2,2)")?;
        }
        for (input, rounded, total) in [(1.005, 1.01, 2.02), (-1.005, -1.01, -2.02)] {
            book.set_cell_value(0, CellAddr::from_a1("C2")?, Number(input))?;
            book.recalculate_incremental()?;
            let pivot = current(&book)?;
            assert_eq!(pivot.records[0][1], Number(rounded));
            assert_eq!(pivot.records[1][1], Number(rounded));
            assert_eq!(pivot.grid[&(vec![], vec![])], [Number(total)]);
            let chart = sales_chart(&book)?;
            assert_eq!(chart.series[0].points[0].value, PlotValue::Number(total));
            let series = chart.series.clone();
            book.recalculate()?;
            assert_eq!(sales_chart(&book)?.series, series);
        }
        Ok(())
    }

    fn presentation(caption: &str, num_fmt_id: Option<u16>) -> PivotFieldFormat {
        PivotFieldFormat {
            caption: Some(caption.into()),
            num_fmt_id,
        }
    }

    #[test]
    fn captions_and_formats_follow_each_measure_through_refresh_and_reopen() -> Result<()> {
        let (mut book, mut def) = sales()?;
        let total = CellAddr::from_a1("B3")?;
        book.set_number_format(0, CellAddr::from_a1("B2")?, "0.0000")?;
        book.set_cell_format(1, total, &crate::CellFormat::general().with_bold())?;
        def.cache_fields
            .insert("Region".into(), presentation("Area", None));
        def.pivot_fields
            .insert("Region".into(), presentation("Area & <zone>", None));
        def.values
            .push(("Amount".into(), TotalsRowFunction::Average));
        def.data_fields
            .insert(0, presentation("Net \"sales\"", Some(164)));
        def.data_fields.insert(1, presentation("Share", Some(10)));
        book.add_pivot(def.clone())?;
        book.refresh_pivot("Sales")?;
        let s = current(&book)?;
        assert_eq!(s.fields, ["Region", "Amount"]);
        assert_eq!(s.display[&def.anchor], Text("Area & <zone>".into()));
        assert_eq!(
            s.display[&CellAddr::from_a1("B1")?],
            Text("Net \"sales\"".into())
        );
        assert_eq!(s.display[&CellAddr::from_a1("C1")?], Text("Share".into()));
        assert_eq!(s.grid[&(vec![], vec![])], [Number(30.0), Number(15.0)]);
        assert_eq!(s.display_number_format(total), Some("0.0000"));
        assert_eq!(s.display_number_format(s.end), Some("0.00%"));
        let mut copy = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(copy.pivot_tables()[0].definition(), &def);
        let style = copy.cell_format(1, total).expect("saved total");
        assert!(style.bold);
        assert_eq!(style.number_format, "0.0000");
        assert_eq!(
            copy.cell_format(1, s.end)
                .expect("saved average")
                .number_format,
            "0.00%"
        );
        assert_eq!(
            book.cell_format(1, total).expect("original").number_format,
            "General"
        );
        copy.set_cell_value(0, CellAddr::from_a1("B3")?, Number(40.0))?;
        copy.refresh_pivot("Sales")?;
        assert_eq!(current(&copy)?.display[&total], Number(50.0));
        assert_eq!(current(&copy)?.display_number_format(total), Some("0.0000"));
        Ok(())
    }

    #[test]
    fn grouped_column_and_source_formats_remain_independent() -> Result<()> {
        let (mut book, mut def) = sales()?;
        def.columns.push("Amount".into());
        def.groups.insert(
            "Amount".into(),
            Grouping::Numeric {
                origin: 0.0,
                width: 10.0,
            },
        );
        def.pivot_fields
            .insert("Amount".into(), presentation("Revenue", Some(4)));
        def.pivot_fields
            .insert("Amount (group)".into(), presentation("Band", Some(14)));
        book.add_pivot(def.clone())?;
        book.refresh_pivot("Sales")?;
        let mut copy = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(copy.pivot_tables()[0].definition(), &def);
        copy.refresh_pivot("Sales")?;
        let s = current(&copy)?;
        assert_eq!(s.display[&def.anchor], Text("Band".into()));
        assert_eq!(
            s.display[&CellAddr::from_a1("B2")?],
            Text("sum of Revenue".into())
        );
        let item = CellAddr::from_a1("B1")?;
        assert_eq!(s.display_number_format(item), Some("mm-dd-yy"));
        assert!(matches!(s.display[&item], CellValue::Date(d) if d.serial() == 10.0));
        assert_eq!(s.display_number_format(s.end), Some("#,##0.00"));
        assert_eq!(s.display[&s.end], Number(30.0));
        Ok(())
    }

    #[test]
    fn invalid_field_overrides_cannot_replace_a_good_snapshot() -> Result<()> {
        let (mut book, def) = sales()?;
        book.add_pivot(def.clone())?;
        book.refresh_pivot("Sales")?;
        for (i, format) in [
            (0, presentation(" ", None)),
            (0, presentation(&"é".repeat(513), None)),
            (0, presentation("Amount", Some(164))),
            (1, presentation("Missing", Some(0))),
        ] {
            let mut broken = def.clone();
            broken.data_fields.insert(i, format);
            book.update_pivot(broken)?;
            assert!(book.refresh_pivot("Sales").is_err());
            let p = &book.pivot_tables()[0];
            assert!(p.current().is_none());
            assert_eq!(p.previous().expect("previous").definition, def);
            assert_eq!(p.version(), 1);
            assert!(book.to_bytes().is_err());
        }
        Ok(())
    }

    #[test]
    fn case_variants_share_one_category_and_selection_after_reopen() -> Result<()> {
        let (mut book, mut def) = sales()?;
        let east = Item::new(Text("East".into()))?;
        let lower = Item::new(Text("east".into()))?;
        book.add_pivot(def.clone())?;
        book.refresh_pivot("Sales")?;
        let snapshot = current(&book)?;
        assert_eq!(snapshot.items["Region"], [east.clone()].into());
        assert_eq!(snapshot.available["Region"], snapshot.items["Region"]);
        assert_eq!(snapshot.grid.len(), 2);
        assert_eq!(snapshot.grid[&(vec![east.clone()], vec![])], [Number(30.0)]);
        assert_eq!(snapshot.display[&CellAddr::new(2, 1)?], Text("East".into()));
        assert_eq!(snapshot.records[1][0], Text("EAST".into()));

        def.filters
            .insert("Region".into(), Selection::Include([lower].into()));
        book.update_pivot(def.clone())?;
        book.refresh_pivot("Sales")?;
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        reopened.refresh_pivot("Sales")?;
        let snapshot = current(&reopened)?;
        assert_eq!(snapshot.grid[&(vec![east], vec![])], [Number(30.0)]);
        def.slicers.insert(
            "Region".into(),
            Selection::Exclude([Item::new(Text("EAST".into()))?].into()),
        );
        reopened.update_pivot(def)?;
        reopened.refresh_pivot("Sales")?;
        let snapshot = current(&reopened)?;
        assert_eq!(snapshot.grid.len(), 1);
        assert_eq!(snapshot.grid[&(vec![], vec![])], [Number(0.0)]);
        Ok(())
    }

    #[test]
    fn calculated_members_use_all_variants_and_cannot_shadow_them() -> Result<()> {
        let (mut book, mut def) = sales()?;
        def.calculated_items.push(CalculatedItem {
            field: "Region".into(),
            name: "Double".into(),
            formula: "East*2".into(),
        });
        book.add_pivot(def.clone())?;
        book.refresh_pivot("Sales")?;
        let snapshot = current(&book)?;
        let double = Item::new(Text("Double".into()))?;
        assert_eq!(snapshot.grid[&(vec![double], vec![])], [Number(60.0)]);
        def.calculated_items[0].name = "east".into();
        book.update_pivot(def)?;
        assert!(book.refresh_pivot("Sales").is_err());
        Ok(())
    }

    #[test]
    fn pivot_selection_folds_unicode_but_model_keys_stay_exact() -> Result<()> {
        let upper = Item::new(Text("ÉTÉ".into()))?;
        let lower = Item::new(Text("été".into()))?;
        assert_ne!(upper, lower);
        let selection = Selection::Include([upper].into());
        assert!(selection.allows(&lower));
        assert!(!selection.allows(&Item::new(Text("été ".into()))?));
        assert!(!selection.allows(&Item::new(Text("ete".into()))?));
        Ok(())
    }
}
