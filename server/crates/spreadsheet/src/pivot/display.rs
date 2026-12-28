//! Worksheet cells within the OOXML location are a *display cache*. Keep
//! them outside the calculation graph. Only project them into a save copy.
use super::*;
use crate::{Cell, DEFAULT_DATE_FORMAT};

/// Resolve only referenced IDs, including unused fields. StyleTable exposes
/// codes by cell style index, so read the workbook's actual numFmts collection
/// (including append-only additions) for direct number format references.
fn resolve_formats<'a>(
    book: &Workbook,
    fields: impl Iterator<Item = &'a PivotFieldFormat>,
) -> Result<BTreeMap<u16, String>> {
    let mut needed: BTreeSet<_> = fields.filter_map(|f| f.num_fmt_id).collect();
    let mut codes = BTreeMap::new();
    if needed.is_empty() {
        return Ok(codes);
    }
    let xml = book.styles.render()?;
    let doc = crate::xml::parse_xml(&xml, "xl/styles.xml")?;
    let ns = crate::xml::MAIN_NS;
    if let Some(formats) = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name((ns, "numFmts")))
    {
        for node in formats
            .children()
            .filter(|n| n.has_tag_name((ns, "numFmt")))
        {
            let Some(id) = node
                .attribute("numFmtId")
                .and_then(|s| s.trim().parse::<u16>().ok())
            else {
                continue;
            };
            if needed.remove(&id) {
                let code = node
                    .attribute("formatCode")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| invalid("empty number format"))?;
                bound(
                    code.len(),
                    crate::styles::MAX_FORMAT_CODE_BYTES,
                    "number format bytes",
                )?;
                codes.insert(id, code.to_owned());
            }
        }
    }
    for id in needed {
        let code = crate::format::builtin_format_code(u32::from(id))
            .ok_or_else(|| invalid("unknown number format ID"))?;
        codes.insert(id, code.to_owned());
    }
    Ok(codes)
}

/// Store one format per axis level or measure, independent of grid size.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Formats {
    codes: BTreeMap<u16, String>,
    rows: Vec<Option<u16>>,
    columns: Vec<Option<u16>>,
    values: Vec<Option<u16>>,
}

impl Formats {
    fn new(book: &Workbook, d: &PivotDefinition) -> Result<Self> {
        let axis = |name: &String| d.field_format(name, true).num_fmt_id;
        Ok(Self {
            codes: resolve_formats(book, d.formats())?,
            rows: d.rows.iter().map(axis).collect(),
            columns: d.columns.iter().map(axis).collect(),
            values: d
                .values
                .iter()
                .enumerate()
                .map(|(i, (name, _))| {
                    d.data_fields
                        .get(&i)
                        .and_then(|f| f.num_fmt_id)
                        .or_else(|| d.field_format(name, false).num_fmt_id)
                })
                .collect(),
        })
    }

    fn id(&self, anchor: CellAddr, addr: CellAddr) -> Option<u16> {
        let row = addr.row().checked_sub(anchor.row())? as usize;
        let col = addr.column().checked_sub(anchor.column())? as usize;
        let left = self.rows.len().max(1);
        if col < left {
            return self.rows.get(col).copied().flatten();
        }
        if row < self.columns.len() {
            return self.columns[row];
        }
        self.values[(col - left).checked_rem(self.values.len())?]
    }
}

impl PivotSnapshot {
    /// Effective explicit format for a numeric display cell, including totals.
    pub fn display_number_format(&self, addr: CellAddr) -> Option<&str> {
        if self.formats.codes.is_empty() {
            return None;
        }
        match self.display.get(&addr)? {
            CellValue::Number(_) | CellValue::Date(_) => {
                let id = self.formats.id(self.definition.anchor, addr)?;
                self.formats.codes.get(&id).map(String::as_str)
            }
            _ => None,
        }
    }
}

fn intersects(a: CellAddr, b: CellAddr, c: CellAddr, d: CellAddr) -> bool {
    a.row() <= d.row() && b.row() >= c.row() && a.column() <= d.column() && b.column() >= c.column()
}

pub(super) fn overlaps_spill(
    spill: &crate::spill::SpillState,
    sheet: usize,
    anchor: CellAddr,
    end: CellAddr,
) -> bool {
    spill
        .ranges
        .values()
        .any(|range| range.sheet_index == sheet && intersects(range.anchor, range.end, anchor, end))
}

fn destination(book: &Workbook, index: usize, end: CellAddr) -> Result<usize> {
    let def = book.pivot_tables()[index].definition();
    let sheet = book
        .sheet_index(&def.sheet)
        .ok_or_else(|| invalid("missing report sheet"))?;
    // Check the full display rectangle on both refresh and save. Spill
    // followers are absent from the authored worksheet rows.
    if overlaps_spill(&book.calc.spill, sheet, def.anchor, end) {
        return Err(invalid("location overlaps array"));
    }
    let overlaps = |a, b| intersects(def.anchor, end, a, b);
    if book
        .tables()
        .iter()
        .any(|t| t.sheet_index == sheet && overlaps(t.start, t.end))
    {
        return Err(invalid("location overlaps table"));
    }
    for (i, p) in book.pivot_tables().iter().enumerate() {
        if let PivotSource::Range {
            sheet: name,
            start,
            end,
        } = &p.definition.source
        {
            if sheet_names_equal(name, &def.sheet) && overlaps(*start, *end) {
                return Err(invalid("location overlaps source"));
            }
        }
        if i != index && sheet_names_equal(&p.definition.sheet, &def.sheet) {
            let other = p
                .imported_end
                .or_else(|| p.current().map(|s| s.end))
                .unwrap_or(p.definition.anchor);
            if overlaps(p.definition.anchor, other) {
                return Err(invalid("overlapping pivot reports"));
            }
        }
    }
    Ok(sheet)
}

pub(crate) fn quarantine(book: &mut Workbook) -> Result<()> {
    resolve_formats(
        book,
        book.pivot_tables()
            .iter()
            .flat_map(|p| p.definition.formats()),
    )?;
    for i in 0..book.pivot_tables().len() {
        let p = &book.pivot_tables()[i];
        let a = p.definition.anchor;
        let b = p.imported_end.ok_or_else(|| invalid("missing location"))?;
        let sheet = destination(book, i, b)?;
        let rows = (b.row() - a.row() + 1) as usize;
        let cols = (b.column() - a.column() + 1) as usize;
        bound(rows.saturating_mul(cols), MAX_CELLS, "display area")?;
        let mut imported = BTreeMap::new();
        for (&row, data) in book.sheets[sheet].rows.range_mut(a.row()..=b.row()) {
            for (&col, cell) in data.cells.range_mut(a.column()..=b.column()) {
                if cell.is_formula() {
                    return Err(Error::Unsupported("formula in pivot display".into()));
                }
                if !cell.value.is_empty() {
                    imported.insert(
                        CellAddr::new(row, col)?,
                        std::mem::replace(&mut cell.value, CellValue::Empty),
                    );
                }
            }
            data.cells
                .retain(|col, c| *col < a.column() || *col > b.column() || c.style.is_some());
        }
        book.meta.pivots[i].imported_display = imported;
        book.meta.pivots[i].imported_end = None;
    }
    Ok(())
}

pub(crate) fn stage(book: &Workbook) -> Result<Workbook> {
    let mut staged = book.clone_without_undo();
    let mut derived = BTreeMap::new();
    for (index, p) in book.pivot_tables().iter().enumerate() {
        let s = p.current().ok_or_else(|| {
            Error::Conflict(format!(
                "pivot {:?} is stale, refresh before saving",
                p.definition.name
            ))
        })?;
        let sheet = destination(book, index, s.end)?;
        for (addr, v) in &s.display {
            let cells = &mut staged.sheets[sheet]
                .rows
                .entry(addr.row())
                .or_default()
                .cells;
            let cell = cells.entry(addr.column()).or_insert(Cell {
                value: CellValue::Empty,
                formula: None,
                cached: None,
                style: None,
            });
            if cell.is_formula() || !cell.value.is_empty() {
                return Err(invalid("occupied pivot location"));
            }
            // Quarantine retains formatting. Reconcile it only on the save copy.
            let code = s.display_number_format(*addr).or_else(|| match v {
                CellValue::Number(_) if staged.styles.is_date_style(cell.style) => Some("General"),
                CellValue::Date(_) if !staged.styles.is_date_style(cell.style) => {
                    Some(DEFAULT_DATE_FORMAT)
                }
                _ => None,
            });
            if let Some(code) = code {
                use std::collections::btree_map::Entry;
                cell.style = Some(match derived.entry((cell.style, code)) {
                    Entry::Occupied(e) => *e.get(),
                    Entry::Vacant(e) => {
                        let style = staged.styles.derive_number_format(cell.style, code)?;
                        if staged.styles.number_format(style) != Some(code) {
                            return Err(invalid("ambiguous number format"));
                        }
                        *e.insert(style)
                    }
                });
            }
            cell.value = v.clone();
        }
    }
    Ok(staged)
}

/// Lexicographic siblings, children before the subtotal for their prefix.
pub(crate) fn axes(grid: &PivotGrid, rows: bool) -> Vec<&[Item]> {
    let mut keys: Vec<_> = grid
        .keys()
        .map(|(r, c)| if rows { r.as_slice() } else { c.as_slice() })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    keys.sort_by(|a, b| {
        a.iter()
            .zip(*b)
            .find_map(|(x, y)| (x != y).then(|| x.cmp(y)))
            .unwrap_or_else(|| b.len().cmp(&a.len()))
    });
    keys
}

fn caption(key: &[Item], level: usize) -> CellValue {
    if let Some(v) = key.get(level) {
        // Date axes need real serials when a consumer rebuilds chart caches.
        match v.value() {
            value @ (CellValue::Number(_) | CellValue::Date(_)) => value.clone(),
            _ => CellValue::Text(v.caption()),
        }
    } else if key.len() == level {
        CellValue::Text(
            if level == 0 {
                "Grand Total"
            } else {
                "Subtotal"
            }
            .into(),
        )
    } else {
        CellValue::Empty
    }
}

pub(super) fn render(book: &Workbook, index: usize, s: &mut PivotSnapshot) -> Result<()> {
    let d = book.pivot_tables()[index].definition();
    s.formats = Formats::new(book, d)?;
    let rows = axes(&s.grid, true);
    let cols = axes(&s.grid, false);
    let top = d.columns.len() + 1;
    let left = d.rows.len().max(1);
    let height = top + rows.len();
    let width = left + cols.len() * d.values.len();
    bound(height.saturating_mul(width), MAX_CELLS, "display area")?;
    let addr =
        |r: usize, c: usize| CellAddr::new(d.anchor.row() + r as u32, d.anchor.column() + c as u32);
    s.end = addr(height - 1, width - 1)?;
    let sheet = destination(book, index, s.end)?;
    for (a, cell) in book.sheets[sheet].cells() {
        if intersects(a, a, d.anchor, s.end) && (cell.is_formula() || !cell.value.is_empty()) {
            return Err(Error::Conflict(
                "pivot would overwrite worksheet cells".into(),
            ));
        }
    }
    let mut bytes = 0;
    let mut title = |r, c, value: CellValue| -> Result<()> {
        if let CellValue::Text(text) = &value {
            crate::value::validate_text(text)?;
            bytes += text.len();
            bound(bytes, MAX_XML_BYTES, "display text")?;
        }
        if !value.is_empty() {
            s.display.insert(addr(r, c)?, value);
        }
        Ok(())
    };
    for (i, name) in d.rows.iter().enumerate() {
        let text = d
            .field_format(name, true)
            .caption
            .unwrap_or_else(|| name.clone());
        title(top - 1, i, CellValue::Text(text))?;
    }
    for (level, name) in d.columns.iter().enumerate() {
        if let Some(text) = d.field_format(name, true).caption {
            title(level, left - 1, CellValue::Text(text))?;
        }
    }
    for (i, key) in rows.iter().enumerate() {
        for level in 0..left {
            title(top + i, level, caption(key, level))?;
        }
    }
    let captions: Vec<_> = (0..d.values.len()).map(|j| d.data_caption(j)).collect();
    for (i, key) in cols.iter().enumerate() {
        for (j, text) in captions.iter().enumerate() {
            let col = left + i * d.values.len() + j;
            for level in 0..d.columns.len() {
                title(level, col, caption(key, level))?;
            }
            title(top - 1, col, CellValue::Text(text.clone()))?;
        }
    }
    let row_pos: BTreeMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, top + i))
        .collect();
    let col_pos: BTreeMap<_, _> = cols
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, left + i * d.values.len()))
        .collect();
    for ((r, c), values) in &s.grid {
        for (j, v) in values.iter().enumerate() {
            s.display.insert(
                addr(row_pos[r.as_slice()], col_pos[c.as_slice()] + j)?,
                v.clone(),
            );
        }
    }
    // Match Workbook::set_number_format without changing the aggregation
    // grid, source records or any authored worksheet cells.
    if !s.formats.codes.is_empty() {
        let dates: BTreeSet<_> = s
            .formats
            .codes
            .iter()
            .filter_map(|(&id, code)| crate::format::is_date_format_code(code).then_some(id))
            .collect();
        for (&address, value) in &mut s.display {
            let Some(id) = s.formats.id(d.anchor, address) else {
                continue;
            };
            match (&*value, dates.contains(&id)) {
                (CellValue::Number(n), true) => {
                    *value =
                        CellValue::Date(ExcelDate::from_workbook_serial(*n, book.date_1904())?);
                }
                (CellValue::Date(day), false) => *value = CellValue::Number(day.serial()),
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_rechecks_the_entire_display_even_if_the_pivot_looks_current() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Data")?;
        let start = CellAddr::from_a1("A1")?;
        let end = CellAddr::from_a1("A2")?;
        book.set_cell_value(0, start, CellValue::Text("Amount".into()))?;
        book.set_cell_value(0, end, CellValue::Number(42.0))?;
        let source = PivotSource::Range {
            sheet: "Data".into(),
            start,
            end,
        };
        let anchor = CellAddr::from_a1("C2")?;
        let mut def = PivotDefinition::new("Summary", source, "Data", anchor);
        def.values.push(("Amount".into(), TotalsRowFunction::Sum));
        book.add_pivot(def)?;
        book.refresh_pivot("Summary")?;

        // Simulate a missed invalidation. Only the empty top-left corner
        // overlaps, so checking individual projected cells would miss it.
        book.set_formula(0, CellAddr::from_a1("C1")?, "SEQUENCE(2)")?;
        book.recalculate()?;
        book.meta.pivots[0].stale = false;
        let snapshot = book.meta.pivots[0].current().expect("current snapshot");
        assert!(!snapshot.display.contains_key(&anchor));
        assert!(book.is_spilled_cell(0, anchor));
        assert!(matches!(
            book.to_bytes(),
            Err(Error::Invalid(reason)) if reason.contains("location overlaps array")
        ));
        Ok(())
    }
}
