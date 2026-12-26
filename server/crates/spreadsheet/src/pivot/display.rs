//! Worksheet cells within the OOXML location are a *display cache*. Keep
//! them outside the calculation graph. Only project them into a save copy.
use super::*;
use crate::{Cell, DEFAULT_DATE_FORMAT};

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
            cell.style = match v {
                CellValue::Number(_) if staged.styles.is_date_style(cell.style) => {
                    Some(staged.styles.derive_number_format(cell.style, "General")?)
                }
                CellValue::Date(_) if !staged.styles.is_date_style(cell.style) => Some(
                    staged
                        .styles
                        .derive_number_format(cell.style, DEFAULT_DATE_FORMAT)?,
                ),
                _ => cell.style,
            };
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
        title(top - 1, i, CellValue::Text(name.clone()))?;
    }
    for (i, key) in rows.iter().enumerate() {
        for level in 0..left {
            title(top + i, level, caption(key, level))?;
        }
    }
    for (i, key) in cols.iter().enumerate() {
        for (j, (name, f)) in d.values.iter().enumerate() {
            let col = left + i * d.values.len() + j;
            for level in 0..d.columns.len() {
                title(level, col, caption(key, level))?;
            }
            title(
                top - 1,
                col,
                CellValue::Text(format!("{} of {name}", f.as_xml())),
            )?;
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
