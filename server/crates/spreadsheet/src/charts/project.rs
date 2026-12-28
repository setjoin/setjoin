//! Read only calculated cells and typed C06 results. Cache indices are source
//! offsets, so hiding one record cannot shift the labels on following points.
use super::*;
use crate::pivot::{display::axes, Item, PivotSnapshot};
use crate::xml::{escape_attr, parse_xml};
use crate::{CellValue, Sheet};

fn number(value: &CellValue) -> Option<f64> {
    match value {
        CellValue::Number(n) => Some(*n),
        CellValue::Date(d) => Some(d.serial()),
        _ => None,
    }
}

fn caption(book: &Workbook, v: &CellValue, axis: AxisType) -> Result<String> {
    let text = match v {
        CellValue::Empty => String::new(),
        CellValue::Text(s) | CellValue::Error(s) if axis == AxisType::Category => {
            label(s)?;
            s.clone()
        }
        CellValue::Boolean(b) if axis == AxisType::Category => {
            if *b { "TRUE" } else { "FALSE" }.into()
        }
        _ => {
            let n = number(v).ok_or_else(|| invalid("non-numeric coordinate"))?;
            if axis == AxisType::Date
                || (axis == AxisType::Category && matches!(v, CellValue::Date(_)))
            {
                let (y, m, d) = book.serial_day(n)?;
                format!("{y:04}-{m:02}-{d:02}")
            } else {
                n.to_string()
            }
        }
    };
    Ok(text)
}

fn hidden_columns(sheet: &Sheet) -> Result<Vec<bool>> {
    let layout = &sheet.layout;
    let Some((_, raw)) = layout.before_data.iter().find(|(name, _)| name == "cols") else {
        return Ok(Vec::new());
    };
    // The preserved fragment can use prefixes declared on the worksheet.
    let mut xml = String::from("<worksheet");
    for (name, uri) in &layout.root_attrs {
        if name == "xmlns" || name.starts_with("xmlns:") {
            xml.push_str(&format!(r#" {name}="{}""#, escape_attr(uri)));
        }
    }
    xml.push('>');
    xml.push_str(raw);
    xml.push_str("</worksheet>");
    let doc = parse_xml(&xml, "chart source columns")?;
    let cols = doc
        .root_element()
        .first_element_child()
        .ok_or_else(|| invalid("missing column definitions"))?;

    // Count range boundaries so even overlapping full-width spans take
    // linear work in the number of definitions plus the worksheet width.
    let mut changes = vec![0i32; CellAddr::MAX_COLUMN as usize + 2];
    for col in cols.children().filter(|n| n.tag_name().name() == "col") {
        let hidden = col.attribute("hidden").unwrap_or("0").trim();
        match hidden.to_ascii_lowercase().as_str() {
            "0" | "false" | "off" => continue,
            "1" | "true" | "on" => {}
            _ => return Err(invalid("invalid column visibility")),
        }
        let endpoint = |name: &str| {
            col.attribute(name)
                .and_then(|v| v.trim().parse::<u32>().ok())
                .filter(|v| (1..=CellAddr::MAX_COLUMN).contains(v))
                .ok_or_else(|| invalid("invalid hidden column range"))
        };
        let first = endpoint("min")?;
        let last = endpoint("max")?;
        if first > last {
            return Err(invalid("reversed hidden column range"));
        }
        changes[first as usize] += 1;
        changes[last as usize + 1] -= 1;
    }
    let mut active = 0;
    Ok(changes
        .into_iter()
        .map(|delta| {
            active += delta;
            active > 0
        })
        .collect())
}

struct Projection<'a> {
    book: &'a Workbook,
    def: &'a ChartDefinition,
    hidden_columns: &'a mut [Option<Vec<bool>>],
    text_bytes: usize,
}

impl Projection<'_> {
    fn hidden(&mut self, sheet: usize, addr: CellAddr) -> Result<bool> {
        let source = &self.book.sheets[sheet];
        let cache = &mut self.hidden_columns[sheet];
        let columns = match cache {
            Some(columns) => columns,
            None => cache.insert(hidden_columns(source)?),
        };
        Ok(source.rows.get(&addr.row()).is_some_and(|r| r.hidden)
            || columns.get(addr.column() as usize) == Some(&true))
    }

    fn push(
        &mut self,
        series: &mut SeriesSnapshot,
        index: usize,
        category: String,
        x: Option<f64>,
        y: &CellValue,
    ) -> Result<()> {
        let value = match y {
            CellValue::Empty => match self.def.empty_cells {
                EmptyCells::Gap => PlotValue::Gap,
                EmptyCells::Connect => PlotValue::Connect,
                EmptyCells::Zero => PlotValue::Number(0.0),
            },
            CellValue::Error(s) => PlotValue::Error(s.clone()),
            // Text (including a formula returning "") isn't an empty cell.
            _ => PlotValue::Number(number(y).unwrap_or(0.0)),
        };
        let flags = self.def.labels;
        let mut parts = Vec::new();
        if let PlotValue::Number(n) = value {
            if flags.series {
                parts.push(series.name.clone());
            }
            if flags.category {
                parts.push(category.clone());
            }
            if flags.value {
                parts.push(n.to_string());
            }
        }
        let text = (!parts.is_empty()).then(|| parts.join(", "));
        if let Some(s) = &text {
            label(s)?;
        }
        self.text_bytes += category.len() + text.as_ref().map_or(0, String::len);
        bound(self.text_bytes, 2 * 1024 * 1024, "label data")?;
        series.points.push(ChartPoint {
            index,
            category,
            x,
            value,
            label: text,
        });
        Ok(())
    }

    fn standard(&mut self, s: &ChartSeries) -> Result<SeriesSnapshot> {
        let book = self.book;
        let sheet = |r: &ChartRange| {
            book.sheet_index(&r.sheet)
                .ok_or_else(|| invalid("missing sheet"))
        };
        let cell = |i, a| book.effective_value(i, a).unwrap_or(&CellValue::Empty);
        let name = match &s.name {
            SeriesName::Literal(name) => name.clone(),
            SeriesName::Cell(r) => caption(book, cell(sheet(r)?, r.start), AxisType::Category)?,
        };
        let mut series = SeriesSnapshot {
            name,
            points: vec![],
            count: s.values.count()?,
            category_formula: s.categories.formula(),
            value_formula: s.values.formula(),
        };
        let xs = sheet(&s.categories)?;
        let ys = sheet(&s.values)?;
        for i in 0..series.count {
            let xa = s.categories.at(i)?;
            let ya = s.values.at(i)?;
            if self.def.plot_visible_only && (self.hidden(xs, xa)? || self.hidden(ys, ya)?) {
                continue;
            }
            let x = cell(xs, xa);
            self.push(
                &mut series,
                i,
                caption(book, x, self.def.x_axis)?,
                number(x),
                cell(ys, ya),
            )?;
        }
        Ok(series)
    }

    fn path(&self, items: &[Item], axis: AxisType) -> Result<String> {
        if items.is_empty() {
            return Ok("Grand Total".into());
        }
        let mut text = String::new();
        for item in items {
            if !text.is_empty() {
                text.push_str(" / ");
            }
            if item.value().is_empty() {
                text.push_str("(blank)");
            } else {
                text.push_str(&caption(self.book, item.value(), axis)?);
            }
            label(&text)?;
        }
        Ok(text)
    }

    fn pivot(&mut self, p: &PivotSnapshot) -> Result<Vec<SeriesSnapshot>> {
        let d = &p.definition;
        let sheet = self
            .book
            .sheet_index(&d.sheet)
            .ok_or_else(|| invalid("missing report"))?;
        let axis = self.def.x_axis;
        if axis == AxisType::Date && d.rows.len() != 1 {
            return Err(invalid("date axis requires one pivot row field"));
        }
        // Keep the display order and offsets, excluding subtotal/grand-total
        // paths on populated axes. The empty axis itself is one aggregate.
        let rows: Vec<_> = axes(&p.grid, true)
            .into_iter()
            .enumerate()
            .filter(|(_, r)| r.len() == d.rows.len())
            .map(|(i, r)| (d.anchor.row() + d.columns.len() as u32 + 1 + i as u32, r))
            .collect();
        let cols: Vec<_> = axes(&p.grid, false)
            .into_iter()
            .enumerate()
            .filter(|(_, c)| c.len() == d.columns.len())
            .collect();
        let n = cols.len() * d.values.len();
        bound(n, MAX_SERIES, "pivot series")?;
        bound(n.saturating_mul(rows.len()), MAX_POINTS, "pivot points")?;
        if rows.is_empty() || cols.is_empty() {
            return Ok(vec![]);
        }
        let left = d.anchor.column() + d.rows.len().max(1) as u32;
        let categories = column_formula(&d.sheet, left - 1, &rows)?;
        let mut series = vec![];
        for (i, key) in cols {
            for (j, (field, function)) in d.values.iter().enumerate() {
                let col = left + (i * d.values.len() + j) as u32;
                let mut name = format!("{} of {field}", function.as_xml());
                if !key.is_empty() {
                    name = format!("{} / {name}", self.path(key, AxisType::Category)?);
                }
                label(&name)?;
                let mut s = SeriesSnapshot {
                    name,
                    points: vec![],
                    count: rows.len(),
                    category_formula: categories.clone(),
                    value_formula: column_formula(&d.sheet, col, &rows)?,
                };
                for (index, &(row, path)) in rows.iter().enumerate() {
                    let value = CellAddr::new(row, col)?;
                    if self.def.plot_visible_only
                        && (self.hidden(sheet, CellAddr::new(row, left - 1)?)?
                            || self.hidden(sheet, value)?)
                    {
                        continue;
                    }
                    let y = p.display.get(&value).unwrap_or(&CellValue::Empty);
                    let x = path.last().and_then(|item| number(item.value()));
                    self.push(&mut s, index, self.path(path, axis)?, x, y)?;
                }
                series.push(s);
            }
        }
        Ok(series)
    }
}

// A nested pivot can have subtotal rows between leaf runs. Use an Excel
// reference union so the plotted range never silently includes those totals.
fn column_formula(sheet: &str, col: u32, rows: &[(u32, &[Item])]) -> Result<String> {
    let mut ranges = vec![];
    let mut bytes = 2;
    let mut first = 0;
    for (i, (row, _)) in rows.iter().enumerate() {
        if rows.get(i + 1).is_some_and(|next| next.0 == row + 1) {
            continue;
        }
        let formula = ChartRange {
            sheet: sheet.into(),
            start: CellAddr::new(rows[first].0, col)?,
            end: CellAddr::new(*row, col)?,
        }
        .formula();
        bytes += formula.len() + 1;
        bound(bytes, 8192, "reference bytes")?;
        ranges.push(formula);
        first = i + 1;
    }
    let text = ranges.join(",");
    Ok(if ranges.len() > 1 {
        format!("({text})")
    } else {
        text
    })
}

pub(super) fn refresh(book: &mut Workbook) -> Result<()> {
    let version = book.meta.chart_version;
    let mut total = 0;
    let mut hidden_columns = vec![None; book.sheets.len()];
    for i in 0..book.charts().len() {
        let def = book.charts()[i].definition();
        let mut projection = Projection {
            book,
            def,
            hidden_columns: &mut hidden_columns,
            text_bytes: 0,
        };
        let series = match &def.source {
            ChartSource::Ranges(series) => series
                .iter()
                .map(|s| projection.standard(s))
                .collect::<Result<_>>()?,
            ChartSource::Pivot(name) => {
                let p = book
                    .pivot(name)
                    .and_then(|p| p.current())
                    .filter(|p| p.version == version)
                    .ok_or_else(|| invalid("stale pivot"))?;
                projection.pivot(p)?
            }
        };
        total += series.iter().map(|s| s.count).sum::<usize>();
        bound(total, MAX_BOOK_POINTS, "workbook points")?;
        book.meta.charts[i].snapshot = Some(Arc::new(ChartSnapshot { version, series }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn horizontal_chart(values: &str) -> Result<ChartDefinition> {
        Ok(ChartDefinition::new(
            "Sales",
            "Data",
            CellAddr::from_a1("E1")?,
            ChartSource::Ranges(vec![ChartSeries {
                name: SeriesName::Literal("Units".into()),
                categories: ChartRange::parse("Data!A1:C1")?,
                values: ChartRange::parse(values)?,
            }]),
        ))
    }

    #[test]
    fn horizontal_chart_preserves_source_indices_across_hidden_columns() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Data")?;
        for (col, label) in [(1, "A"), (2, "B"), (3, "C")] {
            book.set_cell_value(0, CellAddr::new(1, col)?, CellValue::Text(label.into()))?;
            book.set_cell_value(0, CellAddr::new(2, col)?, CellValue::Number(col.into()))?;
        }
        book.sheets[0].layout.before_data.push((
            "cols".into(),
            r#"<cols><col min="2" max="2" hidden="1"/></cols>"#.into(),
        ));
        let mut chart = horizontal_chart("Data!A2:C2")?;
        book.add_chart(chart.clone())?;
        book.recalculate()?;
        let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
        book.recalculate()?;
        let series = &book.charts()[0].current().unwrap().series[0];
        assert_eq!(series.count, 3);
        assert_eq!(series.points.len(), 2);
        assert_eq!(series.points[0].index, 0);
        assert_eq!(series.points[1].index, 2);
        assert_eq!(series.points[1].category, "C");
        assert_eq!(series.points[1].value, PlotValue::Number(3.0));

        chart.plot_visible_only = false;
        book.update_chart(chart)?;
        book.recalculate_incremental()?;
        let points = &book.charts()[0].current().unwrap().series[0].points;
        assert_eq!(points.len(), 3);
        assert_eq!(points[1].category, "B");
        Ok(())
    }

    #[test]
    fn either_source_sheet_can_hide_a_point() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Data")?;
        book.add_sheet("Amounts")?;
        book.sheets[0].layout.before_data.push((
            "cols".into(),
            "<cols><col min='3' max='3' hidden='true'/></cols>".into(),
        ));
        let layout = &mut book.sheets[1].layout;
        layout
            .root_attrs
            .push(("xmlns:x".into(), crate::xml::MAIN_NS.into()));
        layout.before_data.push((
            "cols".into(),
            "<x:cols><x:col min='3' max='4' hidden='1'/>\
             <x:col min='5' max='5' hidden='0'/></x:cols>"
                .into(),
        ));
        book.add_chart(horizontal_chart("Amounts!D2:F2")?)?;
        book.recalculate()?;
        let points = &book.charts()[0].current().unwrap().series[0].points;
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].index, 1);
        Ok(())
    }

    #[test]
    fn invalid_hidden_column_span_withholds_the_snapshot() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Data")?;
        book.sheets[0].layout.before_data.push((
            "cols".into(),
            "<cols><col min='2' max='16385' hidden='1'/></cols>".into(),
        ));
        book.add_chart(horizontal_chart("Data!A2:C2")?)?;
        assert!(matches!(book.recalculate(), Err(Error::Invalid(_))));
        assert!(book.charts()[0].current().is_none());
        Ok(())
    }
}
