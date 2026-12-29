use std::collections::VecDeque;

use super::layout::{line_range, Composer};
use super::*;
use crate::pagination::linebreak::{line_text, trimmed_width};
use crate::pagination::Rect;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellFragment {
    pub column: usize,
    pub span: usize,
    pub merge: Option<VerticalMerge>,
    pub rect: Rect,
    pub lines: Vec<TextBox>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowFragment {
    pub block: usize,
    pub row: usize,
    pub rect: Rect,
    pub repeated: bool,
    pub continued: bool,
    pub continues: bool,
    pub cells: Vec<CellFragment>,
}

struct Plan {
    index: usize,
    cells: Vec<CellFragment>,
    height: i64,
}

impl Plan {
    fn first(&self) -> i32 {
        self.cells
            .iter()
            .filter_map(|cell| cell.lines.first())
            .map(|line| line.rect.height_twips)
            .min()
            .unwrap_or(1)
    }
}

// Only take whole lines. A vertical merge can span more than i32::MAX twips.
fn fit<'a>(lines: impl Iterator<Item = &'a TextBox>, room: i64) -> (usize, i64) {
    let mut count = 0;
    let mut height = 0;
    for line in lines {
        let next = height + i64::from(line.rect.height_twips);
        if next > room {
            break;
        }
        height = next;
        count += 1;
    }
    (count, height)
}

impl Composer<'_> {
    fn plan(
        &mut self,
        index: usize,
        table: &Table,
        grid: &[i32],
        pending: &mut [VecDeque<TextBox>],
    ) -> Result<Plan> {
        let row = &table.rows[index];
        // The parser guarantees that a continuation matches the preceding
        // column and span, even if the other columns change their spans.
        let mut extends = [false; MAX_COLUMNS];
        if let Some(next) = table.rows.get(index + 1) {
            for cell in &next.cells {
                extends[cell.column] = cell.merge == Some(VerticalMerge::Continue);
            }
        }
        let mut cells = Vec::new();
        let mut height = i64::from(row.min_height);
        let mut fallback = 1;
        for cell in &row.cells {
            let left = grid[cell.column];
            let width = grid[cell.column + cell.span] - left;
            let mut lines = Vec::new();
            for p in &cell.paragraphs {
                let measured = self.measure(p, &[], width)?;
                let mut first = true;
                for hard in measured.glyphs.split(|g| g.ch == '\n') {
                    let mut start = 0;
                    loop {
                        self.charge(1, 0)?;
                        let (end, x) = line_range(p, hard, start, left, width, first)?;
                        let rect = Rect {
                            x_twips: x,
                            y_twips: 0,
                            width_twips: trimmed_width(hard, start, end) as i32,
                            height_twips: measured.height,
                        };
                        lines.push(TextBox {
                            rect,
                            text: line_text(hard, start, end),
                        });
                        first = false;
                        if end == hard.len() {
                            break;
                        }
                        start = end;
                    }
                }
            }
            if cell.merge.is_some() {
                let queue = &mut pending[cell.column];
                // Keep a physical row even when every cell is merged.
                if let Some(first) = queue.front().or_else(|| lines.first()) {
                    fallback = fallback.max(first.rect.height_twips);
                }
                // A continuation's mandatory empty paragraph is a placeholder.
                // Preserve any actual continuation content in source order.
                if cell.merge != Some(VerticalMerge::Continue)
                    || !matches!(lines.as_slice(), [line] if line.text.is_empty())
                {
                    queue.extend(lines);
                }
                lines = if extends[cell.column] {
                    Vec::new()
                } else {
                    std::mem::take(queue).into()
                };
            }
            let content = lines
                .iter()
                .map(|line| i64::from(line.rect.height_twips))
                .sum();
            height = height.max(content);
            cells.push(CellFragment {
                column: cell.column,
                span: cell.span,
                merge: cell.merge,
                rect: Rect {
                    x_twips: left,
                    y_twips: 0,
                    width_twips: width,
                    height_twips: 0,
                },
                lines,
            });
        }
        // Ordinary cells and ending merges establish the row's height. Give
        // ongoing merges that space, carrying the rest to the next row.
        if height == 0 {
            height = i64::from(fallback);
        }
        for cell in &mut cells {
            if extends[cell.column] {
                let queue = &mut pending[cell.column];
                let (count, _) = fit(queue.iter(), height);
                cell.lines.extend(queue.drain(..count));
            }
        }
        Ok(Plan {
            index,
            cells,
            height,
        })
    }

    fn place(
        &mut self,
        plan: &Plan,
        ranges: impl Iterator<Item = Range<usize>>,
        height: i32,
        repeated: bool,
        continued: bool,
        continues: bool,
    ) -> Result<()> {
        self.charge(plan.cells.len(), 0)?;
        let rect = Rect {
            y_twips: self.y,
            width_twips: plan.cells.iter().map(|cell| cell.rect.width_twips).sum(),
            height_twips: height,
            ..self.body
        };
        let mut cells = Vec::with_capacity(plan.cells.len());
        for (cell, range) in plan.cells.iter().zip(ranges) {
            let mut fragment = CellFragment {
                column: cell.column,
                span: cell.span,
                merge: cell.merge,
                rect: Rect {
                    y_twips: self.y,
                    height_twips: height,
                    ..cell.rect
                },
                lines: Vec::new(),
            };
            let mut y = self.y;
            for line in &cell.lines[range] {
                self.charge(1, line.text.len())?;
                let mut line = line.clone();
                line.rect.y_twips = y;
                y += line.rect.height_twips;
                fragment.lines.push(line);
            }
            cells.push(fragment);
        }
        self.emit(Fragment::Row(RowFragment {
            block: self.block,
            row: plan.index,
            rect,
            repeated,
            continued,
            continues,
            cells,
        }))?;
        self.y += height;
        Ok(())
    }

    fn continuation(&mut self, headers: &[Plan], header_height: i64, required: i32) -> Result<()> {
        self.advance()?;
        // Never fill a page with copies if that would prevent forward progress.
        if header_height + i64::from(required) <= i64::from(self.room()) {
            for h in headers {
                let ranges = h.cells.iter().map(|cell| 0..cell.lines.len());
                self.place(h, ranges, h.height as i32, true, false, false)?;
            }
        }
        Ok(())
    }

    fn flow_row(
        &mut self,
        plan: &Plan,
        keep: bool,
        headers: &[Plan],
        header_height: i64,
    ) -> Result<()> {
        let mut remaining = plan.height;
        let mut ranges = vec![0..0; plan.cells.len()];
        let mut required = plan.first();
        let mut continued = false;
        let page = i64::from(self.body.height_twips);
        if keep && remaining <= page && remaining > i64::from(self.room()) {
            self.continuation(headers, header_height, remaining as i32)?;
        }
        loop {
            self.charge(1, 0)?;
            if self.room() < required {
                self.continuation(headers, header_height, required)?;
            }
            let room = i64::from(self.room());
            let mut next = None;
            let mut height = 0;
            for (cell, range) in plan.cells.iter().zip(&mut ranges) {
                range.start = range.end;
                let (count, used) = fit(cell.lines[range.start..].iter(), room);
                range.end += count;
                height = height.max(used);
                if let Some(line) = cell.lines.get(range.end) {
                    let h = line.rect.height_twips;
                    next = Some(next.map_or(h, |min: i32| min.min(h)));
                }
            }
            // Unequal line breaks can make the split row taller than its
            // unsplit plan. Only padding can be sliced at arbitrary twips.
            if next.is_none() {
                height = height.max(remaining.min(room));
            }
            if height <= 0 {
                return Err(Invalid("row cannot advance"));
            }
            remaining -= height;
            let continues = next.is_some() || remaining > 0;
            self.place(
                plan,
                ranges.iter().cloned(),
                height as i32,
                false,
                continued,
                continues,
            )?;
            if !continues {
                return Ok(());
            }
            continued = true;
            required = next.unwrap_or(1);
        }
    }

    pub fn table(&mut self, table: &Table) -> Result<()> {
        let mut grid = vec![self.body.x_twips];
        let total = table.grid.iter().copied().map(i64::from).sum::<i64>();
        // Fixed columns are twips. Shrink an oversized table proportionally,
        // but only auto-fit grids expand to fill the available body width.
        let available = i64::from(self.body.width_twips);
        let target = if table.fixed_layout() {
            total.min(available)
        } else {
            available
        };
        let mut used = 0;
        for &width in &table.grid {
            used += i64::from(width);
            let edge = self.body.x_twips + (used * target / total) as i32;
            if grid.last().is_some_and(|&x| edge <= x) {
                return Err(Invalid("grid narrower than a twip"));
            }
            grid.push(edge);
        }
        let mut headers = Vec::new();
        let mut header_height = 0;
        let mut pending = vec![VecDeque::new(); table.grid.len()];
        let prefix = table.rows.iter().take_while(|r| r.header).count();
        for index in 0..prefix {
            let h = self.plan(index, table, &grid, &mut pending)?;
            header_height += h.height;
            headers.push(h);
        }
        let mut first = table
            .rows
            .get(prefix)
            .map(|_| self.plan(prefix, table, &grid, &mut pending))
            .transpose()?;
        let first_height = first.as_ref().map_or(0, |p| {
            if table.rows[prefix].cant_split
                && header_height + p.height <= i64::from(self.body.height_twips)
            {
                p.height
            } else {
                i64::from(p.first())
            }
        });
        if self.y != self.body.y_twips && header_height + first_height > i64::from(self.room()) {
            self.advance()?;
        }
        for h in &headers {
            self.flow_row(h, table.rows[h.index].cant_split, &[], 0)?;
        }
        for (index, row) in table.rows.iter().enumerate().skip(prefix) {
            let plan = match first.take() {
                Some(p) => p,
                None => self.plan(index, table, &grid, &mut pending)?,
            };
            self.flow_row(&plan, row.cant_split, &headers, header_height)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::WML_NS;
    use crate::pagination::{
        FontMetricsTable, LayoutConfig, Margins, Orientation, PaperSize, Section,
    };

    fn paragraph(height: i32, text: &str) -> String {
        let text = text.replace('\n', "</w:t><w:br/><w:t>");
        format!(
            "<w:p><w:pPr><w:spacing w:lineRule='exact' w:line='{height}'/></w:pPr>\
             <w:r><w:t>{text}</w:t></w:r></w:p>"
        )
    }

    fn row(properties: &str, left: &str, right: &str) -> String {
        format!(
            "<w:tr><w:tc><w:tcPr>{properties}</w:tcPr>{left}</w:tc>\
             <w:tc>{right}</w:tc></w:tr>"
        )
    }

    const FIXED: &str = "<w:tblLayout w:type='fixed'/>";

    fn document(props: &str, widths: &[u32], rows: &str) -> Result<FlowDocument> {
        let props = if props.is_empty() {
            String::new()
        } else {
            format!("<w:tblPr>{props}</w:tblPr>")
        };
        let grid: String = widths
            .iter()
            .map(|w| format!("<w:gridCol w:w='{w}'/>"))
            .collect();
        FlowDocument::from_xml(&format!(
            "<w:document xmlns:w='{WML_NS}'><w:body><w:tbl>\
             {props}<w:tblGrid>{grid}</w:tblGrid>\
             {rows}</w:tbl></w:body></w:document>"
        ))
    }

    fn layout(rows: &str, height_twips: i32) -> Result<FlowLayout> {
        paginate(&document("", &[1800, 1800], rows)?, height_twips)
    }

    fn paginate(doc: &FlowDocument, height_twips: i32) -> Result<FlowLayout> {
        let section = Section::new(
            PaperSize::Custom {
                width_twips: 3600,
                height_twips,
            },
            Orientation::Landscape,
        )
        .with_margins(Margins::all(0))
        .with_header_footer_distances(0, 0)
        .with_header_footer_heights(0, 0);
        doc.layout(
            &section,
            &FontMetricsTable::synthetic(),
            &LayoutConfig::default(),
        )
    }

    fn texts(cell: &CellFragment) -> Vec<&str> {
        cell.lines.iter().map(|line| line.text.as_str()).collect()
    }

    #[test]
    fn inserted_row_repeats_both_headers_only_if_the_kept_row_fits() -> Result<()> {
        fn check(flow: FlowLayout, expected: &[&[usize]]) -> Result<()> {
            assert_eq!(flow.pages.len(), expected.len());
            for (page, &indices) in expected.iter().enumerate() {
                let fragments = &flow.pages[page].fragments;
                assert_eq!(fragments.len(), indices.len());
                for (fragment, &index) in fragments.iter().zip(indices) {
                    let Fragment::Row(row) = fragment else {
                        return Err(Invalid("expected a table row"));
                    };
                    assert_eq!(row.row, index);
                    assert_eq!(row.repeated, page > 0 && index < 2);
                    assert!(!row.continued && !row.continues);
                    if index == 3 {
                        assert_eq!(texts(&row.cells[0]), ["X"]);
                    }
                    if index == 4 {
                        assert_eq!(row.rect.height_twips, 420);
                        assert_eq!(texts(&row.cells[0]), ["B", "C"]);
                    }
                }
            }
            Ok(())
        }

        // Exercise both uniform rows and the per-line planner at the same height.
        let separate = paragraph(210, "B") + &paragraph(210, "C");
        for tail in [separate, paragraph(210, "B\nC")] {
            let rows = format!(
                "<w:tr><w:trPr><w:tblHeader/></w:trPr><w:tc><w:p/></w:tc></w:tr>\
                 <w:tr><w:trPr><w:tblHeader/></w:trPr><w:tc><w:p/></w:tc></w:tr>\
                 <w:tr><w:tc>{}</w:tc></w:tr>\
                 <w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc>{tail}</w:tc></w:tr>",
                paragraph(210, "A")
            );
            let mut doc = document("", &[1800], &rows)?;
            assert_eq!(paginate(&doc, 1050)?.pages.len(), 1);
            doc.insert_row(0, 3, &["X"])?;
            check(paginate(&doc, 1050)?, &[&[0, 1, 2, 3], &[0, 1, 4]])?;

            // One twip less than two headers plus the intact row must
            // suppress the entire prefix, never leave a page of copies.
            check(paginate(&doc, 840)?, &[&[0, 1, 2, 3], &[0, 1, 4]])?;
            check(paginate(&doc, 839)?, &[&[0, 1, 2], &[0, 1, 3], &[4]])?;
            assert_eq!(doc.xml().matches("<w:tblHeader/>").count(), 2);
        }
        Ok(())
    }

    #[test]
    fn fixed_grid_wraps_and_carries_merged_text_after_edits() -> Result<()> {
        let right = paragraph(240, "x");
        let rows = row(
            "<w:vMerge w:val='restart'/>",
            &paragraph(240, "甲乙丙丁"),
            &right,
        ) + &row(
            "<w:tcW w:type='dxa' w:w='900'/><w:vMerge/>",
            "<w:p/>",
            &right,
        );
        let mut doc = document(FIXED, &[420, 840], &rows)?;
        let flow = paginate(&doc, 480)?;
        let [Fragment::Row(top), Fragment::Row(bottom)] = flow.pages[0].fragments.as_slice() else {
            return Err(Invalid("expected two rows"));
        };
        for r in [top, bottom] {
            assert_eq!(r.rect.width_twips, 1260);
            assert_eq!(r.cells[0].rect.width_twips, 420);
            assert_eq!(r.cells[1].rect.x_twips, 420);
        }
        assert_eq!(texts(&top.cells[0]), ["甲乙"]);
        assert_eq!(texts(&bottom.cells[0]), ["丙丁"]);
        let original = doc.xml().to_owned();
        doc.insert_paragraph(0, "before")?;
        doc.delete_paragraph(0)?;
        assert_eq!(doc.xml(), original);
        assert_eq!(paginate(&doc, 480)?, flow);
        Ok(())
    }

    #[test]
    fn fixed_cell_widths_share_one_grid_across_spans_and_rows() -> Result<()> {
        let rows = row(
            "<w:tcW w:type='dxa' w:w='900'/><w:gridSpan w:val='2'/>",
            "<w:p/>",
            "<w:p/>",
        ) + "<w:tr><w:tc><w:p/></w:tc><w:tc><w:p/></w:tc><w:tc><w:p/></w:tc></w:tr>";
        let props = format!("{FIXED}<w:tblW w:type='dxa' w:w='2100'/>");
        let doc = document(&props, &[600, 1200, 600], &rows)?;
        assert_eq!(doc.table(0)?.grid, [300, 600, 1200]);
        let flow = paginate(&doc, 960)?;
        let [Fragment::Row(top), Fragment::Row(bottom)] = flow.pages[0].fragments.as_slice() else {
            return Err(Invalid("expected two rows"));
        };
        assert_eq!(top.cells[0].rect.width_twips, 900);
        assert_eq!(bottom.cells[1].rect.x_twips, 300);
        assert_eq!(bottom.cells[2].rect.x_twips, 900);
        assert_eq!(bottom.rect.width_twips, 2100);
        Ok(())
    }

    #[test]
    fn only_fixed_layout_uses_cell_widths_and_stays_within_body() -> Result<()> {
        let rows = row("<w:tcW w:type='dxa' w:w='450'/>", "<w:p/>", "<w:p/>");
        for (props, width, first) in [
            (FIXED, 1650, 450),
            ("", 3600, 1200),
            (
                "<w:tblLayout w:type='autofit'/><w:tblW w:type='dxa' w:w='1800'/>",
                3600,
                1200,
            ),
        ] {
            let flow = paginate(&document(props, &[600, 1200], &rows)?, 480)?;
            let [Fragment::Row(r)] = flow.pages[0].fragments.as_slice() else {
                return Err(Invalid("expected one row"));
            };
            assert_eq!(r.rect.width_twips, width);
            assert_eq!(r.cells[0].rect.width_twips, first);
        }
        let rows = row("", "<w:p/>", "<w:p/>");
        let flow = paginate(&document(FIXED, &[2400, 4800], &rows)?, 480)?;
        let [Fragment::Row(r)] = flow.pages[0].fragments.as_slice() else {
            return Err(Invalid("expected one row"));
        };
        assert_eq!(r.rect.width_twips, 3600);
        assert_eq!(r.cells[1].rect.x_twips, 1200);
        Ok(())
    }

    #[test]
    fn invalid_fixed_widths_fail_closed() {
        for props in [
            "<w:tcW w:type='dxa' w:w='0'/>",
            "<w:tcW w:type='dxa' w:w='1000001'/>",
            "<w:tcW w:type='dxa' w:w='-1'/>",
            "<w:tcW w:w='400'/><w:tcW w:w='600'/>",
        ] {
            assert!(document(FIXED, &[600, 1200], &row(props, "<w:p/>", "<w:p/>")).is_err());
        }
    }

    #[test]
    fn vertical_merge_uses_both_rows_in_order() -> Result<()> {
        let left = paragraph(240, "a\nb\nc\nd");
        let right = paragraph(240, "x\ny");
        let rows = row("<w:vMerge w:val='restart'/>", &left, &right)
            + &row("<w:vMerge/>", "<w:p/>", &right);
        let flow = layout(&rows, 960)?;
        assert_eq!(flow.pages.len(), 1);
        let [Fragment::Row(top), Fragment::Row(bottom)] = flow.pages[0].fragments.as_slice() else {
            panic!("expected two complete rows");
        };
        assert_eq!(
            (top.rect.height_twips, bottom.rect.height_twips),
            (480, 480)
        );
        assert_eq!(texts(&top.cells[0]), ["a", "b"]);
        assert_eq!(texts(&bottom.cells[0]), ["c", "d"]);
        assert_eq!(bottom.cells[0].merge, Some(VerticalMerge::Continue));
        assert_eq!(bottom.cells[0].lines[1].rect.y_twips, 720);
        Ok(())
    }

    #[test]
    fn opposite_line_heights_fit_without_shared_bands() -> Result<()> {
        let tall = paragraph(480, "a");
        let short = paragraph(240, "b");
        let rows = row("", &format!("{tall}{short}"), &format!("{short}{tall}"));
        let flow = layout(&rows, 720)?;
        assert_eq!(flow.pages.len(), 1);
        let [Fragment::Row(row)] = flow.pages[0].fragments.as_slice() else {
            panic!("expected one complete row");
        };
        assert_eq!(row.rect.height_twips, 720);
        assert_eq!(row.cells[0].lines[1].rect.y_twips, 480);
        assert_eq!(row.cells[1].lines[1].rect.y_twips, 240);
        Ok(())
    }

    #[test]
    fn split_resumes_each_cell_after_its_last_fitting_line() -> Result<()> {
        // Each cell needs 720 twips unsplit, but on the first page the
        // left cell fits one line and the right fits two shorter lines.
        let left = paragraph(480, "a") + &paragraph(240, "b");
        let right = paragraph(120, "x\ny") + &paragraph(480, "z");
        let flow = layout(&row("", &left, &right), 480)?;
        assert_eq!(flow.pages.len(), 2);
        let [Fragment::Row(start)] = flow.pages[0].fragments.as_slice() else {
            panic!("expected first fragment");
        };
        let [Fragment::Row(end)] = flow.pages[1].fragments.as_slice() else {
            panic!("expected final fragment");
        };
        assert!(start.continues && end.continued && !end.continues);
        assert_eq!((start.rect.height_twips, end.rect.height_twips), (480, 480));
        assert_eq!(texts(&start.cells[0]), ["a"]);
        assert_eq!(texts(&start.cells[1]), ["x", "y"]);
        assert_eq!(texts(&end.cells[0]), ["b"]);
        assert_eq!(texts(&end.cells[1]), ["z"]);
        Ok(())
    }
}
