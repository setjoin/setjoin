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
        let mut used = 0;
        for &width in &table.grid {
            used += i64::from(width);
            let edge = self.body.x_twips + (used * i64::from(self.body.width_twips) / total) as i32;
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

    fn row(merge: &str, left: &str, right: &str) -> String {
        format!(
            "<w:tr><w:tc><w:tcPr>{merge}</w:tcPr>{left}</w:tc>\
             <w:tc>{right}</w:tc></w:tr>"
        )
    }

    fn layout(rows: &str, height_twips: i32) -> Result<FlowLayout> {
        let xml = format!(
            "<w:document xmlns:w='{WML_NS}'><w:body><w:tbl><w:tblGrid>\
             <w:gridCol w:w='1800'/><w:gridCol w:w='1800'/></w:tblGrid>\
             {rows}</w:tbl></w:body></w:document>"
        );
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
        FlowDocument::from_xml(&xml)?.layout(
            &section,
            &FontMetricsTable::synthetic(),
            &LayoutConfig::default(),
        )
    }

    fn texts(cell: &CellFragment) -> Vec<&str> {
        cell.lines.iter().map(|line| line.text.as_str()).collect()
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
