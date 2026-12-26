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

// Each band is one complete visual line across the row. Continuations refer to
// the same source cells, including vertically merged cells spanning a break.
struct Plan {
    index: usize,
    cells: Vec<CellFragment>,
    bands: Vec<i32>,
    height: i64,
}

impl Plan {
    fn first(&self) -> i32 {
        self.bands.first().copied().unwrap_or(1)
    }
}

impl Composer<'_> {
    fn plan(&mut self, index: usize, row: &Row, grid: &[i32]) -> Result<Plan> {
        let mut cells = Vec::new();
        let mut bands = Vec::new();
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
                        if bands.len() == lines.len() {
                            bands.push(0i32);
                        }
                        bands[lines.len()] = bands[lines.len()].max(measured.height);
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
        let content = bands.iter().copied().map(i64::from).sum::<i64>();
        Ok(Plan {
            index,
            cells,
            bands,
            height: content.max(i64::from(row.min_height)),
        })
    }

    fn place(
        &mut self,
        plan: &Plan,
        lines: Range<usize>,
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
        for cell in &plan.cells {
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
            for index in lines.start..lines.end.min(cell.lines.len()) {
                let line = &cell.lines[index];
                self.charge(1, line.text.len())?;
                let mut line = line.clone();
                line.rect.y_twips = y;
                fragment.lines.push(line);
                y += plan.bands[index];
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
                self.place(h, 0..h.bands.len(), h.height as i32, true, false, false)?;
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
        let mut start = 0;
        let page = i64::from(self.body.height_twips);
        if keep && remaining <= page && remaining > i64::from(self.room()) {
            self.continuation(headers, header_height, remaining as i32)?;
        }
        while remaining > 0 {
            self.charge(1, 0)?;
            let min = plan.bands.get(start).copied().unwrap_or(1);
            if self.room() < min {
                self.continuation(headers, header_height, min)?;
            }
            let mut end = start;
            let mut height = 0;
            while end < plan.bands.len() && plan.bands[end] <= self.room() - height {
                height += plan.bands[end];
                end += 1;
            }
            if end == plan.bands.len() {
                // Only minimum-height padding may be sliced at arbitrary twips.
                height = remaining.min(i64::from(self.room())) as i32;
            }
            if height <= 0 {
                return Err(Invalid("row cannot advance"));
            }
            let continued = remaining != plan.height;
            remaining -= i64::from(height);
            self.place(plan, start..end, height, false, continued, remaining > 0)?;
            start = end;
        }
        Ok(())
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
        let prefix = table.rows.iter().take_while(|r| r.header).count();
        for (index, row) in table.rows.iter().take(prefix).enumerate() {
            let h = self.plan(index, row, &grid)?;
            header_height += h.height;
            headers.push(h);
        }
        let mut first = table
            .rows
            .get(prefix)
            .map(|row| self.plan(prefix, row, &grid))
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
                None => self.plan(index, row, &grid)?,
            };
            self.flow_row(&plan, row.cant_split, &headers, header_height)?;
        }
        Ok(())
    }
}
