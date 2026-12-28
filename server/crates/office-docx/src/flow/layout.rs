use std::collections::BTreeMap;

use super::*;
use crate::pagination::engine::{
    apply_line_spacing, compute_line_x, default_line_metrics, validate_section, ResolutionContext,
};
use crate::pagination::linebreak::{
    choose_line_end, kinsoku_forbids_line_start, line_text, trimmed_width, Glyph,
};
use crate::pagination::{FontMetricsTable, LayoutConfig, LayoutDiagnostic, Rect, Section};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextBox {
    pub text: String,
    /// Occupied space inside the body or cell, excluding hanging punctuation.
    pub rect: Rect,
}

impl TextBox {
    fn exclude_overhang(&mut self, edge: i32) {
        self.rect.x_twips = self.rect.x_twips.min(edge);
        self.rect.width_twips = self.rect.width_twips.min(edge - self.rect.x_twips);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedImage {
    pub id: u32,
    pub rect: Rect,
    pub wrap: Option<Wrap>,
    pub behind_doc: bool,
    pub relative_height: u32,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fragment {
    Text { block: usize, line: TextBox },
    Image { block: usize, image: PlacedImage },
    Row(RowFragment),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowPage {
    /// Body order. Floats are recorded at their anchor paragraph and carry
    /// the source text offset independently of their visual coordinates.
    pub fragments: Vec<Fragment>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FlowLayout {
    pub body: Rect,
    pub pages: Vec<FlowPage>,
    pub diagnostics: Vec<LayoutDiagnostic>,
}

pub(super) struct Composer<'a> {
    pub body: Rect,
    pub y: i32,
    pub pages: Vec<FlowPage>,
    pub block: usize,
    remaining: usize,
    bytes: usize,
    context: ResolutionContext<'a>,
    default_height: i64,
    floats: Vec<(&'a Anchor, Rect)>,
    after: i32,
}

impl FlowDocument {
    /// Recompute from the current mixed body and explicit B02 section geometry.
    pub fn layout(
        &self,
        section: &Section,
        metrics: &FontMetricsTable,
        config: &LayoutConfig,
    ) -> Result<FlowLayout> {
        if config.default_font_size_half_points == 0 || config.default_tab_stop_twips <= 0 {
            return Err(Invalid("layout config"));
        }
        let body = validate_section(section, 0)?.body_rect;
        let mut flow = Composer {
            body,
            y: body.y_twips,
            pages: vec![FlowPage::default()],
            block: 0,
            remaining: MAX_FRAGMENTS,
            bytes: MAX_XML,
            context: ResolutionContext::new(metrics, config),
            default_height: default_line_metrics(metrics, config).2,
            floats: Vec::new(),
            after: 0,
        };
        let mut group = Vec::new();
        for (block, item) in self.blocks().iter().enumerate() {
            flow.block = block;
            match item {
                Block::Paragraph(p) => {
                    if p.text.page_break_before && flow.y != body.y_twips {
                        flow.advance()?;
                    }
                    group.push(flow.prepare(p)?);
                    if p.text.keep_with_next
                        && matches!(self.blocks().get(block + 1),
                            Some(Block::Paragraph(next)) if !next.text.page_break_before)
                    {
                        continue;
                    }
                    flow.paragraphs(&mut group)?;
                    group.clear();
                }
                Block::Table(t) => {
                    flow.space(0);
                    for (a, rect) in &flow.floats {
                        flow.y = flow.y.max(
                            bottom(*rect)
                                .saturating_add(distance(a.distances_emu[3]))
                                .min(bottom(body)),
                        );
                    }
                    flow.floats.clear();
                    flow.table(t)?;
                }
            }
        }
        Ok(FlowLayout {
            body,
            pages: flow.pages,
            diagnostics: flow.context.diagnostics,
        })
    }
}

pub(super) fn bottom(r: Rect) -> i32 {
    r.y_twips + r.height_twips
}
fn right(r: Rect) -> i32 {
    r.x_twips + r.width_twips
}
fn distance(emu: u32) -> i32 {
    emu.div_ceil(635) as i32
}

fn size(image: &Image, width: i32, height: i32) -> (i32, i32) {
    let w = distance(image.width_emu);
    let h = distance(image.height_emu);
    let scale = |a: i32, b: i32, c: i32| {
        (i64::from(a) * i64::from(b) / i64::from(c)).clamp(1, i64::from(i32::MAX)) as i32
    };
    (
        w.min(width).min(scale(h.min(height), w, h)),
        h.min(height).min(scale(w.min(width), h, w)),
    )
}

fn base(reference: PositionBase, margin: i32, line: i32) -> i32 {
    match reference {
        PositionBase::Page => 0,
        PositionBase::Margin | PositionBase::Column => margin,
        PositionBase::Paragraph | PositionBase::Line => line,
    }
}

struct BodyParagraph<'a> {
    block: usize,
    source: &'a Paragraph,
    measured: Measured<'a>,
    needed: i32,
    anchors: BTreeMap<u32, (usize, Rect)>,
}

#[derive(Clone, Copy, Default)]
struct LineStart {
    paragraph: usize,
    offset: usize,
    hard_end: usize,
}

struct BodyLine {
    start: LineStart,
    end: usize,
    rect: Rect,
}

impl BodyParagraph<'_> {
    fn objects(&self, start: LineStart, end: usize) -> &[(usize, &Image)] {
        let stop = end + usize::from(end == start.hard_end);
        let objects = &self.measured.objects;
        &objects[objects.partition_point(|(at, _)| *at < start.offset)
            ..objects.partition_point(|(at, _)| *at < stop)]
    }
}

fn placed(i: &Image, rect: Rect) -> PlacedImage {
    PlacedImage {
        id: i.id,
        rect,
        offset: i.offset,
        wrap: i.anchor.as_ref().map(|a| a.wrap),
        behind_doc: i.anchor.as_ref().is_some_and(|a| a.behind_doc),
        relative_height: i.anchor.as_ref().map_or(0, |a| a.relative_height),
    }
}

impl<'a> Composer<'a> {
    pub fn charge(&mut self, count: usize, bytes: usize) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(count)
            .ok_or(Limit("pagination steps"))?;
        self.bytes = self.bytes.checked_sub(bytes).ok_or(Limit("placed text"))?;
        Ok(())
    }

    pub fn room(&self) -> i32 {
        bottom(self.body) - self.y
    }

    pub fn advance(&mut self) -> Result<()> {
        if self.pages.len() >= MAX_PAGES {
            return Err(Limit("pages"));
        }
        self.pages.push(FlowPage::default());
        self.y = self.body.y_twips;
        self.floats.clear();
        Ok(())
    }

    pub fn emit(&mut self, mut fragment: Fragment) -> Result<()> {
        self.charge(1, 0)?;
        // Both body and cell lines use line_range to validate the base.
        // Hanging marks stay in the text without widening the layout box.
        match &mut fragment {
            Fragment::Text { line, .. } => line.exclude_overhang(right(self.body)),
            Fragment::Row(row) => {
                for cell in &mut row.cells {
                    for line in &mut cell.lines {
                        line.exclude_overhang(right(cell.rect));
                    }
                }
            }
            Fragment::Image { .. } => {}
        }
        self.pages
            .last_mut()
            .ok_or(Invalid("missing page"))?
            .fragments
            .push(fragment);
        Ok(())
    }

    fn space(&mut self, before: i32) {
        if self.y != self.body.y_twips {
            self.y = self
                .y
                .saturating_add(self.after)
                .saturating_add(before)
                .min(bottom(self.body));
        }
        self.after = 0;
    }

    fn anchor(&mut self, i: &'a Image, a: &'a Anchor, line: i32) -> Rect {
        let body = self.body;
        // Leave space for the anchor line when a wrap consumes the full
        // horizontal band. Never change the source EMU extent.
        let max_height = if a.wrap != Wrap::None && line < body.height_twips {
            (body.height_twips - line)
                .saturating_sub(distance(a.distances_emu[3]))
                .max(1)
        } else {
            body.height_twips
        };
        let (w, h) = size(i, body.width_twips, max_height);
        let x = base(a.horizontal, body.x_twips, body.x_twips).saturating_add(a.x_emu / 635);
        let y = base(a.vertical, body.y_twips, self.y).saturating_add(a.y_emu / 635);
        let mut rect = Rect {
            x_twips: x.clamp(body.x_twips, right(body) - w),
            y_twips: y.clamp(body.y_twips, bottom(body) - h),
            width_twips: w,
            height_twips: h,
        };
        if a.wrap != Wrap::None {
            // A wrapping float cannot reach back into an already composed table.
            rect.y_twips = rect.y_twips.max(self.y.min(bottom(body) - h));
            self.floats.push((a, rect));
        }
        rect
    }

    fn prepare(&mut self, p: &'a Paragraph) -> Result<BodyParagraph<'a>> {
        let measured = self.measure(&p.text, &p.images, self.body.width_twips)?;
        let mut needed = measured.height;
        for image in &p.images {
            let (_, h) = size(image, self.body.width_twips, self.body.height_twips);
            let reserve = match image.anchor.as_ref() {
                Some(a) if a.wrap != Wrap::None => {
                    let offset =
                        if matches!(a.vertical, PositionBase::Paragraph | PositionBase::Line) {
                            (a.y_emu / 635).max(0)
                        } else {
                            0
                        };
                    let depth = h
                        .saturating_add(offset)
                        .saturating_add(distance(a.distances_emu[3]));
                    if a.wrap == Wrap::TopAndBottom
                        || self.body.width_twips - distance(image.width_emu) < measured.widest
                    {
                        depth.saturating_add(measured.height)
                    } else {
                        depth.max(measured.height)
                    }
                }
                Some(_) => measured.height,
                None => h,
            };
            needed = needed.max(reserve);
        }
        Ok(BodyParagraph {
            block: self.block,
            source: p,
            measured,
            needed,
            anchors: BTreeMap::new(),
        })
    }

    // Stage only the current page of a keepNext chain. A break can move
    // lines into a wider band, so resume at a glyph offset and wrap again.
    fn paragraphs(&mut self, group: &mut [BodyParagraph<'a>]) -> Result<()> {
        let mut start = LineStart::default();
        let mut lines = Vec::new();
        let mut at_top = self.y == self.body.y_twips;
        let mut anchors_placed = false;
        while let Some(p) = group.get_mut(start.paragraph) {
            let glyphs = &p.measured.glyphs;
            if start.hard_end == start.offset {
                start.hard_end = glyphs[start.offset..]
                    .iter()
                    .position(|g| g.ch == '\n')
                    .map_or(glyphs.len(), |n| start.offset + n);
            }
            let first = start.offset == 0;
            if first {
                self.space(p.source.text.spacing_before_twips);
            }
            let line = if first && self.y != self.body.y_twips && self.room() < p.needed {
                None
            } else {
                if first && !anchors_placed {
                    for i in &p.source.images {
                        if let Some(a) = &i.anchor {
                            let rect = self.anchor(i, a, p.measured.height);
                            p.anchors.insert(i.id, (self.pages.len() - 1, rect));
                        }
                    }
                }
                self.fit_line(p, start)?
            };
            anchors_placed = false;
            if let Some(line) = line {
                self.y = bottom(line.rect);
                if line.end < start.hard_end {
                    start.offset = line.end;
                } else if line.end < glyphs.len() {
                    start.offset = line.end + 1;
                    start.hard_end = start.offset;
                } else {
                    self.after = p.source.text.spacing_after_twips;
                    start = LineStart {
                        paragraph: start.paragraph + 1,
                        ..LineStart::default()
                    };
                }
                lines.push(line);
                continue;
            }

            // A full-page float can leave no band even at page top.
            // Keep its anchor on this page and flow the text past it once.
            if at_top && lines.is_empty() {
                if !first || self.floats.is_empty() {
                    return Err(Invalid("paragraph cannot advance"));
                }
                anchors_placed = true;
            }
            let count = self.page_break(group, &lines, start, at_top)?;
            if let Some(line) = lines.get(count) {
                start = line.start;
            }
            for line in lines.drain(..count) {
                self.place_line(&group[line.start.paragraph], line)?;
            }
            lines.clear();
            self.advance()?;
            self.after = 0;
            at_top = true;
        }
        for line in lines {
            self.place_line(&group[line.start.paragraph], line)?;
        }
        Ok(())
    }

    fn page_break(
        &mut self,
        group: &[BodyParagraph<'_>],
        lines: &[BodyLine],
        next: LineStart,
        at_top: bool,
    ) -> Result<usize> {
        // Boundaries inside this group all have keepNext. Find the last
        // legal internal split, counting visual lines, not text/image runs.
        for count in (1..=lines.len()).rev() {
            let start = lines.get(count).map_or(next, |line| line.start);
            let p = &group[start.paragraph];
            let text = &p.source.text;
            if start.offset == 0 || text.keep_lines_together {
                continue;
            }
            if text.widow_orphan_control {
                if count < 2 || lines[count - 2].start.paragraph != start.paragraph {
                    continue;
                }
                // Continuations start without floats or first-line indent.
                let glyphs = &p.measured.glyphs;
                if start.hard_end == glyphs.len() {
                    self.charge(1, 0)?;
                    let (end, _) = line_range(
                        text,
                        glyphs,
                        start.offset,
                        self.body.x_twips,
                        self.body.width_twips,
                        false,
                    )?;
                    if end == glyphs.len() {
                        continue;
                    }
                }
            }
            return Ok(count);
        }
        // Retry an intact group once. On an empty page a group taller
        // than the body must be allowed to split to guarantee progress.
        Ok(if at_top { lines.len() } else { 0 })
    }

    fn fit_line(&mut self, p: &BodyParagraph<'_>, start: LineStart) -> Result<Option<BodyLine>> {
        let measured = &p.measured;
        let hard = &measured.glyphs[..start.hard_end];
        let mut band_height = measured.height;
        while self.room() >= band_height {
            self.charge(1, 0)?;
            let Some((left, width)) = self.band(band_height)? else {
                break;
            };
            let range = line_range(
                &p.source.text,
                hard,
                start.offset,
                left,
                width,
                start.offset == 0,
            );
            let (end, x) = match range {
                // A mark may hang at the page edge, never into a float.
                Ok((end, x))
                    if left + width == right(self.body)
                        || i64::from(x) + trimmed_width(hard, start.offset, end)
                            <= i64::from(left + width) =>
                {
                    (end, x)
                }
                Err(error) if width == self.body.width_twips => return Err(error),
                _ => {
                    // A narrow gap may fit no complete glyph. Advance past
                    // the nearest intersecting float, then measure again.
                    self.y = self
                        .floats
                        .iter()
                        .map(|(a, r)| bottom(*r).saturating_add(distance(a.distances_emu[3])))
                        .filter(|&y| y > self.y)
                        .min()
                        .unwrap_or(bottom(self.body))
                        .min(bottom(self.body));
                    continue;
                }
            };
            let mut height = measured.height;
            for &(_, i) in p.objects(start, end) {
                if i.anchor.is_none() {
                    height = height.max(size(i, width, self.body.height_twips).1);
                }
            }
            if height > band_height && !self.floats.is_empty() {
                band_height = height;
                continue;
            }
            if height > self.room() {
                break;
            }
            return Ok(Some(BodyLine {
                start,
                end,
                rect: Rect {
                    x_twips: x,
                    y_twips: self.y,
                    width_twips: width,
                    height_twips: height,
                },
            }));
        }
        Ok(None)
    }

    fn place_line(&mut self, p: &BodyParagraph<'_>, line: BodyLine) -> Result<()> {
        self.block = p.block;
        let glyphs = &p.measured.glyphs;
        let mut from = line.start.offset;
        let mut cursor = line.rect.x_twips;
        for &(at, i) in p.objects(line.start, line.end) {
            if from < at {
                self.emit_text(glyphs, from, at, cursor, line.rect)?;
            }
            cursor = glyphs[from..at]
                .iter()
                .fold(cursor, |x, g| x.saturating_add(g.advance_twips));
            if let Some(&(page, rect)) = p.anchors.get(&i.id) {
                self.charge(1, 0)?;
                self.pages[page].fragments.push(Fragment::Image {
                    block: self.block,
                    image: placed(i, rect),
                });
                from = at;
                continue;
            }
            let (w, h) = size(i, line.rect.width_twips, self.body.height_twips);
            let rect = Rect {
                x_twips: cursor,
                y_twips: bottom(line.rect) - h,
                width_twips: w,
                height_twips: h,
            };
            self.emit(Fragment::Image {
                block: self.block,
                image: placed(i, rect),
            })?;
            cursor = cursor.saturating_add(w);
            from = at + 1;
        }
        if from < line.end || line.start.offset == line.end {
            self.emit_text(glyphs, from, line.end, cursor, line.rect)?;
        }
        Ok(())
    }

    fn emit_text(
        &mut self,
        hard: &[Glyph],
        from: usize,
        to: usize,
        x: i32,
        line: Rect,
    ) -> Result<()> {
        let rect = Rect {
            x_twips: x,
            width_twips: trimmed_width(hard, from, to) as i32,
            ..line
        };
        self.emit(Fragment::Text {
            block: self.block,
            line: TextBox {
                rect,
                text: line_text(hard, from, to),
            },
        })
    }

    fn band(&mut self, height: i32) -> Result<Option<(i32, i32)>> {
        loop {
            self.charge(1 + self.floats.len(), 0)?;
            let mut left = self.body.x_twips;
            let mut end = right(self.body);
            let mut skip = self.y;
            for (a, r) in &self.floats {
                let [dl, dt, dr, db] = a.distances_emu.map(distance);
                let below = bottom(*r).saturating_add(db);
                if self.y >= below || self.y + height <= r.y_twips - dt {
                    continue;
                }
                let Some((x1, x2)) = outline_band(
                    a,
                    *r,
                    self.y - db,
                    self.y.saturating_add(height).saturating_add(dt),
                ) else {
                    continue;
                };
                let l = x1.saturating_sub(dl);
                let h = x2.saturating_add(dr);
                if a.wrap == Wrap::TopAndBottom {
                    skip = skip.max(below);
                    continue;
                }
                if h <= left || l >= end {
                    continue;
                }
                let use_left = match a.side {
                    WrapSide::Left => true,
                    WrapSide::Right => false,
                    _ => l.saturating_sub(left) > end.saturating_sub(h),
                };
                if use_left {
                    end = l;
                } else {
                    left = h;
                }
                if end <= left {
                    skip = skip.max(below);
                }
            }
            if skip == self.y {
                return Ok(Some((left, end - left)));
            }
            self.y = skip.min(bottom(self.body));
            if self.room() < height {
                return Ok(None);
            }
        }
    }

    pub fn measure<'b>(
        &mut self,
        p: &LayoutParagraph,
        images: &'b [Image],
        width: i32,
    ) -> Result<Measured<'b>> {
        let mut glyphs = Vec::new();
        let mut objects = Vec::new();
        let mut offset = 0;
        let mut iter = images.iter().peekable();
        let mut natural = 0;
        let mut insert = |offset, glyphs: &mut Vec<Glyph>| {
            while let Some(i) = iter.next_if(|i| i.offset == offset) {
                objects.push((glyphs.len(), i));
                if i.anchor.is_some() {
                    continue;
                }
                let (w, h) = size(i, width, self.body.height_twips);
                glyphs.push(Glyph {
                    ch: '\u{fffc}',
                    advance_twips: w,
                    ascent_twips: h,
                    descent_twips: 0,
                    line_gap_twips: 0,
                    is_space: false,
                    is_wide: true,
                });
            }
        };
        for (index, run) in p.runs.iter().enumerate() {
            for c in run.text.chars() {
                insert(offset, &mut glyphs);
                let g = self.context.measure(self.block, index, c, &run.style);
                natural = natural.max(
                    i64::from(g.ascent_twips)
                        + i64::from(g.descent_twips)
                        + i64::from(g.line_gap_twips),
                );
                glyphs.push(g);
                offset += c.len_utf8();
            }
        }
        insert(offset, &mut glyphs);
        if natural == 0 {
            natural = self.default_height;
        }
        let height = apply_line_spacing(natural, p.line_spacing, self.block)?;
        if height > self.body.height_twips {
            return Err(Invalid("text taller than page"));
        }
        Ok(Measured {
            widest: glyphs.iter().map(|g| g.advance_twips).max().unwrap_or(0),
            glyphs,
            objects,
            height,
        })
    }
}

pub(super) struct Measured<'a> {
    widest: i32,
    pub glyphs: Vec<Glyph>,
    objects: Vec<(usize, &'a Image)>,
    pub height: i32,
}

/// Intersect tight outline edges with the vertical strip occupied by the line.
fn outline_band(a: &Anchor, r: Rect, top: i32, end: i32) -> Option<(i32, i32)> {
    if a.wrap != Wrap::Tight || a.polygon.is_empty() {
        return Some((r.x_twips, right(r)));
    }
    let rel = |y: i32| {
        ((i64::from(y) - i64::from(r.y_twips)) * 21600 / i64::from(r.height_twips)).clamp(0, 21600)
    };
    let mut left = 21600;
    let mut max = 0;
    for (&(x, y), &(u, v)) in a.polygon.iter().zip(a.polygon.iter().cycle().skip(1)) {
        let (x, y, u, v) = (i64::from(x), i64::from(y), i64::from(u), i64::from(v));
        for line in [rel(top), rel(end), y] {
            if line < rel(top) || line > rel(end) || line < y.min(v) || line > y.max(v) {
                continue;
            }
            let at = if y == v {
                x
            } else {
                x + (line - y) * (u - x) / (v - y)
            };
            left = left.min(at);
            max = max.max(at);
        }
    }
    if left > max {
        return None;
    }
    let project =
        |x: i64| r.x_twips + (x.clamp(0, 21600) * i64::from(r.width_twips) / 21600) as i32;
    Some((project(left), project(max)))
}

pub(super) fn line_range(
    p: &LayoutParagraph,
    hard: &[Glyph],
    start: usize,
    left: i32,
    width: i32,
    first: bool,
) -> Result<(usize, i32)> {
    let indent = if first { p.first_line_indent_twips } else { 0 };
    let available = i64::from(width)
        - i64::from(p.left_indent_twips)
        - i64::from(p.right_indent_twips)
        - i64::from(indent);
    if available <= 0 {
        return Err(Invalid("no line width"));
    }
    // Bound punctuation lookahead even for a malicious unbreakable run.
    let window = &hard[start..hard.len().min(start + 2048)];
    let end = start + choose_line_end(window, 0, available, p.kinsoku);
    let used = trimmed_width(hard, start, end);
    // The shared breaker extends an otherwise impossible boundary. Only
    // trailing prohibited punctuation may hang beyond a fitting base.
    let mut aligned = used;
    if p.kinsoku && used > available {
        let mut base_end = end;
        while base_end > start + 1 && kinsoku_forbids_line_start(hard[base_end - 1].ch) {
            base_end -= 1;
            aligned -= i64::from(hard[base_end].advance_twips);
            if aligned <= available {
                break;
            }
        }
        if base_end < end && hard[base_end - 1].is_space {
            aligned = trimmed_width(hard, start, base_end);
        }
    }
    let x = compute_line_x(p, i64::from(left), i64::from(width), first, aligned);
    if x < left
        || i64::from(x) + aligned > i64::from(left) + i64::from(width)
        || i64::from(x) + used > i64::from(i32::MAX)
    {
        return Err(Invalid("glyph outside printable width"));
    }
    Ok((end, x))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::WML_NS;
    use crate::pagination::{Margins, Orientation, PaperSize};

    fn paragraph(properties: &str, text: &str) -> String {
        let text = text.replace('\n', "</w:t><w:br/><w:t>");
        format!("<w:p><w:pPr>{properties}</w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>")
    }

    fn layout(body: &str, width: i32, lines: i32) -> Result<FlowLayout> {
        let xml = format!("<w:document xmlns:w='{WML_NS}'><w:body>{body}</w:body></w:document>");
        let height = lines * 200;
        let section = Section::new(
            PaperSize::Custom {
                width_twips: width,
                height_twips: height,
            },
            if width < height {
                Orientation::Portrait
            } else {
                Orientation::Landscape
            },
        )
        .with_margins(Margins::all(0))
        .with_header_footer_distances(0, 0)
        .with_header_footer_heights(0, 0);
        FlowDocument::from_xml(&xml)?.layout(
            &section,
            &FontMetricsTable::synthetic(),
            &LayoutConfig::default().with_default_font_size_half_points(20),
        )
    }

    fn texts(page: &FlowPage) -> Vec<&str> {
        page.fragments
            .iter()
            .filter_map(|fragment| match fragment {
                Fragment::Text { line, .. } => Some(line.text.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn widow_control_counts_wrapped_lines_after_a_table() -> Result<()> {
        let table = "<w:tbl><w:tblGrid><w:gridCol w:w='200'/></w:tblGrid>\
                     <w:tr><w:tc><w:p/><w:p/></w:tc></w:tr></w:tbl>";
        let body = format!("{table}{}", paragraph("<w:widowControl/>", "甲乙丙"));
        let kept = layout(&body, 200, 3)?;
        assert_eq!(kept.pages.len(), 2);
        assert!(matches!(
            kept.pages[0].fragments.as_slice(),
            [Fragment::Row(_)]
        ));
        assert_eq!(texts(&kept.pages[1]), ["甲", "乙", "丙"]);

        let disabled = body.replace("<w:widowControl/>", "<w:widowControl w:val='0'/>");
        let split = layout(&disabled, 200, 3)?;
        assert_eq!(texts(&split.pages[0]), ["甲"]);
        assert_eq!(texts(&split.pages[1]), ["乙", "丙"]);
        Ok(())
    }

    #[test]
    fn widow_tail_keep_lines_and_oversized_paragraphs() -> Result<()> {
        let four = "a\nb\nc\nd";
        let split = layout(&paragraph("", four), 1000, 3)?;
        assert_eq!(texts(&split.pages[0]), ["a", "b"]);
        assert_eq!(texts(&split.pages[1]), ["c", "d"]);

        let kept = paragraph("<w:keepLines/>", four);
        let moved = layout(&(paragraph("", "x\ny") + &kept), 1000, 4)?;
        assert_eq!(texts(&moved.pages[0]), ["x", "y"]);
        assert_eq!(texts(&moved.pages[1]), ["a", "b", "c", "d"]);
        let oversized = layout(&kept, 1000, 2)?;
        assert_eq!(oversized.pages.len(), 2);
        assert_eq!(texts(&oversized.pages[0]), ["a", "b"]);
        assert_eq!(texts(&oversized.pages[1]), ["c", "d"]);
        Ok(())
    }

    #[test]
    fn keep_next_respects_spacing_and_explicit_breaks() -> Result<()> {
        let heading = paragraph("<w:keepNext/><w:spacing w:after='1'/>", "H");
        let prefix = paragraph("", "a\nb") + &heading;
        let paired = layout(&(prefix.clone() + &paragraph("", "c")), 1000, 3)?;
        assert_eq!(texts(&paired.pages[0]), ["a", "b"]);
        assert_eq!(texts(&paired.pages[1]), ["H", "c"]);

        let moved = layout(&(prefix.clone() + &paragraph("", "c\nd")), 1000, 5)?;
        assert_eq!(texts(&moved.pages[0]), ["a", "b"]);
        assert_eq!(texts(&moved.pages[1]), ["H", "c", "d"]);

        let forced = layout(&(prefix + &paragraph("<w:pageBreakBefore/>", "c")), 1000, 3)?;
        assert_eq!(texts(&forced.pages[0]), ["a", "b", "H"]);
        assert_eq!(texts(&forced.pages[1]), ["c"]);
        Ok(())
    }

    #[test]
    fn kinsoku_hangs_a_closing_mark_without_allowing_oversized_text() -> Result<()> {
        let body = paragraph("<w:kinsoku/><w:overflowPunct/>", "漢。字");
        let kept = layout(&body, 200, 3)?;
        assert_eq!(texts(&kept.pages[0]), ["漢。", "字"]);
        let spaced = layout(&paragraph("<w:kinsoku/>", "漢 。字"), 200, 3)?;
        assert_eq!(texts(&spaced.pages[0]), ["漢 。", "字"]);
        let table = format!(
            "<w:tbl><w:tblGrid><w:gridCol w:w='200'/></w:tblGrid>\
             <w:tr><w:tc>{body}</w:tc></w:tr></w:tbl>"
        );
        let cell = layout(&table, 200, 3)?;
        let [Fragment::Row(row)] = cell.pages[0].fragments.as_slice() else {
            return Err(Invalid("expected one row"));
        };
        let lines = &row.cells[0].lines;
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].text, "漢。");
        assert_eq!(lines[0].rect.width_twips, 200);
        let split = layout(&paragraph("<w:kinsoku w:val='0'/>", "漢。字"), 200, 3)?;
        assert_eq!(texts(&split.pages[0]), ["漢", "。", "字"]);
        assert!(matches!(
            layout(&body, 199, 3),
            Err(FlowError::Invalid("glyph outside printable width"))
        ));
        Ok(())
    }
}
