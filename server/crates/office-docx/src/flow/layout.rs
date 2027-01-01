use std::collections::{BTreeMap, VecDeque};

use super::*;
use crate::pagination::engine::{
    apply_line_spacing, compute_line_x, default_line_metrics, validate_section, ResolutionContext,
};
use crate::pagination::linebreak::{
    choose_line_end, kinsoku_forbids_line_start, line_text, trimmed_width, Glyph,
};
use crate::pagination::{
    is_east_asian_wide, FontMetricsTable, LayoutConfig, LayoutDiagnostic, Rect, Section,
};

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
                    if needs_line_layout(t) {
                        flow.layout_table_lines(t)?;
                    } else {
                        flow.table(t)?;
                    }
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
        self.after = 0;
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
        let previous = (self.y != self.body.y_twips).then_some(self.after);
        self.y = self
            .y
            .saturating_add(paragraph_gap(previous, before))
            .min(bottom(self.body));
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
            let len = glyphs.len();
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
                } else if line.end < len {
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
                    // A rejected probe must not change staged tab advances.
                    let tail = &glyphs[start.offset..];
                    if tail.len() > LINE_WINDOW {
                        return Ok(count);
                    }
                    let (end, _) = visual_line(
                        text,
                        &mut tail.to_vec(),
                        0,
                        self.body.x_twips,
                        self.body.width_twips,
                        false,
                        p.measured.tab_stop,
                    )?;
                    if end == tail.len() {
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

    fn fit_line(
        &mut self,
        p: &mut BodyParagraph<'_>,
        start: LineStart,
    ) -> Result<Option<BodyLine>> {
        // Probe with the first glyph. A taller selected line may intersect
        // another float, in which case the narrower band must be wrapped anew.
        let mut band_height = self.line_height(
            &p.source.text,
            &p.measured.glyphs[start.offset..start.hard_end.min(start.offset + 1)],
        )?;
        while self.room() >= band_height {
            self.charge(1, 0)?;
            let Some((left, width)) = self.band(band_height)? else {
                break;
            };
            let hard = &mut p.measured.glyphs[..start.hard_end];
            let range = visual_line(
                &p.source.text,
                hard,
                start.offset,
                left,
                width,
                start.offset == 0,
                p.measured.tab_stop,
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
            let mut height = self.line_height(&p.source.text, &hard[start.offset..end])?;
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
        let mut tab_stop = None;
        let mut objects = Vec::new();
        let mut offset = 0;
        let mut iter = images.iter().peekable();
        let mut insert = |offset, glyphs: &mut Vec<Glyph>| {
            while let Some(i) = iter.next_if(|i| i.offset == offset) {
                objects.push((glyphs.len(), i));
                if i.anchor.is_some() {
                    continue;
                }
                let (w, _) = size(i, width, self.body.height_twips);
                glyphs.push(Glyph {
                    ch: '\u{fffc}',
                    advance_twips: w,
                    // Inline objects contribute their fitted height after spacing.
                    ascent_twips: 0,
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
                let glyph = self.context.measure(self.block, index, c, &run.style);
                if c == '\t' {
                    // B02 measurement supplies the interval before wrapping.
                    tab_stop = Some(glyph.advance_twips);
                }
                glyphs.push(glyph);
                offset += c.len_utf8();
            }
        }
        insert(offset, &mut glyphs);
        // Initial band for anchors, also the height of uniform cell lines.
        let first = usize::from(glyphs.first().is_some_and(|g| g.ch != '\n'));
        let height = self.line_height(p, &glyphs[..first])?;
        Ok(Measured {
            widest: glyphs.iter().map(|g| g.advance_twips).max().unwrap_or(0),
            tab_stop,
            glyphs,
            objects,
            height,
        })
    }

    fn line_height(&self, p: &LayoutParagraph, line: &[Glyph]) -> Result<i32> {
        let (mut ascent, mut descent, mut gap) = (0, 0, 0);
        for g in line {
            ascent = ascent.max(g.ascent_twips);
            descent = descent.max(g.descent_twips);
            gap = gap.max(g.line_gap_twips);
        }
        let mut natural = i64::from(ascent) + i64::from(descent) + i64::from(gap);
        // Empty and image-only lines have no text metrics of their own.
        if line.iter().all(|g| g.ch == '\u{fffc}' && g.is_wide) {
            natural = self.default_height;
        }
        let height = apply_line_spacing(natural, p.line_spacing, self.block)?;
        if height > self.body.height_twips {
            return Err(Invalid("text taller than page"));
        }
        Ok(height)
    }
}

pub(super) struct Measured<'a> {
    widest: i32,
    tab_stop: Option<i32>,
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

fn available_width(p: &LayoutParagraph, width: i32, first: bool) -> Result<i64> {
    let indent = if first { p.first_line_indent_twips } else { 0 };
    let available = i64::from(width)
        - i64::from(p.left_indent_twips)
        - i64::from(p.right_indent_twips)
        - i64::from(indent);
    if available <= 0 {
        return Err(Invalid("no line width"));
    }
    Ok(available)
}

const LINE_WINDOW: usize = 2048;

fn visual_line(
    p: &LayoutParagraph,
    hard: &mut [Glyph],
    start: usize,
    left: i32,
    width: i32,
    first: bool,
    tab_stop: Option<i32>,
) -> Result<(usize, i32)> {
    let Some(tab_stop) = tab_stop else {
        return line_range(p, hard, start, left, width, first);
    };
    let available = available_width(p, width, first)?;
    let mut x = 0i64;
    // As in B02, start over on every wrap, float retry and widow probe.
    // Resolve through overflow, including any Kinsoku extension.
    let mut advance = |g: &mut Glyph| {
        if g.ch == '\t' {
            g.advance_twips = tab_stop - (x % i64::from(tab_stop)) as i32;
        }
        x += i64::from(g.advance_twips);
        x
    };
    let window = &mut hard[start..];
    let limit = window.len().min(LINE_WINDOW);
    let window = &mut window[..limit];
    let overflow = window
        .iter_mut()
        .position(|g| advance(g) > available && !g.is_space);
    let end = choose_line_end(window, 0, available, p.kinsoku);
    if let Some(index) = overflow {
        for g in window[..end].iter_mut().skip(index + 1) {
            advance(g);
        }
    }
    let x = line_x(p, &window[..end], left, width, first, available)?;
    Ok((start + end, x))
}

pub(super) fn line_range(
    p: &LayoutParagraph,
    hard: &[Glyph],
    start: usize,
    left: i32,
    width: i32,
    first: bool,
) -> Result<(usize, i32)> {
    let available = available_width(p, width, first)?;
    // Bound punctuation lookahead even for a malicious unbreakable run.
    let window = &hard[start..hard.len().min(start + LINE_WINDOW)];
    let end = choose_line_end(window, 0, available, p.kinsoku);
    let x = line_x(p, &window[..end], left, width, first, available)?;
    Ok((start + end, x))
}

fn line_x(
    p: &LayoutParagraph,
    hard: &[Glyph],
    left: i32,
    width: i32,
    first: bool,
    available: i64,
) -> Result<i32> {
    let used = trimmed_width(hard, 0, hard.len());
    // The shared breaker extends an otherwise impossible boundary. Only
    // trailing prohibited punctuation may hang beyond a fitting base.
    let mut aligned = used;
    if p.kinsoku && used > available {
        let mut base_end = hard.len();
        while base_end > 1 && kinsoku_forbids_line_start(hard[base_end - 1].ch) {
            base_end -= 1;
            aligned -= i64::from(hard[base_end].advance_twips);
            if aligned <= available {
                break;
            }
        }
        if base_end < hard.len() && hard[base_end - 1].is_space {
            aligned = trimmed_width(hard, 0, base_end);
        }
    }
    let x = compute_line_x(p, i64::from(left), i64::from(width), first, aligned);
    if x < left
        || i64::from(x) + aligned > i64::from(left) + i64::from(width)
        || i64::from(x) + used > i64::from(i32::MAX)
    {
        return Err(Invalid("glyph outside printable width"));
    }
    Ok(x)
}

fn paragraph_gap(previous_after: Option<i32>, before: i32) -> i32 {
    previous_after.map_or(0, |after| after.max(before))
}

// rows::plan can reuse a single height when a paragraph has just one
// run and font slot, no hard breaks, and no position-dependent advances.
fn needs_line_layout(table: &Table) -> bool {
    table.rows.iter().flat_map(|r| &r.cells).any(|cell| {
        let mut after = None;
        cell.paragraphs.iter().any(|p| {
            let gap = paragraph_gap(after, p.spacing_before_twips);
            after = Some(p.spacing_after_twips);
            if gap > 0 || p.runs.len() > 1 {
                return true;
            }
            let Some(run) = p.runs.first() else {
                return false;
            };
            let wide = run.text.starts_with(is_east_asian_wide);
            run.text
                .chars()
                .any(|ch| matches!(ch, '\n' | '\t') || is_east_asian_wide(ch) != wide)
        })
    })
}

// In a pending cell, y is relative to the previous line's bottom. Keeping
// that gap separate lets a page break discard it without leaving padding.
struct LineRow {
    index: usize,
    cells: Vec<CellFragment>,
    height: i64,
    minimum: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RowStart {
    InPage,
    PageTop,
    Continued,
    Repeated,
}

impl LineRow {
    fn required(&self, keep: bool, page: i64, at_top: bool) -> i64 {
        if keep {
            // A vertical merge can carry a paragraph gap into this row.
            // At page top, even below repeated headers, emit_line_row drops
            // the first gap in each cell. Only split if it still cannot fit.
            let mut top_height = i64::from(self.minimum);
            for cell in &self.cells {
                if let Some((first, rest)) = cell.lines.split_first() {
                    let tail = rest.iter().map(line_extent).sum::<i64>();
                    top_height = top_height.max(i64::from(first.rect.height_twips) + tail);
                }
            }
            if top_height <= page {
                return if at_top { top_height } else { self.height };
            }
        }
        self.first_line_extent(at_top)
    }

    fn first_line_extent(&self, at_top: bool) -> i64 {
        self.cells
            .iter()
            .filter_map(|c| c.lines.first())
            .map(|line| {
                if at_top {
                    i64::from(line.rect.height_twips)
                } else {
                    line_extent(line)
                }
            })
            .min()
            .unwrap_or(1)
    }
}

impl Composer<'_> {
    fn cell_lines(&mut self, cell: &Cell, left: i32, width: i32) -> Result<Vec<TextBox>> {
        let mut lines = Vec::new();
        let mut after = None;
        for p in &cell.paragraphs {
            let mut gap = paragraph_gap(after, p.spacing_before_twips);
            after = Some(p.spacing_after_twips);
            let mut measured = self.measure(p, &[], width)?;
            let mut first = true;
            for hard in measured.glyphs.split_mut(|g| g.ch == '\n') {
                let mut start = 0;
                loop {
                    self.charge(1, 0)?;
                    let (end, x) =
                        visual_line(p, hard, start, left, width, first, measured.tab_stop)?;
                    lines.push(TextBox {
                        text: line_text(hard, start, end),
                        rect: Rect {
                            x_twips: x,
                            y_twips: gap,
                            width_twips: trimmed_width(hard, start, end) as i32,
                            height_twips: self.line_height(p, &hard[start..end])?,
                        },
                    });
                    gap = 0;
                    first = false;
                    if end == hard.len() {
                        break;
                    }
                    start = end;
                }
            }
        }
        Ok(lines)
    }

    fn line_row(
        &mut self,
        table: &Table,
        index: usize,
        grid: &[i32],
        pending: &mut [VecDeque<TextBox>],
    ) -> Result<LineRow> {
        let row = &table.rows[index];
        let mut extends = [false; MAX_COLUMNS];
        if let Some(next) = table.rows.get(index + 1) {
            for c in &next.cells {
                extends[c.column] = c.merge == Some(VerticalMerge::Continue);
            }
        }
        let mut cells = Vec::with_capacity(row.cells.len());
        let mut height = i64::from(row.min_height);
        let mut fallback = 1;
        for c in &row.cells {
            let left = grid[c.column];
            let width = grid[c.column + c.span] - left;
            let mut lines = self.cell_lines(c, left, width)?;
            if c.merge.is_some() {
                let queue = &mut pending[c.column];
                if let Some(line) = queue.front().or_else(|| lines.first()) {
                    fallback = fallback.max(line.rect.height_twips);
                }
                if c.merge != Some(VerticalMerge::Continue)
                    || !matches!(lines.as_slice(), [l] if l.text.is_empty())
                {
                    queue.extend(lines);
                }
                lines = if extends[c.column] {
                    Vec::new()
                } else {
                    std::mem::take(queue).into()
                };
            }
            height = height.max(lines.iter().map(line_extent).sum());
            cells.push(CellFragment {
                column: c.column,
                span: c.span,
                merge: c.merge,
                rect: Rect {
                    x_twips: left,
                    y_twips: 0,
                    width_twips: width,
                    height_twips: 0,
                },
                lines,
            });
        }
        let minimum = if height == 0 {
            fallback
        } else {
            row.min_height
        };
        height = height.max(i64::from(minimum));
        for cell in &mut cells {
            if extends[cell.column] {
                let queue = &mut pending[cell.column];
                let mut room = height;
                let count = queue
                    .iter()
                    .take_while(|line| {
                        room -= line_extent(line);
                        room >= 0
                    })
                    .count();
                cell.lines.extend(queue.drain(..count));
            }
        }
        Ok(LineRow {
            index,
            cells,
            height,
            minimum,
        })
    }

    fn layout_table_lines(&mut self, table: &Table) -> Result<()> {
        let total: i64 = table.grid.iter().copied().map(i64::from).sum();
        let mut target = i64::from(self.body.width_twips);
        if table.fixed_layout() {
            target = target.min(total);
        }
        let mut grid = vec![self.body.x_twips];
        let mut used = 0;
        for &width in &table.grid {
            used += i64::from(width);
            let x = self.body.x_twips + (used * target / total) as i32;
            if grid.last().is_some_and(|&prev| prev >= x) {
                return Err(Invalid("grid narrower than a twip"));
            }
            grid.push(x);
        }
        let mut pending = vec![VecDeque::new(); table.grid.len()];
        let prefix = table.rows.iter().take_while(|r| r.header).count();
        let headers = (0..prefix)
            .map(|i| self.line_row(table, i, &grid, &mut pending))
            .collect::<Result<Vec<_>>>()?;
        let header_height: i64 = headers.iter().map(|h| h.height).sum();
        let mut first = table
            .rows
            .get(prefix)
            .map(|_| self.line_row(table, prefix, &grid, &mut pending))
            .transpose()?;
        let page = i64::from(self.body.height_twips);
        let required = first.as_ref().map_or(0, |plan| {
            // Original headers leave the first body row's leading gap in
            // place. Moving them only helps keep a row if that whole row fits.
            if table.rows[prefix].cant_split && header_height + plan.height <= page {
                plan.height
            } else {
                plan.first_line_extent(false)
            }
        });
        if self.y != self.body.y_twips && header_height + required > i64::from(self.room()) {
            self.advance()?;
        }
        for h in &headers {
            self.place_line_row(h, table.rows[h.index].cant_split, &[], 0)?;
        }
        for (i, row) in table.rows.iter().enumerate().skip(prefix) {
            let plan = match first.take() {
                Some(plan) => plan,
                None => self.line_row(table, i, &grid, &mut pending)?,
            };
            self.place_line_row(&plan, row.cant_split, &headers, header_height)?;
        }
        Ok(())
    }

    fn place_line_row(
        &mut self,
        plan: &LineRow,
        keep: bool,
        headers: &[LineRow],
        header_height: i64,
    ) -> Result<()> {
        let mut offsets = vec![0; plan.cells.len()];
        let mut minimum = plan.minimum;
        let mut continued = false;
        let page = i64::from(self.body.height_twips);
        let mut required = plan.required(keep, page, self.y == self.body.y_twips);
        loop {
            let new_page = continued || required > i64::from(self.room());
            if new_page {
                self.advance()?;
                if !continued {
                    required = plan.required(keep, page, true);
                }
                if header_height + required <= page {
                    for h in headers {
                        let mut starts = vec![0; h.cells.len()];
                        self.emit_line_row(h, &mut starts, h.minimum, RowStart::Repeated)?;
                    }
                }
            }
            let start = if continued {
                RowStart::Continued
            } else if new_page || self.y == self.body.y_twips {
                RowStart::PageTop
            } else {
                RowStart::InPage
            };
            let (height, next) = self.emit_line_row(plan, &mut offsets, minimum, start)?;
            minimum = (minimum - height).max(0);
            if next.is_none() && minimum == 0 {
                return Ok(());
            }
            required = i64::from(next.unwrap_or(1));
            continued = true;
        }
    }

    fn emit_line_row(
        &mut self,
        plan: &LineRow,
        offsets: &mut [usize],
        minimum: i32,
        start: RowStart,
    ) -> Result<(i32, Option<i32>)> {
        self.charge(1 + plan.cells.len(), 0)?;
        let mut cells = Vec::with_capacity(plan.cells.len());
        let mut height = 0;
        let mut next = None;
        let at_top = matches!(start, RowStart::Continued | RowStart::PageTop);
        for (cell, offset) in plan.cells.iter().zip(offsets) {
            let mut lines = Vec::new();
            let mut y = self.y;
            for line in &cell.lines[*offset..] {
                let gap = if lines.is_empty() && at_top {
                    0
                } else {
                    line.rect.y_twips
                };
                let h = line.rect.height_twips;
                if i64::from(gap) + i64::from(h) > i64::from(bottom(self.body) - y) {
                    next = Some(next.map_or(h, |min: i32| min.min(h)));
                    break;
                }
                self.charge(1, line.text.len())?;
                let mut line = line.clone();
                line.rect.y_twips = y + gap;
                y = bottom(line.rect);
                lines.push(line);
                *offset += 1;
            }
            height = height.max(y - self.y);
            cells.push(CellFragment {
                column: cell.column,
                span: cell.span,
                merge: cell.merge,
                rect: Rect {
                    y_twips: self.y,
                    ..cell.rect
                },
                lines,
            });
        }
        if next.is_none() {
            height = height.max(minimum.min(self.room()));
        }
        if height == 0 {
            return Err(Invalid("row cannot advance"));
        }
        for c in &mut cells {
            c.rect.height_twips = height;
        }
        let rect = Rect {
            y_twips: self.y,
            width_twips: cells.iter().map(|c| c.rect.width_twips).sum(),
            height_twips: height,
            ..self.body
        };
        self.emit(Fragment::Row(RowFragment {
            block: self.block,
            row: plan.index,
            rect,
            repeated: start == RowStart::Repeated,
            continued: start == RowStart::Continued,
            continues: next.is_some() || minimum > height,
            cells,
        }))?;
        self.y += height;
        Ok((height, next))
    }
}

fn line_extent(line: &TextBox) -> i64 {
    i64::from(line.rect.y_twips) + i64::from(line.rect.height_twips)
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
        layout_with_config(
            body,
            width,
            lines * 200,
            &LayoutConfig::default().with_default_font_size_half_points(20),
        )
    }

    fn layout_with_config(
        body: &str,
        width: i32,
        height: i32,
        config: &LayoutConfig,
    ) -> Result<FlowLayout> {
        let xml = format!("<w:document xmlns:w='{WML_NS}'><w:body>{body}</w:body></w:document>");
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
        FlowDocument::from_xml(&xml)?.layout(&section, &FontMetricsTable::synthetic(), config)
    }

    fn table(content: &str) -> String {
        format!(
            "<w:tbl><w:tblGrid><w:gridCol w:w='630'/></w:tblGrid>\
             <w:tr><w:tc>{content}</w:tc></w:tr></w:tbl>"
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
    fn adjacent_spacing_fits_once_in_body_and_cell() -> Result<()> {
        for (after, before) in [(200, 100), (100, 200), (200, 200)] {
            let first = format!("<w:spacing w:before='500' w:after='{after}'/>");
            let second = format!("<w:spacing w:before='{before}' w:after='500'/>");
            let pair = paragraph(&first, "a") + &paragraph(&second, "b");
            let flow = layout(&(table(&pair) + &pair), 1000, 3)?;
            assert_eq!(flow.pages.len(), 2);
            let [Fragment::Row(row)] = flow.pages[0].fragments.as_slice() else {
                return Err(Invalid("expected a complete row"));
            };
            assert_eq!(row.rect.height_twips, 600);
            let [Fragment::Text { line: a, .. }, Fragment::Text { line: b, .. }] =
                flow.pages[1].fragments.as_slice()
            else {
                return Err(Invalid("expected two body lines"));
            };
            assert_eq!((a.rect.y_twips, b.rect.y_twips), (0, 400));
            assert_eq!(row.cells[0].lines, [a.clone(), b.clone()]);
        }
        Ok(())
    }

    #[test]
    fn paragraph_gap_drops_on_page_and_row_continuations() -> Result<()> {
        let pair = paragraph("<w:spacing w:after='2147483647'/>", "a")
            + &paragraph("<w:spacing w:before='100'/>", "b");
        let body = layout(&pair, 1000, 2)?;
        let cell = layout(&table(&pair), 1000, 2)?;
        assert_eq!(body.pages.len(), 2);
        assert_eq!(cell.pages.len(), 2);
        for (i, page) in cell.pages.iter().enumerate() {
            let [Fragment::Row(row)] = page.fragments.as_slice() else {
                return Err(Invalid("expected a split row"));
            };
            let [Fragment::Text { line, .. }] = body.pages[i].fragments.as_slice() else {
                return Err(Invalid("expected a body line"));
            };
            assert_eq!(row.continued, i == 1);
            assert_eq!(row.rect.height_twips, 200);
            assert_eq!(line.rect.y_twips, 0);
            assert_eq!(row.cells[0].lines, std::slice::from_ref(line));
        }
        Ok(())
    }

    #[test]
    fn merged_cell_gap_is_suppressed_after_a_repeated_header() -> Result<()> {
        let pair = paragraph("<w:spacing w:after='100'/>", "a") + &paragraph("", "b");
        let body = format!(
            "<w:tbl><w:tblGrid><w:gridCol w:w='630'/></w:tblGrid>\
             <w:tr><w:trPr><w:tblHeader/></w:trPr><w:tc><w:p/></w:tc></w:tr>\
             <w:tr><w:tc><w:tcPr><w:vMerge w:val='restart'/></w:tcPr>{pair}</w:tc></w:tr>\
             <w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc></w:tr></w:tbl>"
        );
        let same = layout(&body, 630, 4)?;
        assert_eq!(same.pages.len(), 1);
        let Some(Fragment::Row(last)) = same.pages[0].fragments.last() else {
            return Err(Invalid("expected a merged row"));
        };
        assert_eq!(last.cells[0].lines[0].rect.y_twips, 500);
        let split = layout(&body, 630, 3)?;
        assert_eq!(split.pages.len(), 2);
        let [Fragment::Row(header), Fragment::Row(last)] = split.pages[1].fragments.as_slice()
        else {
            return Err(Invalid("expected header and merged row"));
        };
        assert!(header.repeated);
        assert_eq!(last.cells[0].lines[0].text, "b");
        assert_eq!(last.cells[0].lines[0].rect.y_twips, 200);
        assert_eq!(last.rect.height_twips, 200);
        Ok(())
    }

    #[test]
    fn tabs_restart_at_each_visual_line_in_body_and_cell() -> Result<()> {
        let p = "<w:p><w:r><w:t>甲</w:t><w:tab/><w:t>乙</w:t><w:br/>\
                 <w:t>甲乙丙丁</w:t><w:tab/><w:t>戊</w:t></w:r></w:p>";
        for (stop, width) in [(420, 630), (450, 660)] {
            let config = LayoutConfig::default().with_default_tab_stop_twips(stop);
            let flow = layout_with_config(&format!("{p}{}", table(p)), width, 1500, &config)?;
            assert_eq!(flow.pages.len(), 1);
            let page = &flow.pages[0];
            assert_eq!(texts(page), ["甲\t乙", "甲乙丙", "丁\t戊"]);
            let Some(Fragment::Row(row)) = page.fragments.last() else {
                return Err(Invalid("expected a table"));
            };
            assert_eq!(row.cells[0].lines.len(), 3);
            for (i, cell) in row.cells[0].lines.iter().enumerate() {
                let Fragment::Text { line, .. } = &page.fragments[i] else {
                    return Err(Invalid("expected a body line"));
                };
                assert_eq!(line.rect.width_twips, if i == 1 { 630 } else { width });
                assert_eq!(cell.text, line.text);
                assert_eq!(cell.rect.width_twips, line.rect.width_twips);
            }
        }
        Ok(())
    }

    #[test]
    fn mixed_font_slots_share_ascent_and_descent_only_on_the_same_line() -> Result<()> {
        let p = paragraph("", "a甲乙");
        let config = LayoutConfig::default().with_default_font_size_half_points(20);
        let flow = layout_with_config(&(table(&p) + &p), 300, 416, &config)?;
        let [Fragment::Row(row)] = flow.pages[0].fragments.as_slice() else {
            return Err(Invalid("expected a complete row"));
        };
        // CJK ascent (176) plus Latin descent (40), then CJK alone.
        assert_eq!(row.rect.height_twips, 416);
        let lines = &row.cells[0].lines;
        assert_eq!(lines[0].rect.height_twips, 216);
        assert_eq!(lines[1].rect.height_twips, 200);
        assert_eq!(texts(&flow.pages[1]), ["a甲", "乙"]);
        Ok(())
    }

    #[test]
    fn wrapped_and_empty_lines_use_their_own_metrics() -> Result<()> {
        for (rule, heights) in [
            ("<w:spacing w:line='360'/>", [300, 600, 300, 300]),
            (
                "<w:spacing w:lineRule='atLeast' w:line='250'/>",
                [250, 400, 250, 250],
            ),
            ("<w:spacing w:lineRule='exact' w:line='220'/>", [220; 4]),
        ] {
            let p = format!(
                "<w:p><w:pPr>{rule}</w:pPr><w:r><w:t>甲</w:t></w:r>\
                 <w:r><w:rPr><w:sz w:val='40'/></w:rPr><w:t>乙</w:t><w:br/><w:br/></w:r>\
                 <w:r><w:t>丙</w:t></w:r></w:p>"
            );
            let height = heights.iter().sum();
            let config = LayoutConfig::default().with_default_font_size_half_points(20);
            let flow = layout_with_config(&(table(&p) + &p), 400, height, &config)?;
            assert_eq!(flow.pages.len(), 2);
            let [Fragment::Row(row)] = flow.pages[0].fragments.as_slice() else {
                return Err(Invalid("expected a complete row"));
            };
            assert_eq!(row.rect.height_twips, height);
            assert_eq!(texts(&flow.pages[1]), ["甲", "乙", "", "丙"]);
            assert_eq!(row.cells[0].lines.len(), 4);
            let mut y = 0;
            for (i, h) in heights.into_iter().enumerate() {
                let Fragment::Text { line, .. } = &flow.pages[1].fragments[i] else {
                    return Err(Invalid("expected a body line"));
                };
                assert_eq!((line.rect.y_twips, line.rect.height_twips), (y, h));
                assert_eq!(row.cells[0].lines[i], *line);
                y += h;
            }
        }
        Ok(())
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
