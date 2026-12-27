use std::collections::BTreeMap;

use super::*;
use crate::pagination::engine::{
    apply_line_spacing, compute_line_x, default_line_metrics, validate_section, ResolutionContext,
};
use crate::pagination::linebreak::{choose_line_end, line_text, trimmed_width, Glyph};
use crate::pagination::{FontMetricsTable, LayoutConfig, LayoutDiagnostic, Rect, Section};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextBox {
    pub text: String,
    pub rect: Rect,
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
        for (block, item) in self.blocks().iter().enumerate() {
            flow.block = block;
            match item {
                Block::Paragraph(p) => flow.paragraph(p)?,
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

    pub fn emit(&mut self, fragment: Fragment) -> Result<()> {
        self.charge(1, 0)?;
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

    fn paragraph(&mut self, p: &'a Paragraph) -> Result<()> {
        let text = &p.text;
        let measured = self.measure(text, &p.images, self.body.width_twips)?;
        self.space(text.spacing_before_twips);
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
        if self.y > self.body.y_twips && (text.page_break_before || self.room() < needed) {
            self.advance()?;
        }
        // Reserve floating geometry up front. Emit objects at their actual
        // run offsets, including multiple pictures at the same text offset.
        let anchor_page = self.pages.len() - 1;
        let mut anchors = BTreeMap::new();
        for i in &p.images {
            if let Some(a) = &i.anchor {
                anchors.insert(i.id, self.anchor(i, a, measured.height));
            }
        }
        let mut first = true;
        let mut offset = 0;
        for hard in measured.glyphs.split(|g| g.ch == '\n') {
            let mut start = 0;
            let mut band_height = measured.height;
            loop {
                self.charge(1, 0)?;
                if self.room() < band_height {
                    self.advance()?;
                }
                let (left, width) = self.band(band_height)?;
                let (end, x) = match line_range(text, hard, start, left, width, first) {
                    Ok(line) => line,
                    Err(_) if width < self.body.width_twips => {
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
                    Err(error) => return Err(error),
                };
                let stop = offset + end + usize::from(end == hard.len());
                let objects = &measured.objects[measured
                    .objects
                    .partition_point(|(at, _)| *at < offset + start)
                    ..measured.objects.partition_point(|(at, _)| *at < stop)];
                let mut height = measured.height;
                for &(_, i) in objects {
                    if i.anchor.is_none() {
                        height = height.max(size(i, width, self.body.height_twips).1);
                    }
                }
                if height > band_height && !self.floats.is_empty() {
                    band_height = height;
                    continue;
                }
                if height > self.room() {
                    self.advance()?;
                    continue;
                }
                let mut from = start;
                let mut cursor = x;
                for &(index, i) in objects {
                    let at = index - offset;
                    if from < at {
                        self.emit_text(hard, from, at, cursor, height)?;
                    }
                    cursor = hard[from..at]
                        .iter()
                        .fold(cursor, |x, g| x.saturating_add(g.advance_twips));
                    if let Some(&rect) = anchors.get(&i.id) {
                        self.charge(1, 0)?;
                        self.pages[anchor_page].fragments.push(Fragment::Image {
                            block: self.block,
                            image: placed(i, rect),
                        });
                        from = at;
                        continue;
                    }
                    let (w, h) = size(i, width, self.body.height_twips);
                    let rect = Rect {
                        x_twips: cursor,
                        y_twips: self.y + height - h,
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
                if from < end || hard.is_empty() {
                    self.emit_text(hard, from, end, cursor, height)?;
                }
                self.y += height;
                band_height = measured.height;
                first = false;
                if end == hard.len() {
                    break;
                }
                start = end;
            }
            offset += hard.len() + 1;
        }
        self.after = text.spacing_after_twips;
        Ok(())
    }

    fn emit_text(
        &mut self,
        hard: &[Glyph],
        from: usize,
        to: usize,
        x: i32,
        height: i32,
    ) -> Result<()> {
        let rect = Rect {
            x_twips: x,
            y_twips: self.y,
            width_twips: trimmed_width(hard, from, to) as i32,
            height_twips: height,
        };
        self.emit(Fragment::Text {
            block: self.block,
            line: TextBox {
                rect,
                text: line_text(hard, from, to),
            },
        })
    }

    fn band(&mut self, height: i32) -> Result<(i32, i32)> {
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
                return Ok((left, end - left));
            }
            self.y = skip.min(bottom(self.body));
            if self.room() < height {
                self.advance()?;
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
    let mut end = start + choose_line_end(window, 0, available, p.kinsoku);
    let mut used = trimmed_width(hard, start, end);
    if used > available {
        end = start + choose_line_end(window, 0, available, false);
        used = trimmed_width(hard, start, end);
    }
    let x = compute_line_x(p, i64::from(left), i64::from(width), first, used);
    if x < left || i64::from(x) + used > i64::from(left) + i64::from(width) {
        return Err(Invalid("glyph outside printable width"));
    }
    Ok((end, x))
}
