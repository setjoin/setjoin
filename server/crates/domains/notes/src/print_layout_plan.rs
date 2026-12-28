//! Geometry only, at one point per canvas unit. Slice the visible document
//! vertically and clip horizontal overflow without rescaling or reflowing it.
//! The screen viewport, source identities, links and payloads stay out of the plan.
#![forbid(unsafe_code)]

use crate::canonical::{CATEGORY_MAX, CONTENT_BYTES_MAX, CONTENT_NODES_MAX};
use crate::canvas::{Access, Content, Layout, Rect, Source};
pub use crate::ink_pdf_export_plan::{Audience, MAX_PAGES};
use crate::ink_pdf_export_plan::{MAX_COMMANDS, MAX_DRAW_POINTS, MAX_DRAW_TEXT_BYTES};
use crate::ink_stroke_model::{InkCanvas, InkError, InkStroke, MAX_CANVAS_SIDE};
use std::collections::BTreeSet;

pub const MAX_PAGE_SIDE_PT: f64 = 14_400.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Margins {
    pub left: f64,
    pub right: f64,
    pub top: f64,
    pub bottom: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageSetup {
    pub width: f64,
    pub height: f64,
    pub margins: Margins,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    PageDenied,
    InvalidPage,
    InvalidMargins,
    InvalidBounds,
    DuplicateBlock,
    UnsupportedContent,
    BlockLimit,
    TextLimit,
    TagLimit,
    Ink(InkError),
    PageLimit,
    DrawLimit,
}

/// Page-local block IDs and zero-based indices in the authorized input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Item {
    Text(u64),
    Image(u64),
    PersonalTag(usize),
    Stroke(usize),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Fragment {
    pub item: Item,
    /// Intersect the original drawing with this bottom-left PDF rectangle.
    /// Never fit a crossing image or path to the clipped rectangle.
    pub clip: Rect<f64>,
}

#[derive(Debug, PartialEq)]
pub struct PrintPage {
    /// Half-open vertical slice in top-left canvas coordinates. Map a canvas
    /// point to (left margin + x, bottom margin + (canvas_bottom - y)).
    pub canvas_top: f64,
    pub canvas_bottom: f64,
    pub fragments: Vec<Fragment>,
}

impl PageSetup {
    pub(crate) fn printable(self) -> Result<Rect<f64>, PlanError> {
        let span = |side: f64, start: f64, end: f64| {
            if !side.is_finite() || side <= 0.0 || side > MAX_PAGE_SIDE_PT {
                return Err(PlanError::InvalidPage);
            }
            // Reject margins that vanish in page coordinates, including
            // subnormal values rounded away by subtraction.
            for margin in [start, end] {
                if !margin.is_finite() || margin <= 0.0 || margin >= side || side - margin >= side {
                    return Err(PlanError::InvalidMargins);
                }
            }
            let length = side - (start + end);
            if length <= 0.0 || start + length <= start || start + length >= side {
                return Err(PlanError::InvalidMargins);
            }
            Ok(length)
        };
        let m = self.margins;
        Ok(Rect {
            x: m.left,
            y: m.bottom,
            width: span(self.width, m.left, m.right)?,
            height: span(self.height, m.bottom, m.top)?,
        })
    }
}

struct Bounds {
    left: f64,
    top: f64,
    right: f64,
    bottom: f64,
}

impl Bounds {
    fn from_rect(rect: Rect<f64>) -> Result<Self, PlanError> {
        let end = |origin: f64, size: f64| {
            if !origin.is_finite()
                || origin.abs() > MAX_CANVAS_SIDE
                || !size.is_finite()
                || size <= 0.0
                || size > MAX_CANVAS_SIDE
                || origin + size <= origin
            {
                return Err(PlanError::InvalidBounds);
            }
            Ok(origin + size)
        };
        let canonical = |v: f64| if v == 0.0 { 0.0 } else { v };
        Ok(Self {
            left: canonical(rect.x),
            top: canonical(rect.y),
            right: end(rect.x, rect.width)?,
            bottom: end(rect.y, rect.height)?,
        })
    }

    /// Called only after InkCanvas validation. Include the pen radius even
    /// for a single dot, and keep its footprint inside the ink surface.
    fn stroke(ink: &InkCanvas<'_>, stroke: &InkStroke<'_>) -> Self {
        let radius = f64::from(stroke.width) / 2.0;
        let mut bounds = Self {
            left: ink.width,
            top: ink.height,
            right: 0.0,
            bottom: 0.0,
        };
        for point in stroke.points {
            let (x, y) = (f64::from(point.x), f64::from(point.y));
            bounds.left = bounds.left.min(x - radius);
            bounds.top = bounds.top.min(y - radius);
            bounds.right = bounds.right.max(x + radius);
            bounds.bottom = bounds.bottom.max(y + radius);
        }
        bounds.right = bounds.right.min(ink.width);
        bounds.bottom = bounds.bottom.min(ink.height);
        bounds
    }
}

struct Planner {
    body: Rect<f64>,
    pages: Vec<PrintPage>,
    commands_left: usize,
    points_left: usize,
    text_bytes_left: usize,
}

impl Planner {
    fn extend_to(&mut self, bottom: f64) -> Result<(), PlanError> {
        let mut top = self.pages.last().map_or(0.0, |page| page.canvas_bottom);
        while top < bottom {
            let number = self
                .pages
                .len()
                .checked_add(1)
                .filter(|n| *n <= MAX_PAGES)
                .ok_or(PlanError::PageLimit)?;
            // Multiply by the bounded page number once. Repeated addition
            // would let fractional page heights drift across exact breaks.
            let end = number as f64 * self.body.height;
            self.pages.push(PrintPage {
                canvas_top: top,
                canvas_bottom: end,
                fragments: Vec::new(),
            });
            top = end;
        }
        Ok(())
    }

    // A crossing fragment requires rendering the original text or stroke
    // again. Charge its full byte or point count on every intersected sheet.
    fn place(&mut self, item: Item, bounds: Bounds, cost: usize) -> Result<(), PlanError> {
        let body = self.body;
        let left = bounds.left.max(0.0);
        let right = bounds.right.min(body.width);
        if right <= left || bounds.bottom <= 0.0 {
            return Ok(());
        }
        self.extend_to(bounds.bottom)?;
        for page in &mut self.pages {
            let top = bounds.top.max(page.canvas_top);
            let bottom = bounds.bottom.min(page.canvas_bottom);
            if bottom <= top {
                continue;
            }
            self.commands_left = self
                .commands_left
                .checked_sub(1)
                .ok_or(PlanError::DrawLimit)?;
            let budget = match item {
                Item::Stroke(_) => Some(&mut self.points_left),
                Item::Text(_) => Some(&mut self.text_bytes_left),
                Item::Image(_) | Item::PersonalTag(_) => None,
            };
            if let Some(left) = budget {
                *left = left.checked_sub(cost).ok_or(PlanError::DrawLimit)?;
            }
            let x = body.x + left;
            let y = body.y + (page.canvas_bottom - bottom);
            let width = (body.x + right) - x;
            let height = (body.y + (page.canvas_bottom - top).min(body.height)) - y;
            if width <= 0.0 || height <= 0.0 {
                return Err(PlanError::InvalidBounds);
            }
            page.fragments.push(Fragment {
                item,
                clip: Rect {
                    x,
                    y,
                    width,
                    height,
                },
            });
        }
        Ok(())
    }
}

/// Bind access to this viewer and destination. Verify ownership before using
/// the owner audience. Supply trusted, premeasured owner tag boxes in display
/// order and only ink approved for this audience. A shared copy omits owner
/// ink unless the caller explicitly selects and authorizes a shared print.
/// Recheck the same sources before rendering. Mail needs live mail access.
///
/// Retain blank slices between visible items and one sheet for an empty note.
/// Blocks use canvas reading order, then tags, then strokes in paint order.
pub fn plan_print_layout(
    layout: &Layout,
    access: &impl Access,
    ink: Option<&InkCanvas<'_>>,
    personal_tags: &[Rect<f64>],
    setup: PageSetup,
    audience: Audience,
) -> Result<Vec<PrintPage>, PlanError> {
    if matches!(layout.page, Source::EmailReference(_)) || !access.can_read_page(layout.page) {
        return Err(PlanError::PageDenied);
    }
    let body = setup.printable()?;
    let shared = audience == Audience::Shared || matches!(layout.page, Source::SharedCopy(_));
    let ink = match audience {
        Audience::Owner(_) if shared => None,
        _ => ink,
    };
    if layout.blocks.len() > CONTENT_NODES_MAX {
        return Err(PlanError::BlockLimit);
    }
    if !shared && personal_tags.len() > CATEGORY_MAX {
        return Err(PlanError::TagLimit);
    }
    let mut ids = BTreeSet::new();
    let mut blocks = Vec::new();
    let mut remaining = CONTENT_BYTES_MAX;
    for block in &layout.blocks {
        if shared && matches!(block.source, Source::EmailReference(_)) {
            continue;
        }
        let Some(content) = access.resolve(block.source) else {
            continue;
        };
        if !ids.insert(block.id) {
            return Err(PlanError::DuplicateBlock);
        }
        let (item, bytes) = match content {
            Content::Text(text) => {
                remaining = remaining
                    .checked_sub(text.len())
                    .ok_or(PlanError::TextLimit)?;
                (Item::Text(block.id), text.len())
            }
            Content::Image { .. } => (Item::Image(block.id), 0),
            _ => return Err(PlanError::UnsupportedContent),
        };
        blocks.push((block, item, bytes));
    }
    blocks.sort_unstable_by_key(|(b, ..)| (b.bounds.y, b.bounds.x, b.id));

    let mut planner = Planner {
        body,
        pages: Vec::new(),
        commands_left: MAX_COMMANDS,
        points_left: MAX_DRAW_POINTS,
        text_bytes_left: MAX_DRAW_TEXT_BYTES,
    };
    planner.extend_to(body.height)?;
    for (block, item, bytes) in blocks {
        let b = block.bounds;
        let bounds = Bounds::from_rect(Rect {
            x: f64::from(b.x),
            y: f64::from(b.y),
            width: f64::from(b.width),
            height: f64::from(b.height),
        })?;
        planner.place(item, bounds, bytes)?;
    }
    if !shared {
        for (index, &rect) in personal_tags.iter().enumerate() {
            planner.place(Item::PersonalTag(index), Bounds::from_rect(rect)?, 0)?;
        }
    }
    if let Some(ink) = ink {
        ink.canonicalize().map_err(PlanError::Ink)?;
        for (index, stroke) in ink.strokes.iter().enumerate() {
            planner.place(
                Item::Stroke(index),
                Bounds::stroke(ink, stroke),
                stroke.points.len(),
            )?;
        }
    }
    Ok(planner.pages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{Block, Viewport};
    use crate::ink_stroke_model::{InkColor, OwnerOnly, Point, Tool, MAX_POINTS_PER_STROKE};
    use std::cell::Cell;

    const PAGE: Source = Source::PrivateOriginal([1; 16]);
    const TEXT: Source = Source::SharedCopy([2; 16]);
    const IMAGE: Source = Source::SharedCopy([3; 16]);
    const MAIL: Source = Source::EmailReference([4; 16]);
    const OWNER: Audience = Audience::Owner(OwnerOnly);
    // A 100 by 100 printable area with asymmetric margins.
    const PAPER: PageSetup = PageSetup {
        width: 130.0,
        height: 140.0,
        margins: Margins {
            left: 10.0,
            right: 20.0,
            top: 25.0,
            bottom: 15.0,
        },
    };

    struct Viewer {
        allowed: bool,
        text: Content,
        image: Content,
        mail: Option<Content>,
        reads: Cell<usize>,
    }

    impl Access for Viewer {
        fn can_read_page(&self, _: Source) -> bool {
            self.allowed
        }

        fn resolve(&self, source: Source) -> Option<&Content> {
            match source {
                TEXT => Some(&self.text),
                IMAGE => Some(&self.image),
                MAIL => {
                    self.reads.set(self.reads.get() + 1);
                    self.mail.as_ref()
                }
                _ => None,
            }
        }
    }

    fn viewer() -> Viewer {
        Viewer {
            allowed: true,
            text: Content::Text("Note".into()),
            image: Content::Image {
                alt_text: "Image".into(),
                recognized_text: None,
            },
            mail: Some(Content::Text("Private mail_ref".into())),
            reads: Cell::new(0),
        }
    }

    fn note(blocks: Vec<Block>) -> Layout {
        Layout {
            page: PAGE,
            viewport: Viewport::default(),
            blocks,
        }
    }

    fn rect<T>(x: T, y: T, width: T, height: T) -> Rect<T> {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    fn block(id: u64, source: Source, bounds: Rect<i32>) -> Block {
        Block {
            id,
            source,
            bounds,
            layer: 0,
            link: None,
        }
    }

    fn print(layout: &Layout) -> Result<Vec<PrintPage>, PlanError> {
        plan_print_layout(layout, &viewer(), None, &[], PAPER, OWNER)
    }

    #[test]
    fn invalid_dimensions_and_exhausted_margins_fail_closed() {
        for bad in [
            0.0,
            -0.0,
            -1.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::MAX,
        ] {
            for setup in [
                PageSetup {
                    width: bad,
                    ..PAPER
                },
                PageSetup {
                    height: bad,
                    ..PAPER
                },
            ] {
                assert_eq!(setup.printable(), Err(PlanError::InvalidPage));
            }
            let m = PAPER.margins;
            for margins in [
                Margins { left: bad, ..m },
                Margins { right: bad, ..m },
                Margins { top: bad, ..m },
                Margins { bottom: bad, ..m },
            ] {
                assert_eq!(
                    PageSetup { margins, ..PAPER }.printable(),
                    Err(PlanError::InvalidMargins)
                );
            }
        }
        let m = PAPER.margins;
        for margins in [
            Margins { left: 110.0, ..m },
            Margins { bottom: 116.0, ..m },
            Margins {
                top: f64::MIN_POSITIVE,
                ..m
            },
        ] {
            assert_eq!(
                PageSetup { margins, ..PAPER }.printable(),
                Err(PlanError::InvalidMargins)
            );
        }
    }

    #[test]
    fn shared_print_omits_private_geometry_before_lookup_or_pagination() {
        let mut access = viewer();
        let public = block(1, TEXT, rect(0, 0, 20, 20));
        let expected = print(&note(vec![public])).unwrap();
        let mut layout = note(vec![block(2, MAIL, rect(0, 100, 10, 10)), public]);
        let tags = [rect(0.0, 200.0, 10.0, 5.0)];
        let plan = |access: &Viewer, layout: &Layout, tags: &[Rect<f64>], audience| {
            plan_print_layout(layout, access, None, tags, PAPER, audience)
        };
        assert_eq!(
            plan(&access, &layout, &tags, Audience::Shared).unwrap(),
            expected
        );
        layout.page = Source::SharedCopy([5; 16]);
        let invalid = [rect(f64::NAN, 0.0, 0.0, 0.0); CATEGORY_MAX + 1];
        assert_eq!(plan(&access, &layout, &invalid, OWNER).unwrap(), expected);
        assert_eq!(access.reads.get(), 0);
        layout.page = PAGE;
        let pages = plan(&access, &layout, &tags, OWNER).unwrap();
        assert_eq!(access.reads.get(), 1);
        assert_eq!(pages.len(), 3);
        assert_eq!(pages[1].fragments[0].item, Item::Text(2));
        assert_eq!(pages[2].fragments[0].item, Item::PersonalTag(0));
        access.mail = None;
        assert_eq!(plan(&access, &layout, &[], OWNER).unwrap(), expected);
        access.allowed = false;
        assert_eq!(
            plan(&access, &layout, &tags, OWNER),
            Err(PlanError::PageDenied)
        );
        assert_eq!(access.reads.get(), 2);
    }

    #[test]
    fn image_overflow_clips_to_margins_and_exact_edges_do_not_repeat() {
        let mut layout = note(vec![
            block(4, TEXT, rect(0, 100, 5, 100)),
            block(3, IMAGE, rect(-5, 90, 120, 30)),
            block(2, TEXT, rect(0, -5, 20, 105)),
            block(1, IMAGE, rect(100, 15000, 1, 1)),
        ]);
        let pages = print(&layout).unwrap();
        layout.viewport.zoom_percent = 200;
        layout.blocks.reverse();
        assert_eq!(print(&layout).unwrap(), pages);
        assert_eq!(pages.len(), 2);
        assert_eq!(
            pages[0].fragments,
            [
                Fragment {
                    item: Item::Text(2),
                    clip: rect(10.0, 15.0, 20.0, 100.0)
                },
                Fragment {
                    item: Item::Image(3),
                    clip: rect(10.0, 15.0, 100.0, 10.0)
                },
            ]
        );
        assert_eq!(
            pages[1].fragments,
            [
                Fragment {
                    item: Item::Image(3),
                    clip: rect(10.0, 95.0, 100.0, 20.0)
                },
                Fragment {
                    item: Item::Text(4),
                    clip: rect(10.0, 15.0, 5.0, 100.0)
                },
            ]
        );
    }

    #[test]
    fn fractional_breaks_reuse_endpoints_and_normalize_signed_zero() {
        let setup = PageSetup {
            height: 40.1,
            ..PAPER
        };
        let height = setup.printable().unwrap().height;
        let plan = |zero| {
            let tags = [rect(zero, zero, 1.0, 11.0 * height)];
            plan_print_layout(&note(vec![]), &viewer(), None, &tags, setup, OWNER).unwrap()
        };
        let pages = plan(-0.0);
        assert_eq!(pages, plan(0.0));
        assert_eq!(pages.len(), 11);
        assert_eq!(pages[0].canvas_top.to_bits(), 0);
        for (previous, next) in pages.iter().zip(pages.iter().skip(1)) {
            assert_eq!(previous.canvas_bottom, next.canvas_top);
        }
    }

    fn print_ink(page: Source, points: &[Point]) -> Result<Vec<PrintPage>, PlanError> {
        let strokes = [InkStroke {
            tool: Tool::Pen,
            color: InkColor::Blue,
            width: 4.0,
            points,
        }];
        let ink = InkCanvas {
            scope: OwnerOnly,
            width: 90.0,
            height: 10100.0,
            strokes: &strokes,
        };
        let layout = Layout {
            page,
            ..note(vec![])
        };
        plan_print_layout(&layout, &viewer(), Some(&ink), &[], PAPER, OWNER)
    }

    #[test]
    fn shared_copy_omits_owner_ink_before_validation_and_pagination() {
        let shared = Source::SharedCopy([5; 16]);
        let dot = Point {
            x: 10.0,
            y: 200.0,
            pressure: 0.5,
        };
        let blank = print(&note(vec![])).unwrap();
        assert_eq!(print_ink(PAGE, &[dot]).unwrap().len(), 3);
        assert_eq!(print_ink(shared, &[dot]).unwrap(), blank);
        let invalid = Point { x: f32::NAN, ..dot };
        assert_eq!(print_ink(shared, &[invalid]).unwrap(), blank);
    }

    #[test]
    fn stroke_radius_crosses_break_and_stops_at_canvas_edge() {
        let dot = Point {
            x: 90.0,
            y: 100.0,
            pressure: 0.5,
        };
        let pages = print_ink(PAGE, &[dot]).unwrap();
        assert_eq!(pages.len(), 2);
        for (page, y) in pages.iter().zip([15.0, 113.0]) {
            assert_eq!(
                page.fragments,
                [Fragment {
                    item: Item::Stroke(0),
                    clip: rect(98.0, y, 2.0, 2.0),
                }]
            );
        }
        assert_eq!(
            print_ink(PAGE, &[Point { x: f32::NAN, ..dot }]),
            Err(PlanError::Ink(InkError::InvalidCoordinate))
        );
        let mut long = vec![dot; MAX_POINTS_PER_STROKE];
        long[0].y = 10000.0;
        assert_eq!(print_ink(PAGE, &long), Err(PlanError::DrawLimit));
    }

    #[test]
    fn page_limit_is_inclusive_and_sparse_pages_keep_their_positions() {
        assert_eq!(print(&note(vec![])).unwrap().len(), 1);
        let end = MAX_PAGES as i32 * 100;
        let at = |y| print(&note(vec![block(1, TEXT, rect(0, y, 1, 1))]));
        let pages = at(end - 1).unwrap();
        assert_eq!(pages.len(), MAX_PAGES);
        assert!(pages[0].fragments.is_empty());
        assert_eq!(pages[MAX_PAGES - 1].fragments.len(), 1);
        assert_eq!(at(end), Err(PlanError::PageLimit));
    }

    #[test]
    fn text_input_and_repeated_rendering_have_independent_limits() {
        let mut access = viewer();
        let check = |access: &Viewer, height| {
            let layout = note(vec![block(1, TEXT, rect(0, 0, 10, height))]);
            plan_print_layout(&layout, access, None, &[], PAPER, OWNER)
        };
        access.text = Content::Text("x".repeat(CONTENT_BYTES_MAX + 1));
        assert_eq!(check(&access, 1), Err(PlanError::TextLimit));
        access.text = Content::Text("x".repeat(CONTENT_BYTES_MAX));
        assert_eq!(check(&access, 400).unwrap().len(), 4);
        assert_eq!(check(&access, 401), Err(PlanError::DrawLimit));
        access.text = Content::Table(vec![]);
        assert_eq!(check(&access, 1), Err(PlanError::UnsupportedContent));
    }

    #[test]
    fn bad_bounds_duplicate_ids_and_work_amplification_are_rejected() {
        let image = block(1, IMAGE, rect(0, 0, 1, 1));
        assert_eq!(print(&note(vec![image; 2])), Err(PlanError::DuplicateBlock));
        assert_eq!(
            print(&note(vec![image; CONTENT_NODES_MAX + 1])),
            Err(PlanError::BlockLimit)
        );
        for bad in [rect(0, 0, 0, 1), rect(0, 0, 1, -1), rect(i32::MAX, 0, 1, 1)] {
            assert_eq!(
                print(&note(vec![block(1, IMAGE, bad)])),
                Err(PlanError::InvalidBounds)
            );
        }
        let tags = [rect(0.0, 0.0, 1.0, 1.0); CATEGORY_MAX + 1];
        assert_eq!(
            plan_print_layout(&note(vec![]), &viewer(), None, &tags, PAPER, OWNER),
            Err(PlanError::TagLimit)
        );
        let many = (0..=MAX_COMMANDS / MAX_PAGES)
            .map(|id| block(id as u64, IMAGE, rect(0, 0, 1, MAX_PAGES as i32 * 100)))
            .collect();
        assert_eq!(print(&note(many)), Err(PlanError::DrawLimit));
    }
}
