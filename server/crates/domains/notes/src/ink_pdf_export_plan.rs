//! In-memory PDF draw lists. Canvas units are points at 100% scale, with the
//! origin at the top left. Output uses PDF points from each page's bottom left.
//! The display viewport, source identities and links never enter a draw list.
#![forbid(unsafe_code)]

use crate::canonical::{CONTENT_BYTES_MAX, CONTENT_NODES_MAX};
use crate::canvas::{Access, Content, Layout, Rect, Source};
use crate::ink_stroke_model::{InkCanvas, InkColor, InkError, OwnerOnly, Tool, MAX_TOTAL_POINTS};
use std::collections::BTreeSet;

pub const MAX_PAGES: usize = 128;
pub const MAX_COMMANDS: usize = 32_768;
/// Allow some overlap at page breaks, but bound total renderer work too.
pub const MAX_DRAW_POINTS: usize = 4 * MAX_TOTAL_POINTS;
pub const MAX_DRAW_TEXT_BYTES: usize = 4 * CONTENT_BYTES_MAX;
const MAX_PAGE_SIDE_PT: u16 = 14_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageFormat {
    A4,
    Letter,
    /// Full canvas width up to the PDF page limit, with uniform vertical slices.
    InfiniteSlice {
        height_pt: u16,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audience {
    Owner(OwnerOnly),
    Shared,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    PageDenied,
    Ink(InkError),
    InvalidSlice,
    BlockLimit,
    DuplicateBlock,
    InvalidBounds,
    UnsupportedContent,
    InvalidText,
    TextLimit,
    PageLimit,
    DrawLimit,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PdfPoint {
    pub x: f64,
    pub y: f64,
    pub pressure: f32,
}

#[derive(Debug, PartialEq)]
pub enum DrawCommand<'a> {
    /// Lay out plain text in the entire box before clipping. Escape as PDF
    /// string data at render time. Never interpret text as PDF operators.
    Text { bounds: Rect<f64>, text: &'a str },
    /// A single point draws a dot. Stroke width is in PDF points.
    Stroke {
        tool: Tool,
        color: InkColor,
        width: f64,
        points: Vec<PdfPoint>,
    },
}

#[derive(Debug, PartialEq)]
pub struct PdfPage<'a> {
    pub width: f64,
    pub height: f64,
    /// Apply this clip before painting any commands. A crossing path or text
    /// box retains its full geometry on each intersected page to preserve
    /// joins, pressure and line breaks. Its origin can be outside the clip.
    pub clip: Rect<f64>,
    pub commands: Vec<DrawCommand<'a>>,
}

struct TextBlock<'a> {
    id: u64,
    bounds: Rect<i32>,
    text: &'a str,
}

/// Input is the trusted layout, bounded before any projection or sorting.
/// Resolve only drawable sources and follow the canvas export reading order.
fn text_blocks<'a>(
    layout: &Layout,
    access: &'a impl Access,
    ink: &InkCanvas<'_>,
    audience: Audience,
) -> Result<Vec<TextBlock<'a>>, PlanError> {
    if layout.blocks.len() > CONTENT_NODES_MAX {
        return Err(PlanError::BlockLimit);
    }
    let shared = audience == Audience::Shared || matches!(layout.page, Source::SharedCopy(_));
    let mut ids = BTreeSet::new();
    let mut visible = Vec::new();
    let mut remaining = CONTENT_BYTES_MAX;
    for block in &layout.blocks {
        if shared && matches!(block.source, Source::EmailReference(_)) {
            continue;
        }
        let Some(content) = access.resolve(block.source) else {
            continue;
        };
        let Content::Text(text) = content else {
            return Err(PlanError::UnsupportedContent);
        };
        if !ids.insert(block.id) {
            return Err(PlanError::DuplicateBlock);
        }
        let b = block.bounds;
        let inside = |start: i32, length: i32, limit: f64| {
            start >= 0
                && length > 0
                && start
                    .checked_add(length)
                    .is_some_and(|end| f64::from(end) <= limit)
        };
        if !inside(b.x, b.width, ink.width) || !inside(b.y, b.height, ink.height) {
            return Err(PlanError::InvalidBounds);
        }
        remaining = remaining
            .checked_sub(text.len())
            .ok_or(PlanError::TextLimit)?;
        if text.contains('\0') {
            return Err(PlanError::InvalidText);
        }
        visible.push(TextBlock {
            id: block.id,
            bounds: b,
            text,
        });
    }
    visible.sort_unstable_by_key(|block| (block.bounds.y, block.bounds.x, block.id));
    Ok(visible)
}

fn blank_pages<'a>(
    ink: &InkCanvas<'_>,
    format: PageFormat,
) -> Result<(impl Fn(f64) -> f64, Vec<PdfPage<'a>>), PlanError> {
    let (width, height) = match format {
        PageFormat::A4 => (595.28, 841.89),
        PageFormat::Letter => (612.0, 792.0),
        PageFormat::InfiniteSlice { height_pt } => {
            if !(1..=MAX_PAGE_SIDE_PT).contains(&height_pt) {
                return Err(PlanError::InvalidSlice);
            }
            (
                ink.width.clamp(1.0, f64::from(MAX_PAGE_SIDE_PT)),
                f64::from(height_pt),
            )
        }
    };
    // Multiply before dividing so rounding the ratio cannot push an exact
    // page edge into the next slice. The ink model bounds both factors.
    let canvas_width = ink.width;
    let scale = move |value: f64| {
        if canvas_width > width {
            value * width / canvas_width
        } else {
            value
        }
    };
    let mut total_height = scale(ink.height);
    if canvas_width > width {
        // Fractional canvas dimensions can round either way at a page edge.
        // Compare the cross products relative to the same rounded product
        // so even an overrun smaller than one PDF coordinate step survives.
        let edge = (total_height / height).round() * height;
        let product = edge * canvas_width;
        let actual = ink.height.mul_add(width, -product);
        let boundary = edge.mul_add(canvas_width, -product);
        total_height = if actual > boundary {
            total_height.max(edge.next_up())
        } else if actual == boundary {
            edge
        } else {
            total_height.min(edge)
        };
    }
    if total_height > height * MAX_PAGES as f64 {
        return Err(PlanError::PageLimit);
    }
    let mut pages = Vec::new();
    for index in 0..MAX_PAGES {
        let top = index as f64 * height;
        let used = (total_height - top).min(height);
        // A subnormal input can vanish when scaled or translated into PDF space.
        if height - used >= height {
            return Err(PlanError::Ink(InkError::InvalidDimensions));
        }
        pages.push(PdfPage {
            width,
            height,
            clip: Rect {
                x: 0.0,
                y: height - used,
                width: ink.width.min(width),
                height: used,
            },
            commands: Vec::new(),
        });
        if total_height <= (index as f64 + 1.0) * height {
            break;
        }
    }
    Ok((scale, pages))
}

/// Use the same boundary for the end of one slice and the start of the next.
/// The returned bottom is the PDF y origin in scaled canvas coordinates.
fn intersecting<'p, 'a>(
    pages: &'p mut [PdfPage<'a>],
    start: f64,
    end: f64,
) -> impl Iterator<Item = (&'p mut PdfPage<'a>, f64)> {
    pages
        .iter_mut()
        .enumerate()
        .filter_map(move |(index, page)| {
            let top = index as f64 * page.height;
            let bottom = (index as f64 + 1.0) * page.height;
            (start < bottom && end > top).then_some((page, bottom))
        })
}

/// Bind access to the current viewer and destination for this operation.
/// The trusted caller must verify ownership and consent for the exact ink
/// being released, including explicit permission for a shared export.
/// Only a private owner export can resolve mail, subject to live mail access.
///
/// The declared canvas determines pagination, including blank slices. Text
/// paints in reading order, followed by ink in the original paint order.
pub fn plan_export<'a>(
    layout: &Layout,
    access: &'a impl Access,
    ink: &InkCanvas<'_>,
    format: PageFormat,
    audience: Audience,
) -> Result<Vec<PdfPage<'a>>, PlanError> {
    if matches!(layout.page, Source::EmailReference(_)) || !access.can_read_page(layout.page) {
        return Err(PlanError::PageDenied);
    }
    // Use the model's single validation contract. Drop its bounded private
    // encoding immediately, without ever including it in the export.
    ink.canonicalize().map_err(PlanError::Ink)?;
    let (scale, mut pages) = blank_pages(ink, format)?;
    let mut commands_left = MAX_COMMANDS;
    let mut bytes_left = MAX_DRAW_TEXT_BYTES;
    let mut points_left = MAX_DRAW_POINTS;
    for block in text_blocks(layout, access, ink, audience)? {
        let b = block.bounds;
        let start = scale(f64::from(b.y));
        let end = scale(f64::from(b.y) + f64::from(b.height));
        for (page, bottom) in intersecting(&mut pages, start, end) {
            commands_left = commands_left.checked_sub(1).ok_or(PlanError::DrawLimit)?;
            bytes_left = bytes_left
                .checked_sub(block.text.len())
                .ok_or(PlanError::DrawLimit)?;
            page.commands.push(DrawCommand::Text {
                bounds: Rect {
                    x: scale(f64::from(b.x)),
                    y: bottom - end,
                    width: scale(f64::from(b.width)),
                    height: scale(f64::from(b.height)),
                },
                text: block.text,
            });
        }
    }
    // Match the ink encoding even though projection reads the original samples.
    let canonical = |sample: f32| if sample == 0.0 { 0.0 } else { sample };
    for stroke in ink.strokes {
        let width = f64::from(stroke.width);
        let (mut low, mut high) = (ink.height, 0.0_f64);
        for p in stroke.points {
            low = low.min(f64::from(p.y));
            high = high.max(f64::from(p.y));
        }
        // Include the pen radius so even a dot straddling a break paints both halves.
        let start = scale(low - width / 2.0);
        let end = scale(high + width / 2.0);
        for (page, bottom) in intersecting(&mut pages, start, end) {
            commands_left = commands_left.checked_sub(1).ok_or(PlanError::DrawLimit)?;
            points_left = points_left
                .checked_sub(stroke.points.len())
                .ok_or(PlanError::DrawLimit)?;
            let points = stroke
                .points
                .iter()
                .map(|p| PdfPoint {
                    x: scale(f64::from(canonical(p.x))),
                    y: bottom - scale(f64::from(canonical(p.y))),
                    pressure: canonical(p.pressure),
                })
                .collect();
            page.commands.push(DrawCommand::Stroke {
                tool: stroke.tool,
                color: stroke.color,
                width: scale(width),
                points,
            });
        }
    }
    Ok(pages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{Block, Link, Viewport};
    use crate::ink_stroke_model::{
        InkStroke, Point, MAX_CANVAS_SIDE, MAX_POINTS_PER_STROKE, MAX_STROKES,
    };
    use std::cell::Cell;

    const PAGE: Source = Source::PrivateOriginal([1; 16]);
    const TEXT: Source = Source::SharedCopy([2; 16]);
    const MAIL: Source = Source::EmailReference([2; 16]);
    const OWNER: Audience = Audience::Owner(OwnerOnly);
    const SLICE: PageFormat = PageFormat::InfiniteSlice { height_pt: 100 };
    const DOT: Point = Point {
        x: 20.0,
        y: 10.0,
        pressure: 0.5,
    };
    const PEN: InkStroke<'static> = InkStroke {
        tool: Tool::Pen,
        color: InkColor::Blue,
        width: 2.0,
        points: &[DOT],
    };

    struct Viewer {
        page: bool,
        text: Content,
        mail: Option<Content>,
        mail_reads: Cell<usize>,
    }

    impl Access for Viewer {
        fn can_read_page(&self, _: Source) -> bool {
            self.page
        }

        fn resolve(&self, source: Source) -> Option<&Content> {
            match source {
                TEXT => Some(&self.text),
                MAIL => {
                    self.mail_reads.set(self.mail_reads.get() + 1);
                    self.mail.as_ref()
                }
                _ => None,
            }
        }
    }

    fn viewer() -> Viewer {
        Viewer {
            page: true,
            text: Content::Text("Public (note)".into()),
            mail: Some(Content::Text("owner mail_ref subject".into())),
            mail_reads: Cell::new(0),
        }
    }

    fn block(id: u64, source: Source, y: i32) -> Block {
        Block {
            id,
            source,
            bounds: Rect {
                x: 0,
                y,
                width: 100,
                height: 20,
            },
            layer: 0,
            link: None,
        }
    }

    fn layout(blocks: Vec<Block>) -> Layout {
        Layout {
            page: PAGE,
            viewport: Viewport::default(),
            blocks,
        }
    }

    fn ink<'a>(strokes: &'a [InkStroke<'a>]) -> InkCanvas<'a> {
        InkCanvas {
            scope: OwnerOnly,
            width: 400.0,
            height: 200.0,
            strokes,
        }
    }

    #[test]
    fn shared_omits_mail_before_lookup_even_with_a_live_owner_grant() {
        let viewer = viewer();
        let mut public = block(1, TEXT, 0);
        let clean = layout(vec![public]);
        public.link = Some(Link::Block(2));
        let mut with_mail = layout(vec![block(2, MAIL, 100), public]);
        let export = |layout: &Layout, audience| {
            plan_export(layout, &viewer, &ink(&[PEN]), SLICE, audience).unwrap()
        };
        let expected = export(&clean, Audience::Shared);
        assert_eq!(export(&with_mail, Audience::Shared), expected);
        with_mail.page = Source::SharedCopy([3; 16]);
        assert_eq!(export(&with_mail, OWNER), expected);
        with_mail.page = PAGE;
        with_mail.blocks[0].bounds.y = i32::MAX;
        assert_eq!(export(&with_mail, Audience::Shared), expected);
        assert_eq!(viewer.mail_reads.get(), 0);
        with_mail.blocks[0].bounds.y = 100;
        let owner = export(&with_mail, OWNER);
        assert_eq!(viewer.mail_reads.get(), 1);
        assert!(matches!(
            owner[1].commands.as_slice(),
            [DrawCommand::Text {
                text: "owner mail_ref subject",
                ..
            }]
        ));
        assert!(expected[1].commands.is_empty());
    }

    #[test]
    fn revoked_page_denies_ink_and_revoked_mail_leaves_no_placeholder() {
        let mut viewer = viewer();
        let layout = layout(vec![block(1, MAIL, 0)]);
        viewer.page = false;
        assert_eq!(
            plan_export(&layout, &viewer, &ink(&[PEN]), SLICE, OWNER),
            Err(PlanError::PageDenied)
        );
        assert_eq!(viewer.mail_reads.get(), 0);
        viewer.page = true;
        viewer.mail = None;
        let pages = plan_export(&layout, &viewer, &ink(&[]), SLICE, OWNER).unwrap();
        assert!(pages.iter().all(|page| page.commands.is_empty()));
    }

    #[test]
    fn exported_points_use_positive_zero_at_page_edges() {
        let viewer = viewer();
        let strokes = [InkStroke {
            points: &[Point {
                x: -0.0,
                y: 100.0,
                pressure: -0.0,
            }],
            ..PEN
        }];
        let pages = plan_export(&layout(vec![]), &viewer, &ink(&strokes), SLICE, OWNER).unwrap();
        let [DrawCommand::Stroke { points, .. }] = pages[0].commands.as_slice() else {
            panic!("expected one stroke at the page break");
        };
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].x.to_bits(), 0);
        assert_eq!(points[0].y.to_bits(), 0);
        assert_eq!(points[0].pressure.to_bits(), 0);
    }

    #[test]
    fn paper_sizes_scale_geometry_and_preserve_pressure_and_blank_pages() {
        let viewer = viewer();
        let note = layout(vec![block(1, TEXT, 20)]);
        let canvas = InkCanvas {
            width: 1224.0,
            height: 3168.0,
            ..ink(&[PEN])
        };
        let pages = plan_export(&note, &viewer, &canvas, PageFormat::Letter, OWNER).unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!((pages[0].width, pages[0].height), (612.0, 792.0));
        assert_eq!(
            pages[0].commands,
            [
                DrawCommand::Text {
                    bounds: Rect {
                        x: 0.0,
                        y: 772.0,
                        width: 50.0,
                        height: 10.0
                    },
                    text: "Public (note)",
                },
                DrawCommand::Stroke {
                    tool: Tool::Pen,
                    color: InkColor::Blue,
                    width: 1.0,
                    points: vec![PdfPoint {
                        x: 10.0,
                        y: 787.0,
                        pressure: 0.5
                    }],
                },
            ]
        );
        assert!(pages[1].commands.is_empty());
        let empty = InkCanvas {
            height: 842.0,
            ..ink(&[])
        };
        let pages = plan_export(&layout(vec![]), &viewer, &empty, PageFormat::A4, OWNER).unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!((pages[0].width, pages[0].height), (595.28, 841.89));
        assert!((pages[1].clip.height - 0.11).abs() < 1e-9);
    }

    #[test]
    fn scaled_letter_edges_do_not_add_pages_or_repeat_content() -> Result<(), PlanError> {
        let viewer = viewer();
        let note = layout(vec![block(1, TEXT, 1212)]);
        let strokes = [InkStroke {
            points: &[Point { y: 1231.0, ..DOT }],
            ..PEN
        }];
        let canvas = InkCanvas {
            width: 952.0,
            height: 2464.0,
            ..ink(&strokes)
        };
        let pages = plan_export(&note, &viewer, &canvas, PageFormat::Letter, OWNER)?;
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].commands.len(), 2);
        assert!(pages[1].commands.is_empty());
        assert_eq!(pages[1].clip.height, 792.0);
        Ok(())
    }

    #[test]
    fn scaled_slice_limit_accepts_exact_fit_only() -> Result<(), PlanError> {
        let viewer = viewer();
        let empty = layout(vec![]);
        let format = PageFormat::InfiniteSlice { height_pt: 63 };
        // Both canvases have the exact 25:14 ratio for 14_400 by 8064 points.
        for unit in [615.0, 600.0000000000255] {
            let mut canvas = InkCanvas {
                width: 25.0 * unit,
                height: 14.0 * unit,
                ..ink(&[])
            };
            let pages = plan_export(&empty, &viewer, &canvas, format, OWNER)?;
            assert_eq!(pages.len(), MAX_PAGES);
            assert_eq!(pages[MAX_PAGES - 1].clip.height, 63.0);
            canvas.height = canvas.height.next_up();
            assert_eq!(
                plan_export(&empty, &viewer, &canvas, format, OWNER),
                Err(PlanError::PageLimit)
            );
        }
        // Both cross products round to 12_905_088, but the canvas exceeds 128 slices.
        let canvas = InkCanvas {
            width: 14_403.0,
            height: 896.1866666666667,
            ..ink(&[])
        };
        let format = PageFormat::InfiniteSlice { height_pt: 7 };
        assert_eq!(
            plan_export(&empty, &viewer, &canvas, format, OWNER),
            Err(PlanError::PageLimit)
        );
        Ok(())
    }

    #[test]
    fn crossing_vectors_and_text_keep_geometry_and_exact_edges_do_not_repeat_text() {
        let path = [
            DOT,
            Point {
                x: 200.0,
                y: 200.0,
                pressure: 1.0,
            },
        ];
        let strokes = [
            InkStroke {
                points: &path,
                ..PEN
            },
            InkStroke {
                tool: Tool::Highlighter,
                points: &[Point { y: 100.0, ..DOT }],
                ..PEN
            },
        ];
        let mut layout = layout(vec![
            block(3, TEXT, 100),
            block(1, TEXT, 80),
            block(2, TEXT, 90),
        ]);
        let viewer = viewer();
        let export =
            |layout: &Layout| plan_export(layout, &viewer, &ink(&strokes), SLICE, OWNER).unwrap();
        let pages = export(&layout);
        layout.blocks.reverse();
        layout.viewport.zoom_percent = 500;
        layout.viewport.pan_x = i32::MIN;
        assert_eq!(pages, export(&layout));
        assert_eq!(pages.len(), 2);
        for (page, y) in pages.iter().zip([100.0, 200.0]) {
            assert_eq!(
                page.clip,
                Rect {
                    x: 0.0,
                    y: 0.0,
                    width: 400.0,
                    height: 100.0
                }
            );
            assert_eq!(page.commands.len(), 4);
            let text_y = |command: &DrawCommand<'_>| match command {
                DrawCommand::Text { bounds, .. } => bounds.y,
                _ => panic!("expected text before ink"),
            };
            assert!(text_y(&page.commands[0]) > text_y(&page.commands[1]));
            let DrawCommand::Stroke { points, .. } = &page.commands[2] else {
                panic!("expected crossing path")
            };
            assert_eq!(points[0].y, y - 10.0);
            assert_eq!(points[1].y, y - 200.0);
            assert_eq!(points[1].pressure, 1.0);
            assert!(matches!(
                page.commands[3],
                DrawCommand::Stroke {
                    tool: Tool::Highlighter,
                    ..
                }
            ));
        }
    }

    #[test]
    fn ink_validation_is_fail_closed() {
        let check =
            |ink: &InkCanvas<'_>| plan_export(&layout(vec![]), &viewer(), ink, SLICE, OWNER).err();
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.0,
            MAX_CANVAS_SIDE + 1.0,
        ] {
            assert_eq!(
                check(&InkCanvas {
                    width: bad,
                    ..ink(&[])
                }),
                Some(PlanError::Ink(InkError::InvalidDimensions))
            );
        }
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -1.0] {
            for (point, error) in [
                (Point { x: bad, ..DOT }, InkError::InvalidCoordinate),
                (Point { y: bad, ..DOT }, InkError::InvalidCoordinate),
                (
                    Point {
                        pressure: bad,
                        ..DOT
                    },
                    InkError::InvalidPressure,
                ),
            ] {
                assert_eq!(
                    check(&ink(&[InkStroke {
                        points: &[point],
                        ..PEN
                    }])),
                    Some(PlanError::Ink(error))
                );
            }
            assert_eq!(
                check(&ink(&[InkStroke { width: bad, ..PEN }])),
                Some(PlanError::Ink(InkError::InvalidWidth))
            );
        }
        assert_eq!(
            check(&ink(&vec![PEN; MAX_STROKES + 1])),
            Some(PlanError::Ink(InkError::StrokeLimit))
        );
        let points = vec![DOT; MAX_POINTS_PER_STROKE + 1];
        let stroke = InkStroke {
            points: &points,
            ..PEN
        };
        assert_eq!(
            check(&ink(&[stroke])),
            Some(PlanError::Ink(InkError::PointLimit))
        );
        let full = InkStroke {
            points: &points[1..],
            ..PEN
        };
        assert_eq!(
            check(&ink(&vec![
                full;
                MAX_TOTAL_POINTS / MAX_POINTS_PER_STROKE + 1
            ])),
            Some(PlanError::Ink(InkError::PointLimit))
        );
    }

    #[test]
    fn blocks_and_text_have_independent_limits() {
        let mut viewer = viewer();
        let item = block(1, TEXT, 0);
        let check = |viewer: &Viewer, blocks| {
            plan_export(&layout(blocks), viewer, &ink(&[]), SLICE, OWNER).err()
        };
        assert_eq!(
            check(&viewer, vec![item; CONTENT_NODES_MAX + 1]),
            Some(PlanError::BlockLimit)
        );
        assert_eq!(
            check(&viewer, vec![item; 2]),
            Some(PlanError::DuplicateBlock)
        );
        assert_eq!(
            check(&viewer, vec![block(1, TEXT, i32::MAX)]),
            Some(PlanError::InvalidBounds)
        );
        viewer.text = Content::Text("a\0b".into());
        assert_eq!(check(&viewer, vec![item]), Some(PlanError::InvalidText));
        viewer.text = Content::Table(vec![]);
        assert_eq!(
            check(&viewer, vec![item]),
            Some(PlanError::UnsupportedContent)
        );
        viewer.text = Content::Text("a".repeat(CONTENT_BYTES_MAX));
        assert_eq!(check(&viewer, vec![item]), None);
        assert_eq!(
            check(&viewer, vec![item, block(2, TEXT, 40)]),
            Some(PlanError::TextLimit)
        );
    }

    #[test]
    fn rejects_invalid_slices_and_excess_pages() {
        let viewer = viewer();
        let empty = layout(vec![]);
        let mut canvas = InkCanvas {
            height: 100.0 * MAX_PAGES as f64,
            ..ink(&[])
        };
        for height_pt in [0, u16::MAX] {
            assert_eq!(
                plan_export(
                    &empty,
                    &viewer,
                    &canvas,
                    PageFormat::InfiniteSlice { height_pt },
                    OWNER
                ),
                Err(PlanError::InvalidSlice)
            );
        }
        assert_eq!(
            plan_export(&empty, &viewer, &canvas, SLICE, OWNER)
                .unwrap()
                .len(),
            MAX_PAGES
        );
        canvas.height += 1.0;
        assert_eq!(
            plan_export(&empty, &viewer, &canvas, SLICE, OWNER),
            Err(PlanError::PageLimit)
        );
    }

    #[test]
    fn overlapping_items_cannot_multiply_renderer_work_without_bound() {
        let large = Viewer {
            text: Content::Text("a".repeat(CONTENT_BYTES_MAX)),
            ..viewer()
        };
        let content = layout(vec![block(1, TEXT, 0)]);
        assert_eq!(
            plan_export(
                &content,
                &large,
                &ink(&[]),
                PageFormat::InfiniteSlice { height_pt: 2 },
                OWNER
            ),
            Err(PlanError::DrawLimit)
        );
        let check = |strokes: &[InkStroke<'_>]| {
            plan_export(
                &layout(vec![]),
                &large,
                &ink(strokes),
                PageFormat::InfiniteSlice { height_pt: 10 },
                OWNER,
            )
            .err()
        };
        let mut path = vec![DOT; MAX_POINTS_PER_STROKE];
        path[0].y = 200.0;
        let long = InkStroke {
            points: &path,
            ..PEN
        };
        assert_eq!(check(&[long; 4]), Some(PlanError::DrawLimit));
        let line = InkStroke {
            points: &path[..2],
            ..PEN
        };
        assert_eq!(check(&vec![line; MAX_STROKES]), Some(PlanError::DrawLimit));
    }
}
