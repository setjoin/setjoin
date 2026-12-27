//! E07 layout preflight for one already-authorized Notes page. All rectangles
//! use document coordinates. The caller resolves current file facts separately
//! from the layout and must recheck access before rendering.
#![forbid(unsafe_code)]

pub use crate::canonical::CONTENT_NODES_MAX as MAX_OBJECTS;
use crate::canonical::FILES_MAX;
use crate::canvas::Rect;
use crate::hierarchy_cycle_guard::Id;
pub use crate::ink_pdf_export_plan::MAX_PAGES;
pub use crate::ink_stroke_model::MAX_CANVAS_SIDE;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_TABLES: usize = 64;
pub const MAX_ROWS: usize = 256;
pub const MAX_COLUMNS: usize = 64;
/// Total logical grid slots across all tables, including merged cells.
pub const MAX_CELLS: usize = MAX_ROWS * MAX_COLUMNS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayoutError {
    InvalidBounds,
    ObjectLimit,
    DuplicateObject,
    DuplicateZOrder,
    TableLimit,
    InvalidGrid,
    InvalidSpan,
    InvalidFile,
    DigestMismatch,
    PageLimit,
    InvalidPage,
}

#[derive(Clone, Copy)]
pub struct CanvasObject<'a> {
    pub id: u64,
    pub bounds: Rect<f64>,
    pub z_order: i32,
    pub content: Content<'a>,
}

#[derive(Clone, Copy)]
pub enum Content<'a> {
    Text,
    Image,
    /// Each row lists only cells starting there, from left to right.
    /// Omit slots already covered by a previous cell's span.
    Table {
        columns: usize,
        rows: &'a [&'a [Cell]],
    },
    Printout {
        attachment_id: Id,
        pages: &'a [PrintoutPage<'a>],
    },
}

#[derive(Clone, Copy)]
pub struct Cell {
    pub row_span: usize,
    pub column_span: usize,
}

/// Independently verified attachment metadata for this page revision.
/// Each printout must include all pages, even those without visible content.
#[derive(Clone, Copy)]
pub struct PrintoutFile<'a> {
    pub attachment_id: Id,
    pub sha256: &'a str,
    pub page_count: usize,
}

#[derive(Clone, Copy)]
pub struct PrintoutPage<'a> {
    /// One-based source page, counting blank pages.
    pub number: usize,
    /// Lowercase SHA-256 of the complete source file.
    pub file_sha256: &'a str,
    pub bounds: Rect<f64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrintItem {
    pub object_id: u64,
    /// Only file printouts expand into numbered pages.
    pub page_number: Option<usize>,
}

fn validate_bounds(rect: Rect<f64>, parent: Option<Rect<f64>>) -> Result<(), LayoutError> {
    for (start, length) in [(rect.x, rect.width), (rect.y, rect.height)] {
        let end = start + length;
        if !start.is_finite()
            || !length.is_finite()
            || length <= 0.0
            || length > MAX_CANVAS_SIDE
            || start < -MAX_CANVAS_SIDE
            || end > MAX_CANVAS_SIDE
            || end <= start
        {
            return Err(LayoutError::InvalidBounds);
        }
    }
    if let Some(outer) = parent {
        if rect.x < outer.x
            || rect.y < outer.y
            || rect.width > outer.width
            || rect.height > outer.height
            || rect.x + rect.width > outer.x + outer.width
            || rect.y + rect.height > outer.y + outer.height
        {
            return Err(LayoutError::InvalidBounds);
        }
    }
    Ok(())
}

fn validate_table(
    columns: usize,
    rows: &[&[Cell]],
    cells_left: &mut usize,
) -> Result<(), LayoutError> {
    if columns == 0 || rows.is_empty() {
        return Err(LayoutError::InvalidGrid);
    }
    if columns > MAX_COLUMNS || rows.len() > MAX_ROWS {
        return Err(LayoutError::TableLimit);
    }
    *cells_left = cells_left
        .checked_sub(columns * rows.len())
        .ok_or(LayoutError::TableLimit)?;

    // Each column stores the first row where it is free again. A span
    // must fit contiguously, even if more free slots exist farther right.
    let mut free_at = vec![0; columns];
    for (index, row) in rows.iter().enumerate() {
        if row.len() > columns {
            return Err(LayoutError::InvalidGrid);
        }
        let mut remaining = free_at.as_mut_slice();
        for cell in *row {
            let start = remaining
                .iter()
                .position(|&end| end <= index)
                .ok_or(LayoutError::InvalidGrid)?;
            if cell.row_span == 0 || cell.column_span == 0 || cell.row_span > rows.len() - index {
                return Err(LayoutError::InvalidSpan);
            }
            let (span, rest) = remaining
                .get_mut(start..)
                .and_then(|slots| slots.split_at_mut_checked(cell.column_span))
                .ok_or(LayoutError::InvalidSpan)?;
            if span.iter().any(|&end| end > index) {
                return Err(LayoutError::InvalidSpan);
            }
            span.fill(index + cell.row_span);
            remaining = rest;
        }
        if remaining.iter().any(|&end| end <= index) {
            return Err(LayoutError::InvalidGrid);
        }
    }
    Ok(())
}

fn file_index<'a>(
    files: &[PrintoutFile<'a>],
) -> Result<BTreeMap<Id, PrintoutFile<'a>>, LayoutError> {
    if files.len() > FILES_MAX {
        return Err(LayoutError::InvalidFile);
    }
    let mut index = BTreeMap::new();
    for &file in files {
        if file.attachment_id == [0; 16]
            || file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || index.insert(file.attachment_id, file).is_some()
        {
            return Err(LayoutError::InvalidFile);
        }
        if file.page_count == 0 {
            return Err(LayoutError::InvalidPage);
        }
        if file.page_count > MAX_PAGES {
            return Err(LayoutError::PageLimit);
        }
    }
    Ok(index)
}

fn validate_printout(
    bounds: Rect<f64>,
    file: &PrintoutFile<'_>,
    pages: &[PrintoutPage<'_>],
    pages_left: &mut usize,
) -> Result<BTreeSet<usize>, LayoutError> {
    *pages_left = pages_left
        .checked_sub(pages.len())
        .ok_or(LayoutError::PageLimit)?;
    if pages.len() != file.page_count {
        return Err(LayoutError::InvalidPage);
    }
    let mut numbers = BTreeSet::new();
    for page in pages {
        if page.file_sha256 != file.sha256 {
            return Err(LayoutError::DigestMismatch);
        }
        if !(1..=file.page_count).contains(&page.number) || !numbers.insert(page.number) {
            return Err(LayoutError::InvalidPage);
        }
        validate_bounds(page.bounds, Some(bounds))?;
    }
    Ok(numbers)
}

/// Validate the entire canvas before returning print order. Objects may
/// overlap. As in Canvas::reading_order, ties at the same top and left are
/// resolved by ID, independently of paint order and input order.
pub fn validate_layout(
    canvas: Rect<f64>,
    objects: &[CanvasObject<'_>],
    files: &[PrintoutFile<'_>],
) -> Result<Vec<PrintItem>, LayoutError> {
    validate_bounds(canvas, None)?;
    if objects.len() > MAX_OBJECTS {
        return Err(LayoutError::ObjectLimit);
    }
    let files = file_index(files)?;
    let mut ids = BTreeSet::new();
    let mut layers = BTreeSet::new();
    let mut ordered = Vec::with_capacity(objects.len());
    for object in objects {
        validate_bounds(object.bounds, Some(canvas))?;
        if !ids.insert(object.id) {
            return Err(LayoutError::DuplicateObject);
        }
        if !layers.insert(object.z_order) {
            return Err(LayoutError::DuplicateZOrder);
        }
        ordered.push(object);
    }
    // Both signs of zero denote the same position.
    let coordinate = |n: f64| if n == 0.0 { 0.0 } else { n };
    ordered.sort_unstable_by(|a, b| {
        coordinate(a.bounds.y)
            .total_cmp(&coordinate(b.bounds.y))
            .then_with(|| coordinate(a.bounds.x).total_cmp(&coordinate(b.bounds.x)))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut tables_left = MAX_TABLES;
    let mut cells_left = MAX_CELLS;
    let mut pages_left = MAX_PAGES;
    let mut order = Vec::with_capacity(ordered.len());
    for object in ordered {
        match object.content {
            Content::Text | Content::Image => {}
            Content::Table { columns, rows } => {
                tables_left = tables_left.checked_sub(1).ok_or(LayoutError::TableLimit)?;
                validate_table(columns, rows, &mut cells_left)?;
            }
            Content::Printout {
                attachment_id,
                pages,
            } => {
                let file = files.get(&attachment_id).ok_or(LayoutError::InvalidFile)?;
                let numbers = validate_printout(object.bounds, file, pages, &mut pages_left)?;
                order.extend(numbers.into_iter().map(|number| PrintItem {
                    object_id: object.id,
                    page_number: Some(number),
                }));
                continue;
            }
        }
        order.push(PrintItem {
            object_id: object.id,
            page_number: None,
        });
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANVAS: Rect<f64> = Rect {
        x: -10.0,
        y: -10.0,
        width: 110.0,
        height: 110.0,
    };
    const BOX: Rect<f64> = Rect {
        x: 0.0,
        y: 0.0,
        width: 50.0,
        height: 50.0,
    };
    const CELL: Cell = Cell {
        row_span: 1,
        column_span: 1,
    };
    const WIDE: Cell = Cell {
        column_span: 2,
        ..CELL
    };
    const TALL: Cell = Cell {
        row_span: 2,
        ..CELL
    };
    const FILE: PrintoutFile<'static> = PrintoutFile {
        attachment_id: [1; 16],
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        page_count: 2,
    };
    const FIRST: PrintoutPage<'static> = PrintoutPage {
        number: 1,
        file_sha256: FILE.sha256,
        bounds: Rect {
            height: 25.0,
            ..BOX
        },
    };
    const SECOND: PrintoutPage<'static> = PrintoutPage {
        number: 2,
        bounds: Rect {
            y: 25.0,
            ..FIRST.bounds
        },
        ..FIRST
    };

    fn object(id: u64, z_order: i32, content: Content<'_>) -> CanvasObject<'_> {
        CanvasObject {
            id,
            z_order,
            bounds: BOX,
            content,
        }
    }

    fn printout<'a>(pages: &'a [PrintoutPage<'a>]) -> CanvasObject<'a> {
        object(
            3,
            -1,
            Content::Printout {
                attachment_id: FILE.attachment_id,
                pages,
            },
        )
    }

    fn table(columns: usize, rows: &[&[Cell]]) -> Result<(), LayoutError> {
        let item = object(1, 0, Content::Table { columns, rows });
        validate_layout(CANVAS, &[item], &[]).map(|_| ())
    }

    #[test]
    fn print_order_uses_top_left_id_then_source_page_even_with_signed_zeros(
    ) -> Result<(), LayoutError> {
        let mut top = object(5, 3, Content::Text);
        top.bounds.y = -10.0;
        top.bounds.x = 50.0;
        let mut left = object(4, 0, Content::Image);
        left.bounds.x = -0.25;
        let grid = object(
            1,
            2,
            Content::Table {
                columns: 1,
                rows: &[&[CELL]],
            },
        );
        let mut file = printout(&[SECOND, FIRST]);
        file.bounds.y = -0.0;
        file.bounds.x = -0.0;
        let expected = [(5, None), (4, None), (1, None), (3, Some(1)), (3, Some(2))].map(
            |(object_id, page_number)| PrintItem {
                object_id,
                page_number,
            },
        );
        for items in [
            [file, grid, left, top],
            [top, left, grid, printout(&[FIRST, SECOND])],
        ] {
            assert_eq!(validate_layout(CANVAS, &items, &[FILE])?, expected);
        }
        Ok(())
    }

    #[test]
    fn bounds_allow_exact_edges_and_reject_nonfinite_or_collapsed_axes() {
        assert_eq!(validate_layout(CANVAS, &[], &[]), Ok(vec![]));
        let mut item = object(1, 1, Content::Text);
        item.bounds = CANVAS;
        assert!(validate_layout(CANVAS, &[item], &[]).is_ok());
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, f64::MAX] {
            for bounds in [
                Rect { x: bad, ..BOX },
                Rect { y: bad, ..BOX },
                Rect { width: bad, ..BOX },
                Rect { height: bad, ..BOX },
            ] {
                item.bounds = bounds;
                assert_eq!(
                    validate_layout(CANVAS, &[item], &[]),
                    Err(LayoutError::InvalidBounds)
                );
                assert_eq!(
                    validate_layout(bounds, &[], &[]),
                    Err(LayoutError::InvalidBounds)
                );
            }
        }
        for bounds in [
            Rect { x: -10.5, ..BOX },
            Rect { y: -11.0, ..BOX },
            Rect { x: 50.1, ..BOX },
            Rect { y: 50.1, ..BOX },
            Rect { width: 0.0, ..BOX },
            Rect {
                height: -1.0,
                ..BOX
            },
            Rect {
                x: 1.0,
                width: f64::MIN_POSITIVE,
                ..BOX
            },
        ] {
            item.bounds = bounds;
            assert_eq!(
                validate_layout(CANVAS, &[item], &[]),
                Err(LayoutError::InvalidBounds)
            );
        }
        let max = Rect {
            width: MAX_CANVAS_SIDE,
            ..BOX
        };
        assert!(validate_layout(max, &[], &[]).is_ok());
        for bounds in [
            Rect { x: 1.0, ..max },
            Rect {
                width: MAX_CANVAS_SIDE + 1.0,
                ..CANVAS
            },
        ] {
            assert_eq!(
                validate_layout(bounds, &[], &[]),
                Err(LayoutError::InvalidBounds)
            );
        }
    }

    #[test]
    fn object_and_z_order_uniqueness_are_independent_of_overlap() {
        let item = object(1, -1, Content::Text);
        let check = |other| validate_layout(CANVAS, &[item, other], &[]);
        assert!(check(object(2, 0, Content::Image)).is_ok());
        assert_eq!(
            check(object(1, 0, Content::Image)),
            Err(LayoutError::DuplicateObject)
        );
        assert_eq!(
            check(object(2, -1, Content::Image)),
            Err(LayoutError::DuplicateZOrder)
        );
    }

    #[test]
    fn grid_accounts_for_carried_spans_and_requires_exact_coverage() {
        assert_eq!(table(3, &[&[TALL, WIDE], &[CELL, CELL]]), Ok(()));
        let square = Cell {
            row_span: 2,
            ..WIDE
        };
        assert_eq!(table(2, &[&[square], &[]]), Ok(()));
        assert_eq!(
            table(3, &[&[CELL, TALL, CELL], &[WIDE]]),
            Err(LayoutError::InvalidSpan)
        );
        assert_eq!(
            table(2, &[&[CELL, CELL], &[CELL]]),
            Err(LayoutError::InvalidGrid)
        );
        assert_eq!(
            table(2, &[&[TALL, CELL], &[CELL, CELL]]),
            Err(LayoutError::InvalidGrid)
        );
        assert_eq!(table(1, &[&[CELL, CELL]]), Err(LayoutError::InvalidGrid));
        assert_eq!(table(0, &[&[]]), Err(LayoutError::InvalidGrid));
        assert_eq!(table(1, &[]), Err(LayoutError::InvalidGrid));
        for span in [0, 2, usize::MAX] {
            for cell in [
                Cell {
                    row_span: span,
                    ..CELL
                },
                Cell {
                    column_span: span,
                    ..CELL
                },
            ] {
                assert_eq!(table(1, &[&[cell]]), Err(LayoutError::InvalidSpan));
            }
        }
    }

    #[test]
    fn object_table_and_logical_grid_caps_are_inclusive_and_aggregate() {
        let mut items: Vec<_> = (0..MAX_OBJECTS)
            .map(|i| object(i as u64, i as i32, Content::Text))
            .collect();
        assert!(validate_layout(CANVAS, &items, &[]).is_ok());
        items.push(items[0]);
        assert_eq!(
            validate_layout(CANVAS, &items, &[]),
            Err(LayoutError::ObjectLimit)
        );

        let small = Content::Table {
            columns: 1,
            rows: &[&[CELL]],
        };
        let mut tables: Vec<_> = (0..=MAX_TABLES)
            .map(|i| object(i as u64, i as i32, small))
            .collect();
        assert_eq!(
            validate_layout(CANVAS, &tables, &[]),
            Err(LayoutError::TableLimit)
        );
        tables.pop();
        assert!(validate_layout(CANVAS, &tables, &[]).is_ok());

        let merged = [Cell {
            row_span: MAX_ROWS,
            column_span: MAX_COLUMNS,
        }];
        let mut rows: Vec<&[Cell]> = vec![&[]; MAX_ROWS];
        rows[0] = &merged;
        assert_eq!(table(MAX_COLUMNS, &rows), Ok(()));
        let large = object(
            100,
            -1,
            Content::Table {
                columns: MAX_COLUMNS,
                rows: &rows,
            },
        );
        assert_eq!(
            validate_layout(CANVAS, &[large, tables[0]], &[]),
            Err(LayoutError::TableLimit)
        );
        assert_eq!(table(usize::MAX, &rows), Err(LayoutError::TableLimit));
        rows.push(&[]);
        assert_eq!(table(1, &rows), Err(LayoutError::TableLimit));
    }

    #[test]
    fn every_page_binds_to_the_exact_authorized_attachment_digest() {
        let item = printout(&[FIRST, SECOND]);
        let check = |files: &[PrintoutFile<'_>]| validate_layout(CANVAS, &[item], files);
        assert_eq!(check(&[]), Err(LayoutError::InvalidFile));
        assert_eq!(check(&[FILE, FILE]), Err(LayoutError::InvalidFile));
        let empty = PrintoutFile {
            page_count: 0,
            ..FILE
        };
        assert_eq!(check(&[empty]), Err(LayoutError::InvalidPage));
        let other = PrintoutFile {
            attachment_id: [2; 16],
            ..FILE
        };
        assert_eq!(check(&[other]), Err(LayoutError::InvalidFile));
        let changed = PrintoutFile {
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae",
            ..FILE
        };
        assert_eq!(check(&[changed, other]), Err(LayoutError::DigestMismatch));
        let stale = PrintoutPage {
            file_sha256: changed.sha256,
            ..SECOND
        };
        assert_eq!(
            validate_layout(CANVAS, &[printout(&[FIRST, stale])], &[FILE]),
            Err(LayoutError::DigestMismatch)
        );
        for sha256 in [
            "abc",
            &"g".repeat(64),
            &FILE.sha256.to_ascii_uppercase(),
            &"a".repeat(65),
        ] {
            assert_eq!(
                check(&[PrintoutFile { sha256, ..FILE }]),
                Err(LayoutError::InvalidFile)
            );
        }
    }

    #[test]
    fn printout_requires_every_source_page_once_and_inside_its_object() {
        for pages in [
            &[][..],
            &[FIRST],
            &[FIRST, FIRST],
            &[
                FIRST,
                PrintoutPage {
                    number: 0,
                    ..SECOND
                },
            ],
            &[
                FIRST,
                PrintoutPage {
                    number: 3,
                    ..SECOND
                },
            ],
        ] {
            assert_eq!(
                validate_layout(CANVAS, &[printout(pages)], &[FILE]),
                Err(LayoutError::InvalidPage)
            );
        }
        let outside = PrintoutPage {
            bounds: Rect {
                y: 25.5,
                ..SECOND.bounds
            },
            ..SECOND
        };
        assert_eq!(
            validate_layout(CANVAS, &[printout(&[FIRST, outside])], &[FILE]),
            Err(LayoutError::InvalidBounds)
        );
    }

    #[test]
    fn printout_page_budget_is_shared_by_all_objects() -> Result<(), LayoutError> {
        let pages: Vec<_> = (1..=MAX_PAGES)
            .map(|number| PrintoutPage { number, ..FIRST })
            .collect();
        let file = PrintoutFile {
            page_count: MAX_PAGES,
            ..FILE
        };
        let item = printout(&pages);
        assert_eq!(validate_layout(CANVAS, &[item], &[file])?.len(), MAX_PAGES);
        let copy = CanvasObject {
            id: 4,
            z_order: 1,
            ..item
        };
        assert_eq!(
            validate_layout(CANVAS, &[copy, item], &[file]),
            Err(LayoutError::PageLimit)
        );
        let oversized = PrintoutFile {
            page_count: usize::MAX,
            ..FILE
        };
        assert_eq!(
            validate_layout(CANVAS, &[item], &[oversized]),
            Err(LayoutError::PageLimit)
        );
        Ok(())
    }
}
