//! B03 Stage A (#1069). Plan or check a single measured table in integer twips.
//! Page and row indices are zero-based. Coordinates start at the page's top left.
#![forbid(unsafe_code)]

pub use setjoin_office_docx::flow::{MAX_IMAGES, MAX_PAGES, MAX_ROWS};
pub use setjoin_office_docx::pagination::{Margins, PageDimensions, Rect};

/// Includes copies of headers, so a large prefix cannot multiply work unchecked.
pub const MAX_FRAGMENTS: usize = 262_144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageGeometry {
    pub size: PageDimensions,
    /// Include any reserved header and footer space in these margins.
    pub margins: Margins,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableRow {
    pub height_twips: i32,
    pub repeat_header: bool,
    pub cant_split: bool,
    /// The end of this row must share a page with the start of the next.
    pub keep_with_next: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowFragment {
    pub row: usize,
    /// Distance from the top of the source row, independent of page coordinates.
    pub offset_twips: i32,
    pub rect: Rect,
    /// True only for copies of the header prefix on continuation pages.
    pub repeated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablePage {
    pub rows: Vec<RowFragment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloatingFigure {
    /// Page of the source anchor paragraph, resolved by the caller.
    pub anchor_page: usize,
    pub page: usize,
    pub rect: Rect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaginationError {
    InvalidPage,
    RowLimit,
    PageLimit,
    FragmentLimit,
    FigureLimit,
    MissingBody,
    InvalidRow(usize),
    InvalidHeader(usize),
    NoRoomForBody,
    CannotFit(usize),
    HeaderMismatch { page: usize },
    EmptyPage { page: usize },
    InvalidPlacement { page: usize, row: usize },
    RowCoverage { expected: usize },
    SplitForbidden { row: usize },
    Orphan { row: usize },
    WrongAnchorPage { figure: usize },
    FigureOutsideBody { figure: usize },
}

use PaginationError::*;

struct Body {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Body {
    fn new(page: PageGeometry) -> Result<Self, PaginationError> {
        let m = page.margins;
        if m.left_twips < 0 || m.top_twips < 0 || m.right_twips < 0 || m.bottom_twips < 0 {
            return Err(InvalidPage);
        }
        let right = page
            .size
            .width_twips
            .checked_sub(m.right_twips)
            .ok_or(InvalidPage)?;
        let bottom = page
            .size
            .height_twips
            .checked_sub(m.bottom_twips)
            .ok_or(InvalidPage)?;
        if right <= m.left_twips || bottom <= m.top_twips {
            return Err(InvalidPage);
        }
        Ok(Self {
            left: m.left_twips,
            top: m.top_twips,
            right,
            bottom,
        })
    }

    fn contains(&self, rect: Rect) -> bool {
        rect.x_twips >= self.left
            && rect.y_twips >= self.top
            && rect.width_twips > 0
            && rect.height_twips > 0
            && rect.width_twips <= self.right - rect.x_twips
            && rect.height_twips <= self.bottom - rect.y_twips
    }

    fn row_rect(&self, y_twips: i32, height_twips: i32) -> Rect {
        Rect {
            x_twips: self.left,
            y_twips,
            width_twips: self.right - self.left,
            height_twips,
        }
    }
}

struct Table<'a> {
    area: Body,
    headers: &'a [TableRow],
    rows: &'a [TableRow],
    capacity: i32,
}

impl<'a> Table<'a> {
    fn new(page: PageGeometry, source: &'a [TableRow]) -> Result<Self, PaginationError> {
        if source.len() > MAX_ROWS {
            return Err(RowLimit);
        }
        let area = Body::new(page)?;
        let mut capacity = area.bottom - area.top;
        let mut prefix = 0;
        for (index, row) in source.iter().enumerate() {
            if row.height_twips <= 0 {
                return Err(InvalidRow(index));
            }
            if row.repeat_header {
                if index != prefix {
                    return Err(InvalidHeader(index));
                }
                if row.height_twips >= capacity {
                    return Err(NoRoomForBody);
                }
                capacity -= row.height_twips;
                prefix += 1;
            }
        }
        let (headers, rows) = source.split_at_checked(prefix).ok_or(MissingBody)?;
        if rows.is_empty() {
            return Err(MissingBody);
        }
        if rows.last().is_some_and(|row| row.keep_with_next) {
            return Err(Orphan {
                row: source.len() - 1,
            });
        }
        Ok(Self {
            area,
            headers,
            rows,
            capacity,
        })
    }
}

/// Prefer moving a kept chain intact. If it exceeds an entire page, the
/// latest legal cut inside a splittable row still preserves every kept edge.
fn page_fill(rows: &[TableRow], mut offset: i32, capacity: i32) -> i32 {
    let mut used = 0;
    let mut last_boundary = 0;
    let mut last_split = 0;
    for row in rows {
        let height = row.height_twips - offset;
        offset = 0;
        let room = capacity - used;
        if height > room {
            let in_kept_chain = used > last_boundary || row.keep_with_next;
            if in_kept_chain && last_boundary > 0 {
                return last_boundary;
            }
            if !row.cant_split && room > 0 {
                return capacity;
            }
            return last_split.max(last_boundary);
        }
        used += height;
        if !row.keep_with_next {
            last_boundary = used;
        } else if !row.cant_split && height > 1 {
            // Leave the final twip with the successor if the chain overflows.
            last_split = used - 1;
        }
    }
    used
}

/// Lay out full-width rows from the top margin. Splittable heights may break
/// at any whole twip. A failure never returns a partial page sequence.
pub fn paginate_table(
    page: PageGeometry,
    source: &[TableRow],
) -> Result<Vec<TablePage>, PaginationError> {
    let table = Table::new(page, source)?;
    let mut pages = Vec::new();
    let mut budget = MAX_FRAGMENTS;
    let mut remaining = table.rows;
    let mut offset = 0;
    while !remaining.is_empty() {
        if pages.len() >= MAX_PAGES {
            return Err(PageLimit);
        }
        let mut fill = page_fill(remaining, offset, table.capacity);
        if fill == 0 {
            return Err(CannotFit(source.len() - remaining.len()));
        }
        budget = budget
            .checked_sub(table.headers.len())
            .ok_or(FragmentLimit)?;
        let mut rows = Vec::new();
        let mut y = table.area.top;
        for (row, header) in table.headers.iter().enumerate() {
            rows.push(RowFragment {
                row,
                offset_twips: 0,
                rect: table.area.row_rect(y, header.height_twips),
                repeated: !pages.is_empty(),
            });
            y += header.height_twips;
        }
        while fill > 0 {
            budget = budget.checked_sub(1).ok_or(FragmentLimit)?;
            let (row, rest) = remaining.split_first().ok_or(MissingBody)?;
            let height = fill.min(row.height_twips - offset);
            rows.push(RowFragment {
                row: source.len() - remaining.len(),
                offset_twips: offset,
                rect: table.area.row_rect(y, height),
                repeated: false,
            });
            y += height;
            fill -= height;
            offset += height;
            if offset == row.height_twips {
                remaining = rest;
                offset = 0;
            }
        }
        pages.push(TablePage { rows });
    }
    Ok(pages)
}

/// Check a candidate independently of the planner's choice of breaks. Each
/// source interval must occur exactly once in order, excluding header copies.
pub fn validate_pagination(
    page: PageGeometry,
    source: &[TableRow],
    pages: &[TablePage],
    figures: &[FloatingFigure],
) -> Result<(), PaginationError> {
    if pages.len() > MAX_PAGES {
        return Err(PageLimit);
    }
    if figures.len() > MAX_IMAGES {
        return Err(FigureLimit);
    }
    let table = Table::new(page, source)?;
    let mut budget = MAX_FRAGMENTS;
    let mut expected = table.headers.len();
    let mut offset = 0;
    for (page, layout) in pages.iter().enumerate() {
        budget = budget.checked_sub(layout.rows.len()).ok_or(FragmentLimit)?;
        let (headers, rows) = layout
            .rows
            .split_at_checked(table.headers.len())
            .ok_or(HeaderMismatch { page })?;
        if rows.is_empty() {
            return Err(EmptyPage { page });
        }
        let mut bottom = table.area.top;
        for fragment in &layout.rows {
            let rect = fragment.rect;
            if rect.y_twips < bottom || !table.area.contains(rect) {
                return Err(InvalidPlacement {
                    page,
                    row: fragment.row,
                });
            }
            bottom = rect.y_twips + rect.height_twips;
        }
        for (index, (fragment, header)) in headers.iter().zip(table.headers).enumerate() {
            if fragment.row != index
                || fragment.offset_twips != 0
                || fragment.rect.height_twips != header.height_twips
                || fragment.repeated != (page != 0)
            {
                return Err(HeaderMismatch { page });
            }
        }
        for (position, fragment) in rows.iter().enumerate() {
            let row = source.get(expected).ok_or(RowCoverage { expected })?;
            let height = fragment.rect.height_twips;
            let last = position + 1 == rows.len();
            if fragment.row != expected
                || fragment.repeated
                || fragment.offset_twips != offset
                || height > row.height_twips - offset
            {
                return Err(RowCoverage { expected });
            }
            offset += height;
            if offset < row.height_twips {
                if row.cant_split {
                    return Err(SplitForbidden { row: expected });
                }
                if !last {
                    return Err(RowCoverage { expected });
                }
            } else {
                if last && row.keep_with_next {
                    return Err(Orphan { row: expected });
                }
                expected += 1;
                offset = 0;
            }
        }
    }
    if expected != source.len() {
        return Err(RowCoverage { expected });
    }
    for (figure, placement) in figures.iter().enumerate() {
        if placement.page != placement.anchor_page || placement.page >= pages.len() {
            return Err(WrongAnchorPage { figure });
        }
        if !table.area.contains(placement.rect) {
            return Err(FigureOutsideBody { figure });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Printable rectangle [10, 110] x [20, 120].
    const PAGE: PageGeometry = PageGeometry {
        size: PageDimensions::new(140, 160),
        margins: Margins::new(20, 30, 40, 10),
    };

    fn row(height_twips: i32) -> TableRow {
        TableRow {
            height_twips,
            repeat_header: false,
            cant_split: false,
            keep_with_next: false,
        }
    }

    fn header(height: i32) -> TableRow {
        TableRow {
            repeat_header: true,
            ..row(height)
        }
    }

    fn atomic(height: i32) -> TableRow {
        TableRow {
            cant_split: true,
            ..row(height)
        }
    }

    fn kept(height: i32) -> TableRow {
        TableRow {
            keep_with_next: true,
            ..row(height)
        }
    }

    fn plan(source: &[TableRow]) -> Vec<TablePage> {
        let pages = paginate_table(PAGE, source).expect("fits");
        assert_eq!(validate_pagination(PAGE, source, &pages, &[]), Ok(()));
        pages
    }

    #[test]
    fn repeats_the_whole_prefix_even_mid_row_and_preserves_source_offsets() {
        let source = [header(10), header(15), row(175), atomic(50)];
        let pages = plan(&source);
        assert_eq!(pages.len(), 3);
        for (page, layout) in pages.iter().enumerate() {
            for (index, y) in [20, 30].into_iter().enumerate() {
                let copy = layout.rows[index];
                assert_eq!(copy.row, index);
                assert_eq!(copy.repeated, page > 0);
                assert_eq!(copy.rect.y_twips, y);
                assert_eq!(copy.rect.height_twips, source[index].height_twips);
            }
            let part = layout.rows[2];
            assert_eq!((part.row, part.rect.y_twips), (2, 45));
            assert_eq!(part.offset_twips, [0, 75, 150][page]);
            assert_eq!(part.rect.height_twips, [75, 75, 25][page]);
        }
        let last = pages[2].rows[3];
        assert_eq!(
            (last.row, last.rect.y_twips, last.rect.height_twips),
            (3, 70, 50)
        );
    }

    #[test]
    fn missing_reordered_and_unmarked_copies_fail() {
        let source = [header(10), header(10), row(160)];
        let pages = plan(&source);
        for change in 0..3 {
            let mut candidate = pages.clone();
            let rows = &mut candidate[1].rows;
            match change {
                0 => {
                    rows.remove(0);
                }
                1 => rows[0].row = 1,
                _ => rows[1].repeated = false,
            }
            assert_eq!(
                validate_pagination(PAGE, &source, &candidate, &[]),
                Err(HeaderMismatch { page: 1 })
            );
        }
        let mut empty = pages;
        empty[1].rows.pop();
        assert_eq!(
            validate_pagination(PAGE, &source, &empty, &[]),
            Err(EmptyPage { page: 1 })
        );
    }

    #[test]
    fn atomic_rows_move_or_fail_even_when_header_space_is_the_only_shortfall() {
        let source = [header(20), row(30), atomic(80)];
        let pages = plan(&source);
        assert_eq!(pages[0].rows.len(), 2);
        assert_eq!(pages[1].rows[1].rect.height_twips, 80);
        let split = plan(&[header(20), row(30), row(80)]);
        assert_eq!(
            validate_pagination(PAGE, &source, &split, &[]),
            Err(SplitForbidden { row: 2 })
        );
        assert_eq!(
            paginate_table(PAGE, &[header(20), atomic(81)]),
            Err(CannotFit(1))
        );
    }

    #[test]
    fn keeps_chains_together_and_rejects_orphaned_edges() {
        let source = [row(50), kept(20), kept(30), atomic(50)];
        let pages = plan(&source);
        assert_eq!((pages[0].rows.len(), pages[1].rows.len()), (1, 3));
        let orphan = plan(&[row(50), row(20), row(30), atomic(50)]);
        assert_eq!(
            validate_pagination(PAGE, &source, &orphan, &[]),
            Err(Orphan { row: 2 })
        );
        assert_eq!(paginate_table(PAGE, &[kept(10)]), Err(Orphan { row: 0 }));

        // A kept edge can follow a continuation, but cannot itself be a break.
        let pages = plan(&[kept(100), atomic(60)]);
        assert_eq!(pages[0].rows[0].rect.height_twips, 99);
        assert_eq!(pages[1].rows[0].offset_twips, 99);
        let linked = TableRow {
            cant_split: true,
            ..kept(60)
        };
        assert_eq!(
            paginate_table(PAGE, &[linked, atomic(41)]),
            Err(CannotFit(0))
        );
    }

    #[test]
    fn rejects_gaps_duplicates_and_truncation_including_a_partial_final_row() {
        let source = [row(150), row(50)];
        let pages = plan(&source);
        for offset in [99, 101, i32::MAX] {
            let mut gap = pages.clone();
            gap[1].rows[0].offset_twips = offset;
            assert_eq!(
                validate_pagination(PAGE, &source, &gap, &[]),
                Err(RowCoverage { expected: 0 })
            );
        }
        assert_eq!(
            validate_pagination(PAGE, &source, &pages[..1], &[]),
            Err(RowCoverage { expected: 0 })
        );
        let mut duplicate = pages;
        duplicate[1].rows[1].row = 0;
        assert_eq!(
            validate_pagination(PAGE, &source, &duplicate, &[]),
            Err(RowCoverage { expected: 1 })
        );
        duplicate[1].rows.pop();
        assert_eq!(
            validate_pagination(PAGE, &source, &duplicate, &[]),
            Err(RowCoverage { expected: 1 })
        );
    }

    #[test]
    fn figure_must_stay_on_its_existing_anchor_page_inside_all_four_margins() {
        let source = [row(200)];
        let pages = plan(&source);
        let rect = Rect {
            x_twips: 10,
            y_twips: 20,
            width_twips: 100,
            height_twips: 100,
        };
        let figure = FloatingFigure {
            anchor_page: 1,
            page: 1,
            rect,
        };
        let check = |f| validate_pagination(PAGE, &source, &pages, &[f]);
        assert_eq!(check(figure), Ok(()));
        for (page, anchor_page) in [(0, 1), (2, 2), (usize::MAX, usize::MAX)] {
            assert_eq!(
                check(FloatingFigure {
                    page,
                    anchor_page,
                    rect
                }),
                Err(WrongAnchorPage { figure: 0 })
            );
        }
        for rect in [
            Rect { x_twips: 9, ..rect },
            Rect {
                y_twips: 19,
                ..rect
            },
            Rect {
                width_twips: 101,
                ..rect
            },
            Rect {
                height_twips: 101,
                ..rect
            },
            Rect {
                width_twips: 0,
                ..rect
            },
            Rect {
                height_twips: -1,
                ..rect
            },
            Rect {
                x_twips: i32::MAX,
                ..rect
            },
            Rect {
                height_twips: i32::MAX,
                ..rect
            },
        ] {
            assert_eq!(
                check(FloatingFigure { rect, ..figure }),
                Err(FigureOutsideBody { figure: 0 })
            );
        }
        assert_eq!(
            validate_pagination(PAGE, &source, &pages, &[figure; MAX_IMAGES + 1]),
            Err(FigureLimit)
        );
    }

    #[test]
    fn invalid_geometry_and_impossible_prefixes_fail_before_pagination() {
        for margins in [Margins::all(-1), Margins::all(70), Margins::all(i32::MAX)] {
            assert_eq!(
                paginate_table(PageGeometry { margins, ..PAGE }, &[row(1)]),
                Err(InvalidPage)
            );
        }
        let invalid = PageGeometry {
            size: PageDimensions::new(i32::MIN, 100),
            ..PAGE
        };
        assert_eq!(paginate_table(invalid, &[row(1)]), Err(InvalidPage));
        assert_eq!(paginate_table(PAGE, &[]), Err(MissingBody));
        assert_eq!(paginate_table(PAGE, &[header(10)]), Err(MissingBody));
        assert_eq!(
            paginate_table(PAGE, &[row(10), header(1)]),
            Err(InvalidHeader(1))
        );
        assert_eq!(
            paginate_table(PAGE, &[header(99), header(1), row(1)]),
            Err(NoRoomForBody)
        );
        for height in [0, i32::MIN] {
            assert_eq!(paginate_table(PAGE, &[row(height)]), Err(InvalidRow(0)));
        }
        for y_twips in [69, 71, i32::MAX] {
            let source = [row(50), row(50)];
            let mut pages = plan(&source);
            pages[0].rows[1].rect.y_twips = y_twips;
            assert_eq!(
                validate_pagination(PAGE, &source, &pages, &[]),
                Err(InvalidPlacement { page: 0, row: 1 })
            );
        }
    }

    #[test]
    fn accepts_an_earlier_break_with_exact_coverage_at_extreme_coordinates() {
        let page = PageGeometry {
            size: PageDimensions::new(i32::MAX, i32::MAX),
            margins: Margins::all(0),
        };
        let source = [row(i32::MAX)];
        let mut pages = paginate_table(page, &source).expect("exact fit");
        assert_eq!(pages.len(), 1);
        let mut tail = pages[0].rows[0];
        pages[0].rows[0].rect.height_twips -= 1;
        tail.offset_twips = i32::MAX - 1;
        tail.rect.height_twips = 1;
        pages.push(TablePage { rows: vec![tail] });
        assert_eq!(validate_pagination(page, &source, &pages, &[]), Ok(()));
        pages[1].rows[0].rect.height_twips = 2;
        assert_eq!(
            validate_pagination(page, &source, &pages, &[]),
            Err(RowCoverage { expected: 0 })
        );
    }

    #[test]
    fn long_tables_obey_independent_row_page_and_copy_limits() {
        assert_eq!(
            paginate_table(PAGE, &vec![row(1); MAX_ROWS + 1]),
            Err(RowLimit)
        );
        let mut pages = plan(&vec![atomic(100); MAX_ROWS]);
        assert_eq!(pages.len(), MAX_PAGES);
        pages.push(TablePage { rows: Vec::new() });
        assert_eq!(
            validate_pagination(PAGE, &[row(1)], &pages, &[]),
            Err(PageLimit)
        );
        assert_eq!(paginate_table(PAGE, &[row(i32::MAX)]), Err(PageLimit));
        let mut source = vec![header(1); 99];
        source.push(row(3_000));
        assert_eq!(paginate_table(PAGE, &source), Err(FragmentLimit));
    }
}
