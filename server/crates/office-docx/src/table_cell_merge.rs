//! Geometry and immutable edit plans for one standalone WordprocessingML table.
//! All indices are zero-based and ranges are half-open. Grid coordinates count
//! covered columns too. Physical indices count direct `w:tc` children only.
//!
//! The fixed grid requires positive widths, complete rows and at least one
//! continuation per restart. No grid augmentation, skipped columns, legacy
//! horizontal merges, nested tables or tracked changes. Paragraphs are opaque.
//! Edit plans cover simple cells only (no cell attributes or properties beyond
//! `gridSpan` and `vMerge`). A continuation must have one bare empty paragraph
//! to be replaced. Resolve all source indices before applying any row edits.
//! This module neither rewrites XML nor grants permission to edit a package.

#![forbid(unsafe_code)]

use std::ops::Range;

use roxmltree::{Document, Node, ParsingOptions};

use crate::flow::local_bindings;
pub use crate::flow::{VerticalMerge, MAX_COLUMNS, MAX_ROWS};
use crate::package::WML_NS as W;

use Error::{Invalid, Limit};

/// Limit expanded slots, so even a complete split stays within the physical
/// cell budget of the flow editor.
pub const MAX_CELLS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    RaggedRow(usize),
    OrphanContinuation { row: usize, column: usize },
    MisalignedContinuation { row: usize, column: usize },
    UncontinuedRestart { row: usize, column: usize },
    OutOfBounds,
    PartialMerge,
    CoveredCell,
    NoChange,
    UnsafeCell { row: usize, column: usize },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX table layout error {self:?}")
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rectangle {
    pub rows: Range<usize>,
    pub columns: Range<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellLayout {
    pub grid_span: usize,
    pub v_merge: Option<VerticalMerge>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowEdit {
    pub row: usize,
    /// Physical cells in the original row to replace as a group.
    pub replace: Range<usize>,
    /// New physical cells in grid order, starting at the area's left edge.
    pub insert: Vec<CellLayout>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditPlan {
    pub area: Rectangle,
    pub edits: Vec<RowEdit>,
    /// Original (row, physical cell) pairs in reading order. Retain all their
    /// paragraphs in the first result cell. Give each other result one empty
    /// paragraph. Only empty continuation placeholders are omitted.
    pub content_sources: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    owner: usize,
    physical: usize,
    vertical: bool,
    simple: bool,
    row_bindings: bool,
}

/// Each slot refers to exactly one rectangle, including continuation slots.
#[derive(Debug)]
pub struct TableGrid {
    widths: Vec<u32>,
    rows: Vec<Vec<Slot>>,
    rectangles: Vec<Rectangle>,
}

impl TableGrid {
    /// Parse a namespace-qualified `w:tbl` fragment with an explicit `tblGrid`.
    pub fn parse(xml: &str) -> Result<Self, Error> {
        let doc = parse_xml(xml)?;
        let table = doc.root_element();
        if !table.has_tag_name((W, "tbl")) {
            return Err(Invalid("expected table"));
        }
        let mut children = after_properties(table, "tblPr")?;
        let grid = children
            .next()
            .filter(|n| n.has_tag_name((W, "tblGrid")))
            .ok_or(Invalid("missing grid"))?;
        let mut widths = Vec::new();
        for col in elements(grid)? {
            if widths.len() >= MAX_COLUMNS {
                return Err(Limit("columns"));
            }
            if !col.has_tag_name((W, "gridCol")) {
                return Err(Invalid("grid child"));
            }
            let width = number(col, "w")?;
            if !(1..=1_000_000).contains(&width) {
                return Err(Invalid("column width"));
            }
            widths.push(width);
        }
        if widths.is_empty() {
            return Err(Invalid("empty grid"));
        }

        let mut result = Self {
            widths,
            rows: Vec::new(),
            rectangles: Vec::new(),
        };
        for tr in children {
            if !tr.has_tag_name((W, "tr")) {
                return Err(Invalid("table child"));
            }
            result.push_row(tr)?;
        }
        if result.rows.is_empty() {
            return Err(Invalid("empty table"));
        }
        for rect in &result.rectangles {
            let row = rect.rows.start;
            let column = rect.columns.start;
            if rect.rows.len() == 1 && result.slot(row, column)?.vertical {
                return Err(Error::UncontinuedRestart { row, column });
            }
        }
        Ok(result)
    }

    pub fn column_widths(&self) -> &[u32] {
        &self.widths
    }

    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Distinct cells in anchor order, including unmerged 1 by 1 cells.
    pub fn rectangles(&self) -> &[Rectangle] {
        &self.rectangles
    }

    /// Resolve any grid coordinate to the full rectangle that owns it.
    pub fn rectangle_at(&self, row: usize, column: usize) -> Result<&Rectangle, Error> {
        let slot = self.slot(row, column)?;
        self.rectangles.get(slot.owner).ok_or(Error::OutOfBounds)
    }

    fn slot(&self, row: usize, column: usize) -> Result<Slot, Error> {
        self.rows
            .get(row)
            .and_then(|r| r.get(column))
            .copied()
            .ok_or(Error::OutOfBounds)
    }

    fn push_row(&mut self, tr: Node<'_, '_>) -> Result<(), Error> {
        let row = self.rows.len();
        let end_row = row.checked_add(1).ok_or(Limit("rows"))?;
        if end_row > MAX_ROWS {
            return Err(Limit("rows"));
        }
        let width = self.widths.len();
        if end_row.checked_mul(width).ok_or(Limit("cells"))? > MAX_CELLS {
            return Err(Limit("cells"));
        }
        let mut slots = Vec::with_capacity(width);
        let row_bindings = local_bindings(tr);
        for (physical, tc) in after_properties(tr, "trPr")?.enumerate() {
            let column = slots.len();
            let (layout, simple) = parse_cell(tc)?;
            let end = column
                .checked_add(layout.grid_span)
                .filter(|&n| n <= width)
                .ok_or(Error::RaggedRow(row))?;
            let columns = column..end;
            let owner = if layout.v_merge == Some(VerticalMerge::Continue) {
                // A match at just the first slot is insufficient. Both edges
                // must agree, ruling out shifted, forked and joined chains.
                let above = self
                    .rows
                    .last()
                    .and_then(|previous| previous.get(column))
                    .filter(|s| s.vertical)
                    .ok_or(Error::OrphanContinuation { row, column })?;
                let rect = self
                    .rectangles
                    .get_mut(above.owner)
                    .ok_or(Error::OutOfBounds)?;
                if rect.columns != columns || rect.rows.end != row {
                    return Err(Error::MisalignedContinuation { row, column });
                }
                rect.rows.end = end_row;
                above.owner
            } else {
                let id = self.rectangles.len();
                self.rectangles.push(Rectangle {
                    rows: row..end_row,
                    columns,
                });
                id
            };
            slots.resize(
                end,
                Slot {
                    owner,
                    physical,
                    vertical: layout.v_merge.is_some(),
                    simple,
                    row_bindings,
                },
            );
        }
        if slots.len() != width {
            return Err(Error::RaggedRow(row));
        }
        self.rows.push(slots);
        Ok(())
    }

    /// Merge two or more whole rectangles. The selection may include existing
    /// merges only if it contains them completely.
    pub fn plan_merge(&self, rows: Range<usize>, columns: Range<usize>) -> Result<EditPlan, Error> {
        if rows.is_empty()
            || columns.is_empty()
            || rows.end > self.row_count()
            || columns.end > self.widths.len()
        {
            return Err(Error::OutOfBounds);
        }
        let area = Rectangle { rows, columns };
        if self.rectangle_at(area.rows.start, area.columns.start)? == &area {
            return Err(Error::NoChange);
        }
        self.plan(area, false)
    }

    /// Restore all unit cells of a merged rectangle from its top-left anchor.
    pub fn plan_split(&self, row: usize, column: usize) -> Result<EditPlan, Error> {
        let area = self.rectangle_at(row, column)?;
        if area.rows.start != row || area.columns.start != column {
            return Err(Error::CoveredCell);
        }
        if area.rows.len() == 1 && area.columns.len() == 1 {
            return Err(Error::NoChange);
        }
        self.plan(area.clone(), true)
    }

    fn plan(&self, area: Rectangle, split: bool) -> Result<EditPlan, Error> {
        let mut edits = Vec::with_capacity(area.rows.len());
        let mut content_sources = Vec::new();
        for row in area.rows.clone() {
            let start = self.slot(row, area.columns.start)?.physical;
            let mut end = start;
            let mut column = area.columns.start;
            while column < area.columns.end {
                let slot = self.slot(row, column)?;
                let rect = self.rectangle_at(row, column)?;
                if rect.columns.start != column
                    || rect.columns.end > area.columns.end
                    || rect.rows.start < area.rows.start
                    || rect.rows.end > area.rows.end
                {
                    return Err(Error::PartialMerge);
                }
                if !slot.simple || (!split && area.rows.len() > 1 && slot.row_bindings) {
                    return Err(Error::UnsafeCell { row, column });
                }
                if rect.rows.start == row {
                    content_sources.push((row, slot.physical));
                }
                end = slot.physical.checked_add(1).ok_or(Limit("cells"))?;
                column = rect.columns.end;
            }
            let insert = if split {
                vec![
                    CellLayout {
                        grid_span: 1,
                        v_merge: None
                    };
                    area.columns.len()
                ]
            } else {
                let v_merge = if area.rows.len() == 1 {
                    None
                } else if row == area.rows.start {
                    Some(VerticalMerge::Restart)
                } else {
                    Some(VerticalMerge::Continue)
                };
                vec![CellLayout {
                    grid_span: area.columns.len(),
                    v_merge,
                }]
            };
            edits.push(RowEdit {
                row,
                replace: start..end,
                insert,
            });
        }
        Ok(EditPlan {
            area,
            edits,
            content_sources,
        })
    }
}

fn parse_xml(xml: &str) -> Result<Document<'_>, Error> {
    if xml.len() > crate::flow::MAX_XML {
        return Err(Limit("XML bytes"));
    }
    // As in style_cascade, bound namespace expansion and attribute comparisons
    // before building the tree.
    let mut namespaces = 0usize;
    for fragment in xml.split('<').skip(1) {
        let header = crate::model::tag_header(fragment).unwrap_or(fragment);
        namespaces = namespaces
            .checked_add(header.matches("xmlns").count())
            .ok_or(Limit("namespaces"))?;
        if namespaces > 256 || header.matches('=').count() > 128 {
            return Err(Limit("XML attributes"));
        }
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 262_144,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Limit("XML nodes"),
        _ => Invalid("XML"),
    })?;
    for n in doc.descendants().filter(Node::is_element) {
        if n.ancestors().nth(64).is_some() {
            return Err(Limit("XML depth"));
        }
        let name = n.tag_name().name();
        if name.ends_with("Change")
            || matches!(
                name,
                "hMerge"
                    | "gridBefore"
                    | "gridAfter"
                    | "cellMerge"
                    | "cellIns"
                    | "cellDel"
                    | "ins"
                    | "del"
                    | "moveFrom"
                    | "moveTo"
                    | "AlternateContent"
            )
        {
            return Err(Invalid("unsupported table markup"));
        }
    }
    Ok(doc)
}

fn elements<'a, 'i>(node: Node<'a, 'i>) -> Result<impl Iterator<Item = Node<'a, 'i>>, Error> {
    for child in node.children() {
        if (child.is_element() && child.tag_name().namespace() != Some(W))
            || (child.is_text() && child.text().is_some_and(|s| !s.trim().is_empty()))
        {
            return Err(Invalid("unexpected namespace or text"));
        }
    }
    Ok(node.children().filter(Node::is_element))
}

// Formatting and paragraphs can pass through, but must never conceal layout.
fn check_opaque(node: Node<'_, '_>) -> Result<(), Error> {
    if node.descendants().any(|n| {
        matches!(
            n.tag_name().name(),
            "tbl" | "tblGrid" | "gridCol" | "tr" | "tc" | "tcPr" | "gridSpan" | "vMerge"
        )
    }) {
        return Err(Invalid("nested or misplaced table markup"));
    }
    Ok(())
}

fn after_properties<'a, 'i>(
    node: Node<'a, 'i>,
    name: &str,
) -> Result<impl Iterator<Item = Node<'a, 'i>>, Error> {
    let mut children = elements(node)?.peekable();
    if let Some(props) = children.next_if(|n| n.has_tag_name((W, name))) {
        check_opaque(props)?;
    }
    Ok(children)
}

// A foreign or unqualified val must not silently become an implicit continue.
fn value<'a>(node: Node<'a, '_>, attr: &str) -> Result<Option<&'a str>, Error> {
    let value = node.attribute((W, attr));
    if node.attributes().len() != usize::from(value.is_some()) || elements(node)?.next().is_some() {
        return Err(Invalid("grid property"));
    }
    Ok(value)
}

fn number(node: Node<'_, '_>, attr: &str) -> Result<u32, Error> {
    value(node, attr)?
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or(Invalid("grid number"))
}

fn parse_cell(tc: Node<'_, '_>) -> Result<(CellLayout, bool), Error> {
    if !tc.has_tag_name((W, "tc")) {
        return Err(Invalid("row child"));
    }
    let mut children = elements(tc)?.peekable();
    let mut simple = tc.attributes().len() == 0 && !local_bindings(tc);
    let mut span = None;
    let mut v_merge = None;
    if let Some(props) = children.next_if(|n| n.has_tag_name((W, "tcPr"))) {
        simple &= props.attributes().len() == 0;
        for property in elements(props)? {
            match property.tag_name().name() {
                "gridSpan" if span.is_none() => {
                    let width = usize::try_from(number(property, "val")?)
                        .map_err(|_| Invalid("gridSpan"))?;
                    if width == 0 {
                        return Err(Invalid("zero gridSpan"));
                    }
                    span = Some(width);
                }
                "vMerge" if v_merge.is_none() => {
                    v_merge = Some(match value(property, "val")? {
                        Some("restart") => VerticalMerge::Restart,
                        Some("continue") | None => VerticalMerge::Continue,
                        _ => return Err(Invalid("vMerge value")),
                    });
                }
                "gridSpan" | "vMerge" => return Err(Invalid("duplicate cell property")),
                _ => {
                    check_opaque(property)?;
                    simple = false;
                }
            }
        }
    }
    if children.peek().is_none() {
        return Err(Invalid("cell without paragraph"));
    }
    for (index, p) in children.enumerate() {
        if !p.has_tag_name((W, "p")) {
            return Err(Invalid("cell child"));
        }
        check_opaque(p)?;
        if v_merge == Some(VerticalMerge::Continue) {
            simple &= index == 0 && p.attributes().len() == 0 && !p.has_children();
        }
    }
    Ok((
        CellLayout {
            grid_span: span.unwrap_or(1),
            v_merge,
        },
        simple,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const UNIT: &str = "<w:tc><w:p/></w:tc>";
    const COL: &str = r#"<w:gridCol w:w="720"/>"#;
    const START: &str = r#"<w:vMerge w:val="restart"/>"#;
    const CONT: &str = "<w:vMerge/>";

    fn table(width: usize, rows: &str) -> String {
        let grid = COL.repeat(width);
        format!(r#"<w:tbl xmlns:w="{W}"><w:tblGrid>{grid}</w:tblGrid>{rows}</w:tbl>"#)
    }

    fn row(cells: &str) -> String {
        format!("<w:tr>{cells}</w:tr>")
    }

    fn cell(properties: &str) -> String {
        format!("<w:tc><w:tcPr>{properties}</w:tcPr><w:p/></w:tc>")
    }

    fn span(width: usize, merge: &str) -> String {
        cell(&format!(r#"<w:gridSpan w:val="{width}"/>{merge}"#))
    }

    #[test]
    fn chains_follow_grid_coordinates_across_different_physical_indices() {
        let top = row(&(span(2, "") + &span(2, START)));
        let middle = row(&(UNIT.repeat(2) + &span(2, CONT)));
        let bottom = row(&(span(2, "") + &span(2, r#"<w:vMerge w:val="continue"/>"#)));
        let xml = table(4, &(top + &middle + &bottom + &row(&UNIT.repeat(4))));
        let grid =
            TableGrid::parse(&xml.replace("w:", "x:").replace("xmlns:w=", "xmlns:x=")).unwrap();
        assert_eq!(grid.column_widths(), &[720; 4]);
        assert_eq!(grid.row_count(), 4);
        assert_eq!(grid.rectangles().len(), 9);
        let rect = Rectangle {
            rows: 0..3,
            columns: 2..4,
        };
        assert_eq!(grid.rectangle_at(2, 3), Ok(&rect));
        assert_eq!(grid.rectangle_at(3, 3).unwrap().rows, 3..4);
        assert_eq!(grid.plan_split(1, 2), Err(Error::CoveredCell));
        assert_eq!(grid.plan_split(0, 3), Err(Error::CoveredCell));

        let plan = grid.plan_split(0, 2).unwrap();
        assert_eq!(plan.area, rect);
        assert_eq!(plan.content_sources, [(0, 1)]);
        assert_eq!(plan.edits.len(), 3);
        for (edit, range) in plan.edits.iter().zip([1..2, 2..3, 1..2]) {
            assert_eq!(edit.replace, range);
            assert_eq!(
                edit.insert,
                [CellLayout {
                    grid_span: 1,
                    v_merge: None
                }; 2]
            );
        }
        assert_eq!(grid.rectangle_at(1, 3), Ok(&rect));
    }

    #[test]
    fn merge_collects_whole_anchors_in_reading_order() {
        let top = row(&(span(2, "") + &cell(START) + UNIT + UNIT));
        let bottom = row(&(UNIT.repeat(2) + &cell(CONT) + &span(2, "")));
        let grid = TableGrid::parse(&table(5, &(top + &bottom))).unwrap();
        let plan = grid.plan_merge(0..2, 2..5).unwrap();
        assert_eq!(plan.content_sources, [(0, 1), (0, 2), (0, 3), (1, 3)]);
        assert_eq!(
            plan.edits,
            [
                RowEdit {
                    row: 0,
                    replace: 1..4,
                    insert: vec![CellLayout {
                        grid_span: 3,
                        v_merge: Some(VerticalMerge::Restart)
                    }],
                },
                RowEdit {
                    row: 1,
                    replace: 2..4,
                    insert: vec![CellLayout {
                        grid_span: 3,
                        v_merge: Some(VerticalMerge::Continue)
                    }],
                },
            ]
        );
        assert_eq!(grid.plan_merge(0..1, 2..5), Err(Error::PartialMerge));
        assert_eq!(grid.plan_merge(1..2, 2..5), Err(Error::PartialMerge));
        assert_eq!(grid.plan_merge(0..2, 1..5), Err(Error::PartialMerge));
        assert_eq!(grid.plan_merge(0..2, 2..4), Err(Error::PartialMerge));
        assert_eq!(grid.plan_merge(0..2, 2..3), Err(Error::NoChange));
        assert_eq!(
            grid.plan_merge(0..1, 3..5).unwrap().edits[0].insert,
            [CellLayout {
                grid_span: 2,
                v_merge: None
            }]
        );
    }

    #[test]
    fn planned_rows_reparse_and_split_back_to_the_original_grid() {
        // Replay only the geometry, leaving a unit cell on either side.
        for (height, width) in [(1, 3), (3, 1), (3, 2)] {
            let columns = width + 2;
            let original = table(columns, &row(&UNIT.repeat(columns)).repeat(height));
            let grid = TableGrid::parse(&original).unwrap();
            let merge = grid.plan_merge(0..height, 1..width + 1).unwrap();
            let mut cells = vec![vec![UNIT.to_owned(); columns]; height];
            let mut replay = |plan: EditPlan| {
                for edit in plan.edits {
                    let replacements = edit.insert.iter().map(|layout| {
                        let marker = match layout.v_merge {
                            None => "",
                            Some(VerticalMerge::Restart) => START,
                            Some(VerticalMerge::Continue) => CONT,
                        };
                        span(layout.grid_span, marker)
                    });
                    cells[edit.row].splice(edit.replace, replacements);
                }
                let rows: String = cells.iter().map(|r| row(&r.concat())).collect();
                TableGrid::parse(&table(columns, &rows)).unwrap()
            };
            let area = merge.area.clone();
            let merged = replay(merge);
            assert_eq!(merged.rectangle_at(height - 1, width), Ok(&area));
            let split = replay(merged.plan_split(0, 1).unwrap());
            assert_eq!(split.rectangles(), grid.rectangles());
        }
    }

    #[test]
    fn rejects_invalid_requests_without_allocating_for_user_ranges() {
        let grid = TableGrid::parse(&table(1, &row(UNIT))).unwrap();
        assert_eq!(grid.plan_merge(0..1, 0..1), Err(Error::NoChange));
        assert_eq!(grid.plan_split(0, 0), Err(Error::NoChange));
        assert_eq!(grid.plan_split(0, usize::MAX), Err(Error::OutOfBounds));
        for range in [0..0, 0..usize::MAX, 1..2, Range { start: 2, end: 1 }] {
            assert_eq!(
                grid.plan_merge(range.clone(), 0..1),
                Err(Error::OutOfBounds)
            );
            assert_eq!(grid.plan_merge(0..1, range), Err(Error::OutOfBounds));
        }
    }

    #[test]
    fn rejects_bad_grid_and_incomplete_or_overfull_rows() {
        let valid = table(1, &row(UNIT));
        for xml in [
            valid.replace("720", "0"),
            valid.replace("720", "1000001"),
            valid.replace(COL, "<w:gridCol/>"),
            valid.replace("<w:tblGrid>", "<w:tblGrid/><w:tblGrid>"),
            valid.replace(&format!("<w:tblGrid>{COL}</w:tblGrid>"), ""),
            valid.replace(W, "urn:other"),
            valid.replace(UNIT, "<w:tc/>"),
            valid.replace(UNIT, &cell("<w:hMerge/>")),
            valid.replace(UNIT, &format!("<w:tc><w:p>{valid}</w:p></w:tc>")),
            valid.replace(
                UNIT,
                &format!("<w:trPr><w:gridBefore w:val='1'/></w:trPr>{UNIT}"),
            ),
            table(0, &row(UNIT)),
            table(1, ""),
            format!("<!DOCTYPE tbl>{valid}"),
        ] {
            assert!(TableGrid::parse(&xml).is_err(), "{xml}");
        }
        for cells in [String::new(), UNIT.into(), UNIT.repeat(3), span(3, "")] {
            assert_eq!(
                TableGrid::parse(&table(2, &row(&cells))).unwrap_err(),
                Error::RaggedRow(0)
            );
        }
    }

    #[test]
    fn rejects_ambiguous_or_malformed_properties() {
        for property in [
            "<w:gridSpan/>",
            "<w:gridSpan w:val='0'/>",
            "<w:gridSpan w:val='-1'/>",
            "<w:gridSpan w:val='18446744073709551616'/>",
            "<w:gridSpan w:val='1'/><w:gridSpan w:val='1'/>",
            "<w:vMerge w:val='restart'/><w:vMerge/>",
            "<w:vMerge w:val='other'/>",
            "<w:vMerge val='continue'/>",
            "<w:vMerge xmlns:f='urn:f' f:val='restart'/>",
            "<w:vMerge><w:t/></w:vMerge>",
            "<w:tcPrChange/>",
        ] {
            let rows = row(&cell(START)) + &row(&cell(property));
            assert!(
                matches!(TableGrid::parse(&table(1, &rows)), Err(Invalid(_))),
                "{property}"
            );
        }
    }

    #[test]
    fn rejects_orphans_gaps_and_crossing_chains() {
        let orphan = row(&cell(CONT));
        for (index, prefix) in [
            (0, String::new()),
            (1, row(UNIT)),
            (3, row(&cell(START)) + &orphan + &row(UNIT)),
        ] {
            assert_eq!(
                TableGrid::parse(&table(1, &(prefix + &orphan))).unwrap_err(),
                Error::OrphanContinuation {
                    row: index,
                    column: 0
                }
            );
        }
        assert_eq!(
            TableGrid::parse(&table(1, &row(&cell(START)))).unwrap_err(),
            Error::UncontinuedRestart { row: 0, column: 0 }
        );
        for (top, bottom) in [
            (span(2, START), cell(CONT).repeat(2)),
            (cell(START).repeat(2), span(2, CONT)),
            (span(2, START), UNIT.to_owned() + &cell(CONT)),
        ] {
            let rows = row(&top) + &row(&bottom);
            assert!(matches!(
                TableGrid::parse(&table(2, &rows)),
                Err(Error::MisalignedContinuation { .. })
            ));
        }
    }

    #[test]
    fn validation_does_not_authorize_lossy_plans() {
        let formatted = cell("<w:shd w:fill='ffffff'/>");
        let grid = TableGrid::parse(&table(3, &row(&(formatted + UNIT + UNIT)))).unwrap();
        assert_eq!(
            grid.plan_merge(0..1, 0..2),
            Err(Error::UnsafeCell { row: 0, column: 0 })
        );
        assert!(grid.plan_merge(0..1, 1..3).is_ok());

        let continuation = cell(CONT).replace("<w:p/>", "<w:p><w:r><w:t>keep</w:t></w:r></w:p>");
        let rows = row(&cell(START)) + &row(&continuation);
        let grid = TableGrid::parse(&table(1, &rows)).unwrap();
        assert_eq!(
            grid.plan_split(0, 0),
            Err(Error::UnsafeCell { row: 1, column: 0 })
        );
    }

    #[test]
    fn plans_preserve_cell_and_row_xml_scope() -> Result<(), Error> {
        let label = "<w:p><w:r><w:rPr><x:vanish/></w:rPr><w:t>label</w:t></w:r></w:p>";
        let scoped = format!("<w:tc xmlns:x='{W}'>{label}</w:tc>");
        let grid = TableGrid::parse(&table(2, &row(&format!("{UNIT}{scoped}"))))?;
        assert_eq!(
            grid.plan_merge(0..1, 0..2),
            Err(Error::UnsafeCell { row: 0, column: 1 })
        );

        let lower = format!("<w:tr xmlns:x='{W}'><w:tc>{label}</w:tc>{UNIT}</w:tr>");
        let grid = TableGrid::parse(&table(2, &(row(&UNIT.repeat(2)) + &lower)))?;
        assert_eq!(
            grid.plan_merge(0..2, 0..1),
            Err(Error::UnsafeCell { row: 1, column: 0 })
        );
        let horizontal = grid.plan_merge(1..2, 0..2)?;
        assert_eq!(horizontal.content_sources, [(1, 0), (1, 1)]);

        let lower = row("<w:tc><w:p><w:r><w:t> label </w:t></w:r></w:p></w:tc>")
            .replace("<w:tr>", "<w:tr xml:space='preserve'>");
        let grid = TableGrid::parse(&table(1, &(row(UNIT) + &lower)))?;
        assert_eq!(
            grid.plan_merge(0..2, 0..1),
            Err(Error::UnsafeCell { row: 1, column: 0 })
        );
        Ok(())
    }

    #[test]
    fn expanded_cell_budget_applies_even_with_one_physical_cell_per_row() {
        let wide = row(&span(MAX_COLUMNS, ""));
        let at_limit = wide.repeat(MAX_CELLS / MAX_COLUMNS);
        let grid = TableGrid::parse(&table(MAX_COLUMNS, &at_limit)).unwrap();
        assert_eq!(
            grid.plan_split(0, 0).unwrap().edits[0].insert.len(),
            MAX_COLUMNS
        );
        assert_eq!(
            TableGrid::parse(&table(MAX_COLUMNS, &(at_limit + &wide))).unwrap_err(),
            Limit("cells")
        );
        assert_eq!(
            TableGrid::parse(&table(MAX_COLUMNS + 1, &wide)).unwrap_err(),
            Limit("columns")
        );
        assert_eq!(
            TableGrid::parse(&table(1, &row(UNIT).repeat(MAX_ROWS + 1))).unwrap_err(),
            Limit("rows")
        );
        assert_eq!(
            TableGrid::parse(&" ".repeat(crate::flow::MAX_XML + 1)).unwrap_err(),
            Limit("XML bytes")
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_00B0_0029),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_exact_continuations_align(
            left in 0..4usize, width in 1..5usize,
            next_left in 0..4usize, next_width in 1..5usize,
        ) {
            let padded = |start, span_width, tag| row(&(UNIT.repeat(start)
                + &span(span_width, tag) + &UNIT.repeat(8 - start - span_width)));
            let rows = padded(left, width, START) + &padded(next_left, next_width, CONT);
            let parsed = TableGrid::parse(&table(8, &rows));
            prop_assert_eq!(parsed.is_ok(), (left, width) == (next_left, next_width));
        }
    }
}
