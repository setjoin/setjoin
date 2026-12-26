//! Read-only table preflight for one UTF-8 WordprocessingML document or table.
//! Uses the fixed grid and vertical merge rules of [crate::table_cell_merge],
//! allowing nested tables as direct cell blocks. Paragraphs and formatting
//! are opaque but may not conceal table structure. No package or edit checks.
//!
//! Rows, physical cells and expanded slots share document-wide budgets.
//! Only merge starts from two adjacent rows are needed per active table.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

use crate::flow::VerticalMerge::{self, Continue, Restart};
pub use crate::flow::{MAX_COLUMNS, MAX_ROWS};
use crate::package::WML_NS as W;
pub use crate::table_cell_merge::MAX_CELLS;

use Error::{Invalid, Limit};

/// The outermost table counts as one level.
pub const MAX_TABLE_DEPTH: usize = 8;
pub const MAX_GRID_SPAN: usize = MAX_COLUMNS;
pub const MAX_GRID_SLOTS: usize = MAX_CELLS;
const MAX_NODES: u32 = 262_144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    InvalidContinuation,
    UncontinuedRestart,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX table refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub tables: usize,
    pub max_depth: usize,
    pub max_columns: usize,
    pub rows: usize,
    pub cells: usize,
    /// Includes every covered column in every row, even on continuations.
    pub grid_slots: usize,
}

/// Validate a standalone `w:tbl` or a `w:document` with one `w:body`.
/// A restart must be continued in the very next row at both grid edges.
/// Any failure discards the entire report.
pub fn validate(xml: &str) -> Result<Report> {
    let doc = parse_xml(xml)?;
    let root = doc.root_element();
    let mut report = Report::default();
    if root.has_tag_name((W, "tbl")) {
        report.table(root, 1)?;
    } else if root.has_tag_name((W, "document")) {
        let mut children = elements(root)?;
        let body = children
            .next()
            .filter(|n| n.has_tag_name((W, "body")))
            .ok_or(Invalid("missing body"))?;
        if children.next().is_some() {
            return Err(Invalid("document child"));
        }
        report.blocks(elements(body)?, 0)?;
    } else {
        return Err(Invalid("root"));
    }
    Ok(report)
}

// roxmltree recursively parses elements and reserves storage from raw '<'
// and '=' counts. Bound those costs before parsing even malformed XML.
fn parse_xml(xml: &str) -> Result<Document<'_>> {
    if xml.len() > crate::flow::MAX_XML {
        return Err(Limit("XML bytes"));
    }
    if xml.matches('<').count() > MAX_NODES as usize || xml.matches('=').count() > 131_072 {
        return Err(Limit("XML tokens"));
    }
    let mut rest = xml;
    let mut depth = 0usize;
    let mut namespaces = 0usize;
    while let Some((_, tag)) = rest.split_once('<') {
        // A literal closing tag inside a comment or CDATA cannot reduce depth.
        // The opening delimiter cannot supply any part of the terminator.
        if let Some((body, end)) = [("!--", "-->"), ("![CDATA[", "]]>"), ("?", "?>")]
            .into_iter()
            .find_map(|(start, end)| tag.strip_prefix(start).map(|body| (body, end)))
        {
            rest = body.split_once(end).ok_or(Invalid("XML"))?.1;
            continue;
        }
        if tag.starts_with('!') {
            return Err(Invalid("XML declaration"));
        }
        let header = crate::model::tag_header(tag).ok_or(Invalid("XML"))?;
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Invalid("XML"))?;
        charge(
            &mut namespaces,
            header.matches("xmlns").count(),
            256,
            "namespaces",
        )?;
        if header.len() > 16_384 || header.matches('=').count() > 128 {
            return Err(Limit("XML header"));
        }
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Invalid("XML"))?;
        } else {
            let level = depth
                .checked_add(1)
                .filter(|&n| n <= 64)
                .ok_or(Limit("XML depth"))?;
            if !header.ends_with('/') {
                depth = level;
            }
        }
    }
    if depth != 0 {
        return Err(Invalid("XML"));
    }
    Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Limit("XML nodes"),
        _ => Invalid("XML"),
    })
}

fn charge(total: &mut usize, amount: usize, cap: usize, resource: &'static str) -> Result<()> {
    *total = total
        .checked_add(amount)
        .filter(|&n| n <= cap)
        .ok_or(Limit(resource))?;
    Ok(())
}

fn elements<'a, 'i>(node: Node<'a, 'i>) -> Result<impl Iterator<Item = Node<'a, 'i>>> {
    for child in node.children() {
        if (child.is_element() && child.tag_name().namespace() != Some(W))
            || (child.is_text()
                && child
                    .text()
                    .is_some_and(|s| !s.trim_matches([' ', '\t', '\r', '\n']).is_empty()))
            || child.is_pi()
        {
            return Err(Invalid("table content"));
        }
    }
    Ok(node.children().filter(Node::is_element))
}

fn opaque(node: Node<'_, '_>) -> Result<()> {
    for n in node.descendants().filter(Node::is_element) {
        let name = n.tag_name().name();
        if name.ends_with("Change")
            || matches!(
                name,
                "tbl"
                    | "tblGrid"
                    | "gridCol"
                    | "tr"
                    | "tc"
                    | "tblPr"
                    | "trPr"
                    | "tcPr"
                    | "gridSpan"
                    | "vMerge"
                    | "gridBefore"
                    | "gridAfter"
                    | "hMerge"
                    | "cellMerge"
                    | "cellIns"
                    | "cellDel"
                    | "ins"
                    | "del"
                    | "moveFrom"
                    | "moveTo"
                    | "AlternateContent"
                    | "altChunk"
            )
        {
            return Err(Invalid("unsupported or misplaced table markup"));
        }
    }
    Ok(())
}

fn after_properties<'a, 'i>(
    node: Node<'a, 'i>,
    name: &str,
) -> Result<impl Iterator<Item = Node<'a, 'i>>> {
    let mut children = elements(node)?.peekable();
    if let Some(props) = children.next_if(|n| n.has_tag_name((W, name))) {
        for property in elements(props)? {
            opaque(property)?;
        }
    }
    Ok(children)
}

// Unqualified and foreign attributes cannot imply a missing w:val.
fn value<'a>(node: Node<'a, '_>, name: &str) -> Result<Option<&'a str>> {
    let value = node.attribute((W, name));
    if node.attributes().len() != usize::from(value.is_some()) || elements(node)?.next().is_some() {
        return Err(Invalid("grid property"));
    }
    Ok(value)
}

fn number(node: Node<'_, '_>, name: &str) -> Result<usize> {
    value(node, name)?
        .filter(|s| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .ok_or(Invalid("grid number"))
}

fn columns(grid: Node<'_, '_>) -> Result<usize> {
    let mut width = 0;
    for col in elements(grid)? {
        charge(&mut width, 1, MAX_COLUMNS, "columns")?;
        if !col.has_tag_name((W, "gridCol")) || number(col, "w")? > 1_000_000 {
            return Err(Invalid("grid column"));
        }
    }
    if width == 0 {
        return Err(Invalid("empty grid"));
    }
    Ok(width)
}

fn layout(props: Node<'_, '_>) -> Result<(usize, Option<VerticalMerge>)> {
    let mut span = None;
    let mut merge = None;
    for property in elements(props)? {
        match property.tag_name().name() {
            "gridSpan" if span.is_none() => {
                let n = number(property, "val")?;
                if n > MAX_GRID_SPAN {
                    return Err(Limit("gridSpan"));
                }
                span = Some(n);
            }
            "vMerge" if merge.is_none() => {
                merge = Some(match value(property, "val")? {
                    Some("restart") => Restart,
                    Some("continue") | None => Continue,
                    _ => return Err(Invalid("vMerge value")),
                });
            }
            "gridSpan" | "vMerge" => return Err(Invalid("duplicate cell property")),
            _ => opaque(property)?,
        }
    }
    Ok((span.unwrap_or(1), merge))
}

// Only the left edge of each vertical merge has an entry. Taking an exact
// match consumes its restart obligation. Any skipped restart fails the row.
type Merges = [Option<(usize, VerticalMerge)>; MAX_COLUMNS];

fn check_restarts(merges: &Merges) -> Result<()> {
    if merges.iter().any(|m| matches!(m, Some((_, Restart)))) {
        return Err(Error::UncontinuedRestart);
    }
    Ok(())
}

impl Report {
    fn blocks<'a, 'i: 'a>(
        &mut self,
        children: impl Iterator<Item = Node<'a, 'i>>,
        depth: usize,
    ) -> Result<()> {
        let mut blocks = children.peekable();
        if depth != 0 && blocks.peek().is_none() {
            return Err(Invalid("empty cell"));
        }
        while let Some(block) = blocks.next() {
            match block.tag_name().name() {
                "p" => opaque(block)?,
                "tbl" => self.table(block, depth.checked_add(1).ok_or(Limit("table depth"))?)?,
                "sectPr" if depth == 0 && blocks.peek().is_none() => opaque(block)?,
                _ => return Err(Invalid("block")),
            }
        }
        Ok(())
    }

    fn table(&mut self, table: Node<'_, '_>, depth: usize) -> Result<()> {
        if depth > MAX_TABLE_DEPTH {
            return Err(Limit("table depth"));
        }
        // Every admitted table has at least one row of its own.
        charge(&mut self.tables, 1, MAX_ROWS, "tables")?;
        self.max_depth = self.max_depth.max(depth);
        let mut rows = after_properties(table, "tblPr")?.peekable();
        let grid = rows
            .next_if(|n| n.has_tag_name((W, "tblGrid")))
            .ok_or(Invalid("missing grid"))?;
        let width = columns(grid)?;
        self.max_columns = self.max_columns.max(width);
        if rows.peek().is_none() {
            return Err(Invalid("empty table"));
        }
        let mut previous = [None; MAX_COLUMNS];
        for row in rows {
            if !row.has_tag_name((W, "tr")) {
                return Err(Invalid("table child"));
            }
            self.row(row, width, depth, &mut previous)?;
        }
        check_restarts(&previous)
    }

    fn row(
        &mut self,
        row: Node<'_, '_>,
        width: usize,
        depth: usize,
        previous: &mut Merges,
    ) -> Result<()> {
        charge(&mut self.rows, 1, MAX_ROWS, "rows")?;
        let mut next = [None; MAX_COLUMNS];
        let mut column = 0usize;
        for cell in after_properties(row, "trPr")? {
            if !cell.has_tag_name((W, "tc")) {
                return Err(Invalid("row child"));
            }
            charge(&mut self.cells, 1, MAX_CELLS, "cells")?;
            let mut blocks = elements(cell)?.peekable();
            let (span, merge) = match blocks.next_if(|n| n.has_tag_name((W, "tcPr"))) {
                Some(props) => layout(props)?,
                None => (1, None),
            };
            let end = column
                .checked_add(span)
                .filter(|&n| n <= width)
                .ok_or(Invalid("row width"))?;
            charge(&mut self.grid_slots, span, MAX_GRID_SLOTS, "grid slots")?;
            if let Some(kind) = merge {
                if kind == Continue
                    && previous
                        .get_mut(column)
                        .and_then(Option::take)
                        .is_none_or(|(above, _)| above != span)
                {
                    return Err(Error::InvalidContinuation);
                }
                *next.get_mut(column).ok_or(Invalid("column"))? = Some((span, kind));
            }
            column = end;
            self.blocks(blocks, depth)?;
        }
        if column != width {
            return Err(Invalid("row width"));
        }
        check_restarts(previous)?;
        *previous = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const UNIT: &str = "<w:tc><w:p/></w:tc>";
    const START: &str = "<w:vMerge w:val='restart'/>";
    const CONT: &str = "<w:vMerge/>";

    fn document(body: &str) -> String {
        format!("<w:document xmlns:w='{W}'><w:body>{body}</w:body></w:document>")
    }

    fn table(width: usize, rows: &str) -> String {
        let grid = "<w:gridCol w:w='720'/>".repeat(width);
        format!("<w:tbl xmlns:w='{W}'><w:tblGrid>{grid}</w:tblGrid>{rows}</w:tbl>")
    }

    fn row(cells: &str) -> String {
        format!("<w:tr>{cells}</w:tr>")
    }

    fn cell(props: &str) -> String {
        format!("<w:tc><w:tcPr>{props}</w:tcPr><w:p/></w:tc>")
    }

    fn span(width: usize, merge: &str) -> String {
        cell(&format!("<w:gridSpan w:val='{width}'/>{merge}"))
    }

    fn wrap(inner: &str) -> String {
        table(1, &row(&format!("<w:tc>{inner}<w:p/></w:tc>")))
    }

    #[test]
    fn counts_nested_tables_and_merges_by_grid_coordinates() {
        let inner = table(1, &(row(&cell(START)) + &row(&cell(CONT))));
        let first = row(&(span(2, "") + &span(2, START).replace("<w:p/>", &inner)));
        let middle = row(&(UNIT.repeat(2) + &span(2, CONT)));
        let last = row(&(span(2, "") + &span(2, "<w:vMerge w:val='continue'/>")));
        let outer = table(4, &(first + &middle + &last));
        let xml = document(&(outer + &wrap("") + "<w:sectPr/>"));
        assert_eq!(
            validate(&xml),
            Ok(Report {
                tables: 3,
                max_depth: 2,
                max_columns: 4,
                rows: 6,
                cells: 10,
                grid_slots: 15,
            })
        );
        assert_eq!(validate(&document("<w:p/>")), Ok(Report::default()));
    }

    #[test]
    fn depth_is_per_path() {
        let mut xml = String::new();
        for _ in 0..MAX_TABLE_DEPTH {
            xml = wrap(&xml);
        }
        assert_eq!(
            validate(&document(&xml.repeat(2))).unwrap().max_depth,
            MAX_TABLE_DEPTH
        );
        assert_eq!(validate(&wrap(&xml)), Err(Limit("table depth")));
    }

    #[test]
    fn rejects_orphaned_shifted_split_joined_and_stale_chains() {
        let start = cell(START);
        let cont = cell(CONT);
        for rows in [
            row(&cont.repeat(2)),
            row(&span(2, START)) + &row(&cont.repeat(2)),
            row(&start.repeat(2)) + &row(&span(2, CONT)),
            row(&(start.clone() + UNIT)) + &row(&(UNIT.to_owned() + &cont)),
            row(&start.repeat(2))
                + &row(&cont.repeat(2))
                + &row(&UNIT.repeat(2))
                + &row(&cont.repeat(2)),
        ] {
            assert_eq!(validate(&table(2, &rows)), Err(Error::InvalidContinuation));
        }
        let nested = table(1, &row(&cont));
        let parent = row(&start) + &row(&cont.replace("<w:p/>", &nested));
        assert_eq!(
            validate(&table(1, &parent)),
            Err(Error::InvalidContinuation)
        );
    }

    #[test]
    fn every_restart_needs_its_own_immediate_continuation() {
        let top = row(&cell(START).repeat(2));
        for next in [
            String::new(),
            row(&(cell(CONT) + UNIT)),
            top.clone(),
            row(&span(2, "")),
        ] {
            assert_eq!(
                validate(&table(2, &(top.clone() + &next))),
                Err(Error::UncontinuedRestart)
            );
        }
    }

    #[test]
    fn properties_are_unique_qualified_and_strict() {
        for props in [
            "<w:gridSpan/>",
            "<w:gridSpan w:val='0'/>",
            "<w:gridSpan w:val='-1'/>",
            "<w:gridSpan w:val='+1'/>",
            "<w:gridSpan w:val='18446744073709551616'/>",
            "<w:gridSpan val='1'/>",
            "<w:gridSpan w:val='1'/><w:gridSpan w:val='1'/>",
            "<w:vMerge/><w:vMerge/>",
            "<w:vMerge val='continue'/>",
            "<w:vMerge xmlns:f='urn:foreign' f:val='restart'/>",
            "<w:vMerge w:val='Restart'/>",
            "<w:vMerge><w:p/></w:vMerge>",
            "<w:hMerge/>",
            "<w:shd><w:vMerge/></w:shd>",
        ] {
            let rows = row(&cell(START)) + &row(&cell(props));
            assert!(
                matches!(validate(&table(1, &rows)), Err(Invalid(_))),
                "{props}"
            );
        }
    }

    #[test]
    fn fixed_grid_and_structure_are_mandatory() {
        for xml in [
            table(0, &row(UNIT)),
            table(1, ""),
            table(1, &row("<w:tc/>")),
            table(1, &row(UNIT)).replace("720", "0"),
            table(2, &row(UNIT)),
            table(1, &row(&span(2, ""))),
            table(1, &row(&UNIT.repeat(2))),
            table(
                1,
                &row(&("<w:trPr><w:gridBefore w:val='1'/></w:trPr>".to_owned() + UNIT)),
            ),
            table(1, &row("<w:tc><w:p/><w:tcPr/></w:tc>")),
            document("<w:tbl><w:tr/></w:tbl>"),
            document("<w:p><w:tbl/></w:p>"),
            document("<w:tbl xmlns:w='urn:foreign'/>"),
            document("<w:p/><w:sectPr/><w:p/>"),
            document("</w:body><w:body>"),
        ] {
            assert!(validate(&xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn row_column_and_span_limits_are_inclusive() {
        let rows = table(1, &row(UNIT).repeat(MAX_ROWS));
        assert_eq!(validate(&rows).unwrap().rows, MAX_ROWS);
        assert_eq!(validate(&wrap(&rows)), Err(Limit("rows")));
        let wide = row(&span(MAX_GRID_SPAN, ""));
        assert_eq!(
            validate(&table(MAX_COLUMNS, &wide)).unwrap().max_columns,
            MAX_COLUMNS
        );
        assert_eq!(
            validate(&table(MAX_COLUMNS + 1, &wide)),
            Err(Limit("columns"))
        );
        assert_eq!(
            validate(&table(MAX_COLUMNS, &row(&span(MAX_GRID_SPAN + 1, "")))),
            Err(Limit("gridSpan"))
        );
    }

    #[test]
    fn physical_cells_share_one_budget_across_tables() {
        let rows = row(&UNIT.repeat(MAX_COLUMNS)).repeat(MAX_CELLS / MAX_COLUMNS);
        let full = table(MAX_COLUMNS, &rows);
        assert_eq!(validate(&full).unwrap().cells, MAX_CELLS);
        assert_eq!(
            validate(&document(&(full + &wrap("")))),
            Err(Limit("cells"))
        );
    }

    #[test]
    fn merged_slots_are_charged_even_inside_nested_tables() {
        let rows = row(&span(MAX_COLUMNS, START))
            + &row(&span(MAX_COLUMNS, CONT)).repeat(MAX_GRID_SLOTS / MAX_COLUMNS - 1);
        let full = table(MAX_COLUMNS, &rows);
        assert_eq!(validate(&full).unwrap().grid_slots, MAX_GRID_SLOTS);
        assert_eq!(validate(&wrap(&full)), Err(Limit("grid slots")));
    }

    #[test]
    fn xml_openers_cannot_overlap_their_terminators() {
        for section in [
            "<!--></w:p>-->",
            "<!---></w:p>-->",
            "<![CDATA[</w:p>]]>",
            "<?target </w:p>?>",
        ] {
            let xml = document(&format!("<w:p>{section}</w:p>"));
            assert_eq!(validate(&xml), Ok(Report::default()), "{section}");
        }
        for unterminated in ["<!-->", "<!--->", "<![CDATA[>", "<?>"] {
            assert_eq!(validate(&document(unterminated)), Err(Invalid("XML")));
        }
    }

    #[test]
    fn xml_depth_counts_real_elements_including_empty_leaves() {
        let body = format!(
            "<w:p>{}<w:t/>{}</w:p>",
            "<w:r>".repeat(60),
            "</w:r>".repeat(60)
        );
        assert_eq!(validate(&document(&body)), Ok(Report::default()));
        let deeper = body.replace("<w:t/>", "<w:r><w:t/></w:r>");
        assert_eq!(validate(&document(&deeper)), Err(Limit("XML depth")));
    }

    #[test]
    fn bounds_xml_before_parsing_and_redacts_all_diagnostics() {
        assert_eq!(
            validate(&" ".repeat(crate::flow::MAX_XML + 1)),
            Err(Limit("XML bytes"))
        );
        assert_eq!(
            validate(&"<".repeat(MAX_NODES as usize + 1)),
            Err(Limit("XML tokens"))
        );
        assert_eq!(validate(&"=".repeat(131_073)), Err(Limit("XML tokens")));
        let deep = "<w:p><!-- </w:p> --><![CDATA[</w:p>]]>".repeat(10_000);
        assert_eq!(validate(&document(&deep)), Err(Limit("XML depth")));
        assert!(validate("<!DOCTYPE doc><doc/>").is_err());
        for xml in [
            document("<w:privateText></w:p>"),
            table(1, &row(&cell("<w:vMerge w:val='privateText'/>"))),
        ] {
            let error = validate(&xml).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("privateText"));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_00B0_0039),
            ..ProptestConfig::default()
        })]

        #[test]
        fn nested_row_spans_must_exactly_fill_the_grid(
            spans in prop::collection::vec(1..=MAX_COLUMNS / 8, 1..8),
        ) {
            let cells: String = spans.iter().map(|&n| span(n, "")).collect();
            let width = spans.iter().sum::<usize>();
            let nested = |columns| validate(&wrap(&table(columns, &row(&cells))));
            prop_assert_eq!(nested(width).map(|r| r.grid_slots), Ok(width + 1));
            prop_assert!(nested(width - 1).is_err());
            prop_assert!(nested(width + 1).is_err());
        }
    }
}
