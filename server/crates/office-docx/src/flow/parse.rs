use roxmltree::Node;

use super::*;
use crate::package::{DOCUMENT_PART, WML_NS as W};
use crate::pagination::LayoutRun;
use crate::wordml::parse_run_style;

#[derive(Default)]
struct Budget {
    rows: usize,
    cells: usize,
    text: usize,
    ids: BTreeSet<u32>,
}

pub(super) fn one<'a, 'i>(
    node: Node<'a, 'i>,
    ns: &str,
    name: &str,
) -> Result<Option<Node<'a, 'i>>> {
    let mut found = node.children().filter(|n| n.has_tag_name((ns, name)));
    let first = found.next();
    if found.next().is_some() {
        return Err(Invalid("duplicate property"));
    }
    Ok(first)
}

pub(super) fn required<'a, 'i>(node: Node<'a, 'i>, ns: &str, name: &str) -> Result<Node<'a, 'i>> {
    one(node, ns, name)?.ok_or(Invalid("missing element"))
}

fn number<T: std::str::FromStr>(node: Node<'_, '_>, attr: &str) -> Result<T> {
    node.attribute((W, attr))
        .and_then(|s| s.parse().ok())
        .ok_or(Invalid("invalid numeric property"))
}

fn flag(node: Node<'_, '_>) -> Result<bool> {
    match node.attribute((W, "val")) {
        None | Some("true" | "1" | "on") => Ok(true),
        Some("false" | "0" | "off") => Ok(false),
        _ => Err(Invalid("invalid switch")),
    }
}

fn children<'a, 'i>(
    node: Node<'a, 'i>,
    allowed: &[&str],
) -> Result<impl Iterator<Item = Node<'a, 'i>>> {
    for n in node.children() {
        if (n.is_element()
            && (n.tag_name().namespace() != Some(W) || !allowed.contains(&n.tag_name().name())))
            || (n.is_text() && n.text().is_some_and(|s| !s.trim().is_empty()))
        {
            return Err(Invalid("unsupported child"));
        }
    }
    Ok(node.children().filter(Node::is_element))
}

pub(super) fn body(xml: &str, media: Option<&BTreeSet<String>>) -> Result<Body> {
    if xml.len() > MAX_XML {
        return Err(Limit("XML bytes"));
    }
    let doc = package::parse_xml(DOCUMENT_PART, xml).map_err(FlowError::Open)?;
    let root = doc.root_element();
    if !root.has_tag_name((W, "document")) || root.lookup_namespace_uri(Some("w")) != Some(W) {
        return Err(Invalid("expected w:document"));
    }
    let mut drawings = 0;
    for (index, node) in root.descendants().enumerate() {
        if index >= 262_144 || node.ancestors().nth(64).is_some() {
            return Err(Limit("XML tree"));
        }
        if node.has_tag_name((W, "drawing")) {
            drawings += 1;
            if drawings > MAX_IMAGES {
                return Err(Limit("images"));
            }
        }
        if node.is_element()
            && (node.lookup_namespace_uri(Some("w")) != Some(W)
                || (node.tag_name().namespace() == Some(W)
                    && matches!(
                        node.tag_name().name(),
                        "ins"
                            | "del"
                            | "moveFrom"
                            | "moveTo"
                            | "cellIns"
                            | "cellDel"
                            | "cellMerge"
                            | "headerReference"
                            | "footerReference"
                            | "tblPrChange"
                            | "tblGridChange"
                            | "trPrChange"
                            | "tcPrChange"
                            | "rPrChange"
                            | "pPrChange"
                            | "sectPrChange"
                    )))
        {
            return Err(Invalid("unsupported revision, section or namespace"));
        }
    }
    let body = required(root, W, "body")?;
    if root.children().filter(Node::is_element).count() != 1 {
        return Err(Invalid("document children"));
    }
    let mut budget = Budget::default();
    let mut blocks = Vec::new();
    let mut end = None;
    for n in children(body, &["p", "tbl", "sectPr"])? {
        if end.is_some() {
            return Err(Invalid("nonfinal section"));
        }
        if n.has_tag_name((W, "sectPr")) {
            end = Some(n.range().start);
            continue;
        }
        if blocks.len() >= MAX_BLOCKS {
            return Err(Limit("blocks"));
        }
        if n.has_tag_name((W, "tbl")) {
            blocks.push(Block::Table(table(n, &mut budget)?));
        } else {
            let p = paragraph(n, &mut budget, true)?;
            if let Some(ids) = media {
                if p.images.iter().any(|i| !ids.contains(&i.relationship)) {
                    return Err(Invalid("unbound picture"));
                }
            }
            blocks.push(Block::Paragraph(p));
        }
    }
    if budget.ids.len() != drawings {
        return Err(Invalid("drawing outside body run"));
    }
    let end = end
        .or_else(|| {
            xml[body.range()]
                .rfind("</")
                .map(|offset| body.range().start + offset)
        })
        .ok_or(Invalid("self-closing body"))?;
    Ok(Body { blocks, end })
}

fn paragraph(n: Node<'_, '_>, budget: &mut Budget, drawings: bool) -> Result<Paragraph> {
    let mut text = LayoutParagraph::default();
    let mut images = Vec::new();
    let mut text_nodes = Vec::new();
    let mut offset = 0;
    if let Some(props) = one(n, W, "pPr")? {
        if one(props, W, "sectPr")?.is_some() {
            return Err(Invalid("multiple sections"));
        }
        crate::pagination::document::apply_properties(&mut text, props);
    }
    for run in children(n, &["pPr", "r"])?.filter(|r| r.has_tag_name((W, "r"))) {
        let style = one(run, W, "rPr")?.map(parse_run_style).unwrap_or_default();
        for name in [
            &style.fonts.ascii,
            &style.fonts.h_ansi,
            &style.fonts.east_asia,
        ]
        .into_iter()
        .flatten()
        {
            if name.len() > 256 {
                return Err(Limit("font name"));
            }
        }
        let mut content = String::new();
        for item in children(run, &["rPr", "t", "br", "cr", "tab", "drawing"])? {
            match item.tag_name().name() {
                "rPr" => continue,
                "t" => {
                    if drawings {
                        text_nodes.push(item.range());
                    }
                    for child in item.children() {
                        if !child.is_text() {
                            return Err(Invalid("text child"));
                        }
                        let s = child.text().unwrap_or_default();
                        offset += s.len();
                        content.push_str(s);
                    }
                    continue;
                }
                "drawing" if drawings => {
                    let image = image::parse(item, offset)?;
                    if !budget.ids.insert(image.id) {
                        return Err(Invalid("duplicate docPr id"));
                    }
                    images.push(image);
                    continue;
                }
                "tab" => content.push('\t'),
                "br" | "cr"
                    if item
                        .attribute((W, "type"))
                        .is_none_or(|t| t == "textWrapping") =>
                {
                    content.push('\n')
                }
                _ => return Err(Invalid("unsupported break or cell drawing")),
            }
            offset += 1;
        }
        text.runs.push(LayoutRun {
            text: content,
            style,
        });
    }
    budget.text += offset;
    if budget.text > MAX_TEXT {
        return Err(Limit("text bytes"));
    }
    Ok(Paragraph {
        text,
        images,
        text_nodes,
        range: n.range(),
    })
}

const MAX_COLUMN_WIDTH: u32 = 1_000_000;

fn fixed_properties<'a, 'i>(table: Node<'a, 'i>) -> Result<Option<Node<'a, 'i>>> {
    let Some(props) = one(table, W, "tblPr")? else {
        return Ok(None);
    };
    match one(props, W, "tblLayout")?.and_then(|layout| layout.attribute((W, "type"))) {
        None | Some("autofit") => Ok(None),
        Some("fixed") => Ok(Some(props)),
        _ => Err(Invalid("table layout")),
    }
}

fn twips(props: Node<'_, '_>, name: &str) -> Result<Option<u32>> {
    let Some(width) = one(props, W, name)? else {
        return Ok(None);
    };
    match width.attribute((W, "type")) {
        Some("auto" | "nil" | "pct") => Ok(None),
        None | Some("dxa") => {
            let value = number::<u32>(width, "w")?;
            if value == 0 || value > MAX_COLUMN_WIDTH * MAX_COLUMNS as u32 {
                return Err(Invalid("fixed width"));
            }
            Ok(Some(value))
        }
        _ => Err(Invalid("width type")),
    }
}

struct Grid {
    widths: Vec<u32>,
    fixed: bool,
    specified: [bool; MAX_COLUMNS],
}

impl Grid {
    // Respect explicit cell widths where possible, sharing the remaining
    // table width among the other columns in their original proportions.
    fn resize(&mut self, span: Range<usize>, width: u32) -> Result<()> {
        let columns = &mut self.widths[span.clone()];
        let specified = &self.specified[span];
        let total: u32 = columns.iter().sum();
        let reserved: u32 = columns
            .iter()
            .zip(specified)
            .filter_map(|(&w, &set)| set.then_some(w))
            .sum();
        let keep = reserved < total && reserved < width;
        let (target, weight) = if keep {
            (width - reserved, total - reserved)
        } else {
            (width, total)
        };
        // Round cumulative edges rather than individual widths.
        let mut used = 0;
        let mut left = 0;
        for (column, &set) in columns.iter_mut().zip(specified) {
            if keep && set {
                continue;
            }
            used += u64::from(*column);
            let right = (used * u64::from(target) / u64::from(weight)) as u32;
            *column = right - left;
            if !(1..=MAX_COLUMN_WIDTH).contains(column) {
                return Err(Invalid("column width"));
            }
            left = right;
        }
        Ok(())
    }
}

impl Table {
    // Only a fixed grid's source range ends at the first row. Auto-fit
    // tables retain the full element range, including the closing tag.
    pub(super) fn fixed_layout(&self) -> bool {
        self.rows
            .first()
            .is_some_and(|row| self.range.end == row.range.start)
    }
}

fn table(n: Node<'_, '_>, budget: &mut Budget) -> Result<Table> {
    let fixed = fixed_properties(n)?;
    let columns = required(n, W, "tblGrid")?;
    let mut grid = Grid {
        widths: Vec::new(),
        fixed: fixed.is_some(),
        specified: [false; MAX_COLUMNS],
    };
    for col in children(columns, &["gridCol"])? {
        if grid.widths.len() >= MAX_COLUMNS {
            return Err(Limit("columns"));
        }
        let width = number::<u32>(col, "w")?;
        if width == 0 || width > MAX_COLUMN_WIDTH {
            return Err(Invalid("column width"));
        }
        grid.widths.push(width);
    }
    let mut rows = Vec::new();
    for tr in children(n, &["tblPr", "tblGrid", "tr"])?.filter(|r| r.has_tag_name((W, "tr"))) {
        budget.rows += 1;
        if budget.rows > MAX_ROWS {
            return Err(Limit("rows"));
        }
        rows.push(row(tr, &mut grid, rows.last(), budget)?);
    }
    if rows.is_empty() || grid.widths.is_empty() {
        return Err(Invalid("empty table"));
    }
    let mut range = n.range();
    if let Some(props) = fixed {
        if let Some(width) = twips(props, "tblW")? {
            grid.resize(0..grid.widths.len(), width)?;
        }
        // The table insertion anchor is always the opening tag. For a fixed
        // grid retain just the prefix before the rows as its source range.
        // Row and cell edits use their own complete element ranges.
        range.end = rows[0].range.start;
    }
    Ok(Table {
        grid: grid.widths,
        rows,
        range,
    })
}

fn row(
    tr: Node<'_, '_>,
    grid: &mut Grid,
    previous: Option<&Row>,
    budget: &mut Budget,
) -> Result<Row> {
    let mut row = Row {
        header: false,
        cant_split: false,
        min_height: 0,
        cells: Vec::new(),
        range: tr.range(),
    };
    if let Some(props) = one(tr, W, "trPr")? {
        if let Some(h) = one(props, W, "trHeight")? {
            row.min_height = number(h, "val")?;
            if !(0..=10_000_000).contains(&row.min_height) {
                return Err(Limit("row height"));
            }
        }
        row.header = one(props, W, "tblHeader")?
            .map(flag)
            .transpose()?
            .unwrap_or(false);
        row.cant_split = one(props, W, "cantSplit")?
            .map(flag)
            .transpose()?
            .unwrap_or(false);
    }
    let mut column = 0;
    for tc in children(tr, &["trPr", "tc"])?.filter(|c| c.has_tag_name((W, "tc"))) {
        budget.cells += 1;
        if budget.cells > MAX_CELLS {
            return Err(Limit("cells"));
        }
        let mut span = 1;
        let mut preferred = None;
        let mut merge = None;
        let mut merge_tag = None;
        let mut simple = tc.attributes().len() == 0;
        if let Some(props) = one(tc, W, "tcPr")? {
            if grid.fixed {
                preferred = twips(props, "tcW")?;
            }
            simple &= props
                .children()
                .filter(Node::is_element)
                .all(|c| c.has_tag_name((W, "gridSpan")) || c.has_tag_name((W, "vMerge")));
            if let Some(s) = one(props, W, "gridSpan")? {
                span = number::<usize>(s, "val")?;
            }
            if let Some(v) = one(props, W, "vMerge")? {
                merge_tag = Some(v.range());
                merge = Some(match v.attribute((W, "val")) {
                    Some("restart") => VerticalMerge::Restart,
                    None | Some("continue") => VerticalMerge::Continue,
                    _ => return Err(Invalid("invalid vMerge")),
                });
            }
        }
        if span == 0 || span > grid.widths.len() - column {
            return Err(Invalid("gridSpan outside grid"));
        }
        // Use the first explicit width for each footprint across the table.
        // A continuation must keep its restart's grid, including queued lines.
        if let Some(width) = preferred.filter(|_| merge != Some(VerticalMerge::Continue)) {
            let footprint = column..column + span;
            if !grid.specified[footprint.clone()].contains(&true) {
                grid.resize(footprint.clone(), width)?;
                grid.specified[footprint].fill(true);
            }
        }
        if merge == Some(VerticalMerge::Continue)
            && !previous.is_some_and(|p| {
                p.cells
                    .iter()
                    .any(|c| c.column == column && c.span == span && c.merge.is_some())
            })
        {
            return Err(Invalid("orphan or misaligned vMerge"));
        }
        let mut paragraphs = Vec::new();
        let mut contents = None;
        for p in children(tc, &["tcPr", "p"])?.filter(|p| p.has_tag_name((W, "p"))) {
            let range = contents.get_or_insert(p.range());
            range.end = p.range().end;
            paragraphs.push(paragraph(p, budget, false)?.text);
        }
        row.cells.push(Cell {
            column,
            span,
            merge,
            paragraphs,
            range: tc.range(),
            contents: contents.ok_or(Invalid("cell without paragraph"))?,
            merge_tag,
            simple,
        });
        column += span;
    }
    if column != grid.widths.len() {
        return Err(Invalid("incomplete grid"));
    }
    Ok(row)
}
