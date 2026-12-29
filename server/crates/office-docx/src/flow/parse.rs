use roxmltree::Node;

use super::*;
use crate::package::{DOCUMENT_PART, WML_NS as W};
use crate::pagination::LayoutRun;
use crate::style_cascade::Kind;
use crate::wordml::{paragraph_style_id, parse_run_properties};

#[derive(Default)]
struct Budget<'a> {
    rows: usize,
    cells: usize,
    text: usize,
    ids: BTreeSet<u32>,
    visibility: Option<&'a Visibility>,
}

impl Budget<'_> {
    fn charge_text(&mut self, bytes: usize) -> Result<()> {
        self.text = self
            .text
            .checked_add(bytes)
            .filter(|&total| total <= MAX_TEXT)
            .ok_or(Limit("text bytes"))?;
        Ok(())
    }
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
    if node.children().any(|n| n.is_element() || n.is_text())
        || node
            .attributes()
            .any(|a| a.name() == "val" && a.namespace() != Some(W))
    {
        return Err(Invalid("invalid switch"));
    }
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

pub(super) fn body(xml: &str, package: Option<&Package>) -> Result<Body> {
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
    let standalone = Visibility::default();
    let mut budget = Budget {
        visibility: package.map_or(Some(&standalone), |p| p.visibility.as_ref()),
        ..Budget::default()
    };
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
            let p = paragraph(n, &mut budget, true, false)?;
            if let Some(package) = package {
                if p.images
                    .iter()
                    .any(|i| !package.images.contains(&i.relationship))
                {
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

fn paragraph(
    n: Node<'_, '_>,
    budget: &mut Budget<'_>,
    drawings: bool,
    table_toggle: bool,
) -> Result<Paragraph> {
    let mut text = LayoutParagraph::default();
    let mut images = Vec::new();
    let mut text_nodes = Vec::new();
    let mut offset = 0;
    let mut paragraph_style = None;
    if let Some(props) = one(n, W, "pPr")? {
        if one(props, W, "sectPr")?.is_some() {
            return Err(Invalid("multiple sections"));
        }
        crate::pagination::document::apply_properties(&mut text, props);
        paragraph_style = paragraph_style_id(props).map_err(Invalid)?;
    }
    for run in children(n, &["pPr", "r"])?.filter(|r| r.has_tag_name((W, "r"))) {
        let (style, direct) = one(run, W, "rPr")?
            .map(parse_run_properties)
            .transpose()
            .map_err(Invalid)?
            .unwrap_or_default();
        let hidden = budget
            .visibility
            .ok_or(Invalid("invalid visibility styles"))?
            .hidden(
                paragraph_style,
                style.run_style.as_deref(),
                direct,
                table_toggle,
            )
            .map_err(Invalid)?;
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
                    if item.attributes().any(|a| {
                        a.namespace() != Some("http://www.w3.org/XML/1998/namespace")
                            || a.name() != "space"
                            || !matches!(a.value(), "default" | "preserve")
                    }) {
                        return Err(Invalid("text attributes"));
                    }
                    if drawings {
                        // set_text uses physical XML order, including hidden nodes.
                        text_nodes.push(item.range());
                    }
                    for child in item.children() {
                        if !child.is_text() {
                            return Err(Invalid("text child"));
                        }
                        let s = child.text().unwrap_or_default();
                        budget.charge_text(s.len())?;
                        if !hidden {
                            offset += s.len();
                            content.push_str(s);
                        }
                    }
                    continue;
                }
                "drawing" if drawings => {
                    if hidden {
                        return Err(Invalid("hidden drawing"));
                    }
                    let image = image::parse(item, offset)?;
                    if !budget.ids.insert(image.id) {
                        return Err(Invalid("duplicate docPr id"));
                    }
                    images.push(image);
                    continue;
                }
                "tab" | "br" | "cr" => {
                    crate::wordml::validate_break(item, false).map_err(Invalid)?;
                    budget.charge_text(1)?;
                    if !hidden {
                        content.push(if item.has_tag_name((W, "tab")) {
                            '\t'
                        } else {
                            '\n'
                        });
                        offset += 1;
                    }
                }
                _ => return Err(Invalid("unsupported break or cell drawing")),
            }
        }
        if !hidden {
            text.runs.push(LayoutRun {
                text: content,
                style,
            });
        }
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

fn table(n: Node<'_, '_>, budget: &mut Budget<'_>) -> Result<Table> {
    let props = one(n, W, "tblPr")?;
    let columns = required(n, W, "tblGrid")?;
    if props.is_some_and(|p| p.prev_sibling_element().is_some())
        || columns.prev_sibling_element() != props
    {
        return Err(Invalid("misplaced table properties or grid"));
    }
    if props.is_some_and(|p| {
        p.descendants()
            .any(|n| n.has_tag_name((W, "tblStyle")) && n.parent() != Some(p))
    }) {
        return Err(Invalid("unsupported nested visibility"));
    }
    let table_style = props
        .map(|props| one(props, W, "tblStyle"))
        .transpose()?
        .flatten()
        .map(|style| {
            style
                .attribute((W, "val"))
                .filter(|id| !id.trim().is_empty())
                .ok_or(Invalid("table style"))
        })
        .transpose()?;
    let table_toggle = budget
        .visibility
        .ok_or(Invalid("invalid visibility styles"))?
        .toggle(Kind::Table, table_style)
        .map_err(Invalid)?;
    let fixed = fixed_properties(n)?;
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
        rows.push(row(tr, &mut grid, rows.last(), budget, table_toggle)?);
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

// Moving a raw paragraph out of a row or cell can silently rebind a
// property prefix, including the one on vanish. Refuse those transfers.
pub(crate) fn local_bindings(node: Node<'_, '_>) -> bool {
    if node.has_attribute(("http://www.w3.org/XML/1998/namespace", "space")) {
        return true;
    }
    node.document()
        .input_text()
        .get(node.range())
        .and_then(crate::model::tag_header)
        .is_none_or(|header| header.contains("xmlns"))
}

fn row(
    tr: Node<'_, '_>,
    grid: &mut Grid,
    previous: Option<&Row>,
    budget: &mut Budget<'_>,
    table_toggle: bool,
) -> Result<Row> {
    let mut row = Row {
        header: false,
        cant_split: false,
        min_height: 0,
        cells: Vec::new(),
        range: tr.range(),
    };
    if let Some(props) = one(tr, W, "trPr")? {
        if props.prev_sibling_element().is_some() {
            return Err(Invalid("misplaced row properties"));
        }
        for name in ["gridBefore", "gridAfter"] {
            if let Some(skip) = one(props, W, name)? {
                if number::<u32>(skip, "val")? != 0 {
                    return Err(Invalid("skipped grid columns"));
                }
            }
        }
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
    let row_bindings = local_bindings(tr);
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
        let cell_bindings = local_bindings(tc);
        let mut simple = tc.attributes().len() == 0 && !cell_bindings;
        if let Some(props) = one(tc, W, "tcPr")? {
            if props.prev_sibling_element().is_some() {
                return Err(Invalid("misplaced cell properties"));
            }
            if one(props, W, "hMerge")?.is_some() {
                return Err(Invalid("legacy horizontal merge"));
            }
            if grid.fixed {
                preferred = twips(props, "tcW")?;
            }
            simple &= props.attributes().len() == 0;
            simple &= props
                .children()
                .filter(Node::is_element)
                .all(|c| c.has_tag_name((W, "gridSpan")) || c.has_tag_name((W, "vMerge")));
            if let Some(s) = one(props, W, "gridSpan")? {
                span = number::<usize>(s, "val")?;
                simple &= s.attributes().len() == 1 && !s.has_children();
            }
            if let Some(v) = one(props, W, "vMerge")? {
                if v.has_children()
                    || v.attributes()
                        .any(|a| a.namespace() != Some(W) || a.name() != "val")
                {
                    return Err(Invalid("invalid vMerge"));
                }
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
        let mut placeholder = true;
        for p in children(tc, &["tcPr", "p"])?.filter(|p| p.has_tag_name((W, "p"))) {
            placeholder &= paragraphs.is_empty() && p.attributes().len() == 0 && !p.has_children();
            let range = contents.get_or_insert(p.range());
            range.end = p.range().end;
            paragraphs.push(paragraph(p, budget, false, table_toggle)?.text);
        }
        row.cells.push(Cell {
            column,
            span,
            merge,
            paragraphs,
            range: tc.range(),
            contents: contents.ok_or(Invalid("cell without paragraph"))?,
            placeholder,
            scoped: row_bindings || cell_bindings,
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
