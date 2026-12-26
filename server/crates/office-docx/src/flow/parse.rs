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

fn table(n: Node<'_, '_>, budget: &mut Budget) -> Result<Table> {
    let columns = required(n, W, "tblGrid")?;
    let mut grid = Vec::new();
    for col in children(columns, &["gridCol"])? {
        if grid.len() >= MAX_COLUMNS {
            return Err(Limit("columns"));
        }
        let width = number::<u32>(col, "w")?;
        if width == 0 || width > 1_000_000 {
            return Err(Invalid("column width"));
        }
        grid.push(width);
    }
    let mut rows = Vec::new();
    for tr in children(n, &["tblPr", "tblGrid", "tr"])?.filter(|r| r.has_tag_name((W, "tr"))) {
        budget.rows += 1;
        if budget.rows > MAX_ROWS {
            return Err(Limit("rows"));
        }
        rows.push(row(tr, grid.len(), rows.last(), budget)?);
    }
    if rows.is_empty() || grid.is_empty() {
        return Err(Invalid("empty table"));
    }
    Ok(Table {
        grid,
        rows,
        range: n.range(),
    })
}

fn row(tr: Node<'_, '_>, width: usize, previous: Option<&Row>, budget: &mut Budget) -> Result<Row> {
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
        let mut merge = None;
        let mut merge_tag = None;
        let mut simple = tc.attributes().len() == 0;
        if let Some(props) = one(tc, W, "tcPr")? {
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
        if span == 0 || span > width - column {
            return Err(Invalid("gridSpan outside grid"));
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
    if column != width {
        return Err(Invalid("incomplete grid"));
    }
    Ok(row)
}
