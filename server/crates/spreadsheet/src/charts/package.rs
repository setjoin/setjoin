//! The drawing belongs to a worksheet. Each graphic frame owns one chart.
mod decode;
mod encode;
use super::*;
use crate::model::WorkbookMeta;
use crate::xlsx::{resolve_target, CONTENT_TYPES_PART};
use crate::xml::{escape_attr, escape_text, leaf_text, parse_xml, rel_id, OFFICE_REL_NS, REL_NS};
use roxmltree::Node;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const DRAWING_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing";
const CHART_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart";
const C: &str = "http://schemas.openxmlformats.org/drawingml/2006/chart";
const XDR: &str = "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing";
const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const DRAWING_TYPE: &str = "application/vnd.openxmlformats-officedocument.drawing+xml";
const CHART_TYPE: &str = "application/vnd.openxmlformats-officedocument.drawingml.chart+xml";

fn canonical(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(".xml"))
        .is_some_and(|s| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
}
pub(crate) fn drawing_path(path: &str) -> bool {
    canonical(path, "xl/drawings/drawing")
}

fn on_sheet(book: &Workbook, sheet: usize) -> impl Iterator<Item = (usize, &Chart)> {
    book.charts()
        .iter()
        .enumerate()
        .filter(move |(_, c)| sheet_names_equal(&c.definition.sheet, book.sheets[sheet].name()))
}

pub(crate) fn sheet_link(book: &Workbook, sheet: usize) -> Result<String> {
    if on_sheet(book, sheet).next().is_none() {
        return Ok(String::new());
    }
    if book
        .tables()
        .iter()
        .any(|t| t.sheet_index == sheet && t.rel_id == "rDrawing")
    {
        return Err(invalid("worksheet relationship collision"));
    }
    Ok(format!(
        r#"<Relationship Id="rDrawing" Type="{DRAWING_REL}" Target="../drawings/drawing{}.xml"/>"#,
        sheet + 1
    ))
}

pub(crate) fn content_types(book: &Workbook) -> String {
    let mut out = String::new();
    for i in 0..book.sheet_count() {
        if on_sheet(book, i).next().is_some() {
            out.push_str(&format!(
                r#"<Override PartName="/xl/drawings/drawing{}.xml" ContentType="{DRAWING_TYPE}"/>"#,
                i + 1
            ));
        }
    }
    for n in 1..=book.charts().len() {
        out.push_str(&format!(
            r#"<Override PartName="/xl/charts/chart{n}.xml" ContentType="{CHART_TYPE}"/>"#
        ));
    }
    out
}

pub(crate) fn write(book: &Workbook, entries: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    let mut total = 0;
    let mut add = |path: String, xml: String| -> Result<()> {
        bound(xml.len(), MAX_XML_BYTES, "XML part")?;
        total += xml.len();
        bound(total, MAX_BOOK_XML, "package XML")?;
        entries.push((path, xml.into_bytes()));
        Ok(())
    };
    for sheet in 0..book.sheet_count() {
        let mut frames = String::new();
        let mut links = String::new();
        for (i, c) in on_sheet(book, sheet) {
            let n = i + 1;
            let data = c
                .current()
                .filter(|s| s.version == book.meta.chart_version)
                .ok_or_else(|| Error::Conflict("recalculate charts before saving".into()))?;
            let rid = format!("rId{n}");
            frames.push_str(&encode::frame(c.definition(), n, &rid));
            links.push_str(&format!(
                r#"<Relationship Id="{rid}" Type="{CHART_REL}" Target="../charts/chart{n}.xml"/>"#
            ));
            add(
                format!("xl/charts/chart{n}.xml"),
                encode::chart(&book.meta, c.definition(), &data.series)?,
            )?;
        }
        if !frames.is_empty() {
            let file = format!("drawing{}.xml", sheet + 1);
            add(format!("xl/drawings/{file}"), encode::drawing(&frames))?;
            add(
                format!("xl/drawings/_rels/{file}.rels"),
                format!(r#"<Relationships xmlns="{REL_NS}">{links}</Relationships>"#),
            )?;
        }
    }
    Ok(())
}

fn attr<'a>(node: Node<'a, '_>, key: &str) -> Result<&'a str> {
    node.attribute(key)
        .ok_or_else(|| invalid("missing attribute"))
}

fn elements<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(Node::is_element)
}

type Entries = BTreeMap<String, Vec<u8>>;
type Drawings = BTreeMap<String, Vec<(String, String)>>;

pub(crate) fn read(
    entries: &Entries,
    expected: &mut BTreeSet<String>,
    drawings: &Drawings,
    meta: &WorkbookMeta,
) -> Result<Vec<ChartDefinition>> {
    if drawings.is_empty() {
        return Ok(vec![]);
    }
    let content = entries
        .get(CONTENT_TYPES_PART)
        .ok_or_else(|| invalid("missing content types"))?;
    let doc = parse_xml(
        std::str::from_utf8(content).map_err(|_| invalid("UTF-8"))?,
        CONTENT_TYPES_PART,
    )?;
    let mut types = BTreeMap::new();
    for node in elements(doc.root_element()).filter(|n| n.tag_name().name() == "Override") {
        let name = attr(node, "PartName")?;
        // Linked VML note drawings have their own strict content-type check.
        if name.starts_with("/xl/drawings/vmlDrawing") && expected.contains(&name[1..]) {
            continue;
        }
        if (name.starts_with("/xl/drawings/") || name.starts_with("/xl/charts/"))
            && types.insert(name, attr(node, "ContentType")?).is_some()
        {
            return Err(invalid("duplicate content type"));
        }
    }
    let mut load = |path: &str, mime: Option<&str>| {
        if !expected.insert(path.to_owned()) {
            return Err(invalid("shared drawing or chart"));
        }
        if let Some(mime) = mime {
            if types.remove(format!("/{path}").as_str()) != Some(mime) {
                return Err(invalid("wrong content type"));
            }
        }
        let bytes = entries.get(path).ok_or_else(|| invalid("missing part"))?;
        // The ZIP reader caps both per-part and cumulative chart bytes.
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("UTF-8"))?;
        bound(text.matches('<').count(), 450_000, "XML markup")?;
        parse_xml(text, path)
    };
    let mut defs = BTreeMap::new();
    for (sheet, refs) in drawings {
        let [(rid, path)] = refs.as_slice() else {
            return Err(invalid("multiple drawings"));
        };
        if rid.is_empty() {
            return Err(invalid("empty drawing ID"));
        }
        let drawing = load(path, Some(DRAWING_TYPE))?;
        let file = path.trim_start_matches("xl/drawings/");
        let rels = load(&format!("xl/drawings/_rels/{file}.rels"), None)?;
        let root = rels.root_element();
        if !root.has_tag_name((REL_NS, "Relationships")) {
            return Err(invalid("drawing relationships"));
        }
        let mut links = BTreeMap::new();
        for node in elements(root) {
            bound(links.len() + 1, MAX_CHARTS, "relationships")?;
            let id = attr(node, "Id")?;
            let target = resolve_target("xl/drawings", attr(node, "Target")?)?;
            if !node.has_tag_name((REL_NS, "Relationship"))
                || attr(node, "Type")? != CHART_REL
                || node.attribute("TargetMode").unwrap_or("Internal") != "Internal"
                || !canonical(&target, "xl/charts/chart")
                || id.is_empty()
                || id.len() > 128
                || links.insert(id, target).is_some()
            {
                return Err(Error::Unsupported(
                    "external or invalid chart relationship".into(),
                ));
            }
        }
        let mut frames = String::new();
        let mut ids = BTreeSet::new();
        for node in elements(drawing.root_element()) {
            bound(defs.len() + 1, MAX_CHARTS, "count")?;
            let (id, rid, mut def) = decode::frame(node, sheet)?;
            if !ids.insert(id) {
                return Err(invalid("duplicate drawing ID"));
            }
            let part = links
                .remove(rid)
                .ok_or_else(|| invalid("missing chart relationship"))?;
            let doc = load(&part, Some(CHART_TYPE))?;
            decode::chart(doc.root_element(), meta, &mut def)?;
            frames.push_str(&encode::frame(&def, id, rid));
            // The writer assigns chart numbers in workbook insertion order.
            // Drawing traversal order is per-sheet and can change on a move.
            let index = part
                .strip_prefix("xl/charts/chart")
                .and_then(|s| s.strip_suffix(".xml"))
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| invalid("chart number"))?;
            if defs.insert(index, def).is_some() {
                return Err(invalid("duplicate chart number"));
            }
        }
        if !links.is_empty() || frames.is_empty() {
            return Err(invalid("unused drawing relationship"));
        }
        decode::check(drawing.root_element(), &encode::drawing(&frames))?;
    }
    if !types.is_empty() {
        return Err(invalid("unreferenced chart override"));
    }
    Ok(defs.into_values().collect())
}
