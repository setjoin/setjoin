//! OPC graph. Each report owns exactly one internal cache and records part.
mod decode;
mod encode;
use super::*;
use crate::xlsx::{resolve_target, CONTENT_TYPES_PART, WORKBOOK_PART};
use crate::xml::{
    escape_attr, parse_xml, set_attr, start_tag_slice, MAIN_NS, OFFICE_REL_NS, REL_NS,
};
use roxmltree::Node;

pub(crate) const TABLE_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/pivotTable";
pub(crate) const CACHE_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/pivotCacheDefinition";
const RECORD_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/pivotCacheRecords";
const STATE: &str = "urn:setjoin:spreadsheet:pivot:1";
const TABLE: &str = "pivotTable";
const CACHE: &str = "pivotCacheDefinition";
const RECORDS: &str = "pivotCacheRecords";

#[derive(Clone, Debug, Default)]
pub(super) struct Preserved {
    table: Parts,
    cache: Parts,
    records: Parts,
}

#[derive(Clone, Debug, Default)]
struct Parts {
    start: String,
    extra: String,
    extensions: String,
    extension_start: String,
}

impl Preserved {
    pub(super) fn bytes(&self) -> usize {
        [&self.table, &self.cache, &self.records]
            .iter()
            .map(|part| {
                part.start.len()
                    + part.extra.len()
                    + part.extensions.len()
                    + part.extension_start.len()
            })
            .sum()
    }
}

impl Parts {
    fn open(&self, tag: &str, attrs: &[(&str, String)]) -> String {
        let mut start = if self.start.is_empty() {
            format!(r#"<{tag} xmlns="{MAIN_NS}" xmlns:r="{OFFICE_REL_NS}">"#)
        } else {
            self.start.clone()
        };
        for (name, value) in attrs {
            start = set_attr(&start, name, value);
        }
        start
    }

    fn close(&self, out: &mut String, tag: &str, ext: &str) {
        out.push_str(&self.extra);
        if !self.extensions.is_empty() || !ext.is_empty() {
            out.push_str(if self.extension_start.is_empty() {
                "<extLst>"
            } else {
                &self.extension_start
            });
            out.push_str(&self.extensions);
            out.push_str(ext);
            out.push_str("</extLst>");
        }
        out.push_str(&format!("</{tag}>"));
    }
}

fn path(kind: &str, id: usize) -> String {
    let dir = if kind == TABLE {
        "pivotTables"
    } else {
        "pivotCache"
    };
    format!("xl/{dir}/{kind}{id}.xml")
}

fn canonical(part: &str, kind: &str) -> bool {
    let prefix = path(kind, 0);
    part.strip_prefix(prefix.trim_end_matches("0.xml"))
        .and_then(|s| s.strip_suffix(".xml"))
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}
pub(crate) fn table_path(part: &str) -> bool {
    canonical(part, TABLE)
}

fn mime(kind: &str) -> String {
    format!("application/vnd.openxmlformats-officedocument.spreadsheetml.{kind}+xml")
}

fn rels(part: &str) -> Result<String> {
    let (base, file) = part.rsplit_once('/').ok_or_else(|| invalid("part path"))?;
    Ok(format!("{base}/_rels/{file}.rels"))
}

fn link(id: &str, kind: &str, target: &str) -> String {
    format!(r#"<Relationship Id="{id}" Type="{kind}" Target="/{target}"/>"#)
}

pub(crate) fn workbook_links(book: &Workbook, relationships: bool) -> Result<String> {
    let mut out = String::new();
    if book.pivot_tables().is_empty() {
        return Ok(out);
    }
    if !relationships {
        out.push_str("<pivotCaches>");
    }
    for i in 1..=book.pivot_tables().len() {
        let id = format!("rPivotCache{i}");
        if book.sheets.iter().any(|s| s.rel_id == id)
            || book.theme_rels.iter().any(|(r, _)| r == &id)
            || book.style_rel_id.as_ref() == Some(&id)
            || book.shared_rel_id.as_ref() == Some(&id)
        {
            return Err(invalid("workbook relationship collision"));
        }
        if relationships {
            out.push_str(&link(&id, CACHE_REL, &path(CACHE, i)));
        } else {
            out.push_str(&format!(r#"<pivotCache cacheId="{i}" r:id="{id}"/>"#));
        }
    }
    if !relationships {
        out.push_str("</pivotCaches>");
    }
    Ok(out)
}

pub(crate) fn sheet_links(book: &Workbook, sheet: usize) -> Result<String> {
    let mut out = String::new();
    for (index, p) in book.pivot_tables().iter().enumerate() {
        if book.sheet_index(&p.definition.sheet) == Some(sheet) {
            let id = format!("rPivotTable{}", index + 1);
            if book
                .tables()
                .iter()
                .any(|t| t.sheet_index == sheet && t.rel_id == id)
            {
                return Err(invalid("worksheet relationship collision"));
            }
            out.push_str(&link(&id, TABLE_REL, &path(TABLE, index + 1)));
        }
    }
    Ok(out)
}

pub(crate) fn content_types(book: &Workbook) -> String {
    let mut out = String::new();
    for id in 1..=book.pivot_tables().len() {
        for kind in [TABLE, CACHE, RECORDS] {
            out.push_str(&format!(
                r#"<Override PartName="/{}" ContentType="{}"/>"#,
                path(kind, id),
                mime(kind)
            ));
        }
    }
    out
}

pub(super) fn check_size(book: &Workbook, p: &PivotTable, snapshot: &PivotSnapshot) -> Result<()> {
    for (_, xml) in encode::build(book, p, snapshot, MAX_PIVOTS)? {
        bound(xml.len(), MAX_XML_BYTES, "XML bytes")?;
    }
    Ok(())
}

pub(crate) fn write(book: &Workbook, entries: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    let mut total = 0;
    for (i, p) in book.pivot_tables().iter().enumerate() {
        let id = i + 1;
        let snapshot = p.current().ok_or_else(|| {
            Error::Conflict(format!(
                "pivot {:?} is stale; refresh before saving",
                p.definition.name
            ))
        })?;
        let parts = encode::build(book, p, snapshot, id)?;
        for (kind, xml) in parts {
            bound(xml.len(), MAX_XML_BYTES, "XML bytes")?;
            total += xml.len();
            bound(total, 64 * 1024 * 1024, "package XML")?;
            entries.push((path(kind, id), xml.into_bytes()));
        }
        for (kind, target, ty) in [(TABLE, CACHE, CACHE_REL), (CACHE, RECORDS, RECORD_REL)] {
            let xml = format!(
                r#"<Relationships xmlns="{REL_NS}">{}</Relationships>"#,
                link("rId1", ty, &path(target, id))
            );
            entries.push((rels(&path(kind, id))?, xml.into_bytes()));
        }
    }
    Ok(())
}

type Entries = BTreeMap<String, Vec<u8>>;
fn xml<'a>(entries: &'a Entries, part: &str) -> Result<roxmltree::Document<'a>> {
    let bytes = entries
        .get(part)
        .ok_or_else(|| invalid("missing package part"))?;
    if part.starts_with("xl/pivot") {
        bound(bytes.len(), MAX_XML_BYTES, "XML bytes")?;
    }
    parse_xml(
        std::str::from_utf8(bytes).map_err(|_| invalid("UTF-8"))?,
        part,
    )
}

fn attr<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str> {
    node.attribute(name)
        .ok_or_else(|| invalid("missing attribute"))
}
fn index(node: Node<'_, '_>, name: &str) -> Result<usize> {
    attr(node, name)?
        .parse()
        .map_err(|_| invalid("invalid index"))
}

fn target(
    entries: &Entries,
    expected: &mut BTreeSet<String>,
    part: &str,
    kind: &str,
) -> Result<(String, String)> {
    let file = rels(part)?;
    let doc = xml(entries, &file)?;
    let root = doc.root_element();
    let mut nodes = root.children().filter(Node::is_element);
    let node = nodes
        .next()
        .ok_or_else(|| invalid("missing relationship"))?;
    if !root.has_tag_name((REL_NS, "Relationships"))
        || !node.has_tag_name((REL_NS, "Relationship"))
        || nodes.next().is_some()
        || attr(node, "Type")? != kind
        || node.attribute("TargetMode").unwrap_or("Internal") != "Internal"
    {
        return Err(Error::Unsupported(
            "external or unknown pivot relationship".into(),
        ));
    }
    let (dir, _) = part
        .rsplit_once('/')
        .ok_or_else(|| invalid("relationship path"))?;
    expected.insert(file);
    Ok((
        attr(node, "Id")?.to_owned(),
        resolve_target(dir, attr(node, "Target")?)?,
    ))
}

pub(crate) fn read(
    entries: &Entries,
    expected: &mut BTreeSet<String>,
    caches: &BTreeMap<String, String>,
    reports: Vec<(String, String)>,
    alternate: bool,
) -> Result<Vec<PivotTable>> {
    bound(reports.len(), MAX_PIVOTS, "count")?;
    let workbook = xml(entries, WORKBOOK_PART)?;
    let mut lists = workbook
        .root_element()
        .children()
        .filter(|n| n.has_tag_name((MAIN_NS, "pivotCaches")));
    let mut links = BTreeMap::new();
    if let Some(list) = lists.next() {
        if lists.next().is_some() {
            return Err(invalid("duplicate cache list"));
        }
        for n in list.children().filter(Node::is_element) {
            let id = n
                .attribute((OFFICE_REL_NS, "id"))
                .ok_or_else(|| invalid("cache relationship"))?;
            let file = caches.get(id).ok_or_else(|| invalid("missing cache"))?;
            if n.children().any(|c| c.is_element())
                || !n.has_tag_name((MAIN_NS, "pivotCache"))
                || links.insert(index(n, "cacheId")?, file).is_some()
            {
                return Err(invalid("cache list"));
            }
            bound(links.len(), MAX_PIVOTS, "count")?;
        }
    }
    if links.len() != caches.len() || reports.len() != links.len() {
        return Err(invalid("unlinked or shared cache"));
    }
    if reports.is_empty() {
        return Ok(vec![]);
    }
    let types = xml(entries, CONTENT_TYPES_PART)?;
    let mut overrides = BTreeMap::new();
    for n in types.root_element().children().filter(Node::is_element) {
        if let Some(path) = n
            .attribute("PartName")
            .and_then(|s| s.strip_prefix("/xl/pivot"))
        {
            if overrides.insert(path, attr(n, "ContentType")?).is_some() {
                return Err(invalid("duplicate content type"));
            }
        }
    }
    let mut result = vec![];
    let mut names = BTreeSet::new();
    for (sheet, table) in reports {
        let (cache_link, cache) = target(entries, expected, &table, CACHE_REL)?;
        if cache_link.is_empty() || !canonical(&cache, CACHE) {
            return Err(invalid("cache target"));
        }
        let (rid, records) = target(entries, expected, &cache, RECORD_REL)?;
        for (part, kind) in [(&table, TABLE), (&cache, CACHE), (&records, RECORDS)] {
            if !canonical(part, kind)
                || !expected.insert(part.clone())
                || overrides.remove(part.trim_start_matches("xl/pivot"))
                    != Some(mime(kind).as_str())
            {
                return Err(invalid("part name, ownership or content type"));
            }
        }
        let t = xml(entries, &table)?;
        let c = xml(entries, &cache)?;
        let r = xml(entries, &records)?;
        if links.remove(&index(t.root_element(), "cacheId")?) != Some(&cache)
            || c.root_element().attribute((OFFICE_REL_NS, "id")) != Some(&rid)
        {
            return Err(invalid("cache reference mismatch"));
        }
        let p = decode::parse(
            sheet,
            alternate,
            t.root_element(),
            c.root_element(),
            r.root_element(),
        )?;
        if !names.insert(p.definition.name.to_lowercase()) {
            return Err(invalid("duplicate report name"));
        }
        result.push(p);
    }
    if !overrides.is_empty() {
        return Err(invalid("orphan pivot content type"));
    }
    Ok(result)
}
