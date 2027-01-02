//! The writable profile owns only its generated simple fields and paired
//! bookmarks. Validate the complete fragment before replacing a cache so
//! unexpected formatting or field instructions cannot disappear on save.
use super::*;
use crate::model::{parse_edit_text, push_escaped_attr, push_escaped_text};
use crate::package::{parse_xml, DOCUMENT_PART, WML_NS as W};
use roxmltree::Node;
use std::collections::BTreeSet;

pub(super) fn validate(label: &str, text: &str, level: Option<u8>) -> Result<()> {
    if label.len() > MAX_LABEL_CHARS * 4
        || label.chars().count() > MAX_LABEL_CHARS
        || text.len() > MAX_CAPTION_BYTES
    {
        return Err(Limit("caption label or text"));
    }
    // Quotes and switch delimiters are significant to Word even after XML
    // escaping. Never allow a label to introduce another field argument.
    if !label.starts_with(char::is_alphabetic)
        || label.trim_end() != label
        || label.contains(['"', '\\'])
        || label.chars().any(char::is_control)
        || parse_edit_text(label).is_err()
        || level.is_some_and(|n| !(1..=9).contains(&n))
        || text.contains(['\r', '\n', '\t'])
        || parse_edit_text(text).is_err()
    {
        return Err(Invalid("caption label, text or heading level"));
    }
    Ok(())
}

fn run(value: &str) -> String {
    let mut out = String::from(r#"<w:r><w:t xml:space="preserve">"#);
    push_escaped_text(&mut out, value);
    out.push_str("</w:t></w:r>");
    out
}

fn field(instruction: &str, value: &str) -> String {
    let mut out = String::from(r#"<w:fldSimple w:instr=""#);
    push_escaped_attr(&mut out, instruction);
    out.push_str("\">");
    out.push_str(&run(value));
    out.push_str("</w:fldSimple>");
    out
}

fn marked(target: Target, kind: ReferenceKind, body: &str) -> String {
    let id = target.bookmark_id(kind);
    let name = target.bookmark(kind);
    format!(r#"<w:bookmarkStart w:id="{id}" w:name="{name}"/>{body}<w:bookmarkEnd w:id="{id}"/>"#)
}

const CAPTION_PROPERTIES: &str = r#"<w:pPr><w:pStyle w:val="Caption"/></w:pPr>"#;

pub(super) fn caption_xml(c: &Caption) -> String {
    let mut object = run(&format!("{} ", c.label));
    let mut seq = if c.label.chars().all(|ch| ch.is_alphanumeric() || ch == '_') {
        format!(r"SEQ {} \* ARABIC", c.label)
    } else {
        format!(r#"SEQ "{}" \* ARABIC"#, c.label)
    };
    if let (Some(level), Some(chapter)) = (c.heading_level, c.chapter) {
        object.push_str(&field(
            &format!(r"STYLEREF {level} \s"),
            &chapter.to_string(),
        ));
        object.push_str(&run("-"));
        seq.push_str(&format!(r" \s {level}"));
    }
    object.push_str(&field(&seq, &c.sequence.to_string()));
    let number = marked(c.target, ReferenceKind::Object, &object);
    let text = marked(c.target, ReferenceKind::Text, &run(&c.text));
    let separator = run(": ");
    format!("<w:p>{CAPTION_PROPERTIES}{number}{separator}{text}</w:p>")
}

pub(super) fn reference_xml(target: Target, kind: ReferenceKind, value: &str) -> String {
    let command = if kind == ReferenceKind::PageNumber {
        "PAGEREF"
    } else {
        "REF"
    };
    field(&format!(r"{command} {} \h", target.bookmark(kind)), value)
}

fn target(id: u32) -> Result<Target> {
    if id == 0 || id >= i32::MAX as u32 {
        return Err(Invalid("bookmark id"));
    }
    Ok(Target(if id.is_multiple_of(2) { id - 1 } else { id }))
}

fn read_reference(
    node: Node<'_, '_>,
    xml: &str,
    block: usize,
) -> Result<(CrossReference, Option<u32>)> {
    let instr = node
        .attribute((W, "instr"))
        .ok_or(Invalid("missing instruction"))?;
    let id: u32 = instr
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.strip_prefix("_Ref"))
        .and_then(|s| s.parse().ok())
        .ok_or(Invalid("reference bookmark"))?;
    let target = target(id)?;
    let kind = if instr.starts_with("PAGEREF ") {
        ReferenceKind::PageNumber
    } else if id == target.0 {
        ReferenceKind::Object
    } else {
        ReferenceKind::Text
    };
    let value = node
        .descendants()
        .find(|n| n.has_tag_name((W, "t")))
        .and_then(|t| t.text())
        .unwrap_or_default();
    if value.len() > MAX_CAPTION_BYTES || xml[node.range()] != reference_xml(target, kind, value) {
        return Err(Invalid("unsupported reference field"));
    }
    Ok((
        CrossReference {
            block,
            target,
            kind,
        },
        value.parse().ok(),
    ))
}

fn read_caption(p: Node<'_, '_>, xml: &str, block: usize) -> Result<Caption> {
    let id = p
        .children()
        .find(|n| n.has_tag_name((W, "bookmarkStart")))
        .and_then(|n| n.attribute((W, "id")))
        .and_then(|s| s.parse().ok())
        .ok_or(Invalid("caption bookmark"))?;
    let mut values = p
        .descendants()
        .filter(|n| n.has_tag_name((W, "t")))
        .map(|n| n.text().unwrap_or_default());
    let label = values
        .next()
        .and_then(|s| s.strip_suffix(' '))
        .ok_or(Invalid("label"))?;
    let instr = p
        .children()
        .find(|n| n.has_tag_name((W, "fldSimple")))
        .and_then(|n| n.attribute((W, "instr")))
        .ok_or(Invalid("missing SEQ"))?;
    let mut heading_level = None;
    let mut chapter = None;
    if let Some(rest) = instr.strip_prefix("STYLEREF ") {
        heading_level = rest
            .split_ascii_whitespace()
            .next()
            .and_then(|s| s.parse().ok());
        chapter = values.next().and_then(|s| s.parse().ok());
        values.next(); // hyphen
    }
    let sequence = values
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(Invalid("SEQ result"))?;
    values.next(); // separator
    let text = values.next().ok_or(Invalid("caption text"))?;
    validate(label, text, heading_level)?;
    let caption = Caption {
        target: target(id)?,
        object_block: block.checked_sub(1).ok_or(Invalid("orphan caption"))?,
        label: label.into(),
        text: text.into(),
        heading_level,
        chapter,
        sequence,
        page: None,
    };
    if xml[p.range()] != caption_xml(&caption) {
        return Err(Invalid("unsupported caption or bookmarks"));
    }
    Ok(caption)
}

#[derive(Default, Clone, Copy)]
struct Heading {
    occurrence: u32,
    chapter: u32,
}

#[derive(Default)]
struct Numbering {
    lists: Option<NumberingListPlan>,
    headings: [Heading; 9],
    // Word shares one SEQ counter per identifier. Mixing restart rules or
    // labels differing only by case would produce ambiguous native updates.
    labels: BTreeMap<String, (String, Option<u8>, Option<u32>, u32)>,
}

fn children<'a, 'i>(node: Node<'a, 'i>, name: &'static str) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(move |n| n.has_tag_name((W, name)))
}

fn property<'a, 'i>(p: Node<'a, 'i>, name: &'static str) -> Result<Option<Node<'a, 'i>>> {
    let mut nodes = children(p, name);
    let first = nodes.next();
    if nodes.next().is_some() {
        return Err(Invalid("duplicate numbering property"));
    }
    Ok(first)
}

fn list_number<T: std::str::FromStr>(node: Node<'_, '_>) -> Result<T> {
    node.attribute((W, "val"))
        .and_then(|s| s.parse().ok())
        .ok_or(Invalid("invalid numbering property"))
}

impl Numbering {
    fn advance(&mut self, props: Node<'_, '_>) -> Result<Option<u32>> {
        let Some(lists) = &mut self.lists else {
            return Ok(None);
        };
        let Some(binding) = property(props, "numPr")? else {
            return Ok(None);
        };
        let id = list_number(property(binding, "numId")?.ok_or(Invalid("missing numId"))?)?;
        let level = property(binding, "ilvl")?
            .map(list_number)
            .transpose()?
            .unwrap_or(0);
        if id == 0 {
            return Ok(None);
        }
        let label = lists.advance(id, level).map_err(numbering_error)?;
        Ok(Some(label.value))
    }

    // Cell paragraphs consume list numbers but cannot establish a body chapter.
    fn table(&mut self, table: Node<'_, '_>) -> Result<()> {
        for props in children(table, "tr")
            .flat_map(|row| children(row, "tc"))
            .flat_map(|cell| children(cell, "p"))
            .flat_map(|p| children(p, "pPr"))
        {
            self.advance(props)?;
        }
        Ok(())
    }

    fn paragraph(&mut self, p: Node<'_, '_>) -> Result<()> {
        let Some(props) = property(p, "pPr")? else {
            return Ok(());
        };
        // Advance even ordinary list items before checking the heading style.
        let value = self.advance(props)?;
        let level = children(props, "pStyle")
            .next()
            .and_then(|n| n.attribute((W, "val")))
            .and_then(|s| s.strip_prefix("Heading"))
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| (1..=9).contains(n));
        if let Some(level) = level {
            let heading = &mut self.headings[level - 1];
            heading.occurrence += 1;
            heading.chapter = value.unwrap_or(heading.occurrence);
        }
        Ok(())
    }

    fn assign(&mut self, c: &mut Caption) -> Result<()> {
        // Two distinct headings can display the same number after a list restart.
        let occurrence = if let Some(level) = c.heading_level {
            let heading = self.headings[usize::from(level) - 1];
            if heading.occurrence == 0 {
                return Err(Invalid("missing preceding chapter heading"));
            }
            c.chapter = Some(heading.chapter);
            Some(heading.occurrence)
        } else {
            None
        };
        let (label, level, last_heading, count) = self
            .labels
            .entry(c.label.to_lowercase())
            .or_insert_with(|| (c.label.clone(), c.heading_level, None, 0));
        if *label != c.label || *level != c.heading_level {
            return Err(Invalid("inconsistent SEQ label or restart"));
        }
        if *last_heading != occurrence {
            *last_heading = occurrence;
            *count = 0;
        }
        *count += 1;
        c.sequence = *count;
        Ok(())
    }
}

enum Replacement {
    Caption(usize),
    Reference(usize, Option<u32>),
    Bookmark,
}

/// Unrelated bookmarks can move with a paragraph only if both ends are
/// inside it. Keep their XML verbatim and reserve both name and numeric ID.
#[derive(Default)]
struct Bookmarks {
    ids: BTreeSet<u32>,
    names: BTreeSet<String>,
    open: BTreeSet<u32>,
    reserved: BTreeSet<Target>,
}

impl Bookmarks {
    fn visit(&mut self, node: Node<'_, '_>, scan: &mut Scan) -> Result<()> {
        let id = node
            .attribute((W, "id"))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&n| n < i32::MAX as u32)
            .ok_or(Invalid("bookmark id"))?;
        if node.has_children() {
            return Err(Invalid("bookmark content"));
        }
        if node.has_tag_name((W, "bookmarkStart")) {
            let name = node
                .attribute((W, "name"))
                .filter(|s| !s.is_empty() && s.chars().count() <= 40)
                .ok_or(Invalid("bookmark name"))?
                .to_lowercase();
            if let Some(number) = name
                .strip_prefix("_ref")
                .and_then(|s| s.parse::<u32>().ok())
            {
                if number != 0 {
                    let reserved = target(number)?;
                    self.reserved.insert(reserved);
                    scan.next_id = scan.next_id.max(reserved.0 + 2);
                }
            }
            if !self.ids.insert(id) || !self.names.insert(name) {
                return Err(Invalid("duplicate bookmark"));
            }
            self.open.insert(id);
            scan.next_id = scan.next_id.max((id + 1) | 1);
        } else if !self.open.remove(&id) {
            return Err(Invalid("unmatched bookmark end"));
        }
        scan.edits.push((node.range(), Replacement::Bookmark));
        Ok(())
    }

    fn check(&self, scan: &Scan) -> Result<()> {
        for c in &scan.captions {
            if self.ids.contains(&c.target.0)
                || self.ids.contains(&(c.target.0 + 1))
                || self.reserved.contains(&c.target)
            {
                return Err(Invalid("caption bookmark collision"));
            }
        }
        if scan
            .references
            .iter()
            .any(|r| self.reserved.contains(&r.target))
        {
            return Err(Invalid("reference to unmanaged bookmark"));
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Scan {
    pub blocks: Vec<Range<usize>>,
    pub end: usize,
    pub captions: Vec<Caption>,
    pub references: Vec<CrossReference>,
    pub targets: BTreeMap<Target, usize>,
    pub next_id: u32,
    pub drawings: BTreeMap<usize, Range<usize>>,
    edits: Vec<(Range<usize>, Replacement)>,
}

impl Scan {
    pub fn is_caption(&self, block: usize) -> bool {
        self.captions
            .binary_search_by_key(&block, |c| c.object_block + 1)
            .is_ok()
    }

    fn check_tree(root: Node<'_, '_>) -> Result<(usize, usize)> {
        let mut bookmarks = 0;
        let mut ends = 0;
        let mut fields = 0;
        for (i, node) in root.descendants().enumerate() {
            if i >= 262_144 || node.ancestors().nth(64).is_some() {
                return Err(Limit("XML tree"));
            }
            if node.has_tag_name((W, "bookmarkStart")) {
                bookmarks += 1;
            }
            if node.has_tag_name((W, "bookmarkEnd")) {
                ends += 1;
            }
            if node.has_tag_name((W, "fldSimple")) {
                fields += 1;
            }
            if bookmarks > MAX_BOOKMARKS || ends > MAX_BOOKMARKS {
                return Err(Limit("bookmarks"));
            }
        }
        if bookmarks != ends {
            return Err(Invalid("unbalanced bookmarks"));
        }
        Ok((bookmarks, fields))
    }

    pub fn parse(
        xml: &str,
        pages: Option<&Pages>,
        lists: Option<NumberingListPlan>,
    ) -> Result<Self> {
        if xml.len() > MAX_XML {
            return Err(Limit("XML bytes"));
        }
        let doc = parse_xml(DOCUMENT_PART, xml).map_err(FlowError::Open)?;
        let root = doc.root_element();
        let (bookmarks, fields) = Self::check_tree(root)?;
        let body = root
            .children()
            .find(|n| n.has_tag_name((W, "body")))
            .ok_or(Invalid("body"))?;
        let mut scan = Self {
            next_id: 1,
            end: body.range().start
                + xml[body.range()]
                    .rfind("</")
                    .ok_or(Invalid("self-closing body"))?,
            ..Self::default()
        };
        let mut numbering = Numbering {
            lists,
            ..Numbering::default()
        };
        let mut other = Bookmarks::default();
        for n in body.children().filter(Node::is_element) {
            if n.has_tag_name((W, "sectPr")) {
                scan.end = n.range().start;
                break;
            }
            let block = scan.blocks.len();
            scan.blocks.push(n.range());
            if !n.has_tag_name((W, "p")) {
                if numbering.lists.is_some() && n.has_tag_name((W, "tbl")) {
                    numbering.table(n)?;
                }
                continue;
            }
            if n.children().any(|child| {
                child.has_tag_name((W, "fldSimple"))
                    && child
                        .attribute((W, "instr"))
                        .is_some_and(|s| s.starts_with("SEQ "))
            }) {
                let mut c = read_caption(n, xml, block)?;
                if scan.targets.insert(c.target, scan.captions.len()).is_some() {
                    return Err(Invalid("duplicate target"));
                }
                numbering.assign(&mut c)?;
                c.page = pages.and_then(|map| map.get(&c.target).copied());
                scan.next_id = scan.next_id.max(c.target.0 + 2);
                scan.edits
                    .push((n.range(), Replacement::Caption(scan.captions.len())));
                scan.captions.push(c);
                continue;
            }
            numbering.paragraph(n)?;
            scan.paragraph(n, xml, block, &mut other, pages.is_none())?;
        }
        other.check(&scan)?;
        let known_fields = scan.references.len()
            + scan.captions.len()
            + scan.captions.iter().filter(|c| c.chapter.is_some()).count();
        if bookmarks != scan.captions.len() * 2 + other.ids.len() || fields != known_fields {
            return Err(Invalid("unmanaged fields or bookmarks"));
        }
        Ok(scan)
    }

    fn paragraph(
        &mut self,
        n: Node<'_, '_>,
        xml: &str,
        block: usize,
        other: &mut Bookmarks,
        opening: bool,
    ) -> Result<()> {
        for child in n.children().filter(Node::is_element) {
            if child.has_tag_name((W, "bookmarkStart")) || child.has_tag_name((W, "bookmarkEnd")) {
                other.visit(child, self)?;
                continue;
            }
            if !child.has_tag_name((W, "fldSimple")) {
                continue;
            }
            if self.references.len() >= MAX_REFERENCES {
                return Err(Limit("cross-references"));
            }
            let (reference, cache) = read_reference(child, xml, block)?;
            // Reserve dangling targets too, even after save/reopen.
            self.next_id = self.next_id.max(reference.target.0 + 2);
            // On open retain a numeric cache for exact copy, but never
            // treat it as layout evidence. Every edit invalidates it.
            let cached_page = if opening { cache } else { None };
            self.edits.push((
                child.range(),
                Replacement::Reference(self.references.len(), cached_page),
            ));
            self.references.push(reference);
        }
        if !other.open.is_empty() {
            return Err(Invalid("bookmark spans blocks"));
        }
        if n.descendants().any(|d| {
            d.has_tag_name((W, "t"))
                || d.has_tag_name((W, "br"))
                || d.has_tag_name((W, "cr"))
                || d.has_tag_name((W, "tab"))
                || d.has_tag_name((W, "bookmarkStart"))
        }) {
            if let Some(d) = n.descendants().find(|d| d.has_tag_name((W, "drawing"))) {
                self.drawings.insert(n.range().start, d.range());
            }
        }
        Ok(())
    }

    pub fn resolve(
        &self,
        target: Target,
        kind: ReferenceKind,
    ) -> std::result::Result<String, Diagnostic> {
        let i = self
            .targets
            .get(&target)
            .ok_or(Diagnostic::BrokenReference(target))?;
        let c = &self.captions[*i];
        match kind {
            ReferenceKind::Object => Ok(c.object()),
            ReferenceKind::Text => Ok(c.text.clone()),
            ReferenceKind::PageNumber => c
                .page
                .map(|p| p.to_string())
                .ok_or(Diagnostic::MissingLayout(target)),
        }
    }

    pub fn render(&self, xml: &str) -> Result<(String, String)> {
        let mut updated = String::new();
        let mut plain = String::new();
        let mut cursor = 0;
        for (range, replacement) in &self.edits {
            let prefix = &xml[cursor..range.start];
            updated.push_str(prefix);
            plain.push_str(prefix);
            match *replacement {
                Replacement::Bookmark => updated.push_str(&xml[range.clone()]),
                Replacement::Caption(i) => {
                    let c = &self.captions[i];
                    updated.push_str(&caption_xml(c));
                    // Flow resolves inherited run visibility from the paragraph style.
                    plain.push_str(&format!(
                        "<w:p>{CAPTION_PROPERTIES}{}</w:p>",
                        run(&format!("{}: {}", c.object(), c.text))
                    ));
                }
                Replacement::Reference(i, cached_page) => {
                    let r = self.references[i];
                    let value = self.resolve(r.target, r.kind).unwrap_or_else(|e| match e {
                        Diagnostic::BrokenReference(_) => {
                            "Error! Reference source not found.".into()
                        }
                        Diagnostic::MissingLayout(_) => {
                            cached_page.map_or_else(|| "[MissingLayout]".into(), |p| p.to_string())
                        }
                    });
                    updated.push_str(&reference_xml(r.target, r.kind, &value));
                    plain.push_str(&run(&value));
                }
            }
            if updated.len() > MAX_XML || plain.len() > MAX_XML {
                return Err(Limit("field expansion"));
            }
            cursor = range.end;
        }
        updated.push_str(&xml[cursor..]);
        plain.push_str(&xml[cursor..]);
        if updated.len() > MAX_XML || plain.len() > MAX_XML {
            return Err(Limit("rendered XML"));
        }
        Ok((updated, plain))
    }
}
