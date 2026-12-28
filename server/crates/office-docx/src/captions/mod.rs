//! Captioned B03 objects and bookmark-based Word fields (B06).
//! Block indices include caption paragraphs. Retain a Target across edits,
//! and re-read block indices from the current snapshot.
mod fields;

use std::collections::BTreeMap;
use std::ops::Range;

use crate::flow::{Block, FlowDocument, FlowError, FlowLayout, Fragment, Package, MAX_XML};
use crate::model::opening_tag;
use crate::numbering_list_plan::{Error as ListError, NumberingListPlan};
use crate::package::{self, WML_NS};
use crate::pagination::{FontMetricsTable, LayoutConfig, PageNumberStart, Section};
use fields::Scan;
use FlowError::{Invalid, Limit};

type Result<T> = std::result::Result<T, FlowError>;
type Pages = BTreeMap<Target, u32>;

const NUMBERING_PART: &str = "word/numbering.xml";

pub const MAX_CAPTIONS: usize = 2048;
pub const MAX_BOOKMARKS: usize = MAX_CAPTIONS * 2;
pub const MAX_REFERENCES: usize = 4096;
pub const MAX_LABEL_CHARS: usize = 40;
pub const MAX_CAPTION_BYTES: usize = 4096;

/// Document-local identifier. Two adjacent bookmark IDs cover the number
/// (odd) and prose (even), so Word can update both kinds of REF directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target(u32);

impl Target {
    pub fn bookmark_id(self, kind: ReferenceKind) -> u32 {
        self.0 + u32::from(kind == ReferenceKind::Text)
    }

    pub fn bookmark(self, kind: ReferenceKind) -> String {
        format!("_Ref{}", self.bookmark_id(kind))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceKind {
    Object,
    Text,
    PageNumber,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    BrokenReference(Target),
    MissingLayout(Target),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caption {
    pub target: Target,
    pub object_block: usize,
    pub label: String,
    pub text: String,
    pub heading_level: Option<u8>,
    pub chapter: Option<u32>,
    pub sequence: u32,
    pub page: Option<u32>,
}

impl Caption {
    pub fn object(&self) -> String {
        match self.chapter {
            Some(chapter) => format!("{} {chapter}-{}", self.label, self.sequence),
            None => format!("{} {}", self.label, self.sequence),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossReference {
    pub block: usize,
    pub target: Target,
    pub kind: ReferenceKind,
}

struct CaptionPackage {
    flow: Package,
    numbering_xml: Option<String>,
}

fn read_numbering(bytes: &[u8], document_len: usize) -> Result<Option<String>> {
    let limits = crate::Limits::default();
    let mut archive = package::open_archive(bytes, &limits).map_err(FlowError::Open)?;
    if archive
        .index_for_name_raw(NUMBERING_PART.as_bytes())
        .is_none()
    {
        return Ok(None);
    }
    // Flow validates the package but doesn't expose its remaining budget.
    // Account for the same metadata by actual size, never ZIP declarations.
    let mut budget = package::DecompressionBudget::new(
        limits
            .max_total_uncompressed_bytes
            .saturating_sub(document_len),
    );
    for part in [
        package::CONTENT_TYPES_PART,
        package::PACKAGE_RELS_PART,
        package::DOCUMENT_RELS_PART,
        package::SETTINGS_PART,
    ] {
        budget
            .read_part(&mut archive, part, usize::MAX)
            .map_err(FlowError::Open)?;
    }
    let data = budget
        .read_part(&mut archive, NUMBERING_PART, limits.max_document_xml_bytes)
        .map_err(FlowError::Open)?
        .ok_or(Invalid("missing numbering part"))?;
    String::from_utf8(data)
        .map(Some)
        .map_err(|_| Invalid("numbering encoding"))
}

fn numbering_error(error: ListError) -> FlowError {
    match error {
        ListError::Limit(reason) => Limit(reason),
        ListError::CounterOverflow => Limit("list counter"),
        _ => Invalid("document numbering"),
    }
}

struct View {
    xml: String,
    scan: Scan,
    // Only field results participate in B03 line breaking.
    flow: FlowDocument,
}

impl View {
    fn build(xml: &str, package: Option<&CaptionPackage>, pages: Option<&Pages>) -> Result<Self> {
        // List counters belong to one pass, including when refreshing byte ranges.
        let parse = |part: &str| {
            let lists = package
                .and_then(|p| p.numbering_xml.as_deref())
                .map(NumberingListPlan::parse)
                .transpose()
                .map_err(numbering_error)?;
            Scan::parse(part, pages, lists)
        };
        let mut scan = parse(xml)?;
        let (updated, plain) = scan.render(xml)?;
        let flow = FlowDocument::from_part(plain, package.map(|p| &p.flow))?;
        for caption in &scan.captions {
            match flow.blocks().get(caption.object_block) {
                Some(Block::Table(_)) => {}
                Some(Block::Paragraph(p)) if p.images.len() == 1 => {}
                _ => return Err(Invalid("caption requires a table or one picture")),
            }
        }
        // Cache changes can shift subsequent XML byte ranges.
        if updated != xml {
            scan = parse(&updated)?;
        }
        Ok(Self {
            xml: updated,
            scan,
            flow,
        })
    }
}

pub struct CaptionDocument {
    package: Option<CaptionPackage>,
    view: View,
    modified: bool,
    next_id: u32,
}

impl CaptionDocument {
    pub fn open(bytes: &[u8]) -> Result<Self> {
        let (flow, xml) = Package::read(bytes)?;
        let numbering_xml = read_numbering(bytes, xml.len())?;
        Self::new(
            &xml,
            Some(CaptionPackage {
                flow,
                numbering_xml,
            }),
        )
    }

    pub fn from_xml(xml: &str) -> Result<Self> {
        Self::new(xml, None)
    }

    fn new(xml: &str, package: Option<CaptionPackage>) -> Result<Self> {
        let view = View::build(xml, package.as_ref(), None)?;
        let next_id = view.scan.next_id;
        Ok(Self {
            package,
            modified: xml != view.xml,
            view,
            next_id,
        })
    }

    pub fn xml(&self) -> &str {
        &self.view.xml
    }

    pub fn save(&self) -> Result<Vec<u8>> {
        self.package
            .as_ref()
            .ok_or(Invalid("standalone part has no package"))?
            .flow
            .save(self.xml(), self.modified)
    }

    pub fn blocks(&self) -> &[Block] {
        self.view.flow.blocks()
    }

    pub fn captions(&self) -> &[Caption] {
        &self.view.scan.captions
    }

    /// Table of figures, list of tables or a custom label in body order.
    pub fn index(&self, label: &str) -> Vec<Caption> {
        self.captions()
            .iter()
            .filter(|c| c.label == label)
            .cloned()
            .collect()
    }

    pub fn references(&self) -> &[CrossReference] {
        &self.view.scan.references
    }

    pub fn resolve(
        &self,
        target: Target,
        kind: ReferenceKind,
    ) -> std::result::Result<String, Diagnostic> {
        self.view.scan.resolve(target, kind)
    }

    fn edit(&mut self, xml: &str) -> Result<()> {
        let next = View::build(xml, self.package.as_ref(), Some(&Pages::new()))?;
        self.next_id = self.next_id.max(next.scan.next_id);
        self.view = next;
        self.modified = true;
        Ok(())
    }

    /// Caption an existing table or single-picture paragraph. A heading
    /// level (1..=9) selects the preceding HeadingN and restarts SEQ there.
    /// Directly numbered headings use the package's list counter. Without
    /// a list binding or numbering part the prefix counts matching headings.
    pub fn insert_caption(
        &mut self,
        block: usize,
        label: &str,
        text: &str,
        heading_level: Option<u8>,
    ) -> Result<Target> {
        self.insert(block, None, label, text, heading_level)
    }

    /// Insert one B03 table or picture paragraph and its caption before a
    /// block (or at the end). The fragment inherits w and r. Other prefixes
    /// must be declared locally. Package pictures reuse an existing embed.
    pub fn insert_object(
        &mut self,
        before: usize,
        object_xml: &str,
        label: &str,
        text: &str,
        heading_level: Option<u8>,
    ) -> Result<Target> {
        if object_xml.len() > MAX_XML - self.xml().len() {
            return Err(Limit("object XML"));
        }
        // Validate the fragment in isolation so it cannot close a parent
        // element, insert sibling blocks or supply its own caption fields.
        let part = format!(
            r#"<w:document xmlns:w="{WML_NS}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>{object_xml}</w:body></w:document>"#
        );
        if FlowDocument::from_part(part, self.package.as_ref().map(|p| &p.flow))?
            .blocks()
            .len()
            != 1
        {
            return Err(Invalid("expected one object"));
        }
        self.insert(before, Some(object_xml), label, text, heading_level)
    }

    fn insert(
        &mut self,
        block: usize,
        object: Option<&str>,
        label: &str,
        text: &str,
        heading_level: Option<u8>,
    ) -> Result<Target> {
        fields::validate(label, text, heading_level)?;
        if self.captions().len() >= MAX_CAPTIONS {
            return Err(Limit("captions"));
        }
        if self.next_id >= i32::MAX as u32 {
            return Err(Limit("bookmark id space"));
        }
        let at = if object.is_some() {
            self.destination(block)?
        } else {
            self.view
                .scan
                .blocks
                .get(block)
                .ok_or(Invalid("object block"))?
                .end
        };
        let target = Target(self.next_id);
        let caption = Caption {
            target,
            object_block: block,
            label: label.into(),
            text: text.into(),
            heading_level,
            chapter: heading_level.map(|_| 1),
            sequence: 1,
            page: None,
        };
        let mut xml = self.xml().to_owned();
        xml.insert_str(at, &fields::caption_xml(&caption));
        if let Some(raw) = object {
            xml.insert_str(at, raw);
        }
        self.edit(&xml)?;
        Ok(target)
    }

    /// Append a field to an ordinary body paragraph, retaining existing runs.
    pub fn insert_reference(
        &mut self,
        block: usize,
        target: Target,
        kind: ReferenceKind,
    ) -> Result<()> {
        let scan = &self.view.scan;
        if scan.references.len() >= MAX_REFERENCES {
            return Err(Limit("cross-references"));
        }
        if !scan.targets.contains_key(&target) || scan.is_caption(block) {
            return Err(Invalid("reference target or paragraph"));
        }
        self.view.flow.paragraph(block)?;
        let range = scan.blocks[block].clone();
        let raw = &self.xml()[range.clone()];
        let field = fields::reference_xml(target, kind, "?");
        let mut xml = self.xml().to_owned();
        if raw.ends_with("/>") {
            let (open, name) = opening_tag(raw).ok_or(Invalid("paragraph tag"))?;
            xml.replace_range(range, &format!("{open}{field}</{name}>"));
        } else {
            let end = raw.rfind("</").ok_or(Invalid("paragraph end"))?;
            xml.insert_str(range.start + end, &field);
        }
        self.edit(&xml)
    }

    fn pair(&self, target: Target) -> Result<(Range<usize>, Range<usize>)> {
        let scan = &self.view.scan;
        let caption = scan.targets.get(&target).ok_or(Invalid("unknown target"))?;
        let block = scan.captions[*caption].object_block;
        Ok((scan.blocks[block].clone(), scan.blocks[block + 1].clone()))
    }

    fn destination(&self, before: usize) -> Result<usize> {
        let scan = &self.view.scan;
        if before == scan.blocks.len() {
            return Ok(scan.end);
        }
        if scan.is_caption(before) {
            return Err(Invalid("cannot split caption pair"));
        }
        scan.blocks
            .get(before)
            .map(|r| r.start)
            .ok_or(Invalid("destination block"))
    }

    /// Move the whole table or picture paragraph and caption before a
    /// pre-edit block. Pass blocks().len() to move to the end.
    pub fn move_object(&mut self, target: Target, before: usize) -> Result<()> {
        let (object, caption) = self.pair(target)?;
        let at = self.destination(before)?;
        if at == object.start || at == caption.end {
            return Ok(());
        }
        let mut xml = self.xml().to_owned();
        let pair = object.start..caption.end;
        let len = pair.len();
        let content = &self.xml()[pair.clone()];
        xml.replace_range(pair, "");
        xml.insert_str(if at >= caption.end { at - len } else { at }, content);
        self.edit(&xml)
    }

    /// Delete the pair. Preserve other runs in a shared picture paragraph.
    pub fn delete_object(&mut self, target: Target) -> Result<()> {
        let (mut object, caption) = self.pair(target)?;
        let mut xml = self.xml().to_owned();
        if let Some(drawing) = self.view.scan.drawings.get(&object.start) {
            object = drawing.clone();
        }
        xml.replace_range(caption, "");
        xml.replace_range(object, "");
        self.edit(&xml)
    }

    /// Update PAGEREF caches against the first line of the bookmarked
    /// caption. A changed field width can itself move the target to a new
    /// page. Publish layout and caches together only at a fixed point.
    pub fn paginate(
        &mut self,
        section: &Section,
        metrics: &FontMetricsTable,
        config: &LayoutConfig,
    ) -> Result<FlowLayout> {
        let first = match section.page_numbering.start {
            PageNumberStart::Continue => 1,
            PageNumberStart::StartAt(n) => n,
        };
        let mut candidate: Option<View> = None;
        for _ in 0..8 {
            let view = candidate.as_ref().unwrap_or(&self.view);
            let layout = view.flow.layout(section, metrics, config)?;
            let mut positions = vec![None; view.scan.blocks.len()];
            for (i, page) in layout.pages.iter().enumerate() {
                let number = first.checked_add(i as u32).ok_or(Limit("page number"))?;
                for fragment in &page.fragments {
                    if let Fragment::Text { block, .. } = fragment {
                        positions[*block].get_or_insert(number);
                    }
                }
            }
            let mut pages = Pages::new();
            for c in &view.scan.captions {
                let page = positions[c.object_block + 1].ok_or(Invalid("unplaced caption"))?;
                pages.insert(c.target, page);
            }
            if view
                .scan
                .captions
                .iter()
                .all(|c| c.page == pages.get(&c.target).copied())
            {
                if let Some(next) = candidate {
                    self.modified |= next.xml != self.view.xml;
                    self.view = next;
                }
                return Ok(layout);
            }
            candidate = Some(View::build(
                self.xml(),
                self.package.as_ref(),
                Some(&pages),
            )?);
        }
        Err(Limit("page reference reflow"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::{
        CONTENT_TYPES_NS, CONTENT_TYPES_PART, DOCUMENT_PART, DOCUMENT_RELS_PART,
        NORMAL_DOCUMENT_TYPE, OFFICE_DOCUMENT_REL, PACKAGE_RELS_NS, PACKAGE_RELS_PART,
    };
    use std::io::{Cursor, Write};
    use zip::{write::SimpleFileOptions, ZipWriter};
    use ReferenceKind::Object;

    const HEADING: &str = "<w:p><w:pPr><w:pStyle w:val='Heading9'/>
        <w:numPr><w:ilvl w:val='8'/><w:numId w:val='7'/></w:numPr></w:pPr></w:p>";
    const TABLE: &str = "<w:tbl><w:tblGrid><w:gridCol w:w='900'/></w:tblGrid>
        <w:tr><w:tc><w:p/></w:tc></w:tr></w:tbl>";

    fn document(body: &str) -> String {
        format!("<w:document xmlns:w='{WML_NS}'><w:body>{body}</w:body></w:document>")
    }

    fn numbered_package(body: &str, start: &str) -> Vec<u8> {
        let types = format!(
            "<Types xmlns='{CONTENT_TYPES_NS}'>
             <Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/>
             <Override PartName='/{DOCUMENT_PART}' ContentType='{NORMAL_DOCUMENT_TYPE}'/>
             <Override PartName='/{NUMBERING_PART}' ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml'/>
             </Types>"
        );
        let root = format!(
            "<Relationships xmlns='{PACKAGE_RELS_NS}'>
             <Relationship Id='main' Type='{OFFICE_DOCUMENT_REL}' Target='{DOCUMENT_PART}'/>
             </Relationships>"
        );
        let rels = format!(
            "<Relationships xmlns='{PACKAGE_RELS_NS}'>
             <Relationship Id='num' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering' Target='numbering.xml'/>
             </Relationships>"
        );
        let lists = format!(
            "<w:numbering xmlns:w='{WML_NS}'>
             <w:abstractNum w:abstractNumId='0'>
               <w:lvl w:ilvl='0'><w:start w:val='1'/></w:lvl>
               <w:lvl w:ilvl='8'><w:start w:val='1'/><w:lvlText w:val='%1.%9'/></w:lvl>
             </w:abstractNum>
             <w:num w:numId='7'><w:abstractNumId w:val='0'/>
               <w:lvlOverride w:ilvl='8'><w:startOverride w:val='{start}'/></w:lvlOverride>
             </w:num></w:numbering>"
        );
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, xml) in [
            (CONTENT_TYPES_PART, types),
            (PACKAGE_RELS_PART, root),
            (DOCUMENT_RELS_PART, rels),
            (DOCUMENT_PART, document(body)),
            (NUMBERING_PART, lists),
        ] {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(xml.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn chapter_override_survives_field_refresh_pagination_and_reopen() -> Result<()> {
        let body = format!("<w:p/>{HEADING}{TABLE}{HEADING}");
        let mut doc = CaptionDocument::open(&numbered_package(&body, "5"))?;
        let target = doc.insert_caption(2, "Figure", "Plot", Some(9))?;
        let other = doc.insert_object(4, TABLE, "Figure", "Chart", Some(9))?;
        doc.insert_reference(0, target, Object)?;
        doc.paginate(
            &Section::default(),
            &FontMetricsTable::synthetic(),
            &LayoutConfig::default(),
        )?;
        assert_eq!(doc.resolve(target, Object).as_deref(), Ok("Figure 5-1"));
        assert_eq!(doc.resolve(other, Object).as_deref(), Ok("Figure 5-2"));
        assert!(doc.xml().contains(">5</w:t>"));
        assert!(doc.xml().contains(">Figure 5-1</w:t>"));
        let copy = doc.save()?;
        let mut reopened = CaptionDocument::open(&copy)?;
        assert_eq!(reopened.save()?, copy);
        assert_eq!(
            reopened.resolve(target, Object).as_deref(),
            Ok("Figure 5-1")
        );
        reopened.move_object(target, reopened.blocks().len())?;
        assert_eq!(reopened.resolve(other, Object).as_deref(), Ok("Figure 5-1"));
        assert_eq!(
            reopened.resolve(target, Object).as_deref(),
            Ok("Figure 6-1")
        );
        assert!(reopened.xml().contains(">Figure 6-1</w:t>"));
        Ok(())
    }

    #[test]
    fn repeated_chapter_values_still_restart_the_sequence() -> Result<()> {
        // A level-zero list item in the cell restarts the next level-eight heading.
        let parent = "<w:p><w:pPr><w:numPr><w:numId w:val='7'/></w:numPr></w:pPr></w:p>";
        let table = TABLE.replace("<w:p/>", parent);
        let body = format!("{HEADING}{table}{HEADING}{TABLE}");
        let mut doc = CaptionDocument::open(&numbered_package(&body, "0"))?;
        let first = doc.insert_caption(1, "Table", "First", Some(9))?;
        let second = doc.insert_caption(4, "Table", "Second", Some(9))?;
        for target in [first, second] {
            assert_eq!(doc.resolve(target, Object).as_deref(), Ok("Table 0-1"));
        }
        Ok(())
    }

    #[test]
    fn absent_or_disabled_numbering_uses_heading_order() -> Result<()> {
        let body = format!("{HEADING}{HEADING}{TABLE}");
        let mut standalone = CaptionDocument::from_xml(&document(&body))?;
        let target = standalone.insert_caption(2, "Figure", "Plot", Some(9))?;
        assert_eq!(
            standalone.resolve(target, Object).as_deref(),
            Ok("Figure 2-1")
        );

        let disabled = body.replace("w:numId w:val='7'", "w:numId w:val='0'");
        let mut doc = CaptionDocument::open(&numbered_package(&disabled, "5"))?;
        let target = doc.insert_caption(2, "Figure", "Plot", Some(9))?;
        assert_eq!(doc.resolve(target, Object).as_deref(), Ok("Figure 2-1"));
        Ok(())
    }

    #[test]
    fn malformed_overrides_and_invalid_list_bindings_fail_closed() {
        let body = format!("{HEADING}{TABLE}");
        assert!(CaptionDocument::open(&numbered_package(&body, "bad")).is_err());
        for invalid in [
            body.replace("w:numId w:val='7'", "w:numId w:val='9'"),
            body.replace("w:ilvl w:val='8'", "w:ilvl w:val='9'"),
            body.replace("</w:numPr>", "<w:numId w:val='7'/></w:numPr>"),
        ] {
            assert!(CaptionDocument::open(&numbered_package(&invalid, "5")).is_err());
        }
    }
}
