//! Captioned B03 objects and bookmark-based Word fields (B06).
//! Block indices include caption paragraphs. Retain a Target across edits,
//! and re-read block indices from the current snapshot.
mod fields;

use std::collections::BTreeMap;
use std::ops::Range;

use crate::flow::{Block, FlowDocument, FlowError, FlowLayout, Fragment, Package, MAX_XML};
use crate::model::opening_tag;
use crate::package::WML_NS;
use crate::pagination::{FontMetricsTable, LayoutConfig, PageNumberStart, Section};
use fields::Scan;
use FlowError::{Invalid, Limit};

type Result<T> = std::result::Result<T, FlowError>;
type Pages = BTreeMap<Target, u32>;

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

struct View {
    xml: String,
    scan: Scan,
    // Only field results participate in B03 line breaking.
    flow: FlowDocument,
}

impl View {
    fn build(xml: &str, package: Option<&Package>, pages: Option<&Pages>) -> Result<Self> {
        let mut scan = Scan::parse(xml, pages)?;
        let (updated, plain) = scan.render(xml)?;
        let flow = FlowDocument::from_part(plain, package)?;
        for caption in &scan.captions {
            match flow.blocks().get(caption.object_block) {
                Some(Block::Table(_)) => {}
                Some(Block::Paragraph(p)) if p.images.len() == 1 => {}
                _ => return Err(Invalid("caption requires a table or one picture")),
            }
        }
        // Cache changes can shift subsequent XML byte ranges.
        if updated != xml {
            scan = Scan::parse(&updated, pages)?;
        }
        Ok(Self {
            xml: updated,
            scan,
            flow,
        })
    }
}

pub struct CaptionDocument {
    package: Option<Package>,
    view: View,
    modified: bool,
    next_id: u32,
}

impl CaptionDocument {
    pub fn open(bytes: &[u8]) -> Result<Self> {
        let (package, xml) = Package::read(bytes)?;
        Self::new(&xml, Some(package))
    }

    pub fn from_xml(xml: &str) -> Result<Self> {
        Self::new(xml, None)
    }

    fn new(xml: &str, package: Option<Package>) -> Result<Self> {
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
        if FlowDocument::from_part(part, self.package.as_ref())?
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
