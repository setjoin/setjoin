//! Editable, single-section mixed Word body (B03). Block indices count both
//! paragraphs and tables. Every edit validates a candidate XML part before
//! publishing any changes. Pagination never edits that part.
mod edit;
mod image;
mod layout;
mod parse;
mod rows;

use std::collections::BTreeSet;
use std::ops::Range;

use crate::pagination::{LayoutError, LayoutParagraph};
use crate::style_cascade::Visibility;
use crate::{package, save, Limits, OpenError, ReadOnlyReason, SaveError};

pub use image::{Anchor, Image, PositionBase, Wrap, WrapSide};
pub use layout::{FlowLayout, FlowPage, Fragment, PlacedImage, TextBox};
pub(crate) use parse::local_bindings;
pub use rows::{CellFragment, RowFragment};

pub const MAX_ROWS: usize = 16_384;
pub const MAX_COLUMNS: usize = 128;
pub const MAX_IMAGES: usize = 512;
pub const MAX_PAGES: usize = 16_384;
const MAX_BLOCKS: usize = 32_768;
const MAX_CELLS: usize = 65_536;
const MAX_TEXT: usize = 1_048_576;
const MAX_FRAGMENTS: usize = 262_144;
pub(crate) const MAX_XML: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub enum FlowError {
    Open(OpenError),
    ReadOnly(Vec<ReadOnlyReason>),
    Save(SaveError),
    Layout(LayoutError),
    Invalid(&'static str),
    Limit(&'static str),
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open(e) => e.fmt(f),
            Self::ReadOnly(reasons) => write!(f, "unsupported package: {reasons:?}"),
            Self::Save(e) => e.fmt(f),
            Self::Layout(e) => e.fmt(f),
            Self::Invalid(s) => write!(f, "invalid mixed body or edit: {s}"),
            Self::Limit(s) => write!(f, "mixed body limit exceeded: {s}"),
        }
    }
}

impl std::error::Error for FlowError {}

impl From<LayoutError> for FlowError {
    fn from(e: LayoutError) -> Self {
        Self::Layout(e)
    }
}

type Result<T> = std::result::Result<T, FlowError>;
use FlowError::{Invalid, Limit};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerticalMerge {
    Restart,
    Continue,
}

#[derive(Debug)]
pub struct Cell {
    pub column: usize,
    pub span: usize,
    pub merge: Option<VerticalMerge>,
    pub paragraphs: Vec<LayoutParagraph>,
    range: Range<usize>,
    contents: Range<usize>,
    placeholder: bool,
    scoped: bool,
    merge_tag: Option<Range<usize>>,
    simple: bool,
}

#[derive(Debug)]
pub struct Row {
    pub header: bool,
    pub cant_split: bool,
    pub min_height: i32,
    pub cells: Vec<Cell>,
    range: Range<usize>,
}

#[derive(Debug)]
pub struct Table {
    pub grid: Vec<u32>,
    pub rows: Vec<Row>,
    range: Range<usize>,
}

#[derive(Debug)]
pub struct Paragraph {
    pub text: LayoutParagraph,
    pub images: Vec<Image>,
    range: Range<usize>,
    text_nodes: Vec<Range<usize>>,
}

#[derive(Debug)]
pub enum Block {
    Paragraph(Paragraph),
    Table(Table),
}

impl Block {
    fn range(&self) -> Range<usize> {
        match self {
            Self::Paragraph(p) => p.range.clone(),
            Self::Table(t) => t.range.clone(),
        }
    }
}

#[derive(Debug)]
struct Body {
    blocks: Vec<Block>,
    end: usize,
}

pub(crate) struct Package {
    bytes: Vec<u8>,
    images: BTreeSet<String>,
    visibility: Option<Visibility>,
}

pub struct FlowDocument {
    xml: String,
    body: Body,
    package: Option<Package>,
    modified: bool,
}

impl Package {
    pub(crate) fn read(bytes: &[u8]) -> Result<(Self, String)> {
        let mut images = BTreeSet::new();
        let inspection = package::inspect(
            bytes,
            &Limits::default(),
            package::InspectionMode::Flow(&mut images),
        )
        .map_err(FlowError::Open)?;
        if !inspection.reasons.is_empty() {
            return Err(FlowError::ReadOnly(inspection.reasons));
        }
        let xml = String::from_utf8(inspection.document_xml.ok_or(Invalid("missing document"))?)
            .map_err(|_| Invalid("document encoding"))?;
        Ok((
            Self {
                bytes: bytes.to_vec(),
                images,
                visibility: Visibility::parse(inspection.styles_xml.as_deref()).ok(),
            },
            xml,
        ))
    }

    pub(crate) fn save(&self, xml: &str, modified: bool) -> Result<Vec<u8>> {
        if !modified {
            return Ok(self.bytes.clone());
        }
        save::rewrite_package(&self.bytes, xml.as_bytes(), &Limits::default())
            .map_err(FlowError::Save)
    }
}

impl FlowDocument {
    /// Validate an entire DOCX, including every embedded picture reference.
    pub fn open(bytes: &[u8]) -> Result<Self> {
        let (package, xml) = Package::read(bytes)?;
        let mut document = Self::from_part(xml, Some(&package))?;
        document.package = Some(package);
        Ok(document)
    }

    pub(crate) fn from_part(xml: String, package: Option<&Package>) -> Result<Self> {
        let body = parse::body(&xml, package)?;
        Ok(Self {
            xml,
            body,
            package: None,
            modified: false,
        })
    }

    /// Standalone document part. The caller owns relationship resolution and packaging.
    pub fn from_xml(xml: &str) -> Result<Self> {
        let body = parse::body(xml, None)?;
        Ok(Self {
            xml: xml.to_owned(),
            body,
            package: None,
            modified: false,
        })
    }

    pub fn blocks(&self) -> &[Block] {
        &self.body.blocks
    }

    pub fn xml(&self) -> &str {
        &self.xml
    }

    /// Return an independent DOCX copy, preserving the original media and relationships.
    pub fn save(&self) -> Result<Vec<u8>> {
        let package = self
            .package
            .as_ref()
            .ok_or(Invalid("standalone part has no package"))?;
        package.save(&self.xml, self.modified)
    }

    pub fn table(&self, block: usize) -> Result<&Table> {
        match self.blocks().get(block) {
            Some(Block::Table(t)) => Ok(t),
            _ => Err(Invalid("expected table")),
        }
    }

    pub fn paragraph(&self, block: usize) -> Result<&Paragraph> {
        match self.blocks().get(block) {
            Some(Block::Paragraph(p)) => Ok(p),
            _ => Err(Invalid("expected paragraph")),
        }
    }

    pub fn image(&self, id: u32) -> Result<&Image> {
        self.blocks()
            .iter()
            .find_map(|block| match block {
                Block::Paragraph(p) => p.images.iter().find(|image| image.id == id),
                Block::Table(_) => None,
            })
            .ok_or(Invalid("unknown image"))
    }
}
