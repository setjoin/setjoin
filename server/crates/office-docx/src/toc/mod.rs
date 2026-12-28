//! B05 heading navigation and complex TOC fields in independent DOCX copies.
//! All paragraph, section, field, and physical page indices are zero-based.
//! Display numbers follow the document's section numbering. See [Engine].

mod fields;
mod instruction;
mod outline;
mod source;

use std::collections::BTreeMap;
use std::ops::Range;

use crate::package::{self, DOCUMENT_PART, WML_NS};
use crate::pagination::{FontMetricsTable, LayoutConfig, LayoutDiagnostic, LayoutError};
use crate::{Limits, OpenError, ReadOnlyReason, SaveError};
use roxmltree::Node;

pub use instruction::{Instruction, MAX_INSTRUCTION_BYTES};

pub const MAX_HEADINGS: usize = 10_000;
pub const MAX_ENTRIES: usize = 20_000;
pub const MAX_PASSES: usize = 8;
pub const MAX_FIELDS: usize = 32;
pub const MAX_XML_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Open(OpenError),
    ReadOnly(Vec<ReadOnlyReason>),
    Save(SaveError),
    Layout(LayoutError),
    Instruction,
    Invalid { byte: usize, reason: &'static str },
    Limit(&'static str),
    DidNotConverge,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX TOC error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heading {
    pub text: String,
    pub level: u8,
    pub paragraph: usize,
    pub section: usize,
    pub page_index: usize,
    pub page_number: u32,
    /// None on inspection if no usable target exists. Refresh installs one.
    pub bookmark: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub paragraph: usize,
    pub text: String,
    pub level: Option<u8>,
    pub page_number: Option<u32>,
    pub hyperlink: Option<String>,
    pub page_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub instruction: Instruction,
    pub locked: bool,
    pub dirty: bool,
    pub paragraphs: Range<usize>,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    Locked,
    MissingTarget,
    BrokenTarget,
    ConflictingTargets,
    StaleEntry,
}

/// Exact source location in word/document.xml, before or after refresh
/// according to which report contains the diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub field: usize,
    pub paragraph: usize,
    pub byte: usize,
    pub target: Option<String>,
    pub problem: Problem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub headings: Vec<Heading>,
    pub fields: Vec<Field>,
    pub diagnostics: Vec<Diagnostic>,
    pub layout_diagnostics: Vec<LayoutDiagnostic>,
}

impl Report {
    pub fn by_bookmark(&self, name: &str) -> Option<&Heading> {
        self.headings
            .iter()
            .find(|h| h.bookmark.as_deref() == Some(name))
    }

    pub fn at(&self, section: usize, paragraph: usize) -> Option<&Heading> {
        self.headings
            .iter()
            .find(|h| h.section == section && h.paragraph == paragraph)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refreshed {
    pub docx: Vec<u8>,
    pub report: Report,
    /// Original locations, even for obsolete entries removed by the rebuild.
    pub input_diagnostics: Vec<Diagnostic>,
    pub passes: usize,
}

/// Style keys may be paragraph style IDs or display names. Field-local
/// mappings take priority over these caller defaults.
pub struct Engine {
    pub custom_styles: BTreeMap<String, u8>,
    pub metrics: FontMetricsTable,
    pub layout: LayoutConfig,
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            custom_styles: BTreeMap::new(),
            metrics: FontMetricsTable::synthetic(),
            layout: LayoutConfig::default(),
        }
    }
}

fn invalid(node: Node<'_, '_>, reason: &'static str) -> Error {
    Error::Invalid {
        byte: node.range().start,
        reason,
    }
}

fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children().find(|c| c.has_tag_name((WML_NS, name)))
}

fn attr<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attribute((WML_NS, name))
}

fn val<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    child(node, name).and_then(|c| attr(c, "val"))
}

struct Input {
    xml: String,
    styles: source::Styles,
}

impl Input {
    fn open(bytes: &[u8]) -> Result<Self> {
        let parts = package::inspect(bytes, &Limits::default(), package::InspectionMode::Toc)
            .map_err(Error::Open)?;
        let xml = parts.document_xml.ok_or(Error::ReadOnly(parts.reasons))?;
        let xml = String::from_utf8(xml).map_err(|_| Error::Open(OpenError::DocumentXmlNotUtf8))?;
        let styles = source::styles(parts.styles_xml.as_deref())?;
        Ok(Self { xml, styles })
    }
}

impl Engine {
    /// Inspect existing cached results without creating missing bookmarks.
    pub fn inspect(&self, bytes: &[u8]) -> Result<Report> {
        let input = Input::open(bytes)?;
        self.pass(&input, false).map(|(report, _)| report)
    }

    /// Prepend a new TOC to the document body and refresh the whole copy.
    pub fn insert(&self, bytes: &[u8], code: &str) -> Result<Refreshed> {
        self.rebuild(bytes, Some(Instruction::parse(code)?))
    }

    /// Refresh all unlocked TOCs and install heading targets. Return no copy
    /// unless the emitted XML is a fixed point of parsing, layout and rendering.
    pub fn refresh(&self, bytes: &[u8]) -> Result<Refreshed> {
        self.rebuild(bytes, None)
    }

    fn rebuild(&self, bytes: &[u8], insert: Option<Instruction>) -> Result<Refreshed> {
        let mut input = Input::open(bytes)?;
        let mut diagnostics = None;
        if let Some(instruction) = insert {
            diagnostics = Some(self.pass(&input, false)?.0.diagnostics);
            let doc = package::parse_xml(DOCUMENT_PART, &input.xml).map_err(Error::Open)?;
            let body = source::body(&doc)?;
            let raw = &input.xml[body.range()];
            let (open, tag) = crate::model::opening_tag(raw).ok_or(invalid(body, "body"))?;
            let empty = fields::render(&instruction, &[])?;
            let replacement = if raw.ends_with("/>") {
                format!("{open}{empty}</{tag}>")
            } else {
                format!("{open}{empty}{}", &raw[open.len()..])
            };
            input.xml.replace_range(body.range(), &replacement);
        }
        // Insertion already inspected and paginated the unmodified source.
        let first = if diagnostics.is_some() { 2 } else { 1 };
        for passes in first..=MAX_PASSES {
            let (report, next) = self.pass(&input, true)?;
            if next == input.xml {
                let docx = if passes == 1 {
                    bytes.to_vec()
                } else {
                    let copy =
                        crate::save::rewrite_package(bytes, next.as_bytes(), &Limits::default())
                            .map_err(Error::Save)?;
                    Input::open(&copy)?;
                    copy
                };
                return Ok(Refreshed {
                    docx,
                    input_diagnostics: diagnostics.unwrap_or_else(|| report.diagnostics.clone()),
                    report,
                    passes,
                });
            }
            diagnostics.get_or_insert(report.diagnostics);
            input.xml = next;
        }
        Err(Error::DidNotConverge)
    }

    fn pass(&self, input: &Input, write: bool) -> Result<(Report, String)> {
        if input.xml.len() > MAX_XML_BYTES || self.custom_styles.len() > 256 {
            return Err(Error::Limit("XML or style count"));
        }
        if self
            .custom_styles
            .iter()
            .any(|(id, level)| id.is_empty() || id.len() > 256 || !(1..=9).contains(level))
        {
            return Err(Error::Instruction);
        }
        let doc = package::parse_xml(DOCUMENT_PART, &input.xml).map_err(Error::Open)?;
        let body = source::body(&doc)?;
        let paragraphs = source::paragraphs(body)?;
        let hidden = source::hidden_runs(&paragraphs, &input.styles)?;
        let fields = fields::scan(&paragraphs, &hidden)?;
        outline::build(self, input, &paragraphs, fields, body, write, &hidden)
    }
}
