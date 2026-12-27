//! Opt-in style and long-document editor. Opening borrows the caller's package,
//! so every refusal leaves an exact preservation copy available to the caller.
//! Preview and apply both reopen the proposed ZIP before publishing any state.

mod admission;
mod edit;
mod numbering;
mod structure;
mod styles;

use std::collections::{BTreeMap, BTreeSet};

use crate::package::{DOCUMENT_PART, WML_NS as W};
use crate::{Limits, OpenError, SaveError};
use roxmltree::Node;

pub use edit::{Change, Target};
pub use numbering::{Level, ListInstance, ListItem, Numbering, Override};
pub use structure::{Columns, ContentControl, Paragraph, Section, Structure};
pub use styles::{Formatting, Kind, Style, Styles};

const STYLES: &str = "word/styles.xml";
const NUMBERING: &str = "word/numbering.xml";
const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Open(OpenError),
    Save(SaveError),
    Invalid(&'static str),
    Limit(&'static str),
    UnsafePart(String),
    Missing { kind: &'static str, id: String },
    InheritanceCycle(String),
    Locked,
}

fn missing(kind: &'static str, id: impl ToString) -> Error {
    Error::Missing {
        kind,
        id: id.to_string(),
    }
}

fn children<'a>(n: Node<'a, 'a>, name: &'static str) -> impl Iterator<Item = Node<'a, 'a>> {
    n.children().filter(move |c| c.has_tag_name((W, name)))
}

fn child<'a>(n: Node<'a, 'a>, name: &'static str) -> Result<Option<Node<'a, 'a>>> {
    let mut matches = children(n, name);
    let first = matches.next();
    if matches.next().is_some() {
        return Err(Error::Invalid(name));
    }
    Ok(first)
}

fn required<'a>(n: Node<'a, 'a>, name: &'static str) -> Result<Node<'a, 'a>> {
    child(n, name)?.ok_or(Error::Invalid(name))
}

fn attr<'a>(n: Node<'a, 'a>, name: &'static str) -> Result<&'a str> {
    n.attribute((W, name))
        .filter(|s| !s.is_empty())
        .ok_or(Error::Invalid(name))
}

fn value<'a>(n: Node<'a, 'a>, name: &'static str) -> Result<Option<&'a str>> {
    child(n, name)?.map(|c| attr(c, "val")).transpose()
}

fn number<T: std::str::FromStr>(s: &str) -> Result<T> {
    s.parse().map_err(|_| Error::Invalid("number"))
}

fn flag(s: &str) -> Result<bool> {
    match s {
        "1" | "true" | "on" => Ok(true),
        "0" | "false" | "off" => Ok(false),
        _ => Err(Error::Invalid("boolean")),
    }
}

#[derive(Debug)]
pub struct TemplateDocument {
    bytes: Vec<u8>,
    styles: Styles,
    numbering: Numbering,
    structure: Structure,
    undo: Vec<Vec<u8>>,
}

impl TemplateDocument {
    pub fn open(bytes: &[u8]) -> Result<Self> {
        let parts = admission::Parts::read(bytes)?;
        let styles = Styles::parse(&parts)?;
        let numbering = Numbering::parse(&parts, &styles)?;
        let structure = Structure::parse(&parts, &styles, &numbering)?;
        Ok(Self {
            bytes: bytes.to_vec(),
            styles,
            numbering,
            structure,
            undo: Vec::new(),
        })
    }

    pub fn styles(&self) -> &Styles {
        &self.styles
    }
    pub fn numbering(&self) -> &Numbering {
        &self.numbering
    }
    pub fn structure(&self) -> &Structure {
        &self.structure
    }

    /// Exact last validated package, including unchanged parts and metadata.
    pub fn save(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Return an independent, fully resolved candidate without edit history.
    pub fn preview(&self, change: Change<'_>) -> Result<Self> {
        let (part, xml) = edit::replacement(&self.bytes, change)?;
        let bytes =
            crate::save::rewrite_part(&self.bytes, part, xml.as_bytes(), &Limits::default())
                .map_err(Error::Save)?;
        Self::open(&bytes)
    }

    /// Retain the most recent eight predecessors within a 32 MiB undo budget.
    pub fn apply(&mut self, change: Change<'_>) -> Result<()> {
        let candidate = self.preview(change)?;
        let previous = std::mem::replace(self, candidate);
        self.undo = previous.undo;
        self.undo.push(previous.bytes);
        while self.undo.len() > 8
            || self.undo.iter().map(Vec::len).sum::<usize>() > Limits::default().max_package_bytes
        {
            self.undo.remove(0);
        }
        Ok(())
    }

    pub fn undo(&mut self) -> Result<bool> {
        let Some(bytes) = self.undo.last() else {
            return Ok(false);
        };
        let mut restored = Self::open(bytes)?;
        self.undo.pop();
        restored.undo = std::mem::take(&mut self.undo);
        *self = restored;
        Ok(true)
    }
}
