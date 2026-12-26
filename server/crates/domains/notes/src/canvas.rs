//! In-memory page layout. Only geometry and stable references survive a save.
//! The trusted host supplies current content and permissions for each projection.
#![forbid(unsafe_code)]

use crate::canonical::{collapse_ws, normalize_search_query, NotesError};
pub use crate::ink::SearchTarget as Source;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CanvasError {
    InvalidPage,
    InvalidZoom,
    InvalidBounds,
    DuplicateBlock,
    MissingBlock,
}

impl fmt::Display for CanvasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPage => "a mail reference cannot identify a page",
            Self::InvalidZoom => "zoom must be positive",
            Self::InvalidBounds => "block dimensions must be positive",
            Self::DuplicateBlock => "duplicate block ID",
            Self::MissingBlock => "unknown block ID",
        })
    }
}

impl std::error::Error for CanvasError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rect<T> {
    pub x: T,
    pub y: T,
    pub width: T,
    pub height: T,
}

/// Pan is a screen-space translation applied after scaling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Viewport {
    pub zoom_percent: u16,
    pub pan_x: i32,
    pub pan_y: i32,
}

impl Default for Viewport {
    fn default() -> Self {
        Self {
            zoom_percent: 100,
            pan_x: 0,
            pan_y: 0,
        }
    }
}

impl Viewport {
    /// Screen coordinates are disposable. Never round them back into the layout.
    pub fn project(self, bounds: Rect<i32>) -> Rect<f64> {
        let scale = f64::from(self.zoom_percent) / 100.0;
        Rect {
            x: f64::from(bounds.x) * scale + f64::from(self.pan_x),
            y: f64::from(bounds.y) * scale + f64::from(self.pan_y),
            width: f64::from(bounds.width) * scale,
            height: f64::from(bounds.height) * scale,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Link {
    Block(u64),
    Page(Source),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Block {
    pub id: u64,
    /// Identity of the exact item, including its permission namespace.
    pub source: Source,
    pub bounds: Rect<i32>,
    pub layer: i32,
    pub link: Option<Link>,
}

/// Trusted storage input. Contains unfiltered references, never client output.
#[derive(Clone, Eq, PartialEq)]
pub struct Layout {
    pub page: Source,
    pub viewport: Viewport,
    pub blocks: Vec<Block>,
}

/// A single independently authorized item. Keep quotations from other sources
/// in their own blocks. Printout entries include blank pages in file order.
#[derive(Debug, Eq, PartialEq)]
pub enum Content {
    Text(String),
    Table(Vec<Vec<String>>),
    Image {
        alt_text: String,
        recognized_text: Option<String>,
    },
    Printout(Vec<String>),
}

/// Bind both lookups to the verified viewer for this operation. Return false
/// or None on failure. Mail requires current Notes AND mail access. Resolve
/// shared copies under their own IDs, without falling back to the original.
pub trait Access {
    fn can_read_page(&self, page: Source) -> bool;
    fn resolve(&self, source: Source) -> Option<&Content>;
}

#[derive(Debug, Eq, PartialEq)]
pub struct VisibleBlock<'a> {
    pub block: Block,
    pub content: &'a Content,
}

impl VisibleBlock<'_> {
    fn filter_link(&mut self, access: &impl Access, visible: impl FnOnce(u64) -> bool) {
        self.block.link = self.block.link.filter(|link| match *link {
            Link::Block(id) => visible(id),
            Link::Page(page) => access.can_read_page(page),
        });
    }
}

/// Cell coordinates and file page numbers are one-based.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Part {
    Text,
    Cell { row: usize, column: usize },
    Image,
    PrintoutPage(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hit {
    pub block_id: u64,
    pub source: Source,
    pub part: Part,
}

pub struct Canvas {
    page: Source,
    viewport: Viewport,
    blocks: BTreeMap<u64, Block>,
}

impl Canvas {
    /// Validate links after indexing all blocks so forward links are legal.
    pub fn open(layout: Layout) -> Result<Self, CanvasError> {
        if matches!(layout.page, Source::EmailReference(_)) {
            return Err(CanvasError::InvalidPage);
        }
        let mut canvas = Self {
            page: layout.page,
            viewport: Viewport::default(),
            blocks: BTreeMap::new(),
        };
        canvas.set_viewport(layout.viewport)?;
        for block in layout.blocks {
            if block.bounds.width <= 0 || block.bounds.height <= 0 {
                return Err(CanvasError::InvalidBounds);
            }
            if canvas.blocks.insert(block.id, block).is_some() {
                return Err(CanvasError::DuplicateBlock);
            }
        }
        for block in canvas.blocks.values() {
            match block.link {
                Some(Link::Page(Source::EmailReference(_))) => {
                    return Err(CanvasError::InvalidPage);
                }
                Some(Link::Block(id)) if !canvas.blocks.contains_key(&id) => {
                    return Err(CanvasError::MissingBlock);
                }
                _ => {}
            }
        }
        Ok(canvas)
    }

    /// Storage only. Canonical ID order is independent of paint and reading order.
    pub fn snapshot(&self) -> Layout {
        Layout {
            page: self.page,
            viewport: self.viewport,
            blocks: self.blocks.values().copied().collect(),
        }
    }

    pub fn viewport(&self) -> Viewport {
        self.viewport
    }

    pub fn set_viewport(&mut self, viewport: Viewport) -> Result<(), CanvasError> {
        if viewport.zoom_percent == 0 {
            return Err(CanvasError::InvalidZoom);
        }
        self.viewport = viewport;
        Ok(())
    }

    /// Absolute document coordinates, independent of the current viewport.
    pub fn move_block(&mut self, id: u64, x: i32, y: i32) -> Result<(), CanvasError> {
        let block = self.blocks.get_mut(&id).ok_or(CanvasError::MissingBlock)?;
        block.bounds.x = x;
        block.bounds.y = y;
        Ok(())
    }

    pub fn set_layer(&mut self, id: u64, layer: i32) -> Result<(), CanvasError> {
        let block = self.blocks.get_mut(&id).ok_or(CanvasError::MissingBlock)?;
        block.layer = layer;
        Ok(())
    }

    fn visible<'a>(&self, access: &'a impl Access) -> Vec<VisibleBlock<'a>> {
        if !access.can_read_page(self.page) {
            return Vec::new();
        }
        let mut visible = Vec::new();
        let mut ids = BTreeSet::new();
        for &block in self.blocks.values() {
            if let Some(content) = access.resolve(block.source) {
                ids.insert(block.id);
                visible.push(VisibleBlock { block, content });
            }
        }
        // Check local links against the exact set included in this projection.
        for item in &mut visible {
            item.filter_link(access, |id| ids.contains(&id));
        }
        visible
    }

    /// Keyboard and screen-reader traversal share top, left, stable ID order.
    pub fn reading_order<'a>(&self, access: &'a impl Access) -> Vec<VisibleBlock<'a>> {
        let mut items = self.visible(access);
        items.sort_unstable_by_key(|item| {
            let block = item.block;
            (block.bounds.y, block.bounds.x, block.id)
        });
        items
    }

    /// Back to front. Overlap never changes keyboard traversal.
    pub fn paint_order<'a>(&self, access: &'a impl Access) -> Vec<VisibleBlock<'a>> {
        let mut items = self.visible(access);
        items.sort_unstable_by_key(|item| (item.block.layer, item.block.id));
        items
    }

    /// Re-resolve at export time, even if a prior view is still available.
    pub fn export<'a>(&self, access: &'a impl Access) -> Vec<VisibleBlock<'a>> {
        self.reading_order(access)
    }

    /// Resolve a saved hit or an item without searchable text under current rights.
    pub fn locate<'a>(&self, id: u64, access: &'a impl Access) -> Option<VisibleBlock<'a>> {
        if !access.can_read_page(self.page) {
            return None;
        }
        let block = *self.blocks.get(&id)?;
        let content = access.resolve(block.source)?;
        let mut item = VisibleBlock { block, content };
        item.filter_link(access, |target| {
            self.blocks
                .get(&target)
                .and_then(|linked| access.resolve(linked.source))
                .is_some()
        });
        Some(item)
    }

    /// One result per matching part, in reading order, then row-major or
    /// file order. Matching never crosses cell, page or source boundaries.
    pub fn search(&self, query: &str, access: &impl Access) -> Result<Vec<Hit>, NotesError> {
        let needle = search_key(&normalize_search_query(query)?);
        let matches = |text: &str| search_key(text).contains(&needle);
        let mut hits = Vec::new();
        for VisibleBlock { block, content } in self.reading_order(access) {
            let mut record = |part| {
                hits.push(Hit {
                    block_id: block.id,
                    source: block.source,
                    part,
                });
            };
            match content {
                Content::Text(text) => {
                    if matches(text) {
                        record(Part::Text);
                    }
                }
                Content::Table(rows) => {
                    for (row, cells) in rows.iter().enumerate() {
                        for (column, cell) in cells.iter().enumerate() {
                            if matches(cell) {
                                record(Part::Cell {
                                    row: row + 1,
                                    column: column + 1,
                                });
                            }
                        }
                    }
                }
                Content::Image {
                    alt_text,
                    recognized_text,
                } => {
                    if matches(alt_text) || recognized_text.as_deref().is_some_and(matches) {
                        record(Part::Image);
                    }
                }
                Content::Printout(pages) => {
                    for (index, text) in pages.iter().enumerate() {
                        if matches(text) {
                            record(Part::PrintoutPage(index + 1));
                        }
                    }
                }
            }
        }
        Ok(hits)
    }
}

fn search_key(text: &str) -> String {
    collapse_ws(&text.nfc().collect::<String>()).to_lowercase()
}
