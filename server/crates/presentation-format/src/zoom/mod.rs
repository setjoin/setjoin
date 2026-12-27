//! D11 nonlinear slideshow navigation. Zoom is not part of the slide-transition
//! catalog. Only the slideshow controller renders slides and routes private frames.
//! Links and return frames retain identities, never deck offsets or slide content.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

use crate::{SectionSnapshot, SlideId, SlideshowDeck, SlideshowError};

mod index;
mod navigation;

use index::Index;
pub use navigation::{ZoomNavigator, ZoomReturn};

/// Matches the editable package's slide limit. Also caps section and summary counts.
pub const MAX_ZOOM_ITEMS: usize = 1000;
pub const MAX_ZOOM_DEPTH: usize = 32;
pub const MAX_SECTION_ID_BYTES: usize = 256;

/// A summary is hosted on a slide. A section uses the exact p14:section/@id,
/// independent of its name, ordinal and first slide.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ZoomTarget {
    Summary(SlideId),
    Section(String),
    Slide(SlideId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoomLink {
    pub target: ZoomTarget,
    pub return_to_zoom: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoomError {
    Slideshow(SlideshowError),
    ItemLimit,
    StackFull,
    EmptySummary,
    DuplicateTarget,
    UnlistedTarget,
    WrongSummary { expected: SlideId, current: SlideId },
    DuplicateSlide(SlideId),
    MissingSlide(SlideId),
    HiddenSlide(SlideId),
    InvalidSectionId,
    DuplicateSection(String),
    MissingSection(String),
    NoVisibleSectionSlides(String),
    InvalidSectionOrder,
    OutsideTarget(SlideId),
}

impl From<SlideshowError> for ZoomError {
    fn from(error: SlideshowError) -> Self {
        Self::Slideshow(error)
    }
}

impl fmt::Display for ZoomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Slideshow(error) => error.fmt(f),
            Self::ItemLimit => write!(f, "Zoom exceeds {MAX_ZOOM_ITEMS} items"),
            Self::StackFull => write!(f, "Zoom nesting exceeds {MAX_ZOOM_DEPTH} levels"),
            Self::EmptySummary => f.write_str("summary has no targets"),
            Self::DuplicateTarget => f.write_str("duplicate summary target"),
            Self::UnlistedTarget => f.write_str("target is absent from this summary"),
            Self::WrongSummary { expected, current } => {
                write!(
                    f,
                    "summary belongs to slide {expected}, current slide is {current}"
                )
            }
            Self::DuplicateSlide(id) => write!(f, "duplicate slide {id}"),
            Self::MissingSlide(id) => write!(f, "missing slide {id}"),
            Self::HiddenSlide(id) => write!(f, "hidden slide {id}"),
            Self::InvalidSectionId => f.write_str("section ID is blank or too long"),
            Self::DuplicateSection(id) => write!(f, "duplicate section {id:?}"),
            Self::MissingSection(id) => write!(f, "missing section {id:?}"),
            Self::NoVisibleSectionSlides(id) => write!(f, "section {id:?} has no visible slides"),
            Self::InvalidSectionOrder => f.write_str("sections must partition the deck in order"),
            Self::OutsideTarget(id) => write!(f, "slide {id} is outside the active Zoom target"),
        }
    }
}

impl std::error::Error for ZoomError {}

/// Authored tile order survives deck edits. Selection is by target identity so
/// a disabled or removed tile can never redirect a click to its neighbor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryZoom {
    pub slide_id: SlideId,
    items: Vec<ZoomLink>,
}

/// Keep the clickable identity even when there is no visible destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryTile<'a> {
    pub target: &'a ZoomTarget,
    pub destination: Result<SlideId, ZoomError>,
}

impl SummaryZoom {
    pub fn new(slide_id: SlideId, items: Vec<ZoomLink>) -> Result<Self, ZoomError> {
        if items.is_empty() {
            return Err(ZoomError::EmptySummary);
        }
        if items.len() > MAX_ZOOM_ITEMS {
            return Err(ZoomError::ItemLimit);
        }
        let mut seen = BTreeSet::new();
        for item in &items {
            if let ZoomTarget::Section(id) = &item.target {
                index::check_section_id(id)?;
            }
            if !seen.insert(&item.target) {
                return Err(ZoomError::DuplicateTarget);
            }
        }
        Ok(Self { slide_id, items })
    }

    pub fn items(&self) -> &[ZoomLink] {
        &self.items
    }

    /// One public destination ID or diagnostic per tile, in authored order.
    /// No slide data, speaker notes or presenter previews are retained.
    pub fn project(
        &self,
        deck: &SlideshowDeck,
        sections: &[SectionSnapshot],
    ) -> Result<Vec<SummaryTile<'_>>, ZoomError> {
        let index = Index::new(deck, sections)?;
        index.visible(self.slide_id)?;
        Ok(self
            .items
            .iter()
            .map(|link| SummaryTile {
                target: &link.target,
                destination: index.resolve(&link.target),
            })
            .collect())
    }
}
