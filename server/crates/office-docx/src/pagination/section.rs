//! Section geometry, headers/footers and page numbering for the B02 pagination
//! engine.
//!
//! All geometry is in twips (1/20 pt). Orientation resolves a paper size into
//! physical dimensions deterministically: portrait uses `(short, long)`,
//! landscape uses `(long, short)`. Header/footer heights reserve space in the
//! body content area, so a tall header or footer shrinks the body without a
//! separate layout pass.

use std::fmt;

/// Physical page orientation. [`PaperSize::resolve`] swaps the paper's long and
/// short edges for landscape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orientation {
    /// Short edge horizontal, long edge vertical.
    Portrait,
    /// Long edge horizontal, short edge vertical.
    Landscape,
}

impl Orientation {
    /// Stable machine-readable name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Portrait => "portrait",
            Self::Landscape => "landscape",
        }
    }
}

impl fmt::Display for Orientation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Physical page dimensions in twips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageDimensions {
    /// Horizontal extent in twips.
    pub width_twips: i32,
    /// Vertical extent in twips.
    pub height_twips: i32,
}

impl PageDimensions {
    /// Construct explicit dimensions.
    pub const fn new(width_twips: i32, height_twips: i32) -> Self {
        Self {
            width_twips,
            height_twips,
        }
    }

    /// A4 portrait (210 x 297 mm, 11906 x 16838 twips).
    pub const A4_PORTRAIT: Self = Self::new(11906, 16838);
    /// US Letter portrait (8.5 x 11 in, 12240 x 15840 twips).
    pub const LETTER_PORTRAIT: Self = Self::new(12240, 15840);
}

/// Nominal paper size. `Custom` carries the paper's two edges; orientation
/// normalizes them to short/long just like the standard sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaperSize {
    /// ISO A4.
    A4,
    /// US Letter.
    Letter,
    /// Custom paper with its declared edge lengths in twips.
    Custom {
        /// One declared edge in twips.
        width_twips: i32,
        /// The other declared edge in twips.
        height_twips: i32,
    },
}

impl PaperSize {
    /// Resolve this paper into physical page dimensions for `orientation`.
    ///
    /// Portrait returns `(min(width, height), max(width, height))`; landscape
    /// returns `(max(width, height), min(width, height))`. This keeps a paper
    /// swap deterministic even when a custom `w:pgSz` already lists landscape
    /// dimensions.
    pub fn resolve(self, orientation: Orientation) -> PageDimensions {
        let (first, second) = match self {
            Self::A4 => (
                PageDimensions::A4_PORTRAIT.width_twips,
                PageDimensions::A4_PORTRAIT.height_twips,
            ),
            Self::Letter => (
                PageDimensions::LETTER_PORTRAIT.width_twips,
                PageDimensions::LETTER_PORTRAIT.height_twips,
            ),
            Self::Custom {
                width_twips,
                height_twips,
            } => (width_twips, height_twips),
        };
        let (short, long) = if first <= second {
            (first, second)
        } else {
            (second, first)
        };
        match orientation {
            Orientation::Portrait => PageDimensions::new(short, long),
            Orientation::Landscape => PageDimensions::new(long, short),
        }
    }
}

/// Page margins in twips. Distances are measured from the page edge inward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Margins {
    /// Distance from the top page edge to the body content rectangle.
    pub top_twips: i32,
    /// Distance from the right page edge to the body content rectangle.
    pub right_twips: i32,
    /// Distance from the bottom page edge to the body content rectangle.
    pub bottom_twips: i32,
    /// Distance from the left page edge to the body content rectangle.
    pub left_twips: i32,
}

impl Margins {
    /// Equal margins on all four edges.
    pub const fn all(twips: i32) -> Self {
        Self {
            top_twips: twips,
            right_twips: twips,
            bottom_twips: twips,
            left_twips: twips,
        }
    }

    /// Explicit margins.
    pub const fn new(top_twips: i32, right_twips: i32, bottom_twips: i32, left_twips: i32) -> Self {
        Self {
            top_twips,
            right_twips,
            bottom_twips,
            left_twips,
        }
    }
}

impl Default for Margins {
    fn default() -> Self {
        Self::all(1440)
    }
}

/// How a section starts its displayed page numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageNumberStart {
    /// Continue one past the previous section's last displayed number (the
    /// first section starts at 1).
    Continue,
    /// Restart displayed numbering at this value, including zero.
    StartAt(u32),
}

/// Page numbering policy attached to a [`Section`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageNumbering {
    /// First displayed number of the section.
    pub start: PageNumberStart,
}

impl PageNumbering {
    /// Continue numbering from the previous section.
    pub const fn continue_previous() -> Self {
        Self {
            start: PageNumberStart::Continue,
        }
    }

    /// Restart displayed numbering at `start`. Section positions still begin at one.
    pub const fn start_at(start: u32) -> Self {
        Self {
            start: PageNumberStart::StartAt(start),
        }
    }
}

impl Default for PageNumbering {
    fn default() -> Self {
        Self::continue_previous()
    }
}

/// Dynamic page field usable in header/footer content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageField {
    /// Displayed page number (respecting section restarts).
    PageNumber,
    /// Total pages in the whole document.
    TotalPages,
    /// One-based page position within the current section.
    SectionPageNumber,
    /// Total pages in the current section.
    SectionPages,
}

impl PageField {
    /// Resolve this field against a page's final field values.
    pub fn resolve(self, values: &PageFieldValues) -> u32 {
        match self {
            Self::PageNumber => values.page_number,
            Self::TotalPages => values.total_pages,
            Self::SectionPageNumber => values.section_page_number,
            Self::SectionPages => values.section_pages,
        }
    }
}

/// Final values available when rendering header/footer fields for one page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFieldValues {
    /// Displayed page number for the page.
    pub page_number: u32,
    /// Total pages in the document.
    pub total_pages: u32,
    /// One-based position of the page within its section.
    pub section_page_number: u32,
    /// Total pages in the page's section.
    pub section_pages: u32,
}

/// One segment of header/footer content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderFooterSegment {
    /// Literal text.
    Text(String),
    /// Dynamic page field resolved after final pagination.
    Field(PageField),
}

/// Header or footer content: ordered literal text and dynamic page fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderFooterContent {
    segments: Vec<HeaderFooterSegment>,
}

impl HeaderFooterContent {
    /// Empty content.
    pub fn new() -> Self {
        Self::default()
    }

    /// Literal-only content.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            segments: vec![HeaderFooterSegment::Text(text.into())],
        }
    }

    /// One dynamic field.
    pub fn field(field: PageField) -> Self {
        Self {
            segments: vec![HeaderFooterSegment::Field(field)],
        }
    }

    /// The common `page / total` footer.
    pub fn page_of_total() -> Self {
        Self::field(PageField::PageNumber)
            .with_text(" / ")
            .with_field(PageField::TotalPages)
    }

    /// Append literal text and return `self`.
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.segments.push(HeaderFooterSegment::Text(text.into()));
        self
    }

    /// Append a dynamic field and return `self`.
    pub fn with_field(mut self, field: PageField) -> Self {
        self.segments.push(HeaderFooterSegment::Field(field));
        self
    }

    /// Segments in authored order.
    pub fn segments(&self) -> &[HeaderFooterSegment] {
        &self.segments
    }

    /// Render all fields for one page. Field values are decimal without
    /// padding or locale formatting.
    pub fn render(&self, values: &PageFieldValues) -> String {
        let mut out = String::new();
        for segment in &self.segments {
            match segment {
                HeaderFooterSegment::Text(text) => out.push_str(text),
                HeaderFooterSegment::Field(field) => {
                    out.push_str(&field.resolve(values).to_string())
                }
            }
        }
        out
    }
}

/// Distinct header/footer binding slots. Word calls the default binding the
/// odd-page header/footer; `even` applies only when the section enables
/// different odd/even headers; `first` applies only when the section enables a
/// different first page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderFooterVariant {
    /// First page of a section with different-first-page enabled.
    First,
    /// Even-numbered page with different-odd/even enabled.
    Even,
    /// Default odd-page binding. Used for every page when the matching
    /// distinct-binding flag is off. When `different_first_page` or
    /// `different_odd_even` is enabled and the matching first/even binding is
    /// absent, that page intentionally renders blank instead of falling back
    /// here.
    Odd,
}

impl HeaderFooterVariant {
    /// Stable machine-readable name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Even => "even",
            Self::Odd => "odd",
        }
    }
}

/// Three-slot header or footer binding for one section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderFooterBinding {
    /// Default (odd-page) binding.
    pub odd: Option<HeaderFooterContent>,
    /// Even-page binding.
    pub even: Option<HeaderFooterContent>,
    /// First-page-of-section binding.
    pub first: Option<HeaderFooterContent>,
}

impl HeaderFooterBinding {
    /// Empty binding.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the default/odd binding.
    pub fn with_odd(mut self, content: HeaderFooterContent) -> Self {
        self.odd = Some(content);
        self
    }

    /// Set the even binding.
    pub fn with_even(mut self, content: HeaderFooterContent) -> Self {
        self.even = Some(content);
        self
    }

    /// Set the first-page binding.
    pub fn with_first(mut self, content: HeaderFooterContent) -> Self {
        self.first = Some(content);
        self
    }
}

/// Complete section layout properties. Construct with [`Section::a4`] or
/// [`Section::new`] and override public fields or builder methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Nominal paper size. Resolved with `orientation`.
    pub paper_size: PaperSize,
    /// Portrait or landscape.
    pub orientation: Orientation,
    /// Page margins.
    pub margins: Margins,
    /// Distance from the top page edge to the top of the header box.
    pub header_distance_twips: i32,
    /// Distance from the bottom page edge to the bottom of the footer box.
    pub footer_distance_twips: i32,
    /// Reserved header box height. A header box that reaches below the top
    /// margin expands the body's top boundary.
    pub header_height_twips: i32,
    /// Reserved footer box height. A footer box that reaches above the bottom
    /// margin expands the body's bottom boundary.
    pub footer_height_twips: i32,
    /// Bind the first page of the section separately.
    /// When enabled and no first binding is present, the first page renders
    /// blank rather than falling back to the odd binding.
    pub different_first_page: bool,
    /// Bind even pages separately from odd pages.
    /// When enabled and no even binding is present, even pages render blank
    /// rather than falling back to the odd binding.
    pub different_odd_even: bool,
    /// Header bindings.
    pub headers: HeaderFooterBinding,
    /// Footer bindings.
    pub footers: HeaderFooterBinding,
    /// Page numbering policy.
    pub page_numbering: PageNumbering,
}

impl Section {
    /// A4 portrait with 1440-twip margins, 720-twip header/footer distances
    /// and heights, continuous numbering, and no header/footer content.
    pub fn a4() -> Self {
        Self::new(PaperSize::A4, Orientation::Portrait)
    }

    /// US Letter portrait with the same defaults as [`Section::a4`].
    pub fn letter() -> Self {
        Self::new(PaperSize::Letter, Orientation::Portrait)
    }

    /// A section with the given paper/orientation and default margins,
    /// header/footer distances/heights and continuous numbering.
    pub fn new(paper_size: PaperSize, orientation: Orientation) -> Self {
        Self {
            paper_size,
            orientation,
            margins: Margins::default(),
            header_distance_twips: 720,
            footer_distance_twips: 720,
            header_height_twips: 720,
            footer_height_twips: 720,
            different_first_page: false,
            different_odd_even: false,
            headers: HeaderFooterBinding::default(),
            footers: HeaderFooterBinding::default(),
            page_numbering: PageNumbering::default(),
        }
    }

    /// Set the orientation and return `self`.
    pub fn with_orientation(mut self, orientation: Orientation) -> Self {
        self.orientation = orientation;
        self
    }

    /// Set the margins and return `self`.
    pub fn with_margins(mut self, margins: Margins) -> Self {
        self.margins = margins;
        self
    }

    /// Set header/footer heights in twips.
    pub fn with_header_footer_heights(
        mut self,
        header_height_twips: i32,
        footer_height_twips: i32,
    ) -> Self {
        self.header_height_twips = header_height_twips;
        self.footer_height_twips = footer_height_twips;
        self
    }

    /// Set header/footer distances from the page edge in twips.
    pub fn with_header_footer_distances(
        mut self,
        header_distance_twips: i32,
        footer_distance_twips: i32,
    ) -> Self {
        self.header_distance_twips = header_distance_twips;
        self.footer_distance_twips = footer_distance_twips;
        self
    }

    /// Enable or disable the distinct first-page binding.
    pub fn with_different_first_page(mut self, enabled: bool) -> Self {
        self.different_first_page = enabled;
        self
    }

    /// Enable or disable distinct even/odd bindings.
    pub fn with_different_odd_even(mut self, enabled: bool) -> Self {
        self.different_odd_even = enabled;
        self
    }

    /// Set header bindings.
    pub fn with_headers(mut self, headers: HeaderFooterBinding) -> Self {
        self.headers = headers;
        self
    }

    /// Set footer bindings.
    pub fn with_footers(mut self, footers: HeaderFooterBinding) -> Self {
        self.footers = footers;
        self
    }

    /// Set page numbering.
    pub fn with_page_numbering(mut self, page_numbering: PageNumbering) -> Self {
        self.page_numbering = page_numbering;
        self
    }

    /// Physical page dimensions after applying `orientation`.
    pub fn page_dimensions(&self) -> PageDimensions {
        self.paper_size.resolve(self.orientation)
    }
}

impl Default for Section {
    fn default() -> Self {
        Self::a4()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orientation_swaps_paper_edges_and_custom_dimensions() {
        assert_eq!(
            PaperSize::A4.resolve(Orientation::Portrait),
            PageDimensions::new(11906, 16838)
        );
        assert_eq!(
            PaperSize::A4.resolve(Orientation::Landscape),
            PageDimensions::new(16838, 11906)
        );
        assert_eq!(
            PaperSize::Letter.resolve(Orientation::Landscape),
            PageDimensions::new(15840, 12240)
        );
        assert_eq!(
            PaperSize::Custom {
                width_twips: 5000,
                height_twips: 3000
            }
            .resolve(Orientation::Portrait),
            PageDimensions::new(3000, 5000)
        );
        assert_eq!(
            PaperSize::Custom {
                width_twips: 5000,
                height_twips: 3000
            }
            .resolve(Orientation::Landscape),
            PageDimensions::new(5000, 3000)
        );
    }

    #[test]
    fn header_footer_content_renders_fields_in_order() {
        let content = HeaderFooterContent::text("Page ")
            .with_field(PageField::PageNumber)
            .with_text(" of ")
            .with_field(PageField::TotalPages)
            .with_text(" (section ")
            .with_field(PageField::SectionPageNumber)
            .with_text("/")
            .with_field(PageField::SectionPages)
            .with_text(")");
        let values = PageFieldValues {
            page_number: 7,
            total_pages: 9,
            section_page_number: 2,
            section_pages: 3,
        };
        assert_eq!(content.render(&values), "Page 7 of 9 (section 2/3)");
        assert_eq!(
            HeaderFooterContent::page_of_total().render(&values),
            "7 / 9"
        );
        assert_eq!(HeaderFooterContent::new().render(&values), "");
    }
}
