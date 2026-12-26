//! B02 deterministic CJK/Latin auto-pagination layout engine.
//!
//! This is a pure layout candidate slice for Word workflows: it owns fixed
//! font metrics, mixed CJK/Latin line breaking with Kinsoku shori, paragraph
//! spacing/indents, line spacing, widow/orphan and keep semantics, multi-section
//! page geometry, orientation, margins, headers/footers (first/even/odd) and
//! continuous or restarted page numbering with dynamic page/total fields.
//!
//! The engine is independent of native Microsoft Word rendering and is **not**
//! wired into any server binary, HTTP route, Drive flow or feature toggle. It
//! never inserts manual page breaks as a substitute for a missing font: absent
//! requested families are reported as structured [`MissingFont`] diagnostics
//! on [`Layout::diagnostics`] while measurement continues with an explicit
//! documented fallback. Real Word LTSC 2024 comparison remains unverified and
//! requires separately approved isolation.

mod diagnostics;
pub(crate) mod document;
pub(crate) mod engine;
mod font;
pub(crate) mod linebreak;
mod section;

pub use diagnostics::{LayoutDiagnostic, MissingFont};
pub(crate) use document::apply_properties;
pub use document::{
    Alignment, DocumentEditError, LayoutDocument, LayoutParagraph, LayoutRun, LineSpacing,
};
pub use engine::{
    HeaderFooterLayout, Layout, LayoutConfig, LayoutError, PageLayout, PageStartCause,
    ParagraphPlacement, PlacedLine, Rect,
};
pub use font::{
    synthetic_cjk_metrics, synthetic_latin_metrics, FontMetrics, FontMetricsTable, FontSlot,
    FontTableError, BUILTIN_FALLBACK_LABEL, SYNTHETIC_CJK_FONT, SYNTHETIC_LATIN_FONT,
};
pub use linebreak::{is_east_asian_wide, kinsoku_forbids_line_end, kinsoku_forbids_line_start};
pub use section::{
    HeaderFooterBinding, HeaderFooterContent, HeaderFooterSegment, HeaderFooterVariant, Margins,
    Orientation, PageDimensions, PageField, PageFieldValues, PageNumberStart, PageNumbering,
    PaperSize, Section,
};
