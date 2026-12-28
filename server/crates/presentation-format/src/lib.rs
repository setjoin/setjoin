//! Setjoin-owned PresentationML (`.pptx`) package seam: the first narrow,
//! independent editing slice from [#996](https://github.com/setjoin/setjoin/issues/996).
//!
//! The crate is a pure library. It has no database, authentication, migration,
//! runtime, network or file-system dependency. It does not run PowerPoint or
//! claim native PowerPoint round-trip qualification: native re-open, playback,
//! timing, media and dual-screen hardware behavior remain separate acceptance
//! work.
//!
//! In addition to the editable `.pptx` slice, the crate exposes a pure
//! slideshow session controller ([`SlideshowController`]) with fail-closed
//! dual-screen privacy separation: [`AudienceFrame`] structurally cannot carry
//! speaker notes, presenter timer, next-slide preview or private presenter
//! metadata, while [`PresenterFrame`] carries those presenter-only fields.
//!
//! # Narrow slice contract
//!
//! [`open`] returns an [`OpenOutcome`]. Only [`OpenOutcome::Editable`] carries a
//! [`PresentationDocument`]; every other input returns [`ReadOnlyPresentation`]
//! with the **unchanged original bytes**, their SHA-256, and one or more
//! [`ReadOnlyReason`]s. A caller therefore cannot reach a write path for an
//! unsupported original, and the original is always recoverable.
//! [Embedded media inspection](media::inspect) uses a separate read-only path.
//!
//! The editable slice deliberately covers a small, auditable subset of a
//! macro-free `.pptx` package:
//!
//! * slides made of `p:sp` text shapes (ordinary text boxes or shapes bound to
//!   a text placeholder via `p:ph`) and an optional solid/gradient/theme
//!   background; no non-text placeholder roles, pictures, groups, tables,
//!   charts, media, SmartArt, comments, notes or OLE objects;
//! * one optional slide transition, including spatial and complex effects.
//!   Opaque transition markup is preserved and refused by slideshow preflight;
//! * an independent [object animation timeline](animation) with shape triggers;
//! * slide layouts, one or more slide masters, themes, presentation properties,
//!   view properties, table styles, core properties and app properties that are
//!   preserved byte-for-byte (a layout's content placeholders can seed a new
//!   slide; its bytes are never rewritten);
//! * optional PowerPoint 2010 sections (`p14:sectionLst`) that partition the
//!   slide list in display order;
//! * a hidden flag (`show` on `p:sld`), slide order, stable slide IDs
//!   (`p:sldId/@id`), and stable object IDs and names (`p:cNvPr/@id`,
//!   `p:cNvPr/@name`).
//!
//! Supported edits are [`PresentationDocument::add_slide`] (materializing the
//! first slide's layout content placeholders when they are text `p:sp`
//! shapes, otherwise one text box), [`PresentationDocument::duplicate_slide`],
//! [`PresentationDocument::move_slide`],
//! [`PresentationDocument::set_slide_hidden`] and
//! [`PresentationDocument::set_paragraph_text`] (one simple run or the first
//! run of an empty paragraph) plus
//! [`PresentationDocument::set_paragraph_runs`] (one text per existing plain
//! run, preserving each run's formatting and placeholder binding).
//! [`PresentationDocument::undo`] and [`PresentationDocument::redo`] restore
//! complete package revisions, so slide relationships, section membership,
//! content types and identities move together.
//!
//! Everything outside the slice is refused **before** any write as read-only;
//! see the crate `DOX.md` for the complete gate list and residual limits.
//!
//! # Example
//!
//! ```no_run
//! use setjoin_presentation_format::{
//!     open, OpenOutcome, ObjectId, SlideId,
//! };
//!
//! let bytes = std::fs::read("synthetic.pptx").expect("fixture bytes");
//! match open(bytes) {
//!     OpenOutcome::Editable(mut deck) => {
//!         let new_slide = deck.add_slide().expect("slide id space");
//!         deck.set_paragraph_text(new_slide, ObjectId(2), 0, "Agenda")
//!             .expect("simple paragraph");
//!         let saved = deck.to_bytes().expect("ZIP output");
//!         assert_eq!(deck.original_bytes(), &std::fs::read("synthetic.pptx").unwrap());
//!         let _ = saved;
//!         let _ = SlideId(256);
//!     }
//!     OpenOutcome::ReadOnly(read_only) => {
//!         // Keep `read_only.original_bytes()` and show `read_only.reasons()`.
//!         assert!(!read_only.reasons().is_empty());
//!     }
//! }
//! ```
#![forbid(unsafe_code)]

pub mod a11y_deck_audit;
pub mod anim_timing_guard;
pub mod animation;
pub mod animation_timeline;
mod archive;
pub use archive::MAX_ARCHIVE_BYTES;
pub mod compat_365;
mod complex_transition;
mod complex_transition_render;
#[cfg(test)]
mod complex_transition_tests;
pub mod courseware;
pub mod deck_playback_facade;
mod document;
pub mod embedded_media_guard;
pub mod ltsc_2024_transitions;
pub mod master_layout;
pub mod master_layout_bind;
mod master_package;
pub mod master_theme;
pub mod media;
mod model;
pub mod morph;
pub mod notes_handout;
pub mod objects;
mod ooxml;
pub mod playback_guard;
pub mod presenter_notes_isolator;
pub mod review;
mod slide;
pub mod slide_diff;
pub mod slide_sorter_ops;
pub mod slideset_compat_gate;
mod slideshow;
mod spatial;
mod spatial_render;
pub mod speaker_coach_metrics;
pub mod terminal;
pub mod theme_color_resolve;
mod transition;
mod transition_mask;
mod transition_patterns;
mod transition_render;
pub mod zoom;

#[cfg(test)]
mod proptest_test;
#[cfg(test)]
mod spatial_tests;
#[cfg(test)]
mod tests;

pub use animation::{
    AnimationClass, AnimationEffect, AnimationError, AnimationFrame, AnimationPlayer,
    AnimationStart, AnimationStartMode, AnimationStep, AnimationTimeline, AnimationValue,
    MotionPath, MotionPoint, TimingXml,
};
pub use complex_transition::{
    complex_transition_variant_catalog, ComplexTransition, RippleOrigin, TransitionInventory,
    UnknownTransitionRecord,
};
pub use complex_transition_render::{
    ComplexTransitionFrame, InvalidTransitionCanvas, MAX_TRANSITION_SIDE,
};
pub use document::{open, OpenOutcome, PresentationDocument, ReadOnlyPresentation};
pub use model::{
    EditError, ObjectId, ParagraphSnapshot, PlaceholderKind, PlaceholderRef, PresentationSnapshot,
    ReadOnlyCode, ReadOnlyReason, SaveError, SectionSnapshot, ShapeSnapshot, SlideId,
    SlideSnapshot,
};
pub use objects::{
    copy_selection_to_slide, duplicate_slide_objects, validate_slide_objects, AlignMode,
    AlignReference, Bounds, ChartError, ChartKind, ChartSeries, ConnectorAnchor, ConnectorEndpoint,
    ConnectorObject, ConnectorRouting, ConnectorSide, CopyDetachDiagnostic, CopyReport,
    DegradationDiagnostic, DetachDiagnostic, DetachReason, EditableChart, EditableFormula,
    EditableTable, FormulaDisplayMode, FormulaError, FormulaSyntax, GeometryError, GroupObject,
    GroupTransform, ObjectError, ObjectMeta, ObjectRegistry, Point, RemoveReport, ShapeFill,
    ShapeGeometry, ShapeObject, SlideObject, TableCell, TableError, TableRange, UngroupReport,
    UnsupportedEmbedded, CONNECTOR_SITE_COUNT, FIRST_OBJECT_ID, MAX_GROUP_DEPTH, MAX_TABLE_CELLS,
};
pub use slideshow::{
    ActiveSoundState, AudienceContent, AudienceDisplay, AudienceFrame, AudienceSlide, DisplayEvent,
    DisplayId, DisplayTopology, ExitReason, FocusRestoration, FocusTarget, KeyboardCommand,
    OutputLayout, PresentationKey, PresenterDisplay, PresenterFrame, PresenterMetadata,
    PresenterTimer, ShieldReason, SlidePreview, SlideshowController, SlideshowDeck, SlideshowError,
    SlideshowPhase, SlideshowSlide, SlideshowTransition, SpeakerNotes, TransitionAudioCue,
    TransitionCancelReason, TransitionEvent, TransitionLayerKind, TransitionPlaybackMode,
    TransitionPlaybackState, TransitionPlaybackStatus, TransitionTimeline,
};
pub use spatial::{
    spatial_transition_variant_catalog, PaperPreset, PrismKind, SpatialTransition,
    TransitionCapabilities, TransitionCapability,
};
pub use spatial_render::{
    ProjectedVertex, SlideSurface as SpatialSlideSurface, SpatialFrame, SpatialLayer,
    SpatialRenderError,
};
pub use transition::{
    basic_transition_variant_catalog, CardinalDirection, EightDirection, OrdinalDirection,
    RevealDirection, SlideTransition, SoundAction, SplitDirection, TransitionEffect,
    TransitionError, TransitionOrientation, TransitionSpeed, TransitionVariantDescriptor,
    DEFAULT_WHEEL_SPOKES, MAX_ADVANCE_AFTER_MS, MAX_TRANSITION_DURATION_MS,
};
pub use transition_mask::SlideSurface;
pub use transition_patterns::{
    pattern_transition_variant_catalog, GlitterPattern, ShredPattern, TextureEffect,
};
pub use transition_render::{
    clamp_progress, evaluate_transition_frame, evaluate_transition_keyframes, NormalizedRect,
    SlideLayerFrame, TransitionFrameDescriptor, TransitionPatternParam,
};
