//! Pure dual-author Word review and tracked-changes model (B04 / #1025).
//!
//! This module is an independent, deterministic slice: it models threaded
//! comments with anchored ranges plus all four tracked-change kinds
//! (`w:ins`, `w:del`, `w:rPrChange`/`w:pPrChange`, and paired
//! `w:moveFrom`/`w:moveTo`) with immutable `(author, timestamp_utc, id)`
//! attribution, supports per-revision, per-author and all-in-one accept/reject,
//! and serializes/parses deterministic OOXML fragments. It has no database,
//! network, Drive, runtime or filesystem authority and is not wired into
//! [`Document`](crate::Document); the existing B01 slice continues to treat
//! comments and tracked changes as read-only.
//!
//! # Semantics
//!
//! * Paragraph offsets address the paragraph's **raw** text, including
//!   inserted and deleted characters. [`ReviewDocument::accepted_text`] and
//!   [`ReviewDocument::rejected_text`] preview final results without mutating.
//! * Revision ranges are contiguous within one paragraph and form a laminar
//!   family: any two ranges are disjoint or one contains the other. Crossing
//!   ranges are rejected atomically with [`ReviewError::OverlappingRevisions`].
//! * Inserting text strictly inside an existing revision range is allowed only
//!   when every enclosing revision has the same author; the new text inherits
//!   only those same-author annotations, so nested revisions stay contiguous
//!   and laminar. Inserting strictly inside another author's revision is
//!   rejected atomically with [`ReviewError::OverlappingRevisions`] and leaves
//!   the document unchanged; newly inserted text is never annotated with
//!   another author's insertion or deletion revisions.
//! * Root comments own a non-empty anchored range. Replies inherit the thread
//!   anchor and resolved state; resolving/reopening applies to the whole
//!   thread. Comment markers are never deleted by accept/reject, so sibling
//!   comments and threads are preserved; a range whose text is removed
//!   collapses to an empty anchor instead of vanishing.
//! * Rejecting one author's revision preserves another author's disjoint
//!   revisions. A nested revision whose entire text is removed by
//!   accepting/rejecting an enclosing revision is removed transparently and
//!   reported in [`ApplyOutcome::cascade_removed`].
//! * OOXML fragments are canonical and deterministic: XML escaping is applied
//!   to text and attributes, `w:ins`/`w:del` wrappers are nested from validated
//!   ranges and carry `w:id`/`w:author`/`w:date`, root comments emit
//!   `w:commentRangeStart`/`w:commentRangeEnd`, and every comment including
//!   threaded replies emits a `w:commentReference` run anchored after its
//!   thread root's range end. Parsing rejects malformed XML, unknown
//!   elements/attributes, duplicate ids, missing/extra markers or references,
//!   reply markers, empty revisions, and non-laminar annotations instead of
//!   silently dropping revisions. Parsing and serialization also enforce a
//!   maximum `w:ins`/`w:del` nesting depth of 64, returning
//!   [`ReviewError::RevisionNestingTooDeep`] instead of overflowing the stack.
//! * Comment threading and resolved state use the standard MS-DOCX extension:
//!   each comment's final `<w:p>` carries `w14:paraId` (namespace
//!   `http://schemas.microsoft.com/office/word/2010/wordml`), and a separate
//!   `<w15:commentsEx>` fragment (namespace
//!   `http://schemas.microsoft.com/office/word/2012/wordml`) carries
//!   `w15:commentEx` entries with `w15:paraId`, optional `w15:paraIdParent`,
//!   and optional `w15:done="1"|"0"` (defaulting to `0`). ParaIds are non-zero
//!   31-bit values in `0x00000001..=0x7FFFFFFF` assigned sequentially to
//!   comments in sorted comment-id order, so any `u32` comment id (including
//!   `0` and values above `0x7FFFFFFF`) round-trips; serialization fails closed
//!   only if the comment count exceeds `0x7FFFFFFF`, and parsing rejects zero,
//!   high-bit or malformed paraIds. Non-standard `w:parent`/`w:resolved`
//!   attributes on `w:comment` are rejected, and `commentsEx` paraIds, parents
//!   and done values are validated fail-closed.
//! * Formatting changes carry the previous canonical inner `w:rPr`/`w:pPr`
//!   snapshot in `w:rPrChange`/`w:pPrChange`; accepting keeps the current
//!   formatting, rejecting restores the previous snapshot. Run-level
//!   formatting changes maintain a strict 1-to-1 bijection with OOXML
//!   `w:rPrChange` elements: each `FormatRun` keeps its exact `w:id` with no
//!   continuation splitting or merging, and cannot span `w:ins`/`w:del`,
//!   move, or comment anchor boundaries (apply separate format revisions per
//!   run segment instead). Property snapshots enforce a 32-level nesting
//!   bound and a 64 KiB canonical byte cap.
//! * Move revisions pair `w:moveFrom`/`w:moveTo` with matching
//!   `w:moveFromRangeStart`/`End` and `w:moveToRangeStart`/`End` markers by
//!   `w:name`; `w:moveFrom` uses `w:t` (not `w:delText`, which belongs only to
//!   `w:del`); accepting (via [`ReviewDocument::accept_revision`],
//!   [`ReviewDocument::accept_by_author`], or [`ReviewDocument::accept_all`])
//!   keeps the destination, removes the source, and relocates wholly-contained
//!   comment anchors (including strictly interior collapsed anchors) onto the
//!   destination while leaving partial overlaps and outer-boundary collapsed
//!   anchors on the source; rejecting keeps the source and removes the
//!   destination. Unpaired ranges fail closed.

mod error;
mod model;
mod ooxml;
mod types;

#[cfg(test)]
mod tests;

pub use error::ReviewError;
pub use model::ReviewDocument;
pub use types::{
    ApplyOutcome, Attribution, Author, Comment, CommentAnchor, CommentId, FormatChangeScope,
    FormatChangeTarget, MoveRange, OoxmlFragments, Revision, RevisionId, RevisionKind,
    RevisionSpan, TimestampUtc,
};
