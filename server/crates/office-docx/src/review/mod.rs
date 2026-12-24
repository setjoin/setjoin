//! Pure dual-author Word review and tracked-changes model (B04 / #1025).
//!
//! This module is an independent, deterministic slice: it models threaded
//! comments with anchored ranges plus `w:ins`/`w:del` tracked revisions with
//! immutable `(author, timestamp_utc, id)` attribution, supports per-revision,
//! per-author and all-in-one accept/reject, and serializes/parses deterministic
//! OOXML fragments. It has no database, network, Drive, runtime or filesystem
//! authority and is not wired into [`Document`](crate::Document); the existing
//! B01 slice continues to treat comments and tracked changes as read-only.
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
//!   `w:commentRangeStart`/`w:commentRangeEnd` plus a `w:commentReference` run,
//!   and parsing rejects malformed XML, unknown elements/attributes, duplicate
//!   ids, missing/extra markers or references, reply markers, empty revisions,
//!   and non-laminar annotations instead of silently dropping revisions.
//!   Parsing and serialization also enforce a maximum `w:ins`/`w:del` nesting
//!   depth of 64, returning [`ReviewError::RevisionNestingTooDeep`] instead of
//!   overflowing the stack.
//! * Thread metadata is serialized on `w:comment` as auxiliary `w:parent` and
//!   `w:resolved` attributes; the fragment model is deterministic and
//!   round-trips, but native Microsoft Word reopen of threaded extensions is
//!   not claimed.

mod error;
mod model;
mod ooxml;
mod types;

#[cfg(test)]
mod tests;

pub use error::ReviewError;
pub use model::ReviewDocument;
pub use types::{
    ApplyOutcome, Attribution, Author, Comment, CommentAnchor, CommentId, OoxmlFragments, Revision,
    RevisionId, RevisionKind, RevisionSpan, TimestampUtc,
};
