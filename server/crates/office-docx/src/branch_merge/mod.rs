//! Three-way comparison of two independent B04 reviews (#1074).
//!
//! Fork a common [`ReviewDocument`] by cloning it twice. Track edits on each
//! copy, retaining existing revisions and paragraph order. A paragraph is
//! the unit of choice, including its formatting and comment threads. Even
//! equal final text can mask different authors, so two changed versions
//! always require a decision. Paired moves are outside this contract.
//!
//! Each input admits up to 1,024 paragraphs, 4,096 characters per paragraph,
//! 512 revisions and comments combined, and 4 MiB of raw text, attribution,
//! comments and expanded formatting. A shared work limit per input also
//! bounds the repeated character scans required by B04's public API.
//!
//! The host binds immutable input IDs to their documents and supplies live
//! read authority for the current principal. Only previously released data
//! can outlive revocation. The host owns fresh ID allocation, reauthorization
//! at durable publication and storage. This module only produces snapshots.

#![forbid(unsafe_code)]

mod project;

use std::ops::Range;

use crate::review::{Comment, ReviewDocument, Revision};

/// Maximum UTF-8 bytes in one replacement. At most one is stored per paragraph.
pub const MAX_CUSTOM_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Base,
    Left,
    Right,
}

/// Immutable versions in a single document's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Versions {
    pub base: u64,
    pub left: u64,
    pub right: u64,
}

/// Check all three inputs together against current grants. Missing grants
/// and lookup failures must return false. Never cache a successful check.
pub trait BranchReadAuthority {
    fn can_read_all(&self, versions: Versions) -> bool;
}

/// Errors intentionally include no document data, identifiers or counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeError {
    AccessDenied,
    VersionCollision,
    DifferentBase,
    UnsupportedMove,
    InvalidReview,
    LimitExceeded,
    UnknownParagraph,
    NotConflict,
    InvalidCustomText,
    UnresolvedConflicts,
}

/// A B04 item with its original attribution and half-open character offsets
/// in the containing paragraph's raw text. IDs are local to the source
/// and item kind. Replies inherit their root's range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item<T> {
    pub source: Source,
    pub range: Range<usize>,
    pub value: T,
}

/// Raw run interval and its canonical inner w:rPr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub range: Range<usize>,
    pub properties: String,
}

/// Independent review snapshot. Raw text retains tracked deletions.
/// Comment parent IDs resolve within this paragraph, including base parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paragraph {
    pub raw_text: String,
    pub accepted_text: String,
    pub paragraph_properties: String,
    pub runs: Vec<Run>,
    pub revisions: Vec<Item<Revision>>,
    pub comments: Vec<Item<Comment>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    KeepLeft,
    KeepRight,
    /// Two complete paragraphs, left first, preserving each review separately.
    KeepBoth,
    /// Explicitly replace the entire disputed paragraph and its annotations
    /// with plain text. Empty text is an explicit blank paragraph.
    Custom(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    pub base: Paragraph,
    pub left: Paragraph,
    pub right: Paragraph,
    /// None means both branches changed the paragraph.
    pub automatic: Option<Source>,
    /// Explicit choice, if made. May be changed or undone before confirmation.
    pub resolution: Option<Resolution>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedParagraph {
    pub base_index: usize,
    /// None for a custom replacement.
    pub source: Option<Source>,
    pub content: Paragraph,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedVersion {
    pub id: u64,
    pub inputs: Versions,
    pub paragraphs: Vec<MergedParagraph>,
}

/// Private draft, deliberately without Debug or public access to cached data.
pub struct BranchMerge<'a> {
    authority: &'a dyn BranchReadAuthority,
    versions: Versions,
    rows: Vec<Comparison>,
}

// Check before inspecting input and again before releasing either a result
// or a diagnostic. Revocation during expensive work takes precedence.
fn guarded<T>(
    authority: &dyn BranchReadAuthority,
    versions: Versions,
    operation: impl FnOnce() -> Result<T, MergeError>,
) -> Result<T, MergeError> {
    if !authority.can_read_all(versions) {
        return Err(MergeError::AccessDenied);
    }
    let result = operation();
    if !authority.can_read_all(versions) {
        return Err(MergeError::AccessDenied);
    }
    result
}

impl<'a> BranchMerge<'a> {
    pub fn compare(
        authority: &'a dyn BranchReadAuthority,
        versions: Versions,
        base: &ReviewDocument,
        left: &ReviewDocument,
        right: &ReviewDocument,
    ) -> Result<Self, MergeError> {
        guarded(authority, versions, || {
            if versions.base == versions.left
                || versions.base == versions.right
                || versions.left == versions.right
            {
                return Err(MergeError::VersionCollision);
            }
            if left.paragraph_count() != base.paragraph_count()
                || right.paragraph_count() != base.paragraph_count()
            {
                return Err(MergeError::DifferentBase);
            }
            let original = project::paragraphs(base, base, Source::Base)?;
            let first = project::paragraphs(left, base, Source::Left)?;
            let second = project::paragraphs(right, base, Source::Right)?;
            let mut rows = Vec::with_capacity(original.len());
            for ((base, mut left), mut right) in original.into_iter().zip(first).zip(second) {
                project::verify_base(&base, &mut left)?;
                project::verify_base(&base, &mut right)?;
                let automatic = match (left != base, right != base) {
                    (false, false) => Some(Source::Base),
                    (true, false) => Some(Source::Left),
                    (false, true) => Some(Source::Right),
                    (true, true) => None,
                };
                rows.push(Comparison {
                    base,
                    left,
                    right,
                    automatic,
                    resolution: None,
                });
            }
            Ok(Self {
                authority,
                versions,
                rows,
            })
        })
    }

    /// An authorized point-in-time copy in original paragraph order.
    pub fn read(&self) -> Result<Vec<Comparison>, MergeError> {
        guarded(self.authority, self.versions, || Ok(self.rows.clone()))
    }

    pub fn resolve(&mut self, paragraph: usize, choice: Resolution) -> Result<(), MergeError> {
        self.set_choice(paragraph, Some(choice))
    }

    pub fn undo(&mut self, paragraph: usize) -> Result<(), MergeError> {
        self.set_choice(paragraph, None)
    }

    fn set_choice(
        &mut self,
        paragraph: usize,
        mut choice: Option<Resolution>,
    ) -> Result<(), MergeError> {
        let row = guarded(self.authority, self.versions, || {
            let row = self
                .rows
                .get_mut(paragraph)
                .ok_or(MergeError::UnknownParagraph)?;
            if row.automatic.is_some() {
                return Err(MergeError::NotConflict);
            }
            if let Some(Resolution::Custom(text)) = &mut choice {
                if text.len() > MAX_CUSTOM_BYTES {
                    return Err(MergeError::LimitExceeded);
                }
                ReviewDocument::from_text(text).map_err(|_| MergeError::InvalidCustomText)?;
                // Do not retain spare capacity from an untrusted caller.
                *text = text.as_str().to_owned();
            }
            Ok(row)
        })?;
        row.resolution = choice;
        Ok(())
    }

    /// Supply a newly allocated version ID. Never changes any input or
    /// publishes a partial result, even when a later paragraph is unresolved.
    pub fn confirm(&self, id: u64) -> Result<MergedVersion, MergeError> {
        guarded(self.authority, self.versions, || {
            let inputs = self.versions;
            if [inputs.base, inputs.left, inputs.right].contains(&id) {
                return Err(MergeError::VersionCollision);
            }
            if self
                .rows
                .iter()
                .any(|row| row.automatic.is_none() && row.resolution.is_none())
            {
                return Err(MergeError::UnresolvedConflicts);
            }
            let mut paragraphs = Vec::with_capacity(self.rows.len());
            for (base_index, row) in self.rows.iter().enumerate() {
                let mut keep = |source: Source| {
                    let content = match source {
                        Source::Base => &row.base,
                        Source::Left => &row.left,
                        Source::Right => &row.right,
                    };
                    paragraphs.push(MergedParagraph {
                        base_index,
                        source: Some(source),
                        content: content.clone(),
                    });
                };
                match &row.resolution {
                    None => keep(row.automatic.ok_or(MergeError::UnresolvedConflicts)?),
                    Some(Resolution::KeepLeft) => keep(Source::Left),
                    Some(Resolution::KeepRight) => keep(Source::Right),
                    Some(Resolution::KeepBoth) => {
                        keep(Source::Left);
                        keep(Source::Right);
                    }
                    Some(Resolution::Custom(text)) => {
                        paragraphs.push(MergedParagraph {
                            base_index,
                            source: None,
                            content: Paragraph::plain(text),
                        });
                    }
                }
            }
            Ok(MergedVersion {
                id,
                inputs,
                paragraphs,
            })
        })
    }
}
