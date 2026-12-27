//! D01 Stage A. Replay a bounded edit log independently of the proposed save.
//! Only the PresentationML engine edits or admits packages. The host authenticates
//! the source pin and supplies the intended edits independently of candidate bytes.
#![forbid(unsafe_code)]

use std::io::Cursor;

use setjoin_contracts::ids::{Digest, SpaceId};
use setjoin_presentation_format::{
    self as pptx, ObjectId, OpenOutcome, PresentationDocument, PresentationSnapshot,
    ReadOnlyPresentation, SlideId, MAX_ARCHIVE_BYTES,
};
use sha2::{Digest as _, Sha256};

use crate::pptx_coauthor_policy::DeckScope;

pub const MAX_EDITS: usize = 32;
pub const MAX_RUNS: usize = 1024;
pub const MAX_TEXT_BYTES: usize = 65_536;
const MAX_HISTORY_BYTES: u64 = 67_108_864;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub scope: DeckScope,
    pub space: SpaceId,
    pub source_sha256: Digest,
}

/// Positions and paragraphs are zero-based. Creation records the ID returned
/// to the author, so later edits cannot silently bind to a different slide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit<'a> {
    Add {
        id: SlideId,
    },
    Duplicate {
        source: SlideId,
        id: SlideId,
    },
    Move {
        slide: SlideId,
        to: usize,
    },
    SetHidden {
        slide: SlideId,
        hidden: bool,
    },
    SetRuns {
        slide: SlideId,
        object: ObjectId,
        paragraph: usize,
        runs: &'a [&'a str],
    },
    Undo,
    Redo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongPin,
    Limit,
    InvalidEdit,
    SlideIdentity,
    InvalidHistory,
    Integrity,
    CandidateMismatch,
}

#[must_use]
pub enum Outcome {
    ReadOnly(ReadOnlyPresentation),
    Ready(Plan),
}

/// Evidence for one deterministic engine export, never authority to write.
pub struct Plan {
    base: Pin,
    expected_sha256: Digest,
    expected: PresentationSnapshot,
}

impl Plan {
    pub fn expected_sha256(&self) -> Digest {
        self.expected_sha256
    }

    /// Check the complete export, including slide relationships and formatting
    /// absent from snapshots. A successful reopen starts its own local history.
    pub fn verify(&self, base: Pin, candidate: &[u8]) -> Result<PresentationDocument, Error> {
        if base != self.base {
            return Err(Error::WrongPin);
        }
        if candidate.len() > MAX_ARCHIVE_BYTES {
            return Err(Error::Limit);
        }
        if digest(candidate) != self.expected_sha256 {
            return Err(Error::CandidateMismatch);
        }
        let reopened = pptx::open(candidate.to_vec())
            .into_editable()
            .ok_or(Error::Integrity)?;
        let saved = reopened.snapshot();
        if saved.slides != self.expected.slides
            || saved.sections != self.expected.sections
            || saved.theme_sha256 != self.expected.theme_sha256
        {
            return Err(Error::Integrity);
        }
        Ok(reopened)
    }
}

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

/// Compare the host pin with the edit log's base before inspecting the source.
/// On any failure the caller still owns the original. Unsupported originals
/// expose the engine's recovery bytes and reasons before any command runs.
pub fn plan(
    host: Pin,
    original: &[u8],
    log_base: Pin,
    edits: &[Edit<'_>],
) -> Result<Outcome, Error> {
    if host.scope.tenant_id <= 0 || host != log_base {
        return Err(Error::WrongPin);
    }
    if original.len() > MAX_ARCHIVE_BYTES || edits.len() > MAX_EDITS {
        return Err(Error::Limit);
    }
    if digest(original) != host.source_sha256 {
        return Err(Error::WrongPin);
    }
    let mut doc = match pptx::open(original.to_vec()) {
        OpenOutcome::ReadOnly(reason) => return Ok(Outcome::ReadOnly(reason)),
        OpenOutcome::Editable(doc) => doc,
    };
    if edits.is_empty() {
        return Err(Error::InvalidEdit);
    }
    // The engine admits at most 1,000 slides and 1,024 parts. Match the
    // version handoff's additional limits for optional section metadata.
    let initial = doc.snapshot();
    if initial.sections.len() > 1000
        || initial.sections.iter().any(|section| {
            section.name.len() > 1024 || section.id.as_ref().is_some_and(|id| id.len() > 256)
        })
    {
        return Err(Error::Limit);
    }
    let mut highest = initial
        .slides
        .iter()
        .map(|s| s.id)
        .max()
        .ok_or(Error::Integrity)?;
    let mut remaining = MAX_HISTORY_BYTES;
    let mut expected_sha256 = checkpoint(&doc, &mut remaining)?;
    let mut history = vec![expected_sha256];
    for &edit in edits {
        let before = usize::try_from(doc.revision()).map_err(|_| Error::InvalidHistory)?;
        apply(&mut doc, edit, &mut highest)?;
        let after = usize::try_from(doc.revision()).map_err(|_| Error::InvalidHistory)?;
        expected_sha256 = checkpoint(&doc, &mut remaining)?;
        let next = before.checked_add(1).ok_or(Error::InvalidHistory)?;
        let target = match edit {
            Edit::Undo => before.checked_sub(1).ok_or(Error::InvalidHistory)?,
            Edit::Redo => next,
            _ if after == next => {
                // Only a real edit discards the redo branch.
                history.truncate(next);
                history.push(expected_sha256);
                next
            }
            _ => before,
        };
        if after != target || history.get(after) != Some(&expected_sha256) {
            return Err(Error::InvalidHistory);
        }
        let end = after.checked_add(1).ok_or(Error::InvalidHistory)?;
        if doc.can_undo() != (after != 0) || doc.can_redo() != (end < history.len()) {
            return Err(Error::InvalidHistory);
        }
    }
    let expected = doc.snapshot();
    if expected.theme_sha256 != initial.theme_sha256 {
        return Err(Error::Integrity);
    }
    Ok(Outcome::Ready(Plan {
        base: host,
        expected_sha256,
        expected,
    }))
}

// History holds whole revisions. Charge expanded bytes for every visit, even
// undo and redo. Only inspect metadata from the engine's deterministic writer.
fn checkpoint(doc: &PresentationDocument, remaining: &mut u64) -> Result<Digest, Error> {
    let bytes = doc.to_bytes().map_err(|_| Error::Integrity)?;
    let mut archive = zip::ZipArchive::new(Cursor::new(&bytes)).map_err(|_| Error::Integrity)?;
    if archive.len() > 1024 {
        return Err(Error::Limit);
    }
    for index in 0..archive.len() {
        let part = archive.by_index_raw(index).map_err(|_| Error::Integrity)?;
        *remaining = remaining.checked_sub(part.size()).ok_or(Error::Limit)?;
    }
    Ok(digest(&bytes))
}

fn apply(
    doc: &mut PresentationDocument,
    edit: Edit<'_>,
    highest: &mut SlideId,
) -> Result<(), Error> {
    match edit {
        Edit::Add { id } | Edit::Duplicate { id, .. } => {
            // Undo can free an ID in the engine. A different creation must
            // never inherit recorded targets from the abandoned branch.
            if id <= *highest {
                return Err(Error::SlideIdentity);
            }
            let actual = if let Edit::Duplicate { source, .. } = edit {
                doc.duplicate_slide(source)
            } else {
                doc.add_slide()
            }
            .map_err(|_| Error::InvalidEdit)?;
            if actual != id {
                return Err(Error::SlideIdentity);
            }
            *highest = id;
            Ok(())
        }
        Edit::Move { slide, to } => {
            let from = doc
                .snapshot()
                .slides
                .iter()
                .position(|s| s.id == slide)
                .ok_or(Error::InvalidEdit)?;
            doc.move_slide(from, to).map_err(|_| Error::InvalidEdit)
        }
        Edit::SetHidden { slide, hidden } => doc
            .set_slide_hidden(slide, hidden)
            .map_err(|_| Error::InvalidEdit),
        Edit::SetRuns {
            slide,
            object,
            paragraph,
            runs,
        } => {
            if runs.len() > MAX_RUNS {
                return Err(Error::Limit);
            }
            if runs.is_empty() {
                return Err(Error::InvalidEdit);
            }
            runs.iter().try_fold(MAX_TEXT_BYTES, |left, run| {
                left.checked_sub(run.len()).ok_or(Error::Limit)
            })?;
            doc.set_paragraph_runs(slide, object, paragraph, runs)
                .map_err(|_| Error::InvalidEdit)
        }
        Edit::Undo => doc.undo().then_some(()).ok_or(Error::InvalidHistory),
        Edit::Redo => doc.redo().then_some(()).ok_or(Error::InvalidHistory),
    }
}

#[cfg(test)]
mod tests;
