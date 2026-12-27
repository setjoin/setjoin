//! Redline preflight over a validated [`ReviewDocument`]. For a
//! [`TrackedChanges`](crate::tracked_changes::TrackedChanges) use its `document()`.
//! Only a successful, clear report passes. The caller supplies the effective
//! access for the same snapshot, including any host or package restrictions.
//! This check grants no permissions and never reads body text or comment bodies.

#![forbid(unsafe_code)]

use std::collections::{btree_map::Entry, BTreeMap};
use std::fmt;

use crate::review::{ReviewDocument, RevisionKind};
pub use crate::tracked_changes::{MAX_COMMENTS, MAX_REVISIONS};
use crate::{Document, ReadOnlyReason};

/// Maximum distinct authors of pending revisions and open thread roots combined.
pub const MAX_AUTHORS: usize = 256;
/// Limit UTF-8 key comparisons before looking up an author.
pub const MAX_AUTHOR_BYTES: usize = 256;

/// Use `Editable` only for an affirmatively writable review snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Editable,
    ReadOnly,
    Protected,
}

impl From<&Document> for Access {
    fn from(document: &Document) -> Self {
        if document
            .read_only_reasons()
            .iter()
            .any(|reason| matches!(reason, ReadOnlyReason::EditingRestriction(_)))
        {
            Self::Protected
        } else if document.is_editable() {
            Self::Editable
        } else {
            Self::ReadOnly
        }
    }
}

/// Refusal never carries document content, author names or a partial report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    ReadOnly,
    Protected,
    RevisionLimit,
    CommentLimit,
    InconsistentThread,
    AuthorLimit,
    AuthorTooLong,
    CountOverflow,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReadOnly => "document is read-only",
            Self::Protected => "document is protected",
            Self::RevisionLimit => "too many revisions to review",
            Self::CommentLimit => "too many comments to review",
            Self::InconsistentThread => "inconsistent comment thread resolution",
            Self::AuthorLimit => "too many review authors",
            Self::AuthorTooLong => "review author exceeds byte limit",
            Self::CountOverflow => "review count overflow",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocker {
    Revision(RevisionKind),
    UnresolvedComments,
}

/// Counts are per pending decision. Both formatting scopes count here, a
/// paired move counts once, and replies share the root's decision.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub insertions: usize,
    pub deletions: usize,
    pub formatting_changes: usize,
    pub moves: usize,
    pub unresolved_threads: usize,
}

impl Counts {
    fn record(&mut self, blocker: Blocker) -> Result<(), Error> {
        let count = match blocker {
            Blocker::Revision(RevisionKind::Insert) => &mut self.insertions,
            Blocker::Revision(RevisionKind::Delete) => &mut self.deletions,
            Blocker::Revision(RevisionKind::FormatChange) => &mut self.formatting_changes,
            Blocker::Revision(RevisionKind::Move) => &mut self.moves,
            Blocker::UnresolvedComments => &mut self.unresolved_threads,
        };
        *count = count.checked_add(1).ok_or(Error::CountOverflow)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaskedAuthor {
    /// One-based ordinal local to this report. It can change after a decision.
    pub number: usize,
    pub counts: Counts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub totals: Counts,
    pub by_author: Vec<MaskedAuthor>,
}

impl Report {
    /// All outstanding categories in fixed order, with no zero counts.
    pub fn blockers(&self) -> impl Iterator<Item = (Blocker, usize)> {
        use Blocker::{Revision, UnresolvedComments};
        let counts = self.totals;
        [
            (Revision(RevisionKind::Insert), counts.insertions),
            (Revision(RevisionKind::Delete), counts.deletions),
            (
                Revision(RevisionKind::FormatChange),
                counts.formatting_changes,
            ),
            (Revision(RevisionKind::Move), counts.moves),
            (UnresolvedComments, counts.unresolved_threads),
        ]
        .into_iter()
        .filter(|(_, count)| *count != 0)
    }

    pub fn is_clear(&self) -> bool {
        self.blockers().next().is_none()
    }
}

/// Scan only the model's ID-ordered metadata indexes. Resolved comments and
/// replies consume scan capacity but generate no additional blockers. Assign
/// masks by first occurrence across revisions, then open roots, so neither
/// names nor their lexical ordering appear in the report.
pub fn evaluate(document: &ReviewDocument, access: Access) -> Result<Report, Error> {
    match access {
        Access::Protected => return Err(Error::Protected),
        Access::ReadOnly => return Err(Error::ReadOnly),
        Access::Editable => {}
    }
    if document.revision_count() > MAX_REVISIONS {
        return Err(Error::RevisionLimit);
    }
    if document.comment_count() > MAX_COMMENTS {
        return Err(Error::CommentLimit);
    }

    // Imported w15:done flags are per message. Check each edge once so a
    // resolved root cannot hide an open descendant, even in a deep thread.
    for comment in document.comments() {
        if let Some(id) = comment.parent_id() {
            let parent = document.comment(id).ok_or(Error::InconsistentThread)?;
            if parent.is_resolved() != comment.is_resolved() {
                return Err(Error::InconsistentThread);
            }
        }
    }

    let revisions = document
        .revisions()
        .map(|r| (r.author().as_str(), Blocker::Revision(r.kind())));
    let threads = document
        .comments()
        .filter(|c| c.parent_id().is_none() && !c.is_resolved())
        .map(|c| (c.author().as_str(), Blocker::UnresolvedComments));

    let mut totals = Counts::default();
    let mut authors = BTreeMap::new();
    for (name, blocker) in revisions.chain(threads) {
        if name.len() > MAX_AUTHOR_BYTES {
            return Err(Error::AuthorTooLong);
        }
        let size = authors.len();
        let author = match authors.entry(name) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                if size >= MAX_AUTHORS {
                    return Err(Error::AuthorLimit);
                }
                entry.insert(MaskedAuthor {
                    number: size.checked_add(1).ok_or(Error::CountOverflow)?,
                    counts: Counts::default(),
                })
            }
        };
        author.counts.record(blocker)?;
        totals.record(blocker)?;
    }
    let mut by_author: Vec<_> = authors.into_values().collect();
    by_author.sort_unstable_by_key(|author| author.number);
    Ok(Report { totals, by_author })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::WML_NS;
    use crate::review::{Attribution, CommentAnchor, ReviewError};
    use crate::tracked_changes::TrackedChanges;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    const DATE: &str = "2024-06-15T09:00:00Z";

    fn by(id: u32, name: &str) -> Result<Attribution, ReviewError> {
        Attribution::parse(id, name, DATE)
    }

    #[test]
    fn masks_follow_ids_across_kinds_and_survive_round_trip() -> TestResult {
        let mut doc = ReviewDocument::from_paragraphs(["private", "old"])?;
        doc.track_deletion(1, 0, 3, by(8, "Ada")?)?;
        doc.track_insertion(0, 7, "!", by(2, "Zoe")?)?;
        doc.track_run_format_change(0, 0, 2, "<w:b/>", by(4, "Zoe")?)?;
        doc.track_paragraph_format_change(0, "<w:jc w:val=\"center\"/>", by(6, "Ada")?)?;
        doc.add_comment(by(2, "Ada")?, "confidential", 0, 3, 5)?;
        let before = doc.to_ooxml_fragments()?;
        let report = evaluate(&doc, Access::Editable)?;
        assert_eq!(doc.to_ooxml_fragments()?, before);
        let reopened = ReviewDocument::from_ooxml_fragments(&before)?;
        assert_eq!(evaluate(&reopened, Access::Editable)?, report);
        assert_eq!(
            report.blockers().collect::<Vec<_>>(),
            [
                (Blocker::Revision(RevisionKind::Insert), 1),
                (Blocker::Revision(RevisionKind::Delete), 1),
                (Blocker::Revision(RevisionKind::FormatChange), 2),
                (Blocker::UnresolvedComments, 1),
            ]
        );
        assert_eq!(
            report.by_author,
            [
                MaskedAuthor {
                    number: 1,
                    counts: Counts {
                        insertions: 1,
                        formatting_changes: 1,
                        ..Counts::default()
                    },
                },
                MaskedAuthor {
                    number: 2,
                    counts: Counts {
                        deletions: 1,
                        formatting_changes: 1,
                        unresolved_threads: 1,
                        ..Counts::default()
                    },
                },
            ]
        );
        let rendered = format!("{report:?}");
        for private in ["Zoe", "Ada", "private", "confidential", DATE] {
            assert!(!rendered.contains(private));
        }
        doc.accept_revision(2)?;
        doc.reject_revision(8)?;
        doc.resolve_comment(2)?;
        let formatting = evaluate(&doc, Access::Editable)?;
        assert!(!formatting.is_clear());
        assert_eq!(formatting.totals.formatting_changes, 2);
        doc.accept_all();
        assert!(evaluate(&doc, Access::Editable)?.is_clear());
        Ok(())
    }

    #[test]
    fn open_thread_blocks_once_even_after_anchor_deletion() -> TestResult {
        let mut edits = TrackedChanges::from_text("old")?;
        edits.add_comment(
            by(10, "Root")?,
            "check",
            CommentAnchor {
                paragraph: 0,
                start: 0,
                end: 3,
            },
        )?;
        edits.reply_to_comment(10, by(1, "Reply")?, "yes")?;
        edits.reply_to_comment(1, by(2, "Another")?, "no")?;
        edits.track_deletion(0, 0, 3, by(10, "Editor")?)?;
        edits.accept_revision(10)?;
        let report = evaluate(edits.document(), Access::Editable)?;
        assert!(!report.is_clear());
        assert_eq!(report.by_author.len(), 1);
        assert_eq!(
            report.blockers().collect::<Vec<_>>(),
            [(Blocker::UnresolvedComments, 1)]
        );
        edits.resolve_thread(2)?;
        let resolved = evaluate(edits.document(), Access::Editable)?;
        assert!(resolved.is_clear());
        assert!(resolved.by_author.is_empty());
        edits.reopen_thread(1)?;
        assert_eq!(evaluate(edits.document(), Access::Editable)?, report);
        Ok(())
    }

    #[test]
    fn resolved_root_cannot_hide_an_open_reply_on_import() -> TestResult {
        let mut doc = ReviewDocument::from_text("x")?;
        doc.add_comment(by(1, "Root")?, "note", 0, 0, 1)?;
        doc.reply_to_comment(1, by(2, "Reply")?, "check")?;
        let mut parts = doc.to_ooxml_fragments()?;
        parts.comments_extended_xml =
            parts
                .comments_extended_xml
                .replacen(r#"w15:done="0""#, r#"w15:done="1""#, 1);
        let imported = ReviewDocument::from_ooxml_fragments(&parts)?;
        assert_eq!(
            evaluate(&imported, Access::Editable),
            Err(Error::InconsistentThread)
        );
        Ok(())
    }

    #[test]
    fn paired_move_needs_one_decision() -> TestResult {
        let mut doc = ReviewDocument::from_paragraphs(["move", "to"])?;
        doc.track_move(0, 0, 4, 1, 2, by(7, "Author")?)?;
        let report = evaluate(&doc, Access::Editable)?;
        assert!(!report.is_clear());
        assert_eq!(
            report.blockers().collect::<Vec<_>>(),
            [(Blocker::Revision(RevisionKind::Move), 1)]
        );
        doc.reject_revision(7)?;
        assert!(evaluate(&doc, Access::Editable)?.is_clear());
        Ok(())
    }

    #[test]
    fn restrictions_refuse_even_clean_documents_and_precede_scan_errors() -> TestResult {
        let mut review = ReviewDocument::from_text("x")?;
        let mut package = Document {
            original: Vec::new(),
            limits: crate::Limits::default(),
            reasons: vec![ReadOnlyReason::UnsupportedPart("unknown".into())],
            editable: None,
        };
        assert_eq!(
            evaluate(&review, Access::from(&package)),
            Err(Error::ReadOnly)
        );
        package
            .reasons
            .push(ReadOnlyReason::EditingRestriction("restricted".into()));
        assert_eq!(
            evaluate(&review, Access::from(&package)),
            Err(Error::Protected)
        );

        let name = "é".repeat(MAX_AUTHOR_BYTES / 2);
        review.track_insertion(0, 1, "y", by(1, &name)?)?;
        assert_eq!(evaluate(&review, Access::Editable)?.totals.insertions, 1);
        review.add_comment(by(1, &format!("{name}x"))?, "note", 0, 0, 1)?;
        assert_eq!(
            evaluate(&review, Access::Editable),
            Err(Error::AuthorTooLong)
        );
        assert_eq!(evaluate(&review, Access::Protected), Err(Error::Protected));
        assert_eq!(evaluate(&review, Access::ReadOnly), Err(Error::ReadOnly));
        Ok(())
    }

    #[test]
    fn revision_and_distinct_author_limits_are_inclusive() -> TestResult {
        let mut body = String::new();
        for id in 0..MAX_REVISIONS {
            let author = id % MAX_AUTHORS;
            body.push_str(&format!(
                r#"<w:ins w:id="{id}" w:author="a{author}" w:date="{DATE}"><w:r><w:t>x</w:t></w:r></w:ins>"#
            ));
        }
        let mut doc = ReviewDocument::from_ooxml(
            &format!(r#"<w:body xmlns:w="{WML_NS}"><w:p>{body}</w:p></w:body>"#),
            &format!(r#"<w:comments xmlns:w="{WML_NS}"/>"#),
        )?;
        let full = evaluate(&doc, Access::Editable)?;
        assert_eq!(full.totals.insertions, MAX_REVISIONS);
        assert_eq!(full.by_author.len(), MAX_AUTHORS);
        doc.add_comment(by(1, "new")?, "note", 0, 0, 1)?;
        assert_eq!(evaluate(&doc, Access::Editable), Err(Error::AuthorLimit));
        doc.resolve_comment(1)?;
        assert_eq!(evaluate(&doc, Access::Editable)?, full);
        doc.track_insertion(0, 0, "y", by(u32::MAX, "a0")?)?;
        assert_eq!(evaluate(&doc, Access::Editable), Err(Error::RevisionLimit));
        Ok(())
    }

    #[test]
    fn resolved_replies_still_consume_comment_budget() -> TestResult {
        let mut body = String::new();
        let mut comments = String::new();
        for id in 0..MAX_COMMENTS {
            body.push_str(&format!(
                r#"<w:commentRangeStart w:id="{id}"/><w:r><w:t>x</w:t></w:r><w:commentRangeEnd w:id="{id}"/><w:r><w:commentReference w:id="{id}"/></w:r>"#
            ));
            comments.push_str(&format!(
                r#"<w:comment w:id="{id}" w:author="A" w:date="{DATE}"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment>"#
            ));
        }
        let mut doc = ReviewDocument::from_ooxml(
            &format!(r#"<w:body xmlns:w="{WML_NS}"><w:p>{body}</w:p></w:body>"#),
            &format!(r#"<w:comments xmlns:w="{WML_NS}">{comments}</w:comments>"#),
        )?;
        assert_eq!(
            evaluate(&doc, Access::Editable)?.totals.unresolved_threads,
            MAX_COMMENTS
        );
        doc.resolve_comment(0)?;
        doc.reply_to_comment(0, by(u32::MAX, "Reply")?, "ok")?;
        assert_eq!(evaluate(&doc, Access::Editable), Err(Error::CommentLimit));
        Ok(())
    }
}
