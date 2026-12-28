//! Bounded text revisions and comment threads over [`crate::review`] OOXML fragments.
//!
//! Offsets count Unicode scalar values in a paragraph's raw text, including pending
//! insertions and deletions. Ranges are half-open. A root comment owns one
//! `w:commentRangeStart` / `w:commentRangeEnd` pair. Removing its text collapses
//! the range and keeps the thread. Replies share its anchor and resolution state.
//!
//! Revision IDs strictly increase in edit order. A later edit can precede an
//! earlier one in the XML. Comments have a separate ID space shared by roots
//! and replies. Authors and UTC timestamps may recur across distinct IDs.

#![forbid(unsafe_code)]

use std::fmt;

use crate::package::{parse_xml, WML_NS};
use crate::review::ReviewDocument;
pub use crate::review::{
    ApplyOutcome, Attribution, CommentAnchor, CommentId, OoxmlFragments, ReviewError, RevisionId,
};

/// Pending insertions and deletions combined. Decisions free slots, never IDs.
pub const MAX_REVISIONS: usize = 1024;
/// Includes replies and resolved comments.
pub const MAX_COMMENTS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Review(ReviewError),
    RevisionLimit,
    CommentLimit,
    NonMonotonicRevisionId {
        last: RevisionId,
        requested: RevisionId,
    },
}

impl From<ReviewError> for Error {
    fn from(error: ReviewError) -> Self {
        Self::Review(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Review(error) => error.fmt(f),
            Self::RevisionLimit => write!(f, "at most {MAX_REVISIONS} pending revisions allowed"),
            Self::CommentLimit => write!(f, "at most {MAX_COMMENTS} comments allowed"),
            Self::NonMonotonicRevisionId { last, requested } => {
                write!(f, "revision ID {requested} must exceed {last}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Review(error) => Some(error),
            _ => None,
        }
    }
}

/// The review model owns the text, range markers and immutable attributions.
/// Only successful edits advance the last issued ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedChanges {
    document: ReviewDocument,
    last_revision_id: Option<RevisionId>,
}

impl TrackedChanges {
    pub fn from_text(text: &str) -> Result<Self, Error> {
        Self::from_paragraphs([text])
    }

    pub fn from_paragraphs<I, S>(paragraphs: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Ok(Self {
            document: ReviewDocument::from_paragraphs(paragraphs)?,
            last_revision_id: None,
        })
    }

    /// Import a body, comments and optional commentsExtended fragment. Validates
    /// range pairs, references, thread links and attributions before returning.
    /// The greatest pending ID seeds the sequence for an imported document.
    pub fn from_ooxml_fragments(fragments: &OoxmlFragments) -> Result<Self, Error> {
        Self::resume(fragments, None)
    }

    /// OOXML discards decided revisions. To preserve ID history across saves,
    /// store [`Self::last_revision_id`] alongside the fragments and pass it here.
    /// A stale saved value cannot lower the greatest ID present in the XML.
    pub fn resume(
        fragments: &OoxmlFragments,
        last_revision_id: Option<RevisionId>,
    ) -> Result<Self, Error> {
        check_fragment_limits(fragments)?;
        let document = ReviewDocument::from_ooxml_fragments(fragments)?;
        let pending = document.revisions().map(|revision| revision.id()).max();
        Ok(Self {
            document,
            last_revision_id: last_revision_id.max(pending),
        })
    }

    /// Read text, preview decisions and inspect revisions, anchors and threads.
    pub fn document(&self) -> &ReviewDocument {
        &self.document
    }

    pub fn to_ooxml_fragments(&self) -> Result<OoxmlFragments, Error> {
        Ok(self.document.to_ooxml_fragments()?)
    }

    pub fn last_revision_id(&self) -> Option<RevisionId> {
        self.last_revision_id
    }

    /// Smallest available ID, starting at zero. Returns `None` after `u32::MAX`.
    pub fn next_revision_id(&self) -> Option<RevisionId> {
        match self.last_revision_id {
            None => Some(0),
            Some(id) => id.checked_add(1),
        }
    }

    fn track(
        &mut self,
        id: RevisionId,
        edit: impl FnOnce(&mut ReviewDocument) -> Result<(), ReviewError>,
    ) -> Result<(), Error> {
        if let Some(last) = self.last_revision_id {
            if id <= last {
                return Err(Error::NonMonotonicRevisionId {
                    last,
                    requested: id,
                });
            }
        }
        if self.document.revision_count() >= MAX_REVISIONS {
            return Err(Error::RevisionLimit);
        }
        edit(&mut self.document)?;
        self.last_revision_id = Some(id);
        Ok(())
    }

    /// Add a `w:ins` at a raw character boundary.
    pub fn track_insertion(
        &mut self,
        paragraph: usize,
        offset: usize,
        text: &str,
        attribution: Attribution,
    ) -> Result<(), Error> {
        self.track(attribution.id(), |doc| {
            doc.track_insertion(paragraph, offset, text, attribution)
        })
    }

    /// Mark existing text with `w:del` and retain it as `w:delText` until decided.
    pub fn track_deletion(
        &mut self,
        paragraph: usize,
        start: usize,
        end: usize,
        attribution: Attribution,
    ) -> Result<(), Error> {
        self.track(attribution.id(), |doc| {
            doc.track_deletion(paragraph, start, end, attribution)
        })
    }

    pub fn accept_revision(&mut self, id: RevisionId) -> Result<ApplyOutcome, Error> {
        Ok(self.document.accept_revision(id)?)
    }

    pub fn reject_revision(&mut self, id: RevisionId) -> Result<ApplyOutcome, Error> {
        Ok(self.document.reject_revision(id)?)
    }

    pub fn accept_all(&mut self) -> ApplyOutcome {
        self.document.accept_all()
    }

    pub fn reject_all(&mut self) -> ApplyOutcome {
        self.document.reject_all()
    }

    pub fn add_comment(
        &mut self,
        attribution: Attribution,
        body: &str,
        anchor: CommentAnchor,
    ) -> Result<(), Error> {
        self.check_comment_capacity()?;
        self.document.add_comment(
            attribution,
            body,
            anchor.paragraph,
            anchor.start,
            anchor.end,
        )?;
        Ok(())
    }

    pub fn reply_to_comment(
        &mut self,
        parent: CommentId,
        attribution: Attribution,
        body: &str,
    ) -> Result<(), Error> {
        self.check_comment_capacity()?;
        Ok(self.document.reply_to_comment(parent, attribution, body)?)
    }

    fn check_comment_capacity(&self) -> Result<(), Error> {
        if self.document.comment_count() >= MAX_COMMENTS {
            return Err(Error::CommentLimit);
        }
        Ok(())
    }

    /// Resolve the entire thread containing this root or reply.
    pub fn resolve_thread(&mut self, id: CommentId) -> Result<(), Error> {
        Ok(self.document.resolve_comment(id)?)
    }

    /// Reopen the entire thread containing this root or reply.
    pub fn reopen_thread(&mut self, id: CommentId) -> Result<(), Error> {
        Ok(self.document.reopen_comment(id)?)
    }
}

// Count namespace-qualified elements before building per-character annotations
// and running the review model's pairwise revision overlap validation.
fn check_fragment_limits(fragments: &OoxmlFragments) -> Result<(), Error> {
    let mut revisions = MAX_REVISIONS;
    let mut comments = MAX_COMMENTS;
    for (fragment, xml) in [
        ("comments", &fragments.comments_xml),
        ("document", &fragments.document_xml),
    ] {
        let tree = parse_xml(fragment, xml).map_err(|error| ReviewError::MalformedXml {
            fragment,
            detail: error.to_string(),
        })?;
        for node in tree.descendants() {
            let tag = node.tag_name();
            if tag.namespace() != Some(WML_NS) {
                continue;
            }
            match tag.name() {
                "ins" | "del" => {
                    revisions = revisions.checked_sub(1).ok_or(Error::RevisionLimit)?;
                }
                "comment" => {
                    comments = comments.checked_sub(1).ok_or(Error::CommentLimit)?;
                }
                "moveFrom" | "moveTo" | "rPrChange" | "pPrChange" => {
                    return Err(ReviewError::UnsupportedElement(tag.name().to_owned()).into());
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATE: &str = "2024-02-29T12:34:56.789Z";

    fn by(id: u32) -> Result<Attribution, ReviewError> {
        Attribution::parse(id, "A & B <'\">", DATE)
    }

    fn anchor(start: usize, end: usize) -> CommentAnchor {
        CommentAnchor {
            paragraph: 0,
            start,
            end,
        }
    }

    #[test]
    fn decisions_keep_unrelated_changes_and_restore_deleted_text() -> Result<(), Error> {
        let mut edits = TrackedChanges::from_paragraphs(["a旧b", "next"])?;
        edits.track_deletion(0, 1, 2, by(1)?)?;
        edits.track_insertion(0, 2, "新", Attribution::parse(2, "Sam", DATE)?)?;
        let mut accepted = edits.clone();
        let mut rejected = edits.clone();
        let mut both = edits.clone();

        assert_eq!(edits.accept_revision(1)?.applied(), &[1]);
        assert_eq!(edits.document().raw_text(), "a新b\nnext");
        assert_eq!(edits.document().revision_span(2)?.start, 1);
        edits.reject_revision(2)?;
        assert_eq!(edits.document().raw_text(), "ab\nnext");

        both.reject_revision(1)?;
        both.accept_revision(2)?;
        assert_eq!(both.document().raw_text(), "a旧新b\nnext");
        let xml = both.to_ooxml_fragments()?.document_xml;
        assert!(!xml.contains("<w:del") && !xml.contains("<w:ins"));

        assert_eq!(accepted.accept_all().applied(), &[1, 2]);
        assert_eq!(accepted.document().raw_text(), "a新b\nnext");
        assert!(accepted.accept_all().is_empty());
        assert_eq!(rejected.reject_all().applied(), &[1, 2]);
        assert_eq!(rejected.document().raw_text(), "a旧b\nnext");
        assert!(rejected.reject_all().is_empty());
        Ok(())
    }

    #[test]
    fn ids_follow_edit_order_and_survive_decisions_and_resume() -> Result<(), Error> {
        let mut edits = TrackedChanges::from_text("ab")?;
        assert_eq!(edits.next_revision_id(), Some(0));
        edits.track_insertion(0, 2, "c", by(0)?)?;
        edits.track_deletion(0, 0, 1, by(7)?)?;
        let xml = edits.to_ooxml_fragments()?;
        let mut edits = TrackedChanges::resume(&xml, Some(2))?;
        assert_eq!(edits.next_revision_id(), Some(8));
        edits.reject_revision(7)?;
        for requested in [0, 6, 7] {
            assert_eq!(
                edits.track_insertion(0, 0, "x", by(requested)?),
                Err(Error::NonMonotonicRevisionId { last: 7, requested })
            );
        }
        edits.accept_all();
        let mut edits =
            TrackedChanges::resume(&edits.to_ooxml_fragments()?, edits.last_revision_id())?;
        assert_eq!(edits.next_revision_id(), Some(8));
        edits.track_deletion(0, 0, 1, by(u32::MAX)?)?;
        edits.reject_all();
        assert_eq!(edits.next_revision_id(), None);
        assert!(edits.track_deletion(0, 0, 1, by(0)?).is_err());
        assert_eq!(edits.document().raw_text(), "abc");
        Ok(())
    }

    #[test]
    fn nested_decision_preserves_the_thread_and_retires_both_ids() -> Result<(), Error> {
        let mut edits = TrackedChanges::from_text("ab")?;
        edits.track_insertion(0, 1, "xyz", by(5)?)?;
        edits.track_deletion(0, 2, 3, by(6)?)?;
        edits.add_comment(by(5)?, "note", anchor(2, 3))?;
        let mut xml = edits.to_ooxml_fragments()?;
        let mut loaded = TrackedChanges::from_ooxml_fragments(&xml)?;
        assert_eq!(loaded.reject_revision(5)?.cascade_removed(), &[6]);
        assert_eq!(loaded.document().raw_text(), "ab");
        assert_eq!(loaded.document().comment_anchor(5)?, anchor(1, 1));
        assert_eq!(loaded.next_revision_id(), Some(7));

        xml.document_xml = xml.document_xml.replace(r#"w:id="6""#, r#"w:id="5""#);
        assert_eq!(
            TrackedChanges::from_ooxml_fragments(&xml),
            Err(Error::Review(ReviewError::DuplicateRevisionId(5)))
        );
        Ok(())
    }

    #[test]
    fn invalid_input_is_atomic_and_does_not_consume_ids() -> Result<(), Error> {
        assert!(Attribution::parse(1, "  ", DATE).is_err());
        assert!(Attribution::parse(1, "A", "2025-02-29T00:00:00Z").is_err());
        let mut edits = TrackedChanges::from_text("x")?;
        edits.add_comment(by(0)?, "note", anchor(0, 1))?;
        let before = edits.clone();
        assert!(edits.track_insertion(0, 0, "\0", by(1)?).is_err());
        assert!(edits.track_deletion(0, 0, usize::MAX, by(1)?).is_err());
        assert!(edits.accept_revision(1).is_err());
        assert!(edits.reject_revision(1).is_err());
        assert!(edits.add_comment(by(1)?, "\u{b}", anchor(0, 1)).is_err());
        assert!(edits.reply_to_comment(1, by(2)?, "missing").is_err());
        assert_eq!(
            edits.reply_to_comment(0, by(0)?, "duplicate"),
            Err(Error::Review(ReviewError::DuplicateCommentId(0)))
        );
        assert_eq!(edits, before);
        edits.track_insertion(0, 0, "ok", by(1)?)?;
        Ok(())
    }

    #[test]
    fn escaped_text_attribution_and_threads_round_trip() -> Result<(), Error> {
        let mut edits = TrackedChanges::from_text(" 🦀& ")?;
        edits.track_deletion(0, 1, 3, by(1)?)?;
        edits.track_insertion(0, 4, " <w:ins/>\t]]> ", by(2)?)?;
        edits.add_comment(by(1)?, " <&>\n二 ", anchor(1, 3))?;
        edits.reply_to_comment(1, by(2)?, "reply")?;
        edits.add_comment(by(3)?, "other", anchor(0, 1))?;
        edits.resolve_thread(2)?;
        let xml = edits.to_ooxml_fragments()?;
        assert!(xml
            .document_xml
            .contains("<w:delText xml:space=\"preserve\">🦀&amp;"));
        assert!(xml
            .document_xml
            .contains(r#"&lt;w:ins/&gt;</w:t><w:tab/><w:t xml:space="preserve">]]&gt; "#));
        assert!(xml.document_xml.contains("A &amp; B &lt;&apos;&quot;&gt;"));
        assert!(xml.comments_extended_xml.contains("w15:done=\"1\""));
        let mut loaded = TrackedChanges::from_ooxml_fragments(&xml)?;
        assert_eq!(loaded, edits);
        assert_eq!(loaded.document().thread(1)?.len(), 2);
        assert!(loaded
            .document()
            .thread(1)?
            .iter()
            .all(|item| item.is_resolved()));
        assert!(loaded
            .document()
            .comment(3)
            .is_some_and(|item| !item.is_resolved()));
        loaded.accept_revision(1)?;
        assert_eq!(loaded.document().comment_anchor(2)?, anchor(1, 1));
        loaded.reopen_thread(1)?;
        assert!(loaded.document().comments().all(|item| !item.is_resolved()));
        let round_trip = TrackedChanges::from_ooxml_fragments(&loaded.to_ooxml_fragments()?)?;
        assert_eq!(round_trip.document(), loaded.document());
        Ok(())
    }

    #[test]
    fn dangling_duplicate_and_reversed_markers_fail_import() -> Result<(), Error> {
        let mut edits = TrackedChanges::from_text("x")?;
        edits.add_comment(by(4)?, "note", anchor(0, 1))?;
        let xml = edits.to_ooxml_fragments()?;
        let start = r#"<w:commentRangeStart w:id="4"/>"#;
        let end = r#"<w:commentRangeEnd w:id="4"/>"#;
        for (from, to, error) in [
            (start, "", ReviewError::MissingCommentRangeStart(4)),
            (end, "", ReviewError::MissingCommentRangeEnd(4)),
            (
                end,
                r#"<w:commentRangeEnd w:id="5"/>"#,
                ReviewError::UnknownCommentReference(5),
            ),
            (start, end, ReviewError::DuplicateCommentRangeEnd(4)),
            (
                r#"<w:r><w:commentReference w:id="4"/></w:r>"#,
                "",
                ReviewError::MissingCommentReference(4),
            ),
        ] {
            let mut bad = xml.clone();
            bad.document_xml = bad.document_xml.replace(from, to);
            assert_eq!(
                TrackedChanges::from_ooxml_fragments(&bad),
                Err(Error::Review(error))
            );
        }
        let mut reversed = xml;
        reversed.document_xml = reversed
            .document_xml
            .replace(end, "")
            .replace(start, &format!("{end}{start}"));
        assert_eq!(
            TrackedChanges::from_ooxml_fragments(&reversed),
            Err(Error::Review(ReviewError::CommentRangeOutOfOrder(4)))
        );
        Ok(())
    }

    #[test]
    fn revision_cap_applies_to_import_and_edits_and_decisions_free_capacity() -> Result<(), Error> {
        let mut body = String::new();
        for id in 0..MAX_REVISIONS {
            body.push_str(&format!(
                r#"<m:ins m:id="{id}" m:author="A" m:date="{DATE}"><m:r><m:t>a</m:t></m:r></m:ins>"#
            ));
        }
        let mut xml = OoxmlFragments::new(
            format!(r#"<m:body xmlns:m="{WML_NS}"><m:p>{body}</m:p></m:body>"#),
            format!(r#"<m:comments xmlns:m="{WML_NS}"/>"#),
        );
        let mut edits = TrackedChanges::from_ooxml_fragments(&xml)?;
        assert_eq!(edits.document().revision_count(), MAX_REVISIONS);
        assert_eq!(
            edits.track_deletion(0, 0, 1, by(u32::MAX)?),
            Err(Error::RevisionLimit)
        );
        edits.accept_revision(0)?;
        edits.track_deletion(0, 0, 1, by(u32::MAX)?)?;
        xml.document_xml = xml.document_xml.replace("</m:p>", "<m:del/></m:p>");
        assert_eq!(
            TrackedChanges::from_ooxml_fragments(&xml),
            Err(Error::RevisionLimit)
        );
        Ok(())
    }

    #[test]
    fn roots_and_replies_share_a_cap_even_after_resolution() -> Result<(), Error> {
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
        let mut xml = OoxmlFragments::new(
            format!(r#"<w:body xmlns:w="{WML_NS}"><w:p>{body}</w:p></w:body>"#),
            format!(r#"<w:comments xmlns:w="{WML_NS}">{comments}</w:comments>"#),
        );
        let mut edits = TrackedChanges::from_ooxml_fragments(&xml)?;
        edits.resolve_thread(0)?;
        assert_eq!(
            edits.reply_to_comment(0, by(u32::MAX)?, "reply"),
            Err(Error::CommentLimit)
        );
        assert_eq!(
            edits.add_comment(by(u32::MAX)?, "note", anchor(0, 1)),
            Err(Error::CommentLimit)
        );
        xml.comments_xml = xml
            .comments_xml
            .replace("</w:comments>", "<w:comment/></w:comments>");
        assert_eq!(
            TrackedChanges::from_ooxml_fragments(&xml),
            Err(Error::CommentLimit)
        );
        Ok(())
    }
}
