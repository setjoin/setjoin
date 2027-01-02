//! Bounded thread plans for the canonical [review](crate::review) fragments.
//!
//! Every comment has a final-paragraph `w14:paraId` and one matching
//! `w15:commentEx`. Earlier paragraph IDs also remain reserved for replies.
//! Only roots own a range. Every member, including each
//! nested reply, has one reference at the root's end. Collapsed ranges are
//! valid. Omitted `w15:done` means open. All members must agree on state.
//! This module never opens a package or modifies the input fragments.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::package::{parse_xml, WML_NS};
pub use crate::review::{CommentAnchor, OoxmlFragments};
use crate::review::{CommentId, ReviewDocument, ReviewError};
pub use crate::tracked_changes::MAX_COMMENTS;
use crate::tracked_changes::MAX_REVISIONS;

const W14: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
const W15: &str = "http://schemas.microsoft.com/office/word/2012/wordml";

/// Number of levels including the root.
pub const MAX_THREAD_DEPTH: usize = 32;
/// Applies independently to the body and comments fragments.
pub const MAX_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;
/// Enough for one canonical extension record per admitted comment.
pub const MAX_EXTENDED_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Review(ReviewError),
    InvalidXml(&'static str),
    FragmentLimit,
    CommentLimit,
    RevisionLimit,
    MissingFinalParaId,
    IncompleteExtension,
    InconsistentDone(CommentId),
    DepthLimit,
}

impl From<ReviewError> for Error {
    fn from(error: ReviewError) -> Self {
        Self::Review(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Review(error) => error.fmt(f),
            Self::InvalidXml(part) => write!(f, "invalid {part} XML"),
            Self::FragmentLimit => f.write_str("comment thread XML exceeds the byte limit"),
            Self::CommentLimit => f.write_str("too many comments or comment markers"),
            Self::RevisionLimit => f.write_str("too many tracked revisions"),
            Self::MissingFinalParaId => f.write_str("missing final comment paragraph ID"),
            Self::IncompleteExtension => f.write_str("expected one commentEx per comment"),
            Self::InconsistentDone(id) => write!(f, "reply {id} disagrees with its thread state"),
            Self::DepthLimit => write!(f, "comment thread exceeds {MAX_THREAD_DEPTH} levels"),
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

/// Comment IDs and paragraph IDs occupy independent spaces. The latter are
/// nonzero 31-bit numbers represented as eight hexadecimal digits in XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadLink {
    pub id: CommentId,
    pub para_id: u32,
    pub parent_id: Option<CommentId>,
    pub root_id: CommentId,
    pub depth: usize,
}

/// Metadata for a new reply. Its only body marker is a commentReference
/// immediately after the root range end, at the same raw character offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyPlan {
    pub link: ThreadLink,
    pub para_id_parent: u32,
    pub done: bool,
    pub anchor: CommentAnchor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentThreads {
    document: ReviewDocument,
    links: BTreeMap<CommentId, ThreadLink>,
    used_para_ids: BTreeSet<u32>,
}

impl CommentThreads {
    /// Validate all three fragments before exposing any thread. The review
    /// parser checks namespaces, IDs, dangling parents, cycles, marker pairs
    /// and reference order/position. It accepts sparse extension metadata for
    /// legacy documents, so require complete coverage here.
    pub fn from_ooxml_fragments(parts: &OoxmlFragments) -> Result<Self, Error> {
        let para_ids = preflight(parts)?;
        let document = ReviewDocument::from_ooxml_fragments(parts)?;
        let mut links = BTreeMap::new();
        for comment in document.comments() {
            let id = comment.id();
            let mut root = comment;
            let mut depth = 1;
            while let Some(parent) = root.parent_id() {
                depth = reply_depth(depth)?;
                root = document
                    .comment(parent)
                    .ok_or(ReviewError::CommentNotFound(parent))?;
            }
            if root.is_resolved() != comment.is_resolved() {
                return Err(Error::InconsistentDone(id));
            }
            links.insert(
                id,
                ThreadLink {
                    id,
                    para_id: *para_ids
                        .final_by_comment
                        .get(&id)
                        .ok_or(Error::MissingFinalParaId)?,
                    parent_id: comment.parent_id(),
                    root_id: root.id(),
                    depth,
                },
            );
        }
        Ok(Self {
            document,
            links,
            used_para_ids: para_ids.all,
        })
    }

    /// Stable comment-ID order, independent of XML and parent order.
    pub fn links(&self) -> impl ExactSizeIterator<Item = &ThreadLink> {
        self.links.values()
    }

    pub fn link(&self, id: CommentId) -> Result<&ThreadLink, Error> {
        self.links
            .get(&id)
            .ok_or_else(|| ReviewError::CommentNotFound(id).into())
    }

    pub fn anchor(&self, id: CommentId) -> Result<CommentAnchor, Error> {
        Ok(self.document.comment_anchor(id)?)
    }

    pub fn is_resolved(&self, id: CommentId) -> Result<bool, Error> {
        Ok(self
            .document
            .comment(id)
            .ok_or(ReviewError::CommentNotFound(id))?
            .is_resolved())
    }

    /// Check a prospective reply against this snapshot without reserving IDs.
    pub fn plan_reply(
        &self,
        parent_id: CommentId,
        id: CommentId,
        para_id: u32,
    ) -> Result<ReplyPlan, Error> {
        let parent = self.link(parent_id)?;
        if self.links.len() >= MAX_COMMENTS {
            return Err(Error::CommentLimit);
        }
        if self.links.contains_key(&id) {
            return Err(ReviewError::DuplicateCommentId(id).into());
        }
        if !(1..=0x7fff_ffff).contains(&para_id) {
            return Err(ReviewError::InvalidCommentParaId(format!("{para_id:08X}")).into());
        }
        if self.used_para_ids.contains(&para_id) {
            return Err(ReviewError::DuplicateCommentParaId(format!("{para_id:08X}")).into());
        }
        Ok(ReplyPlan {
            link: ThreadLink {
                id,
                para_id,
                parent_id: Some(parent_id),
                root_id: parent.root_id,
                depth: reply_depth(parent.depth)?,
            },
            para_id_parent: parent.para_id,
            done: self.is_resolved(parent_id)?,
            anchor: self.anchor(parent_id)?,
        })
    }

    /// Resolve the whole thread via any member. Repeated requests are idempotent.
    pub fn resolve_thread(&mut self, id: CommentId) -> Result<(), Error> {
        if !self.is_resolved(id)? {
            self.document.resolve_comment(id)?;
        }
        Ok(())
    }

    /// Reopen the whole thread via any member.
    pub fn reopen_thread(&mut self, id: CommentId) -> Result<(), Error> {
        if self.is_resolved(id)? {
            self.document.reopen_comment(id)?;
        }
        Ok(())
    }

    /// Replacement for word/commentsExtended.xml only. Preserve the original
    /// paragraph IDs so the unchanged comments and body still join correctly.
    pub fn comments_extended_xml(&self) -> Result<String, Error> {
        let mut xml = format!(r#"<w15:commentsEx xmlns:w15="{W15}">"#);
        for link in self.links() {
            xml.push_str(&format!(
                r#"<w15:commentEx w15:paraId="{:08X}""#,
                link.para_id
            ));
            if let Some(parent) = link.parent_id {
                let para_id = self.link(parent)?.para_id;
                xml.push_str(&format!(r#" w15:paraIdParent="{para_id:08X}""#));
            }
            let done = u8::from(self.is_resolved(link.id)?);
            xml.push_str(&format!(r#" w15:done="{done}"/>"#));
        }
        xml.push_str("</w15:commentsEx>");
        Ok(xml)
    }
}

fn reply_depth(parent: usize) -> Result<usize, Error> {
    parent
        .checked_add(1)
        .filter(|&depth| depth <= MAX_THREAD_DEPTH)
        .ok_or(Error::DepthLimit)
}

#[derive(Default)]
struct ParagraphIds {
    final_by_comment: BTreeMap<CommentId, u32>,
    all: BTreeSet<u32>,
}

// Bound the inventories before review expands text into annotated characters.
// Keep the original paragraph IDs because review's full export renumbers them.
fn preflight(parts: &OoxmlFragments) -> Result<ParagraphIds, Error> {
    if parts.document_xml.len() > MAX_FRAGMENT_BYTES
        || parts.comments_xml.len() > MAX_FRAGMENT_BYTES
        || parts.comments_extended_xml.len() > MAX_EXTENDED_BYTES
    {
        return Err(Error::FragmentLimit);
    }
    let ids = paragraph_ids(&parts.comments_xml)?;
    // Review rejects duplicate and unknown extension keys, so equal counts
    // imply a bijection once its validation has succeeded.
    let count = parse_xml("commentsExtended", &parts.comments_extended_xml)
        .map_err(|_| Error::InvalidXml("commentsExtended"))?
        .root_element()
        .children()
        .filter(|n| n.has_tag_name((W15, "commentEx")))
        .count();
    if count > MAX_COMMENTS {
        return Err(Error::CommentLimit);
    }
    if count != ids.final_by_comment.len() {
        return Err(Error::IncompleteExtension);
    }
    check_body_limits(&parts.document_xml)?;
    Ok(ids)
}

fn paragraph_ids(xml: &str) -> Result<ParagraphIds, Error> {
    let comments = parse_xml("comments", xml).map_err(|_| Error::InvalidXml("comments"))?;
    let mut ids = ParagraphIds::default();
    for comment in comments
        .root_element()
        .children()
        .filter(|n| n.has_tag_name((WML_NS, "comment")))
    {
        if ids.final_by_comment.len() >= MAX_COMMENTS {
            return Err(Error::CommentLimit);
        }
        let id = comment
            .attribute((WML_NS, "id"))
            .and_then(|value| value.parse::<CommentId>().ok())
            .ok_or(Error::InvalidXml("comments"))?;
        // Only the last paragraph can identify a thread. An unnumbered
        // last paragraph must clear any earlier ID.
        let mut final_id = None;
        for p in comment.children().filter(|n| n.has_tag_name((WML_NS, "p"))) {
            final_id = p
                .attribute((W14, "paraId"))
                .map(|value| u32::from_str_radix(value, 16))
                .transpose()
                .map_err(|_| Error::InvalidXml("comments"))?;
            if let Some(para_id) = final_id {
                ids.all.insert(para_id);
            }
        }
        let para_id = final_id.ok_or(Error::MissingFinalParaId)?;
        if ids.final_by_comment.insert(id, para_id).is_some() {
            return Err(ReviewError::DuplicateCommentId(id).into());
        }
    }
    Ok(ids)
}

fn check_body_limits(xml: &str) -> Result<(), Error> {
    let body = parse_xml("document", xml).map_err(|_| Error::InvalidXml("document"))?;
    let mut revisions = MAX_REVISIONS;
    let mut markers = MAX_COMMENTS * 3;
    for node in body.descendants() {
        let tag = node.tag_name();
        if tag.namespace() != Some(WML_NS) {
            continue;
        }
        match tag.name() {
            "ins" | "del" | "moveFrom" | "moveTo" | "rPrChange" | "pPrChange" => {
                revisions = revisions.checked_sub(1).ok_or(Error::RevisionLimit)?;
            }
            "commentRangeStart" | "commentRangeEnd" | "commentReference" => {
                markers = markers.checked_sub(1).ok_or(Error::CommentLimit)?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const START: &str = r#"<w:commentRangeStart w:id="0"/>"#;
    const END: &str = r#"<w:commentRangeEnd w:id="0"/>"#;
    const TEXT: &str = "<w:r><w:t>abc</w:t></w:r>";
    const REPLY: &str = r#"<w:r><w:commentReference w:id="1"/></w:r>"#;

    // The child's extension can precede its parent. Paragraph IDs deliberately
    // differ from both the comment IDs and review's sequential export IDs.
    fn fixture(count: usize, chain: bool) -> OoxmlFragments {
        let mut body = format!(r#"<w:body xmlns:w="{WML_NS}"><w:p>{START}{TEXT}{END}"#);
        let mut comments = format!(r#"<w:comments xmlns:w="{WML_NS}" xmlns:w14="{W14}">"#);
        let mut extended = format!(r#"<w15:commentsEx xmlns:w15="{W15}">"#);
        for id in (0..count).rev() {
            let para = id + 10;
            body.push_str(&format!(r#"<w:r><w:commentReference w:id="{id}"/></w:r>"#));
            comments.push_str(&format!(
                r#"<w:comment w:id="{id}" w:author="A" w:date="2026-01-01T00:00:00Z"><w:p w14:paraId="{para:08x}">{TEXT}</w:p></w:comment>"#
            ));
            extended.push_str(&format!(r#"<w15:commentEx w15:paraId="{para:08X}""#));
            if id != 0 {
                let parent = if chain { para - 1 } else { 10 };
                extended.push_str(&format!(r#" w15:paraIdParent="{parent:08X}""#));
            }
            extended.push_str("/>");
        }
        body.push_str("</w:p></w:body>");
        comments.push_str("</w:comments>");
        extended.push_str("</w15:commentsEx>");
        OoxmlFragments::new_with_comments_extended(body, comments, extended)
    }

    #[test]
    fn nested_reply_and_thread_state_preserve_original_ids() -> Result<(), Error> {
        let mut parts = fixture(3, true);
        // Turn the last child into a separate root with a collapsed range.
        parts.comments_extended_xml = parts
            .comments_extended_xml
            .replace(r#" w15:paraIdParent="0000000B""#, "");
        parts.document_xml = parts.document_xml.replace(
            END,
            &format!(r#"{END}<w:commentRangeStart w:id="2"/><w:commentRangeEnd w:id="2"/>"#),
        );
        let mut threads = CommentThreads::from_ooxml_fragments(&parts)?;
        assert_eq!(
            threads.anchor(2)?,
            CommentAnchor {
                paragraph: 0,
                start: 3,
                end: 3
            }
        );
        assert!(!threads.is_resolved(1)?);
        threads.resolve_thread(1)?;
        threads.resolve_thread(0)?;
        assert!(threads.is_resolved(0)? && threads.is_resolved(1)?);
        assert!(!threads.is_resolved(2)?);
        let plan = threads.plan_reply(1, u32::MAX, 0x7fff_ffff)?;
        assert_eq!(plan.link.parent_id, Some(1));
        assert_eq!(plan.link.root_id, 0);
        assert_eq!(plan.link.depth, 3);
        assert_eq!(plan.para_id_parent, 11);
        assert_eq!(
            plan.anchor,
            CommentAnchor {
                paragraph: 0,
                start: 0,
                end: 3
            }
        );
        assert!(plan.done);
        assert_eq!(threads.links().len(), 3);

        parts.comments_extended_xml = threads.comments_extended_xml()?;
        assert!(parts
            .comments_extended_xml
            .contains(r#"w15:paraIdParent="0000000A""#));
        let mut loaded = CommentThreads::from_ooxml_fragments(&parts)?;
        assert_eq!(loaded, threads);
        loaded.reopen_thread(1)?;
        parts.comments_extended_xml = loaded.comments_extended_xml()?;
        let reopened = CommentThreads::from_ooxml_fragments(&parts)?;
        assert!(!reopened.is_resolved(0)? && !reopened.is_resolved(1)?);
        assert_eq!(reopened.anchor(1)?, plan.anchor);
        Ok(())
    }

    #[test]
    fn replies_respect_nonfinal_paragraph_ids_after_extension_round_trip() -> Result<(), Error> {
        let mut parts = fixture(2, false);
        let last = r#"<w:p w14:paraId="0000000a">"#;
        parts.comments_xml = parts.comments_xml.replace(
            last,
            &format!(
                r#"<w:p w14:paraId="000000af"><w:pPr><w:pStyle w:val="CommentText"/></w:pPr>
                <w:r><w:rPr><w:b/></w:rPr><w:t>First</w:t></w:r></w:p>
                <w:p>{TEXT}</w:p><w:p w14:paraId="000000BC">{TEXT}</w:p>{last}"#
            ),
        );
        let mut threads = CommentThreads::from_ooxml_fragments(&parts)?;
        threads.resolve_thread(1)?;
        let original = threads.clone();
        parts.comments_extended_xml = threads.comments_extended_xml()?;
        assert_eq!(
            parts
                .comments_extended_xml
                .matches("<w15:commentEx ")
                .count(),
            2
        );
        let loaded = CommentThreads::from_ooxml_fragments(&parts)?;
        for snapshot in [&threads, &loaded] {
            for occupied in [0xAF, 0xBC, 10, 11] {
                assert_eq!(
                    snapshot.plan_reply(1, 2, occupied),
                    Err(Error::Review(ReviewError::DuplicateCommentParaId(format!(
                        "{occupied:08X}"
                    ))))
                );
            }
            let plan = snapshot.plan_reply(0, 2, 12)?;
            assert_eq!(plan.para_id_parent, 10);
            assert!(plan.done);
        }
        assert_eq!(loaded, original);
        assert_eq!(threads, original);
        Ok(())
    }

    #[test]
    fn failed_plans_and_transitions_are_atomic() -> Result<(), Error> {
        let mut threads = CommentThreads::from_ooxml_fragments(&fixture(3, true))?;
        let original = threads.clone();
        for (parent, id, para_id) in [
            (9, 3, 13),
            (0, 2, 13),
            (0, 3, 10),
            (0, 3, 0),
            (0, 3, 0x8000_0000),
        ] {
            assert!(threads.plan_reply(parent, id, para_id).is_err());
        }
        assert!(threads.resolve_thread(9).is_err());
        assert!(threads.reopen_thread(9).is_err());
        assert_eq!(threads, original);
        Ok(())
    }

    #[test]
    fn rejects_orphans_cycles_and_ambiguous_extension_records() {
        let parts = fixture(3, true);
        let root = r#"<w15:commentEx w15:paraId="0000000A"/>"#;
        let parent = r#"paraIdParent="0000000A""#;
        let mut inconsistent = parts.clone();
        inconsistent.comments_extended_xml = parts.comments_extended_xml.replace(
            root,
            r#"<w15:commentEx w15:paraId="0000000A" w15:done="1"/>"#,
        );
        assert_eq!(
            CommentThreads::from_ooxml_fragments(&inconsistent),
            Err(Error::InconsistentDone(1))
        );
        for (from, to) in [
            (root, ""),
            (
                root,
                r#"<w15:commentEx w15:paraId="0000000A" w15:done="true"/>"#,
            ),
            (parent, r#"paraIdParent="000000FF""#),
            (parent, r#"paraIdParent="0000000B""#),
            (parent, r#"paraIdParent="0000000C""#),
            ("0000000C", "0000000b"),
            ("0000000C", "0000000D"),
            ("0000000C", "00000000"),
            ("0000000C", "80000000"),
            ("0000000C", "BAD"),
            (W15, W14),
        ] {
            let mut bad = parts.clone();
            bad.comments_extended_xml = bad.comments_extended_xml.replace(from, to);
            assert!(
                CommentThreads::from_ooxml_fragments(&bad).is_err(),
                "{from} -> {to}"
            );
        }
    }

    #[test]
    fn requires_unique_comment_ids_and_final_paragraph_ids() {
        for (from, to) in [
            (r#"w:id="1""#, r#"w:id="0""#),
            ("0000000b", "0000000A"),
            (r#" w14:paraId="0000000b""#, ""),
            (
                "</w:comment>",
                "<w:p><w:r><w:t>extra</w:t></w:r></w:p></w:comment>",
            ),
        ] {
            let mut parts = fixture(2, false);
            parts.comments_xml = parts.comments_xml.replacen(from, to, 1);
            assert!(
                CommentThreads::from_ooxml_fragments(&parts).is_err(),
                "{from} -> {to}"
            );
        }
    }

    #[test]
    fn requires_exactly_one_ordered_root_pair_and_colocated_references() {
        for content in [
            format!("{TEXT}{END}{REPLY}"),
            format!("{START}{TEXT}{REPLY}"),
            format!("{END}{START}{REPLY}"),
            format!("{START}{START}{END}{REPLY}"),
            format!("{START}{END}{END}{REPLY}"),
            format!("{START}</w:p><w:p>{END}{REPLY}"),
            format!("{START}{END}"),
            format!("{START}{END}{REPLY}{REPLY}"),
            format!("{START}{REPLY}{END}"),
            format!("{START}{END}{TEXT}{REPLY}"),
            format!("{START}{END}{REPLY}{}", REPLY.replace('1', "9")),
            format!(
                "{}{}{}{}{}",
                START,
                START.replace('0', "1"),
                END.replace('0', "1"),
                END,
                REPLY
            ),
        ] {
            let mut parts = fixture(2, false);
            parts.document_xml = parts
                .document_xml
                .replace(&format!("{START}{TEXT}{END}{REPLY}"), &content);
            assert!(
                CommentThreads::from_ooxml_fragments(&parts).is_err(),
                "{content}"
            );
        }
    }

    #[test]
    fn depth_and_count_bounds_apply_to_import_and_new_replies() -> Result<(), Error> {
        let deep = CommentThreads::from_ooxml_fragments(&fixture(MAX_THREAD_DEPTH, true))?;
        let last = deep.links().last().ok_or(Error::DepthLimit)?.id;
        assert_eq!(deep.link(last)?.depth, MAX_THREAD_DEPTH);
        assert_eq!(deep.plan_reply(last, 99, 99), Err(Error::DepthLimit));
        assert_eq!(
            CommentThreads::from_ooxml_fragments(&fixture(MAX_THREAD_DEPTH + 1, true)),
            Err(Error::DepthLimit)
        );
        let wide = CommentThreads::from_ooxml_fragments(&fixture(MAX_COMMENTS, false))?;
        assert_eq!(wide.links().len(), MAX_COMMENTS);
        assert_eq!(wide.plan_reply(0, u32::MAX, 1), Err(Error::CommentLimit));
        assert_eq!(
            CommentThreads::from_ooxml_fragments(&fixture(MAX_COMMENTS + 1, false)),
            Err(Error::CommentLimit)
        );
        Ok(())
    }

    #[test]
    fn refuses_oversize_or_malformed_xml_before_planning() {
        let mut parts = fixture(1, false);
        parts.comments_extended_xml = " ".repeat(MAX_EXTENDED_BYTES + 1);
        assert_eq!(
            CommentThreads::from_ooxml_fragments(&parts),
            Err(Error::FragmentLimit)
        );
        parts.comments_extended_xml.clear();
        assert!(CommentThreads::from_ooxml_fragments(&parts).is_err());
        parts.document_xml = " ".repeat(MAX_FRAGMENT_BYTES + 1);
        assert_eq!(
            CommentThreads::from_ooxml_fragments(&parts),
            Err(Error::FragmentLimit)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_00B0_0025),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_root_ids_survive_resolution(id in 3..=u32::MAX, para in 13..=0x7fff_ffffu32) {
            let mut parts = fixture(3, true);
            let root = format!(r#"w:id="{id}""#);
            parts.document_xml = parts.document_xml.replace(r#"w:id="0""#, &root);
            parts.comments_xml = parts.comments_xml.replace(r#"w:id="0""#, &root)
                .replace("0000000a", &format!("{para:08x}"));
            parts.comments_extended_xml = parts.comments_extended_xml
                .replace("0000000A", &format!("{para:08X}"));
            let mut threads = CommentThreads::from_ooxml_fragments(&parts)?;
            threads.resolve_thread(2)?;
            parts.comments_extended_xml = threads.comments_extended_xml()?;
            let loaded = CommentThreads::from_ooxml_fragments(&parts)?;
            prop_assert_eq!(loaded.link(2)?.root_id, id);
            prop_assert_eq!(loaded.link(id)?.para_id, para);
            prop_assert!(loaded.is_resolved(id)?);
            prop_assert_eq!(loaded, threads);
        }
    }
}
