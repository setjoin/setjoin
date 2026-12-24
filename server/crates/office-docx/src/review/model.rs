//! Pure in-memory dual-author review model.

use std::collections::{BTreeMap, BTreeSet};

use super::error::ReviewError;
use super::types::{
    is_valid_text_char, validate_comment_body, validate_text, ApplyOutcome, Attribution, Author,
    Comment, CommentAnchor, CommentId, OoxmlFragments, Revision, RevisionId, RevisionKind,
    RevisionSpan,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    Char {
        ch: char,
        insertions: BTreeSet<RevisionId>,
        deletions: BTreeSet<RevisionId>,
    },
    CommentStart(CommentId),
    CommentEnd(CommentId),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Paragraph {
    pub(super) tokens: Vec<Token>,
}

/// A pure review document combining tracked insertions/deletions and threaded
/// comments with stable anchors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewDocument {
    pub(super) paragraphs: Vec<Paragraph>,
    pub(super) revisions: BTreeMap<RevisionId, Revision>,
    pub(super) comments: BTreeMap<CommentId, Comment>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Decision {
    Accept,
    Reject,
}

#[derive(Debug)]
struct RevisionTrack {
    paragraph: usize,
    first: usize,
    last: usize,
}

#[derive(Debug, Default)]
struct MarkerTrack {
    starts: usize,
    ends: usize,
    start: Option<(usize, usize, usize)>,
    end: Option<(usize, usize, usize)>,
}

impl ReviewDocument {
    /// Build an empty document with no paragraphs.
    pub fn empty() -> Self {
        Self {
            paragraphs: Vec::new(),
            revisions: BTreeMap::new(),
            comments: BTreeMap::new(),
        }
    }

    /// Build a document from raw paragraph texts.
    pub fn from_paragraphs<I, S>(paragraphs: I) -> Result<Self, ReviewError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Vec::new();
        for text in paragraphs {
            let text = text.as_ref();
            validate_text(text)?;
            let tokens = text
                .chars()
                .map(|ch| Token::Char {
                    ch,
                    insertions: BTreeSet::new(),
                    deletions: BTreeSet::new(),
                })
                .collect();
            parsed.push(Paragraph { tokens });
        }
        let document = Self {
            paragraphs: parsed,
            revisions: BTreeMap::new(),
            comments: BTreeMap::new(),
        };
        document.validate()?;
        Ok(document)
    }

    /// Build a single-paragraph document.
    pub fn from_text(text: &str) -> Result<Self, ReviewError> {
        Self::from_paragraphs([text])
    }

    /// Number of paragraphs.
    pub fn paragraph_count(&self) -> usize {
        self.paragraphs.len()
    }

    fn paragraph(&self, index: usize) -> Result<&Paragraph, ReviewError> {
        let count = self.paragraphs.len();
        self.paragraphs
            .get(index)
            .ok_or(ReviewError::ParagraphOutOfRange { index, count })
    }

    /// Raw paragraph text: all original, inserted and deleted characters.
    pub fn raw_paragraph_text(&self, index: usize) -> Result<String, ReviewError> {
        let paragraph = self.paragraph(index)?;
        let mut text = String::new();
        for token in &paragraph.tokens {
            if let Token::Char { ch, .. } = token {
                text.push(*ch);
            }
        }
        Ok(text)
    }

    /// Paragraph text if every tracked deletion is accepted (deleted text
    /// removed, inserted text kept).
    pub fn accepted_paragraph_text(&self, index: usize) -> Result<String, ReviewError> {
        let paragraph = self.paragraph(index)?;
        let mut text = String::new();
        for token in &paragraph.tokens {
            if let Token::Char { ch, deletions, .. } = token {
                if deletions.is_empty() {
                    text.push(*ch);
                }
            }
        }
        Ok(text)
    }

    /// Paragraph text if every tracked insertion is rejected (inserted text
    /// removed, deleted text kept).
    pub fn rejected_paragraph_text(&self, index: usize) -> Result<String, ReviewError> {
        let paragraph = self.paragraph(index)?;
        let mut text = String::new();
        for token in &paragraph.tokens {
            if let Token::Char { ch, insertions, .. } = token {
                if insertions.is_empty() {
                    text.push(*ch);
                }
            }
        }
        Ok(text)
    }

    /// Raw text of all paragraphs joined with `\n`.
    pub fn raw_text(&self) -> String {
        let mut paragraphs = Vec::with_capacity(self.paragraphs.len());
        for index in 0..self.paragraphs.len() {
            let mut text = String::new();
            if let Some(paragraph) = self.paragraphs.get(index) {
                for token in &paragraph.tokens {
                    if let Token::Char { ch, .. } = token {
                        text.push(*ch);
                    }
                }
            }
            paragraphs.push(text);
        }
        paragraphs.join("\n")
    }

    /// Final text if all tracked deletions are accepted and insertions kept.
    pub fn accepted_text(&self) -> String {
        let mut paragraphs = Vec::with_capacity(self.paragraphs.len());
        for paragraph in &self.paragraphs {
            let mut text = String::new();
            for token in &paragraph.tokens {
                if let Token::Char { ch, deletions, .. } = token {
                    if deletions.is_empty() {
                        text.push(*ch);
                    }
                }
            }
            paragraphs.push(text);
        }
        paragraphs.join("\n")
    }

    /// Final text if all tracked insertions are rejected and deletions kept.
    pub fn rejected_text(&self) -> String {
        let mut paragraphs = Vec::with_capacity(self.paragraphs.len());
        for paragraph in &self.paragraphs {
            let mut text = String::new();
            for token in &paragraph.tokens {
                if let Token::Char { ch, insertions, .. } = token {
                    if insertions.is_empty() {
                        text.push(*ch);
                    }
                }
            }
            paragraphs.push(text);
        }
        paragraphs.join("\n")
    }

    fn apply_candidate<F>(&mut self, mutate: F) -> Result<(), ReviewError>
    where
        F: FnOnce(&mut ReviewDocument) -> Result<(), ReviewError>,
    {
        let mut candidate = self.clone();
        mutate(&mut candidate)?;
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    /// Add a tracked insertion of `text` at `char_index` in `paragraph`.
    ///
    /// Text inserted strictly inside an existing revision range authored by the
    /// same author inherits that range's annotations, so nested revisions
    /// remain contiguous and laminar. Inserting strictly inside a revision
    /// range authored by a different author is rejected atomically with
    /// [`ReviewError::OverlappingRevisions`], so newly inserted cross-author
    /// text never inherits another author's annotations. Inserting at a
    /// boundary is disjoint from the adjacent revision.
    pub fn track_insertion(
        &mut self,
        paragraph: usize,
        char_index: usize,
        text: &str,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| {
            candidate.track_insertion_inner(paragraph, char_index, text, attribution)
        })
    }

    fn track_insertion_inner(
        &mut self,
        paragraph: usize,
        char_index: usize,
        text: &str,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        validate_text(text)?;
        if text.is_empty() {
            return Err(ReviewError::EmptyText);
        }
        let id = attribution.id();
        if self.revisions.contains_key(&id) {
            return Err(ReviewError::DuplicateRevisionId(id));
        }
        let paragraph_count = self.paragraphs.len();
        let target =
            self.paragraphs
                .get_mut(paragraph)
                .ok_or(ReviewError::ParagraphOutOfRange {
                    index: paragraph,
                    count: paragraph_count,
                })?;
        let tokens = &target.tokens;
        let mut char_count = 0usize;
        let mut insert_at: Option<usize> = None;
        let mut previous_ins: Option<BTreeSet<RevisionId>> = None;
        let mut previous_del: Option<BTreeSet<RevisionId>> = None;
        let mut next_ins: Option<BTreeSet<RevisionId>> = None;
        let mut next_del: Option<BTreeSet<RevisionId>> = None;
        for (token_index, token) in tokens.iter().enumerate() {
            if let Token::Char {
                insertions,
                deletions,
                ..
            } = token
            {
                if char_count == char_index {
                    insert_at = Some(token_index);
                    next_ins = Some(insertions.clone());
                    next_del = Some(deletions.clone());
                    break;
                }
                previous_ins = Some(insertions.clone());
                previous_del = Some(deletions.clone());
                char_count += 1;
            }
        }
        if insert_at.is_none() {
            if char_index != char_count {
                return Err(ReviewError::PositionOutOfRange {
                    paragraph,
                    index: char_index,
                    count: char_count,
                });
            }
            insert_at = Some(tokens.len());
        }
        let inherited_insertions: BTreeSet<RevisionId> = match (&previous_ins, &next_ins) {
            (Some(previous), Some(next)) => previous.intersection(next).copied().collect(),
            _ => BTreeSet::new(),
        };
        let inherited_deletions: BTreeSet<RevisionId> = match (&previous_del, &next_del) {
            (Some(previous), Some(next)) => previous.intersection(next).copied().collect(),
            _ => BTreeSet::new(),
        };
        let shared_annotations: BTreeSet<RevisionId> = inherited_insertions
            .iter()
            .chain(inherited_deletions.iter())
            .copied()
            .collect();
        for enclosing in &shared_annotations {
            let Some(revision) = self.revisions.get(enclosing) else {
                return Err(ReviewError::RevisionNotFound(*enclosing));
            };
            if revision.author() != attribution.author() {
                return Err(ReviewError::OverlappingRevisions {
                    first: (*enclosing).min(id),
                    second: (*enclosing).max(id),
                });
            }
        }
        let mut insertions = inherited_insertions;
        let deletions = inherited_deletions;
        insertions.insert(id);
        let new_tokens: Vec<Token> = text
            .chars()
            .map(|ch| Token::Char {
                ch,
                insertions: insertions.clone(),
                deletions: deletions.clone(),
            })
            .collect();
        let Some(insert_index) = insert_at else {
            return Err(ReviewError::PositionOutOfRange {
                paragraph,
                index: char_index,
                count: char_count,
            });
        };
        target.tokens.splice(insert_index..insert_index, new_tokens);
        self.revisions
            .insert(id, Revision::new(attribution, RevisionKind::Insert));
        Ok(())
    }

    /// Add a tracked deletion of the character range `start..end` in
    /// `paragraph`.
    pub fn track_deletion(
        &mut self,
        paragraph: usize,
        start: usize,
        end: usize,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| {
            candidate.track_deletion_inner(paragraph, start, end, attribution)
        })
    }

    fn track_deletion_inner(
        &mut self,
        paragraph: usize,
        start: usize,
        end: usize,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        let id = attribution.id();
        if self.revisions.contains_key(&id) {
            return Err(ReviewError::DuplicateRevisionId(id));
        }
        let paragraph_count = self.paragraphs.len();
        let target =
            self.paragraphs
                .get_mut(paragraph)
                .ok_or(ReviewError::ParagraphOutOfRange {
                    index: paragraph,
                    count: paragraph_count,
                })?;
        let char_count = target
            .tokens
            .iter()
            .filter(|token| matches!(token, Token::Char { .. }))
            .count();
        if end > char_count || start > char_count {
            return Err(ReviewError::RangeOutOfRange {
                paragraph,
                start,
                end,
                count: char_count,
            });
        }
        if start >= end {
            return Err(ReviewError::EmptyRange {
                paragraph,
                start,
                end,
            });
        }
        let mut char_index = 0usize;
        for token in &mut target.tokens {
            if let Token::Char { deletions, .. } = token {
                if char_index >= start && char_index < end {
                    deletions.insert(id);
                }
                char_index += 1;
            }
        }
        self.revisions
            .insert(id, Revision::new(attribution, RevisionKind::Delete));
        Ok(())
    }

    /// Look up a revision by id.
    pub fn revision(&self, revision_id: RevisionId) -> Option<&Revision> {
        self.revisions.get(&revision_id)
    }

    /// All revisions sorted by id.
    pub fn revisions(&self) -> impl Iterator<Item = &Revision> {
        self.revisions.values()
    }

    /// Number of tracked revisions.
    pub fn revision_count(&self) -> usize {
        self.revisions.len()
    }

    /// Character span of a revision in the document's raw text.
    pub fn revision_span(&self, revision_id: RevisionId) -> Result<RevisionSpan, ReviewError> {
        if !self.revisions.contains_key(&revision_id) {
            return Err(ReviewError::RevisionNotFound(revision_id));
        }
        for (paragraph_index, paragraph) in self.paragraphs.iter().enumerate() {
            let mut char_index = 0usize;
            let mut first: Option<usize> = None;
            let mut last = 0usize;
            for token in &paragraph.tokens {
                if let Token::Char {
                    insertions,
                    deletions,
                    ..
                } = token
                {
                    if insertions.contains(&revision_id) || deletions.contains(&revision_id) {
                        if first.is_none() {
                            first = Some(char_index);
                        }
                        last = char_index;
                    }
                    char_index += 1;
                }
            }
            if let Some(start) = first {
                return Ok(RevisionSpan {
                    paragraph: paragraph_index,
                    start,
                    end: last + 1,
                });
            }
        }
        Err(ReviewError::EmptyRevision(revision_id))
    }

    fn mutate_add_comment(
        &mut self,
        attribution: Attribution,
        body: &str,
        paragraph: usize,
        start: usize,
        end: usize,
    ) -> Result<(), ReviewError> {
        let id = attribution.id();
        if self.comments.contains_key(&id) {
            return Err(ReviewError::DuplicateCommentId(id));
        }
        validate_comment_body(body)?;
        let paragraph_count = self.paragraphs.len();
        let target =
            self.paragraphs
                .get_mut(paragraph)
                .ok_or(ReviewError::ParagraphOutOfRange {
                    index: paragraph,
                    count: paragraph_count,
                })?;
        let char_count = target
            .tokens
            .iter()
            .filter(|token| matches!(token, Token::Char { .. }))
            .count();
        if start > char_count || end > char_count {
            return Err(ReviewError::RangeOutOfRange {
                paragraph,
                start,
                end,
                count: char_count,
            });
        }
        if start >= end {
            return Err(ReviewError::EmptyRange {
                paragraph,
                start,
                end,
            });
        }
        let start_index =
            boundary_token_index(&target.tokens, start).ok_or(ReviewError::PositionOutOfRange {
                paragraph,
                index: start,
                count: char_count,
            })?;
        let end_index =
            boundary_token_index(&target.tokens, end).ok_or(ReviewError::PositionOutOfRange {
                paragraph,
                index: end,
                count: char_count,
            })?;
        target.tokens.insert(end_index, Token::CommentEnd(id));
        target.tokens.insert(start_index, Token::CommentStart(id));
        self.comments
            .insert(id, Comment::new(attribution, body.to_string(), None, false));
        Ok(())
    }

    /// Add a root comment anchored to `start..end` in `paragraph`'s raw text.
    pub fn add_comment(
        &mut self,
        attribution: Attribution,
        body: &str,
        paragraph: usize,
        start: usize,
        end: usize,
    ) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| {
            candidate.mutate_add_comment(attribution, body, paragraph, start, end)
        })
    }

    /// Add a threaded reply to an existing comment. Replies inherit the
    /// thread's root anchor and resolved state and have no independent markers.
    pub fn reply_to_comment(
        &mut self,
        parent_id: CommentId,
        attribution: Attribution,
        body: &str,
    ) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| {
            let resolved = match candidate.comments.get(&parent_id) {
                Some(parent) => parent.resolved,
                None => return Err(ReviewError::CommentNotFound(parent_id)),
            };
            let id = attribution.id();
            if candidate.comments.contains_key(&id) {
                return Err(ReviewError::DuplicateCommentId(id));
            }
            validate_comment_body(body)?;
            candidate.comments.insert(
                id,
                Comment::new(attribution, body.to_string(), Some(parent_id), resolved),
            );
            Ok(())
        })
    }

    /// Look up a comment by id.
    pub fn comment(&self, comment_id: CommentId) -> Option<&Comment> {
        self.comments.get(&comment_id)
    }

    /// All comments sorted by id.
    pub fn comments(&self) -> impl Iterator<Item = &Comment> {
        self.comments.values()
    }

    /// Number of comments and replies.
    pub fn comment_count(&self) -> usize {
        self.comments.len()
    }

    /// Direct replies to `parent_id`, sorted by id.
    pub fn replies(&self, parent_id: CommentId) -> Result<Vec<&Comment>, ReviewError> {
        if !self.comments.contains_key(&parent_id) {
            return Err(ReviewError::CommentNotFound(parent_id));
        }
        Ok(self
            .comments
            .values()
            .filter(|comment| comment.parent == Some(parent_id))
            .collect())
    }

    fn thread_root(&self, comment_id: CommentId) -> Result<CommentId, ReviewError> {
        if !self.comments.contains_key(&comment_id) {
            return Err(ReviewError::CommentNotFound(comment_id));
        }
        let mut visited = BTreeSet::new();
        visited.insert(comment_id);
        let mut cursor = comment_id;
        loop {
            let Some(comment) = self.comments.get(&cursor) else {
                return Err(ReviewError::CommentNotFound(cursor));
            };
            match comment.parent {
                None => return Ok(cursor),
                Some(parent) => {
                    if !visited.insert(parent) {
                        return Err(ReviewError::CommentCycle(comment_id));
                    }
                    cursor = parent;
                }
            }
        }
    }

    /// All comments in the thread containing `comment_id`, sorted by id.
    pub fn thread(&self, comment_id: CommentId) -> Result<Vec<&Comment>, ReviewError> {
        let root = self.thread_root(comment_id)?;
        let mut result = Vec::new();
        for candidate in self.comments.values() {
            match self.thread_root(candidate.id()) {
                Ok(candidate_root) if candidate_root == root => result.push(candidate),
                Ok(_) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(result)
    }

    /// Anchor of a comment or reply. Replies resolve to their thread root's
    /// anchor.
    pub fn comment_anchor(&self, comment_id: CommentId) -> Result<CommentAnchor, ReviewError> {
        let root = self.thread_root(comment_id)?;
        let mut found_start: Option<usize> = None;
        for (paragraph_index, paragraph) in self.paragraphs.iter().enumerate() {
            let mut char_index = 0usize;
            for token in &paragraph.tokens {
                match token {
                    Token::Char { .. } => char_index += 1,
                    Token::CommentStart(id) if *id == root => {
                        found_start = Some(char_index);
                    }
                    Token::CommentEnd(id) if *id == root => {
                        let Some(start) = found_start else {
                            return Err(ReviewError::CommentRangeOutOfOrder(root));
                        };
                        return Ok(CommentAnchor {
                            paragraph: paragraph_index,
                            start,
                            end: char_index,
                        });
                    }
                    _ => {}
                }
            }
        }
        Err(ReviewError::MissingCommentRangeStart(root))
    }

    /// Raw text covered by a comment thread's anchor.
    pub fn comment_anchor_text(&self, comment_id: CommentId) -> Result<String, ReviewError> {
        let anchor = self.comment_anchor(comment_id)?;
        let text = self.raw_paragraph_text(anchor.paragraph)?;
        Ok(text
            .chars()
            .skip(anchor.start)
            .take(anchor.end.saturating_sub(anchor.start))
            .collect())
    }

    fn mutate_thread_resolved(
        &mut self,
        comment_id: CommentId,
        resolved: bool,
    ) -> Result<(), ReviewError> {
        let root = self.thread_root(comment_id)?;
        let ids: Vec<CommentId> = self
            .comments
            .values()
            .filter_map(|comment| match self.thread_root(comment.id()) {
                Ok(candidate_root) if candidate_root == root => Some(comment.id()),
                _ => None,
            })
            .collect();
        for id in ids {
            if let Some(comment) = self.comments.get_mut(&id) {
                comment.resolved = resolved;
            }
        }
        Ok(())
    }

    /// Resolve an entire comment thread.
    pub fn resolve_comment(&mut self, comment_id: CommentId) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| candidate.mutate_thread_resolved(comment_id, true))
    }

    /// Reopen an entire comment thread.
    pub fn reopen_comment(&mut self, comment_id: CommentId) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| candidate.mutate_thread_resolved(comment_id, false))
    }

    /// Delete a comment and all of its replies, returning the removed ids in
    /// sorted order.
    pub fn delete_comment(&mut self, comment_id: CommentId) -> Result<Vec<CommentId>, ReviewError> {
        if !self.comments.contains_key(&comment_id) {
            return Err(ReviewError::CommentNotFound(comment_id));
        }
        let mut candidate = self.clone();
        let mut to_delete = BTreeSet::new();
        to_delete.insert(comment_id);
        loop {
            let mut changed = false;
            for (id, comment) in &candidate.comments {
                if let Some(parent) = comment.parent {
                    if to_delete.contains(&parent) && to_delete.insert(*id) {
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        for paragraph in &mut candidate.paragraphs {
            paragraph.tokens.retain(|token| match token {
                Token::CommentStart(id) | Token::CommentEnd(id) => !to_delete.contains(id),
                Token::Char { .. } => true,
            });
        }
        for id in &to_delete {
            candidate.comments.remove(id);
        }
        candidate.validate()?;
        let deleted: Vec<CommentId> = to_delete.into_iter().collect();
        *self = candidate;
        Ok(deleted)
    }

    fn apply_single_inner(
        &mut self,
        revision_id: RevisionId,
        decision: Decision,
    ) -> Result<Vec<RevisionId>, ReviewError> {
        let kind = match self.revisions.get(&revision_id) {
            Some(revision) => revision.kind(),
            None => return Err(ReviewError::RevisionNotFound(revision_id)),
        };
        let removes_text = matches!(
            (decision, kind),
            (Decision::Accept, RevisionKind::Delete) | (Decision::Reject, RevisionKind::Insert)
        );
        if removes_text {
            for paragraph in &mut self.paragraphs {
                paragraph.tokens.retain(|token| match token {
                    Token::Char {
                        insertions,
                        deletions,
                        ..
                    } => match kind {
                        RevisionKind::Insert => !insertions.contains(&revision_id),
                        RevisionKind::Delete => !deletions.contains(&revision_id),
                    },
                    _ => true,
                });
            }
            self.revisions.remove(&revision_id);
            let mut present = BTreeSet::new();
            for paragraph in &self.paragraphs {
                for token in &paragraph.tokens {
                    if let Token::Char {
                        insertions,
                        deletions,
                        ..
                    } = token
                    {
                        present.extend(insertions.iter().copied());
                        present.extend(deletions.iter().copied());
                    }
                }
            }
            let orphaned: Vec<RevisionId> = self
                .revisions
                .keys()
                .copied()
                .filter(|id| !present.contains(id))
                .collect();
            for id in &orphaned {
                self.revisions.remove(id);
            }
            Ok(orphaned)
        } else {
            for paragraph in &mut self.paragraphs {
                for token in &mut paragraph.tokens {
                    if let Token::Char {
                        insertions,
                        deletions,
                        ..
                    } = token
                    {
                        match kind {
                            RevisionKind::Insert => {
                                insertions.remove(&revision_id);
                            }
                            RevisionKind::Delete => {
                                deletions.remove(&revision_id);
                            }
                        }
                    }
                }
            }
            self.revisions.remove(&revision_id);
            Ok(Vec::new())
        }
    }

    /// Accept one tracked revision.
    pub fn accept_revision(
        &mut self,
        revision_id: RevisionId,
    ) -> Result<ApplyOutcome, ReviewError> {
        let mut candidate = self.clone();
        let cascade = candidate.apply_single_inner(revision_id, Decision::Accept)?;
        candidate.validate()?;
        *self = candidate;
        Ok(ApplyOutcome::new(vec![revision_id], cascade))
    }

    /// Reject one tracked revision.
    pub fn reject_revision(
        &mut self,
        revision_id: RevisionId,
    ) -> Result<ApplyOutcome, ReviewError> {
        let mut candidate = self.clone();
        let cascade = candidate.apply_single_inner(revision_id, Decision::Reject)?;
        candidate.validate()?;
        *self = candidate;
        Ok(ApplyOutcome::new(vec![revision_id], cascade))
    }

    fn apply_by_author(
        &mut self,
        author: &Author,
        decision: Decision,
    ) -> Result<ApplyOutcome, ReviewError> {
        let mut candidate = self.clone();
        let targets: Vec<RevisionId> = candidate
            .revisions
            .iter()
            .filter(|(_, revision)| revision.author() == author)
            .map(|(id, _)| *id)
            .collect();
        let target_set: BTreeSet<RevisionId> = targets.iter().copied().collect();
        for id in &targets {
            if candidate.revisions.contains_key(id) {
                let _ = candidate.apply_single_inner(*id, decision)?;
            }
        }
        let remaining: BTreeSet<RevisionId> = candidate.revisions.keys().copied().collect();
        let cascade_removed: Vec<RevisionId> = self
            .revisions
            .keys()
            .copied()
            .filter(|id| !target_set.contains(id) && !remaining.contains(id))
            .collect();
        candidate.validate()?;
        *self = candidate;
        Ok(ApplyOutcome::new(targets, cascade_removed))
    }

    /// Accept every tracked revision authored by `author`, leaving all other
    /// authors' revisions untouched.
    pub fn accept_by_author(&mut self, author: &Author) -> Result<ApplyOutcome, ReviewError> {
        self.apply_by_author(author, Decision::Accept)
    }

    /// Reject every tracked revision authored by `author`, leaving all other
    /// authors' revisions untouched.
    pub fn reject_by_author(&mut self, author: &Author) -> Result<ApplyOutcome, ReviewError> {
        self.apply_by_author(author, Decision::Reject)
    }

    /// Accept all tracked revisions, producing clean final text with no
    /// revision annotations left. Comment markers are preserved.
    pub fn accept_all(&mut self) -> ApplyOutcome {
        let applied: Vec<RevisionId> = self.revisions.keys().copied().collect();
        for paragraph in &mut self.paragraphs {
            let mut tokens = Vec::with_capacity(paragraph.tokens.len());
            for token in paragraph.tokens.drain(..) {
                match token {
                    Token::Char { ch, deletions, .. } => {
                        if deletions.is_empty() {
                            tokens.push(Token::Char {
                                ch,
                                insertions: BTreeSet::new(),
                                deletions: BTreeSet::new(),
                            });
                        }
                    }
                    marker => tokens.push(marker),
                }
            }
            paragraph.tokens = tokens;
        }
        self.revisions.clear();
        ApplyOutcome::new(applied, Vec::new())
    }

    /// Reject all tracked revisions, producing clean final text with no
    /// revision annotations left. Comment markers are preserved.
    pub fn reject_all(&mut self) -> ApplyOutcome {
        let applied: Vec<RevisionId> = self.revisions.keys().copied().collect();
        for paragraph in &mut self.paragraphs {
            let mut tokens = Vec::with_capacity(paragraph.tokens.len());
            for token in paragraph.tokens.drain(..) {
                match token {
                    Token::Char { ch, insertions, .. } => {
                        if insertions.is_empty() {
                            tokens.push(Token::Char {
                                ch,
                                insertions: BTreeSet::new(),
                                deletions: BTreeSet::new(),
                            });
                        }
                    }
                    marker => tokens.push(marker),
                }
            }
            paragraph.tokens = tokens;
        }
        self.revisions.clear();
        ApplyOutcome::new(applied, Vec::new())
    }

    /// Serialize the model into deterministic `<w:body>` and `<w:comments>`
    /// fragments.
    pub fn to_ooxml_fragments(&self) -> Result<OoxmlFragments, ReviewError> {
        self.validate()?;
        Ok(OoxmlFragments {
            document_xml: super::ooxml::serialize_document(self)?,
            comments_xml: super::ooxml::serialize_comments(self),
        })
    }

    /// Parse and strictly validate deterministic review fragments.
    pub fn from_ooxml_fragments(fragments: &OoxmlFragments) -> Result<Self, ReviewError> {
        super::ooxml::parse_ooxml(&fragments.document_xml, &fragments.comments_xml)
    }

    /// Parse and strictly validate review fragments.
    pub fn from_ooxml(document_xml: &str, comments_xml: &str) -> Result<Self, ReviewError> {
        super::ooxml::parse_ooxml(document_xml, comments_xml)
    }

    pub(super) fn validate(&self) -> Result<(), ReviewError> {
        for (&id, comment) in &self.comments {
            if comment.id() != id {
                return Err(ReviewError::MalformedComments(
                    "comment attribution id does not match its key".to_string(),
                ));
            }
            validate_comment_body(&comment.body)?;
            if let Some(parent) = comment.parent {
                if parent == id {
                    return Err(ReviewError::CommentCycle(id));
                }
                if !self.comments.contains_key(&parent) {
                    return Err(ReviewError::UnknownCommentParent {
                        comment_id: id,
                        parent_id: parent,
                    });
                }
                let mut visited = BTreeSet::new();
                visited.insert(id);
                let mut cursor = Some(parent);
                while let Some(parent_id) = cursor {
                    if !visited.insert(parent_id) {
                        return Err(ReviewError::CommentCycle(id));
                    }
                    let Some(parent_comment) = self.comments.get(&parent_id) else {
                        return Err(ReviewError::UnknownCommentParent {
                            comment_id: id,
                            parent_id,
                        });
                    };
                    cursor = parent_comment.parent;
                }
            }
        }
        for (&id, revision) in &self.revisions {
            if revision.id() != id {
                return Err(ReviewError::MalformedDocument(
                    "revision attribution id does not match its key".to_string(),
                ));
            }
        }

        let mut revision_tracks: BTreeMap<RevisionId, RevisionTrack> = BTreeMap::new();
        let mut markers: BTreeMap<CommentId, MarkerTrack> = BTreeMap::new();
        let mut token_order = 0usize;
        for (paragraph_index, paragraph) in self.paragraphs.iter().enumerate() {
            let mut char_index = 0usize;
            for token in &paragraph.tokens {
                let order = token_order;
                token_order = token_order.saturating_add(1);
                match token {
                    Token::Char {
                        ch,
                        insertions,
                        deletions,
                    } => {
                        if !is_valid_text_char(*ch) {
                            return Err(ReviewError::InvalidXmlCharacter { character: *ch });
                        }
                        for id in insertions {
                            let Some(revision) = self.revisions.get(id) else {
                                return Err(ReviewError::RevisionNotFound(*id));
                            };
                            if revision.kind() != RevisionKind::Insert {
                                return Err(ReviewError::WrongRevisionKind { id: *id });
                            }
                            update_revision_track(
                                &mut revision_tracks,
                                *id,
                                paragraph_index,
                                char_index,
                            )?;
                        }
                        for id in deletions {
                            let Some(revision) = self.revisions.get(id) else {
                                return Err(ReviewError::RevisionNotFound(*id));
                            };
                            if revision.kind() != RevisionKind::Delete {
                                return Err(ReviewError::WrongRevisionKind { id: *id });
                            }
                            update_revision_track(
                                &mut revision_tracks,
                                *id,
                                paragraph_index,
                                char_index,
                            )?;
                        }
                        char_index += 1;
                    }
                    Token::CommentStart(id) => {
                        let Some(comment) = self.comments.get(id) else {
                            return Err(ReviewError::UnknownCommentReference(*id));
                        };
                        if comment.parent.is_some() {
                            return Err(ReviewError::UnexpectedCommentMarker(*id));
                        }
                        let track = markers.entry(*id).or_default();
                        track.starts += 1;
                        if track.starts > 1 {
                            return Err(ReviewError::DuplicateCommentRangeStart(*id));
                        }
                        track.start = Some((paragraph_index, char_index, order));
                    }
                    Token::CommentEnd(id) => {
                        let Some(comment) = self.comments.get(id) else {
                            return Err(ReviewError::UnknownCommentReference(*id));
                        };
                        if comment.parent.is_some() {
                            return Err(ReviewError::UnexpectedCommentMarker(*id));
                        }
                        let track = markers.entry(*id).or_default();
                        track.ends += 1;
                        if track.ends > 1 {
                            return Err(ReviewError::DuplicateCommentRangeEnd(*id));
                        }
                        track.end = Some((paragraph_index, char_index, order));
                    }
                }
            }
        }
        for (&id, comment) in &self.comments {
            if comment.parent.is_some() {
                continue;
            }
            let Some(track) = markers.get(&id) else {
                return Err(ReviewError::MissingCommentRangeStart(id));
            };
            if track.starts == 0 {
                return Err(ReviewError::MissingCommentRangeStart(id));
            }
            if track.ends == 0 {
                return Err(ReviewError::MissingCommentRangeEnd(id));
            }
            let Some((start_paragraph, start_offset, start_order)) = track.start else {
                return Err(ReviewError::MissingCommentRangeStart(id));
            };
            let Some((end_paragraph, end_offset, end_order)) = track.end else {
                return Err(ReviewError::MissingCommentRangeEnd(id));
            };
            if start_paragraph != end_paragraph {
                return Err(ReviewError::CommentRangeAcrossParagraphs(id));
            }
            if start_order >= end_order || start_offset > end_offset {
                return Err(ReviewError::CommentRangeOutOfOrder(id));
            }
        }
        for &id in self.revisions.keys() {
            if !revision_tracks.contains_key(&id) {
                return Err(ReviewError::EmptyRevision(id));
            }
        }
        let spans: Vec<(RevisionId, usize, usize, usize)> = revision_tracks
            .iter()
            .map(|(id, track)| (*id, track.paragraph, track.first, track.last))
            .collect();
        for (left_index, left) in spans.iter().enumerate() {
            for right in spans.iter().skip(left_index + 1) {
                let (left_id, left_paragraph, left_first, left_last) = *left;
                let (right_id, right_paragraph, right_first, right_last) = *right;
                if left_paragraph != right_paragraph {
                    continue;
                }
                let overlaps = left_first <= right_last && right_first <= left_last;
                if overlaps {
                    let left_contains = left_first <= right_first && right_last <= left_last;
                    let right_contains = right_first <= left_first && left_last <= right_last;
                    if !left_contains && !right_contains {
                        return Err(ReviewError::OverlappingRevisions {
                            first: left_id,
                            second: right_id,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

fn update_revision_track(
    tracks: &mut BTreeMap<RevisionId, RevisionTrack>,
    id: RevisionId,
    paragraph: usize,
    char_index: usize,
) -> Result<(), ReviewError> {
    if let Some(track) = tracks.get_mut(&id) {
        if track.paragraph != paragraph || track.last.checked_add(1) != Some(char_index) {
            return Err(ReviewError::NonContiguousRevision(id));
        }
        track.last = char_index;
    } else {
        tracks.insert(
            id,
            RevisionTrack {
                paragraph,
                first: char_index,
                last: char_index,
            },
        );
    }
    Ok(())
}

fn boundary_token_index(tokens: &[Token], char_offset: usize) -> Option<usize> {
    let mut char_index = 0usize;
    for (token_index, token) in tokens.iter().enumerate() {
        if let Token::Char { .. } = token {
            if char_index == char_offset {
                return Some(token_index);
            }
            char_index += 1;
        }
    }
    if char_index == char_offset {
        Some(tokens.len())
    } else {
        None
    }
}
