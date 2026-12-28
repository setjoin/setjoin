//! Pure in-memory dual-author review model.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use super::error::ReviewError;
use super::ooxml::MAX_REVIEW_NESTING_DEPTH;
use super::types::{
    is_valid_text_char, validate_comment_body, validate_move_name, validate_text, ApplyOutcome,
    Attribution, Author, Comment, CommentAnchor, CommentId, FormatChangeTarget, MoveRange,
    OoxmlFragments, Revision, RevisionDetail, RevisionId, RevisionKind, RevisionSpan,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    Char {
        ch: char,
        insertions: BTreeSet<RevisionId>,
        deletions: BTreeSet<RevisionId>,
        formats: BTreeSet<RevisionId>,
        properties: Arc<str>,
    },
    CommentStart(CommentId),
    CommentEnd(CommentId),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Paragraph {
    pub(super) tokens: Vec<Token>,
    pub(super) ppr: String,
    pub(super) ppr_change: Option<RevisionId>,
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

#[derive(Debug)]
struct MoveTrack {
    paragraph: usize,
    first: usize,
    last: usize,
    text: String,
}

#[derive(Debug)]
struct FormatTrack {
    paragraph: usize,
    first_char: usize,
    last_char: usize,
    first_token: usize,
    last_token: usize,
    insertions: BTreeSet<RevisionId>,
    deletions: BTreeSet<RevisionId>,
    mixed_enclosing: bool,
    properties: String,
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
        let empty_properties: Arc<str> = Arc::from("");
        for text in paragraphs {
            let text = text.as_ref();
            validate_text(text)?;
            let tokens = text
                .chars()
                .map(|ch| Token::Char {
                    ch,
                    insertions: BTreeSet::new(),
                    deletions: BTreeSet::new(),
                    formats: BTreeSet::new(),
                    properties: Arc::clone(&empty_properties),
                })
                .collect();
            parsed.push(Paragraph {
                tokens,
                ppr: String::new(),
                ppr_change: None,
            });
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
        let mut previous_props: Option<Arc<str>> = None;
        let mut previous_formats: Option<BTreeSet<RevisionId>> = None;
        let mut next_ins: Option<BTreeSet<RevisionId>> = None;
        let mut next_del: Option<BTreeSet<RevisionId>> = None;
        let mut next_props: Option<Arc<str>> = None;
        let mut next_formats: Option<BTreeSet<RevisionId>> = None;
        for (token_index, token) in tokens.iter().enumerate() {
            if let Token::Char {
                insertions,
                deletions,
                formats,
                properties,
                ..
            } = token
            {
                if char_count == char_index {
                    insert_at = Some(token_index);
                    next_ins = Some(insertions.clone());
                    next_del = Some(deletions.clone());
                    next_props = Some(Arc::clone(properties));
                    next_formats = Some(formats.clone());
                    break;
                }
                previous_ins = Some(insertions.clone());
                previous_del = Some(deletions.clone());
                previous_props = Some(Arc::clone(properties));
                previous_formats = Some(formats.clone());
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
        let inherited_formats: BTreeSet<RevisionId> = match (&previous_formats, &next_formats) {
            (Some(previous), Some(next)) => previous.intersection(next).copied().collect(),
            _ => BTreeSet::new(),
        };
        for enclosing in &shared_annotations {
            let Some(revision) = self.revisions.get(enclosing) else {
                return Err(ReviewError::RevisionNotFound(*enclosing));
            };
            if !matches!(revision.kind(), RevisionKind::Insert | RevisionKind::Delete)
                || revision.author() != attribution.author()
            {
                return Err(ReviewError::OverlappingRevisions {
                    first: (*enclosing).min(id),
                    second: (*enclosing).max(id),
                });
            }
        }
        for enclosing in &inherited_formats {
            let Some(revision) = self.revisions.get(enclosing) else {
                return Err(ReviewError::RevisionNotFound(*enclosing));
            };
            if !matches!(revision.kind(), RevisionKind::FormatChange)
                || revision.author() != attribution.author()
            {
                return Err(ReviewError::OverlappingRevisions {
                    first: (*enclosing).min(id),
                    second: (*enclosing).max(id),
                });
            }
        }
        let inherited_properties = previous_props
            .or(next_props)
            .unwrap_or_else(|| Arc::from(""));
        let mut insertions = inherited_insertions;
        let deletions = inherited_deletions;
        insertions.insert(id);
        let new_tokens: Vec<Token> = text
            .chars()
            .map(|ch| Token::Char {
                ch,
                insertions: insertions.clone(),
                deletions: deletions.clone(),
                formats: inherited_formats.clone(),
                properties: Arc::clone(&inherited_properties),
            })
            .collect();
        let Some(insert_index) = insert_at else {
            return Err(ReviewError::PositionOutOfRange {
                paragraph,
                index: char_index,
                count: char_count,
            });
        };
        insert_tokens_outside_comment_markers(&mut target.tokens, insert_index, new_tokens);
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

    /// Track a run-level formatting change over `start..end` characters of
    /// `paragraph`, replacing the current uniform run properties with
    /// `new_properties_xml`.
    ///
    /// `new_properties_xml` is the canonicalizable inner XML of `w:rPr`
    /// (for example `<w:b/><w:color w:val="FF0000"/>`). The previous snapshot
    /// is stored on the revision; accepting keeps the new properties while
    /// rejecting restores the previous snapshot.
    pub fn track_run_format_change(
        &mut self,
        paragraph: usize,
        start: usize,
        end: usize,
        new_properties_xml: &str,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| {
            candidate.track_run_format_change_inner(
                paragraph,
                start,
                end,
                new_properties_xml,
                attribution,
            )
        })
    }

    fn track_run_format_change_inner(
        &mut self,
        paragraph: usize,
        start: usize,
        end: usize,
        new_properties_xml: &str,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        let id = attribution.id();
        if self.revisions.contains_key(&id) {
            return Err(ReviewError::DuplicateRevisionId(id));
        }
        let new_properties: Arc<str> =
            Arc::from(super::ooxml::normalize_run_properties(new_properties_xml)?);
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
        let mut selected = Vec::new();
        let mut previous_properties: Option<Arc<str>> = None;
        for (token_index, token) in target.tokens.iter().enumerate() {
            if let Token::Char {
                formats,
                properties,
                ..
            } = token
            {
                if char_index >= start && char_index < end {
                    if let Some(existing) = formats.iter().next().copied() {
                        return Err(ReviewError::OverlappingRevisions {
                            first: existing.min(id),
                            second: existing.max(id),
                        });
                    }
                    match &previous_properties {
                        Some(previous) if previous.as_ref() != properties.as_ref() => {
                            return Err(ReviewError::InvalidFormatting(
                                "run formatting change requires uniform properties across the range"
                                    .to_string(),
                            ));
                        }
                        None => previous_properties = Some(Arc::clone(properties)),
                        Some(_) => {}
                    }
                    selected.push(token_index);
                }
                char_index += 1;
            }
        }
        let Some(previous) = previous_properties else {
            return Err(ReviewError::EmptyRange {
                paragraph,
                start,
                end,
            });
        };
        for token_index in selected {
            if let Some(Token::Char {
                formats,
                properties,
                ..
            }) = target.tokens.get_mut(token_index)
            {
                *properties = Arc::clone(&new_properties);
                formats.insert(id);
            }
        }
        self.revisions.insert(
            id,
            Revision::new_format_run(attribution, previous.to_string()),
        );
        Ok(())
    }

    /// Track a paragraph-level formatting change on `paragraph`, replacing the
    /// current `w:pPr` property children with `new_properties_xml`.
    pub fn track_paragraph_format_change(
        &mut self,
        paragraph: usize,
        new_properties_xml: &str,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| {
            candidate.track_paragraph_format_change_inner(
                paragraph,
                new_properties_xml,
                attribution,
            )
        })
    }

    fn track_paragraph_format_change_inner(
        &mut self,
        paragraph: usize,
        new_properties_xml: &str,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        let id = attribution.id();
        if self.revisions.contains_key(&id) {
            return Err(ReviewError::DuplicateRevisionId(id));
        }
        let new_properties = super::ooxml::normalize_paragraph_properties(new_properties_xml)?;
        let paragraph_count = self.paragraphs.len();
        let target =
            self.paragraphs
                .get_mut(paragraph)
                .ok_or(ReviewError::ParagraphOutOfRange {
                    index: paragraph,
                    count: paragraph_count,
                })?;
        if let Some(existing) = target.ppr_change {
            return Err(ReviewError::OverlappingRevisions {
                first: existing.min(id),
                second: existing.max(id),
            });
        }
        let previous = std::mem::replace(&mut target.ppr, new_properties);
        target.ppr_change = Some(id);
        self.revisions
            .insert(id, Revision::new_format_paragraph(attribution, previous));
        Ok(())
    }

    /// Track a move of `source_start..source_end` characters in
    /// `source_paragraph` to `destination_index` in `destination_paragraph`.
    ///
    /// The source text stays in the raw view marked as the move source and a
    /// copy is inserted at the destination marked as the move destination.
    /// Accepting keeps the destination and removes the source; rejecting keeps
    /// the source and removes the destination.
    pub fn track_move(
        &mut self,
        source_paragraph: usize,
        source_start: usize,
        source_end: usize,
        destination_paragraph: usize,
        destination_index: usize,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        self.apply_candidate(|candidate| {
            candidate.track_move_inner(
                source_paragraph,
                source_start,
                source_end,
                destination_paragraph,
                destination_index,
                attribution,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn track_move_inner(
        &mut self,
        source_paragraph: usize,
        source_start: usize,
        source_end: usize,
        destination_paragraph: usize,
        destination_index: usize,
        attribution: Attribution,
    ) -> Result<(), ReviewError> {
        let id = attribution.id();
        if self.revisions.contains_key(&id) {
            return Err(ReviewError::DuplicateRevisionId(id));
        }
        let paragraph_count = self.paragraphs.len();
        let source =
            self.paragraphs
                .get(source_paragraph)
                .ok_or(ReviewError::ParagraphOutOfRange {
                    index: source_paragraph,
                    count: paragraph_count,
                })?;
        let source_char_count = source
            .tokens
            .iter()
            .filter(|token| matches!(token, Token::Char { .. }))
            .count();
        if source_end > source_char_count || source_start > source_char_count {
            return Err(ReviewError::RangeOutOfRange {
                paragraph: source_paragraph,
                start: source_start,
                end: source_end,
                count: source_char_count,
            });
        }
        if source_start >= source_end {
            return Err(ReviewError::EmptyRange {
                paragraph: source_paragraph,
                start: source_start,
                end: source_end,
            });
        }
        if source_paragraph == destination_paragraph
            && destination_index > source_start
            && destination_index < source_end
        {
            return Err(ReviewError::MoveDestinationInsideSource);
        }
        let destination =
            self.paragraphs
                .get(destination_paragraph)
                .ok_or(ReviewError::ParagraphOutOfRange {
                    index: destination_paragraph,
                    count: paragraph_count,
                })?;
        let destination_char_count = destination
            .tokens
            .iter()
            .filter(|token| matches!(token, Token::Char { .. }))
            .count();
        if destination_index > destination_char_count {
            return Err(ReviewError::PositionOutOfRange {
                paragraph: destination_paragraph,
                index: destination_index,
                count: destination_char_count,
            });
        }
        let mut moved = Vec::new();
        let mut char_index = 0usize;
        for token in &source.tokens {
            if let Token::Char {
                ch,
                insertions,
                deletions,
                formats,
                properties,
            } = token
            {
                if char_index >= source_start && char_index < source_end {
                    let existing = insertions
                        .iter()
                        .chain(deletions.iter())
                        .chain(formats.iter())
                        .next()
                        .copied();
                    if let Some(existing) = existing {
                        return Err(ReviewError::OverlappingRevisions {
                            first: existing.min(id),
                            second: existing.max(id),
                        });
                    }
                    moved.push((*ch, Arc::clone(properties)));
                }
                char_index += 1;
            }
        }
        // Annotate the source characters as the move source.
        let mut char_index = 0usize;
        if let Some(source) = self.paragraphs.get_mut(source_paragraph) {
            for token in &mut source.tokens {
                if let Token::Char { deletions, .. } = token {
                    if char_index >= source_start && char_index < source_end {
                        deletions.insert(id);
                    }
                    char_index += 1;
                }
            }
        }
        let name = self.unique_move_name(id);
        {
            let Some(destination) = self.paragraphs.get_mut(destination_paragraph) else {
                return Err(ReviewError::ParagraphOutOfRange {
                    index: destination_paragraph,
                    count: self.paragraphs.len(),
                });
            };
            let insert_index = boundary_token_index(&destination.tokens, destination_index).ok_or(
                ReviewError::PositionOutOfRange {
                    paragraph: destination_paragraph,
                    index: destination_index,
                    count: destination_char_count,
                },
            )?;
            let destination_tokens: Vec<Token> = moved
                .into_iter()
                .map(|(ch, properties)| Token::Char {
                    ch,
                    insertions: BTreeSet::from([id]),
                    deletions: BTreeSet::new(),
                    formats: BTreeSet::new(),
                    properties,
                })
                .collect();
            // Moved content must sit outside every comment that starts or ends
            // at this boundary so accepting the move cannot expand an unrelated
            // comment anchor (including collapsed nested ranges).
            insert_tokens_outside_comment_markers(
                &mut destination.tokens,
                insert_index,
                destination_tokens,
            );
        }
        self.revisions
            .insert(id, Revision::new_move(attribution, name));
        Ok(())
    }

    fn unique_move_name(&self, id: RevisionId) -> String {
        let mut used = BTreeSet::new();
        for revision in self.revisions.values() {
            if let Some(name) = revision.move_name() {
                used.insert(name.to_string());
            }
        }
        let base = format!("move{id}");
        if !used.contains(&base) {
            return base;
        }
        let mut suffix = 1u32;
        loop {
            let candidate = format!("move{id}-{suffix}");
            if !used.contains(&candidate) {
                return candidate;
            }
            suffix = suffix.saturating_add(1);
        }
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
    ///
    /// For a move revision this returns the source span; use
    /// [`ReviewDocument::move_range`] to inspect both source and destination.
    /// For a paragraph-level formatting change the whole paragraph's raw
    /// characters are returned.
    pub fn revision_span(&self, revision_id: RevisionId) -> Result<RevisionSpan, ReviewError> {
        let revision = self
            .revisions
            .get(&revision_id)
            .ok_or(ReviewError::RevisionNotFound(revision_id))?;
        match revision.kind() {
            RevisionKind::Move => return Ok(self.move_range(revision_id)?.source),
            RevisionKind::FormatChange => {
                return match self.format_change_target(revision_id)? {
                    FormatChangeTarget::Run {
                        paragraph,
                        start,
                        end,
                    } => Ok(RevisionSpan {
                        paragraph,
                        start,
                        end,
                    }),
                    FormatChangeTarget::Paragraph { paragraph } => {
                        let count = self
                            .paragraph(paragraph)?
                            .tokens
                            .iter()
                            .filter(|token| matches!(token, Token::Char { .. }))
                            .count();
                        Ok(RevisionSpan {
                            paragraph,
                            start: 0,
                            end: count,
                        })
                    }
                };
            }
            RevisionKind::Insert | RevisionKind::Delete => {}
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

    /// Current target of a formatting change revision.
    pub fn format_change_target(
        &self,
        revision_id: RevisionId,
    ) -> Result<FormatChangeTarget, ReviewError> {
        let revision = self
            .revisions
            .get(&revision_id)
            .ok_or(ReviewError::RevisionNotFound(revision_id))?;
        if revision.kind() != RevisionKind::FormatChange {
            return Err(ReviewError::WrongRevisionKind { id: revision_id });
        }
        match revision.detail() {
            RevisionDetail::FormatRun { .. } => {
                for (paragraph_index, paragraph) in self.paragraphs.iter().enumerate() {
                    let mut char_index = 0usize;
                    let mut first: Option<usize> = None;
                    let mut last = 0usize;
                    for token in &paragraph.tokens {
                        if let Token::Char { formats, .. } = token {
                            if formats.contains(&revision_id) {
                                if first.is_none() {
                                    first = Some(char_index);
                                }
                                last = char_index;
                            }
                            char_index += 1;
                        }
                    }
                    if let Some(start) = first {
                        return Ok(FormatChangeTarget::Run {
                            paragraph: paragraph_index,
                            start,
                            end: last + 1,
                        });
                    }
                }
                Err(ReviewError::EmptyRevision(revision_id))
            }
            RevisionDetail::FormatParagraph { .. } => {
                for (paragraph_index, paragraph) in self.paragraphs.iter().enumerate() {
                    if paragraph.ppr_change == Some(revision_id) {
                        return Ok(FormatChangeTarget::Paragraph {
                            paragraph: paragraph_index,
                        });
                    }
                }
                Err(ReviewError::EmptyRevision(revision_id))
            }
            RevisionDetail::Text | RevisionDetail::Move { .. } => {
                Err(ReviewError::WrongRevisionKind { id: revision_id })
            }
        }
    }

    /// Resolved source and destination of a move revision.
    pub fn move_range(&self, revision_id: RevisionId) -> Result<MoveRange, ReviewError> {
        let revision = self
            .revisions
            .get(&revision_id)
            .ok_or(ReviewError::RevisionNotFound(revision_id))?;
        if revision.kind() != RevisionKind::Move {
            return Err(ReviewError::WrongRevisionKind { id: revision_id });
        }
        let name = revision
            .move_name()
            .ok_or(ReviewError::WrongRevisionKind { id: revision_id })?
            .to_string();
        let (source, source_text) = self.annotation_span_with_text(revision_id, true)?;
        let (destination, _) = self.annotation_span_with_text(revision_id, false)?;
        Ok(MoveRange {
            name,
            source,
            destination,
            text: source_text,
        })
    }

    fn annotation_span_with_text(
        &self,
        revision_id: RevisionId,
        source: bool,
    ) -> Result<(RevisionSpan, String), ReviewError> {
        for (paragraph_index, paragraph) in self.paragraphs.iter().enumerate() {
            let mut char_index = 0usize;
            let mut first: Option<usize> = None;
            let mut last = 0usize;
            let mut text = String::new();
            for token in &paragraph.tokens {
                if let Token::Char {
                    ch,
                    insertions,
                    deletions,
                    ..
                } = token
                {
                    let annotated = if source {
                        deletions.contains(&revision_id)
                    } else {
                        insertions.contains(&revision_id)
                    };
                    if annotated {
                        if first.is_none() {
                            first = Some(char_index);
                        }
                        last = char_index;
                        text.push(*ch);
                    }
                    char_index += 1;
                }
            }
            if let Some(start) = first {
                return Ok((
                    RevisionSpan {
                        paragraph: paragraph_index,
                        start,
                        end: last + 1,
                    },
                    text,
                ));
            }
        }
        Err(ReviewError::EmptyRevision(revision_id))
    }

    /// Current canonical inner `w:rPr` property XML at a raw character index.
    pub fn run_properties_at(
        &self,
        paragraph: usize,
        char_index: usize,
    ) -> Result<&str, ReviewError> {
        let target = self.paragraph(paragraph)?;
        let mut index = 0usize;
        for token in &target.tokens {
            if let Token::Char { properties, .. } = token {
                if index == char_index {
                    return Ok(properties.as_ref());
                }
                index += 1;
            }
        }
        Err(ReviewError::PositionOutOfRange {
            paragraph,
            index: char_index,
            count: index,
        })
    }

    /// Current canonical inner `w:pPr` property XML for a paragraph.
    pub fn paragraph_properties(&self, paragraph: usize) -> Result<&str, ReviewError> {
        Ok(&self.paragraph(paragraph)?.ppr)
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
        // Anchor the comment end immediately after the last covered character so
        // it never lands after a CommentStart sitting at the `end` boundary.
        // Keeping the end before such a marker keeps disjoint adjacent comments
        // ordered (CommentEnd before the next CommentStart), so later moves at
        // that boundary stay outside the following comment. Step past any
        // already-nested CommentEnd at the same boundary so nesting stays clean.
        let mut end_index = boundary_token_index(&target.tokens, end - 1)
            .map(|index| index + 1)
            .ok_or(ReviewError::PositionOutOfRange {
                paragraph,
                index: end,
                count: char_count,
            })?;
        while let Some(Token::CommentEnd(existing)) = target.tokens.get(end_index) {
            match comment_start_offset(&target.tokens, *existing) {
                Some(existing_start) if existing_start > start => end_index += 1,
                _ => break,
            }
        }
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
        let revision = self
            .revisions
            .get(&revision_id)
            .cloned()
            .ok_or(ReviewError::RevisionNotFound(revision_id))?;
        let kind = revision.kind();
        if kind == RevisionKind::FormatChange {
            let previous_run = match revision.detail() {
                RevisionDetail::FormatRun { previous } => Some(Arc::<str>::from(previous.as_str())),
                _ => None,
            };
            let previous_paragraph = match revision.detail() {
                RevisionDetail::FormatParagraph { previous } => {
                    Some(Arc::<str>::from(previous.as_str()))
                }
                _ => None,
            };
            for paragraph in &mut self.paragraphs {
                if paragraph.ppr_change == Some(revision_id) {
                    match decision {
                        Decision::Accept => {
                            paragraph.ppr_change = None;
                        }
                        Decision::Reject => {
                            if let Some(previous) = &previous_paragraph {
                                paragraph.ppr = previous.to_string();
                            }
                            paragraph.ppr_change = None;
                        }
                    }
                }
                for token in &mut paragraph.tokens {
                    if let Token::Char {
                        formats,
                        properties,
                        ..
                    } = token
                    {
                        if formats.remove(&revision_id) && decision == Decision::Reject {
                            if let Some(previous) = &previous_run {
                                *properties = Arc::clone(previous);
                            }
                        }
                    }
                }
            }
            self.revisions.remove(&revision_id);
            return Ok(Vec::new());
        }
        let remove_from_deletions = matches!(
            (decision, kind),
            (Decision::Accept, RevisionKind::Delete) | (Decision::Accept, RevisionKind::Move)
        );
        let remove_from_insertions = matches!(
            (decision, kind),
            (Decision::Reject, RevisionKind::Insert) | (Decision::Reject, RevisionKind::Move)
        );
        if kind == RevisionKind::Move && decision == Decision::Accept {
            relocate_move_comment_anchors(&mut self.paragraphs, revision_id);
        }
        if remove_from_deletions || remove_from_insertions {
            for paragraph in &mut self.paragraphs {
                paragraph.tokens.retain(|token| match token {
                    Token::Char {
                        insertions,
                        deletions,
                        ..
                    } => {
                        !(remove_from_deletions && deletions.contains(&revision_id))
                            && !(remove_from_insertions && insertions.contains(&revision_id))
                    }
                    _ => true,
                });
            }
        }
        for paragraph in &mut self.paragraphs {
            for token in &mut paragraph.tokens {
                if let Token::Char {
                    insertions,
                    deletions,
                    ..
                } = token
                {
                    insertions.remove(&revision_id);
                    deletions.remove(&revision_id);
                }
            }
        }
        self.revisions.remove(&revision_id);
        let mut present = BTreeSet::new();
        for paragraph in &self.paragraphs {
            if let Some(id) = paragraph.ppr_change {
                present.insert(id);
            }
            for token in &paragraph.tokens {
                if let Token::Char {
                    insertions,
                    deletions,
                    formats,
                    ..
                } = token
                {
                    present.extend(insertions.iter().copied());
                    present.extend(deletions.iter().copied());
                    present.extend(formats.iter().copied());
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
        let execution_order: Vec<RevisionId> = if decision == Decision::Accept {
            let mut non_moves = Vec::with_capacity(targets.len());
            let mut moves = Vec::new();
            for &id in &targets {
                if candidate
                    .revisions
                    .get(&id)
                    .is_some_and(|revision| revision.kind() == RevisionKind::Move)
                {
                    moves.push(id);
                } else {
                    non_moves.push(id);
                }
            }
            non_moves.extend(moves);
            non_moves
        } else {
            targets.clone()
        };
        for id in execution_order {
            if candidate.revisions.contains_key(&id) {
                let _ = candidate.apply_single_inner(id, decision)?;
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
        // Remove accepted non-Move deletions before relocating move comment
        // anchors so a comment spanning deleted + moved text follows the
        // surviving moved text, matching accept_by_author().
        let delete_ids: BTreeSet<RevisionId> = self
            .revisions
            .iter()
            .filter(|(_, revision)| revision.kind() == RevisionKind::Delete)
            .map(|(id, _)| *id)
            .collect();
        let move_ids: Vec<RevisionId> = self
            .revisions
            .iter()
            .filter(|(_, revision)| revision.kind() == RevisionKind::Move)
            .map(|(id, _)| *id)
            .collect();
        if !delete_ids.is_empty() {
            for paragraph in &mut self.paragraphs {
                paragraph.tokens.retain(|token| match token {
                    Token::Char { deletions, .. } => deletions.is_disjoint(&delete_ids),
                    _ => true,
                });
            }
        }
        // Relocate and drop each move source in sorted revision-ID order so
        // adjacent moves under one comment match accept_by_author() and
        // sequential sorted accept_revision().
        for move_id in move_ids {
            relocate_move_comment_anchors(&mut self.paragraphs, move_id);
            for paragraph in &mut self.paragraphs {
                paragraph.tokens.retain(|token| match token {
                    Token::Char { deletions, .. } => !deletions.contains(&move_id),
                    _ => true,
                });
                for token in &mut paragraph.tokens {
                    if let Token::Char {
                        insertions,
                        deletions,
                        ..
                    } = token
                    {
                        insertions.remove(&move_id);
                        deletions.remove(&move_id);
                    }
                }
            }
        }
        for paragraph in &mut self.paragraphs {
            paragraph.ppr_change = None;
            let mut tokens = Vec::with_capacity(paragraph.tokens.len());
            for token in paragraph.tokens.drain(..) {
                match token {
                    Token::Char {
                        ch,
                        deletions,
                        properties,
                        ..
                    } => {
                        if deletions.is_empty() {
                            tokens.push(Token::Char {
                                ch,
                                insertions: BTreeSet::new(),
                                deletions: BTreeSet::new(),
                                formats: BTreeSet::new(),
                                properties,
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
        let mut run_previous: BTreeMap<RevisionId, Arc<str>> = BTreeMap::new();
        let mut paragraph_previous: BTreeMap<RevisionId, String> = BTreeMap::new();
        for (id, revision) in &self.revisions {
            match revision.detail() {
                RevisionDetail::FormatRun { previous } => {
                    run_previous.insert(*id, Arc::from(previous.as_str()));
                }
                RevisionDetail::FormatParagraph { previous } => {
                    paragraph_previous.insert(*id, previous.clone());
                }
                _ => {}
            }
        }
        for paragraph in &mut self.paragraphs {
            if let Some(id) = paragraph.ppr_change.take() {
                if let Some(previous) = paragraph_previous.get(&id) {
                    paragraph.ppr = previous.clone();
                }
            }
            let mut tokens = Vec::with_capacity(paragraph.tokens.len());
            for token in paragraph.tokens.drain(..) {
                match token {
                    Token::Char {
                        ch,
                        insertions,
                        formats,
                        mut properties,
                        ..
                    } => {
                        if let Some(format_id) = formats.iter().next() {
                            if let Some(previous) = run_previous.get(format_id) {
                                properties = Arc::clone(previous);
                            }
                        }
                        if insertions.is_empty() {
                            tokens.push(Token::Char {
                                ch,
                                insertions: BTreeSet::new(),
                                deletions: BTreeSet::new(),
                                formats: BTreeSet::new(),
                                properties,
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

    /// Serialize the model into deterministic `<w:body>`, `<w:comments>` and
    /// `<w15:commentsEx>` fragments.
    pub fn to_ooxml_fragments(&self) -> Result<OoxmlFragments, ReviewError> {
        self.validate()?;
        Ok(OoxmlFragments {
            document_xml: super::ooxml::serialize_document(self)?,
            comments_xml: super::ooxml::serialize_comments(self)?,
            comments_extended_xml: super::ooxml::serialize_comments_extended(self)?,
        })
    }

    /// Parse and strictly validate deterministic review fragments.
    pub fn from_ooxml_fragments(fragments: &OoxmlFragments) -> Result<Self, ReviewError> {
        super::ooxml::parse_ooxml(
            &fragments.document_xml,
            &fragments.comments_xml,
            &fragments.comments_extended_xml,
        )
    }

    /// Parse and strictly validate review fragments without `w15:commentsEx`.
    pub fn from_ooxml(document_xml: &str, comments_xml: &str) -> Result<Self, ReviewError> {
        super::ooxml::parse_ooxml(document_xml, comments_xml, "")
    }

    /// Parse and strictly validate review fragments including `w15:commentsEx`.
    pub fn from_ooxml_with_extended(
        document_xml: &str,
        comments_xml: &str,
        comments_extended_xml: &str,
    ) -> Result<Self, ReviewError> {
        super::ooxml::parse_ooxml(document_xml, comments_xml, comments_extended_xml)
    }

    pub(super) fn validate(&self) -> Result<(), ReviewError> {
        let mut comment_roots: HashMap<u32, u32> = HashMap::new();
        for (&id, comment) in &self.comments {
            if comment.id() != id {
                return Err(ReviewError::MalformedComments(
                    "comment attribution id does not match its key".to_string(),
                ));
            }
            validate_comment_body(&comment.body)?;
            resolve_comment_root(&self.comments, id, &mut comment_roots)?;
        }
        let mut move_names: BTreeSet<String> = BTreeSet::new();
        for (&id, revision) in &self.revisions {
            if revision.id() != id {
                return Err(ReviewError::MalformedDocument(
                    "revision attribution id does not match its key".to_string(),
                ));
            }
            match (revision.kind(), revision.detail()) {
                (RevisionKind::Insert | RevisionKind::Delete, RevisionDetail::Text) => {}
                (
                    RevisionKind::FormatChange,
                    RevisionDetail::FormatRun { .. } | RevisionDetail::FormatParagraph { .. },
                ) => {}
                (RevisionKind::Move, RevisionDetail::Move { name }) => {
                    validate_move_name(name)?;
                    if !move_names.insert(name.clone()) {
                        return Err(ReviewError::InvalidFormatting(format!(
                            "duplicate move group name {name:?}"
                        )));
                    }
                }
                _ => {
                    return Err(ReviewError::MalformedDocument(
                        "revision detail does not match its kind".to_string(),
                    ));
                }
            }
        }

        let mut revision_tracks: BTreeMap<RevisionId, RevisionTrack> = BTreeMap::new();
        let mut move_source_tracks: BTreeMap<RevisionId, MoveTrack> = BTreeMap::new();
        let mut move_destination_tracks: BTreeMap<RevisionId, MoveTrack> = BTreeMap::new();
        let mut format_tracks: BTreeMap<RevisionId, FormatTrack> = BTreeMap::new();
        let mut paragraph_format_tracks: BTreeMap<RevisionId, usize> = BTreeMap::new();
        let mut markers: BTreeMap<CommentId, MarkerTrack> = BTreeMap::new();
        for (paragraph_index, paragraph) in self.paragraphs.iter().enumerate() {
            if let Some(id) = paragraph.ppr_change {
                let Some(revision) = self.revisions.get(&id) else {
                    return Err(ReviewError::RevisionNotFound(id));
                };
                if !matches!(revision.detail(), RevisionDetail::FormatParagraph { .. }) {
                    return Err(ReviewError::WrongRevisionKind { id });
                }
                if paragraph_format_tracks
                    .insert(id, paragraph_index)
                    .is_some()
                {
                    return Err(ReviewError::InvalidFormatting(
                        "paragraph formatting change targets multiple paragraphs".to_string(),
                    ));
                }
            }
        }
        let mut token_order = 0usize;
        for (paragraph_index, paragraph) in self.paragraphs.iter().enumerate() {
            let mut char_index = 0usize;
            for (token_index, token) in paragraph.tokens.iter().enumerate() {
                let order = token_order;
                token_order = token_order.saturating_add(1);
                match token {
                    Token::Char {
                        ch,
                        insertions,
                        deletions,
                        formats,
                        properties,
                    } => {
                        if !is_valid_text_char(*ch) {
                            return Err(ReviewError::InvalidXmlCharacter { character: *ch });
                        }
                        // For nested or disjoint spans, each annotation in these
                        // two sets adds one OOXML wrapper around this character.
                        let depth = insertions.len().saturating_add(deletions.len());
                        if depth > MAX_REVIEW_NESTING_DEPTH {
                            return Err(ReviewError::RevisionNestingTooDeep {
                                limit: MAX_REVIEW_NESTING_DEPTH,
                            });
                        }
                        for id in insertions {
                            let Some(revision) = self.revisions.get(id) else {
                                return Err(ReviewError::RevisionNotFound(*id));
                            };
                            match revision.kind() {
                                RevisionKind::Insert => {
                                    update_revision_track(
                                        &mut revision_tracks,
                                        *id,
                                        paragraph_index,
                                        char_index,
                                    )?;
                                }
                                RevisionKind::Move => {
                                    if deletions.contains(id) {
                                        return Err(ReviewError::InvalidFormatting(format!(
                                            "move revision {id} marks a character as both source and destination"
                                        )));
                                    }
                                    update_move_track(
                                        &mut move_destination_tracks,
                                        *id,
                                        paragraph_index,
                                        char_index,
                                        *ch,
                                    )?;
                                }
                                _ => return Err(ReviewError::WrongRevisionKind { id: *id }),
                            }
                        }
                        for id in deletions {
                            let Some(revision) = self.revisions.get(id) else {
                                return Err(ReviewError::RevisionNotFound(*id));
                            };
                            match revision.kind() {
                                RevisionKind::Delete => {
                                    update_revision_track(
                                        &mut revision_tracks,
                                        *id,
                                        paragraph_index,
                                        char_index,
                                    )?;
                                }
                                RevisionKind::Move => {
                                    if insertions.contains(id) {
                                        return Err(ReviewError::InvalidFormatting(format!(
                                            "move revision {id} marks a character as both source and destination"
                                        )));
                                    }
                                    update_move_track(
                                        &mut move_source_tracks,
                                        *id,
                                        paragraph_index,
                                        char_index,
                                        *ch,
                                    )?;
                                }
                                _ => return Err(ReviewError::WrongRevisionKind { id: *id }),
                            }
                        }
                        if formats.len() > 1 {
                            let mut ids = formats.iter().copied();
                            let first = ids.next().unwrap_or(0);
                            let second = ids.next().unwrap_or(0);
                            return Err(ReviewError::OverlappingRevisions {
                                first: first.min(second),
                                second: first.max(second),
                            });
                        }
                        for id in formats {
                            let Some(revision) = self.revisions.get(id) else {
                                return Err(ReviewError::RevisionNotFound(*id));
                            };
                            if !matches!(revision.detail(), RevisionDetail::FormatRun { .. }) {
                                return Err(ReviewError::WrongRevisionKind { id: *id });
                            }
                            update_format_track(
                                &mut format_tracks,
                                *id,
                                paragraph_index,
                                char_index,
                                token_index,
                                insertions,
                                deletions,
                                properties,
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
        for (&id, revision) in &self.revisions {
            match revision.kind() {
                RevisionKind::Insert | RevisionKind::Delete => {
                    if !revision_tracks.contains_key(&id) {
                        return Err(ReviewError::EmptyRevision(id));
                    }
                }
                RevisionKind::Move => {
                    let Some(source) = move_source_tracks.get(&id) else {
                        return Err(ReviewError::EmptyRevision(id));
                    };
                    let Some(destination) = move_destination_tracks.get(&id) else {
                        return Err(ReviewError::EmptyRevision(id));
                    };
                    if source.text != destination.text {
                        return Err(ReviewError::MoveTextMismatch { id });
                    }
                }
                RevisionKind::FormatChange => match revision.detail() {
                    RevisionDetail::FormatRun { .. } => {
                        if !format_tracks.contains_key(&id) {
                            return Err(ReviewError::EmptyRevision(id));
                        }
                    }
                    RevisionDetail::FormatParagraph { .. } => {
                        if !paragraph_format_tracks.contains_key(&id) {
                            return Err(ReviewError::EmptyRevision(id));
                        }
                    }
                    _ => {
                        return Err(ReviewError::MalformedDocument(
                            "format revision detail does not match its kind".to_string(),
                        ));
                    }
                },
            }
        }
        let mut spans: Vec<(RevisionId, RevisionKind, usize, usize, usize)> = Vec::new();
        for (&id, track) in &revision_tracks {
            let Some(revision) = self.revisions.get(&id) else {
                continue;
            };
            spans.push((
                id,
                revision.kind(),
                track.paragraph,
                track.first,
                track.last,
            ));
        }
        for (&id, track) in &move_source_tracks {
            spans.push((
                id,
                RevisionKind::Move,
                track.paragraph,
                track.first,
                track.last,
            ));
        }
        for (&id, track) in &move_destination_tracks {
            spans.push((
                id,
                RevisionKind::Move,
                track.paragraph,
                track.first,
                track.last,
            ));
        }
        for (&id, track) in &format_tracks {
            spans.push((
                id,
                RevisionKind::FormatChange,
                track.paragraph,
                track.first_char,
                track.last_char,
            ));
        }
        spans.sort_by_key(|&(id, _, paragraph, first, last)| (id, paragraph, first, last));
        for (left_index, left) in spans.iter().enumerate() {
            for right in spans.iter().skip(left_index + 1) {
                let (left_id, left_kind, left_paragraph, left_first, left_last) = *left;
                let (right_id, right_kind, right_paragraph, right_first, right_last) = *right;
                if left_id == right_id || left_paragraph != right_paragraph {
                    continue;
                }
                let overlaps = left_first <= right_last && right_first <= left_last;
                if !overlaps {
                    continue;
                }
                let involves_move =
                    left_kind == RevisionKind::Move || right_kind == RevisionKind::Move;
                let both_format = left_kind == RevisionKind::FormatChange
                    && right_kind == RevisionKind::FormatChange;
                let left_contains = left_first <= right_first && right_last <= left_last;
                let right_contains = right_first <= left_first && left_last <= right_last;
                let both_text = matches!(left_kind, RevisionKind::Insert | RevisionKind::Delete)
                    && matches!(right_kind, RevisionKind::Insert | RevisionKind::Delete);
                let format_and_text = (left_kind == RevisionKind::FormatChange
                    && matches!(right_kind, RevisionKind::Insert | RevisionKind::Delete))
                    || (right_kind == RevisionKind::FormatChange
                        && matches!(left_kind, RevisionKind::Insert | RevisionKind::Delete));
                let cross_author_overlap = (both_text || format_and_text)
                    && self.revisions.get(&left_id).map(Revision::author)
                        != self.revisions.get(&right_id).map(Revision::author);
                if involves_move
                    || both_format
                    || cross_author_overlap
                    || (!left_contains && !right_contains)
                {
                    return Err(ReviewError::OverlappingRevisions {
                        first: left_id.min(right_id),
                        second: left_id.max(right_id),
                    });
                }
            }
        }
        for track in format_tracks.values() {
            let has_comment_marker = self.paragraphs[track.paragraph]
                .tokens
                .get(track.first_token + 1..track.last_token)
                .is_some_and(|slice| slice.iter().any(is_comment_marker));
            if track.mixed_enclosing || has_comment_marker {
                return Err(ReviewError::InvalidFormatting(
                    "run formatting change cannot span revision or comment anchor boundaries; apply separate format revisions per run segment".to_string(),
                ));
            }
        }
        Ok(())
    }
}

fn resolve_comment_root(
    comments: &BTreeMap<u32, Comment>,
    comment_id: u32,
    cache: &mut HashMap<u32, u32>,
) -> Result<u32, ReviewError> {
    if let Some(&root) = cache.get(&comment_id) {
        return Ok(root);
    }
    let mut path = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cursor = comment_id;
    let root = loop {
        if let Some(&known) = cache.get(&cursor) {
            break known;
        }
        if !visited.insert(cursor) {
            return Err(ReviewError::CommentCycle(comment_id));
        }
        let Some(current) = comments.get(&cursor) else {
            return Err(ReviewError::UnknownCommentParent {
                comment_id,
                parent_id: cursor,
            });
        };
        match current.parent {
            None => break cursor,
            Some(parent) => {
                path.push(cursor);
                cursor = parent;
            }
        }
    };
    for node in path {
        cache.insert(node, root);
    }
    cache.insert(comment_id, root);
    Ok(root)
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

fn update_move_track(
    tracks: &mut BTreeMap<RevisionId, MoveTrack>,
    id: RevisionId,
    paragraph: usize,
    char_index: usize,
    ch: char,
) -> Result<(), ReviewError> {
    if let Some(track) = tracks.get_mut(&id) {
        if track.paragraph != paragraph || track.last.checked_add(1) != Some(char_index) {
            return Err(ReviewError::NonContiguousRevision(id));
        }
        track.last = char_index;
        track.text.push(ch);
    } else {
        tracks.insert(
            id,
            MoveTrack {
                paragraph,
                first: char_index,
                last: char_index,
                text: ch.to_string(),
            },
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn update_format_track(
    tracks: &mut BTreeMap<RevisionId, FormatTrack>,
    id: RevisionId,
    paragraph: usize,
    char_index: usize,
    token_index: usize,
    insertions: &BTreeSet<RevisionId>,
    deletions: &BTreeSet<RevisionId>,
    properties: &str,
) -> Result<(), ReviewError> {
    if let Some(track) = tracks.get_mut(&id) {
        if track.paragraph != paragraph || track.last_char.checked_add(1) != Some(char_index) {
            return Err(ReviewError::InvalidFormatting(format!(
                "run formatting change {id} must cover one contiguous run"
            )));
        }
        if track.properties != properties {
            return Err(ReviewError::InvalidFormatting(format!(
                "run formatting change {id} has mixed run properties"
            )));
        }
        if track.insertions != *insertions || track.deletions != *deletions {
            track.mixed_enclosing = true;
        }
        track.last_char = char_index;
        track.last_token = token_index;
    } else {
        tracks.insert(
            id,
            FormatTrack {
                paragraph,
                first_char: char_index,
                last_char: char_index,
                first_token: token_index,
                last_token: token_index,
                insertions: insertions.clone(),
                deletions: deletions.clone(),
                mixed_enclosing: false,
                properties: properties.to_string(),
            },
        );
    }
    Ok(())
}

fn relocate_move_comment_anchors(paragraphs: &mut [Paragraph], revision_id: RevisionId) {
    let mut source_para = None;
    let mut dest_para = None;
    for (paragraph_index, paragraph) in paragraphs.iter().enumerate() {
        for token in &paragraph.tokens {
            if let Token::Char {
                insertions,
                deletions,
                ..
            } = token
            {
                if deletions.contains(&revision_id) {
                    source_para = Some(paragraph_index);
                }
                if insertions.contains(&revision_id) {
                    dest_para = Some(paragraph_index);
                }
            }
        }
    }
    let (Some(source_para), Some(dest_para)) = (source_para, dest_para) else {
        return;
    };
    let (src_positions, starts, ends) = {
        let tokens = &paragraphs[source_para].tokens;
        let mut src_positions = Vec::new();
        let mut starts: HashMap<CommentId, usize> = HashMap::new();
        let mut ends: HashMap<CommentId, usize> = HashMap::new();
        for (idx, token) in tokens.iter().enumerate() {
            match token {
                Token::Char { deletions, .. } => {
                    if deletions.contains(&revision_id) {
                        src_positions.push(idx);
                    }
                }
                Token::CommentStart(cid) => {
                    starts.insert(*cid, idx);
                }
                Token::CommentEnd(cid) => {
                    ends.insert(*cid, idx);
                }
            }
        }
        (src_positions, starts, ends)
    };
    let (Some(&first_src_tok), Some(&last_src_tok)) = (src_positions.first(), src_positions.last())
    else {
        return;
    };
    let src_len = src_positions.len();
    let dest_len = paragraphs[dest_para]
        .tokens
        .iter()
        .filter(|token| match token {
            Token::Char { insertions, .. } => insertions.contains(&revision_id),
            _ => false,
        })
        .count();
    if dest_len != src_len {
        return;
    }
    let mut relocate: BTreeSet<CommentId> = BTreeSet::new();
    {
        let tokens = &paragraphs[source_para].tokens;
        for (cid, start_tok) in starts {
            let Some(&end_tok) = ends.get(&cid) else {
                continue;
            };
            if start_tok >= end_tok {
                continue;
            }
            let mut src_chars = 0usize;
            let mut non_src_chars = 0usize;
            for token in &tokens[start_tok + 1..end_tok] {
                if let Token::Char { deletions, .. } = token {
                    if deletions.contains(&revision_id) {
                        src_chars += 1;
                    } else {
                        non_src_chars += 1;
                    }
                }
            }
            let strictly_inside_move_source = start_tok > first_src_tok && end_tok < last_src_tok;
            if non_src_chars == 0 && (src_chars >= 1 || strictly_inside_move_source) {
                relocate.insert(cid);
            }
        }
    }
    if relocate.is_empty() {
        return;
    }
    let mut buckets: Vec<Vec<Token>> = vec![Vec::new(); src_len + 1];
    let mut src_seen = 0usize;
    let old_source = std::mem::take(&mut paragraphs[source_para].tokens);
    let mut new_source = Vec::with_capacity(old_source.len());
    for token in old_source {
        match &token {
            Token::Char { deletions, .. } => {
                if deletions.contains(&revision_id) {
                    src_seen += 1;
                }
                new_source.push(token);
            }
            Token::CommentStart(cid) | Token::CommentEnd(cid) if relocate.contains(cid) => {
                buckets[src_seen].push(token);
            }
            _ => new_source.push(token),
        }
    }
    paragraphs[source_para].tokens = new_source;

    let dest_char_positions: Vec<usize> = paragraphs[dest_para]
        .tokens
        .iter()
        .enumerate()
        .filter_map(|(idx, token)| match token {
            Token::Char { insertions, .. } if insertions.contains(&revision_id) => Some(idx),
            _ => None,
        })
        .collect();
    if dest_char_positions.len() != src_len {
        return;
    }
    let old_dest = std::mem::take(&mut paragraphs[dest_para].tokens);
    let mut new_dest = Vec::with_capacity(old_dest.len() + relocate.len() * 2);
    let mut bucket_cursor = 0usize;
    for (idx, token) in old_dest.into_iter().enumerate() {
        if bucket_cursor == 0 && idx == dest_char_positions[0] {
            new_dest.append(&mut buckets[0]);
            bucket_cursor = 1;
        }
        new_dest.push(token);
        if bucket_cursor >= 1
            && bucket_cursor <= src_len
            && idx == dest_char_positions[bucket_cursor - 1]
        {
            new_dest.append(&mut buckets[bucket_cursor]);
            bucket_cursor += 1;
        }
    }
    paragraphs[dest_para].tokens = new_dest;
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

fn is_comment_marker(token: &Token) -> bool {
    matches!(token, Token::CommentStart(_) | Token::CommentEnd(_))
}

fn insert_tokens_outside_comment_markers(
    tokens: &mut Vec<Token>,
    insert_index: usize,
    new_tokens: Vec<Token>,
) {
    let mut run_start = insert_index.min(tokens.len());
    while run_start > 0 && is_comment_marker(&tokens[run_start - 1]) {
        run_start -= 1;
    }
    let mut run_end = insert_index.min(tokens.len());
    while run_end < tokens.len() && is_comment_marker(&tokens[run_end]) {
        run_end += 1;
    }
    let starts_in_run: BTreeSet<CommentId> = tokens[run_start..run_end]
        .iter()
        .filter_map(|token| match token {
            Token::CommentStart(id) => Some(*id),
            _ => None,
        })
        .collect();
    let mut before = Vec::new();
    let mut after = Vec::new();
    for token in &tokens[run_start..run_end] {
        match token {
            Token::CommentEnd(id) if !starts_in_run.contains(id) => before.push(token.clone()),
            Token::CommentStart(_) | Token::CommentEnd(_) => after.push(token.clone()),
            Token::Char { .. } => {}
        }
    }
    let mut replacement = Vec::with_capacity(before.len() + new_tokens.len() + after.len());
    replacement.extend(before);
    replacement.extend(new_tokens);
    replacement.extend(after);
    tokens.splice(run_start..run_end, replacement);
}

fn comment_start_offset(tokens: &[Token], comment_id: CommentId) -> Option<usize> {
    let mut char_index = 0usize;
    for token in tokens {
        match token {
            Token::Char { .. } => char_index += 1,
            Token::CommentStart(id) if *id == comment_id => return Some(char_index),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{Attribution, ReviewError, MAX_REVIEW_NESTING_DEPTH};
    use crate::tracked_changes::{Error, TrackedChanges};

    #[test]
    fn excessive_revision_nesting_preserves_document_and_next_id() -> Result<(), Error> {
        let limit = MAX_REVIEW_NESTING_DEPTH;
        let alice = |id| Attribution::parse(id, "Alice", "2024-06-15T09:00:00Z");
        let mut edits = TrackedChanges::from_text("ab")?;
        for offset in 1..=limit {
            let id = edits.next_revision_id().expect("available revision ID");
            edits.track_insertion(0, offset, "XY", alice(id)?)?;
        }

        let before = edits.clone();
        let fragments = edits.to_ooxml_fragments()?;
        let next = edits.next_revision_id().expect("available revision ID");
        let too_deep = Error::Review(ReviewError::RevisionNestingTooDeep { limit });
        assert_eq!(
            edits.track_insertion(0, limit + 1, "XY", alice(next)?),
            Err(too_deep.clone())
        );
        assert_eq!(edits, before);
        assert_eq!(
            edits.track_deletion(0, limit, limit + 1, alice(next)?),
            Err(too_deep)
        );
        assert_eq!(edits, before);
        assert_eq!(edits.to_ooxml_fragments()?, fragments);

        edits.track_insertion(0, 0, "Z", alice(next)?)?;
        assert_eq!(edits.last_revision_id(), Some(next));
        Ok(())
    }
}
