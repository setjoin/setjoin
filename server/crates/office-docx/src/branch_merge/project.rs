//! Bounded projection of B04's public character-indexed view. Avoid XML
//! serialization and cloning a whole document before admission.

use crate::review::{Attribution, FormatChangeScope, ReviewDocument, RevisionKind};

use super::{Item, MergeError, Paragraph, Run, Source};

const MAX_PARAGRAPHS: usize = 1024;
const MAX_ITEMS: usize = 512;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_PARAGRAPH_CHARS: usize = 4096;
const MAX_WORK: usize = MAX_PARAGRAPH_CHARS * MAX_PARAGRAPH_CHARS;

struct Budget {
    bytes: usize,
    work: usize,
}

impl Budget {
    fn charge(&mut self, text: &str) -> Result<(), MergeError> {
        self.bytes = self
            .bytes
            .checked_sub(text.len())
            .ok_or(MergeError::LimitExceeded)?;
        Ok(())
    }

    fn attribution(&mut self, value: &Attribution) -> Result<(), MergeError> {
        self.charge(value.author().as_str())?;
        self.charge(value.timestamp_utc().as_str())
    }
}

impl Paragraph {
    pub(super) fn plain(text: &str) -> Self {
        let mut runs = Vec::new();
        if !text.is_empty() {
            runs.push(Run {
                range: 0..text.chars().count(),
                properties: String::new(),
            });
        }
        Self {
            raw_text: text.to_owned(),
            accepted_text: text.to_owned(),
            paragraph_properties: String::new(),
            runs,
            revisions: Vec::new(),
            comments: Vec::new(),
        }
    }

    fn styles(&self) -> impl Iterator<Item = &str> {
        self.runs
            .iter()
            .flat_map(|run| std::iter::repeat_n(run.properties.as_str(), run.range.len()))
    }
}

pub(super) fn paragraphs(
    doc: &ReviewDocument,
    base: &ReviewDocument,
    source: Source,
) -> Result<Vec<Paragraph>, MergeError> {
    let count = doc.paragraph_count();
    let items = doc.revision_count().saturating_add(doc.comment_count());
    if count > MAX_PARAGRAPHS || items > MAX_ITEMS {
        return Err(MergeError::LimitExceeded);
    }

    // Each revision_span/comment_anchor can scan the document including
    // markers. Each run_properties_at can scan a paragraph prefix. Charge
    // both costs before the loops, including aggregate work on short rows.
    let mut budget = Budget {
        bytes: MAX_BYTES,
        work: MAX_WORK - items * (count + 2 * items),
    };
    let mut rows = Vec::with_capacity(count);
    for index in 0..count {
        // B04 returns owned text. Probe its maximum admissible character
        // offset before allocating even a single oversized paragraph.
        if doc.run_properties_at(index, MAX_PARAGRAPH_CHARS).is_ok() {
            return Err(MergeError::LimitExceeded);
        }
        let raw_text = doc
            .raw_paragraph_text(index)
            .map_err(|_| MergeError::InvalidReview)?;
        let len = raw_text.chars().count();
        budget.work = budget
            .work
            .checked_sub(len * (len + items))
            .ok_or(MergeError::LimitExceeded)?;
        budget.charge(&raw_text)?;
        let properties = doc
            .paragraph_properties(index)
            .map_err(|_| MergeError::InvalidReview)?;
        budget.charge(properties)?;
        let mut runs: Vec<Run> = Vec::new();
        for offset in 0..len {
            let style = doc
                .run_properties_at(index, offset)
                .map_err(|_| MergeError::InvalidReview)?;
            // Charge expanded properties even when adjacent characters share
            // storage. This bounds comparisons of large, repeated styles.
            budget.charge(style)?;
            match runs.last_mut() {
                Some(run) if run.properties == style => run.range.end += 1,
                _ => runs.push(Run {
                    range: offset..offset + 1,
                    properties: style.to_owned(),
                }),
            }
        }
        rows.push(Paragraph {
            raw_text,
            accepted_text: doc
                .accepted_paragraph_text(index)
                .map_err(|_| MergeError::InvalidReview)?,
            paragraph_properties: properties.to_owned(),
            runs,
            revisions: Vec::new(),
            comments: Vec::new(),
        });
    }

    for revision in doc.revisions() {
        if revision.kind() == RevisionKind::Move {
            return Err(MergeError::UnsupportedMove);
        }
        budget.attribution(revision.attribution())?;
        if let Some(previous) = revision.previous_format_xml() {
            budget.charge(previous)?;
        }
        let span = doc
            .revision_span(revision.id())
            .map_err(|_| MergeError::InvalidReview)?;
        let origin = if base.revision(revision.id()).is_some() {
            Source::Base
        } else {
            source
        };
        rows.get_mut(span.paragraph)
            .ok_or(MergeError::InvalidReview)?
            .revisions
            .push(Item {
                source: origin,
                range: span.start..span.end,
                value: revision.clone(),
            });
    }
    for comment in doc.comments() {
        budget.attribution(comment.attribution())?;
        budget.charge(comment.body())?;
        let anchor = doc
            .comment_anchor(comment.id())
            .map_err(|_| MergeError::InvalidReview)?;
        rows.get_mut(anchor.paragraph)
            .ok_or(MergeError::InvalidReview)?
            .comments
            .push(Item {
                source,
                range: anchor.start..anchor.end,
                value: comment.clone(),
            });
    }
    Ok(rows)
}

/// Undo only branch-local text and format changes in a temporary view.
/// Deletions are already present in raw text. Nested insertions must be
/// removed once, even when several revision spans cover the same character.
pub(super) fn verify_base(base: &Paragraph, branch: &mut Paragraph) -> Result<(), MergeError> {
    let mut styles: Vec<_> = branch.styles().collect();
    let mut inserted = vec![false; styles.len()];
    let mut paragraph_style = branch.paragraph_properties.as_str();
    for item in branch
        .revisions
        .iter()
        .filter(|item| item.source != Source::Base)
    {
        match item.value.kind() {
            RevisionKind::Insert => inserted
                .get_mut(item.range.clone())
                .ok_or(MergeError::InvalidReview)?
                .fill(true),
            RevisionKind::Delete => {}
            RevisionKind::FormatChange => {
                let previous = item
                    .value
                    .previous_format_xml()
                    .ok_or(MergeError::InvalidReview)?;
                match item.value.format_change_scope() {
                    Some(FormatChangeScope::Paragraph) => paragraph_style = previous,
                    Some(FormatChangeScope::Run) => styles
                        .get_mut(item.range.clone())
                        .ok_or(MergeError::InvalidReview)?
                        .fill(previous),
                    None => return Err(MergeError::InvalidReview),
                }
            }
            RevisionKind::Move => return Err(MergeError::UnsupportedMove),
        }
    }
    let original = branch
        .raw_text
        .chars()
        .zip(styles)
        .zip(&inserted)
        .filter_map(|(pair, added)| (!added).then_some(pair));
    if paragraph_style != base.paragraph_properties
        || !original.eq(base.raw_text.chars().zip(base.styles()))
    {
        return Err(MergeError::DifferentBase);
    }

    // Project raw boundaries back to the base before matching inherited
    // revision IDs. An insertion before a revision shifts both endpoints.
    let mut offsets = vec![0usize];
    let mut offset = 0;
    for added in inserted {
        offset += usize::from(!added);
        offsets.push(offset);
    }
    // An identical comment can be deleted and re-created elsewhere.
    // Match its projected anchor in this paragraph, including for replies.
    for comment in &mut branch.comments {
        if let Ok(index) = base
            .comments
            .binary_search_by_key(&comment.value.id(), |c| c.value.id())
        {
            if comment.matches_base(&base.comments[index], &offsets) {
                comment.source = Source::Base;
            }
        }
    }
    let mut inherited = branch
        .revisions
        .iter()
        .filter(|item| item.source == Source::Base);
    for expected in &base.revisions {
        let actual = inherited.next().ok_or(MergeError::DifferentBase)?;
        if !actual.matches_base(expected, &offsets) {
            return Err(MergeError::DifferentBase);
        }
    }
    if inherited.next().is_some() {
        return Err(MergeError::DifferentBase);
    }
    Ok(())
}

impl<T: PartialEq> Item<T> {
    fn matches_base(&self, expected: &Self, offsets: &[usize]) -> bool {
        self.value == expected.value
            && offsets.get(self.range.start) == Some(&expected.range.start)
            && offsets.get(self.range.end) == Some(&expected.range.end)
    }
}
