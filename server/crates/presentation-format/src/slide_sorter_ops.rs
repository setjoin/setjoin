//! In-memory edits to the slides and sections of a presentation snapshot.
//! Positions are zero-based. Keep internal jump targets as stable [`SlideId`]s
//! and resolve them against the current order with [`SlideSorter::remap_hyperlinks`].
//! This projection does not write package parts, relationships or edit history.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use crate::SectionSnapshot as Section;
use crate::{PresentationSnapshot, SlideId, SlideSnapshot};

const MAX_SLIDES: usize = 1_000;
// Empty sections count too, so the slide limit alone cannot bound the partition.
const MAX_SECTIONS: usize = 1_000;
const MAX_SLIDE_ID: u32 = 2_147_483_647;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SorterError {
    InvalidSlideId(SlideId),
    DuplicateSlide(SlideId),
    MissingSlide(SlideId),
    InvalidPermutation,
    SlideLimit,
    SectionLimit,
    SlideIdExhausted,
    InvalidPartition,
    DuplicateSectionId,
    InvalidSectionIndex,
    InvalidSplit,
}

impl fmt::Display for SorterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSlideId(id) => write!(f, "invalid PresentationML slide ID {id}"),
            Self::DuplicateSlide(id) => write!(f, "duplicate slide ID {id}"),
            Self::MissingSlide(id) => write!(f, "missing slide {id}"),
            Self::InvalidPermutation => f.write_str("order must contain every slide exactly once"),
            Self::SlideLimit => write!(f, "presentation exceeds {MAX_SLIDES} slides"),
            Self::SectionLimit => write!(f, "presentation exceeds {MAX_SECTIONS} sections"),
            Self::SlideIdExhausted => f.write_str("no higher slide ID available"),
            Self::InvalidPartition => f.write_str("sections must partition the slides in order"),
            Self::DuplicateSectionId => f.write_str("duplicate section ID"),
            Self::InvalidSectionIndex => f.write_str("section index out of bounds"),
            Self::InvalidSplit => f.write_str("both sides of a split must contain slides"),
        }
    }
}

impl std::error::Error for SorterError {}

/// A broken jump retains its authored identity for diagnostics, with no stale index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlideJump {
    Resolved { target: SlideId, index: usize },
    BrokenLink { target: SlideId },
}

/// A validated display order with an optional contiguous section partition.
/// Slide IDs increase monotonically over the lifetime of this sorter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideSorter {
    slides: Vec<SlideSnapshot>,
    sections: Vec<Section>,
    // Deleting the newest copy must never let another slide inherit its links.
    highest_id: u32,
}

impl SlideSorter {
    /// Take the snapshot's display order as authoritative, including hidden slides.
    pub fn new(snapshot: PresentationSnapshot) -> Result<Self, SorterError> {
        if snapshot.slides.len() > MAX_SLIDES {
            return Err(SorterError::SlideLimit);
        }
        if snapshot.sections.len() > MAX_SECTIONS {
            return Err(SorterError::SectionLimit);
        }
        let mut ids = BTreeSet::new();
        for slide in &snapshot.slides {
            if !(256..=MAX_SLIDE_ID).contains(&slide.id.get()) {
                return Err(SorterError::InvalidSlideId(slide.id));
            }
            if !ids.insert(slide.id) {
                return Err(SorterError::DuplicateSlide(slide.id));
            }
        }
        let mut sorter = Self {
            slides: snapshot.slides,
            sections: Vec::new(),
            highest_id: ids.last().map_or(255, |id| id.get()),
        };
        sorter.reindex();
        sorter.set_sections(snapshot.sections)?;
        Ok(sorter)
    }

    pub fn slides(&self) -> &[SlideSnapshot] {
        &self.slides
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Group an unsectioned deck or replace the grouping. An empty list clears
    /// grouping. Anonymous and empty sections are allowed.
    pub fn set_sections(&mut self, sections: Vec<Section>) -> Result<(), SorterError> {
        if sections.len() > MAX_SECTIONS {
            return Err(SorterError::SectionLimit);
        }
        if !sections.is_empty()
            && sections
                .iter()
                .flat_map(|s| &s.slide_ids)
                .ne(self.slides.iter().map(|s| &s.id))
        {
            return Err(SorterError::InvalidPartition);
        }
        let mut ids = BTreeSet::new();
        for id in sections.iter().filter_map(|s| s.id.as_deref()) {
            if !id.is_empty() && !ids.insert(id) {
                return Err(SorterError::DuplicateSectionId);
            }
        }
        self.sections = sections;
        Ok(())
    }

    /// Apply a complete permutation of slide IDs. Section boundaries stay at
    /// their current positions, so slides can cross between sections.
    pub fn reorder(&mut self, order: &[SlideId]) -> Result<(), SorterError> {
        if order.len() != self.slides.len() {
            return Err(SorterError::InvalidPermutation);
        }
        let positions = positions(order.iter().copied());
        if positions.len() != order.len()
            || self.slides.iter().any(|s| !positions.contains_key(&s.id))
        {
            return Err(SorterError::InvalidPermutation);
        }
        self.apply_order(&positions);
        for (slot, id) in self
            .sections
            .iter_mut()
            .flat_map(|s| &mut s.slide_ids)
            .zip(order)
        {
            *slot = *id;
        }
        Ok(())
    }

    fn apply_order(&mut self, positions: &BTreeMap<SlideId, usize>) {
        self.slides
            .sort_unstable_by_key(|s| positions.get(&s.id).copied());
        self.reindex();
    }

    fn reindex(&mut self) {
        for (index, slide) in self.slides.iter_mut().enumerate() {
            slide.index = index;
        }
    }

    /// Copy after the source in its section, preserving slide-local object IDs.
    /// All fallible checks precede changes to the deck and ID allocator.
    pub fn duplicate(&mut self, source: SlideId) -> Result<SlideId, SorterError> {
        let slide = self
            .slides
            .iter()
            .find(|s| s.id == source)
            .ok_or(SorterError::MissingSlide(source))?;
        if self.slides.len() >= MAX_SLIDES {
            return Err(SorterError::SlideLimit);
        }
        let next = self
            .highest_id
            .checked_add(1)
            .filter(|&id| id <= MAX_SLIDE_ID)
            .ok_or(SorterError::SlideIdExhausted)?;
        let insert_at = slide
            .index
            .checked_add(1)
            .filter(|&i| i <= self.slides.len())
            .ok_or(SorterError::MissingSlide(source))?;
        let mut copy = slide.clone();
        copy.id = SlideId(next);
        // At most N of the first N+1 part names can be occupied.
        let used: BTreeSet<_> = self.slides.iter().map(|s| s.part.as_str()).collect();
        copy.part = (1..=MAX_SLIDES)
            .map(|n| format!("ppt/slides/slide{n}.xml"))
            .find(|part| !used.contains(part.as_str()))
            .ok_or(SorterError::SlideLimit)?;

        if !self.sections.is_empty() {
            let (section, offset) = self
                .sections
                .iter_mut()
                .find_map(|section| {
                    let offset = section.slide_ids.iter().position(|&id| id == source)?;
                    Some((section, offset.checked_add(1)?))
                })
                .ok_or(SorterError::InvalidPartition)?;
            section.slide_ids.insert(offset, copy.id);
        }
        self.slides.insert(insert_at, copy);
        self.highest_id = next;
        self.reindex();
        Ok(SlideId(next))
    }

    pub fn set_hidden(&mut self, id: SlideId, hidden: bool) -> Result<(), SorterError> {
        let slide = self
            .slides
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(SorterError::MissingSlide(id))?;
        slide.hidden = hidden;
        Ok(())
    }

    /// Remove a slide, retaining any now-empty section and reserving the ID.
    pub fn remove(&mut self, id: SlideId) -> Result<(), SorterError> {
        let index = self
            .slides
            .iter()
            .position(|s| s.id == id)
            .ok_or(SorterError::MissingSlide(id))?;
        self.slides.remove(index);
        for section in &mut self.sections {
            section.slide_ids.retain(|&member| member != id);
        }
        self.reindex();
        Ok(())
    }

    /// Move an entire section to its final index, retaining member order.
    pub fn move_section(&mut self, from: usize, to: usize) -> Result<(), SorterError> {
        if from >= self.sections.len() || to >= self.sections.len() {
            return Err(SorterError::InvalidSectionIndex);
        }
        let section = self.sections.remove(from);
        self.sections.insert(to, section);
        let order = positions(
            self.sections
                .iter()
                .flat_map(|s| s.slide_ids.iter().copied()),
        );
        self.apply_order(&order);
        Ok(())
    }

    /// The first `at` members keep the original section's name and identity.
    pub fn split_section(
        &mut self,
        index: usize,
        at: usize,
        name: String,
        id: Option<String>,
    ) -> Result<(), SorterError> {
        if self.sections.len() >= MAX_SECTIONS {
            return Err(SorterError::SectionLimit);
        }
        let next = index
            .checked_add(1)
            .ok_or(SorterError::InvalidSectionIndex)?;
        if id.as_deref().is_some_and(|id| {
            !id.is_empty() && self.sections.iter().any(|s| s.id.as_deref() == Some(id))
        }) {
            return Err(SorterError::DuplicateSectionId);
        }
        let section = self
            .sections
            .get_mut(index)
            .ok_or(SorterError::InvalidSectionIndex)?;
        if at == 0 || at >= section.slide_ids.len() {
            return Err(SorterError::InvalidSplit);
        }
        let slide_ids = section.slide_ids.split_off(at);
        self.sections.insert(
            next,
            Section {
                name,
                id,
                slide_ids,
            },
        );
        Ok(())
    }

    /// Absorb the following section into `index`, preserving the first identity.
    pub fn merge_sections(&mut self, index: usize) -> Result<(), SorterError> {
        let next = index
            .checked_add(1)
            .ok_or(SorterError::InvalidSectionIndex)?;
        let Some([left, right]) = self.sections.get_mut(index..=next) else {
            return Err(SorterError::InvalidSectionIndex);
        };
        left.slide_ids.append(&mut right.slide_ids);
        self.sections.remove(next);
        Ok(())
    }

    /// Resolve internal jumps in input order, including repeated and hidden
    /// targets. A deletion never redirects a jump to the old slot's occupant.
    pub fn remap_hyperlinks(&self, targets: &[SlideId]) -> Vec<SlideJump> {
        let order = positions(self.slides.iter().map(|s| s.id));
        targets
            .iter()
            .map(|&target| match order.get(&target) {
                Some(&index) => SlideJump::Resolved { target, index },
                None => SlideJump::BrokenLink { target },
            })
            .collect()
    }
}

fn positions(ids: impl Iterator<Item = SlideId>) -> BTreeMap<SlideId, usize> {
    ids.enumerate().map(|(index, id)| (id, index)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::standard_deck;

    const A: SlideId = SlideId(256);
    const B: SlideId = SlideId(257);
    const C: SlideId = SlideId(258);
    const D: SlideId = SlideId(259);

    fn sorter() -> SlideSorter {
        SlideSorter::new(standard_deck().snapshot()).unwrap()
    }

    fn assert_order(deck: &SlideSorter, expected: &[SlideId]) {
        let ids: Vec<_> = deck.slides().iter().map(|s| s.id).collect();
        assert_eq!(ids, expected);
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
        for (index, slide) in deck.slides().iter().enumerate() {
            assert_eq!(slide.index, index);
        }
        if !deck.sections().is_empty() {
            let members: Vec<_> = deck
                .sections()
                .iter()
                .flat_map(|s| &s.slide_ids)
                .copied()
                .collect();
            assert_eq!(members, ids);
        }
    }

    #[test]
    fn rejects_invalid_deck_identities_and_partitions() {
        for id in [SlideId(255), SlideId(u32::MAX), B] {
            let mut snapshot = standard_deck().snapshot();
            snapshot.slides.first_mut().unwrap().id = id;
            let error = if id == B {
                SorterError::DuplicateSlide(id)
            } else {
                SorterError::InvalidSlideId(id)
            };
            assert_eq!(SlideSorter::new(snapshot), Err(error));
        }
        let mut deck = sorter();
        let original = deck.clone();
        for members in [vec![A], vec![A, A], vec![B, A], vec![A, SlideId(999)]] {
            let mut sections = deck.sections().to_vec();
            sections.first_mut().unwrap().slide_ids = members;
            assert_eq!(
                deck.set_sections(sections),
                Err(SorterError::InvalidPartition)
            );
        }
        let mut sections = deck.sections().to_vec();
        sections.last_mut().unwrap().id = sections.first().unwrap().id.clone();
        assert_eq!(
            deck.set_sections(sections),
            Err(SorterError::DuplicateSectionId)
        );
        assert_eq!(deck, original);
    }

    #[test]
    fn empty_sections_count_toward_the_limit_on_load_replacement_and_split() {
        let mut snapshot = standard_deck().snapshot();
        let empty = Section {
            name: String::new(),
            id: None,
            slide_ids: Vec::new(),
        };
        snapshot.sections.resize(MAX_SECTIONS, empty.clone());
        let mut deck = SlideSorter::new(snapshot.clone()).unwrap();
        assert_eq!(deck.sections().len(), MAX_SECTIONS);
        let original = deck.clone();

        snapshot.sections.push(empty);
        assert_eq!(
            deck.set_sections(snapshot.sections.clone()),
            Err(SorterError::SectionLimit)
        );
        assert_eq!(SlideSorter::new(snapshot), Err(SorterError::SectionLimit));
        assert_eq!(
            deck.split_section(0, 1, String::new(), None),
            Err(SorterError::SectionLimit)
        );
        assert_eq!(deck, original);
    }

    #[test]
    fn reorder_requires_a_bijection_and_preserves_slide_contents() {
        let mut deck = sorter();
        let original = deck.clone();
        for order in [
            vec![A, B, C],
            vec![A, B, C, D, D],
            vec![A, B, C, B],
            vec![A, B, C, SlideId(999)],
        ] {
            assert_eq!(deck.reorder(&order), Err(SorterError::InvalidPermutation));
            assert_eq!(deck, original);
        }
        deck.reorder(&[C, A, D, B]).unwrap();
        assert_order(&deck, &[C, A, D, B]);
        assert_eq!(deck.sections().first().unwrap().slide_ids, [C, A]);
        assert_eq!(deck.sections().last().unwrap().slide_ids, [D, B]);
        assert!(deck.slides().last().unwrap().hidden);
        deck.reorder(&[A, B, C, D]).unwrap();
        assert_eq!(deck, original);
    }

    #[test]
    fn copies_at_section_boundary_match_a_document_duplicate() {
        let mut document = standard_deck();
        let mut deck = SlideSorter::new(document.snapshot()).unwrap();
        let copy = deck.duplicate(B).unwrap();
        assert_eq!(copy, document.duplicate_slide(B).unwrap());
        let expected = document.snapshot();
        assert_eq!(deck.slides(), expected.slides);
        assert_eq!(deck.sections(), expected.sections);
        assert_order(&deck, &[A, B, copy, C, D]);
        deck.set_hidden(copy, false).unwrap();
        assert!(deck.slides().get(1).unwrap().hidden);
        assert!(!deck.slides().get(2).unwrap().hidden);
        deck.set_hidden(copy, true).unwrap();
        deck.set_hidden(copy, true).unwrap();
        assert_eq!(deck.slides(), expected.slides);
    }

    #[test]
    fn missing_sources_and_id_exhaustion_are_atomic() {
        let mut snapshot = standard_deck().snapshot();
        snapshot.sections.clear();
        snapshot.slides.first_mut().unwrap().id = SlideId(MAX_SLIDE_ID - 1);
        let mut deck = SlideSorter::new(snapshot).unwrap();
        let original = deck.clone();
        assert_eq!(deck.duplicate(A), Err(SorterError::MissingSlide(A)));
        assert_eq!(deck.set_hidden(A, true), Err(SorterError::MissingSlide(A)));
        assert_eq!(deck.remove(A), Err(SorterError::MissingSlide(A)));
        assert_eq!(deck, original);
        let last = deck.duplicate(D).unwrap();
        assert_eq!(last, SlideId(MAX_SLIDE_ID));
        deck.remove(last).unwrap();
        let before = deck.clone();
        assert_eq!(deck.duplicate(B), Err(SorterError::SlideIdExhausted));
        assert_eq!(deck, before);
        assert!(deck.sections().is_empty());
    }

    #[test]
    fn full_deck_rejects_duplication_without_consuming_an_id() {
        let mut snapshot = standard_deck().snapshot();
        let mut template = snapshot.slides.pop().unwrap();
        template.shapes.clear();
        snapshot.slides = (256..)
            .take(MAX_SLIDES)
            .map(|n| SlideSnapshot {
                id: SlideId(n),
                part: format!("ppt/slides/slide{n}.xml"),
                ..template.clone()
            })
            .collect();
        snapshot.sections.clear();
        let mut deck = SlideSorter::new(snapshot).unwrap();
        let original = deck.clone();
        assert_eq!(deck.duplicate(A), Err(SorterError::SlideLimit));
        assert_eq!(deck, original);
    }

    #[test]
    fn empty_sections_survive_moves_and_empty_decks_accept_only_empty_orders() {
        let mut deck = sorter();
        deck.remove(A).unwrap();
        deck.remove(B).unwrap();
        deck.move_section(0, 1).unwrap();
        assert_order(&deck, &[C, D]);
        assert!(deck.sections().last().unwrap().slide_ids.is_empty());
        deck.remove(C).unwrap();
        deck.remove(D).unwrap();
        deck.reorder(&[]).unwrap();
        assert_eq!(deck.reorder(&[A]), Err(SorterError::InvalidPermutation));
        assert_order(&deck, &[]);
    }

    #[test]
    fn sections_move_as_blocks_split_and_merge_without_losing_members() {
        let mut deck = sorter();
        let original = deck.clone();
        deck.split_section(0, 1, "Details".into(), None).unwrap();
        assert_order(&deck, &[A, B, C, D]);
        assert_eq!(
            deck.sections().first().unwrap().id,
            original.sections().first().unwrap().id
        );
        let details = deck.sections().get(1).unwrap();
        assert_eq!(details.name, "Details");
        assert_eq!(details.slide_ids, [B]);
        deck.move_section(2, 0).unwrap();
        assert_order(&deck, &[C, D, A, B]);
        assert_eq!(deck.sections().first(), original.sections().last());
        deck.move_section(0, 2).unwrap();
        deck.merge_sections(0).unwrap();
        assert_eq!(deck, original);
    }

    #[test]
    fn invalid_section_edits_leave_the_deck_intact() {
        let mut deck = sorter();
        let original = deck.clone();
        for index in [2, usize::MAX] {
            assert_eq!(
                deck.move_section(index, 0),
                Err(SorterError::InvalidSectionIndex)
            );
            assert_eq!(
                deck.move_section(0, index),
                Err(SorterError::InvalidSectionIndex)
            );
            assert_eq!(
                deck.split_section(index, 1, String::new(), None),
                Err(SorterError::InvalidSectionIndex)
            );
            assert_eq!(
                deck.merge_sections(index),
                Err(SorterError::InvalidSectionIndex)
            );
        }
        assert_eq!(
            deck.merge_sections(1),
            Err(SorterError::InvalidSectionIndex)
        );
        for at in [0, 2, usize::MAX] {
            assert_eq!(
                deck.split_section(1, at, String::new(), None),
                Err(SorterError::InvalidSplit)
            );
        }
        let id = original.sections().first().unwrap().id.clone();
        assert_eq!(
            deck.split_section(1, 1, "Again".into(), id),
            Err(SorterError::DuplicateSectionId)
        );
        assert_eq!(deck, original);
    }

    #[test]
    fn jumps_follow_hidden_slides_and_report_deleted_targets_even_after_duplication() {
        use SlideJump::{BrokenLink, Resolved};

        let mut deck = sorter();
        let copy = deck.duplicate(D).unwrap();
        let targets = [B, copy, D, B];
        let jump = |target, index| Resolved { target, index };
        deck.move_section(1, 0).unwrap();
        assert_eq!(
            deck.remap_hyperlinks(&targets),
            [jump(B, 4), jump(copy, 2), jump(D, 1), jump(B, 4)]
        );
        deck.remove(copy).unwrap();
        let replacement = deck.duplicate(D).unwrap();
        assert!(replacement > copy);
        deck.reorder(&[A, D, replacement, B, C]).unwrap();
        assert_eq!(
            deck.remap_hyperlinks(&targets),
            [
                jump(B, 3),
                BrokenLink { target: copy },
                jump(D, 1),
                jump(B, 3)
            ]
        );
        assert_order(&deck, &[A, D, replacement, B, C]);
    }
}
