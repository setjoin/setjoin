//! Open outcome, undo/redo history and the five narrow slice edits.
use std::collections::{BTreeMap, BTreeSet};

use crate::archive::{self, Entries};
use crate::master_package;
use crate::master_theme::{
    FontRole, FontScript, Geometry, InheritanceEngine, PlaceholderRef, ResolvedElement, RgbColor,
    ThemeColorSlot,
};
use crate::model::{
    parse_state, ro, section_id_list_ranges, sha256_hex, slide_id_list_children, EditError,
    ObjectId, PresentationSnapshot, PresentationState, ReadOnlyCode, ReadOnlyReason, SaveError,
    SlideId,
};
use crate::ooxml::{
    append_child_markup, is_el, parse_xml, part_text, replace_children, replace_element_inner,
};
use crate::slide::{self, TextEditFailure};
use crate::transition::{self, SlideTransition, TransitionEffect};

/// Result of admitting an original byte slice.
///
/// Only [`OpenOutcome::Editable`] can change bytes. Every other outcome is
/// [`OpenOutcome::ReadOnly`] and carries the unchanged original plus reasons.
pub enum OpenOutcome {
    Editable(PresentationDocument),
    ReadOnly(ReadOnlyPresentation),
}

impl OpenOutcome {
    pub fn is_editable(&self) -> bool {
        matches!(self, Self::Editable(_))
    }

    pub fn into_editable(self) -> Option<PresentationDocument> {
        match self {
            Self::Editable(document) => Some(document),
            Self::ReadOnly(_) => None,
        }
    }

    pub fn into_read_only(self) -> Option<ReadOnlyPresentation> {
        match self {
            Self::ReadOnly(read_only) => Some(read_only),
            Self::Editable(_) => None,
        }
    }
}

/// An original that was not admitted into the editable slice. Its bytes are
/// never modified, and callers can always recover them or their digest.
pub struct ReadOnlyPresentation {
    original: Vec<u8>,
    sha256: String,
    reasons: Vec<ReadOnlyReason>,
}

impl ReadOnlyPresentation {
    pub fn original_bytes(&self) -> &[u8] {
        &self.original
    }

    pub fn original_sha256(&self) -> &str {
        &self.sha256
    }

    pub fn reasons(&self) -> &[ReadOnlyReason] {
        &self.reasons
    }

    pub fn has_code(&self, code: ReadOnlyCode) -> bool {
        self.reasons.iter().any(|reason| reason.code == code)
    }

    pub fn into_original_bytes(self) -> Vec<u8> {
        self.original
    }
}

struct Revision {
    entries: Entries,
    state: PresentationState,
}

/// An editable presentation revision with complete-revision undo/redo.
///
/// History snapshots hold the whole OPC part map, so undo and redo restore
/// slide relationships, content types, section membership, slide order,
/// extended property counts and object identity together. Whole-package
/// snapshots are intended for small decks.
pub struct PresentationDocument {
    original: Vec<u8>,
    original_sha256: String,
    history: Vec<Revision>,
    cursor: usize,
}

impl PresentationDocument {
    fn current(&self) -> Result<&Revision, EditError> {
        self.history
            .get(self.cursor)
            .ok_or_else(|| EditError::Integrity("history cursor is invalid".to_owned()))
    }

    /// The original bytes this document was opened from, even after edits.
    pub fn original_bytes(&self) -> &[u8] {
        &self.original
    }

    pub fn original_sha256(&self) -> &str {
        &self.original_sha256
    }

    /// Current history cursor (0 is the opened revision).
    pub fn revision(&self) -> u64 {
        self.cursor as u64
    }

    pub fn can_undo(&self) -> bool {
        self.cursor > 0
    }

    pub fn can_redo(&self) -> bool {
        self.cursor + 1 < self.history.len()
    }

    /// Move one revision back. Returns false at the opened revision.
    pub fn undo(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        self.cursor -= 1;
        true
    }

    /// Move one revision forward. Returns false at the newest revision.
    pub fn redo(&mut self) -> bool {
        if self.cursor + 1 >= self.history.len() {
            return false;
        }
        self.cursor += 1;
        true
    }

    /// Observable state of the current revision.
    pub fn snapshot(&self) -> PresentationSnapshot {
        match self.history.get(self.cursor) {
            Some(revision) => revision.state.snapshot(
                self.cursor as u64,
                self.cursor > 0,
                self.cursor + 1 < self.history.len(),
            ),
            None => PresentationSnapshot {
                slides: Vec::new(),
                sections: Vec::new(),
                theme_sha256: Vec::new(),
                revision: self.cursor as u64,
                can_undo: self.cursor > 0,
                can_redo: self.cursor + 1 < self.history.len(),
            },
        }
    }

    /// Re-run admission over the current parts. Mutation commits already do
    /// this; the public check lets callers verify a retained revision too.
    pub fn validate(&self) -> Result<(), ReadOnlyReason> {
        let revision = self.current().map_err(|error| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("history cursor is invalid: {error}"),
            )
        })?;
        parse_state(&revision.entries).map(|_| ())
    }

    /// Serialize the current revision to a deterministic ZIP. Untouched part
    /// payloads remain byte-identical to the opened package.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SaveError> {
        let revision = self.current().map_err(|error| {
            SaveError::InvalidState(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("history cursor is invalid: {error}"),
            ))
        })?;
        parse_state(&revision.entries).map_err(SaveError::InvalidState)?;
        archive::write_editable(&revision.entries).map_err(SaveError::Archive)
    }

    /// Append a new slide after the current last slide and, when sections
    /// exist, to the last section. The new slide uses the first slide's
    /// layout. When that layout exposes content text placeholders (title,
    /// body, centered title, subtitle, object) the slide materializes them in
    /// layout order as empty, editable placeholder-bound shapes with object ids
    /// starting at 2; date/footer/slide-number/header chrome is not cloned.
    /// Otherwise (blank layout, no content placeholder, or a layout with a
    /// non-text placeholder) the slide carries one empty text box with object
    /// id 2, as before.
    pub fn add_slide(&mut self) -> Result<SlideId, EditError> {
        let (entries, state, presentation_xml) = self.editable_parts()?;
        let new_id = next_slide_id(state)?;
        let number = state
            .next_slide_number
            .ok_or(EditError::SlidePartSpaceExhausted)?;
        let part = format!("ppt/slides/slide{number}.xml");
        let rels_part = format!("ppt/slides/_rels/slide{number}.xml.rels");
        if state.overridden_parts.contains(&part) {
            return Err(EditError::SlidePartSpaceExhausted);
        }
        let rid = format!(
            "rId{}",
            state
                .next_presentation_rid
                .ok_or(EditError::RelationshipIdSpaceExhausted)?
        );
        let mut entries = entries;

        let layout_xml = part_text(&entries, &state.first_layout_part).map_err(to_integrity)?;
        let mut layout_seeds =
            slide::layout_placeholders_for_new_slide(layout_xml).unwrap_or_default();
        let mut occupied = BTreeSet::new();
        for seed in &layout_seeds {
            let idx = seed.idx.unwrap_or(0);
            if !occupied.insert(idx) {
                return Err(EditError::InvalidEdit(format!(
                    "{}: duplicate-placeholder-id: multiple layout placeholders at {idx}",
                    state.first_layout_part
                )));
            }
        }
        layout_seeds.retain(|seed| seed.effective_kind().is_content());
        let new_slide_xml = if layout_seeds.is_empty() {
            slide::new_slide_xml(state.slide_width, state.slide_height)
        } else {
            slide::new_slide_from_layout_xml(&layout_seeds)
        };
        entries.insert(part.clone(), new_slide_xml.into_bytes());
        entries.insert(
            rels_part,
            slide::new_slide_rels_xml(&state.layout_target_raw).into_bytes(),
        );

        let mut order: Vec<SlideId> = state.slides.iter().map(|slide| slide.id).collect();
        order.push(new_id);
        let mut rids: BTreeMap<SlideId, String> = state
            .slides
            .iter()
            .map(|slide| (slide.id, slide.rid.clone()))
            .collect();
        rids.insert(new_id, rid.clone());
        let mut new_xml = rewrite_slide_order(&presentation_xml, &order, &rids)?;
        if !state.sections.is_empty() {
            let mut desired: Vec<Vec<SlideId>> = state
                .sections
                .iter()
                .map(|section| section.slide_ids.clone())
                .collect();
            if let Some(last) = desired.last_mut() {
                last.push(new_id);
            }
            new_xml = rewrite_sections(&new_xml, &desired)?;
        }
        entries.insert("ppt/presentation.xml".into(), new_xml.into_bytes());

        let rels_text = part_text(&entries, "ppt/_rels/presentation.xml.rels")
            .map_err(to_integrity)?
            .to_owned();
        let rel_markup =
            slide::slide_relationship_markup(&rid, &format!("slides/slide{number}.xml"));
        let rels_xml = append_relationship(&rels_text, &rel_markup)?;
        entries.insert(
            "ppt/_rels/presentation.xml.rels".into(),
            rels_xml.into_bytes(),
        );

        let content_types = part_text(&entries, "[Content_Types].xml")
            .map_err(to_integrity)?
            .to_owned();
        let override_markup = slide::slide_content_type_markup(&part);
        let content_types_xml = append_content_type(&content_types, &override_markup)?;
        entries.insert("[Content_Types].xml".into(), content_types_xml.into_bytes());

        self.commit(entries)?;
        Ok(new_id)
    }

    /// Duplicate a slide immediately after its source. The source slide part is
    /// untouched. The copy receives a fresh `SlideId`, a fresh presentation
    /// relationship, a new slide part and a new content-type override; its
    /// shape IDs/names are the copied objects inside the new slide identity.
    pub fn duplicate_slide(&mut self, source: SlideId) -> Result<SlideId, EditError> {
        let (entries, state, presentation_xml) = self.editable_parts()?;
        let source_index = state
            .slides
            .iter()
            .position(|slide| slide.id == source)
            .ok_or(EditError::UnknownSlide(source))?;
        let source_slide = state
            .slides
            .get(source_index)
            .ok_or(EditError::UnknownSlide(source))?;
        let source_rels_part = rels_part_for(&source_slide.part)
            .ok_or_else(|| EditError::Integrity("source slide has no rels path".to_owned()))?;
        let source_xml = entries
            .get(&source_slide.part)
            .cloned()
            .ok_or_else(|| EditError::Integrity("source slide part is missing".to_owned()))?;
        let source_rels = entries
            .get(&source_rels_part)
            .cloned()
            .ok_or_else(|| EditError::Integrity("source slide rels part is missing".to_owned()))?;

        let new_id = next_slide_id(state)?;
        let number = state
            .next_slide_number
            .ok_or(EditError::SlidePartSpaceExhausted)?;
        let part = format!("ppt/slides/slide{number}.xml");
        let rels_part = format!("ppt/slides/_rels/slide{number}.xml.rels");
        if state.overridden_parts.contains(&part) {
            return Err(EditError::SlidePartSpaceExhausted);
        }
        let rid = format!(
            "rId{}",
            state
                .next_presentation_rid
                .ok_or(EditError::RelationshipIdSpaceExhausted)?
        );
        let mut entries = entries;
        entries.insert(part.clone(), source_xml);
        entries.insert(rels_part, source_rels);

        let mut order: Vec<SlideId> = state.slides.iter().map(|slide| slide.id).collect();
        order.insert(source_index + 1, new_id);
        let mut rids: BTreeMap<SlideId, String> = state
            .slides
            .iter()
            .map(|slide| (slide.id, slide.rid.clone()))
            .collect();
        rids.insert(new_id, rid.clone());
        let mut new_xml = rewrite_slide_order(&presentation_xml, &order, &rids)?;
        if !state.sections.is_empty() {
            let mut desired: Vec<Vec<SlideId>> = state
                .sections
                .iter()
                .map(|section| section.slide_ids.clone())
                .collect();
            let section_index = desired
                .iter()
                .position(|ids| ids.contains(&source))
                .ok_or_else(|| {
                    EditError::Integrity("source slide has no section membership".to_owned())
                })?;
            if let Some(ids) = desired.get_mut(section_index) {
                let position = ids.iter().position(|id| *id == source).ok_or_else(|| {
                    EditError::Integrity("source slide is missing from its section".to_owned())
                })?;
                ids.insert(position + 1, new_id);
            }
            new_xml = rewrite_sections(&new_xml, &desired)?;
        }
        entries.insert("ppt/presentation.xml".into(), new_xml.into_bytes());

        let rels_text = part_text(&entries, "ppt/_rels/presentation.xml.rels")
            .map_err(to_integrity)?
            .to_owned();
        let rel_markup =
            slide::slide_relationship_markup(&rid, &format!("slides/slide{number}.xml"));
        let rels_xml = append_relationship(&rels_text, &rel_markup)?;
        entries.insert(
            "ppt/_rels/presentation.xml.rels".into(),
            rels_xml.into_bytes(),
        );

        let content_types = part_text(&entries, "[Content_Types].xml")
            .map_err(to_integrity)?
            .to_owned();
        let override_markup = slide::slide_content_type_markup(&part);
        let content_types_xml = append_content_type(&content_types, &override_markup)?;
        entries.insert("[Content_Types].xml".into(), content_types_xml.into_bytes());

        self.commit(entries)?;
        Ok(new_id)
    }

    /// Move the slide at `from` to final index `to` in display order, without
    /// changing any slide ID, relationship ID, shape ID or slide XML byte.
    ///
    /// With sections, the moved slide joins the section that contains the
    /// destination gap (the first section for index 0, otherwise the section of
    /// the slide immediately before the gap). Section order and section IDs are
    /// unchanged; membership is re-sorted to remain a contiguous partition of
    /// display order.
    pub fn move_slide(&mut self, from: usize, to: usize) -> Result<(), EditError> {
        let (entries, state, presentation_xml) = self.editable_parts()?;
        let len = state.slides.len();
        if from >= len {
            return Err(EditError::SlideIndexOutOfRange { index: from, len });
        }
        if to >= len {
            return Err(EditError::SlideIndexOutOfRange { index: to, len });
        }
        if from == to {
            return Ok(());
        }
        let old_order: Vec<SlideId> = state.slides.iter().map(|slide| slide.id).collect();
        let moved = old_order
            .get(from)
            .copied()
            .ok_or(EditError::SlideIndexOutOfRange { index: from, len })?;
        let mut order = old_order.clone();
        order.remove(from);
        order.insert(to, moved);
        let final_index: BTreeMap<SlideId, usize> = order
            .iter()
            .enumerate()
            .map(|(index, id)| (*id, index))
            .collect();

        let mut new_sections: Option<Vec<Vec<SlideId>>> = None;
        if !state.sections.is_empty() {
            let remaining: Vec<SlideId> = old_order
                .iter()
                .copied()
                .filter(|id| *id != moved)
                .collect();
            let destination_section = if to == 0 {
                0
            } else {
                let preceding = remaining.get(to - 1).copied().ok_or_else(|| {
                    EditError::Integrity("destination gap has no preceding slide".to_owned())
                })?;
                state
                    .sections
                    .iter()
                    .position(|section| section.slide_ids.contains(&preceding))
                    .ok_or_else(|| {
                        EditError::Integrity("preceding slide has no section".to_owned())
                    })?
            };
            let source_section = state
                .sections
                .iter()
                .position(|section| section.slide_ids.contains(&moved))
                .ok_or_else(|| EditError::Integrity("moved slide has no section".to_owned()))?;
            let mut desired: Vec<Vec<SlideId>> = state
                .sections
                .iter()
                .map(|section| section.slide_ids.clone())
                .collect();
            if source_section != destination_section {
                if let Some(ids) = desired.get_mut(source_section) {
                    ids.retain(|id| *id != moved);
                }
                if let Some(ids) = desired.get_mut(destination_section) {
                    ids.push(moved);
                }
            }
            for ids in &mut desired {
                ids.sort_by_key(|id| final_index.get(id).copied().unwrap_or(usize::MAX));
            }
            let mut cursor = 0usize;
            for ids in &desired {
                for id in ids {
                    if order.get(cursor) != Some(id) {
                        return Err(EditError::Integrity(
                            "section membership is not contiguous in display order".to_owned(),
                        ));
                    }
                    cursor += 1;
                }
            }
            if cursor != order.len() {
                return Err(EditError::Integrity(
                    "sections do not cover every slide".to_owned(),
                ));
            }
            new_sections = Some(desired);
        }

        let rids: BTreeMap<SlideId, String> = state
            .slides
            .iter()
            .map(|slide| (slide.id, slide.rid.clone()))
            .collect();
        let mut new_xml = rewrite_slide_order(&presentation_xml, &order, &rids)?;
        if let Some(desired) = new_sections {
            new_xml = rewrite_sections(&new_xml, &desired)?;
        }
        let mut entries = entries;
        entries.insert("ppt/presentation.xml".into(), new_xml.into_bytes());
        self.commit(entries)
    }

    pub fn slide_animations(&self, slide: SlideId) -> Result<crate::AnimationTimeline, EditError> {
        self.current()?
            .state
            .slides
            .iter()
            .find(|s| s.id == slide)
            .map(|s| s.animations.clone())
            .ok_or(EditError::UnknownSlide(slide))
    }

    /// Replace only the slide's animation sequence, in one validated revision.
    pub fn set_slide_animations(
        &mut self,
        slide: SlideId,
        timeline: crate::AnimationTimeline,
    ) -> Result<(), EditError> {
        let revision = self.current()?;
        let state = revision
            .state
            .slides
            .iter()
            .find(|s| s.id == slide)
            .ok_or(EditError::UnknownSlide(slide))?;
        if state.animations == timeline {
            return Ok(());
        }
        let ids: std::collections::BTreeSet<_> = state.shapes.iter().map(|s| s.id).collect();
        timeline
            .check_targets(|id| ids.contains(&id.0))
            .map_err(|e| EditError::InvalidEdit(e.to_string()))?;
        let xml = part_text(&revision.entries, &state.part).map_err(to_integrity)?;
        let updated = crate::animation::splice_slide_timing(xml, &timeline)
            .map_err(|e| EditError::InvalidEdit(e.to_string()))?;
        let mut entries = revision.entries.clone();
        entries.insert(state.part.clone(), updated.into_bytes());
        self.commit(entries)
    }

    /// Read the current revision's slide transition configuration for `slide`.
    pub fn slide_transition(&self, slide: SlideId) -> Result<Option<SlideTransition>, EditError> {
        let revision = self.current()?;
        let slide_state = revision
            .state
            .slides
            .iter()
            .find(|candidate| candidate.id == slide)
            .ok_or(EditError::UnknownSlide(slide))?;
        Ok(slide_state.transition.clone())
    }

    /// Set the slide transition for one slide.
    ///
    /// Refuses lossy overwrite of an existing [`TransitionEffect::Unknown`]
    /// transition (original XML stays untouched, no revision is added). Use
    /// [`Self::replace_slide_transition`] when an author deliberately replaces
    /// an unknown transition.
    pub fn set_slide_transition(
        &mut self,
        slide: SlideId,
        transition: SlideTransition,
    ) -> Result<(), EditError> {
        self.set_slide_transition_inner(slide, &transition, false)
    }

    /// Explicitly replace a slide's transition, including an existing
    /// [`TransitionEffect::Unknown`] block. Undo restores the verbatim
    /// original XML.
    pub fn replace_slide_transition(
        &mut self,
        slide: SlideId,
        transition: SlideTransition,
    ) -> Result<(), EditError> {
        self.set_slide_transition_inner(slide, &transition, true)
    }

    fn set_slide_transition_inner(
        &mut self,
        slide: SlideId,
        transition: &SlideTransition,
        allow_overwrite_unknown: bool,
    ) -> Result<(), EditError> {
        let (mut entries, state, _) = self.editable_parts()?;
        let slide_state = state
            .slides
            .iter()
            .find(|candidate| candidate.id == slide)
            .ok_or(EditError::UnknownSlide(slide))?;
        let xml = part_text(&entries, &slide_state.part)
            .map_err(to_integrity)?
            .to_owned();
        let updated =
            transition::splice_slide_transition(&xml, transition, allow_overwrite_unknown)
                .map_err(|error| EditError::InvalidEdit(error.to_string()))?;
        let updated = crate::animation::order_transition(updated)?;
        if updated == xml {
            return Ok(());
        }
        entries.insert(slide_state.part.clone(), updated.into_bytes());
        self.commit(entries)
    }

    /// Remove a known slide transition element from `slide`. Refuses to remove
    /// an [`TransitionEffect::Unknown`] transition so unknown effects are never
    /// silently dropped.
    pub fn clear_slide_transition(&mut self, slide: SlideId) -> Result<(), EditError> {
        let (mut entries, state, _) = self.editable_parts()?;
        let slide_state = state
            .slides
            .iter()
            .find(|candidate| candidate.id == slide)
            .ok_or(EditError::UnknownSlide(slide))?;
        let xml = part_text(&entries, &slide_state.part)
            .map_err(to_integrity)?
            .to_owned();
        let updated = transition::remove_slide_transition(&xml, false)
            .map_err(|error| EditError::InvalidEdit(error.to_string()))?;
        if updated == xml {
            return Ok(());
        }
        entries.insert(slide_state.part.clone(), updated.into_bytes());
        self.commit(entries)
    }

    /// Apply `transition` to every slide in one atomic undo/redo revision.
    ///
    /// Fails closed (modifying zero slides and adding no revision) if any slide
    /// currently carries an [`TransitionEffect::Unknown`] transition that does
    /// not match `transition` verbatim. Returns the number of slides changed.
    pub fn apply_transition_to_all(
        &mut self,
        transition: SlideTransition,
    ) -> Result<usize, EditError> {
        transition
            .validate()
            .map_err(|error| EditError::InvalidEdit(error.to_string()))?;
        let (mut entries, state, _) = self.editable_parts()?;
        let mut changed_parts: Vec<(String, String)> = Vec::new();
        for slide_state in &state.slides {
            let xml = part_text(&entries, &slide_state.part)
                .map_err(to_integrity)?
                .to_owned();
            let same_unknown = match (&slide_state.transition, &transition.effect) {
                (
                    Some(SlideTransition {
                        effect: TransitionEffect::Unknown { raw_xml: old, .. },
                        ..
                    }),
                    TransitionEffect::Unknown { raw_xml: new, .. },
                ) => old == new,
                _ => false,
            };
            if slide_state
                .transition
                .as_ref()
                .is_some_and(SlideTransition::is_unknown)
                && !same_unknown
            {
                return Err(EditError::InvalidEdit(format!(
                    "slide {} has an unknown transition; apply_transition_to_all refused to preserve verbatim XML",
                    slide_state.id
                )));
            }
            let updated = transition::splice_slide_transition(&xml, &transition, false)
                .map_err(|error| EditError::InvalidEdit(error.to_string()))?;
            let updated = crate::animation::order_transition(updated)?;
            if updated != xml {
                changed_parts.push((slide_state.part.clone(), updated));
            }
        }
        let changed_count = changed_parts.len();
        if changed_count == 0 {
            return Ok(0);
        }
        for (part, updated) in changed_parts {
            entries.insert(part, updated.into_bytes());
        }
        self.commit(entries)?;
        Ok(changed_count)
    }

    /// Set or clear `p:sld/@show` and refresh existing slide count properties.
    pub fn set_slide_hidden(&mut self, slide: SlideId, hidden: bool) -> Result<(), EditError> {
        let (mut entries, state, _) = self.editable_parts()?;
        let slide_state = state
            .slides
            .iter()
            .find(|candidate| candidate.id == slide)
            .ok_or(EditError::UnknownSlide(slide))?;
        let xml = part_text(&entries, &slide_state.part)
            .map_err(to_integrity)?
            .to_owned();
        let updated = slide::set_hidden(&xml, hidden).map_err(EditError::Integrity)?;
        if updated == xml {
            return Ok(());
        }
        entries.insert(slide_state.part.clone(), updated.into_bytes());
        self.commit(entries)
    }

    /// Replace the text of one simple paragraph while keeping the run's
    /// properties, the shape's `p:cNvPr` identity/name, any placeholder
    /// binding and every other byte.
    ///
    /// A paragraph with more than one run, a field or a line break is outside
    /// this single-text method and returns `UnsupportedParagraph` without
    /// changing history; use [`Self::set_paragraph_runs`] for mixed-format
    /// paragraphs made only of plain runs. An empty paragraph (no runs, no
    /// break/field) receives its first run in place for non-empty text,
    /// inheriting layout and paragraph formatting; an empty string on an empty
    /// paragraph is a no-op that inserts no run and adds no revision.
    pub fn set_paragraph_text(
        &mut self,
        slide: SlideId,
        object: ObjectId,
        paragraph: usize,
        text: &str,
    ) -> Result<(), EditError> {
        let (mut entries, state, _) = self.editable_parts()?;
        let slide_state = state
            .slides
            .iter()
            .find(|candidate| candidate.id == slide)
            .ok_or(EditError::UnknownSlide(slide))?;
        let xml = part_text(&entries, &slide_state.part)
            .map_err(to_integrity)?
            .to_owned();
        let updated = match slide::replace_paragraph_text(&xml, object.get(), paragraph, text) {
            Ok(updated) => updated,
            Err(failure) => return Err(map_text_failure(slide, failure)),
        };
        if updated == xml {
            return Ok(());
        }
        entries.insert(slide_state.part.clone(), updated.into_bytes());
        self.commit(entries)
    }

    /// Rewrite every plain text run of one paragraph in place, preserving each
    /// run's `a:rPr`, the paragraph properties, `a:endParaRPr`, the shape's
    /// identity/name and placeholder binding, and every other byte.
    ///
    /// Supply exactly one string per plain `a:r` in paragraph order, as listed
    /// by `ParagraphSnapshot::run_texts`. An empty paragraph (no runs) accepts
    /// exactly one string for its first run, or an empty slice as a no-op. A
    /// paragraph containing a field or line break returns `UnsupportedParagraph`;
    /// a wrong count returns `ParagraphRunCountMismatch`; invalid XML 1.0 text
    /// returns `InvalidText`. A refused or identical edit adds no history
    /// revision and changes no byte.
    pub fn set_paragraph_runs(
        &mut self,
        slide: SlideId,
        object: ObjectId,
        paragraph: usize,
        run_texts: &[&str],
    ) -> Result<(), EditError> {
        let (mut entries, state, _) = self.editable_parts()?;
        let slide_state = state
            .slides
            .iter()
            .find(|candidate| candidate.id == slide)
            .ok_or(EditError::UnknownSlide(slide))?;
        let xml = part_text(&entries, &slide_state.part)
            .map_err(to_integrity)?
            .to_owned();
        let updated = match slide::replace_paragraph_runs(&xml, object.get(), paragraph, run_texts)
        {
            Ok(updated) => updated,
            Err(failure) => return Err(map_text_failure(slide, failure)),
        };
        if updated == xml {
            return Ok(());
        }
        entries.insert(slide_state.part.clone(), updated.into_bytes());
        self.commit(entries)
    }

    /// Clone the current parts and parsed model plus presentation XML text.
    fn editable_parts(&self) -> Result<(Entries, &PresentationState, String), EditError> {
        let revision = self.current()?;
        let presentation_xml = part_text(&revision.entries, "ppt/presentation.xml")
            .map_err(to_integrity)?
            .to_owned();
        Ok((revision.entries.clone(), &revision.state, presentation_xml))
    }

    fn commit(&mut self, mut entries: Entries) -> Result<(), EditError> {
        archive::check_edit_budget(&entries).map_err(EditError::InvalidEdit)?;
        let state = parse_state(&entries).map_err(to_integrity)?;
        let counts = slide_counts(&state);
        if counts != slide_counts(&self.current()?.state) {
            refresh_slide_counts(&mut entries, counts)?;
            archive::check_edit_budget(&entries).map_err(EditError::InvalidEdit)?;
        }
        self.history.truncate(self.cursor + 1);
        self.history.push(Revision { entries, state });
        self.cursor = self.history.len().saturating_sub(1);
        Ok(())
    }

    /// Build the D02 inheritance engine from the current revision's standard
    /// OOXML parts (themes, masters, layouts, slides and their relationships).
    pub fn inheritance_engine(&self) -> Result<InheritanceEngine, EditError> {
        let revision = self.current()?;
        master_package::extract_engine(&revision.entries)
    }

    /// Resolve one slide element's effective D02 properties from the current
    /// persisted OOXML parts.
    pub fn resolve_slide_element(
        &self,
        slide: SlideId,
        object: ObjectId,
    ) -> Result<ResolvedElement, EditError> {
        let engine = self.inheritance_engine()?;
        engine
            .resolve_element(slide, object)
            .map_err(|diagnostic| match diagnostic.code {
                crate::master_theme::DiagnosticCode::UnknownSlide => EditError::UnknownSlide(slide),
                crate::master_theme::DiagnosticCode::UnknownElement => {
                    EditError::UnknownObject { slide, object }
                }
                _ => EditError::InvalidEdit(diagnostic.to_string()),
            })
    }

    /// Persist one theme color slot in `ppt/theme/themeN.xml`.
    pub fn set_theme_color(
        &mut self,
        theme_part: &str,
        slot: ThemeColorSlot,
        color: RgbColor,
    ) -> Result<(), EditError> {
        let (mut entries, _, _) = self.editable_parts()?;
        if master_package::set_theme_color(&mut entries, theme_part, slot, color)? {
            self.commit(entries)?;
        }
        Ok(())
    }

    /// Persist one major/minor Latin, East Asian or Complex Script font family
    /// in `ppt/theme/themeN.xml`.
    pub fn set_theme_font_family(
        &mut self,
        theme_part: &str,
        role: FontRole,
        script: FontScript,
        family: &str,
    ) -> Result<(), EditError> {
        let (mut entries, _, _) = self.editable_parts()?;
        if master_package::set_theme_font_family(&mut entries, theme_part, role, script, family)? {
            self.commit(entries)?;
        }
        Ok(())
    }

    /// Persist a geometry override for one text placeholder in a layout or
    /// master part (`ppt/slideLayouts/slideLayoutN.xml` or
    /// `ppt/slideMasters/slideMasterN.xml`).
    pub fn set_placeholder_geometry(
        &mut self,
        part: &str,
        selector: PlaceholderRef,
        geometry: Geometry,
    ) -> Result<(), EditError> {
        let (mut entries, _, _) = self.editable_parts()?;
        if master_package::set_placeholder_geometry(&mut entries, part, selector, geometry)? {
            self.commit(entries)?;
        }
        Ok(())
    }

    /// Reapply a layout to one slide: update its `slideLayout` relationship
    /// and materialize missing content placeholders as structured empty text
    /// shapes while preserving every existing slide shape (user text,
    /// placeholder bindings and local overrides) byte-for-byte. Never creates
    /// whole-page images or any picture shape.
    pub fn reapply_layout(
        &mut self,
        slide: SlideId,
        target_layout_part: &str,
    ) -> Result<(), EditError> {
        let (mut entries, state, _) = self.editable_parts()?;
        let slide_state = state
            .slides
            .iter()
            .find(|candidate| candidate.id == slide)
            .ok_or(EditError::UnknownSlide(slide))?;
        if master_package::reapply_layout(&mut entries, slide_state, target_layout_part)? {
            self.commit(entries)?;
        }
        Ok(())
    }
}

/// Admit original bytes. This function does not fail: anything it cannot prove
/// safe for the narrow slice comes back as [`OpenOutcome::ReadOnly`] with the
/// original bytes, SHA-256 and reasons.
pub fn open(bytes: Vec<u8>) -> OpenOutcome {
    let sha256 = sha256_hex(&bytes);
    let admitted = archive::read_archive(&bytes).and_then(|entries| {
        let state = parse_state(&entries)?;
        Ok((entries, state))
    });
    match admitted {
        Ok((entries, state)) => OpenOutcome::Editable(PresentationDocument {
            original: bytes,
            original_sha256: sha256,
            history: vec![Revision { entries, state }],
            cursor: 0,
        }),
        Err(reason) => OpenOutcome::ReadOnly(ReadOnlyPresentation {
            original: bytes,
            sha256,
            reasons: vec![reason],
        }),
    }
}

fn to_integrity(reason: ReadOnlyReason) -> EditError {
    EditError::Integrity(reason.to_string())
}

fn slide_counts(state: &PresentationState) -> (usize, usize) {
    let hidden = state.slides.iter().filter(|slide| slide.hidden).count();
    (state.slides.len(), hidden)
}

/// The extended properties part and both count fields are optional. Preserve
/// unrelated markup and reject ambiguous counts before changing history.
fn refresh_slide_counts(
    entries: &mut Entries,
    (total, hidden): (usize, usize),
) -> Result<(), EditError> {
    const PART: &str = "docProps/app.xml";
    const NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties";

    if !entries.contains_key(PART) {
        return Ok(());
    }
    let xml = part_text(entries, PART).map_err(to_integrity)?;
    let doc = parse_xml(PART, xml).map_err(to_integrity)?;
    let root = doc.root_element();
    if !is_el(root, NS, "Properties") {
        return Ok(());
    }

    // Walk backwards to keep byte ranges valid. Consume each count at most once.
    let mut slides = Some(total);
    let mut hidden_slides = Some(hidden);
    let mut updated: Option<String> = None;
    for node in root.children().rev() {
        let count = if is_el(node, NS, "Slides") {
            slides.take()
        } else if is_el(node, NS, "HiddenSlides") {
            hidden_slides.take()
        } else {
            continue;
        };
        let name = node.tag_name().name();
        let count =
            count.ok_or_else(|| EditError::Integrity(format!("{PART}: duplicate {name}")))?;
        if node.children().any(|child| child.is_element()) {
            return Err(EditError::Integrity(format!(
                "{PART}: nested markup in {name}"
            )));
        }
        if node.text().and_then(|s| s.trim().parse::<usize>().ok()) == Some(count) {
            continue;
        }
        let current = updated.as_deref().unwrap_or(xml);
        updated = Some(
            replace_element_inner(current, node.range(), &count.to_string())
                .ok_or_else(|| EditError::Integrity(format!("{PART}: invalid {name} range")))?,
        );
    }
    if let Some(updated) = updated {
        parse_xml(PART, &updated).map_err(to_integrity)?;
        entries.insert(PART.into(), updated.into_bytes());
    }
    Ok(())
}

fn next_slide_id(state: &PresentationState) -> Result<SlideId, EditError> {
    let mut highest: u32 = 255;
    for slide in &state.slides {
        highest = highest.max(slide.id.0);
    }
    highest
        .checked_add(1)
        .and_then(SlideId::from_ooxml)
        .ok_or(EditError::SlideIdSpaceExhausted)
}

fn rels_part_for(source_part: &str) -> Option<String> {
    let (directory, file) = source_part.rsplit_once('/')?;
    Some(format!("{directory}/_rels/{file}.rels"))
}

fn map_text_failure(slide: SlideId, failure: TextEditFailure) -> EditError {
    match failure {
        TextEditFailure::UnknownObject(id) => EditError::UnknownObject {
            slide,
            object: ObjectId(id),
        },
        TextEditFailure::NoTextBody(id) => EditError::NoTextBody {
            slide,
            object: ObjectId(id),
        },
        TextEditFailure::ParagraphOutOfRange {
            object: id,
            index,
            paragraphs,
        } => EditError::ParagraphIndexOutOfRange {
            slide,
            object: ObjectId(id),
            index,
            paragraphs,
        },
        TextEditFailure::UnsupportedParagraph {
            object: id,
            index,
            detail,
        } => EditError::UnsupportedParagraph {
            slide,
            object: ObjectId(id),
            index,
            detail,
        },
        TextEditFailure::RunCountMismatch {
            object: id,
            index,
            expected,
            actual,
        } => EditError::ParagraphRunCountMismatch {
            slide,
            object: ObjectId(id),
            index,
            expected,
            actual,
        },
        TextEditFailure::InvalidText(detail) => EditError::InvalidText(detail),
        TextEditFailure::Malformed(detail) => EditError::Integrity(detail),
    }
}

/// Rewrite `p:sldIdLst` so its children are exactly `order`. Existing child
/// markup is reused byte-for-byte; newly created slides get generated markup.
fn rewrite_slide_order(
    xml: &str,
    order: &[SlideId],
    rids: &BTreeMap<SlideId, String>,
) -> Result<String, EditError> {
    let list = slide_id_list_children(xml).map_err(to_integrity)?;
    let mut raw_by_id: BTreeMap<SlideId, String> = list.children.into_iter().collect();
    let mut children = Vec::with_capacity(order.len());
    for id in order {
        let raw = match raw_by_id.remove(id) {
            Some(raw) => raw,
            None => {
                let rid = rids.get(id).ok_or_else(|| {
                    EditError::Integrity(format!("slide {id} has no relationship id"))
                })?;
                slide::sld_id_markup(id.get(), rid)
            }
        };
        children.push(raw);
    }
    if !raw_by_id.is_empty() {
        return Err(EditError::Integrity(
            "slide order omitted an existing p:sldId".to_owned(),
        ));
    }
    replace_children(xml, list.range, &children)
        .ok_or_else(|| EditError::Integrity("could not rewrite p:sldIdLst".to_owned()))
}

/// Rewrite every `p14:sldIdLst` from the desired section membership. Section
/// names, IDs and section order are untouched.
fn rewrite_sections(xml: &str, desired: &[Vec<SlideId>]) -> Result<String, EditError> {
    let ranges = section_id_list_ranges(xml).map_err(to_integrity)?;
    if ranges.len() != desired.len() {
        return Err(EditError::Integrity(
            "section slide list count changed during edit".to_owned(),
        ));
    }
    let mut out = xml.to_owned();
    for (range, ids) in ranges.into_iter().zip(desired.iter()).rev() {
        let children: Vec<String> = ids
            .iter()
            .map(|id| slide::section_sld_id_markup(id.get()))
            .collect();
        out = replace_children(&out, range, &children)
            .ok_or_else(|| EditError::Integrity("could not rewrite p14:sldIdLst".to_owned()))?;
    }
    Ok(out)
}

fn append_relationship(rels_xml: &str, markup: &str) -> Result<String, EditError> {
    let doc = parse_xml("ppt/_rels/presentation.xml.rels", rels_xml).map_err(to_integrity)?;
    let root = doc.root_element().range();
    append_child_markup(rels_xml, root, markup).ok_or_else(|| {
        EditError::Integrity("could not append presentation relationship".to_owned())
    })
}

fn append_content_type(content_types_xml: &str, markup: &str) -> Result<String, EditError> {
    let doc = parse_xml("[Content_Types].xml", content_types_xml).map_err(to_integrity)?;
    let root = doc.root_element().range();
    append_child_markup(content_types_xml, root, markup)
        .ok_or_else(|| EditError::Integrity("could not append content-type override".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ro, SectionState};
    use crate::ooxml::{P14_NS, PM_NS, R_NS, SECTION_EXT_URI};
    use crate::tests::fixture::{Fixture, APP_PART};
    use crate::tests::{editable, entries_of};

    fn standard_document() -> PresentationDocument {
        match open(Fixture::standard().bytes()) {
            OpenOutcome::Editable(document) => document,
            OpenOutcome::ReadOnly(read_only) => {
                panic!("fixture must be editable: {:?}", read_only.reasons())
            }
        }
    }

    #[test]
    fn saved_slide_counts_follow_edits_and_history() {
        let fixture = Fixture::standard();
        let original = fixture.text(APP_PART);
        let mut deck = editable(fixture.bytes());
        let check = |deck: &PresentationDocument, total: usize, hidden: usize| {
            let expected = original
                .replace("<Slides>4</Slides>", &format!("<Slides>{total}</Slides>"))
                .replace(
                    "<HiddenSlides>1</HiddenSlides>",
                    &format!("<HiddenSlides>{hidden}</HiddenSlides>"),
                );
            assert_eq!(entries_of(deck)[APP_PART], expected.as_bytes());
        };

        deck.duplicate_slide(SlideId(256))
            .expect("copy visible slide");
        check(&deck, 5, 1);
        deck.set_slide_hidden(SlideId(258), true).expect("hide");
        check(&deck, 5, 2);
        assert!(deck.undo());
        check(&deck, 5, 1);
        assert!(deck.undo());
        check(&deck, 4, 1);
        assert!(deck.redo());
        assert!(deck.redo());
        check(&deck, 5, 2);

        let mut reopened = editable(deck.to_bytes().expect("save"));
        reopened
            .duplicate_slide(SlideId(257))
            .expect("copy hidden slide");
        check(&reopened, 6, 3);
        reopened
            .set_slide_hidden(SlideId(257), false)
            .expect("show");
        reopened.add_slide().expect("add");
        check(&reopened, 7, 2);
    }

    #[test]
    fn slide_counts_only_replace_direct_extended_properties() {
        let mut fixture = Fixture::standard();
        let xml = r#"<ep:Properties xmlns:ep="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:x="urn:other">
<ep:HiddenSlides>99</ep:HiddenSlides><x:Slides>8</x:Slides>
<x:Extra><ep:Slides>7</ep:Slides></x:Extra><ep:Slides/>
</ep:Properties>"#;
        fixture.set(APP_PART, xml);
        let mut deck = editable(fixture.bytes());
        deck.move_slide(0, 1).expect("reorder");
        assert_eq!(entries_of(&deck)[APP_PART], xml.as_bytes());
        deck.duplicate_slide(SlideId(257))
            .expect("copy hidden slide");
        let expected = xml
            .replace(">99<", ">2<")
            .replace("<ep:Slides/>", "<ep:Slides>5</ep:Slides>");
        assert_eq!(entries_of(&deck)[APP_PART], expected.as_bytes());
    }

    #[test]
    fn ambiguous_slide_counts_refuse_edits_without_losing_redo() {
        for replacement in [
            "<Slides>4</Slides><Slides>4</Slides>",
            "<Slides><Extra/></Slides>",
        ] {
            let mut fixture = Fixture::standard();
            fixture.replace(APP_PART, "<Slides>4</Slides>", replacement);
            let mut deck = editable(fixture.bytes());
            deck.move_slide(0, 1).expect("reorder");
            assert!(deck.undo());
            assert!(matches!(deck.add_slide(), Err(EditError::Integrity(_))));
            assert_eq!(entries_of(&deck), fixture.entries);
            assert!(deck.redo());
        }
    }

    #[test]
    fn over_budget_revision_preserves_the_current_package_and_redo() {
        let mut deck = standard_document();
        deck.add_slide().expect("add");
        let saved = deck.to_bytes().expect("added revision");
        assert!(deck.undo());
        let before = deck.to_bytes().expect("original revision");
        let mut parts = deck.current().expect("revision").entries.clone();
        for index in parts.len()..=archive::MAX_ENTRIES {
            parts.insert(format!("extra{index}.xml"), Vec::new());
        }
        assert!(matches!(deck.commit(parts), Err(EditError::InvalidEdit(_))));
        assert_eq!(deck.to_bytes().expect("unchanged"), before);
        assert!(deck.redo());
        assert_eq!(deck.to_bytes().expect("restored"), saved);
    }

    #[test]
    fn invalid_history_cursor_falls_back_and_reports_integrity_errors() {
        let mut document = standard_document();
        document.cursor = 99;
        assert_eq!(
            document.current().err(),
            Some(EditError::Integrity("history cursor is invalid".to_owned()))
        );
        let snapshot = document.snapshot();
        assert_eq!(snapshot.revision, 99);
        assert!(snapshot.can_undo);
        assert!(!snapshot.can_redo);
        assert!(snapshot.slides.is_empty());
        assert!(snapshot.sections.is_empty());
        assert!(snapshot.theme_sha256.is_empty());

        let reason = document.validate().unwrap_err();
        assert_eq!(reason.code, ReadOnlyCode::InconsistentPresentation);
        assert!(reason.detail.contains("history cursor is invalid"));

        let save = document.to_bytes().unwrap_err();
        assert!(
            matches!(save, SaveError::InvalidState(ref reason) if reason.code == ReadOnlyCode::InconsistentPresentation)
        );
        assert_eq!(
            document.add_slide(),
            Err(EditError::Integrity("history cursor is invalid".to_owned()))
        );
        assert_eq!(
            document.duplicate_slide(SlideId(256)),
            Err(EditError::Integrity("history cursor is invalid".to_owned()))
        );
        assert_eq!(
            document.move_slide(0, 1),
            Err(EditError::Integrity("history cursor is invalid".to_owned()))
        );
        assert_eq!(
            document.set_slide_hidden(SlideId(256), true),
            Err(EditError::Integrity("history cursor is invalid".to_owned()))
        );
        assert_eq!(
            document.set_paragraph_text(SlideId(256), ObjectId(2), 0, "x"),
            Err(EditError::Integrity("history cursor is invalid".to_owned()))
        );
    }

    #[test]
    fn integrity_and_text_failure_helpers_map_diagnostics() {
        let reason = ro(ReadOnlyCode::MissingPart, "missing detail");
        assert_eq!(
            to_integrity(reason),
            EditError::Integrity("missing-part: missing detail".to_owned())
        );
        assert_eq!(
            map_text_failure(
                SlideId(256),
                TextEditFailure::Malformed("bad xml".to_owned())
            ),
            EditError::Integrity("bad xml".to_owned())
        );
    }

    #[test]
    fn rewrite_helpers_reject_incomplete_order_and_section_lists() {
        let rids = BTreeMap::new();
        let empty_list =
            format!("<p:presentation xmlns:p=\"{PM_NS}\"><p:sldIdLst/></p:presentation>");
        assert_eq!(
            rewrite_slide_order(&empty_list, &[SlideId(999)], &rids).unwrap_err(),
            EditError::Integrity("slide 999 has no relationship id".to_owned())
        );

        let one_slide = format!(
            "<p:presentation xmlns:p=\"{PM_NS}\" xmlns:r=\"{R_NS}\"><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId2\"/></p:sldIdLst></p:presentation>"
        );
        assert_eq!(
            rewrite_slide_order(&one_slide, &[], &rids).unwrap_err(),
            EditError::Integrity("slide order omitted an existing p:sldId".to_owned())
        );

        let one_section = format!(
            "<p:presentation xmlns:p=\"{PM_NS}\" xmlns:p14=\"{P14_NS}\"><p:extLst><p:ext uri=\"{SECTION_EXT_URI}\"><p14:sectionLst><p14:section name=\"S\"><p14:sldIdLst><p14:sldId id=\"256\"/></p14:sldIdLst></p14:section></p14:sectionLst></p:ext></p:extLst></p:presentation>"
        );
        assert_eq!(
            rewrite_sections(&one_section, &[]).unwrap_err(),
            EditError::Integrity("section slide list count changed during edit".to_owned())
        );
    }

    #[test]
    fn duplicate_slide_reports_corrupt_source_part_state() {
        let mut no_rels_path = standard_document();
        no_rels_path.history[0].state.slides[0].part = "slide1.xml".to_owned();
        assert_eq!(
            no_rels_path.duplicate_slide(SlideId(256)),
            Err(EditError::Integrity(
                "source slide has no rels path".to_owned()
            ))
        );

        let mut missing_source = standard_document();
        missing_source.history[0].state.slides[0].part = "ppt/slides/missing.xml".to_owned();
        assert_eq!(
            missing_source.duplicate_slide(SlideId(256)),
            Err(EditError::Integrity(
                "source slide part is missing".to_owned()
            ))
        );

        let mut missing_rels = standard_document();
        missing_rels.history[0]
            .entries
            .remove("ppt/slides/_rels/slide1.xml.rels");
        assert_eq!(
            missing_rels.duplicate_slide(SlideId(256)),
            Err(EditError::Integrity(
                "source slide rels part is missing".to_owned()
            ))
        );

        let mut missing_section = standard_document();
        missing_section.history[0].state.sections = vec![SectionState {
            name: "Other".to_owned(),
            id: None,
            slide_ids: vec![SlideId(257)],
        }];
        assert_eq!(
            missing_section.duplicate_slide(SlideId(256)),
            Err(EditError::Integrity(
                "source slide has no section membership".to_owned()
            ))
        );
    }

    #[test]
    fn add_and_duplicate_slide_refuse_overridden_candidate_parts() {
        let mut document = standard_document();
        document.history[0]
            .state
            .overridden_parts
            .insert("ppt/slides/slide5.xml".to_owned());
        document.history[0].state.next_slide_number = Some(5);
        assert_eq!(
            document.add_slide(),
            Err(EditError::SlidePartSpaceExhausted)
        );
        assert_eq!(
            document.duplicate_slide(SlideId(256)),
            Err(EditError::SlidePartSpaceExhausted)
        );
    }

    #[test]
    fn move_slide_reports_corrupt_section_membership() {
        let mut no_preceding_section = standard_document();
        no_preceding_section.history[0].state.sections = vec![SectionState {
            name: "A".to_owned(),
            id: None,
            slide_ids: vec![SlideId(256)],
        }];
        assert_eq!(
            no_preceding_section.move_slide(0, 2),
            Err(EditError::Integrity(
                "preceding slide has no section".to_owned()
            ))
        );

        let mut no_moved_section = standard_document();
        no_moved_section.history[0].state.sections = vec![SectionState {
            name: "A".to_owned(),
            id: None,
            slide_ids: vec![SlideId(257)],
        }];
        assert_eq!(
            no_moved_section.move_slide(0, 1),
            Err(EditError::Integrity(
                "moved slide has no section".to_owned()
            ))
        );

        let mut non_contiguous = standard_document();
        non_contiguous.history[0].state.sections = vec![
            SectionState {
                name: "A".to_owned(),
                id: None,
                slide_ids: vec![SlideId(256), SlideId(258)],
            },
            SectionState {
                name: "B".to_owned(),
                id: None,
                slide_ids: vec![SlideId(257), SlideId(259)],
            },
        ];
        assert_eq!(
            non_contiguous.move_slide(0, 1),
            Err(EditError::Integrity(
                "section membership is not contiguous in display order".to_owned()
            ))
        );

        let mut partial_coverage = standard_document();
        partial_coverage.history[0].state.sections = vec![SectionState {
            name: "A".to_owned(),
            id: None,
            slide_ids: vec![SlideId(256), SlideId(257)],
        }];
        assert_eq!(
            partial_coverage.move_slide(0, 1),
            Err(EditError::Integrity(
                "sections do not cover every slide".to_owned()
            ))
        );
    }
}
