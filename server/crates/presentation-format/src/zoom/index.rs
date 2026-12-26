use std::collections::BTreeMap;

use super::{
    SectionSnapshot, SlideId, SlideshowDeck, ZoomError, ZoomTarget, MAX_SECTION_ID_BYTES,
    MAX_ZOOM_ITEMS,
};

pub(super) fn check_section_id(id: &str) -> Result<(), ZoomError> {
    if id.len() > MAX_SECTION_ID_BYTES || id.trim().is_empty() {
        return Err(ZoomError::InvalidSectionId);
    }
    Ok(())
}

/// Built for a single command against the controller's actual deck. Offsets
/// are transient and no reference to the deck or its private data is kept.
pub(super) struct Index<'a> {
    slides: BTreeMap<SlideId, (usize, bool)>,
    sections: BTreeMap<&'a str, &'a [SlideId]>,
}

impl<'a> Index<'a> {
    pub(super) fn new(
        deck: &SlideshowDeck,
        sections: &'a [SectionSnapshot],
    ) -> Result<Self, ZoomError> {
        if deck.len() > MAX_ZOOM_ITEMS || sections.len() > MAX_ZOOM_ITEMS {
            return Err(ZoomError::ItemLimit);
        }
        let mut slides = BTreeMap::new();
        for (position, slide) in deck.slides().iter().enumerate() {
            if slides.insert(slide.id, (position, slide.hidden)).is_some() {
                return Err(ZoomError::DuplicateSlide(slide.id));
            }
        }
        let mut by_id = BTreeMap::new();
        let mut order = deck.slides().iter();
        for section in sections {
            // Anonymous sections participate in the partition but cannot be
            // addressed by Zoom. Never synthesize an ID from name or position.
            if let Some(id) = section.id.as_deref().filter(|id| !id.is_empty()) {
                check_section_id(id)?;
                if by_id.insert(id, section.slide_ids.as_slice()).is_some() {
                    return Err(ZoomError::DuplicateSection(id.to_owned()));
                }
            }
            for id in &section.slide_ids {
                if !slides.contains_key(id) {
                    return Err(ZoomError::MissingSlide(*id));
                }
                if order.next().map(|slide| slide.id) != Some(*id) {
                    return Err(ZoomError::InvalidSectionOrder);
                }
            }
        }
        if !sections.is_empty() && order.next().is_some() {
            return Err(ZoomError::InvalidSectionOrder);
        }
        Ok(Self {
            slides,
            sections: by_id,
        })
    }

    pub(super) fn visible(&self, id: SlideId) -> Result<usize, ZoomError> {
        match self.slides.get(&id) {
            Some((_, true)) => Err(ZoomError::HiddenSlide(id)),
            Some((position, false)) => Ok(*position),
            None => Err(ZoomError::MissingSlide(id)),
        }
    }

    fn members(&self, id: &str) -> Result<&[SlideId], ZoomError> {
        check_section_id(id)?;
        self.sections
            .get(id)
            .copied()
            .ok_or_else(|| ZoomError::MissingSection(id.to_owned()))
    }

    fn first_visible(&self, members: &[SlideId]) -> Option<SlideId> {
        // All member IDs were checked against the deck during construction.
        members
            .iter()
            .copied()
            .find(|id| matches!(self.slides.get(id), Some((_, false))))
    }

    pub(super) fn resolve(&self, target: &ZoomTarget) -> Result<SlideId, ZoomError> {
        match target {
            ZoomTarget::Summary(id) | ZoomTarget::Slide(id) => self.visible(*id).map(|_| *id),
            ZoomTarget::Section(id) => self
                .first_visible(self.members(id)?)
                .ok_or_else(|| ZoomError::NoVisibleSectionSlides(id.clone())),
        }
    }

    /// None means the current visible slide completes the target.
    pub(super) fn next(
        &self,
        target: &ZoomTarget,
        current: SlideId,
    ) -> Result<Option<SlideId>, ZoomError> {
        match target {
            ZoomTarget::Section(id) => {
                let mut members = self.members(id)?.iter();
                if !members.any(|member| *member == current) {
                    return Err(ZoomError::OutsideTarget(current));
                }
                Ok(self.first_visible(members.as_slice()))
            }
            ZoomTarget::Slide(id) | ZoomTarget::Summary(id) if *id == current => Ok(None),
            _ => Err(ZoomError::OutsideTarget(current)),
        }
    }
}
