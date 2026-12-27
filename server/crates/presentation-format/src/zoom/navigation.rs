use crate::{KeyboardCommand, PresentationKey, SlideshowController, SlideshowTransition};

use super::{
    Index, SectionSnapshot, SlideId, SlideshowError, SummaryZoom, ZoomError, ZoomLink, ZoomTarget,
    MAX_ZOOM_DEPTH,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoomReturn {
    pub source: SlideId,
    pub target: ZoomTarget,
    /// Last slide reached in this frame, including advances within a section.
    pub current: SlideId,
}

/// Per-show navigation state. Use the current revision's sections on every
/// command (empty for an unsectioned deck). Only forward the controller's
/// `audience_frames` to audience displays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoomNavigator {
    stack: Vec<ZoomReturn>,
}

impl ZoomNavigator {
    fn current(&self, show: &SlideshowController) -> Result<SlideId, ZoomError> {
        let id = show
            .current_slide_id()
            .ok_or(SlideshowError::NotPresenting)?;
        if self.stack.last().is_some_and(|frame| frame.current != id) {
            return Err(ZoomError::OutsideTarget(id));
        }
        Ok(id)
    }

    /// Outermost first. Frames contain stable identities only.
    pub fn return_stack(&self) -> &[ZoomReturn] {
        &self.stack
    }

    pub fn clear(&mut self) {
        self.stack.clear();
    }

    /// Reject stale selections from another summary or removed tiles.
    pub fn select(
        &mut self,
        show: &mut SlideshowController,
        sections: &[SectionSnapshot],
        summary: &SummaryZoom,
        target: &ZoomTarget,
    ) -> Result<SlideshowTransition, ZoomError> {
        let source = self.current(show)?;
        if source != summary.slide_id {
            return Err(ZoomError::WrongSummary {
                expected: summary.slide_id,
                current: source,
            });
        }
        let link = summary
            .items()
            .iter()
            .find(|link| link.target == *target)
            .ok_or(ZoomError::UnlistedTarget)?;
        self.follow(show, sections, link)
    }

    /// A one-way jump leaves the entire return path. A jump to the current
    /// slide is a no-op. Commit stack changes only after a successful jump.
    pub fn follow(
        &mut self,
        show: &mut SlideshowController,
        sections: &[SectionSnapshot],
        link: &ZoomLink,
    ) -> Result<SlideshowTransition, ZoomError> {
        let source = self.current(show)?;
        let index = Index::new(show.deck(), sections)?;
        let destination = index.resolve(&link.target)?;
        let position = index.visible(destination)?;
        if destination == source {
            return Ok(show.jump_to(position)?);
        }
        if link.return_to_zoom && self.stack.len() >= MAX_ZOOM_DEPTH {
            return Err(ZoomError::StackFull);
        }
        let output = show.jump_to(position)?;
        if link.return_to_zoom {
            self.stack.push(ZoomReturn {
                source,
                target: link.target.clone(),
                current: destination,
            });
        } else {
            self.clear();
        }
        Ok(output)
    }

    /// Next traverses visible section members, then pops exactly one level.
    /// A single-slide or summary destination completes on its first Next.
    pub fn advance(
        &mut self,
        show: &mut SlideshowController,
        sections: &[SectionSnapshot],
    ) -> Result<SlideshowTransition, ZoomError> {
        let current = self.current(show)?;
        let Some(frame) = self.stack.last_mut() else {
            return Ok(show.next_slide()?);
        };
        let index = Index::new(show.deck(), sections)?;
        if let Some(next) = index.next(&frame.target, current)? {
            let output = show.jump_to(index.visible(next)?)?;
            frame.current = next;
            return Ok(output);
        }
        let source = frame.source;
        self.pop(show, index.visible(source)?)
    }

    fn pop(
        &mut self,
        show: &mut SlideshowController,
        position: usize,
    ) -> Result<SlideshowTransition, ZoomError> {
        let output = show.jump_to(position)?;
        self.stack.pop();
        Ok(output)
    }

    /// Dedicated Back exits the current Zoom immediately, or fullscreen at
    /// the root. A broken return link remains on the stack for diagnosis.
    pub fn back(
        &mut self,
        show: &mut SlideshowController,
    ) -> Result<SlideshowTransition, ZoomError> {
        self.current(show)?;
        let Some(frame) = self.stack.last() else {
            return Ok(show.exit_fullscreen()?);
        };
        let index = Index::new(show.deck(), &[])?;
        self.pop(show, index.visible(frame.source)?)
    }

    /// Left/PageUp act as Back inside Zoom. Escape always exits fullscreen,
    /// even when a saved source has disappeared. Home/End leave Zoom.
    pub fn handle_key(
        &mut self,
        show: &mut SlideshowController,
        sections: &[SectionSnapshot],
        key: PresentationKey,
    ) -> Result<SlideshowTransition, ZoomError> {
        match key.command() {
            KeyboardCommand::NextSlide => self.advance(show, sections),
            KeyboardCommand::PreviousSlide if !self.stack.is_empty() => self.back(show),
            command => {
                let output = show.handle_command(command)?;
                if matches!(
                    command,
                    KeyboardCommand::EnterFullscreen
                        | KeyboardCommand::Escape
                        | KeyboardCommand::FirstSlide
                        | KeyboardCommand::LastSlide
                ) {
                    self.clear();
                }
                Ok(output)
            }
        }
    }
}
