use crate::{
    KeyboardCommand, PresentationKey, SlideshowController, SlideshowPhase, SlideshowTransition,
    TransitionPlaybackStatus,
};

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
            return Ok(show.empty_transition());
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

    /// Next finishes transitions and plays builds before traversing visible
    /// section members or returning one level, subject to slide click settings.
    pub fn advance(
        &mut self,
        show: &mut SlideshowController,
        sections: &[SectionSnapshot],
    ) -> Result<SlideshowTransition, ZoomError> {
        // The black screen has no current slide, even if a timed advance
        // ended the show while a Zoom return was still pending.
        if show.phase() == SlideshowPhase::EndOfShow {
            let output = show.manual_click()?;
            self.clear();
            return Ok(output);
        }
        let current = self.current(show)?;
        let Some(frame) = self.stack.last_mut() else {
            return Ok(show.manual_click()?);
        };
        let index = Index::new(show.deck(), sections)?;
        let next = index.next(&frame.target, current)?;
        let position = index.visible(next.unwrap_or(frame.source))?;

        // Only let the controller handle clicks that stay on this slide.
        // Probe the player copy because delayed builds can be consumed
        // before they appear in starts(). Timelines are shared.
        let transition = show.transition_state();
        let animations = show.animations();
        if matches!(transition.status, TransitionPlaybackStatus::Active { .. })
            || !transition.advance_on_click
            || animations.current_index().is_none()
            || animations.is_paused()
            || animations.clone().advance_click()
        {
            return Ok(show.manual_click()?);
        }

        if let Some(next) = next {
            let output = show.jump_to(position)?;
            frame.current = next;
            return Ok(output);
        }
        self.pop(show, position)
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

    /// Left/PageUp/P act as Back inside Zoom. From the black screen they
    /// reopen the final visible slide outside Zoom. Escape always exits
    /// fullscreen, even when a saved source has disappeared. Home/End leave Zoom.
    pub fn handle_key(
        &mut self,
        show: &mut SlideshowController,
        sections: &[SectionSnapshot],
        key: PresentationKey,
    ) -> Result<SlideshowTransition, ZoomError> {
        match key.command() {
            KeyboardCommand::NextSlide => self.advance(show, sections),
            KeyboardCommand::PreviousSlide if show.phase() == SlideshowPhase::EndOfShow => {
                let output = show.previous_slide()?;
                self.clear();
                Ok(output)
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PresentationKey::{ArrowLeft, ArrowRight, PageDown, PageUp, Space, P};
    use crate::{
        AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, AudienceContent,
        DisplayEvent, DisplayId, ExitReason, FocusTarget, ObjectId, ShieldReason, SlideTransition,
        SlideshowDeck, SlideshowSlide, TransitionCancelReason, TransitionEffect, TransitionEvent,
    };
    use std::time::Duration;

    const HUB: SlideId = SlideId(256);
    const TARGET: SlideId = SlideId(257);
    const AFTER: SlideId = SlideId(258);
    const LINK: ZoomLink = ZoomLink {
        target: ZoomTarget::Slide(TARGET),
        return_to_zoom: true,
    };

    fn slide(id: SlideId) -> SlideshowSlide {
        SlideshowSlide::new(id, false, vec![id.to_string()], "")
    }

    fn click_build(delay_ms: u32) -> AnimationTimeline {
        AnimationTimeline::new(vec![AnimationStep {
            target: ObjectId(2),
            effect: AnimationEffect::Appear,
            start: AnimationStartMode::OnClick,
            delay_ms,
            duration_ms: 1,
            repeat_count: 1,
        }])
        .unwrap()
    }

    fn start(slides: Vec<SlideshowSlide>) -> SlideshowController {
        let deck = SlideshowDeck::new(slides);
        let mut show = SlideshowController::new(deck, FocusTarget::new("deck"));
        show.handle_display_event(DisplayEvent::DisplayAttached {
            display: DisplayId(1),
            primary: true,
        });
        show.enter_fullscreen().unwrap();
        show
    }

    #[test]
    fn self_links_leave_active_transition_sound_and_returns_untouched() {
        let target = slide(TARGET).with_transition(
            SlideTransition::new(TransitionEffect::Dissolve)
                .with_duration_ms(500)
                .with_sound(crate::SoundAction::StartSound {
                    rel_id: "rId1".into(),
                    name: None,
                    loop_sound: true,
                }),
        );
        let mut show = start(vec![slide(HUB), target]);
        let mut nav = ZoomNavigator::default();
        nav.follow(&mut show, &[], &LINK).unwrap();
        show.tick(Duration::from_millis(123));
        let state = show.transition_state();
        let stack = nav.clone();
        assert!(state.active_sound.is_some());
        assert_eq!(stack.return_stack().len(), 1);
        for return_to_zoom in [false, true] {
            let link = ZoomLink {
                return_to_zoom,
                ..LINK
            };
            let update = nav.follow(&mut show, &[], &link).unwrap();
            assert!(update.is_empty());
            assert!(update.transition_events.is_empty());
            assert_eq!(update.transition_state, state);
            assert_eq!(show.transition_state(), state);
            assert_eq!(show.outgoing_slide_id(), Some(HUB));
            assert_eq!(nav, stack);
        }
        assert!(matches!(
            show.tick(Duration::from_millis(377))
                .transition_state
                .status,
            TransitionPlaybackStatus::Completed {
                slide_id: TARGET,
                ..
            }
        ));
        nav.advance(&mut show, &[]).unwrap();
        assert_eq!(show.current_slide_id(), Some(HUB));
        assert!(nav.return_stack().is_empty());
    }

    #[test]
    fn next_finishes_transition_and_build_before_linear_advance_or_zoom_return() {
        for zoomed in [false, true] {
            let mut target = slide(TARGET).with_transition(
                SlideTransition::new(TransitionEffect::Dissolve).with_duration_ms(500),
            );
            target.animations = click_build(0);
            let mut show = start(vec![slide(HUB), target, slide(AFTER)]);
            let mut nav = ZoomNavigator::default();
            if zoomed {
                nav.follow(&mut show, &[], &LINK).unwrap();
            } else {
                show.jump_to(1).unwrap();
            }
            let before = nav.clone();
            let cancel = nav.handle_key(&mut show, &[], Space).unwrap();
            let expected = TransitionEvent::TransitionCancelled {
                slide_id: TARGET,
                reason: TransitionCancelReason::ManualClick,
            };
            assert!(cancel.transition_events.contains(&expected));
            assert!(show.animations().starts().is_empty());
            assert_eq!(show.current_slide_id(), Some(TARGET));
            assert_eq!(nav, before);

            nav.handle_key(&mut show, &[], PageDown).unwrap();
            assert_eq!(show.animations().starts().len(), 1);
            show.pause_animations();
            nav.advance(&mut show, &[]).unwrap();
            assert_eq!(show.current_slide_id(), Some(TARGET));
            assert_eq!(nav, before);
            show.resume_animations();
            nav.handle_key(&mut show, &[], ArrowRight).unwrap();
            let destination = if zoomed { HUB } else { AFTER };
            assert_eq!(show.current_slide_id(), Some(destination));
            assert!(nav.return_stack().is_empty());
        }
    }

    #[test]
    fn delayed_build_consumes_one_click_before_the_next_section_member() {
        let mut target = slide(TARGET);
        target.animations = click_build(50);
        let mut show = start(vec![slide(HUB), target, slide(AFTER)]);
        let sections = [
            SectionSnapshot {
                name: "Intro".into(),
                id: None,
                slide_ids: vec![HUB],
            },
            SectionSnapshot {
                name: "Topic".into(),
                id: Some("topic".into()),
                slide_ids: vec![TARGET, AFTER],
            },
        ];
        let link = ZoomLink {
            target: ZoomTarget::Section("topic".into()),
            return_to_zoom: true,
        };
        let mut nav = ZoomNavigator::default();
        nav.follow(&mut show, &sections, &link).unwrap();
        let before = nav.clone();
        nav.advance(&mut show, &sections).unwrap();
        assert!(show.animations().starts().is_empty());
        assert_eq!(show.current_slide_id(), Some(TARGET));
        assert_eq!(nav, before);
        show.tick(Duration::from_millis(50));
        assert_eq!(show.animations().starts().len(), 1);
        nav.advance(&mut show, &sections).unwrap();
        assert_eq!(show.current_slide_id(), Some(AFTER));
        assert_eq!(nav.return_stack()[0].current, AFTER);
        nav.advance(&mut show, &sections).unwrap();
        assert_eq!(show.current_slide_id(), Some(HUB));
        assert!(nav.return_stack().is_empty());
    }

    #[test]
    fn disabled_click_blocks_both_root_advance_and_zoom_return() {
        let locked = SlideTransition::none().with_advance_on_click(false);
        let mut target = slide(TARGET).with_transition(locked.clone());
        target.animations = click_build(0);
        let mut show = start(vec![slide(HUB).with_transition(locked), target]);
        let mut nav = ZoomNavigator::default();
        nav.handle_key(&mut show, &[], ArrowRight).unwrap();
        assert_eq!(show.current_slide_id(), Some(HUB));
        nav.follow(&mut show, &[], &LINK).unwrap();
        let before = nav.clone();
        nav.handle_key(&mut show, &[], Space).unwrap();
        assert_eq!(show.animations().starts().len(), 1);
        assert_eq!(nav, before);
        nav.advance(&mut show, &[]).unwrap();
        assert_eq!(show.current_slide_id(), Some(TARGET));
        assert_eq!(nav, before);
    }

    #[test]
    fn previous_from_timed_end_reopens_the_last_slide_and_drops_stale_returns() {
        for key in [ArrowLeft, PageUp, P] {
            let timer = SlideTransition::none().with_advance_after_ms(1);
            let mut show = start(vec![
                slide(HUB),
                slide(TARGET).with_transition(timer.clone()),
                slide(AFTER).with_transition(timer),
            ]);
            let mut nav = ZoomNavigator::default();
            nav.follow(&mut show, &[], &LINK).unwrap();
            let end = show.tick(Duration::from_millis(2));
            assert_eq!(end.phase, SlideshowPhase::EndOfShow);
            assert_eq!(nav.return_stack()[0].current, TARGET);
            let reopened = nav.handle_key(&mut show, &[], key).unwrap();
            assert_eq!(reopened.phase, SlideshowPhase::Fullscreen);
            assert_eq!(reopened.focus_restored, None);
            assert_eq!(show.current_slide_id(), Some(AFTER));
            assert!(nav.return_stack().is_empty());
            let black = nav.advance(&mut show, &[]).unwrap();
            assert_eq!(black.phase, SlideshowPhase::EndOfShow);
            let exit = nav.advance(&mut show, &[]).unwrap();
            assert_eq!(exit.focus_restored, Some(FocusTarget::new("deck")));
        }
    }

    #[test]
    fn next_exits_black_screen_once_even_after_timed_end_inside_zoom() {
        for timed in [false, true] {
            let timer = SlideTransition::none().with_advance_after_ms(1);
            let target = slide(TARGET).with_transition(timer);
            let mut show = start(vec![slide(HUB), target]);
            let mut nav = ZoomNavigator::default();
            let end = if timed {
                nav.follow(&mut show, &[], &LINK).unwrap();
                show.tick(Duration::from_millis(1))
            } else {
                show.last_slide().unwrap();
                nav.advance(&mut show, &[]).unwrap()
            };
            assert_eq!(end.phase, SlideshowPhase::EndOfShow);
            assert_eq!(show.current_slide_id(), None);
            assert_eq!(
                end.audience_frames[0].content(),
                &AudienceContent::Blank(ShieldReason::EndOfShow)
            );
            assert_eq!(end.focus_restored, None);
            let exit = nav.handle_key(&mut show, &[], PageDown).unwrap();
            assert_eq!(exit.phase, SlideshowPhase::Idle);
            assert_eq!(exit.exit_reason, Some(ExitReason::ExitRequested));
            assert_eq!(exit.focus_restored, Some(FocusTarget::new("deck")));
            assert!(nav.return_stack().is_empty());
            assert_eq!(
                nav.advance(&mut show, &[]),
                Err(ZoomError::Slideshow(SlideshowError::NotPresenting))
            );
        }
    }
}
