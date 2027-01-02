//! D04 Stage A. One in-memory fullscreen run over a pinned, decoded deck.
//! The host authenticates each event and serializes it with surface updates.
//! Only the audience projection may cross the audience transport.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Duration;

use setjoin_contracts::ids::ActorId;
use setjoin_presentation_format::{
    courseware::MAX_TEXT_BYTES,
    presenter_notes_isolator::{project_audience, ProjectionError, ProjectionRole},
    review::CommentThread,
    AudienceContent, AudienceDisplay, AudienceSlide, DisplayEvent, DisplayId, FocusTarget,
    KeyboardCommand, OutputLayout, PresenterFrame, ShieldReason, SlideId, SlideTransition,
    SlideshowController, SlideshowDeck, SlideshowError, SlideshowPhase, SlideshowTransition,
};

use crate::pptx_coauthor_policy::DeckScope;

const MAX_FOCUS_BYTES: usize = 256;
// Bounds the engine's session history of previously seen display identities.
const MAX_BINDINGS: u32 = 1024;
const MAX_TICK: Duration = Duration::from_secs(3600);

/// The trusted host assigns a fresh run ID even when restarting the same deck.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub deck: DeckScope,
    pub actor: ActorId,
    pub run: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Barrier {
    scope: Scope,
    generation: u64,
}

/// A complete host observation after clearing both surfaces. Extended requires
/// explicit confirmation of the private display, independent of OS primary.
/// Use Off for mirrored, missing, ambiguous or unverified displays and on exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screens {
    Off,
    Single(DisplayId),
    Extended {
        presenter: DisplayId,
        audience: DisplayId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Use PresentationKey::command for raw keys. Jumps use source indices.
    Command(KeyboardCommand),
    Tick(Duration),
    /// Attach, detach, reconnect, primary swap or change of mirroring mode.
    DisplaysChanged,
    Cleared(Barrier, Screens),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    InvalidFocus,
    Projection(ProjectionError),
    UnsupportedEffects,
    Playback(SlideshowError),
    InvalidState,
    StaleBarrier,
    InvalidScreens,
    Limit,
}

/// A dense visible index avoids disclosing gaps from hidden slides.
#[derive(Debug, PartialEq, Eq)]
pub struct Audience<'a> {
    pub destination: AudienceDisplay,
    pub slide: &'a AudienceSlide,
}

/// Apply synchronously. BlankAll also cancels queued frames and clears cached
/// private content before any surface is moved, reused or released.
#[must_use]
pub enum Plan<'a> {
    BlankAll(Barrier),
    Render {
        audience: Option<Audience<'a>>,
        presenter: Option<&'a PresenterFrame>,
    },
    RestoreFocus(FocusTarget),
    Unchanged,
}

enum State {
    Idle,
    Clearing,
    Live(Screens),
    Exiting(FocusTarget),
    Closed,
}

pub struct Playback {
    barrier: Barrier,
    state: State,
    bindings_left: u32,
    engine: SlideshowController,
    public: BTreeMap<SlideId, AudienceSlide>,
    presenter: Option<PresenterFrame>,
}

impl Playback {
    /// Supply the complete review threads and notes from the pinned source.
    /// The isolator bounds slide, line, thread and text counts before cloning.
    pub fn new(
        scope: Scope,
        source: DeckScope,
        deck: SlideshowDeck,
        threads: &BTreeMap<u32, CommentThread>,
        focus: FocusTarget,
    ) -> Result<Self, Error> {
        if scope.deck != source || source.tenant_id <= 0 || scope.run == 0 {
            return Err(Error::WrongScope);
        }
        let id = focus.as_str();
        if id.len() > MAX_FOCUS_BYTES || id.trim().is_empty() || id.chars().any(char::is_control) {
            return Err(Error::InvalidFocus);
        }
        let visible = project_audience(ProjectionRole::Audience, &deck, threads, MAX_TEXT_BYTES)
            .map_err(Error::Projection)?;
        if deck.slides().iter().any(|slide| {
            slide
                .transition
                .as_ref()
                .is_some_and(|t| t != &SlideTransition::none())
                || !slide.animations.steps().is_empty()
        }) {
            return Err(Error::UnsupportedEffects);
        }
        Ok(Self {
            barrier: Barrier {
                scope,
                generation: 0,
            },
            state: State::Idle,
            bindings_left: MAX_BINDINGS,
            engine: SlideshowController::new(deck, focus),
            public: visible
                .into_iter()
                .map(|slide| (slide.slide_id, slide))
                .collect(),
            presenter: None,
        })
    }

    pub fn apply(&mut self, scope: Scope, event: Event) -> Result<Plan<'_>, Error> {
        if scope != self.barrier.scope {
            return Err(Error::WrongScope);
        }
        match event {
            Event::Command(KeyboardCommand::EnterFullscreen)
                if matches!(self.state, State::Idle) =>
            {
                self.engine.enter_fullscreen().map_err(Error::Playback)?;
                self.state = State::Clearing;
                self.blank()
            }
            Event::Command(command)
                if self.engine.is_presenting()
                    && (matches!(self.state, State::Live(_))
                        || matches!(command, KeyboardCommand::Escape | KeyboardCommand::Exit)) =>
            {
                let change = self
                    .engine
                    .handle_command(command)
                    .map_err(Error::Playback)?;
                // Next on the black end screen also exits fullscreen.
                if change.phase == SlideshowPhase::Idle {
                    self.state = State::Exiting(change.focus_restored.ok_or(Error::InvalidState)?);
                    return self.blank();
                }
                self.render(change)
            }
            Event::DisplaysChanged if self.engine.is_presenting() => {
                self.state = State::Clearing;
                self.blank()
            }
            Event::DisplaysChanged if matches!(self.state, State::Exiting(_)) => self.blank(),
            Event::Cleared(ticket, screens) => self.cleared(ticket, screens),
            Event::Tick(delta) if matches!(self.state, State::Live(_)) => {
                if delta > MAX_TICK {
                    return Err(Error::Limit);
                }
                let change = self.engine.tick(delta);
                self.render(change)
            }
            _ => Err(Error::InvalidState),
        }
    }

    fn blank(&mut self) -> Result<Plan<'_>, Error> {
        self.presenter = None;
        let Some(next) = self.barrier.generation.checked_add(1) else {
            self.state = State::Closed;
            return Err(Error::Limit);
        };
        self.barrier.generation = next;
        Ok(Plan::BlankAll(self.barrier))
    }

    fn cleared(&mut self, ticket: Barrier, screens: Screens) -> Result<Plan<'_>, Error> {
        if ticket != self.barrier {
            return Err(Error::StaleBarrier);
        }
        match &self.state {
            State::Exiting(focus) if screens == Screens::Off => {
                let target = focus.clone();
                self.state = State::Closed;
                return Ok(Plan::RestoreFocus(target));
            }
            State::Clearing => {}
            _ => return Err(Error::InvalidState),
        }

        // Consume the ticket even on an invalid observation. A new topology
        // notification and fresh clear are required before another attempt.
        self.barrier.generation = self.barrier.generation.checked_add(1).ok_or(Error::Limit)?;
        let (primary, secondary) = match screens {
            Screens::Off => return Ok(Plan::Unchanged),
            Screens::Single(id) if id.get() != 0 => (id, None),
            Screens::Extended {
                presenter,
                audience,
            } if presenter.get() != 0 && audience.get() != 0 && presenter != audience => {
                (presenter, Some(audience))
            }
            _ => return Err(Error::InvalidScreens),
        };
        self.bindings_left = self.bindings_left.checked_sub(1).ok_or(Error::Limit)?;

        // Replace the entire previous snapshot (at most two displays) behind
        // the shield. Never dispatch transient frames from incremental events.
        for display in self.engine.display_topology().attached_displays() {
            self.engine
                .handle_display_event(DisplayEvent::DisplayDetached { display });
        }
        self.engine
            .handle_display_event(DisplayEvent::DisplayAttached {
                display: primary,
                primary: true,
            });
        if let Some(display) = secondary {
            self.engine
                .handle_display_event(DisplayEvent::DisplayAttached {
                    display,
                    primary: false,
                });
        }
        let change = self
            .engine
            .confirm_presenter_display(primary)
            .map_err(Error::Playback)?;
        self.state = State::Live(screens);
        self.render(change)
    }

    fn render(&mut self, mut change: SlideshowTransition) -> Result<Plan<'_>, Error> {
        let (destination, private) = match (&self.state, change.layout) {
            (
                State::Live(Screens::Single(id)),
                OutputLayout::SingleScreenAudienceOnly { audience },
            ) if audience.id() == *id => (audience, None),
            (
                State::Live(Screens::Extended {
                    presenter,
                    audience,
                }),
                OutputLayout::DualScreen {
                    presenter: p,
                    audience: a,
                },
            ) if p.id() == *presenter && a.id() == *audience => (a, Some(p)),
            _ => return Err(Error::InvalidScreens),
        };
        // Confirmation may prepend engine blanks. The host has already
        // acknowledged a full clear. Only release the projected current slide.
        let audience = match change.audience_frames.last() {
            None => None,
            Some(frame) => {
                if frame.destination() != destination {
                    return Err(Error::InvalidScreens);
                }
                if change.phase == SlideshowPhase::EndOfShow {
                    return match frame.content() {
                        AudienceContent::Blank(ShieldReason::EndOfShow) => {
                            self.state = State::Clearing;
                            self.blank()
                        }
                        // The host already cleared both screens before rebinding.
                        AudienceContent::Blank(ShieldReason::DisplayRebind) => Ok(Plan::Unchanged),
                        _ => Err(Error::InvalidScreens),
                    };
                }
                let slide = frame.slide().ok_or(Error::InvalidScreens)?;
                if Some(slide.slide_id) != self.engine.current_slide_id() {
                    return Err(Error::InvalidScreens);
                }
                Some(Audience {
                    destination,
                    slide: self
                        .public
                        .get(&slide.slide_id)
                        .ok_or(Error::InvalidState)?,
                })
            }
        };
        let presenter = change.presenter_frames.pop();
        if presenter
            .as_ref()
            .is_some_and(|frame| Some(frame.destination()) != private)
        {
            return Err(Error::InvalidScreens);
        }
        self.presenter = presenter;
        if audience.is_none() && self.presenter.is_none() {
            return Ok(Plan::Unchanged);
        }
        Ok(Plan::Render {
            audience,
            presenter: self.presenter.as_ref(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{NodeId, VersionId};
    use setjoin_presentation_format::{PresentationKey as Key, SlideshowSlide};

    const LAPTOP: DisplayId = DisplayId(1);
    const PROJECTOR: DisplayId = DisplayId(2);
    const DUAL: Screens = Screens::Extended {
        presenter: LAPTOP,
        audience: PROJECTOR,
    };
    const CANARY: &str = "FAKE-NOTE-1034";

    fn scope() -> Scope {
        Scope {
            deck: DeckScope {
                tenant_id: 1,
                deck_id: NodeId::new(2).unwrap(),
                source_version: VersionId::new(3).unwrap(),
            },
            actor: ActorId::new(4).unwrap(),
            run: 5,
        }
    }

    fn slide(id: u32, hidden: bool, line: &str) -> SlideshowSlide {
        SlideshowSlide::new(SlideId(id), hidden, vec![line.to_owned()], CANARY)
    }

    fn deck() -> SlideshowDeck {
        SlideshowDeck::new(vec![
            slide(256, false, "First"),
            slide(257, true, "Hidden"),
            slide(258, false, "Middle"),
            slide(259, false, "Last"),
        ])
    }

    fn open(deck: SlideshowDeck, focus: &str) -> Result<Playback, Error> {
        Playback::new(
            scope(),
            scope().deck,
            deck,
            &BTreeMap::new(),
            FocusTarget::new(focus),
        )
    }

    fn key(key: Key) -> Event {
        Event::Command(key.command())
    }

    fn blank(show: &mut Playback, event: Event) -> Barrier {
        let Plan::BlankAll(ticket) = show.apply(scope(), event).unwrap() else {
            panic!("must blank before changing roles or focus");
        };
        ticket
    }

    fn paint<'a>(
        show: &'a mut Playback,
        event: Event,
        target: DisplayId,
        index: usize,
        text: &str,
    ) -> Option<&'a PresenterFrame> {
        let Plan::Render {
            audience: Some(output),
            presenter,
        } = show.apply(scope(), event).unwrap()
        else {
            panic!("missing audience projection");
        };
        assert_eq!(output.destination.id(), target);
        assert_eq!(output.slide.index, index);
        assert_eq!(output.slide.lines, [text]);
        assert!(!format!("{output:?}").contains(CANARY));
        if let Some(frame) = presenter {
            assert_ne!(frame.destination().id(), target);
            assert_eq!(frame.speaker_notes().as_str(), CANARY);
            assert_eq!(frame.current_slide().slide_id, output.slide.slide_id);
        }
        presenter
    }

    #[test]
    fn fullscreen_keys_jump_preview_and_private_clock() {
        let mut show = open(deck(), "editor").unwrap();
        assert!(matches!(
            show.apply(scope(), key(Key::PageDown)),
            Err(Error::InvalidState)
        ));
        let enter = blank(&mut show, key(Key::F5));
        let first = paint(
            &mut show,
            Event::Cleared(enter, DUAL),
            PROJECTOR,
            0,
            "First",
        )
        .unwrap();
        assert_eq!(first.destination().id(), LAPTOP);
        assert!(first.metadata().fullscreen);
        assert_eq!(first.next_slide_preview().unwrap().lines, ["Middle"]);
        assert!(matches!(
            show.apply(scope(), key(Key::ArrowLeft)),
            Ok(Plan::Unchanged)
        ));
        assert!(paint(&mut show, key(Key::PageDown), PROJECTOR, 1, "Middle").is_some());
        let jump = |index| Event::Command(KeyboardCommand::JumpToSlide(index));
        assert!(matches!(
            show.apply(scope(), jump(1)),
            Err(Error::Playback(SlideshowError::SlideHidden { index: 1 }))
        ));
        assert!(matches!(
            show.apply(scope(), jump(usize::MAX)),
            Err(Error::Playback(SlideshowError::SlideIndexOutOfRange { .. }))
        ));
        assert!(paint(&mut show, key(Key::ArrowLeft), PROJECTOR, 0, "First").is_some());
        let last = paint(&mut show, jump(3), PROJECTOR, 2, "Last").unwrap();
        assert!(last.next_slide_preview().is_none());
        assert!(paint(&mut show, key(Key::P), PROJECTOR, 1, "Middle").is_some());

        let tick = Event::Tick(Duration::from_secs(9));
        let Plan::Render {
            audience: None,
            presenter: Some(frame),
        } = show.apply(scope(), tick).unwrap()
        else {
            panic!("timer must update only the presenter");
        };
        assert_eq!(frame.timer().elapsed(), Duration::from_secs(9));
        let pause = Event::Command(KeyboardCommand::ToggleTimerPause);
        assert!(matches!(
            show.apply(scope(), pause),
            Ok(Plan::Render { audience: None, presenter: Some(p) }) if p.timer().is_paused()
        ));
        assert!(matches!(show.apply(scope(), tick), Ok(Plan::Unchanged)));
        assert!(matches!(
            show.apply(scope(), Event::Tick(Duration::MAX)),
            Err(Error::Limit)
        ));
    }

    #[test]
    fn end_of_show_stays_blank_until_previous_on_confirmed_displays() {
        let mut show = open(deck(), "editor").unwrap();
        let enter = blank(&mut show, key(Key::F5));
        let ready = Event::Cleared(enter, DUAL);
        assert!(paint(&mut show, ready, PROJECTOR, 0, "First").is_some());
        assert!(paint(&mut show, key(Key::End), PROJECTOR, 2, "Last").is_some());
        let end = blank(&mut show, key(Key::Space));
        assert_ne!(end, enter);
        assert!(show.presenter.is_none());
        assert_eq!(
            show.engine.focus_restoration().captured,
            Some(FocusTarget::new("editor"))
        );
        assert!(matches!(
            show.apply(scope(), key(Key::P)),
            Err(Error::InvalidState)
        ));
        let unplug = blank(&mut show, Event::DisplaysChanged);
        assert!(matches!(
            show.apply(scope(), Event::Cleared(end, DUAL)),
            Err(Error::StaleBarrier)
        ));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(unplug, Screens::Off)),
            Ok(Plan::Unchanged)
        ));
        assert!(matches!(
            show.apply(scope(), key(Key::Space)),
            Err(Error::InvalidState)
        ));
        let bad = blank(&mut show, Event::DisplaysChanged);
        assert!(matches!(
            show.apply(scope(), Event::Cleared(bad, Screens::Single(DisplayId(0)))),
            Err(Error::InvalidScreens)
        ));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(bad, DUAL)),
            Err(Error::StaleBarrier)
        ));
        let swap = blank(&mut show, Event::DisplaysChanged);
        let reversed = Screens::Extended {
            presenter: PROJECTOR,
            audience: LAPTOP,
        };
        let confirmed = Event::Cleared(swap, reversed);
        assert!(matches!(
            show.apply(scope(), confirmed),
            Ok(Plan::Unchanged)
        ));
        assert!(matches!(
            show.apply(scope(), confirmed),
            Err(Error::StaleBarrier)
        ));
        assert!(matches!(
            show.apply(scope(), Event::Tick(MAX_TICK)),
            Ok(Plan::Unchanged)
        ));
        assert!(show.presenter.is_none());
        let last = paint(&mut show, key(Key::P), LAPTOP, 2, "Last").unwrap();
        assert_eq!(last.destination().id(), PROJECTOR);
        assert!(last.next_slide_preview().is_none());
    }

    #[test]
    fn next_on_black_requires_a_fresh_exit_clear_before_restoring_focus() {
        let mut show = open(deck(), "editor").unwrap();
        let single = Screens::Single(PROJECTOR);
        let enter = blank(&mut show, key(Key::F5));
        let ready = Event::Cleared(enter, single);
        assert!(paint(&mut show, ready, PROJECTOR, 0, "First").is_none());
        assert!(paint(&mut show, key(Key::End), PROJECTOR, 2, "Last").is_none());
        let end = blank(&mut show, key(Key::Space));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(end, single)),
            Ok(Plan::Unchanged)
        ));
        assert!(paint(&mut show, key(Key::P), PROJECTOR, 2, "Last").is_none());
        let end = blank(&mut show, key(Key::Space));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(end, single)),
            Ok(Plan::Unchanged)
        ));
        let exit = blank(&mut show, key(Key::PageDown));
        assert_ne!(exit, end);
        assert!(matches!(
            show.apply(scope(), Event::Cleared(exit, single)),
            Err(Error::InvalidState)
        ));
        let latest = blank(&mut show, Event::DisplaysChanged);
        assert!(matches!(
            show.apply(scope(), Event::Cleared(exit, Screens::Off)),
            Err(Error::StaleBarrier)
        ));
        let finish = Event::Cleared(latest, Screens::Off);
        assert!(matches!(
            show.apply(scope(), finish),
            Ok(Plan::RestoreFocus(f)) if f.as_str() == "editor"
        ));
        assert!(matches!(
            show.apply(scope(), finish),
            Err(Error::InvalidState)
        ));
    }

    #[test]
    fn unplug_reconnect_and_swap_require_fresh_clear_and_private_selection() {
        let mut show = open(deck(), "editor").unwrap();
        let enter = blank(&mut show, key(Key::F5));
        assert!(paint(
            &mut show,
            Event::Cleared(enter, DUAL),
            PROJECTOR,
            0,
            "First"
        )
        .is_some());
        assert!(paint(&mut show, key(Key::End), PROJECTOR, 2, "Last").is_some());
        let unplug = blank(&mut show, Event::DisplaysChanged);
        assert!(show.presenter.is_none());
        assert!(matches!(
            show.apply(scope(), key(Key::Home)),
            Err(Error::InvalidState)
        ));
        let single = Event::Cleared(unplug, Screens::Single(LAPTOP));
        assert!(paint(&mut show, single, LAPTOP, 2, "Last").is_none());
        assert!(paint(&mut show, key(Key::Home), LAPTOP, 0, "First").is_none());
        assert!(matches!(
            show.apply(scope(), Event::Tick(MAX_TICK)),
            Ok(Plan::Unchanged)
        ));

        let reconnect = blank(&mut show, Event::DisplaysChanged);
        let swap = blank(&mut show, Event::DisplaysChanged);
        assert!(matches!(
            show.apply(scope(), Event::Cleared(reconnect, DUAL)),
            Err(Error::StaleBarrier)
        ));
        let reversed = Screens::Extended {
            presenter: PROJECTOR,
            audience: LAPTOP,
        };
        let event = Event::Cleared(swap, reversed);
        let private = paint(&mut show, event, LAPTOP, 0, "First").unwrap();
        assert_eq!(private.destination().id(), PROJECTOR);
        assert!(matches!(
            show.apply(scope(), event),
            Err(Error::StaleBarrier)
        ));
    }

    #[test]
    fn ambiguous_or_mirrored_outputs_stay_blank_and_escape_restores_focus_once() {
        let mut show = open(deck(), "editor").unwrap();
        let start = blank(&mut show, key(Key::F5));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(start, Screens::Off)),
            Ok(Plan::Unchanged)
        ));
        for invalid in [
            Screens::Single(DisplayId(0)),
            Screens::Extended {
                presenter: LAPTOP,
                audience: LAPTOP,
            },
        ] {
            let ticket = blank(&mut show, Event::DisplaysChanged);
            assert!(matches!(
                show.apply(scope(), Event::Cleared(ticket, invalid)),
                Err(Error::InvalidScreens)
            ));
            assert!(matches!(
                show.apply(scope(), Event::Cleared(ticket, DUAL)),
                Err(Error::StaleBarrier)
            ));
            assert!(matches!(
                show.apply(scope(), key(Key::ArrowRight)),
                Err(Error::InvalidState)
            ));
        }
        let pending = blank(&mut show, Event::DisplaysChanged);
        let exit = blank(&mut show, key(Key::Escape));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(pending, DUAL)),
            Err(Error::StaleBarrier)
        ));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(exit, DUAL)),
            Err(Error::InvalidState)
        ));
        let finish = Event::Cleared(exit, Screens::Off);
        assert!(
            matches!(show.apply(scope(), finish), Ok(Plan::RestoreFocus(f)) if f.as_str() == "editor")
        );
        assert!(matches!(
            show.apply(scope(), finish),
            Err(Error::InvalidState)
        ));
        assert!(matches!(
            show.apply(scope(), key(Key::F5)),
            Err(Error::InvalidState)
        ));
    }

    #[test]
    fn live_exit_clears_notes_and_a_late_display_change_invalidates_the_exit_ticket() {
        let mut show = open(deck(), "editor").unwrap();
        let enter = blank(&mut show, key(Key::F5));
        let ready = Event::Cleared(enter, DUAL);
        assert!(paint(&mut show, ready, PROJECTOR, 0, "First").is_some());
        let exit = blank(&mut show, Event::Command(KeyboardCommand::Exit));
        assert!(show.presenter.is_none());
        let latest = blank(&mut show, Event::DisplaysChanged);
        assert!(matches!(
            show.apply(scope(), Event::Cleared(exit, Screens::Off)),
            Err(Error::StaleBarrier)
        ));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(latest, Screens::Off)),
            Ok(Plan::RestoreFocus(f)) if f.as_str() == "editor"
        ));
    }

    #[test]
    fn binding_limit_keeps_output_blank_but_allows_escape() {
        let mut show = open(deck(), "editor").unwrap();
        show.bindings_left = 1;
        let enter = blank(&mut show, key(Key::F5));
        let ready = Event::Cleared(enter, DUAL);
        assert!(paint(&mut show, ready, PROJECTOR, 0, "First").is_some());
        let swap = blank(&mut show, Event::DisplaysChanged);
        assert!(matches!(
            show.apply(scope(), Event::Cleared(swap, DUAL)),
            Err(Error::Limit)
        ));
        assert!(matches!(
            show.apply(scope(), key(Key::End)),
            Err(Error::InvalidState)
        ));
        let exit = blank(&mut show, key(Key::Escape));
        assert!(matches!(
            show.apply(scope(), Event::Cleared(exit, Screens::Off)),
            Ok(Plan::RestoreFocus(_))
        ));
    }

    #[test]
    fn scope_and_barriers_are_pinned_to_the_authenticated_run() {
        let mut show = open(deck(), "editor").unwrap();
        let ticket = blank(&mut show, key(Key::F5));
        let event = Event::Cleared(ticket, DUAL);
        let other = DeckScope {
            tenant_id: 9,
            ..scope().deck
        };
        assert!(matches!(
            Playback::new(
                scope(),
                other,
                deck(),
                &BTreeMap::new(),
                FocusTarget::new("editor")
            ),
            Err(Error::WrongScope)
        ));
        for foreign in [
            Scope {
                deck: other,
                ..scope()
            },
            Scope {
                deck: DeckScope {
                    source_version: VersionId::new(7).unwrap(),
                    ..scope().deck
                },
                ..scope()
            },
            Scope {
                actor: ActorId::new(8).unwrap(),
                ..scope()
            },
            Scope { run: 9, ..scope() },
        ] {
            assert!(matches!(show.apply(foreign, event), Err(Error::WrongScope)));
            let stale = Barrier {
                scope: foreign,
                ..ticket
            };
            assert!(matches!(
                show.apply(scope(), Event::Cleared(stale, DUAL)),
                Err(Error::StaleBarrier)
            ));
        }
        assert!(paint(&mut show, event, PROJECTOR, 0, "First").is_some());
    }

    #[test]
    fn reject_collisions_and_invalid_or_oversized_input_before_entry() {
        let collision = SlideshowDeck::new(vec![
            slide(256, false, "FAKE-"),
            slide(257, false, "NOTE-1034"),
        ]);
        assert!(matches!(
            open(collision, "editor"),
            Err(Error::Projection(ProjectionError::PrivateTextCollision))
        ));
        assert!(matches!(
            open(SlideshowDeck::default(), "editor"),
            Err(Error::Projection(ProjectionError::InvalidDeck))
        ));
        let oversized = SlideshowDeck::new(vec![slide(256, false, &"a".repeat(65_537))]);
        assert!(matches!(
            open(oversized, "editor"),
            Err(Error::Projection(ProjectionError::InputLimit))
        ));
        assert!(matches!(
            open(deck(), &"a".repeat(257)),
            Err(Error::InvalidFocus)
        ));
        assert!(matches!(open(deck(), "window\n"), Err(Error::InvalidFocus)));
        let timed = SlideTransition {
            advance_after_ms: Some(1000),
            ..SlideTransition::none()
        };
        let auto = SlideshowDeck::new(vec![slide(256, false, "First").with_transition(timed)]);
        assert!(matches!(
            open(auto, "editor"),
            Err(Error::UnsupportedEffects)
        ));
    }
}
