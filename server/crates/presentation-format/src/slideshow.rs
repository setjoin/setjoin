//! Pure slideshow session state machine and fail-closed dual-screen output
//! separation for [#1034](https://github.com/setjoin/setjoin/issues/1034).
//!
//! This module has no runtime, window-system, timer-thread or file-system
//! dependency. A caller drives it with keyboard commands, display topology
//! events and explicit clock ticks, then forwards the emitted typed frames to
//! its surfaces.
//!
//! # Privacy invariant
//!
//! [`AudienceFrame`] structurally contains only a destination display, a
//! monotonic frame sequence and [`AudienceContent`] (blank/shield or public
//! [`AudienceSlide`] lines). It has no field for speaker notes, presenter
//! timer, next-slide preview or private presenter metadata; those live only on
//! [`PresenterFrame`].
//!
//! Every display topology event ([`DisplayEvent::DisplayAttached`],
//! [`DisplayEvent::DisplayDetached`],
//! [`DisplayEvent::PrimaryDisplaySwapped`],
//! [`DisplayEvent::DisplayReconnected`]) emits a blank/shield
//! [`AudienceFrame`] to the previously bound audience destination *before* any
//! rebind, and blank frames to newly selected destinations before any slide
//! content. Ambiguous or incomplete topologies ([`OutputLayout::Shielded`])
//! emit blank audience frames only and no presenter frame until a later valid
//! topology event or explicit confirmation resolves them. A conflicting-primary attach/reconnect is
//! always retained in the topology, shields every retained display and keeps
//! the ambiguity sticky until the conflicting display is detached or an
//! explicit reassignment resolves it. Any [`DisplayEvent::PrimaryDisplaySwapped`]
//! shields every display and suppresses all presenter frames until an explicit
//! [`SlideshowController::confirm_presenter_display`] confirms the private
//! display; a former audience display never becomes a presenter surface
//! automatically. The same sticky confirmation shield applies when a different
//! display becomes primary mid-session after a primary detach/reconnect, or
//! when a previously bound non-primary audience display reconnects as primary,
//! even if every display was detached in between. The confirmed presenter and
//! seen-audience sets are session-scoped and reset on a clean exit; the
//! pre-present dual-screen topology on fullscreen entry is the initial
//! confirmed presenter. A display's confirmed presenter authorization is
//! revoked whenever that display detaches or falls back to sole-primary
//! audience-only output, so a later dual-screen topology requires explicit
//! fresh confirmation before any presenter frame is emitted.
//!
//! A single attached primary display falls back to audience-only rendering
//! ([`OutputLayout::SingleScreenAudienceOnly`]): the controller never emits a
//! [`PresenterFrame`] for that surface, and that display is never implicitly
//! promoted to the presenter display when a second display later attaches.
//! Attaching a second display to a session that began on zero or one display
//! (or after a primary change) stays shielded with presenter confirmation
//! required until an explicit [`SlideshowController::confirm_presenter_display`].

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::animation::{AnimationPlayer, AnimationStartMode, AnimationTimeline};
use crate::animation_timeline::live_hidden;
use crate::model::{ObjectId, PresentationSnapshot, SlideId};
use crate::spatial::{TransitionCapabilities, TransitionCapability};
use crate::transition::{SlideTransition, SoundAction, TransitionEffect};
use crate::transition_render::{evaluate_transition_frame, TransitionFrameDescriptor};

/// Whether the shared [`TransitionTimeline`] state machine is driving actual
/// slideshow playback or a single-slide preview. Both paths run the exact same
/// transition logic and trigger ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransitionPlaybackMode {
    ActualPlayback,
    Preview,
}

/// Explicit layer tag distinguishing slide transitions from object-level
/// animations (`p:timing`) so transition state can never be
/// cross-credited as object animation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransitionLayerKind {
    SlideTransition,
}

/// Why an active transition or its audio cue was cancelled/stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransitionCancelReason {
    Seek,
    ManualClick,
    SlideChanged,
    ExplicitCancel,
    JumpToSlide,
    ExitedSlideshow,
    ReplayReset,
}

/// Audio cue emitted when entering a slide transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionAudioCue {
    None,
    StopPrevious,
    Start {
        rel_id: String,
        name: Option<String>,
        loop_sound: bool,
    },
}

/// Currently active transition sound state (if any).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSoundState {
    pub slide_id: SlideId,
    pub rel_id: String,
    pub name: Option<String>,
    pub loop_sound: bool,
}

/// Deterministic ordered event emitted by [`TransitionTimeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionEvent {
    PreviousSoundStopped {
        from_slide: Option<SlideId>,
    },
    TransitionStarted {
        mode: TransitionPlaybackMode,
        layer: TransitionLayerKind,
        slide_id: SlideId,
        effect_label: &'static str,
        duration_ms: u32,
    },
    SoundCueTriggered {
        slide_id: SlideId,
        cue: TransitionAudioCue,
    },
    TransitionProgressed {
        slide_id: SlideId,
        elapsed_ms: u32,
        duration_ms: u32,
        progress_per_mille: u16,
    },
    TransitionCompleted {
        slide_id: SlideId,
        layer: TransitionLayerKind,
    },
    AutoAdvanceArmed {
        slide_id: SlideId,
        delay_ms: u32,
    },
    AutoAdvanceTriggered {
        from_slide: SlideId,
    },
    TransitionCancelled {
        slide_id: SlideId,
        reason: TransitionCancelReason,
    },
    SoundStopped {
        slide_id: Option<SlideId>,
        reason: TransitionCancelReason,
    },
}

/// Lifecycle phase of the slide-transition timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionPlaybackStatus {
    Idle,
    Active {
        slide_id: SlideId,
        elapsed_ms: u32,
        duration_ms: u32,
        progress_per_mille: u16,
    },
    Completed {
        slide_id: SlideId,
        auto_advance_armed_ms: Option<u32>,
        auto_advance_elapsed_ms: u32,
    },
}

/// Observable snapshot of the shared transition timeline state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionPlaybackState {
    pub mode: TransitionPlaybackMode,
    pub layer: TransitionLayerKind,
    pub status: TransitionPlaybackStatus,
    pub active_sound: Option<ActiveSoundState>,
    pub advance_on_click: bool,
    pub advance_after_ms: Option<u32>,
    pub events: Vec<TransitionEvent>,
}

impl TransitionPlaybackState {
    /// True when zero residual transition, sound, or auto-advance state
    /// remains.
    pub fn is_clean(&self) -> bool {
        matches!(self.status, TransitionPlaybackStatus::Idle)
            && self.active_sound.is_none()
            && self.advance_after_ms.is_none()
    }
}

/// Shared deterministic transition playback state machine used identically by
/// slide preview and actual slideshow playback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionTimeline {
    mode: TransitionPlaybackMode,
    status: TransitionPlaybackStatus,
    active_sound: Option<ActiveSoundState>,
    advance_on_click: bool,
    advance_after_ms: Option<u32>,
    // Only the automatic entry group delays the authored countdown.
    waiting_for_animations: bool,
    last_events: Vec<TransitionEvent>,
}

impl Default for TransitionTimeline {
    fn default() -> Self {
        Self::new()
    }
}

impl TransitionTimeline {
    pub fn new() -> Self {
        Self {
            mode: TransitionPlaybackMode::ActualPlayback,
            status: TransitionPlaybackStatus::Idle,
            active_sound: None,
            advance_on_click: true,
            advance_after_ms: None,
            waiting_for_animations: false,
            last_events: Vec::new(),
        }
    }

    /// Start a standalone preview using the exact same state machine as actual
    /// slideshow playback.
    pub fn start_preview(
        slide_id: SlideId,
        transition: Option<&SlideTransition>,
    ) -> (Self, Vec<TransitionEvent>) {
        let mut timeline = Self::new();
        let events = timeline.enter_slide(
            TransitionPlaybackMode::Preview,
            slide_id,
            transition,
            TransitionCancelReason::ReplayReset,
        );
        (timeline, events)
    }

    pub fn state(&self) -> TransitionPlaybackState {
        TransitionPlaybackState {
            mode: self.mode,
            layer: TransitionLayerKind::SlideTransition,
            status: self.status.clone(),
            active_sound: self.active_sound.clone(),
            advance_on_click: self.advance_on_click,
            advance_after_ms: self.advance_after_ms,
            events: self.last_events.clone(),
        }
    }

    /// Normalized playback progress in `[0.0, 1.0]` (`Idle` = `0.0`,
    /// `Completed` = `1.0`).
    pub fn progress_fraction(&self) -> f64 {
        match &self.status {
            TransitionPlaybackStatus::Idle => 0.0,
            TransitionPlaybackStatus::Active {
                progress_per_mille, ..
            } => f64::from(*progress_per_mille) / 1_000.0,
            TransitionPlaybackStatus::Completed { .. } => 1.0,
        }
    }

    /// Read-only compositing descriptor for `effect` at the timeline's current
    /// progress. Pure helper; never mutates playback or audio state.
    pub fn frame_descriptor(&self, effect: &TransitionEffect) -> TransitionFrameDescriptor {
        evaluate_transition_frame(effect, self.progress_fraction())
    }

    /// Enter `slide_id` with its optional transition.
    ///
    /// Trigger order is strictly deterministic:
    /// 1. cancel any active transition from the previous slide;
    /// 2. stop the previous sound unless a loop continues through a silent slide;
    /// 3. emit `TransitionStarted` with explicit `SlideTransition` layer tag;
    /// 4. emit `SoundCueTriggered` (if `StartSound` or `StopPreviousSound`);
    /// 5. if `duration_ms == 0`, immediately complete and arm auto-advance if
    ///    `advTm` is configured.
    pub fn enter_slide(
        &mut self,
        mode: TransitionPlaybackMode,
        slide_id: SlideId,
        transition: Option<&SlideTransition>,
        cancel_reason: TransitionCancelReason,
    ) -> Vec<TransitionEvent> {
        self.enter(mode, slide_id, transition, cancel_reason, false)
    }

    /// Actual playback and compatibility replay gate the countdown on the
    /// same entry group. A standalone transition preview has no builds.
    pub(crate) fn enter_playback(
        &mut self,
        slide: &SlideshowSlide,
        cancel_reason: TransitionCancelReason,
    ) -> Vec<TransitionEvent> {
        self.enter(
            TransitionPlaybackMode::ActualPlayback,
            slide.id,
            slide.transition.as_ref(),
            cancel_reason,
            slide.automatic_step_count() != 0,
        )
    }

    fn enter(
        &mut self,
        mode: TransitionPlaybackMode,
        slide_id: SlideId,
        transition: Option<&SlideTransition>,
        cancel_reason: TransitionCancelReason,
        automatic_build: bool,
    ) -> Vec<TransitionEvent> {
        let mut events = Vec::new();
        if let TransitionPlaybackStatus::Active {
            slide_id: previous_slide,
            ..
        } = self.status
        {
            events.push(TransitionEvent::TransitionCancelled {
                slide_id: previous_slide,
                reason: cancel_reason,
            });
        }
        let (effect_label, duration_ms, advance_on_click, advance_after_ms, sound) =
            match transition {
                Some(trans) => (
                    trans.effect.label(),
                    trans.effective_duration_ms(),
                    trans.advance_on_click,
                    trans.advance_after_ms,
                    &trans.sound,
                ),
                None => ("none", 0, true, None, &SoundAction::None),
            };
        let carry_loop = cancel_reason == TransitionCancelReason::SlideChanged
            && self.mode == mode
            && matches!(sound, SoundAction::None)
            && self.active_sound.as_ref().is_some_and(|s| s.loop_sound);
        if !carry_loop {
            if let Some(previous) = self.active_sound.take() {
                events.push(TransitionEvent::PreviousSoundStopped {
                    from_slide: Some(previous.slide_id),
                });
            }
        }
        self.mode = mode;
        self.advance_on_click = advance_on_click;
        self.advance_after_ms = advance_after_ms;
        self.waiting_for_animations = automatic_build && advance_after_ms.is_some();

        events.push(TransitionEvent::TransitionStarted {
            mode,
            layer: TransitionLayerKind::SlideTransition,
            slide_id,
            effect_label,
            duration_ms,
        });

        match sound {
            SoundAction::None => {}
            SoundAction::StopPreviousSound => {
                events.push(TransitionEvent::SoundCueTriggered {
                    slide_id,
                    cue: TransitionAudioCue::StopPrevious,
                });
            }
            SoundAction::StartSound {
                rel_id,
                name,
                loop_sound,
            } => {
                self.active_sound = Some(ActiveSoundState {
                    slide_id,
                    rel_id: rel_id.clone(),
                    name: name.clone(),
                    loop_sound: *loop_sound,
                });
                events.push(TransitionEvent::SoundCueTriggered {
                    slide_id,
                    cue: TransitionAudioCue::Start {
                        rel_id: rel_id.clone(),
                        name: name.clone(),
                        loop_sound: *loop_sound,
                    },
                });
            }
        }

        if duration_ms == 0 {
            events.push(TransitionEvent::TransitionCompleted {
                slide_id,
                layer: TransitionLayerKind::SlideTransition,
            });
            if let Some(delay_ms) = self.ready_delay() {
                events.push(TransitionEvent::AutoAdvanceArmed { slide_id, delay_ms });
                self.status = TransitionPlaybackStatus::Completed {
                    slide_id,
                    auto_advance_armed_ms: Some(delay_ms),
                    auto_advance_elapsed_ms: 0,
                };
            } else {
                self.status = TransitionPlaybackStatus::Completed {
                    slide_id,
                    auto_advance_armed_ms: None,
                    auto_advance_elapsed_ms: 0,
                };
            }
        } else {
            self.status = TransitionPlaybackStatus::Active {
                slide_id,
                elapsed_ms: 0,
                duration_ms,
                progress_per_mille: 0,
            };
        }

        self.last_events = events.clone();
        events
    }

    fn ready_delay(&self) -> Option<u32> {
        self.advance_after_ms
            .filter(|_| !self.waiting_for_animations)
    }

    fn release_countdown(&mut self, events: &mut Vec<TransitionEvent>) {
        if let TransitionPlaybackStatus::Completed {
            slide_id,
            auto_advance_armed_ms,
            ..
        } = &mut self.status
        {
            self.waiting_for_animations = false;
            *auto_advance_armed_ms = self.advance_after_ms;
            if let Some(delay_ms) = self.advance_after_ms {
                events.push(TransitionEvent::AutoAdvanceArmed {
                    slide_id: *slide_id,
                    delay_ms,
                });
            }
        }
    }

    /// Advance the transition/auto-advance timeline by `delta_ms`.
    ///
    /// Returns `(events, auto_advance_due)`. When `auto_advance_due` is `true`,
    /// the auto-advance delay has elapsed after transition completion.
    pub fn advance_ms(&mut self, delta_ms: u32) -> (Vec<TransitionEvent>, bool) {
        let (events, auto_advance_due, _) = self.advance_ms_with_leftover(delta_ms);
        (events, auto_advance_due)
    }

    pub(crate) fn advance_ms_with_leftover(
        &mut self,
        delta_ms: u32,
    ) -> (Vec<TransitionEvent>, bool, u32) {
        self.move_playhead(delta_ms, false)
    }

    /// Reposition an active effect without replaying audio or skipping slides.
    /// At the endpoint even a zero delay stays armed until the next tick.
    pub fn seek_ms(&mut self, elapsed_ms: u32) -> Vec<TransitionEvent> {
        if !matches!(self.status, TransitionPlaybackStatus::Active { .. }) {
            return Vec::new();
        }
        self.move_playhead(elapsed_ms, true).0
    }

    fn move_playhead(&mut self, delta_ms: u32, seeking: bool) -> (Vec<TransitionEvent>, bool, u32) {
        let mut events = Vec::new();
        let mut auto_advance_due = false;
        let mut leftover_ms = 0u32;
        let ready_delay = self.ready_delay();

        match &mut self.status {
            TransitionPlaybackStatus::Idle => {}
            TransitionPlaybackStatus::Active {
                slide_id,
                elapsed_ms,
                duration_ms,
                progress_per_mille,
            } => {
                let slide_id = *slide_id;
                let duration = *duration_ms;
                let next_elapsed = if seeking {
                    if let Some(sound) = self.active_sound.take() {
                        events.push(TransitionEvent::SoundStopped {
                            slide_id: Some(sound.slide_id),
                            reason: TransitionCancelReason::Seek,
                        });
                    }
                    delta_ms.min(duration)
                } else {
                    elapsed_ms.saturating_add(delta_ms)
                };
                if next_elapsed < duration {
                    *elapsed_ms = next_elapsed;
                    let ratio = u64::from(next_elapsed)
                        .saturating_mul(1_000)
                        .checked_div(u64::from(duration))
                        .unwrap_or(1_000) as u16;
                    *progress_per_mille = ratio;
                    events.push(TransitionEvent::TransitionProgressed {
                        slide_id,
                        elapsed_ms: next_elapsed,
                        duration_ms: duration,
                        progress_per_mille: ratio,
                    });
                } else {
                    let overflow = next_elapsed.saturating_sub(duration);
                    events.push(TransitionEvent::TransitionProgressed {
                        slide_id,
                        elapsed_ms: duration,
                        duration_ms: duration,
                        progress_per_mille: 1_000,
                    });
                    events.push(TransitionEvent::TransitionCompleted {
                        slide_id,
                        layer: TransitionLayerKind::SlideTransition,
                    });
                    if let Some(delay_ms) = ready_delay {
                        events.push(TransitionEvent::AutoAdvanceArmed { slide_id, delay_ms });
                        if !seeking && overflow >= delay_ms {
                            leftover_ms = overflow.saturating_sub(delay_ms);
                            events.push(TransitionEvent::AutoAdvanceTriggered {
                                from_slide: slide_id,
                            });
                            auto_advance_due = true;
                            self.status = TransitionPlaybackStatus::Completed {
                                slide_id,
                                auto_advance_armed_ms: None,
                                auto_advance_elapsed_ms: delay_ms,
                            };
                        } else {
                            self.status = TransitionPlaybackStatus::Completed {
                                slide_id,
                                auto_advance_armed_ms: Some(delay_ms),
                                auto_advance_elapsed_ms: overflow,
                            };
                        }
                    } else {
                        self.status = TransitionPlaybackStatus::Completed {
                            slide_id,
                            auto_advance_armed_ms: None,
                            auto_advance_elapsed_ms: 0,
                        };
                    }
                }
            }
            TransitionPlaybackStatus::Completed {
                slide_id,
                auto_advance_armed_ms,
                auto_advance_elapsed_ms,
            } => {
                if let Some(delay_ms) = *auto_advance_armed_ms {
                    let slide_id = *slide_id;
                    let next_elapsed = auto_advance_elapsed_ms.saturating_add(delta_ms);
                    if next_elapsed >= delay_ms {
                        leftover_ms = next_elapsed.saturating_sub(delay_ms);
                        *auto_advance_elapsed_ms = delay_ms;
                        *auto_advance_armed_ms = None;
                        events.push(TransitionEvent::AutoAdvanceTriggered {
                            from_slide: slide_id,
                        });
                        auto_advance_due = true;
                    } else {
                        *auto_advance_elapsed_ms = next_elapsed;
                    }
                }
            }
        }

        self.last_events = events.clone();
        (events, auto_advance_due, leftover_ms)
    }

    /// Handle a manual click against the current transition state.
    ///
    /// - While a transition is active: cancels the active transition and stops
    ///   its sound cleanly without advancing past the current slide. On
    ///   automatic-only slides (`advClick == false` with `advTm` set), keeps
    ///   the auto-advance timer armed so subsequent ticks still advance instead
    ///   of stranding the slideshow.
    /// - When completed or idle: returns `should_advance = true` iff
    ///   `advance_on_click` (`advClick`) is enabled.
    pub fn manual_click(&mut self) -> (Vec<TransitionEvent>, bool) {
        let mut events = Vec::new();
        match self.status {
            TransitionPlaybackStatus::Active { slide_id, .. } => {
                events.push(TransitionEvent::TransitionCancelled {
                    slide_id,
                    reason: TransitionCancelReason::ManualClick,
                });
                if let Some(sound) = self.active_sound.take_if(|s| s.slide_id == slide_id) {
                    events.push(TransitionEvent::SoundStopped {
                        slide_id: Some(sound.slide_id),
                        reason: TransitionCancelReason::ManualClick,
                    });
                }
                let armed_delay = if !self.advance_on_click {
                    self.ready_delay()
                } else {
                    None
                };
                if let Some(delay_ms) = armed_delay {
                    events.push(TransitionEvent::AutoAdvanceArmed { slide_id, delay_ms });
                }
                self.status = TransitionPlaybackStatus::Completed {
                    slide_id,
                    auto_advance_armed_ms: armed_delay,
                    auto_advance_elapsed_ms: 0,
                };
                self.last_events = events.clone();
                (events, false)
            }
            TransitionPlaybackStatus::Completed { .. } | TransitionPlaybackStatus::Idle => {
                self.last_events.clear();
                (events, self.advance_on_click)
            }
        }
    }

    /// Cancel any active transition and stop any active sound, leaving zero
    /// residual state.
    ///
    /// `advance_on_click` is preserved on explicit in-slide cancellation so
    /// cancelling a transition cannot bypass `advClick="0"`. It resets to
    /// `true` only on session exit or replay reset.
    pub fn cancel(&mut self, reason: TransitionCancelReason) -> Vec<TransitionEvent> {
        let mut events = Vec::new();
        if let TransitionPlaybackStatus::Active { slide_id, .. } = self.status {
            events.push(TransitionEvent::TransitionCancelled { slide_id, reason });
        }
        if let Some(sound) = self.active_sound.take() {
            events.push(TransitionEvent::SoundStopped {
                slide_id: Some(sound.slide_id),
                reason,
            });
        }
        self.status = TransitionPlaybackStatus::Idle;
        if matches!(
            reason,
            TransitionCancelReason::ExitedSlideshow | TransitionCancelReason::ReplayReset
        ) {
            self.advance_on_click = true;
        }
        self.advance_after_ms = None;
        self.waiting_for_animations = false;
        self.last_events = events.clone();
        events
    }
}

/// Speaker notes attached to a slide. The wrapper keeps private text on the
/// presenter side of the frame boundary: no [`AudienceFrame`] field accepts a
/// `SpeakerNotes`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpeakerNotes(String);

impl SpeakerNotes {
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for SpeakerNotes {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for SpeakerNotes {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Display for SpeakerNotes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// One slideshow slide: stable `SlideId`, hidden flag, public visible lines and
/// presenter-only speaker notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideshowSlide {
    pub animations: AnimationTimeline,
    pub id: SlideId,
    pub hidden: bool,
    /// Public lines rendered on the audience surface.
    pub lines: Vec<String>,
    /// Presenter-only speaker notes; never rendered into an [`AudienceFrame`].
    pub notes: SpeakerNotes,
    /// Per-slide transition configuration (separate from object animations).
    pub transition: Option<SlideTransition>,
}

impl SlideshowSlide {
    pub fn new(
        id: SlideId,
        hidden: bool,
        lines: Vec<String>,
        notes: impl Into<SpeakerNotes>,
    ) -> Self {
        Self {
            id,
            hidden,
            lines,
            notes: notes.into(),
            animations: AnimationTimeline::default(),
            transition: None,
        }
    }

    pub fn with_transition(mut self, transition: SlideTransition) -> Self {
        self.transition = Some(transition);
        self
    }

    // Relative steps after the first click belong to that interactive group.
    fn automatic_step_count(&self) -> usize {
        self.animations
            .steps()
            .iter()
            .take_while(|step| {
                matches!(
                    step.start,
                    AnimationStartMode::WithPrevious | AnimationStartMode::AfterPrevious
                )
            })
            .count()
    }
}

/// Immutable deck handed to [`SlideshowController`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlideshowDeck {
    slides: Vec<SlideshowSlide>,
    // Snapshot paragraph owners, in public line order. Manually supplied
    // public lines have no shape identity and remain static.
    line_objects: Vec<Vec<ObjectId>>,
}

impl SlideshowDeck {
    pub fn new(slides: Vec<SlideshowSlide>) -> Self {
        Self {
            slides,
            line_objects: Vec::new(),
        }
    }

    /// Preserve the owner of every public paragraph so the controller can
    /// reveal and hide all lines of an object together. Speaker notes
    /// default to empty because the admitted `.pptx` slice does not read notes parts.
    pub fn from_snapshot(snapshot: &PresentationSnapshot) -> Self {
        let (slides, line_objects) = snapshot
            .slides
            .iter()
            .map(|slide| {
                let mut lines = Vec::new();
                let mut owners = Vec::new();
                for shape in slide.shapes.iter().filter(|shape| !shape.hidden) {
                    for paragraph in &shape.paragraphs {
                        lines.push(paragraph.text.clone());
                        owners.push(shape.id);
                    }
                }
                let projected = SlideshowSlide {
                    animations: slide.animations.clone(),
                    id: slide.id,
                    hidden: slide.hidden,
                    lines,
                    notes: SpeakerNotes::default(),
                    transition: slide.transition.clone(),
                };
                (projected, owners)
            })
            .unzip();
        Self {
            slides,
            line_objects,
        }
    }

    pub fn slides(&self) -> &[SlideshowSlide] {
        &self.slides
    }

    fn visible_lines<'a>(
        &'a self,
        index: usize,
        hidden: &'a BTreeSet<ObjectId>,
    ) -> impl Iterator<Item = &'a String> + Clone {
        let owners = self.line_objects.get(index);
        self.slides[index]
            .lines
            .iter()
            .enumerate()
            .filter_map(move |(i, line)| {
                let owner = owners.and_then(|ids| ids.get(i));
                owner.is_none_or(|id| !hidden.contains(id)).then_some(line)
            })
    }

    pub fn len(&self) -> usize {
        self.slides.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slides.is_empty()
    }

    pub fn slide(&self, index: usize) -> Option<&SlideshowSlide> {
        self.slides.get(index)
    }

    pub fn set_speaker_notes(
        &mut self,
        index: usize,
        notes: impl Into<SpeakerNotes>,
    ) -> Result<(), SlideshowError> {
        let Some(slide) = self.slides.get_mut(index) else {
            return Err(SlideshowError::SlideIndexOutOfRange {
                index,
                slides: self.slides.len(),
            });
        };
        slide.notes = notes.into();
        Ok(())
    }

    pub fn set_slide_transition(
        &mut self,
        index: usize,
        transition: Option<SlideTransition>,
    ) -> Result<(), SlideshowError> {
        let Some(slide) = self.slides.get_mut(index) else {
            return Err(SlideshowError::SlideIndexOutOfRange {
                index,
                slides: self.slides.len(),
            });
        };
        slide.transition = transition;
        Ok(())
    }

    fn first_visible(&self) -> Option<usize> {
        self.slides.iter().position(|slide| !slide.hidden)
    }

    fn last_visible(&self) -> Option<usize> {
        self.slides.iter().rposition(|slide| !slide.hidden)
    }

    fn next_visible_after(&self, index: usize) -> Option<usize> {
        let start = index.saturating_add(1);
        self.slides
            .iter()
            .enumerate()
            .skip(start)
            .find_map(|(candidate, slide)| (!slide.hidden).then_some(candidate))
    }

    fn previous_visible_before(&self, index: usize) -> Option<usize> {
        let end = index.min(self.slides.len());
        self.slides
            .get(..end)?
            .iter()
            .rposition(|slide| !slide.hidden)
    }
}

/// Machine-stable slideshow refusal. A refused command never mutates the
/// session or emits frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlideshowError {
    UnsupportedCapability {
        index: usize,
        effect: &'static str,
        required: TransitionCapability,
    },
    NotPresenting,
    AlreadyPresenting,
    NoVisibleSlides,
    SlideIndexOutOfRange {
        index: usize,
        slides: usize,
    },
    SlideHidden {
        index: usize,
    },
    DisplayNotAttached {
        display: DisplayId,
    },
}

impl fmt::Display for SlideshowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPresenting => formatter.write_str("no fullscreen slideshow is active"),
            Self::UnsupportedCapability {
                index,
                effect,
                required,
            } => {
                let reason = match required {
                    TransitionCapability::Basic => "basic slide rendering is unavailable",
                    TransitionCapability::Perspective3d => {
                        "3D projection and depth compositing are required"
                    }
                    TransitionCapability::DynamicContent => {
                        "3D rendering and separate background and content layers are required"
                    }
                    TransitionCapability::Unsupported => "the transition markup is unsupported",
                };
                write!(
                    formatter,
                    "slide index {index} cannot play '{effect}' because {reason}"
                )
            }
            Self::AlreadyPresenting => {
                formatter.write_str("a fullscreen slideshow is already active")
            }
            Self::NoVisibleSlides => formatter.write_str("the deck has no visible slides"),
            Self::SlideIndexOutOfRange { index, slides } => {
                write!(
                    formatter,
                    "slide index {index} is out of range ({slides} slides)"
                )
            }
            Self::SlideHidden { index } => {
                write!(
                    formatter,
                    "slide index {index} is hidden and cannot be shown"
                )
            }
            Self::DisplayNotAttached { display } => {
                write!(formatter, "display {display} is not attached")
            }
        }
    }
}

impl std::error::Error for SlideshowError {}

/// Opaque caller focus handle captured on fullscreen entry and returned on
/// exit, escape or cancel.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FocusTarget(String);

impl FocusTarget {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Observable focus capture/restoration state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FocusRestoration {
    pub captured: Option<FocusTarget>,
    pub last_restored: Option<FocusTarget>,
}

/// Stable display identity from the platform topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DisplayId(pub u64);

impl DisplayId {
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for DisplayId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Destination of an [`AudienceFrame`]. Distinct from [`PresenterDisplay`] so
/// a presenter frame cannot be routed to an audience surface by type confusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AudienceDisplay(DisplayId);

impl AudienceDisplay {
    pub const fn new(display: DisplayId) -> Self {
        Self(display)
    }

    pub const fn id(self) -> DisplayId {
        self.0
    }
}

/// Destination of a [`PresenterFrame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PresenterDisplay(DisplayId);

impl PresenterDisplay {
    pub const fn new(display: DisplayId) -> Self {
        Self(display)
    }

    pub const fn id(self) -> DisplayId {
        self.0
    }
}

/// Platform display topology event. Every event is a fail-closed boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayEvent {
    DisplayAttached { display: DisplayId, primary: bool },
    DisplayDetached { display: DisplayId },
    PrimaryDisplaySwapped { new_primary: DisplayId },
    DisplayReconnected { display: DisplayId, primary: bool },
}

impl DisplayEvent {
    pub const fn shield_reason(self) -> ShieldReason {
        match self {
            Self::DisplayAttached { .. } => ShieldReason::DisplayAttached,
            Self::DisplayDetached { .. } => ShieldReason::DisplayDetached,
            Self::PrimaryDisplaySwapped { .. } => ShieldReason::PrimaryDisplaySwapped,
            Self::DisplayReconnected { .. } => ShieldReason::DisplayReconnected,
        }
    }
}

/// Why an audience surface is blank or shielded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShieldReason {
    DisplayAttached,
    DisplayDetached,
    PrimaryDisplaySwapped,
    DisplayReconnected,
    DisplayRebind,
    DisplayAmbiguity,
    NoDisplays,
    MissingPrimary,
    MultipleAudienceDisplays,
    EndOfShow,
    ExitedSlideshow,
}

/// Observed display topology. Contradictory events are refused and leave the
/// topology in an ambiguous shielded state until the next valid event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayTopology {
    displays: BTreeSet<DisplayId>,
    primary: Option<DisplayId>,
    ambiguous_event: bool,
    conflicting_primaries: BTreeSet<DisplayId>,
    presenter_confirmation_required: bool,
    session_active: bool,
    confirmed_presenter: Option<DisplayId>,
    seen_audience_displays: BTreeSet<DisplayId>,
}

impl DisplayTopology {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attached_displays(&self) -> Vec<DisplayId> {
        self.displays.iter().copied().collect()
    }

    pub fn primary_display(&self) -> Option<DisplayId> {
        self.primary
    }

    pub fn is_attached(&self, display: DisplayId) -> bool {
        self.displays.contains(&display)
    }

    pub fn is_ambiguous_event(&self) -> bool {
        self.ambiguous_event || !self.conflicting_primaries.is_empty()
    }

    pub fn is_presenter_confirmation_required(&self) -> bool {
        self.presenter_confirmation_required
    }

    fn apply(&mut self, event: DisplayEvent) -> bool {
        let valid = match event {
            DisplayEvent::DisplayAttached { display, primary }
            | DisplayEvent::DisplayReconnected { display, primary } => {
                if self.displays.contains(&display) {
                    // Re-attaching an already-attached display with a primary
                    // flag that contradicts its recorded role is a sticky
                    // primary conflict, not a transient duplicate event.
                    if primary != (self.primary == Some(display)) {
                        self.conflicting_primaries.insert(display);
                    }
                    false
                } else {
                    self.displays.insert(display);
                    if primary {
                        if self.primary.is_some() {
                            // Retain the conflicting display in the topology so
                            // it is always shielded and the ambiguity cannot be
                            // cleared by an unrelated valid event.
                            self.conflicting_primaries.insert(display);
                            false
                        } else {
                            self.primary = Some(display);
                            self.check_mid_session_primary(display);
                            true
                        }
                    } else {
                        if self.session_active {
                            self.seen_audience_displays.insert(display);
                        }
                        true
                    }
                }
            }
            DisplayEvent::DisplayDetached { display } => {
                if self.displays.remove(&display) {
                    if self.primary == Some(display) {
                        self.primary = None;
                    }
                    self.conflicting_primaries.remove(&display);
                    if self.confirmed_presenter == Some(display) {
                        self.confirmed_presenter = None;
                    }
                    true
                } else {
                    false
                }
            }
            DisplayEvent::PrimaryDisplaySwapped { new_primary } => {
                // A primary swap can move the presenter role onto a former
                // audience projector. Always require explicit confirmation of
                // the private display before any presenter frame is emitted.
                self.presenter_confirmation_required = true;
                if self.displays.contains(&new_primary) {
                    self.primary = Some(new_primary);
                    self.conflicting_primaries.clear();
                    true
                } else {
                    false
                }
            }
        };
        self.ambiguous_event = !valid;
        if valid && self.displays.len() == 1 {
            let sole = self.displays.iter().next().copied();
            if sole.is_some() && sole == self.primary && self.confirmed_presenter == sole {
                // The confirmed presenter fell back to sole-primary audience
                // output, so its presenter authorization is revoked.
                self.confirmed_presenter = None;
            }
        }
        if valid
            && self.session_active
            && self.displays.len() == 2
            && self.primary.is_some()
            && !self.presenter_confirmation_required
            && self.confirmed_presenter != self.primary
        {
            // Promoting a sole audience display to dual-screen presenter
            // requires explicit confirmation.
            self.presenter_confirmation_required = true;
        }
        valid
    }

    fn begin_session(&mut self) {
        self.session_active = true;
        self.seen_audience_displays.clear();
        self.confirmed_presenter = if !self.presenter_confirmation_required
            && !self.is_ambiguous_event()
            && self.displays.len() == 2
        {
            self.primary
        } else {
            None
        };
        let confirmed = self.confirmed_presenter;
        for display in &self.displays {
            if Some(*display) != confirmed {
                self.seen_audience_displays.insert(*display);
            }
        }
    }

    fn end_session(&mut self) {
        self.session_active = false;
        self.confirmed_presenter = None;
        self.seen_audience_displays.clear();
    }

    fn check_mid_session_primary(&mut self, display: DisplayId) {
        if !self.session_active {
            return;
        }
        if self.seen_audience_displays.contains(&display) {
            // A display that was ever a non-primary audience surface must never
            // be promoted to the presenter surface without explicit consent.
            self.presenter_confirmation_required = true;
        } else if let Some(confirmed) = self.confirmed_presenter {
            if confirmed != display {
                // A different display replaced the confirmed presenter after a
                // detach/reconnect. Stay shielded until confirmation.
                self.presenter_confirmation_required = true;
            }
        } else if self
            .seen_audience_displays
            .iter()
            .any(|seen| self.displays.contains(seen))
        {
            self.presenter_confirmation_required = true;
        } else {
            // A sole primary display attached during an active session is the
            // single-screen audience fallback, never an implicit presenter
            // selection.
            self.seen_audience_displays.insert(display);
        }
    }

    fn confirm_presenter(&mut self, display: DisplayId) -> bool {
        if !self.displays.contains(&display) {
            return false;
        }
        self.primary = Some(display);
        self.ambiguous_event = false;
        self.conflicting_primaries.clear();
        self.presenter_confirmation_required = false;
        // Mirror `begin_session`: only an unambiguous two-display topology
        // arms a confirmed presenter. A sole display resumes audience-only
        // output without arming a presenter, and three or more displays stay
        // shielded without pre-authorizing promotion on a later detach.
        let confirmed = if self.displays.len() == 2 {
            self.seen_audience_displays.remove(&display);
            Some(display)
        } else {
            None
        };
        self.confirmed_presenter = confirmed;
        for other in &self.displays {
            if Some(*other) != confirmed {
                self.seen_audience_displays.insert(*other);
            }
        }
        true
    }

    fn layout(&self) -> OutputLayout {
        if self.is_ambiguous_event() {
            return OutputLayout::Shielded {
                reason: ShieldReason::DisplayAmbiguity,
            };
        }
        if self.presenter_confirmation_required {
            return OutputLayout::Shielded {
                reason: ShieldReason::PrimaryDisplaySwapped,
            };
        }
        match self.displays.len() {
            0 => OutputLayout::Shielded {
                reason: ShieldReason::NoDisplays,
            },
            1 => {
                let Some(display) = self.displays.iter().next().copied() else {
                    return OutputLayout::Shielded {
                        reason: ShieldReason::NoDisplays,
                    };
                };
                if self.primary == Some(display) {
                    OutputLayout::SingleScreenAudienceOnly {
                        audience: AudienceDisplay::new(display),
                    }
                } else {
                    OutputLayout::Shielded {
                        reason: ShieldReason::MissingPrimary,
                    }
                }
            }
            _ => {
                let Some(primary) = self.primary else {
                    return OutputLayout::Shielded {
                        reason: ShieldReason::MissingPrimary,
                    };
                };
                if !self.displays.contains(&primary) {
                    return OutputLayout::Shielded {
                        reason: ShieldReason::MissingPrimary,
                    };
                }
                let mut others = self.displays.iter().copied().filter(|id| *id != primary);
                let Some(audience) = others.next() else {
                    return OutputLayout::Shielded {
                        reason: ShieldReason::MissingPrimary,
                    };
                };
                if others.next().is_some() {
                    OutputLayout::Shielded {
                        reason: ShieldReason::MultipleAudienceDisplays,
                    }
                } else if self.confirmed_presenter != Some(primary) {
                    OutputLayout::Shielded {
                        reason: ShieldReason::PrimaryDisplaySwapped,
                    }
                } else {
                    OutputLayout::DualScreen {
                        presenter: PresenterDisplay::new(primary),
                        audience: AudienceDisplay::new(audience),
                    }
                }
            }
        }
    }
}

/// Output routing implied by the current topology and phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputLayout {
    Inactive,
    /// Primary display presents; the single non-primary display is audience.
    DualScreen {
        presenter: PresenterDisplay,
        audience: AudienceDisplay,
    },
    /// Single-display fallback: audience-only fullscreen on the sole primary
    /// display. No presenter frame is emitted for this surface.
    SingleScreenAudienceOnly {
        audience: AudienceDisplay,
    },
    /// Detection is incomplete, ambiguous, or shielded: audience surfaces get
    /// blank frames only and no presenter frame is emitted.
    Shielded {
        reason: ShieldReason,
    },
}

/// Public slide payload shared by audience and presenter frames. It contains
/// only identity and public visible lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudienceSlide {
    pub index: usize,
    pub slide_id: SlideId,
    pub lines: Vec<String>,
}

/// Presenter-only next-slide preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlidePreview {
    pub index: usize,
    pub slide_id: SlideId,
    pub lines: Vec<String>,
}

/// Audience-visible output: either a blank/shield frame or a public slide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudienceContent {
    Blank(ShieldReason),
    Slide(AudienceSlide),
}

/// Typed audience output frame.
///
/// The field list is the structural privacy guarantee: destination display,
/// sequence number and public content only. It cannot carry [`SpeakerNotes`],
/// a [`PresenterTimer`], a [`SlidePreview`] or [`PresenterMetadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudienceFrame {
    destination: AudienceDisplay,
    sequence: u64,
    content: AudienceContent,
}

impl AudienceFrame {
    pub const fn destination(&self) -> AudienceDisplay {
        self.destination
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn content(&self) -> &AudienceContent {
        &self.content
    }

    pub fn is_blank(&self) -> bool {
        matches!(self.content(), AudienceContent::Blank(_))
    }

    pub fn slide(&self) -> Option<&AudienceSlide> {
        match self.content() {
            AudienceContent::Slide(slide) => Some(slide),
            AudienceContent::Blank(_) => None,
        }
    }
}

/// Presenter-only metadata that has no audience counterpart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenterMetadata {
    pub session_serial: u64,
    pub fullscreen: bool,
    pub audience_display: Option<AudienceDisplay>,
}

/// Typed presenter output frame available only on a dual-screen presenter
/// surface. It carries the current public slide plus speaker notes, the
/// next-slide preview, the presenter timer and private presenter metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenterFrame {
    destination: PresenterDisplay,
    sequence: u64,
    current_slide: AudienceSlide,
    speaker_notes: SpeakerNotes,
    next_slide_preview: Option<SlidePreview>,
    timer: PresenterTimer,
    metadata: PresenterMetadata,
}

impl PresenterFrame {
    pub const fn destination(&self) -> PresenterDisplay {
        self.destination
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn current_slide(&self) -> &AudienceSlide {
        &self.current_slide
    }

    pub fn speaker_notes(&self) -> &SpeakerNotes {
        &self.speaker_notes
    }

    pub fn next_slide_preview(&self) -> Option<&SlidePreview> {
        self.next_slide_preview.as_ref()
    }

    pub const fn timer(&self) -> PresenterTimer {
        self.timer
    }

    pub fn metadata(&self) -> &PresenterMetadata {
        &self.metadata
    }
}

/// Presenter timer state. Elapsed time advances only through explicit
/// [`SlideshowController::tick`] calls while the timer is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PresenterTimer {
    elapsed: Duration,
    running: bool,
}

impl PresenterTimer {
    pub const fn new() -> Self {
        Self {
            elapsed: Duration::ZERO,
            running: false,
        }
    }

    const fn started() -> Self {
        Self {
            elapsed: Duration::ZERO,
            running: true,
        }
    }

    pub const fn elapsed(self) -> Duration {
        self.elapsed
    }

    pub const fn is_running(self) -> bool {
        self.running
    }

    pub const fn is_paused(self) -> bool {
        !self.running
    }

    fn tick(&mut self, delta: Duration) -> bool {
        if !self.running || delta.is_zero() {
            return false;
        }
        let next = self.elapsed.saturating_add(delta);
        if next == self.elapsed {
            return false;
        }
        self.elapsed = next;
        true
    }

    fn pause(&mut self) -> bool {
        if self.running {
            self.running = false;
            true
        } else {
            false
        }
    }

    fn resume(&mut self) -> bool {
        if self.running {
            false
        } else {
            self.running = true;
            true
        }
    }

    fn reset(&mut self) -> bool {
        if self.elapsed.is_zero() {
            false
        } else {
            self.elapsed = Duration::ZERO;
            true
        }
    }

    fn stop(&mut self) {
        self.running = false;
    }
}

/// Fullscreen lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlideshowPhase {
    Idle,
    Fullscreen,
    /// Black audience screen. Advance once more to restore focus and exit.
    EndOfShow,
}

/// Why fullscreen ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    ExitRequested,
    Escape,
    Cancelled,
}

/// State-machine-level keyboard command. `JumpToSlide` is zero-based and
/// bounds-checked against the deck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyboardCommand {
    EnterFullscreen,
    Exit,
    Escape,
    /// Finish the incoming transition, play one build, or advance.
    NextSlide,
    /// Undo one main click group before leaving the slide.
    PreviousSlide,
    FirstSlide,
    LastSlide,
    JumpToSlide(usize),
    ToggleTimerPause,
    ResetTimer,
}

/// Raw presentation key mapped to a [`KeyboardCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentationKey {
    F5,
    Escape,
    ArrowRight,
    ArrowLeft,
    Space,
    PageDown,
    PageUp,
    Home,
    End,
    P,
    R,
}

impl PresentationKey {
    pub const fn command(self) -> KeyboardCommand {
        match self {
            Self::F5 => KeyboardCommand::EnterFullscreen,
            Self::Escape => KeyboardCommand::Escape,
            Self::ArrowRight | Self::Space | Self::PageDown => KeyboardCommand::NextSlide,
            Self::ArrowLeft | Self::PageUp | Self::P => KeyboardCommand::PreviousSlide,
            Self::Home => KeyboardCommand::FirstSlide,
            Self::End => KeyboardCommand::LastSlide,
            Self::R => KeyboardCommand::ResetTimer,
        }
    }
}

// Only the controller can issue this mask. Bind it to the immutable authored
// timeline so a trace from a different show cannot suppress static lines.
// Both are bounded by MAX_ANIMATION_STEPS and shared between unchanged frames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct BuildState {
    timeline: AnimationTimeline,
    hidden: BTreeSet<ObjectId>,
}

/// Frames and observable state produced by one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideshowTransition {
    pub audience_frames: Vec<AudienceFrame>,
    pub presenter_frames: Vec<PresenterFrame>,
    pub layout: OutputLayout,
    pub phase: SlideshowPhase,
    pub current_slide: Option<usize>,
    pub focus_restored: Option<FocusTarget>,
    pub exit_reason: Option<ExitReason>,
    pub timer: PresenterTimer,
    /// Ordered slide-transition timeline events produced by this command.
    /// Explicitly tagged as [`TransitionLayerKind::SlideTransition`] (separate
    /// from object animations).
    pub transition_events: Vec<TransitionEvent>,
    /// Snapshot of the shared transition timeline state after this command.
    pub transition_state: TransitionPlaybackState,
    build: Arc<BuildState>,
}

impl SlideshowTransition {
    pub fn is_empty(&self) -> bool {
        self.audience_frames.is_empty() && self.presenter_frames.is_empty()
    }

    pub(crate) fn same_build(&self, other: &Self) -> bool {
        self.current_slide == other.current_slide && self.build == other.build
    }

    pub(crate) fn projected_lines<'a>(
        &'a self,
        deck: &'a SlideshowDeck,
    ) -> Option<impl Iterator<Item = &'a String> + Clone> {
        let index = self.current_slide?;
        let slide = deck.slide(index)?;
        (self.build.timeline == slide.animations)
            .then(|| deck.visible_lines(index, &self.build.hidden))
    }
}

/// Deterministic slideshow session controller.
#[derive(Debug, Clone)]
pub struct SlideshowController {
    deck: SlideshowDeck,
    focus_target: FocusTarget,
    captured_focus: Option<FocusTarget>,
    last_restored_focus: Option<FocusTarget>,
    phase: SlideshowPhase,
    current: Option<usize>,
    timer: PresenterTimer,
    topology: DisplayTopology,
    bound_audience: Option<AudienceDisplay>,
    next_frame_sequence: u64,
    session_serial: u64,
    transition_timeline: TransitionTimeline,
    capabilities: TransitionCapabilities,
    outgoing_slide: Option<SlideId>,
    animations: AnimationPlayer,
    // At most one input per consumed group in the current visit. Replaying
    // these avoids keeping a copy of the entire player for every build.
    animation_inputs: Vec<(u64, AnimationStartMode)>,
    build: Arc<BuildState>,
    pause_on_entry: bool,
    animation_sub_ms_nanos: u32,
    pending_sub_ms_nanos: u32,
}

impl SlideshowController {
    pub fn new(deck: SlideshowDeck, focus_target: FocusTarget) -> Self {
        Self::with_transition_capabilities(deck, focus_target, TransitionCapabilities::default())
    }

    /// Capabilities are immutable for a session. Legacy callers get basic effects only.
    pub fn with_transition_capabilities(
        deck: SlideshowDeck,
        focus_target: FocusTarget,
        capabilities: TransitionCapabilities,
    ) -> Self {
        Self {
            animations: AnimationPlayer::idle(
                deck.slides
                    .iter()
                    .map(|s| (s.id, s.animations.clone()))
                    .collect(),
            ),
            animation_inputs: Vec::new(),
            build: Arc::default(),
            pause_on_entry: false,
            animation_sub_ms_nanos: 0,
            deck,
            capabilities,
            focus_target,
            captured_focus: None,
            last_restored_focus: None,
            phase: SlideshowPhase::Idle,
            current: None,
            timer: PresenterTimer::new(),
            topology: DisplayTopology::new(),
            bound_audience: None,
            next_frame_sequence: 0,
            session_serial: 0,
            transition_timeline: TransitionTimeline::new(),
            outgoing_slide: None,
            pending_sub_ms_nanos: 0,
        }
    }

    pub fn from_snapshot(snapshot: &PresentationSnapshot, focus_target: FocusTarget) -> Self {
        Self::new(SlideshowDeck::from_snapshot(snapshot), focus_target)
    }

    pub fn set_focus_target(&mut self, focus_target: FocusTarget) {
        self.focus_target = focus_target;
    }

    pub fn deck(&self) -> &SlideshowDeck {
        &self.deck
    }

    pub fn phase(&self) -> SlideshowPhase {
        self.phase
    }

    pub fn is_presenting(&self) -> bool {
        self.phase != SlideshowPhase::Idle
    }

    pub fn current_index(&self) -> Option<usize> {
        self.current
    }

    pub fn current_slide_id(&self) -> Option<SlideId> {
        let current = self.current?;
        self.deck.slides.get(current).map(|slide| slide.id)
    }

    /// Source for the active transition. Always use this slide's clean
    /// audience surface, even when the previous transition was interrupted.
    pub fn outgoing_slide_id(&self) -> Option<SlideId> {
        self.outgoing_slide
    }

    pub fn current_notes(&self) -> Option<&SpeakerNotes> {
        let current = self.current?;
        self.deck.slides.get(current).map(|slide| &slide.notes)
    }

    /// Zero-based index of the next visible slide after the current one.
    /// Hidden slides are skipped; `None` at the last visible slide or while
    /// idle.
    pub fn next_preview_index(&self) -> Option<usize> {
        let current = self.current?;
        self.deck.next_visible_after(current)
    }

    pub fn timer(&self) -> PresenterTimer {
        self.timer
    }

    pub fn transition_state(&self) -> TransitionPlaybackState {
        self.transition_timeline.state()
    }

    /// Read-only transition compositing descriptor for the active slide at the
    /// current timeline progress. Returns `None` while not presenting or when
    /// the timeline is [`TransitionPlaybackStatus::Idle`] (e.g. after
    /// [`Self::cancel_transition`]).
    ///
    /// Pure helper: never mutates session state and cannot carry speaker notes.
    pub fn current_transition_frame(&self) -> Option<TransitionFrameDescriptor> {
        if !self.is_presenting()
            || matches!(
                self.transition_timeline.status,
                TransitionPlaybackStatus::Idle
            )
        {
            return None;
        }
        let current = self.current?;
        let slide = self.deck.slides.get(current)?;
        let effect = slide
            .transition
            .as_ref()
            .map_or(&TransitionEffect::None, |transition| &transition.effect);
        Some(self.transition_timeline.frame_descriptor(effect))
    }

    fn check_transition(&self, index: usize, slide: &SlideshowSlide) -> Result<(), SlideshowError> {
        if let Some(transition) = &slide.transition {
            let required = transition.effect.required_capability();
            if !self.capabilities.supports(required) {
                return Err(SlideshowError::UnsupportedCapability {
                    index,
                    effect: transition.effect.label(),
                    required,
                });
            }
        }
        Ok(())
    }

    /// Check all reachable slides before any display, timer, sound or focus change.
    pub fn preflight_transitions(&self) -> Result<(), SlideshowError> {
        for (index, slide) in self.deck.slides.iter().enumerate() {
            if !slide.hidden {
                self.check_transition(index, slide)?;
            }
        }
        Ok(())
    }

    /// Start a preview timeline for `index` using the exact same
    /// [`TransitionTimeline`] state machine as actual slideshow playback.
    /// Does not mutate the active slideshow session or emit audience frames.
    pub fn preview_transition(&self, index: usize) -> Result<TransitionTimeline, SlideshowError> {
        let Some(slide) = self.deck.slides.get(index) else {
            return Err(SlideshowError::SlideIndexOutOfRange {
                index,
                slides: self.deck.slides.len(),
            });
        };
        self.check_transition(index, slide)?;
        let (timeline, _) = TransitionTimeline::start_preview(slide.id, slide.transition.as_ref());
        Ok(timeline)
    }

    /// Seek only the active transition, leaving the wall-clock timer alone.
    pub fn seek_transition(
        &mut self,
        elapsed_ms: u32,
    ) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let events = self.transition_timeline.seek_ms(elapsed_ms);
        if !events.is_empty() {
            self.pending_sub_ms_nanos = 0;
            self.finish_transition();
        }
        Ok(self.animation_transition(events))
    }

    /// Cancel the active slide transition and stop its active sound cleanly,
    /// leaving zero residual transition/audio state while staying on the
    /// current slide.
    pub fn cancel_transition(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        Ok(self.cancel_current_transition(TransitionCancelReason::ExplicitCancel))
    }

    fn cancel_current_transition(&mut self, reason: TransitionCancelReason) -> SlideshowTransition {
        self.pending_sub_ms_nanos = 0;
        self.outgoing_slide = None;
        let events = self.transition_timeline.cancel(reason);
        self.finish_transition();
        self.animation_transition(events)
    }

    /// Read-only, notes-free animation output for the current visit.
    pub fn animations(&self) -> &AnimationPlayer {
        &self.animations
    }

    /// A successful trigger's immediate reveals are emitted by the next
    /// tick. Use `tick(Duration::ZERO)` to collect them without waiting.
    pub fn fire_trigger(&mut self, shape: ObjectId) -> bool {
        if !self.animations.fire_trigger(shape) {
            return false;
        }
        self.record_input(AnimationStartMode::OnShapeClick(shape));
        true
    }

    /// A transition can finish while paused. Its automatic group will enter
    /// on resume, with immediate reveals available on the next tick.
    pub fn pause_animations(&mut self) {
        self.pause_on_entry = self.is_presenting() && self.animations.current_index().is_none();
        self.animations.pause();
    }

    pub fn resume_animations(&mut self) {
        self.pause_on_entry = false;
        self.animations.resume();
        self.finish_transition();
    }

    fn animations_paused(&self) -> bool {
        self.pause_on_entry || self.animations.is_paused()
    }

    fn record_input(&mut self, input: AnimationStartMode) {
        self.animation_inputs
            .push((self.animations.elapsed_ms(), input));
    }

    // Restore the preceding build at the current playhead. Independent
    // shape triggers retain their original times and once-per-visit state.
    fn rewind_build(&mut self, index: usize) -> bool {
        let Some(last) = self
            .animation_inputs
            .iter()
            .rposition(|&(_, input)| input == AnimationStartMode::OnClick)
        else {
            return false;
        };
        self.animation_inputs.remove(last);
        let elapsed = self.animations.elapsed_ms();
        self.animations.enter(index);
        for &(at, input) in &self.animation_inputs {
            self.animations
                .tick(at.saturating_sub(self.animations.elapsed_ms()));
            match input {
                AnimationStartMode::OnClick => {
                    self.animations.advance_click();
                }
                AnimationStartMode::OnShapeClick(shape) => {
                    self.animations.fire_trigger(shape);
                }
                _ => {}
            }
        }
        self.animations
            .tick(elapsed.saturating_sub(self.animations.elapsed_ms()));
        self.refresh_build();
        true
    }

    /// Handle a manual click during playback.
    ///
    /// - If a transition is currently active, cancels it and stops its sound
    ///   cleanly without jumping past the current slide.
    /// - Otherwise consume one main animation group if available.
    /// - Finally advance to the next visible slide only when `advClick` is
    ///   enabled on the current slide transition.
    pub fn manual_click(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        if self.phase == SlideshowPhase::EndOfShow {
            return self.exit_fullscreen();
        }
        if matches!(
            self.transition_timeline.status,
            TransitionPlaybackStatus::Active { .. }
        ) {
            self.pending_sub_ms_nanos = 0;
        } else if self.animations_paused() {
            return Ok(self.empty_transition());
        } else if self.animations.advance_click() {
            self.record_input(AnimationStartMode::OnClick);
            return Ok(self.animation_transition(Vec::new()));
        }
        let (events, should_advance) = self.transition_timeline.manual_click();
        self.finish_transition();
        if should_advance {
            self.next_slide()
        } else {
            Ok(self.animation_transition(events))
        }
    }

    pub fn focus_restoration(&self) -> FocusRestoration {
        FocusRestoration {
            captured: self.captured_focus.clone(),
            last_restored: self.last_restored_focus.clone(),
        }
    }

    pub fn display_topology(&self) -> &DisplayTopology {
        &self.topology
    }

    pub fn output_layout(&self) -> OutputLayout {
        if self.is_presenting() {
            self.topology.layout()
        } else {
            OutputLayout::Inactive
        }
    }

    pub fn enter_fullscreen(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        if self.is_presenting() {
            return Err(SlideshowError::AlreadyPresenting);
        }
        let first = self
            .deck
            .first_visible()
            .ok_or(SlideshowError::NoVisibleSlides)?;
        self.preflight_transitions()?;
        self.phase = SlideshowPhase::Fullscreen;
        self.timer = PresenterTimer::started();
        self.captured_focus = Some(self.focus_target.clone());
        self.last_restored_focus = None;
        self.bound_audience = None;
        self.session_serial = self.session_serial.saturating_add(1);
        self.topology.begin_session();
        let transition_events =
            self.enter_slide_transition(first, TransitionCancelReason::ReplayReset);

        let layout = self.topology.layout();
        let mut audience_frames = Vec::new();
        let mut presenter_frames = Vec::new();
        match layout {
            OutputLayout::DualScreen {
                presenter,
                audience,
            } => {
                if let Some(slide) = self.audience_slide() {
                    self.bound_audience = Some(audience);
                    audience_frames.push(self.audience_slide_frame(audience, slide));
                    if let Some(frame) = self.presenter_frame(presenter) {
                        presenter_frames.push(frame);
                    }
                }
            }
            OutputLayout::SingleScreenAudienceOnly { audience } => {
                if let Some(slide) = self.audience_slide() {
                    self.bound_audience = Some(audience);
                    audience_frames.push(self.audience_slide_frame(audience, slide));
                }
            }
            OutputLayout::Shielded { reason } => {
                for display in self.topology.attached_displays() {
                    audience_frames.push(self.blank_frame(AudienceDisplay::new(display), reason));
                }
            }
            OutputLayout::Inactive => {}
        }
        Ok(self.make_transition_with_events(
            audience_frames,
            presenter_frames,
            None,
            None,
            transition_events,
        ))
    }

    pub fn exit_fullscreen(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.exit_with_reason(ExitReason::ExitRequested)
    }

    pub fn cancel(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.exit_with_reason(ExitReason::Cancelled)
    }

    /// Explicit slide navigation skips builds. Use [`Self::manual_click`]
    /// for a build-aware advance. At the end, show black until the next advance.
    pub fn next_slide(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        if self.phase == SlideshowPhase::EndOfShow {
            return self.exit_fullscreen();
        }
        let Some(current) = self.current else {
            return Err(SlideshowError::NotPresenting);
        };
        let Some(next) = self.deck.next_visible_after(current) else {
            return Ok(self.end_show(Vec::new()));
        };
        let transition_events =
            self.enter_slide_transition(next, TransitionCancelReason::SlideChanged);
        let (audience_frames, presenter_frames) = self.render_current();
        Ok(self.make_transition_with_events(
            audience_frames,
            presenter_frames,
            None,
            None,
            transition_events,
        ))
    }

    pub fn previous_slide(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        if self.phase == SlideshowPhase::EndOfShow {
            return self.last_slide();
        }
        let Some(current) = self.current else {
            return Err(SlideshowError::NotPresenting);
        };
        if self.animations_paused() {
            return Ok(self.empty_transition());
        }
        if self.rewind_build(current) {
            let (audience, presenter) = self.render_current();
            return Ok(self.make_transition(audience, presenter, None, None));
        }
        let Some(previous) = self.deck.previous_visible_before(current) else {
            return Ok(self.empty_transition());
        };
        let transition_events =
            self.enter_slide_transition(previous, TransitionCancelReason::SlideChanged);
        let (audience_frames, presenter_frames) = self.render_current();
        Ok(self.make_transition_with_events(
            audience_frames,
            presenter_frames,
            None,
            None,
            transition_events,
        ))
    }

    pub fn jump_to(&mut self, index: usize) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let Some(slide) = self.deck.slides.get(index) else {
            return Err(SlideshowError::SlideIndexOutOfRange {
                index,
                slides: self.deck.slides.len(),
            });
        };
        if slide.hidden {
            return Err(SlideshowError::SlideHidden { index });
        }
        if self.current == Some(index) {
            if matches!(
                self.transition_timeline.status,
                TransitionPlaybackStatus::Active { .. }
            ) {
                return Ok(self.cancel_current_transition(TransitionCancelReason::JumpToSlide));
            }
            return Ok(self.empty_transition());
        }
        let transition_events =
            self.enter_slide_transition(index, TransitionCancelReason::JumpToSlide);
        let (audience_frames, presenter_frames) = self.render_current();
        Ok(self.make_transition_with_events(
            audience_frames,
            presenter_frames,
            None,
            None,
            transition_events,
        ))
    }

    pub fn first_slide(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let first = self
            .deck
            .first_visible()
            .ok_or(SlideshowError::NoVisibleSlides)?;
        self.jump_to(first)
    }

    pub fn last_slide(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let last = self
            .deck
            .last_visible()
            .ok_or(SlideshowError::NoVisibleSlides)?;
        self.jump_to(last)
    }

    pub fn handle_key(
        &mut self,
        key: PresentationKey,
    ) -> Result<SlideshowTransition, SlideshowError> {
        self.handle_command(key.command())
    }

    pub fn handle_command(
        &mut self,
        command: KeyboardCommand,
    ) -> Result<SlideshowTransition, SlideshowError> {
        match command {
            KeyboardCommand::EnterFullscreen => self.enter_fullscreen(),
            KeyboardCommand::Exit => self.exit_fullscreen(),
            KeyboardCommand::Escape => self.exit_with_reason(ExitReason::Escape),
            KeyboardCommand::NextSlide => self.manual_click(),
            KeyboardCommand::PreviousSlide => self.previous_slide(),
            KeyboardCommand::FirstSlide => self.first_slide(),
            KeyboardCommand::LastSlide => self.last_slide(),
            KeyboardCommand::JumpToSlide(index) => self.jump_to(index),
            KeyboardCommand::ToggleTimerPause => self.toggle_timer(),
            KeyboardCommand::ResetTimer => self.reset_timer(),
        }
    }

    /// Advance the presenter timer and the active slide-transition timeline by
    /// `delta` while presenting.
    ///
    /// Emits an updated presenter frame on dual-screen output when the timer
    /// advances, and advances to the next visible slide if a configured
    /// `advTm` auto-advance delay completes. A single-screen fallback or
    /// shielded topology never emits a presenter frame.
    pub fn tick(&mut self, delta: Duration) -> SlideshowTransition {
        if self.phase != SlideshowPhase::Fullscreen {
            return self.empty_transition();
        }
        let timer_changed = self.timer.tick(delta);
        let mut remaining = delta.as_nanos();
        let mut transition_events = Vec::new();
        let mut advanced = false;
        // Each pass either stays on this visit or moves strictly forward,
        // including chains of zero-duration slides with zero delay.
        for _ in 0..self.deck.len() {
            let Some(leftover) = self.advance_visit(remaining, &mut transition_events) else {
                break;
            };
            let Some(next) = self.next_preview_index() else {
                return self.end_show(transition_events);
            };
            advanced = true;
            transition_events
                .extend(self.enter_slide_transition(next, TransitionCancelReason::SlideChanged));
            remaining = leftover;
            if remaining == 0
                && matches!(
                    self.transition_timeline.status,
                    TransitionPlaybackStatus::Active { .. }
                )
            {
                break;
            }
        }
        self.transition_timeline
            .last_events
            .clone_from(&transition_events);
        let changed = self.refresh_build();
        if advanced || changed {
            let (audience_frames, presenter_frames) = self.render_current();
            return self.make_transition_with_events(
                audience_frames,
                presenter_frames,
                None,
                None,
                transition_events,
            );
        }
        let mut presenter_frames = Vec::new();
        if timer_changed {
            if let OutputLayout::DualScreen { presenter, .. } = self.topology.layout() {
                if let Some(frame) = self.presenter_frame(presenter) {
                    presenter_frames.push(frame);
                }
            }
        }
        self.make_transition_with_events(
            Vec::new(),
            presenter_frames,
            None,
            None,
            transition_events,
        )
    }

    fn tick_animations(&mut self, nanos: u128) {
        if self.animations.current_index().is_some() && !self.animations.is_paused() {
            let total = nanos + u128::from(self.animation_sub_ms_nanos);
            self.animations
                .tick(u64::try_from(total / 1_000_000).unwrap_or(u64::MAX));
            self.animation_sub_ms_nanos = (total % 1_000_000) as u32;
        }
    }

    // Take at most the rest of one timeline phase, carrying fractional
    // milliseconds independently of the pausable object clock.
    fn advance_phase(
        &mut self,
        nanos: &mut u128,
        limit_ms: u32,
        events: &mut Vec<TransitionEvent>,
    ) -> bool {
        let total = *nanos + u128::from(self.pending_sub_ms_nanos);
        let used = total.min(u128::from(limit_ms) * 1_000_000);
        *nanos = total - used;
        self.pending_sub_ms_nanos = (used % 1_000_000) as u32;
        let (progress, due) = self
            .transition_timeline
            .advance_ms((used / 1_000_000) as u32);
        events.extend(progress);
        due
    }

    // Advance After starts once the transition and automatic entry group finish.
    fn advance_visit(
        &mut self,
        mut nanos: u128,
        events: &mut Vec<TransitionEvent>,
    ) -> Option<u128> {
        if let TransitionPlaybackStatus::Active {
            elapsed_ms,
            duration_ms,
            ..
        } = self.transition_timeline.status
        {
            let before = nanos;
            let due = self.advance_phase(&mut nanos, duration_ms - elapsed_ms, events);
            // An explicit shape trigger can already be playing on a slide
            // without an automatic entry group.
            self.tick_animations(before - nanos);
            self.finish_transition();
            if due {
                return Some(nanos);
            }
            if matches!(
                self.transition_timeline.status,
                TransitionPlaybackStatus::Active { .. }
            ) {
                return None;
            }
        }

        self.tick_animations(nanos);
        if self.transition_timeline.waiting_for_animations {
            if self.animations_paused() {
                return None;
            }
            let end = self.automatic_finish_ms()?;
            let excess_ms = self.animations.elapsed_ms().checked_sub(end)?;
            nanos = nanos
                .min(u128::from(excess_ms) * 1_000_000 + u128::from(self.animation_sub_ms_nanos));
            self.pending_sub_ms_nanos = 0;
            self.transition_timeline.release_countdown(events);
        }
        let TransitionPlaybackStatus::Completed {
            auto_advance_armed_ms: Some(delay),
            auto_advance_elapsed_ms: elapsed,
            ..
        } = self.transition_timeline.status
        else {
            return None;
        };
        self.advance_phase(&mut nanos, delay - elapsed, events)
            .then_some(nanos)
    }

    // Starts can interleave. Wait for every entry step, even across a delay.
    fn automatic_finish_ms(&self) -> Option<u64> {
        let slide = self.deck.slide(self.current?)?;
        let entry = &slide.animations.steps()[..slide.automatic_step_count()];
        let mut started = 0;
        let mut end = 0;
        for start in self.animations.starts() {
            let Some(step) = entry.get(start.step) else {
                continue;
            };
            started += 1;
            end = end.max(start.started_ms.saturating_add(step.span()));
        }
        (started == entry.len()).then_some(end)
    }

    pub fn pause_timer(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let changed = self.timer.pause();
        Ok(self.timer_transition(changed))
    }

    pub fn resume_timer(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let changed = self.timer.resume();
        Ok(self.timer_transition(changed))
    }

    pub fn toggle_timer(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let changed = if self.timer.is_running() {
            self.timer.pause()
        } else {
            self.timer.resume()
        };
        Ok(self.timer_transition(changed))
    }

    pub fn reset_timer(&mut self) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let changed = self.timer.reset();
        Ok(self.timer_transition(changed))
    }

    /// Apply a display topology event. The returned frame stream is ordered:
    ///
    /// 1. a blank frame to the previously bound audience display;
    /// 2. a blank frame to any newly selected audience display before its
    ///    slide frame;
    /// 3. slide frames only after those shields;
    /// 4. presenter frames only for an unambiguous dual-screen layout.
    pub fn handle_display_event(&mut self, event: DisplayEvent) -> SlideshowTransition {
        let presenting = self.is_presenting();
        let old_bound = self.bound_audience;
        let valid = self.topology.apply(event);
        let (audience_frames, presenter_frames) = if presenting {
            let reason = if valid {
                event.shield_reason()
            } else {
                ShieldReason::DisplayAmbiguity
            };
            self.render_topology_transition(old_bound, reason)
        } else {
            (Vec::new(), Vec::new())
        };
        self.make_transition(audience_frames, presenter_frames, None, None)
    }

    /// Explicitly confirm or reassign the private presenter display.
    ///
    /// A [`DisplayEvent::PrimaryDisplaySwapped`] leaves every display shielded
    /// and emits no presenter frame until this command confirms which attached
    /// display is private. The confirmed display becomes the presenter
    /// candidate and any primary conflict is resolved explicitly. Refused
    /// commands mutate nothing and emit no frames.
    pub fn confirm_presenter_display(
        &mut self,
        display: DisplayId,
    ) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        if !self.topology.confirm_presenter(display) {
            return Err(SlideshowError::DisplayNotAttached { display });
        }
        let old_bound = self.bound_audience;
        let (audience_frames, presenter_frames) =
            self.render_topology_transition(old_bound, ShieldReason::DisplayRebind);
        Ok(self.make_transition(audience_frames, presenter_frames, None, None))
    }

    fn render_topology_transition(
        &mut self,
        old_bound: Option<AudienceDisplay>,
        old_reason: ShieldReason,
    ) -> (Vec<AudienceFrame>, Vec<PresenterFrame>) {
        let mut audience_frames = Vec::new();
        let mut presenter_frames = Vec::new();
        let mut blanked: BTreeSet<DisplayId> = BTreeSet::new();
        if let Some(old) = old_bound {
            audience_frames.push(self.blank_frame(old, old_reason));
            blanked.insert(old.id());
        }
        self.bound_audience = None;
        match self.topology.layout() {
            OutputLayout::DualScreen {
                presenter,
                audience,
            } => {
                if !blanked.contains(&audience.id()) {
                    audience_frames.push(self.blank_frame(audience, ShieldReason::DisplayRebind));
                    blanked.insert(audience.id());
                }
                self.bound_audience = Some(audience);
                if let Some(slide) = self.audience_slide() {
                    audience_frames.push(self.audience_slide_frame(audience, slide));
                }
                if let Some(frame) = self.presenter_frame(presenter) {
                    presenter_frames.push(frame);
                }
            }
            OutputLayout::SingleScreenAudienceOnly { audience } => {
                if !blanked.contains(&audience.id()) {
                    audience_frames.push(self.blank_frame(audience, ShieldReason::DisplayRebind));
                    blanked.insert(audience.id());
                }
                self.bound_audience = Some(audience);
                if let Some(slide) = self.audience_slide() {
                    audience_frames.push(self.audience_slide_frame(audience, slide));
                }
            }
            OutputLayout::Shielded { reason } => {
                self.bound_audience = None;
                for display in self.topology.attached_displays() {
                    if !blanked.contains(&display) {
                        audience_frames
                            .push(self.blank_frame(AudienceDisplay::new(display), reason));
                        blanked.insert(display);
                    }
                }
            }
            OutputLayout::Inactive => {}
        }
        (audience_frames, presenter_frames)
    }

    fn blank_output(&mut self, reason: ShieldReason) -> Vec<AudienceFrame> {
        let targets: Vec<AudienceDisplay> = match self.bound_audience {
            Some(bound) => vec![bound],
            None => self
                .topology
                .attached_displays()
                .into_iter()
                .map(AudienceDisplay::new)
                .collect(),
        };
        targets
            .into_iter()
            .map(|target| self.blank_frame(target, reason))
            .collect()
    }

    fn stop_playback(&mut self) -> Vec<TransitionEvent> {
        self.current = None;
        self.outgoing_slide = None;
        self.animations.cancel();
        self.animation_inputs.clear();
        self.build = Arc::default();
        self.pause_on_entry = false;
        self.animation_sub_ms_nanos = 0;
        self.pending_sub_ms_nanos = 0;
        self.transition_timeline
            .cancel(TransitionCancelReason::ExitedSlideshow)
    }

    fn end_show(&mut self, mut events: Vec<TransitionEvent>) -> SlideshowTransition {
        events.extend(self.stop_playback());
        self.phase = SlideshowPhase::EndOfShow;
        let audience = self.blank_output(ShieldReason::EndOfShow);
        self.make_transition_with_events(audience, Vec::new(), None, None, events)
    }

    fn exit_with_reason(
        &mut self,
        reason: ExitReason,
    ) -> Result<SlideshowTransition, SlideshowError> {
        self.require_presenting()?;
        let audience_frames = self.blank_output(ShieldReason::ExitedSlideshow);
        self.bound_audience = None;
        let transition_events = self.stop_playback();
        self.phase = SlideshowPhase::Idle;
        self.timer.stop();
        self.topology.end_session();
        let restored = self.captured_focus.take();
        self.last_restored_focus = restored.clone();
        Ok(self.make_transition_with_events(
            audience_frames,
            Vec::new(),
            restored,
            Some(reason),
            transition_events,
        ))
    }

    fn require_presenting(&self) -> Result<(), SlideshowError> {
        if self.is_presenting() {
            Ok(())
        } else {
            Err(SlideshowError::NotPresenting)
        }
    }

    fn render_current(&mut self) -> (Vec<AudienceFrame>, Vec<PresenterFrame>) {
        let mut audience_frames = Vec::new();
        let mut presenter_frames = Vec::new();
        match self.topology.layout() {
            OutputLayout::DualScreen {
                presenter,
                audience,
            } => {
                if let Some(slide) = self.audience_slide() {
                    self.bound_audience = Some(audience);
                    audience_frames.push(self.audience_slide_frame(audience, slide));
                    if let Some(frame) = self.presenter_frame(presenter) {
                        presenter_frames.push(frame);
                    }
                }
            }
            OutputLayout::SingleScreenAudienceOnly { audience } => {
                if let Some(slide) = self.audience_slide() {
                    self.bound_audience = Some(audience);
                    audience_frames.push(self.audience_slide_frame(audience, slide));
                }
            }
            OutputLayout::Shielded { .. } | OutputLayout::Inactive => {}
        }
        (audience_frames, presenter_frames)
    }

    fn timer_transition(&mut self, changed: bool) -> SlideshowTransition {
        let mut presenter_frames = Vec::new();
        if changed {
            if let OutputLayout::DualScreen { presenter, .. } = self.topology.layout() {
                if let Some(frame) = self.presenter_frame(presenter) {
                    presenter_frames.push(frame);
                }
            }
        }
        self.make_transition(Vec::new(), presenter_frames, None, None)
    }

    pub(crate) fn empty_transition(&self) -> SlideshowTransition {
        self.make_transition(Vec::new(), Vec::new(), None, None)
    }

    fn finish_transition(&mut self) {
        if !matches!(
            self.transition_timeline.status,
            TransitionPlaybackStatus::Active { .. }
        ) {
            self.outgoing_slide = None;
            // enter() dispatches zero-delay starts synchronously. Defer the
            // whole visit until resume so paused entrances stay hidden.
            if self.pause_on_entry {
                return;
            }
            if let Some(index) = self
                .current
                .filter(|_| self.animations.current_index().is_none())
            {
                self.animations.enter(index);
            }
        }
    }

    fn refresh_build(&mut self) -> bool {
        let Some(slide) = self.current.and_then(|index| self.deck.slide(index)) else {
            return false;
        };
        let hidden = live_hidden(&slide.animations, &self.animations);
        if self.build.timeline == slide.animations && self.build.hidden == hidden {
            return false;
        }
        self.build = Arc::new(BuildState {
            timeline: slide.animations.clone(),
            hidden,
        });
        true
    }

    fn animation_transition(&mut self, events: Vec<TransitionEvent>) -> SlideshowTransition {
        let (audience, presenter) = if self.refresh_build() {
            self.render_current()
        } else {
            (Vec::new(), Vec::new())
        };
        self.make_transition_with_events(audience, presenter, None, None, events)
    }

    fn enter_slide_transition(
        &mut self,
        index: usize,
        cancel_reason: TransitionCancelReason,
    ) -> Vec<TransitionEvent> {
        let Some(slide) = self.deck.slides.get(index) else {
            return Vec::new();
        };
        let automatic = slide.automatic_step_count() > 0;
        self.phase = SlideshowPhase::Fullscreen;
        self.pending_sub_ms_nanos = 0;
        self.animation_sub_ms_nanos = 0;
        self.animation_inputs.clear();
        self.pause_on_entry = false;
        self.animations.cancel();
        if !automatic {
            self.animations.enter(index);
        }
        self.outgoing_slide = self.current_slide_id();
        self.current = Some(index);
        let events = self
            .transition_timeline
            .enter_playback(slide, cancel_reason);
        self.finish_transition();
        self.refresh_build();
        events
    }

    fn make_transition(
        &self,
        audience_frames: Vec<AudienceFrame>,
        presenter_frames: Vec<PresenterFrame>,
        focus_restored: Option<FocusTarget>,
        exit_reason: Option<ExitReason>,
    ) -> SlideshowTransition {
        self.make_transition_with_events(
            audience_frames,
            presenter_frames,
            focus_restored,
            exit_reason,
            Vec::new(),
        )
    }

    fn make_transition_with_events(
        &self,
        audience_frames: Vec<AudienceFrame>,
        presenter_frames: Vec<PresenterFrame>,
        focus_restored: Option<FocusTarget>,
        exit_reason: Option<ExitReason>,
        transition_events: Vec<TransitionEvent>,
    ) -> SlideshowTransition {
        SlideshowTransition {
            audience_frames,
            presenter_frames,
            layout: self.output_layout(),
            phase: self.phase,
            current_slide: self.current,
            focus_restored,
            exit_reason,
            timer: self.timer,
            transition_events,
            transition_state: self.transition_timeline.state(),
            build: Arc::clone(&self.build),
        }
    }

    fn allocate_sequence(&mut self) -> u64 {
        self.next_frame_sequence = self.next_frame_sequence.saturating_add(1);
        self.next_frame_sequence
    }

    fn blank_frame(&mut self, destination: AudienceDisplay, reason: ShieldReason) -> AudienceFrame {
        let sequence = self.allocate_sequence();
        AudienceFrame {
            destination,
            sequence,
            content: AudienceContent::Blank(reason),
        }
    }

    fn audience_slide_frame(
        &mut self,
        destination: AudienceDisplay,
        slide: AudienceSlide,
    ) -> AudienceFrame {
        let sequence = self.allocate_sequence();
        AudienceFrame {
            destination,
            sequence,
            content: AudienceContent::Slide(slide),
        }
    }

    fn audience_slide(&self) -> Option<AudienceSlide> {
        let current = self.current?;
        let slide = self.deck.slides.get(current)?;
        let lines = self
            .deck
            .visible_lines(current, &self.build.hidden)
            .cloned()
            .collect();
        Some(AudienceSlide {
            index: current,
            slide_id: slide.id,
            lines,
        })
    }

    fn presenter_frame(&mut self, destination: PresenterDisplay) -> Option<PresenterFrame> {
        let current = self.current?;
        let slide = self.deck.slides.get(current)?;
        let current_slide = self.audience_slide()?;
        let next_slide_preview = self.deck.next_visible_after(current).and_then(|index| {
            self.deck.slides.get(index).map(|next| SlidePreview {
                index,
                slide_id: next.id,
                lines: next.lines.clone(),
            })
        });
        let speaker_notes = slide.notes.clone();
        let timer = self.timer;
        let session_serial = self.session_serial;
        let fullscreen = self.phase == SlideshowPhase::Fullscreen;
        let audience_display = self.bound_audience;
        let sequence = self.allocate_sequence();
        Some(PresenterFrame {
            destination,
            sequence,
            current_slide,
            speaker_notes,
            next_slide_preview,
            timer,
            metadata: PresenterMetadata {
                session_serial,
                fullscreen,
                audience_display,
            },
        })
    }
}

#[cfg(test)]
mod playback_tests {
    use super::*;
    use crate::animation::{AnimationEffect, AnimationStep};

    fn entrance(target: u32, start: AnimationStartMode, duration_ms: u32) -> AnimationStep {
        AnimationStep {
            target: ObjectId(target),
            effect: AnimationEffect::Appear,
            start,
            duration_ms,
            delay_ms: 0,
            repeat_count: 1,
        }
    }

    fn show(steps: Vec<AnimationStep>, transition: SlideTransition) -> SlideshowController {
        let mut snapshot = crate::tests::standard_deck().snapshot();
        snapshot.slides[0].animations = AnimationTimeline::new(steps).unwrap();
        snapshot.slides[0].transition = Some(transition);
        let mut deck = SlideshowDeck::from_snapshot(&snapshot);
        deck.set_speaker_notes(0, "Private prompt").unwrap();
        let mut show = SlideshowController::new(deck, FocusTarget::new("editor"));
        for (display, primary) in [(DisplayId(1), true), (DisplayId(2), false)] {
            show.handle_display_event(DisplayEvent::DisplayAttached { display, primary });
        }
        show
    }

    fn lines(update: &SlideshowTransition) -> &[String] {
        let slide = update.audience_frames[0].slide().unwrap();
        assert_eq!(slide, update.presenter_frames[0].current_slide());
        assert!(!format!("{:?}", update.audience_frames).contains("Private prompt"));
        &slide.lines
    }

    #[test]
    fn keyboard_builds_reveal_and_restore_whole_shapes_before_navigation() {
        use AnimationStartMode::OnClick;
        use PresentationKey::*;
        let mut show = show(
            vec![entrance(3, OnClick, 1), entrance(4, OnClick, 1)],
            SlideTransition::none(),
        );
        let opening = show.enter_fullscreen().unwrap();
        assert_eq!(lines(&opening), ["Quarterly Plan"]);
        let first = show.handle_key(Space).unwrap();
        assert_eq!(lines(&first).len(), 3);
        assert_eq!(lines(&first)[2], "Retention stayed above 90%.");
        let second = show.handle_key(ArrowRight).unwrap();
        assert_eq!(lines(&second).len(), 5);
        assert_eq!(lines(&show.handle_key(P).unwrap()), lines(&first));
        assert!(show.timer().is_running());
        assert_eq!(lines(&show.handle_key(PageUp).unwrap()), lines(&opening));
        assert!(show.animations().starts().is_empty());
        assert_eq!(lines(&show.handle_key(PageDown).unwrap()), lines(&first));
        assert_eq!(lines(&show.handle_key(ArrowLeft).unwrap()), lines(&opening));
        show.handle_key(Space).unwrap();
        show.handle_key(Space).unwrap();
        assert_eq!(show.handle_key(Space).unwrap().current_slide, Some(2));
    }

    #[test]
    fn repeated_exits_hide_whole_objects_at_the_last_boundary_and_rewind_cleanly() {
        use AnimationStartMode::OnClick;
        for effect in [
            AnimationEffect::Disappear,
            AnimationEffect::FadeOut,
            AnimationEffect::FlyOut,
        ] {
            let exit = AnimationStep {
                effect,
                delay_ms: 5,
                repeat_count: 3,
                ..entrance(3, OnClick, 10)
            };
            let mut show = show(vec![exit, entrance(3, OnClick, 1)], SlideTransition::none());
            let opening = show.enter_fullscreen().unwrap();
            assert_eq!(lines(&opening).len(), 5);
            assert!(show.manual_click().unwrap().audience_frames.is_empty());
            for delta in [5, 10, 10, 9] {
                assert!(show
                    .tick(Duration::from_millis(delta))
                    .audience_frames
                    .is_empty());
            }
            show.pause_animations();
            let paused = show.tick(Duration::from_secs(1));
            assert!(paused.audience_frames.is_empty());
            assert_eq!(
                paused.presenter_frames[0].current_slide().lines,
                lines(&opening)
            );
            assert!(show.previous_slide().unwrap().is_empty());
            show.resume_animations();
            let hidden = show.tick(Duration::from_millis(1));
            assert_eq!(
                lines(&hidden),
                ["Quarterly Plan", "Mixed formatting", "Editable tail"]
            );
            assert!(show.tick(Duration::from_secs(1)).audience_frames.is_empty());
            assert_eq!(lines(&show.manual_click().unwrap()), lines(&opening));
            assert_eq!(lines(&show.previous_slide().unwrap()), lines(&hidden));
            assert_eq!(lines(&show.previous_slide().unwrap()), lines(&opening));
            show.manual_click().unwrap();
            assert_eq!(lines(&show.tick(Duration::from_millis(35))), lines(&hidden));
            show.next_slide().unwrap();
            assert_eq!(lines(&show.previous_slide().unwrap()), lines(&opening));
            show.manual_click().unwrap();
            show.tick(Duration::from_millis(34));
            show.cancel().unwrap();
            assert!(show.animations().starts().is_empty());
            assert_eq!(lines(&show.enter_fullscreen().unwrap()), lines(&opening));
            assert!(show.tick(Duration::from_secs(1)).audience_frames.is_empty());
        }
    }

    #[test]
    fn coarse_ticks_apply_late_exits_and_redraw_equal_size_visibility_changes() {
        use AnimationStartMode::{OnClick, WithPrevious};
        let mut show = show(
            vec![
                AnimationStep {
                    effect: AnimationEffect::FadeOut,
                    ..entrance(3, OnClick, 100)
                },
                AnimationStep {
                    delay_ms: 50,
                    ..entrance(3, WithPrevious, 1)
                },
                AnimationStep {
                    delay_ms: 50,
                    ..entrance(4, WithPrevious, 1)
                },
                AnimationStep {
                    effect: AnimationEffect::Spin,
                    ..entrance(3, WithPrevious, 1)
                },
            ],
            SlideTransition::none(),
        );
        let opening = show.enter_fullscreen().unwrap();
        assert_eq!(lines(&opening).len(), 3);
        assert_eq!(lines(&opening)[2], "Retention stayed above 90%.");
        show.manual_click().unwrap();
        let mut fine = show.clone();
        assert!(fine
            .tick(Duration::from_millis(99))
            .audience_frames
            .is_empty());
        let ended = show.tick(Duration::from_millis(100));
        assert_eq!(
            lines(&ended),
            ["Quarterly Plan", "Mixed formatting", "Editable tail"]
        );
        assert_eq!(lines(&fine.tick(Duration::from_millis(1))), lines(&ended));
        assert!(show.tick(Duration::ZERO).is_empty());
    }

    #[test]
    fn ties_between_exits_and_independent_entrances_follow_document_order() {
        use AnimationStartMode::{OnClick, OnShapeClick, WithPrevious};
        let trigger = ObjectId(2);
        let mut show = show(
            vec![
                AnimationStep {
                    effect: AnimationEffect::FadeOut,
                    ..entrance(3, OnClick, 10)
                },
                AnimationStep {
                    delay_ms: 10,
                    ..entrance(3, WithPrevious, 1)
                },
                AnimationStep {
                    delay_ms: 10,
                    ..entrance(4, OnShapeClick(trigger), 1)
                },
                AnimationStep {
                    effect: AnimationEffect::FadeOut,
                    ..entrance(4, OnClick, 10)
                },
            ],
            SlideTransition::none(),
        );
        let opening = show.enter_fullscreen().unwrap();
        show.manual_click().unwrap();
        show.manual_click().unwrap();
        assert!(show.fire_trigger(trigger));
        let held = show.tick(Duration::from_secs(1));
        // The later entrance keeps 3 visible, the later exit keeps 4 hidden.
        assert!(held.audience_frames.is_empty());
        assert_eq!(
            held.presenter_frames[0].current_slide().lines,
            lines(&opening)
        );
        assert_eq!(lines(&show.previous_slide().unwrap()).len(), 5);
        assert!(!show.fire_trigger(trigger));
        show.manual_click().unwrap();
        assert_eq!(
            lines(&show.tick(Duration::from_millis(10))),
            lines(&opening)
        );
    }

    #[test]
    fn automatic_entrance_waits_for_transition_and_advance_waits_for_entrance() {
        let mut show = show(
            vec![entrance(3, AnimationStartMode::WithPrevious, 500)],
            SlideTransition::new(TransitionEffect::Dissolve)
                .with_duration_ms(1000)
                .with_advance_after_ms(500),
        );
        let opening = show.enter_fullscreen().unwrap();
        assert_eq!(lines(&opening).len(), 3);
        show.tick(Duration::from_micros(999_500));
        assert!(show.animations().starts().is_empty());
        let reveal = show.tick(Duration::from_micros(500));
        assert_eq!(lines(&reveal).len(), 5);
        assert_eq!(show.animations().elapsed_ms(), 0);
        assert_eq!(show.animations().active_frames().len(), 1);
        assert!(matches!(
            reveal.transition_state.status,
            TransitionPlaybackStatus::Completed {
                auto_advance_armed_ms: None,
                ..
            }
        ));
        let mut coarse = show.clone();
        let armed = show.tick(Duration::from_millis(500));
        assert_eq!(
            armed.transition_events,
            [TransitionEvent::AutoAdvanceArmed {
                slide_id: SlideId(256),
                delay_ms: 500
            }]
        );
        assert_eq!(show.tick(Duration::from_millis(499)).current_slide, Some(0));
        assert_eq!(show.tick(Duration::from_millis(1)).current_slide, Some(2));
        assert_eq!(
            coarse.tick(Duration::from_micros(1_009_500)).current_slide,
            Some(2)
        );
        coarse.tick(Duration::from_micros(500));
        assert_eq!(coarse.animations().elapsed_ms(), 10);
    }

    #[test]
    fn timed_entrance_matches_sequential_and_jump_frames() {
        use crate::ltsc_2024_transitions::{verify_dual_screen, PlaybackError};

        const P: DisplayId = DisplayId(1);
        const A: DisplayId = DisplayId(2);
        let mut snapshot = crate::tests::standard_deck().snapshot();
        let target = &mut snapshot.slides[3];
        target.transition = Some(
            SlideTransition::new(TransitionEffect::Fade { thru_blk: false }).with_duration_ms(80),
        );
        target.animations = AnimationTimeline::new(vec![AnimationStep {
            delay_ms: 150,
            ..entrance(3, AnimationStartMode::WithPrevious, 40)
        }])
        .unwrap();
        let mut source = SlideshowDeck::from_snapshot(&snapshot);
        for (index, id) in [256, 257, 258, 259].into_iter().enumerate() {
            source
                .set_speaker_notes(index, format!("Private prompt {id}"))
                .unwrap();
        }
        let mut show = SlideshowController::new(source.clone(), FocusTarget::new("deck"));
        for display in [P, A] {
            show.handle_display_event(DisplayEvent::DisplayAttached {
                display,
                primary: display == P,
            });
        }

        let mut trace = vec![show.enter_fullscreen().unwrap()];
        assert_eq!(show.current_slide_id(), Some(SlideId(256)));
        trace.push(show.next_slide().unwrap());
        assert_eq!(show.current_slide_id(), Some(SlideId(258)));
        for jump in [false, true] {
            let entry = if jump {
                trace.push(show.jump_to(0).unwrap());
                assert_eq!(show.current_slide_id(), Some(SlideId(256)));
                assert!(show.animations().starts().is_empty());
                assert!(show.animations().active_frames().is_empty());
                show.jump_to(3).unwrap()
            } else {
                show.next_slide().unwrap()
            };
            assert_eq!(show.current_slide_id(), Some(SlideId(259)));
            assert_eq!(lines(&entry), ["Next Steps"]);
            assert!(show.animations().starts().is_empty());
            let entered_at = entry.timer.elapsed();
            trace.push(entry);

            // Measure from each navigation command, independently of the player clock.
            let mut elapsed_us = 0_u64;
            let ticks: &[u64] = if jump {
                &[229_999]
            } else {
                &[79_999, 1, 149_999]
            };
            for &delta in ticks {
                let update = show.tick(Duration::from_micros(delta));
                elapsed_us += delta;
                assert!(update.audience_frames.is_empty());
                let current = update.presenter_frames[0].current_slide();
                assert_eq!(current.lines, ["Next Steps"]);
                assert!(show.animations().starts().is_empty());
                if elapsed_us < 80_000 {
                    assert!(matches!(
                        update.transition_state.status,
                        TransitionPlaybackStatus::Active {
                            elapsed_ms: 79,
                            duration_ms: 80,
                            ..
                        }
                    ));
                    assert_eq!(show.animations().current_index(), None);
                } else {
                    assert!(matches!(
                        update.transition_state.status,
                        TransitionPlaybackStatus::Completed {
                            auto_advance_armed_ms: None,
                            ..
                        }
                    ));
                    assert_eq!(show.animations().current_index(), Some(3));
                    assert_eq!(
                        show.animations().elapsed_ms(),
                        (elapsed_us - 80_000) / 1_000
                    );
                }
                trace.push(update);
            }
            assert_eq!(elapsed_us, 229_999);
            if jump {
                let before = trace.last().unwrap();
                let clock = show.animations().elapsed_ms();
                let starts = show.animations().starts().to_vec();
                assert_eq!(
                    show.jump_to(1),
                    Err(SlideshowError::SlideHidden { index: 1 })
                );
                assert_eq!(show.current_index(), before.current_slide);
                assert_eq!(show.timer(), before.timer);
                assert_eq!(show.transition_state(), before.transition_state);
                assert_eq!(show.animations().elapsed_ms(), clock);
                assert_eq!(show.animations().starts(), starts);
            }

            let reveal = show.tick(Duration::from_micros(1));
            elapsed_us += 1;
            assert_eq!(elapsed_us, 230_000);
            let presenter = &reveal.presenter_frames[0];
            assert_eq!(
                presenter.timer().elapsed() - entered_at,
                Duration::from_micros(elapsed_us)
            );
            assert_eq!(reveal.audience_frames.len(), 1);
            assert_eq!(
                lines(&reveal),
                [
                    "Next Steps",
                    "Owners confirm dates.",
                    "Publish the final deck."
                ]
            );
            assert_eq!(presenter.speaker_notes().as_str(), "Private prompt 259");
            assert_eq!(show.animations().elapsed_ms(), 150);
            assert_eq!(show.animations().starts().len(), 1);
            let start = show.animations().starts()[0];
            assert_eq!(start.slide, SlideId(259));
            assert_eq!(start.step, 0);
            assert_eq!(start.target, ObjectId(3));
            assert_eq!((start.scheduled_ms, start.started_ms), (150, 150));
            assert_eq!(start.started_ms, elapsed_us / 1_000 - 80);
            assert!(start.within_tolerance(50));
            assert!(start.within_tolerance(250));
            assert!(!start.within_tolerance(49));
            assert!(!start.within_tolerance(251));
            assert_eq!(show.animations().active_frames().len(), 1);
            trace.push(reveal);
        }

        // Consecutive frame numbers also rule out output from the rejected jump.
        assert_eq!(verify_dual_screen(&source, P, A, &trace), Ok(()));
        let mut missing = trace.clone();
        missing.last_mut().unwrap().audience_frames.clear();
        assert_eq!(
            verify_dual_screen(&source, P, A, &missing),
            Err(PlaybackError::MissingFrame)
        );
        assert_eq!(verify_dual_screen(&source, P, A, &trace), Ok(()));

        let exit = show.exit_fullscreen().unwrap();
        assert_eq!(exit.audience_frames.len(), 1);
        assert_eq!(exit.audience_frames[0].destination().id(), A);
        assert!(exit.audience_frames[0].is_blank());
        assert!(exit.presenter_frames.is_empty());
        assert!(exit.transition_state.is_clean());
        assert_eq!(show.animations().current_index(), None);
        assert!(show.animations().active_frames().is_empty());
        assert_eq!(exit.focus_restored, Some(FocusTarget::new("deck")));
        assert_eq!(show.exit_fullscreen(), Err(SlideshowError::NotPresenting));
    }

    #[test]
    fn pause_during_transition_defers_zero_delay_entry_until_resume() {
        let mut show = show(
            vec![entrance(3, AnimationStartMode::WithPrevious, 20)],
            SlideTransition::new(TransitionEffect::Dissolve)
                .with_duration_ms(50)
                .with_advance_after_ms(30),
        );
        let opening = show.enter_fullscreen().unwrap();
        show.pause_animations();
        let paused = show.tick(Duration::from_secs(1));
        assert!(matches!(
            paused.transition_state.status,
            TransitionPlaybackStatus::Completed {
                auto_advance_armed_ms: None,
                ..
            }
        ));
        assert!(paused.audience_frames.is_empty());
        assert_eq!(
            paused.presenter_frames[0].current_slide(),
            opening.presenter_frames[0].current_slide()
        );
        assert!(show.animations().starts().is_empty());
        assert!(show.manual_click().unwrap().is_empty());
        assert_eq!(show.tick(Duration::from_secs(1)).current_slide, Some(0));
        assert!(show.animations().starts().is_empty());

        show.resume_animations();
        assert_eq!(show.animations().starts().len(), 1);
        assert_eq!(show.animations().starts()[0].started_ms, 0);
        assert_eq!(lines(&show.tick(Duration::ZERO)).len(), 5);
        assert_eq!(show.tick(Duration::from_millis(49)).current_slide, Some(0));
        assert_eq!(show.tick(Duration::from_millis(1)).current_slide, Some(2));
    }

    #[test]
    fn interactive_groups_and_rewind_leave_the_entry_deadline_unchanged() {
        use AnimationStartMode::*;
        let trigger = ObjectId(2);
        let mut entry = entrance(3, WithPrevious, 10);
        entry.delay_ms = 20;
        let mut show = show(
            vec![
                entry,
                entrance(4, OnShapeClick(trigger), 1000),
                entrance(4, AfterPrevious, 1000),
                entrance(2, OnClick, 1000),
            ],
            SlideTransition::none().with_advance_after_ms(30),
        );
        show.enter_fullscreen().unwrap();
        assert!(show.fire_trigger(trigger));
        let armed = show.tick(Duration::from_millis(30));
        assert_eq!(
            armed.transition_events,
            [TransitionEvent::AutoAdvanceArmed {
                slide_id: SlideId(256),
                delay_ms: 30
            }]
        );
        show.tick(Duration::from_millis(15));
        show.manual_click().unwrap();
        show.previous_slide().unwrap();
        assert!(!show.fire_trigger(trigger));
        assert_eq!(show.tick(Duration::from_millis(14)).current_slide, Some(0));
        assert_eq!(show.tick(Duration::from_millis(1)).current_slide, Some(2));
    }

    #[test]
    fn delayed_click_respects_shielding_and_rewind_preserves_independent_triggers() {
        let mut delayed = entrance(3, AnimationStartMode::OnClick, 10);
        delayed.delay_ms = 50;
        let trigger = ObjectId(2);
        let mut show = show(
            vec![
                delayed,
                entrance(4, AnimationStartMode::OnShapeClick(trigger), 10),
            ],
            SlideTransition::none(),
        );
        show.enter_fullscreen().unwrap();
        assert!(show.manual_click().unwrap().audience_frames.is_empty());
        assert!(show.fire_trigger(trigger));
        let triggered = show.tick(Duration::ZERO);
        assert_eq!(lines(&triggered).len(), 3);
        show.handle_display_event(DisplayEvent::PrimaryDisplaySwapped {
            new_primary: DisplayId(2),
        });
        assert!(show.tick(Duration::from_millis(50)).is_empty());
        assert!(show.previous_slide().unwrap().is_empty());
        assert!(!show.fire_trigger(trigger));
        let rebound = show.confirm_presenter_display(DisplayId(1)).unwrap();
        let restored = rebound.audience_frames.last().unwrap().slide().unwrap();
        assert_eq!(restored.lines, lines(&triggered));
        assert!(show.manual_click().unwrap().audience_frames.is_empty());
        assert_eq!(lines(&show.tick(Duration::from_millis(50))).len(), 5);
    }

    #[test]
    fn delayed_and_repeated_effects_hold_the_countdown_even_between_starts() {
        let mut first = entrance(3, AnimationStartMode::AfterPrevious, 1000);
        first.repeat_count = 2;
        let mut second = entrance(4, AnimationStartMode::AfterPrevious, 100);
        second.delay_ms = 200;
        let mut show = show(
            vec![first, second],
            SlideTransition::none().with_advance_after_ms(500),
        );
        show.enter_fullscreen().unwrap();
        assert_eq!(
            show.tick(Duration::from_millis(2100)).current_slide,
            Some(0)
        );
        show.pause_animations();
        show.tick(Duration::from_secs(10));
        show.resume_animations();
        assert_eq!(lines(&show.tick(Duration::from_millis(100))).len(), 5);
        assert_eq!(show.tick(Duration::from_millis(599)).current_slide, Some(0));
        assert_eq!(show.tick(Duration::from_millis(1)).current_slide, Some(2));
    }

    #[test]
    fn loop_survives_silence_until_explicit_stop() {
        let mut show = show(
            Vec::new(),
            SlideTransition::none().with_sound(SoundAction::StartSound {
                rel_id: "rId2".into(),
                name: None,
                loop_sound: true,
            }),
        );
        show.deck
            .set_slide_transition(
                3,
                Some(SlideTransition::none().with_sound(SoundAction::StopPreviousSound)),
            )
            .unwrap();
        show.enter_fullscreen().unwrap();
        let silent = show.next_slide().unwrap();
        assert_eq!(
            silent.transition_state.active_sound.unwrap().slide_id,
            SlideId(256)
        );
        assert!(!silent
            .transition_events
            .iter()
            .any(|e| matches!(e, TransitionEvent::PreviousSoundStopped { .. })));
        let stop = show.next_slide().unwrap();
        assert_eq!(stop.transition_state.active_sound, None);
        assert_eq!(
            stop.transition_events[0],
            TransitionEvent::PreviousSoundStopped {
                from_slide: Some(SlideId(256))
            }
        );
    }

    #[test]
    fn manual_and_timed_end_blank_then_exit_with_focus_once() {
        for timed in [false, true] {
            let mut show = show(Vec::new(), SlideTransition::none());
            if timed {
                show.deck
                    .set_slide_transition(3, Some(SlideTransition::none().with_advance_after_ms(1)))
                    .unwrap();
            }
            show.enter_fullscreen().unwrap();
            show.last_slide().unwrap();
            let end = if timed {
                show.tick(Duration::from_millis(1))
            } else {
                show.handle_key(PresentationKey::Space).unwrap()
            };
            assert_eq!(end.phase, SlideshowPhase::EndOfShow);
            assert_eq!(
                end.audience_frames[0].content(),
                &AudienceContent::Blank(ShieldReason::EndOfShow)
            );
            assert!(end.presenter_frames.is_empty());
            assert!(end.transition_state.is_clean());
            assert_eq!(end.focus_restored, None);
            let exit = show.manual_click().unwrap();
            assert_eq!(exit.phase, SlideshowPhase::Idle);
            assert_eq!(exit.focus_restored, Some(FocusTarget::new("editor")));
            assert_eq!(show.manual_click(), Err(SlideshowError::NotPresenting));
        }
    }
}
