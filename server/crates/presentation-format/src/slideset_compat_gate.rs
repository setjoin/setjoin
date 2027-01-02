//! SlideSet compatibility against an independent PowerPoint LTSC 2024 capture (#1535).
//!
//! The collector supplies complete decoded inventories (including hidden slides),
//! the original fixture digest, and independently confirmed display identities.
//! A pass covers these observations only. It grants no access and establishes
//! neither native rendering parity nor qualification of the wider Office corpus.

use std::collections::BTreeMap;

use crate::anim_timing_guard::{validate_slide_timing, PlaybackMode};
use crate::deck_playback_facade::{MAX_DECK_DURATION_MS, MAX_DECK_EFFECTS};
use crate::ltsc_2024_transitions::{verify_dual_screen, POWERPOINT_BUILD};
use crate::master_layout_bind::{resolve_bindings, BindError, Part};
use crate::master_theme::{Geometry, LayoutId, MasterId};
use crate::presenter_notes_isolator::{project_audience, ProjectionRole};
use crate::slide_diff::MAX_SLIDES;
use crate::{
    DisplayId, SlideId, SlideshowDeck, SlideshowTransition, TransitionCancelReason,
    TransitionTimeline,
};

/// One hundredth of a point, inclusive on each of x, y, width and height.
pub const GEOMETRY_TOLERANCE_EMU: u64 = 127;
/// Same 24-hour window as the default offline qualification run.
pub const MAX_CAPTURE_AGE_SECS: i64 = 86_400;

/// Both captures must describe the same input. Part order and package paths
/// may differ. Slide order comes from the deck, shape order from each part.
/// Supply speaker notes explicitly, including an empty body for absent notes.
#[derive(Clone, Copy)]
pub struct Capture<'a> {
    pub fixture_sha256: [u8; 32],
    pub captured_at_utc_secs: i64,
    pub deck: &'a SlideshowDeck,
    pub parts: &'a [(&'a str, Part<'a>)],
}

/// One deterministic candidate run from fullscreen entry through the last
/// visible slide, using only next-slide commands with no intervening ticks.
#[derive(Clone, Copy)]
pub struct PlaybackTrace<'a> {
    pub presenter: DisplayId,
    pub audience: DisplayId,
    pub steps: &'a [SlideshowTransition],
}

/// No captured text, notes, part paths or display identifiers in diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompatError {
    Build,
    Fixture,
    CaptureTime,
    Limit,
    Slide,
    MasterLayout,
    Shape,
    Geometry,
    Transition,
    Animation,
    SpeakerNotes,
    PresenterIsolation,
}

/// Compare one fixture atomically. Times are Unix seconds in UTC. The build
/// must name a numeric revision of the crate's pinned LTSC build family.
pub fn validate(
    ltsc_build_id: &str,
    reference: Capture<'_>,
    candidate: Capture<'_>,
    trace: PlaybackTrace<'_>,
    now_utc_secs: i64,
) -> Result<(), CompatError> {
    let revision = ltsc_build_id
        .strip_prefix(POWERPOINT_BUILD)
        .and_then(|suffix| suffix.strip_prefix('.'))
        .ok_or(CompatError::Build)?;
    if revision.len() > 5
        || !revision.bytes().all(|b| b.is_ascii_digit())
        || !revision.parse::<u16>().is_ok_and(|n| n > 0)
    {
        return Err(CompatError::Build);
    }
    if reference.fixture_sha256 == [0; 32] || reference.fixture_sha256 != candidate.fixture_sha256 {
        return Err(CompatError::Fixture);
    }
    for capture in [reference, candidate] {
        let at = capture.captured_at_utc_secs;
        if at <= 0 || at > now_utc_secs || now_utc_secs - at > MAX_CAPTURE_AGE_SECS {
            return Err(CompatError::CaptureTime);
        }
    }

    if reference.deck.len() != candidate.deck.len() {
        return Err(CompatError::Slide);
    }
    let expected = inventory(reference)?;
    let actual = inventory(candidate)?;
    if expected.len() != actual.len() {
        return Err(CompatError::MasterLayout);
    }
    for (key, part) in expected {
        compare_part(part, *actual.get(&key).ok_or(CompatError::MasterLayout)?)?;
    }

    // Bound and check both text projections before comparing any bodies.
    project_audience(
        ProjectionRole::Audience,
        reference.deck,
        &BTreeMap::new(),
        crate::courseware::MAX_TEXT_BYTES,
    )
    .map_err(|_| CompatError::PresenterIsolation)?;
    verify_trace(candidate.deck, trace)?;
    for (a, b) in reference.deck.slides().iter().zip(candidate.deck.slides()) {
        if a.id != b.id || a.hidden != b.hidden || a.lines != b.lines {
            return Err(CompatError::Slide);
        }
        if a.transition != b.transition {
            return Err(CompatError::Transition);
        }
        if a.animations != b.animations {
            return Err(CompatError::Animation);
        }
        if a.notes != b.notes {
            return Err(CompatError::SpeakerNotes);
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Master(MasterId),
    Layout(LayoutId),
    Slide(SlideId),
}

fn inventory<'a>(capture: Capture<'a>) -> Result<BTreeMap<Key, Part<'a>>, CompatError> {
    if capture.deck.len() > MAX_SLIDES {
        return Err(CompatError::Limit);
    }
    // Enforces unique identities, typed parent links, unambiguous inheritance,
    // 512 shapes per part and 16,384 total, including ordinary slide shapes.
    resolve_bindings(capture.parts).map_err(|e| match e {
        BindError::PartLimit | BindError::PlaceholderLimit => CompatError::Limit,
        BindError::InvalidGeometry => CompatError::Geometry,
        BindError::DuplicateObject => CompatError::Shape,
        _ => CompatError::MasterLayout,
    })?;
    let mut parts = BTreeMap::new();
    let mut slides = BTreeMap::new();
    for &(_, part) in capture.parts {
        let key = match part {
            Part::Master(m) if m.id.get() != 0 && m.theme.get() != 0 => Key::Master(m.id),
            Part::Layout { layout, .. } if layout.id.get() != 0 => Key::Layout(layout.id),
            Part::Slide { slide, .. } => {
                slides.insert(slide.id, slide);
                if slide.elements.iter().any(|e| e.id.get() == 0) {
                    return Err(CompatError::Shape);
                }
                Key::Slide(slide.id)
            }
            _ => return Err(CompatError::MasterLayout),
        };
        parts.insert(key, part);
    }
    if slides.len() != capture.deck.len() {
        return Err(CompatError::Slide);
    }

    let mut effects = MAX_DECK_EFFECTS;
    let mut millis = MAX_DECK_DURATION_MS;
    for source in capture.deck.slides() {
        let slide = slides.remove(&source.id).ok_or(CompatError::Slide)?;
        if source.hidden != slide.hidden {
            return Err(CompatError::Slide);
        }
        if let Some(transition) = &source.transition {
            let timing =
                validate_slide_timing(transition, None, &[], PlaybackMode::AutomatedExport)
                    .map_err(|_| CompatError::Transition)?;
            millis = millis
                .checked_sub(timing.finite_duration_ms)
                .ok_or(CompatError::Limit)?;
        }
        let steps = source.animations.steps();
        effects = effects.checked_sub(steps.len()).ok_or(CompatError::Limit)?;
        source
            .animations
            .check_targets(|id| slide.elements.iter().any(|e| e.id == id))
            .map_err(|_| CompatError::Animation)?;
        // Charge repeated work serially, including triggered and concurrent steps.
        for step in steps {
            let span = u64::from(step.duration_ms) * u64::from(step.repeat_count);
            millis = millis
                .checked_sub(span)
                .and_then(|left| left.checked_sub(u64::from(step.delay_ms)))
                .ok_or(CompatError::Limit)?;
        }
    }
    Ok(parts)
}

// Compare every source of inherited geometry, including unused slots. An
// explicit override cannot silently replace an inherited value or vice versa.
fn compare_part(a: Part<'_>, b: Part<'_>) -> Result<(), CompatError> {
    use CompatError::{MasterLayout, Shape};
    match (a, b) {
        (Part::Master(a), Part::Master(b)) => {
            if a.theme != b.theme
                || a.background != b.background
                || a.default_text_styles != b.default_text_styles
                || a.placeholders.len() != b.placeholders.len()
            {
                return Err(MasterLayout);
            }
            for (x, y) in a.placeholders.iter().zip(&b.placeholders) {
                if x.id != y.id
                    || x.kind != y.kind
                    || x.hidden != y.hidden
                    || x.text_style != y.text_style
                {
                    return Err(MasterLayout);
                }
                geometry(Some(x.geometry), Some(y.geometry))?;
            }
        }
        (
            Part::Layout {
                layout: a,
                show_master_sp: left,
                ..
            },
            Part::Layout {
                layout: b,
                show_master_sp: right,
                ..
            },
        ) => {
            if a.master != b.master
                || left.unwrap_or(true) != right.unwrap_or(true)
                || a.background != b.background
                || a.placeholders.len() != b.placeholders.len()
            {
                return Err(MasterLayout);
            }
            for (x, y) in a.placeholders.iter().zip(&b.placeholders) {
                if x.id != y.id
                    || x.kind != y.kind
                    || x.hidden != y.hidden
                    || x.text_style != y.text_style
                {
                    return Err(MasterLayout);
                }
                geometry(x.geometry, y.geometry)?;
            }
        }
        (
            Part::Slide {
                slide: a,
                show_master_sp: left,
                ..
            },
            Part::Slide {
                slide: b,
                show_master_sp: right,
                ..
            },
        ) => {
            if a.layout != b.layout
                || left.unwrap_or(true) != right.unwrap_or(true)
                || a.background != b.background
            {
                return Err(MasterLayout);
            }
            if a.elements.len() != b.elements.len() {
                return Err(Shape);
            }
            for (x, y) in a.elements.iter().zip(&b.elements) {
                if x.id != y.id
                    || x.placeholder != y.placeholder
                    || x.hidden != y.hidden
                    || x.text_style != y.text_style
                {
                    return Err(Shape);
                }
                if x.placeholder.is_none() && x.geometry.is_none() {
                    return Err(CompatError::Geometry);
                }
                geometry(x.geometry, y.geometry)?;
            }
        }
        _ => return Err(MasterLayout),
    }
    Ok(())
}

fn geometry(a: Option<Geometry>, b: Option<Geometry>) -> Result<(), CompatError> {
    // DrawingML coordinate bounds. This capture profile measures boxes with
    // positive extents, including boxes that start off the slide.
    let valid = |g: Geometry| {
        let coordinate = -27_273_042_329_600..=27_273_042_316_900;
        let extent = 1..=27_273_042_316_900;
        coordinate.contains(&g.x)
            && coordinate.contains(&g.y)
            && extent.contains(&g.width)
            && extent.contains(&g.height)
    };
    match (a, b) {
        (None, None) => Ok(()),
        (Some(x), Some(y))
            if valid(x)
                && valid(y)
                && x.x.abs_diff(y.x) <= GEOMETRY_TOLERANCE_EMU
                && x.y.abs_diff(y.y) <= GEOMETRY_TOLERANCE_EMU
                && x.width.abs_diff(y.width) <= GEOMETRY_TOLERANCE_EMU
                && x.height.abs_diff(y.height) <= GEOMETRY_TOLERANCE_EMU =>
        {
            Ok(())
        }
        _ => Err(CompatError::Geometry),
    }
}

fn verify_trace(deck: &SlideshowDeck, trace: PlaybackTrace<'_>) -> Result<(), CompatError> {
    use CompatError::PresenterIsolation;
    if trace.steps.len() > deck.len() || trace.presenter == trace.audience {
        return Err(PresenterIsolation);
    }
    let mut timeline = TransitionTimeline::new();
    let mut reason = TransitionCancelReason::ReplayReset;
    let mut steps = trace.steps.iter();
    for (index, slide) in deck.slides().iter().enumerate().filter(|(_, s)| !s.hidden) {
        let step = steps.next().ok_or(PresenterIsolation)?;
        if step.current_slide != Some(index)
            || step.audience_frames.len() != 1
            || step.presenter_frames.len() != 1
        {
            return Err(PresenterIsolation);
        }
        let events = timeline.enter_playback(slide, reason);
        reason = TransitionCancelReason::SlideChanged;
        if step.transition_events != events || step.transition_state != timeline.state() {
            return Err(CompatError::Transition);
        }
    }
    if steps.next().is_some() {
        return Err(PresenterIsolation);
    }
    // Also checks frame sequences, destination roles, notes and private text
    // collisions across visible lines, including text from hidden slides.
    verify_dual_screen(deck, trace.presenter, trace.audience, trace.steps)
        .map_err(|_| PresenterIsolation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::master_theme::{
        LayoutPlaceholder, MasterPlaceholder, PlaceholderId, Slide, SlideElement, SlideLayout,
        SlideMaster, ThemeId,
    };
    use crate::slide_diff::{MAX_ELEMENTS, MAX_ELEMENTS_PER_SLIDE};
    use crate::{
        AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, DisplayEvent,
        FocusTarget, ObjectId, PlaceholderKind, PlaceholderRef, SlideTransition,
        SlideshowController, SlideshowSlide, SoundAction, TransitionEffect,
    };
    use CompatError::{Animation, Limit, MasterLayout, PresenterIsolation, Shape, Transition};

    const BUILD: &str = "16.0.17932.21222";
    const NOW: i64 = 1_800_000_000;
    const PRESENTER: DisplayId = DisplayId(1);
    const AUDIENCE: DisplayId = DisplayId(2);
    const BOX: Geometry = Geometry::new(-200, 400, 10_000, 5_000);

    fn effect() -> AnimationStep {
        AnimationStep {
            target: ObjectId(2),
            effect: AnimationEffect::Fade,
            start: AnimationStartMode::OnShapeClick(ObjectId(3)),
            delay_ms: 25,
            duration_ms: 500,
            repeat_count: 2,
        }
    }

    fn shape(id: u32) -> SlideElement {
        SlideElement::new(ObjectId(id), "box").with_geometry(BOX)
    }

    #[derive(Clone)]
    struct Fixture {
        master: SlideMaster,
        layout: SlideLayout,
        slides: Vec<Slide>,
        show: Vec<SlideshowSlide>,
    }

    impl Fixture {
        fn new() -> Self {
            let master = SlideMaster::new(MasterId(1), "master", ThemeId(1)).with_placeholder(
                MasterPlaceholder::new(PlaceholderId(1), PlaceholderKind::Body, BOX),
            );
            let layout = SlideLayout::new(LayoutId(1), "layout", master.id).with_placeholder(
                LayoutPlaceholder::new(PlaceholderId(1), PlaceholderKind::Body),
            );
            let mut show = vec![
                SlideshowSlide::new(
                    SlideId(256),
                    false,
                    vec!["Agenda".into()],
                    "Opening remarks",
                ),
                SlideshowSlide::new(SlideId(257), true, vec!["Draft".into()], "Private draft"),
                SlideshowSlide::new(SlideId(258), false, vec!["End".into()], "Closing remarks")
                    .with_transition(
                        SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
                            .with_duration_ms(750),
                    ),
            ];
            show[0].animations = AnimationTimeline::new(vec![effect()]).unwrap();
            let slides = show
                .iter()
                .map(|s| {
                    Slide::new(s.id, "slide", layout.id)
                        .with_hidden(s.hidden)
                        .with_element(
                            SlideElement::new(ObjectId(2), "body")
                                .with_placeholder(PlaceholderRef::by_idx(1)),
                        )
                        .with_element(shape(3))
                })
                .collect();
            Self {
                master,
                layout,
                slides,
                show,
            }
        }

        fn parts<'a>(&'a self, names: &'a [String]) -> Vec<(&'a str, Part<'a>)> {
            let mut parts = vec![
                ("m", Part::Master(&self.master)),
                (
                    "l",
                    Part::Layout {
                        layout: &self.layout,
                        master: "m",
                        show_master_sp: None,
                    },
                ),
            ];
            for (name, slide) in names.iter().zip(&self.slides) {
                parts.push((
                    name.as_str(),
                    Part::Slide {
                        slide,
                        layout: "l",
                        show_master_sp: None,
                    },
                ));
            }
            parts
        }

        fn with_capture<T>(&self, check: impl FnOnce(Capture<'_>) -> T) -> T {
            let names: Vec<_> = (0..self.slides.len()).map(|i| format!("s{i}")).collect();
            check(Capture {
                fixture_sha256: [7; 32],
                captured_at_utc_secs: NOW,
                deck: &SlideshowDeck::new(self.show.clone()),
                parts: &self.parts(&names),
            })
        }

        fn compare(&self, candidate: &Self) -> Result<(), CompatError> {
            self.with_capture(|a| {
                candidate.with_capture(|b| validate(BUILD, a, b, trace(&playback(b.deck)), NOW))
            })
        }
    }

    fn playback(deck: &SlideshowDeck) -> Vec<SlideshowTransition> {
        let mut controller = SlideshowController::new(deck.clone(), FocusTarget::new("deck"));
        for display in [PRESENTER, AUDIENCE] {
            controller.handle_display_event(DisplayEvent::DisplayAttached {
                display,
                primary: display == PRESENTER,
            });
        }
        let mut steps = vec![controller.enter_fullscreen().unwrap()];
        for _ in deck.slides().iter().filter(|s| !s.hidden).skip(1) {
            steps.push(controller.next_slide().unwrap());
        }
        steps
    }

    fn trace(steps: &[SlideshowTransition]) -> PlaybackTrace<'_> {
        PlaybackTrace {
            presenter: PRESENTER,
            audience: AUDIENCE,
            steps,
        }
    }

    #[test]
    fn deterministic_across_part_order_and_inclusive_freshness_boundary() {
        Fixture::new().with_capture(|a| {
            let mut parts = a.parts.to_vec();
            parts.reverse();
            let b = Capture {
                parts: &parts,
                captured_at_utc_secs: NOW - MAX_CAPTURE_AGE_SECS,
                ..a
            };
            let steps = playback(b.deck);
            for _ in 0..2 {
                assert_eq!(validate(BUILD, a, b, trace(&steps), NOW), Ok(()));
            }
        });
    }

    #[test]
    fn requires_pinned_build_same_fixture_and_fresh_utc_evidence_on_both_sides() {
        Fixture::new().with_capture(|a| {
            let t = trace(&[]);
            for id in [
                "",
                POWERPOINT_BUILD,
                "16.0.17933.1",
                "16.0.17932.+2",
                "16.0.17932.0",
                "16.0.17932.65536",
            ] {
                assert_eq!(validate(id, a, a, t, NOW), Err(CompatError::Build));
            }
            let b = Capture {
                fixture_sha256: [8; 32],
                ..a
            };
            assert_eq!(validate(BUILD, a, b, t, NOW), Err(CompatError::Fixture));
            let empty = Capture {
                fixture_sha256: [0; 32],
                ..a
            };
            assert_eq!(
                validate(BUILD, empty, empty, t, NOW),
                Err(CompatError::Fixture)
            );
            for at in [
                i64::MIN,
                0,
                NOW - MAX_CAPTURE_AGE_SECS - 1,
                NOW + 1,
                i64::MAX,
            ] {
                let b = Capture {
                    captured_at_utc_secs: at,
                    ..a
                };
                assert_eq!(validate(BUILD, a, b, t, NOW), Err(CompatError::CaptureTime));
                assert_eq!(validate(BUILD, b, a, t, NOW), Err(CompatError::CaptureTime));
            }
        });
    }

    #[test]
    fn geometry_threshold_is_symmetric_and_per_component() {
        let edge = Geometry::new(-327, 527, 9_873, 5_127);
        assert_eq!(geometry(Some(BOX), Some(edge)), Ok(()));
        assert_eq!(geometry(Some(edge), Some(BOX)), Ok(()));
        for g in [
            Geometry { x: -328, ..BOX },
            Geometry { y: 528, ..BOX },
            Geometry {
                width: 9_872,
                ..BOX
            },
            Geometry {
                height: 5_128,
                ..BOX
            },
        ] {
            assert_eq!(geometry(Some(BOX), Some(g)), Err(CompatError::Geometry));
        }
        for g in [
            Geometry { x: i64::MIN, ..BOX },
            Geometry { y: i64::MAX, ..BOX },
            Geometry { width: 0, ..BOX },
            Geometry { height: -1, ..BOX },
        ] {
            assert_eq!(geometry(Some(g), Some(g)), Err(CompatError::Geometry));
        }
    }

    #[test]
    fn checks_master_layout_and_hidden_shapes_even_when_overridden() {
        let a = Fixture::new();
        let mut b = a.clone();
        b.master.placeholders[0].geometry.x += 127;
        assert_eq!(a.compare(&b), Ok(()));
        b.master.placeholders[0].geometry.x += 1;
        assert_eq!(a.compare(&b), Err(CompatError::Geometry));
        let mut b = a.clone();
        b.layout.placeholders[0].geometry = Some(BOX);
        assert_eq!(a.compare(&b), Err(CompatError::Geometry));
        b.slides[1].elements[1].geometry = None;
        assert_eq!(b.compare(&b), Err(CompatError::Geometry));
        let mut b = a.clone();
        b.master.theme = ThemeId(2);
        assert_eq!(a.compare(&b), Err(MasterLayout));
        b.layout.master = MasterId(7);
        assert_eq!(b.compare(&b), Err(MasterLayout));
        let mut b = a.clone();
        b.layout.placeholders.clear();
        assert_eq!(b.compare(&b), Err(MasterLayout));
    }

    #[test]
    fn rejects_duplicate_missing_and_reordered_identities() {
        let a = Fixture::new();
        let mut b = a.clone();
        b.slides[1].elements[1].id = ObjectId(2);
        assert_eq!(b.compare(&b), Err(Shape));
        b.slides[1].elements[1].id = ObjectId(0);
        assert_eq!(b.compare(&b), Err(Shape));
        let mut b = a.clone();
        b.slides[0].elements.reverse();
        assert_eq!(a.compare(&b), Err(Shape));
        b.slides.pop();
        assert_eq!(b.compare(&b), Err(CompatError::Slide));
        let mut b = a.clone();
        b.show.swap(0, 2);
        assert_eq!(a.compare(&b), Err(CompatError::Slide));
        b.show[1].id = SlideId(256);
        assert_eq!(b.compare(&b), Err(CompatError::Slide));
    }

    #[test]
    fn bounds_shapes_even_on_hidden_slides() {
        let mut f = Fixture::new();
        f.slides[1].elements = (1..=MAX_ELEMENTS_PER_SLIDE as u32).map(shape).collect();
        assert_eq!(f.compare(&f), Ok(()));
        f.slides[1].elements.push(shape(999));
        assert_eq!(f.compare(&f), Err(Limit));
    }

    #[test]
    fn slide_limit_includes_hidden_slides_and_requires_a_visible_slide() {
        let mut f = Fixture::new();
        for i in f.show.len()..MAX_SLIDES {
            let id = SlideId(256 + i as u32);
            f.slides
                .push(Slide::new(id, "slide", f.layout.id).with_hidden(true));
            f.show.push(SlideshowSlide::new(id, true, vec![], ""));
        }
        assert_eq!(f.compare(&f), Ok(()));
        f.show.push(f.show[1].clone());
        f.with_capture(|a| assert!(matches!(inventory(a), Err(Limit))));

        let mut hidden = Fixture::new();
        hidden.slides.retain(|s| s.hidden);
        hidden.show.retain(|s| s.hidden);
        hidden.with_capture(|a| {
            assert_eq!(
                validate(BUILD, a, a, trace(&[]), NOW),
                Err(PresenterIsolation)
            );
        });
    }

    #[test]
    fn charges_deck_wide_shape_budget_across_parts() {
        let mut f = Fixture::new();
        let count = MAX_ELEMENTS / MAX_ELEMENTS_PER_SLIDE;
        let shapes: Vec<_> = (1..=MAX_ELEMENTS_PER_SLIDE as u32).map(shape).collect();
        f.slides = (0..count)
            .map(|i| {
                let mut slide = Slide::new(SlideId(256 + i as u32), "slide", f.layout.id);
                slide.elements = shapes.clone();
                slide
            })
            .collect();
        f.show = f
            .slides
            .iter()
            .map(|s| SlideshowSlide::new(s.id, false, vec![], ""))
            .collect();
        // Master and layout consume one slot each.
        f.slides[0].elements.truncate(MAX_ELEMENTS_PER_SLIDE - 2);
        f.with_capture(|a| assert!(inventory(a).is_ok()));
        f.slides[0].elements.push(shape(999));
        f.with_capture(|a| assert!(matches!(inventory(a), Err(Limit))));
    }

    #[test]
    fn rejects_unknown_invalid_or_indefinite_transitions_even_on_hidden_slides() {
        for transition in [
            SlideTransition::new(TransitionEffect::Unknown {
                raw_xml: String::new(),
                namespace_hints: vec![],
            }),
            SlideTransition::new(TransitionEffect::Wheel { spokes: 9 }),
            SlideTransition::none().with_duration_ms(0),
            SlideTransition::none().with_sound(SoundAction::StartSound {
                rel_id: "rId1".into(),
                name: None,
                loop_sound: true,
            }),
        ] {
            let mut f = Fixture::new();
            f.show[1].transition = Some(transition);
            f.with_capture(|a| assert!(matches!(inventory(a), Err(Transition))));
        }
    }

    #[test]
    fn compares_authored_transition_and_actual_playback() {
        let a = Fixture::new();
        let mut b = a.clone();
        b.show[2].transition = Some(
            SlideTransition::new(TransitionEffect::Fade { thru_blk: true }).with_duration_ms(750),
        );
        assert_eq!(a.compare(&b), Err(Transition));
        a.with_capture(|a| {
            let mut steps = playback(a.deck);
            steps[1].transition_events.clear();
            assert_eq!(validate(BUILD, a, a, trace(&steps), NOW), Err(Transition));
        });
    }

    #[test]
    fn zero_time_entry_with_automatic_build_defers_even_a_zero_advance() {
        for start in [
            AnimationStartMode::WithPrevious,
            AnimationStartMode::AfterPrevious,
        ] {
            let mut fixture = Fixture::new();
            fixture.show[0].transition = Some(SlideTransition::none().with_advance_after_ms(0));
            fixture.show[0].animations = AnimationTimeline::new(vec![AnimationStep {
                start,
                delay_ms: 0,
                ..effect()
            }])
            .unwrap();
            fixture.with_capture(|capture| {
                let mut steps = playback(capture.deck);
                assert_eq!(
                    validate(BUILD, capture, capture, trace(&steps), NOW),
                    Ok(())
                );
                assert!(matches!(
                    steps[0].transition_state.status,
                    crate::TransitionPlaybackStatus::Completed {
                        auto_advance_armed_ms: None,
                        ..
                    }
                ));
                let slide = &capture.deck.slides()[0];
                let mut early = TransitionTimeline::new();
                steps[0].transition_events = early.enter_slide(
                    crate::TransitionPlaybackMode::ActualPlayback,
                    slide.id,
                    slide.transition.as_ref(),
                    TransitionCancelReason::ReplayReset,
                );
                steps[0].transition_state = early.state();
                assert_eq!(
                    validate(BUILD, capture, capture, trace(&steps), NOW),
                    Err(Transition)
                );
            });
        }
    }

    #[test]
    fn animation_targets_and_triggers_are_slide_local_and_order_is_exact() {
        let mut a = Fixture::new();
        a.slides[2].elements.push(shape(4));
        for step in [
            AnimationStep {
                target: ObjectId(4),
                ..effect()
            },
            AnimationStep {
                start: AnimationStartMode::OnShapeClick(ObjectId(4)),
                ..effect()
            },
        ] {
            let mut b = a.clone();
            b.show[0].animations = AnimationTimeline::new(vec![step]).unwrap();
            b.with_capture(|b| assert!(matches!(inventory(b), Err(Animation))));
        }
        let other = AnimationStep {
            delay_ms: 26,
            ..effect()
        };
        let mut b = a.clone();
        a.show[0].animations = AnimationTimeline::new(vec![effect(), other.clone()]).unwrap();
        b.show[0].animations = AnimationTimeline::new(vec![other, effect()]).unwrap();
        assert_eq!(a.compare(&b), Err(Animation));
    }

    #[test]
    fn repeated_work_shares_the_budget_with_transition_duration() {
        let mut f = Fixture::new();
        for (delay_ms, expected) in [(599_250, Ok(())), (599_251, Err(Limit))] {
            f.show[0].animations = AnimationTimeline::new(vec![AnimationStep {
                delay_ms,
                duration_ms: 600_000,
                repeat_count: 5,
                ..effect()
            }])
            .unwrap();
            f.with_capture(|a| assert_eq!(inventory(a).map(|_| ()), expected));
        }
    }

    #[test]
    fn rejects_note_loss_and_split_hidden_note_leaks_without_echoing_text() {
        let a = Fixture::new();
        let mut b = a.clone();
        b.show[0].notes = "".into();
        assert_eq!(a.compare(&b), Err(CompatError::SpeakerNotes));
        b.show[0].lines = vec!["Private ".into()];
        b.show[2].lines = vec!["draft".into()];
        let result = b.compare(&b);
        assert_eq!(result, Err(PresenterIsolation));
        assert!(!format!("{result:?}").contains("Private"));
    }

    #[test]
    fn bounds_private_notes_and_rejects_candidate_only_leaks() {
        let a = Fixture::new();
        let mut b = a.clone();
        b.show[1].notes = "x".repeat(crate::notes_handout::MAX_NOTES_BYTES).into();
        assert_eq!(b.compare(&b), Ok(()));
        b.show[1].notes = "x".repeat(crate::notes_handout::MAX_NOTES_BYTES + 1).into();
        assert_eq!(a.compare(&b), Err(PresenterIsolation));
        b.show[1].notes = "Agenda".into();
        assert_eq!(a.compare(&b), Err(PresenterIsolation));
    }

    #[test]
    fn requires_distinct_displays_and_complete_ordered_paired_frames() {
        Fixture::new().with_capture(|a| {
            let mut steps = playback(a.deck);
            let rejected = |t: PlaybackTrace<'_>| {
                assert_eq!(validate(BUILD, a, a, t, NOW), Err(PresenterIsolation));
            };
            rejected(trace(&[]));
            rejected(trace(&steps[..1]));
            rejected(PlaybackTrace {
                presenter: AUDIENCE,
                ..trace(&steps)
            });
            rejected(PlaybackTrace {
                presenter: AUDIENCE,
                audience: PRESENTER,
                ..trace(&steps)
            });
            steps.reverse();
            rejected(trace(&steps));
            steps.reverse();
            steps[1].presenter_frames.clear();
            rejected(trace(&steps));
        });
    }

    #[test]
    fn rejects_a_stale_opening_preview_even_when_both_current_slides_match() {
        Fixture::new().with_capture(|a| {
            let mut steps = playback(a.deck);
            assert_eq!(validate(BUILD, a, a, trace(&steps), NOW), Ok(()));

            let mut revised = a.deck.slides().to_vec();
            revised[2].lines = vec!["Revised ending".into()];
            let other = playback(&SlideshowDeck::new(revised));
            steps[0]
                .presenter_frames
                .clone_from(&other[0].presenter_frames);
            assert_eq!(
                validate(BUILD, a, a, trace(&steps), NOW),
                Err(PresenterIsolation)
            );
        });
    }

    #[test]
    fn rejects_presenter_frames_from_a_different_revision() {
        Fixture::new().with_capture(|a| {
            let mut other = a.deck.clone();
            other.set_speaker_notes(2, "Unrelated text").unwrap();
            let steps = playback(&other);
            assert_eq!(
                validate(BUILD, a, a, trace(&steps), NOW),
                Err(PresenterIsolation)
            );
        });
    }
}
