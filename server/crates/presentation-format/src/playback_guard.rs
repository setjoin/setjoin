//! Stage B audience preflight for a decoded PPTX revision (#1033, #1034, #1104–#1108).
//!
//! The host supplies a fresh owner grant from authenticated state and the complete
//! inventories from trusted loaders, including measured source durations and private
//! threads. Never derive the grant or resource scopes from authored presentation data.
//! Recheck on every revision or destination change. On error blank the destination.
//! Only the returned public slides may be forwarded to the audience.
//!
//! Each clip may play up to 24 hours. Transition durations, automatic advance
//! delays and repeated animation work share the deck's one-hour budget. Human
//! waits are excluded. Unknown transitions and looping transition sounds fail.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::anim_timing_guard::{validate_slide_timing, PlaybackMode};
use crate::courseware::MAX_TEXT_BYTES;
use crate::deck_playback_facade::{MAX_DECK_DURATION_MS, MAX_DECK_EFFECTS};
use crate::master_layout_bind::{resolve_bindings, Part, MAX_PARTS};
use crate::media::{MediaId, MAX_MEDIA_ITEMS, MAX_TRIM_MS};
use crate::presenter_notes_isolator::{project_audience, ProjectionError, ProjectionRole};
use crate::review::{CommentThread, MAX_THREADS};
use crate::slide_diff::MAX_SLIDES;
use crate::zoom::{SummaryZoom, MAX_ZOOM_ITEMS};
use crate::{AudienceSlide, SectionSnapshot, SlideshowDeck, SlideshowSlide};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeckScope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub deck_id: i64,
    pub generation: i64,
}

impl fmt::Debug for DeckScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeckScope").finish_non_exhaustive()
    }
}

/// Missing, ambiguous or revoked access must be supplied as no grant.
#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: DeckScope,
    pub actor_id: i64,
    pub destination: ProjectionRole,
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant").finish_non_exhaustive()
    }
}

/// Provenance accompanies each independently loaded resource.
#[derive(Clone, Copy)]
pub struct Scoped<T> {
    pub scope: DeckScope,
    pub value: T,
}

impl<T> fmt::Debug for Scoped<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scoped").finish_non_exhaustive()
    }
}

/// Absolute source milliseconds. The end is exclusive. Signed inputs retain
/// invalid negative offsets until validation, without casts or saturation.
#[derive(Clone, Copy)]
pub struct MediaTrim {
    pub id: MediaId,
    pub start_ms: i64,
    pub end_ms: i64,
    pub duration_ms: i64,
}

impl MediaTrim {
    fn valid(self) -> bool {
        self.start_ms >= 0
            && self.start_ms < self.end_ms
            && self.end_ms <= self.duration_ms
            && self.end_ms.abs_diff(self.start_ms) <= MAX_TRIM_MS
    }
}

/// The show and its Zoom navigation are one snapshot in presentation order.
/// Each slide part must enumerate all its addressable objects, including media.
pub struct Playback<'a> {
    pub scope: DeckScope,
    pub deck: &'a SlideshowDeck,
    pub summaries: &'a [SummaryZoom],
    pub sections: &'a [SectionSnapshot],
    pub parts: &'a [Scoped<(&'a str, Part<'a>)>],
    pub media: &'a [Scoped<MediaTrim>],
    pub threads: Scoped<&'a BTreeMap<u32, CommentThread>>,
}

impl fmt::Debug for Playback<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Playback").finish_non_exhaustive()
    }
}

/// Diagnostics intentionally omit identifiers, part names and content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardError {
    Denied,
    Limit,
    InvalidInheritance,
    InvalidSlide,
    InvalidTarget,
    InvalidTiming,
    InvalidTrim,
    InvalidZoom,
    Projection(ProjectionError),
}

impl Playback<'_> {
    /// Validate the entire revision, including hidden slides, before projecting
    /// any text. Only an authenticated owner sending to an audience is admitted.
    pub fn validate_and_project(
        &self,
        grant: Option<Grant>,
    ) -> Result<Vec<AudienceSlide>, GuardError> {
        let grant = grant.ok_or(GuardError::Denied)?;
        if grant.destination != ProjectionRole::Audience
            || grant.actor_id <= 0
            || grant.actor_id != self.scope.owner_id
            || self.scope.tenant_id <= 0
            || self.scope.deck_id <= 0
            || self.scope.generation <= 0
            || grant.scope != self.scope
            || self.threads.scope != self.scope
        {
            return Err(GuardError::Denied);
        }
        if self.parts.len() > MAX_PARTS
            || self.media.len() > MAX_MEDIA_ITEMS
            || self.deck.len() > MAX_SLIDES
            || self.threads.value.len() > MAX_THREADS
            || self.summaries.len() > MAX_ZOOM_ITEMS
            || self.sections.len() > MAX_ZOOM_ITEMS
        {
            return Err(GuardError::Limit);
        }
        if self.parts.iter().any(|p| p.scope != self.scope)
            || self.media.iter().any(|m| m.scope != self.scope)
        {
            return Err(GuardError::Denied);
        }

        self.validate_parts()?;
        self.validate_zoom()?;
        project_audience(
            grant.destination,
            self.deck,
            self.threads.value,
            MAX_TEXT_BYTES,
        )
        .map_err(GuardError::Projection)
    }

    fn validate_parts(&self) -> Result<(), GuardError> {
        let parts: Vec<_> = self.parts.iter().map(|p| p.value).collect();
        // The resolver checks part names, cycles, typed parent IDs and duplicates,
        // including dangling parents on layouts unused by visible slides.
        resolve_bindings(&parts).map_err(|_| GuardError::InvalidInheritance)?;
        let mut slides = BTreeSet::new();
        let mut objects = BTreeSet::new();
        for (_, part) in parts {
            match part {
                Part::Master(m) if m.id.get() == 0 || m.theme.get() == 0 => {
                    return Err(GuardError::InvalidInheritance);
                }
                Part::Layout { layout, .. } if layout.id.get() == 0 => {
                    return Err(GuardError::InvalidInheritance);
                }
                Part::Slide { slide, .. } => {
                    slides.insert((slide.id, slide.hidden));
                    for element in &slide.elements {
                        if element.id.get() == 0 {
                            return Err(GuardError::InvalidTarget);
                        }
                        objects.insert((slide.id, element.id));
                    }
                }
                _ => {}
            }
        }

        let mut budget = TimingBudget {
            effects: MAX_DECK_EFFECTS,
            millis: MAX_DECK_DURATION_MS,
        };
        for slide in self.deck.slides() {
            if !slides.remove(&(slide.id, slide.hidden)) {
                return Err(GuardError::InvalidSlide);
            }
            slide
                .animations
                .check_targets(|id| objects.contains(&(slide.id, id)))
                .map_err(|_| GuardError::InvalidTarget)?;
            budget.charge(slide)?;
        }
        if !slides.is_empty() {
            return Err(GuardError::InvalidSlide);
        }
        for thread in self.threads.value.values() {
            if thread
                .anchor
                .object
                .is_some_and(|id| !objects.contains(&(thread.anchor.slide, id)))
            {
                return Err(GuardError::InvalidTarget);
            }
        }
        // Consume each binding once so two windows cannot claim the same clip.
        for media in self.media {
            let trim = media.value;
            if !objects.remove(&(trim.id.slide, trim.id.object)) {
                return Err(GuardError::InvalidTarget);
            }
            if !trim.valid() {
                return Err(GuardError::InvalidTrim);
            }
        }
        Ok(())
    }

    fn validate_zoom(&self) -> Result<(), GuardError> {
        let mut remaining = MAX_ZOOM_ITEMS;
        let mut hosts = BTreeSet::new();
        for summary in self.summaries {
            remaining = remaining
                .checked_sub(summary.items().len())
                .ok_or(GuardError::Limit)?;
            let tiles = summary
                .project(self.deck, self.sections)
                .map_err(|_| GuardError::InvalidZoom)?;
            if !hosts.insert(summary.slide_id) || tiles.iter().any(|t| t.destination.is_err()) {
                return Err(GuardError::InvalidZoom);
            }
        }
        Ok(())
    }
}

struct TimingBudget {
    effects: usize,
    millis: u64,
}

impl TimingBudget {
    // AnimationTimeline already bounds individual delays, durations and repeats.
    // Charge even concurrent and shape-triggered effects serially, once per visit.
    fn charge(&mut self, slide: &SlideshowSlide) -> Result<(), GuardError> {
        if let Some(transition) = &slide.transition {
            let report =
                validate_slide_timing(transition, None, &[], PlaybackMode::AutomatedExport)
                    .map_err(|_| GuardError::InvalidTiming)?;
            self.millis = self
                .millis
                .checked_sub(report.finite_duration_ms)
                .ok_or(GuardError::InvalidTiming)?;
        }
        let steps = slide.animations.steps();
        self.effects = self
            .effects
            .checked_sub(steps.len())
            .ok_or(GuardError::Limit)?;
        for step in steps {
            let span = u64::from(step.duration_ms) * u64::from(step.repeat_count);
            self.millis = self
                .millis
                .checked_sub(span)
                .and_then(|ms| ms.checked_sub(u64::from(step.delay_ms)))
                .ok_or(GuardError::InvalidTiming)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::animation::{MAX_ANIMATION_STEPS, MAX_DELAY_MS, MAX_DURATION_MS, MAX_REPEAT_COUNT};
    use crate::master_theme::{
        LayoutId, MasterId, Slide, SlideElement, SlideLayout, SlideMaster, ThemeId,
    };
    use crate::review::{Anchor, Comment, Stamp};
    use crate::zoom::{ZoomLink, ZoomTarget};
    use crate::{
        AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, ObjectId, SlideId,
        SlideTransition, SoundAction, TransitionEffect, MAX_ADVANCE_AFTER_MS,
        MAX_TRANSITION_DURATION_MS,
    };
    use GuardError::*;

    const SCOPE: DeckScope = DeckScope {
        tenant_id: 11,
        owner_id: 22,
        deck_id: 33,
        generation: 44,
    };
    const GRANT: Grant = Grant {
        scope: SCOPE,
        actor_id: SCOPE.owner_id,
        destination: ProjectionRole::Audience,
    };
    const HIDDEN: SlideId = SlideId(256);
    const PUBLIC: SlideId = SlideId(257);

    fn scoped<T>(value: T) -> Scoped<T> {
        Scoped {
            scope: SCOPE,
            value,
        }
    }

    struct Fixture {
        master: SlideMaster,
        layout: SlideLayout,
        slides: [Slide; 2],
        show: [SlideshowSlide; 2],
        media: Vec<Scoped<MediaTrim>>,
        threads: BTreeMap<u32, CommentThread>,
        summaries: Vec<SummaryZoom>,
    }

    impl Fixture {
        fn new() -> Self {
            let master = SlideMaster::new(MasterId(1), "master", ThemeId(1));
            let layout = SlideLayout::new(LayoutId(1), "layout", master.id);
            let hidden = Slide::new(HIDDEN, "draft", layout.id)
                .with_hidden(true)
                .with_element(SlideElement::new(ObjectId(3), "hidden object"));
            let public = Slide::new(PUBLIC, "slide", layout.id)
                .with_element(SlideElement::new(ObjectId(2), "clip"));
            Self {
                master,
                layout,
                slides: [hidden, public],
                show: [
                    SlideshowSlide::new(HIDDEN, true, vec!["draft".into()], "unreleased"),
                    SlideshowSlide::new(PUBLIC, false, vec!["Agenda".into()], "private script"),
                ],
                media: vec![scoped(MediaTrim {
                    id: MediaId {
                        slide: PUBLIC,
                        object: ObjectId(2),
                    },
                    start_ms: 0,
                    end_ms: 100,
                    duration_ms: 100,
                })],
                threads: BTreeMap::new(),
                summaries: Vec::new(),
            }
        }

        fn parts(&self) -> Vec<Scoped<(&str, Part<'_>)>> {
            let mut parts = vec![
                scoped(("m", Part::Master(&self.master))),
                scoped((
                    "l",
                    Part::Layout {
                        layout: &self.layout,
                        master: "m",
                        show_master_sp: None,
                    },
                )),
            ];
            for (name, slide) in ["h", "s"].into_iter().zip(&self.slides) {
                parts.push(scoped((
                    name,
                    Part::Slide {
                        slide,
                        layout: "l",
                        show_master_sp: None,
                    },
                )));
            }
            parts
        }

        fn input<'a>(
            &'a self,
            deck: &'a SlideshowDeck,
            parts: &'a [Scoped<(&'a str, Part<'a>)>],
        ) -> Playback<'a> {
            Playback {
                scope: SCOPE,
                deck,
                parts,
                media: &self.media,
                threads: scoped(&self.threads),
                summaries: &self.summaries,
                sections: &[],
            }
        }

        fn project(&self) -> Result<Vec<AudienceSlide>, GuardError> {
            self.input(&SlideshowDeck::new(self.show.to_vec()), &self.parts())
                .validate_and_project(Some(GRANT))
        }
    }

    #[test]
    fn requires_current_owner_and_explicit_audience_destination_before_inspection() {
        let f = Fixture::new();
        let empty = SlideshowDeck::default();
        let input = f.input(&empty, &[]);
        assert_eq!(input.validate_and_project(None), Err(Denied));
        for destination in [ProjectionRole::Denied, ProjectionRole::Presenter] {
            assert_eq!(
                input.validate_and_project(Some(Grant {
                    destination,
                    ..GRANT
                })),
                Err(Denied)
            );
        }
        for actor_id in [-1, 0, 23] {
            assert_eq!(
                input.validate_and_project(Some(Grant { actor_id, ..GRANT })),
                Err(Denied)
            );
        }
        for scope in [
            DeckScope {
                tenant_id: 12,
                ..SCOPE
            },
            DeckScope {
                owner_id: 23,
                ..SCOPE
            },
            DeckScope {
                deck_id: 34,
                ..SCOPE
            },
            DeckScope {
                generation: 43,
                ..SCOPE
            },
            DeckScope {
                generation: 45,
                ..SCOPE
            },
        ] {
            assert_eq!(
                input.validate_and_project(Some(Grant { scope, ..GRANT })),
                Err(Denied)
            );
        }
    }

    #[test]
    fn matching_nonpositive_scope_fields_still_fail() {
        let mut f = Fixture::new();
        f.media.clear();
        let empty = SlideshowDeck::default();
        for bad in [0, -1, i64::MIN] {
            for scope in [
                DeckScope {
                    tenant_id: bad,
                    ..SCOPE
                },
                DeckScope {
                    owner_id: bad,
                    ..SCOPE
                },
                DeckScope {
                    deck_id: bad,
                    ..SCOPE
                },
                DeckScope {
                    generation: bad,
                    ..SCOPE
                },
            ] {
                let mut input = f.input(&empty, &[]);
                input.scope = scope;
                input.threads.scope = scope;
                let grant = Grant {
                    scope,
                    actor_id: scope.owner_id,
                    ..GRANT
                };
                assert_eq!(input.validate_and_project(Some(grant)), Err(Denied));
            }
        }
    }

    #[test]
    fn refuses_mixed_resource_provenance() {
        let mut f = Fixture::new();
        let deck = SlideshowDeck::new(f.show.to_vec());
        for index in 0..4 {
            let mut parts = f.parts();
            parts[index].scope.generation -= 1;
            assert_eq!(
                f.input(&deck, &parts).validate_and_project(Some(GRANT)),
                Err(Denied)
            );
        }
        let parts = f.parts();
        let mut input = f.input(&deck, &parts);
        input.threads.scope.deck_id += 1;
        assert_eq!(input.validate_and_project(Some(GRANT)), Err(Denied));
        f.media[0].scope.tenant_id += 1;
        assert_eq!(f.project(), Err(Denied));
    }

    #[test]
    fn public_projection_is_dense_and_redacts_private_inputs() {
        let mut f = Fixture::new();
        f.threads.insert(
            1,
            CommentThread {
                anchor: Anchor {
                    slide: PUBLIC,
                    object: Some(ObjectId(2)),
                    position: None,
                },
                messages: vec![Comment {
                    parent: None,
                    author: Stamp {
                        actor: "reviewer".into(),
                        date: "2026-01-01".into(),
                    },
                    edited: None,
                    text: "embargo".into(),
                }],
                resolved_by: None,
            },
        );
        assert_eq!(
            f.project(),
            Ok(vec![AudienceSlide {
                index: 0,
                slide_id: PUBLIC,
                lines: vec!["Agenda".into()],
            }])
        );
        let deck = SlideshowDeck::new(f.show.to_vec());
        let parts = f.parts();
        let input = f.input(&deck, &parts);
        let debug = format!(
            "{input:?} {GRANT:?} {SCOPE:?} {:?} {:?}",
            input.threads, parts
        );
        for private in ["private script", "draft", "reviewer", "embargo", "22", "44"] {
            assert!(!debug.contains(private));
        }
        for lines in [
            vec!["private ", "script"],
            vec!["draft"],
            vec!["embargo"],
            vec!["unreleased"],
        ] {
            f.show[1].lines = lines.into_iter().map(String::from).collect();
            assert_eq!(
                f.project(),
                Err(Projection(ProjectionError::PrivateTextCollision))
            );
        }
    }

    #[test]
    fn slide_inventory_and_visibility_must_match_exactly() {
        let mut f = Fixture::new();
        f.show[0].hidden = false;
        assert_eq!(f.project(), Err(InvalidSlide));
        f.show[0] = f.show[1].clone();
        assert_eq!(f.project(), Err(InvalidSlide));
        f.show[0].id = SlideId(999);
        assert_eq!(f.project(), Err(InvalidSlide));
        let mut f = Fixture::new();
        f.show[1].hidden = true;
        f.slides[1].hidden = true;
        assert_eq!(f.project(), Err(Projection(ProjectionError::InvalidDeck)));
        for id in [0, 255, 2_147_483_648, u32::MAX] {
            let mut f = Fixture::new();
            f.show[0].id = SlideId(id);
            f.slides[0].id = SlideId(id);
            assert_eq!(f.project(), Err(Projection(ProjectionError::InvalidDeck)));
        }
    }

    #[test]
    fn missing_duplicate_cyclic_or_inconsistent_master_links_fail_atomically() {
        let mut f = Fixture::new();
        let deck = SlideshowDeck::new(f.show.to_vec());
        let mut parts = f.parts();
        let check = |parts: &[_]| f.input(&deck, parts).validate_and_project(Some(GRANT));
        assert_eq!(check(&parts[1..]), Err(InvalidInheritance));
        assert_eq!(check(&parts[..3]), Err(InvalidSlide));
        parts.push(scoped(("other", Part::Master(&f.master))));
        assert_eq!(check(&parts), Err(InvalidInheritance));
        parts.pop();
        parts[1].value.1 = Part::Layout {
            layout: &f.layout,
            master: "l",
            show_master_sp: None,
        };
        assert_eq!(check(&parts), Err(InvalidInheritance));
        f.layout.master = MasterId(2);
        assert_eq!(f.project(), Err(InvalidInheritance));
        f.layout.master = MasterId(0);
        f.master.id = MasterId(0);
        assert_eq!(f.project(), Err(InvalidInheritance));
        let mut f = Fixture::new();
        f.slides[0].layout = LayoutId(2);
        assert_eq!(f.project(), Err(InvalidInheritance));
        f.layout.id = LayoutId(0);
        for slide in &mut f.slides {
            slide.layout = LayoutId(0);
        }
        assert_eq!(f.project(), Err(InvalidInheritance));
    }

    #[test]
    fn trim_is_a_nonempty_absolute_window_within_the_source() {
        let mut f = Fixture::new();
        let max = i64::try_from(MAX_TRIM_MS).unwrap();
        for (start, end, duration) in [
            (0, 1, 1),
            (99, 100, 100),
            (1, max + 1, max + 1),
            (i64::MAX - 1, i64::MAX, i64::MAX),
        ] {
            let trim = &mut f.media[0].value;
            (trim.start_ms, trim.end_ms, trim.duration_ms) = (start, end, duration);
            assert!(f.project().is_ok());
        }
        for (start, end, duration) in [
            (-1, 1, 2),
            (0, 0, 1),
            (1, 1, 1),
            (2, 1, 3),
            (0, 2, 1),
            (0, 1, 0),
            (0, 1, -1),
            (0, max + 1, max + 1),
            (i64::MIN, i64::MAX, i64::MAX),
        ] {
            let trim = &mut f.media[0].value;
            (trim.start_ms, trim.end_ms, trim.duration_ms) = (start, end, duration);
            assert_eq!(f.project(), Err(InvalidTrim));
        }
    }

    #[test]
    fn media_requires_one_existing_slide_local_object_per_clip() {
        let mut f = Fixture::new();
        f.media.push(f.media[0]);
        assert_eq!(f.project(), Err(InvalidTarget));
        f.media = vec![f.media[0]; MAX_MEDIA_ITEMS + 1];
        assert_eq!(f.project(), Err(Limit));
        f.media.truncate(1);
        f.media[0].value.id.slide = HIDDEN;
        assert_eq!(f.project(), Err(InvalidTarget));
        f.media[0].value.id.slide = PUBLIC;
        f.media[0].value.id.object = ObjectId(0);
        f.slides[1].elements[0].id = ObjectId(0);
        assert_eq!(f.project(), Err(InvalidTarget));
    }

    #[test]
    fn object_ids_are_unique_within_each_slide_only() {
        let mut f = Fixture::new();
        f.slides[0].elements[0].id = ObjectId(2);
        assert!(f.project().is_ok());
        f.slides[0]
            .elements
            .push(SlideElement::new(ObjectId(2), "duplicate"));
        assert_eq!(f.project(), Err(InvalidInheritance));
    }

    #[test]
    fn transitions_reject_invalid_opaque_or_unbounded_work_even_when_hidden() {
        let mut f = Fixture::new();
        let fade = SlideTransition::new(TransitionEffect::Fade { thru_blk: false });
        for ms in [1, MAX_TRANSITION_DURATION_MS] {
            f.show[0].transition = Some(fade.clone().with_duration_ms(ms).with_advance_after_ms(0));
            assert!(f.project().is_ok());
        }
        for transition in [
            fade.clone().with_duration_ms(0),
            fade.clone()
                .with_duration_ms(MAX_TRANSITION_DURATION_MS + 1),
            fade.clone().with_advance_after_ms(MAX_ADVANCE_AFTER_MS + 1),
            fade.with_sound(SoundAction::StartSound {
                rel_id: "rId1".into(),
                name: None,
                loop_sound: true,
            }),
            SlideTransition::new(TransitionEffect::Unknown {
                raw_xml: "opaque".into(),
                namespace_hints: vec![],
            }),
        ] {
            f.show[0].transition = Some(transition);
            assert_eq!(f.project(), Err(InvalidTiming));
        }
    }

    #[test]
    fn animation_targets_triggers_and_cumulative_work_are_checked_across_slides() {
        let mut f = Fixture::new();
        let mut step = AnimationStep {
            target: ObjectId(2),
            effect: AnimationEffect::Appear,
            start: AnimationStartMode::OnShapeClick(ObjectId(2)),
            delay_ms: 1,
            duration_ms: MAX_DURATION_MS,
            repeat_count: 5,
        };
        let remaining = u32::try_from(MAX_DECK_DURATION_MS).unwrap() - MAX_DURATION_MS * 5 - 1;
        f.show[0].transition = Some(SlideTransition::none().with_advance_after_ms(remaining));
        f.show[1].animations = AnimationTimeline::new(vec![step.clone()]).unwrap();
        assert!(f.project().is_ok());
        step.delay_ms += 1;
        f.show[1].animations = AnimationTimeline::new(vec![step.clone()]).unwrap();
        assert_eq!(f.project(), Err(InvalidTiming));
        f.show[0].transition = None;
        step.repeat_count = MAX_REPEAT_COUNT;
        f.show[1].animations = AnimationTimeline::new(vec![step.clone()]).unwrap();
        assert_eq!(f.project(), Err(InvalidTiming));
        step.repeat_count = 1;
        step.delay_ms = MAX_DELAY_MS;
        f.show[1].animations = AnimationTimeline::new(vec![step.clone()]).unwrap();
        assert_eq!(f.project(), Err(InvalidTiming));
        step.delay_ms = 0;
        step.start = AnimationStartMode::OnShapeClick(ObjectId(3));
        f.show[1].animations = AnimationTimeline::new(vec![step.clone()]).unwrap();
        assert_eq!(f.project(), Err(InvalidTarget));
        step.start = AnimationStartMode::OnClick;
        step.target = ObjectId(3);
        f.show[1].animations = AnimationTimeline::new(vec![step]).unwrap();
        assert_eq!(f.project(), Err(InvalidTarget));
    }

    #[test]
    fn deck_effect_limit_is_inclusive_even_for_concurrent_steps() {
        let mut budget = TimingBudget {
            effects: MAX_DECK_EFFECTS,
            millis: MAX_DECK_DURATION_MS,
        };
        let step = AnimationStep {
            target: ObjectId(2),
            effect: AnimationEffect::Appear,
            start: AnimationStartMode::WithPrevious,
            delay_ms: 0,
            duration_ms: 1,
            repeat_count: 1,
        };
        let mut slide = SlideshowSlide::new(PUBLIC, false, vec![], "");
        let mut remaining = MAX_DECK_EFFECTS;
        while remaining > 0 {
            let batch = remaining.min(MAX_ANIMATION_STEPS);
            slide.animations = AnimationTimeline::new(vec![step.clone(); batch]).unwrap();
            assert_eq!(budget.charge(&slide), Ok(()));
            remaining -= batch;
        }
        slide.animations = AnimationTimeline::new(vec![step]).unwrap();
        assert_eq!(budget.charge(&slide), Err(Limit));
    }

    #[test]
    fn zoom_cannot_route_to_a_hidden_or_missing_slide() {
        let mut f = Fixture::new();
        for id in [HIDDEN, SlideId(999)] {
            f.summaries = vec![SummaryZoom::new(
                PUBLIC,
                vec![ZoomLink {
                    target: ZoomTarget::Slide(id),
                    return_to_zoom: true,
                }],
            )
            .unwrap()];
            assert_eq!(f.project(), Err(InvalidZoom));
        }
    }
}
