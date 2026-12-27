//! D11 Stage A. Validate all authored links and replay a finite show path
//! against one live snapshot. The host supplies deck identity and visibility
//! policy. Revalidate against a fresh snapshot after edits or policy changes.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use setjoin_contracts::ids::{NodeId, SpaceId};
use setjoin_presentation_format::zoom::{
    SummaryZoom, ZoomError, ZoomNavigator, MAX_SECTION_ID_BYTES,
};
pub use setjoin_presentation_format::zoom::{ZoomLink, ZoomTarget, MAX_ZOOM_DEPTH, MAX_ZOOM_ITEMS};
use setjoin_presentation_format::{
    FocusTarget, PresentationSnapshot, SectionSnapshot, SlideId, SlideshowController,
    SlideshowDeck, SlideshowSlide,
};

/// Includes the initial slide. Even repeated one-way jumps consume history.
pub const MAX_HISTORY: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeckId {
    pub space: SpaceId,
    pub node: NodeId,
}

/// Slide and section IDs are local to a deck. Check both endpoints before
/// resolving either one, even when a foreign ID also exists locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeckLink {
    pub source_deck: DeckId,
    pub source: SlideId,
    pub target_deck: DeckId,
    pub zoom: ZoomLink,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HiddenSlides {
    #[default]
    Exclude,
    Include,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Select an authored link on the current slide by exact target identity.
    Follow(ZoomTarget),
    Next,
    Return,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ShowPath {
    pub history: Vec<SlideId>,
    /// Outermost first. The last source is the next explicit return.
    pub return_stack: Vec<SlideId>,
}

/// Never expose a hidden identity or distinguish it from an absent slide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Limit,
    CrossDeck,
    InvalidDeck,
    Unavailable,
    DuplicateTarget,
    ReturnLoop,
    EmptyReturn,
    NoProgress,
}

impl From<ZoomError> for Error {
    fn from(error: ZoomError) -> Self {
        match error {
            ZoomError::ItemLimit | ZoomError::StackFull => Self::Limit,
            ZoomError::DuplicateTarget => Self::DuplicateTarget,
            ZoomError::DuplicateSlide(_)
            | ZoomError::DuplicateSection(_)
            | ZoomError::InvalidSectionId
            | ZoomError::InvalidSectionOrder => Self::InvalidDeck,
            _ => Self::Unavailable,
        }
    }
}

fn validate_links(
    id: DeckId,
    deck: &SlideshowDeck,
    sections: &[SectionSnapshot],
    links: &[DeckLink],
) -> Result<BTreeMap<SlideId, SummaryZoom>, Error> {
    let mut by_source = BTreeMap::<SlideId, Vec<ZoomLink>>::new();
    for link in links {
        if link.source_deck != id || link.target_deck != id {
            return Err(Error::CrossDeck);
        }
        // Bound the only variable-sized field before cloning it.
        if matches!(&link.zoom.target, ZoomTarget::Section(s) if s.len() > MAX_SECTION_ID_BYTES) {
            return Err(Error::Limit);
        }
        by_source
            .entry(link.source)
            .or_default()
            .push(link.zoom.clone());
    }

    let mut summaries = BTreeMap::new();
    for (source, items) in by_source {
        let summary = SummaryZoom::new(source, items)?;
        let mut destinations = BTreeSet::new();
        for tile in summary.project(deck, sections)? {
            // Different target kinds can resolve to the same live slide.
            if !destinations.insert(tile.destination?) {
                return Err(Error::DuplicateTarget);
            }
        }
        summaries.insert(source, summary);
    }
    Ok(summaries)
}

/// Validate even unvisited links. At most MAX_ZOOM_ITEMS each of slides,
/// sections and links are admitted. A failing path returns no partial history.
pub fn validate_show_path(
    id: DeckId,
    snapshot: &PresentationSnapshot,
    hidden: HiddenSlides,
    links: &[DeckLink],
    start: SlideId,
    steps: &[Step],
) -> Result<ShowPath, Error> {
    let sections = &snapshot.sections;
    if snapshot.slides.len() > MAX_ZOOM_ITEMS
        || sections.len() > MAX_ZOOM_ITEMS
        || links.len() > MAX_ZOOM_ITEMS
        || steps.len() >= MAX_HISTORY
    {
        return Err(Error::Limit);
    }

    // Reuse D11's section traversal and stack semantics without copying
    // content, notes, animations or transitions into the in-memory controller.
    let deck = SlideshowDeck::new(
        snapshot
            .slides
            .iter()
            .map(|s| {
                SlideshowSlide::new(
                    s.id,
                    s.hidden && hidden == HiddenSlides::Exclude,
                    vec![],
                    "",
                )
            })
            .collect(),
    );
    let summaries = validate_links(id, &deck, sections, links)?;
    let mut show = SlideshowController::new(deck, FocusTarget::new("zoom-validation"));
    show.enter_fullscreen().map_err(|_| Error::Unavailable)?;
    let mut nav = ZoomNavigator::default();
    // Resolve by stable ID, validating the partition even in a linkless show.
    nav.follow(
        &mut show,
        sections,
        &ZoomLink {
            target: ZoomTarget::Slide(start),
            return_to_zoom: false,
        },
    )?;
    let mut history = vec![start];
    let mut current = start;
    for step in steps {
        match step {
            Step::Follow(target) => {
                let summary = summaries.get(&current).ok_or(Error::Unavailable)?;
                nav.select(&mut show, sections, summary, target)?;
            }
            Step::Next => {
                nav.advance(&mut show, sections)?;
            }
            Step::Return => {
                if nav.return_stack().is_empty() {
                    return Err(Error::EmptyReturn);
                }
                nav.back(&mut show)?;
            }
        }
        let next = show.current_slide_id().ok_or(Error::Unavailable)?;
        if next == current {
            return Err(Error::NoProgress);
        }
        // This also catches a section advancing into a pending return.
        // A real return has already popped its frame. One-way jumps clear all.
        if nav.return_stack().iter().any(|frame| frame.source == next) {
            return Err(Error::ReturnLoop);
        }
        history.push(next);
        current = next;
    }
    Ok(ShowPath {
        history,
        return_stack: nav
            .return_stack()
            .iter()
            .map(|frame| frame.source)
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_presentation_format::SlideSnapshot;
    use HiddenSlides::{Exclude, Include};
    use Step::{Follow, Next, Return};
    use ZoomTarget::{Section, Slide, Summary};

    const HUB: SlideId = SlideId(910);
    const A: SlideId = SlideId(420);
    const B: SlideId = SlideId(310);
    const C: SlideId = SlideId(500);

    fn id() -> DeckId {
        DeckId {
            space: SpaceId::new(1).unwrap(),
            node: NodeId::new(2).unwrap(),
        }
    }

    fn snapshot(ids: &[SlideId]) -> PresentationSnapshot {
        PresentationSnapshot {
            slides: ids
                .iter()
                .enumerate()
                .map(|(index, &id)| SlideSnapshot {
                    index,
                    id,
                    hidden: false,
                    part: String::new(),
                    shapes: vec![],
                    transition: None,
                    animations: Default::default(),
                })
                .collect(),
            sections: vec![],
            theme_sha256: vec![],
            revision: 0,
            can_undo: false,
            can_redo: false,
        }
    }

    fn section(name: &str, members: &[SlideId]) -> SectionSnapshot {
        SectionSnapshot {
            name: String::new(),
            id: Some(name.into()),
            slide_ids: members.to_vec(),
        }
    }

    fn link(source: SlideId, target: ZoomTarget) -> DeckLink {
        DeckLink {
            source_deck: id(),
            source,
            target_deck: id(),
            zoom: ZoomLink {
                target,
                return_to_zoom: true,
            },
        }
    }

    fn replay(
        deck: &PresentationSnapshot,
        links: &[DeckLink],
        steps: &[Step],
    ) -> Result<ShowPath, Error> {
        validate_show_path(id(), deck, Exclude, links, HUB, steps)
    }

    #[test]
    fn nested_returns_resume_the_exact_section_member() {
        let mut deck = snapshot(&[HUB, A, B, C]);
        deck.sections = vec![section("hub", &[HUB, A]), section("body", &[B, C])];
        let body = Section("body".into());
        let links = [
            link(HUB, Summary(A)),
            link(A, body.clone()),
            link(C, Slide(B)),
        ];
        let mut steps = vec![Follow(Summary(A)), Follow(body), Next, Follow(Slide(B))];
        let path = replay(&deck, &links, &steps).unwrap();
        assert_eq!(path.history, [HUB, A, B, C, B]);
        assert_eq!(path.return_stack, [HUB, A, C]);
        steps.extend([Return, Next, Next]);
        let path = replay(&deck, &links, &steps).unwrap();
        assert_eq!(path.history, [HUB, A, B, C, B, C, A, HUB]);
        assert!(path.return_stack.is_empty());
        assert_eq!(replay(&deck, &links, &steps), Ok(path));
    }

    #[test]
    fn even_unused_links_must_be_local_and_live() {
        let deck = snapshot(&[HUB, A]);
        let mut foreign = link(A, Slide(HUB));
        foreign.target_deck.node = NodeId::new(3).unwrap();
        assert_eq!(replay(&deck, &[foreign], &[]), Err(Error::CrossDeck));
        let mut foreign = link(A, Summary(HUB));
        foreign.source_deck.space = SpaceId::new(3).unwrap();
        assert_eq!(replay(&deck, &[foreign], &[]), Err(Error::CrossDeck));
        for broken in [
            link(B, Slide(A)),
            link(A, Slide(B)),
            link(A, Summary(B)),
            link(A, Section("gone".into())),
        ] {
            assert_eq!(replay(&deck, &[broken], &[]), Err(Error::Unavailable));
        }
        assert_eq!(
            replay(&deck, &[link(A, Slide(HUB))], &[Follow(Slide(A))]),
            Err(Error::Unavailable)
        );
    }

    #[test]
    fn reject_ambiguous_ids_and_duplicate_destinations_per_source() {
        assert_eq!(
            replay(&snapshot(&[HUB, HUB]), &[], &[]),
            Err(Error::InvalidDeck)
        );
        let mut deck = snapshot(&[HUB, A, B]);
        deck.sections = vec![section("hub", &[HUB]), section("body", &[A, B])];
        for alias in [Slide(A), Summary(A), Section("body".into())] {
            let mut other = link(HUB, alias);
            other.zoom.return_to_zoom = false;
            assert_eq!(
                replay(&deck, &[link(HUB, Slide(A)), other], &[]),
                Err(Error::DuplicateTarget)
            );
        }
        assert!(replay(&deck, &[link(HUB, Slide(A)), link(B, Slide(A))], &[]).is_ok());
        deck.sections[1].slide_ids.swap(0, 1);
        assert_eq!(replay(&deck, &[], &[]), Err(Error::InvalidDeck));
    }

    #[test]
    fn hidden_endpoints_are_indistinguishable_from_missing_ones() {
        let mut deck = snapshot(&[HUB, A]);
        deck.slides[1].hidden = true;
        deck.sections = vec![section("hub", &[HUB]), section("body", &[A])];
        for target in [Slide(A), Summary(A), Section("body".into())] {
            let links = [link(HUB, target.clone())];
            assert_eq!(replay(&deck, &links, &[]), Err(Error::Unavailable));
            let path =
                validate_show_path(id(), &deck, Include, &links, HUB, &[Follow(target), Return])
                    .unwrap();
            assert_eq!(path.history, [HUB, A, HUB]);
        }
        assert_eq!(
            replay(&deck, &[link(A, Slide(HUB))], &[]),
            Err(Error::Unavailable)
        );
        assert_eq!(
            validate_show_path(id(), &deck, Exclude, &[], A, &[]),
            Err(Error::Unavailable)
        );
    }

    #[test]
    fn hidden_members_never_enter_history_or_return_stack() {
        let mut deck = snapshot(&[HUB, A, B, C]);
        deck.slides[1].hidden = true;
        deck.slides[3].hidden = true;
        deck.sections = vec![section("hub", &[HUB]), section("body", &[A, B, C])];
        let body = Section("body".into());
        let links = [link(HUB, body.clone())];
        let path = replay(&deck, &links, &[Follow(body), Next, Next]).unwrap();
        assert_eq!(path.history, [HUB, B, HUB, B]);
        assert!(path.return_stack.is_empty());
    }

    #[test]
    fn cycles_fail_but_a_one_way_jump_leaves_the_return_path() {
        let mut deck = snapshot(&[A, HUB, B]);
        let mut links = [link(HUB, Slide(A)), link(A, Summary(HUB))];
        let steps = [Follow(Slide(A)), Follow(Summary(HUB))];
        assert_eq!(replay(&deck, &links, &steps), Err(Error::ReturnLoop));
        links[1].zoom.return_to_zoom = false;
        assert!(replay(&deck, &links, &steps)
            .unwrap()
            .return_stack
            .is_empty());
        assert_eq!(replay(&deck, &links, &[Return]), Err(Error::EmptyReturn));
        assert_eq!(
            replay(&deck, &[link(HUB, Slide(HUB))], &[Follow(Slide(HUB))]),
            Err(Error::NoProgress)
        );

        deck.sections = vec![section("body", &[A, HUB, B])];
        let body = Section("body".into());
        assert_eq!(
            replay(&deck, &[link(HUB, body.clone())], &[Follow(body), Next]),
            Err(Error::ReturnLoop)
        );
    }

    #[test]
    fn depth_limit_does_not_discard_older_returns() {
        let mut ids = vec![HUB];
        ids.extend((0..=MAX_ZOOM_DEPTH).map(|n| SlideId(1000 + n as u32)));
        let deck = snapshot(&ids);
        let links: Vec<_> = ids
            .windows(2)
            .map(|pair| link(pair[0], Slide(pair[1])))
            .collect();
        let steps: Vec<_> = ids.iter().skip(1).map(|&id| Follow(Slide(id))).collect();
        let path = replay(&deck, &links, &steps[..MAX_ZOOM_DEPTH]).unwrap();
        assert_eq!(path.return_stack, ids[..MAX_ZOOM_DEPTH]);
        assert_eq!(replay(&deck, &links, &steps), Err(Error::Limit));
    }

    #[test]
    fn history_counts_one_way_cycles_including_start() {
        let deck = snapshot(&[HUB, A]);
        let mut links = [link(HUB, Slide(A)), link(A, Slide(HUB))];
        for item in &mut links {
            item.zoom.return_to_zoom = false;
        }
        let steps: Vec<_> = [Follow(Slide(A)), Follow(Slide(HUB))]
            .into_iter()
            .cycle()
            .take(MAX_HISTORY)
            .collect();
        let path = replay(&deck, &links, &steps[..MAX_HISTORY - 1]).unwrap();
        assert_eq!(path.history.len(), MAX_HISTORY);
        assert_eq!(replay(&deck, &links, &steps), Err(Error::Limit));
    }

    #[test]
    fn slide_link_and_section_id_budgets_precede_projection() {
        let mut ids = vec![HUB];
        ids.extend((1..MAX_ZOOM_ITEMS).map(|n| SlideId(1000 + n as u32)));
        let deck = snapshot(&ids);
        let mut links: Vec<_> = ids.iter().skip(1).map(|&id| link(HUB, Slide(id))).collect();
        links.push(link(ids[1], Slide(HUB)));
        assert!(replay(&deck, &links, &[]).is_ok());
        links.push(link(ids[2], Slide(HUB)));
        assert_eq!(replay(&deck, &links, &[]), Err(Error::Limit));
        ids.push(A);
        assert_eq!(replay(&snapshot(&ids), &[], &[]), Err(Error::Limit));
        let too_long = Section("s".repeat(MAX_SECTION_ID_BYTES + 1));
        assert_eq!(
            replay(&deck, &[link(HUB, too_long)], &[]),
            Err(Error::Limit)
        );
    }
}
