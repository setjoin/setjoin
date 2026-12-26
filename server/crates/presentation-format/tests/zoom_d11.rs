#![forbid(unsafe_code)]

use setjoin_presentation_format::zoom::{
    SummaryZoom, ZoomError, ZoomLink, ZoomNavigator, ZoomTarget, MAX_SECTION_ID_BYTES,
    MAX_ZOOM_DEPTH, MAX_ZOOM_ITEMS,
};
use setjoin_presentation_format::{
    DisplayEvent, DisplayId, ExitReason, FocusTarget, OutputLayout, PresentationKey,
    PresentationSnapshot, SectionSnapshot, SlideId, SlideSnapshot, SlideshowController,
    SlideshowDeck, SlideshowError, SlideshowSlide, SlideshowTransition,
};

const HUB: SlideId = SlideId(900);
const A: SlideId = SlideId(420);
const B: SlideId = SlideId(310);
const C: SlideId = SlideId(500);
const HIDDEN: SlideId = SlideId(260);
const SECRET: &str = "CANARY-SPEAKER-NOTES";

fn section(id: &str, members: &[SlideId]) -> SectionSnapshot {
    SectionSnapshot {
        name: "Same display name".into(),
        id: Some(id.into()),
        slide_ids: members.to_vec(),
    }
}

fn deck(ids: &[SlideId], hidden: &[SlideId]) -> SlideshowDeck {
    SlideshowDeck::new(
        ids.iter()
            .map(|&id| {
                SlideshowSlide::new(
                    id,
                    hidden.contains(&id),
                    vec![format!("Public {id}")],
                    format!("{SECRET} {id}"),
                )
            })
            .collect(),
    )
}

fn attach(show: &mut SlideshowController, id: u64, primary: bool) {
    show.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(id),
        primary,
    });
}

fn start(ids: &[SlideId], hidden: &[SlideId]) -> SlideshowController {
    let mut show = SlideshowController::new(deck(ids, hidden), FocusTarget::new("editor"));
    attach(&mut show, 1, true);
    show.enter_fullscreen().unwrap();
    show
}

fn returning(target: ZoomTarget) -> ZoomLink {
    ZoomLink {
        target,
        return_to_zoom: true,
    }
}

fn assert_public(output: &SlideshowTransition, id: SlideId) {
    assert_eq!(output.audience_frames.len(), 1);
    let slide = output.audience_frames[0].slide().unwrap();
    assert_eq!(slide.slide_id, id);
    assert_eq!(slide.lines, [format!("Public {id}")]);
    assert!(!format!("{:?}", output.audience_frames).contains(SECRET));
}

#[test]
fn summary_to_section_to_slide_returns_to_exact_parent_then_hub() {
    let mut show = start(&[HUB, B, HIDDEN, A, C], &[HIDDEN]);
    let sections = [
        section("intro", &[HUB]),
        section("body", &[B, HIDDEN, A]),
        section("end", &[C]),
    ];
    let body = ZoomTarget::Section("body".into());
    let summary =
        SummaryZoom::new(HUB, vec![returning(ZoomTarget::Slide(C)), returning(body)]).unwrap();
    let tiles = summary.project(show.deck(), &sections).unwrap();
    assert_eq!(tiles[0].destination, Ok(C));
    assert_eq!(tiles[1].destination, Ok(B));
    let mut nav = ZoomNavigator::default();
    assert_public(
        &nav.select(&mut show, &sections, &summary, tiles[1].target)
            .unwrap(),
        B,
    );
    assert_public(
        &nav.handle_key(&mut show, &sections, PresentationKey::Space)
            .unwrap(),
        A,
    );
    assert_public(
        &nav.follow(&mut show, &sections, &returning(ZoomTarget::Slide(C)))
            .unwrap(),
        C,
    );
    assert_eq!(
        nav.return_stack()
            .iter()
            .map(|frame| frame.source)
            .collect::<Vec<_>>(),
        [HUB, A]
    );
    assert_public(&nav.advance(&mut show, &sections).unwrap(), A);
    assert_public(
        &nav.handle_key(&mut show, &sections, PresentationKey::PageDown)
            .unwrap(),
        HUB,
    );
    assert!(nav.return_stack().is_empty());
    assert_public(&nav.advance(&mut show, &sections).unwrap(), B);
}

#[test]
fn reordered_decks_resolve_old_tiles_and_nested_returns_by_id() {
    let mut nav = ZoomNavigator::default();
    let mut show = start(&[A, HUB, B, C], &[]);
    let summary = SummaryZoom::new(
        HUB,
        vec![
            returning(ZoomTarget::Section("topic".into())),
            returning(ZoomTarget::Slide(B)),
        ],
    )
    .unwrap();
    let old = [section("intro", &[A, HUB]), section("topic", &[B, C])];
    let tiles = summary.project(show.deck(), &old).unwrap();
    assert_eq!(tiles[0].destination, Ok(B));
    assert_public(
        &nav.follow(&mut show, &old, &returning(ZoomTarget::Summary(HUB)))
            .unwrap(),
        HUB,
    );

    // Replace the immutable deck at the same stable current slide.
    let mut show = start(&[C, B, HUB, A], &[]);
    show.jump_to(2).unwrap();
    let new = [
        section("topic", &[C, B]),
        section("hub", &[HUB]),
        section("intro", &[A]),
    ];
    assert_public(
        &nav.select(&mut show, &new, &summary, tiles[0].target)
            .unwrap(),
        C,
    );
    assert_public(&nav.back(&mut show).unwrap(), HUB);
    let mut show = start(&[HUB, A, C, B], &[]);
    assert_public(
        &nav.select(&mut show, &[], &summary, tiles[1].target)
            .unwrap(),
        B,
    );
    let mut show = start(&[B, C, A, HUB], &[]);
    assert_public(&nav.back(&mut show).unwrap(), HUB);
    assert_public(&nav.advance(&mut show, &[]).unwrap(), A);
}

#[test]
fn snapshot_edits_revalidate_previously_visible_tiles_and_section_order() {
    let mut snapshot = PresentationSnapshot {
        slides: [HUB, A, B, C]
            .into_iter()
            .enumerate()
            .map(|(index, id)| SlideSnapshot {
                index,
                id,
                hidden: false,
                part: format!("ppt/slides/slide{}.xml", index + 1),
                shapes: vec![],
                transition: None,
                animations: Default::default(),
            })
            .collect(),
        sections: vec![section("intro", &[HUB]), section("body", &[A, B, C])],
        theme_sha256: vec![],
        revision: 0,
        can_undo: false,
        can_redo: false,
    };
    let summary = SummaryZoom::new(
        HUB,
        vec![
            returning(ZoomTarget::Slide(A)),
            returning(ZoomTarget::Section("body".into())),
        ],
    )
    .unwrap();
    let tiles = summary
        .project(&SlideshowDeck::from_snapshot(&snapshot), &snapshot.sections)
        .unwrap();
    assert!(tiles.iter().all(|tile| tile.destination == Ok(A)));

    snapshot.slides[1].hidden = true;
    snapshot.slides.swap(2, 3);
    snapshot.sections[1].slide_ids.swap(1, 2);
    let mut show = SlideshowController::from_snapshot(&snapshot, FocusTarget::new("editor"));
    let mut nav = ZoomNavigator::default();
    let sections = &snapshot.sections;
    nav.handle_key(&mut show, sections, PresentationKey::F5)
        .unwrap();
    assert_eq!(
        nav.select(&mut show, sections, &summary, tiles[0].target),
        Err(ZoomError::HiddenSlide(A))
    );
    nav.select(&mut show, sections, &summary, tiles[1].target)
        .unwrap();
    assert_eq!(show.current_slide_id(), Some(C));
    nav.advance(&mut show, sections).unwrap();
    assert_eq!(show.current_slide_id(), Some(B));
    nav.handle_key(&mut show, sections, PresentationKey::Home)
        .unwrap();
    assert_eq!(show.current_slide_id(), Some(HUB));
    assert!(nav.return_stack().is_empty());
}

#[test]
fn broken_tiles_keep_their_slots_and_never_fall_through() {
    let mut show = start(&[HUB, HIDDEN, C], &[HIDDEN]);
    let sections = [
        section("hub", &[HUB]),
        section("hidden", &[HIDDEN]),
        section("empty", &[]),
        section("end", &[C]),
    ];
    let summary = SummaryZoom::new(
        HUB,
        vec![
            returning(ZoomTarget::Slide(HIDDEN)),
            returning(ZoomTarget::Slide(A)),
            returning(ZoomTarget::Section("gone".into())),
            returning(ZoomTarget::Section("hidden".into())),
            returning(ZoomTarget::Section("empty".into())),
            returning(ZoomTarget::Summary(B)),
            returning(ZoomTarget::Slide(C)),
        ],
    )
    .unwrap();
    let tiles = summary.project(show.deck(), &sections).unwrap();
    let errors = [
        ZoomError::HiddenSlide(HIDDEN),
        ZoomError::MissingSlide(A),
        ZoomError::MissingSection("gone".into()),
        ZoomError::NoVisibleSectionSlides("hidden".into()),
        ZoomError::NoVisibleSectionSlides("empty".into()),
        ZoomError::MissingSlide(B),
    ];
    assert_eq!(tiles.len(), errors.len() + 1);
    let mut nav = ZoomNavigator::default();
    for (tile, error) in tiles.iter().zip(errors) {
        assert_eq!(tile.destination, Err(error.clone()));
        assert_eq!(
            nav.select(&mut show, &sections, &summary, tile.target),
            Err(error)
        );
        assert_eq!(show.current_slide_id(), Some(HUB));
        assert!(nav.return_stack().is_empty());
    }
    assert_eq!(
        nav.select(&mut show, &sections, &summary, &ZoomTarget::Slide(B)),
        Err(ZoomError::UnlistedTarget)
    );
    assert_public(
        &nav.select(&mut show, &sections, &summary, &ZoomTarget::Slide(C))
            .unwrap(),
        C,
    );
    assert_eq!(
        nav.select(&mut show, &sections, &summary, &ZoomTarget::Slide(C)),
        Err(ZoomError::WrongSummary {
            expected: HUB,
            current: C
        })
    );
}

#[test]
fn hidden_section_edges_do_not_change_return_boundary() {
    let mut show = start(&[HUB, HIDDEN, B, C, A], &[HIDDEN, C]);
    let sections = [
        section("hub", &[HUB]),
        section("body", &[HIDDEN, B, C]),
        section("end", &[A]),
    ];
    let mut nav = ZoomNavigator::default();
    assert_public(
        &nav.follow(
            &mut show,
            &sections,
            &returning(ZoomTarget::Section("body".into())),
        )
        .unwrap(),
        B,
    );
    assert_public(&nav.advance(&mut show, &sections).unwrap(), HUB);
}

#[test]
fn missing_or_hidden_return_source_is_atomic_and_escape_still_works() {
    for (ids, hidden, error) in [
        (vec![A, B], vec![], ZoomError::MissingSlide(HUB)),
        (vec![A, HUB, B], vec![HUB], ZoomError::HiddenSlide(HUB)),
    ] {
        let mut show = start(&[HUB, A, B], &[]);
        let mut nav = ZoomNavigator::default();
        nav.follow(&mut show, &[], &returning(ZoomTarget::Slide(A)))
            .unwrap();
        let before = nav.clone();
        let mut show = start(&ids, &hidden);
        assert_eq!(nav.advance(&mut show, &[]), Err(error.clone()));
        assert_eq!(nav.back(&mut show), Err(error));
        assert_eq!(nav, before);
        assert_eq!(show.current_slide_id(), Some(A));
        let exit = nav
            .handle_key(&mut show, &[], PresentationKey::Escape)
            .unwrap();
        assert_eq!(exit.exit_reason, Some(ExitReason::Escape));
        assert_eq!(exit.focus_restored, Some(FocusTarget::new("editor")));
        assert!(nav.return_stack().is_empty());
    }
}

#[test]
fn stale_membership_and_external_jumps_cannot_redirect_returns() {
    let mut show = start(&[HUB, A, B], &[]);
    let mut nav = ZoomNavigator::default();
    let sections = [section("hub", &[HUB]), section("body", &[A, B])];
    nav.follow(
        &mut show,
        &sections,
        &returning(ZoomTarget::Section("body".into())),
    )
    .unwrap();
    let before = nav.clone();
    let changed = [section("hub", &[HUB, A]), section("body", &[B])];
    assert_eq!(
        nav.advance(&mut show, &changed),
        Err(ZoomError::OutsideTarget(A))
    );
    assert_eq!(
        nav.advance(&mut show, &[]),
        Err(ZoomError::MissingSection("body".into()))
    );
    show.next_slide().unwrap();
    assert_eq!(nav.back(&mut show), Err(ZoomError::OutsideTarget(B)));
    assert_eq!(nav, before);
    assert_eq!(show.current_slide_id(), Some(B));
}

#[test]
fn ambiguous_ids_and_invalid_partitions_fail_closed() {
    let summary =
        SummaryZoom::new(HUB, vec![returning(ZoomTarget::Section("body".into()))]).unwrap();
    assert_eq!(
        summary.project(&deck(&[HUB, A, A], &[]), &[]),
        Err(ZoomError::DuplicateSlide(A))
    );
    let deck = deck(&[HUB, A], &[]);
    for (sections, error) in [
        (
            vec![section("body", &[HUB]), section("body", &[A])],
            ZoomError::DuplicateSection("body".into()),
        ),
        (
            vec![section("body", &[A, HUB])],
            ZoomError::InvalidSectionOrder,
        ),
        (
            vec![section("body", &[HUB])],
            ZoomError::InvalidSectionOrder,
        ),
        (vec![section("body", &[HUB, B])], ZoomError::MissingSlide(B)),
    ] {
        assert_eq!(summary.project(&deck, &sections), Err(error));
    }
    let mut anonymous = section("body", &[HUB, A]);
    anonymous.id = None;
    anonymous.name = "body".into();
    assert_eq!(
        summary.project(&deck, &[anonymous]).unwrap()[0].destination,
        Err(ZoomError::MissingSection("body".into()))
    );
}

#[test]
fn one_way_jump_clears_history_only_on_success() {
    let mut show = start(&[HUB, A, B, C], &[]);
    let mut nav = ZoomNavigator::default();
    let first = returning(ZoomTarget::Slide(A));
    nav.follow(&mut show, &[], &first).unwrap();
    let before = nav.clone();
    assert!(nav.follow(&mut show, &[], &first).unwrap().is_empty());
    let mut link = ZoomLink {
        target: ZoomTarget::Slide(HIDDEN),
        return_to_zoom: false,
    };
    assert_eq!(
        nav.follow(&mut show, &[], &link),
        Err(ZoomError::MissingSlide(HIDDEN))
    );
    assert_eq!(nav, before);
    link.target = ZoomTarget::Slide(B);
    assert_public(&nav.follow(&mut show, &[], &link).unwrap(), B);
    assert!(nav.return_stack().is_empty());
    assert_public(&nav.advance(&mut show, &[]).unwrap(), C);
}

#[test]
fn keyboard_back_pops_one_level_and_escape_exits_all_levels() {
    let mut show = start(&[HUB, B, C, A], &[]);
    let mut nav = ZoomNavigator::default();
    let first = returning(ZoomTarget::Slide(A));
    let nested = returning(ZoomTarget::Slide(B));
    nav.follow(&mut show, &[], &first).unwrap();
    nav.follow(&mut show, &[], &nested).unwrap();
    assert_public(
        &nav.handle_key(&mut show, &[], PresentationKey::ArrowLeft)
            .unwrap(),
        A,
    );
    assert_eq!(nav.return_stack().len(), 1);
    assert_public(
        &nav.handle_key(&mut show, &[], PresentationKey::PageUp)
            .unwrap(),
        HUB,
    );
    assert_eq!(
        nav.back(&mut show).unwrap().exit_reason,
        Some(ExitReason::ExitRequested)
    );
    assert_eq!(
        nav.follow(&mut show, &[], &first),
        Err(ZoomError::Slideshow(SlideshowError::NotPresenting))
    );
    nav.handle_key(&mut show, &[], PresentationKey::F5).unwrap();
    nav.follow(&mut show, &[], &first).unwrap();
    nav.follow(&mut show, &[], &nested).unwrap();
    let exit = nav
        .handle_key(&mut show, &[], PresentationKey::Escape)
        .unwrap();
    assert_eq!(exit.exit_reason, Some(ExitReason::Escape));
    assert!(exit.audience_frames.iter().all(|frame| frame.is_blank()));
    assert!(exit.presenter_frames.is_empty());
    assert!(nav.return_stack().is_empty());
    assert_eq!(show.current_slide_id(), None);
    assert_eq!(
        nav.back(&mut show),
        Err(ZoomError::Slideshow(SlideshowError::NotPresenting))
    );
}

#[test]
fn nested_cycles_stop_at_limit_and_can_be_cleared() {
    let mut show = start(&[HUB, A], &[]);
    let mut nav = ZoomNavigator::default();
    let mut next = A;
    for _ in 0..MAX_ZOOM_DEPTH {
        nav.follow(&mut show, &[], &returning(ZoomTarget::Slide(next)))
            .unwrap();
        next = if next == A { HUB } else { A };
    }
    let before = nav.clone();
    let id = show.current_slide_id();
    assert_eq!(
        nav.follow(&mut show, &[], &returning(ZoomTarget::Slide(next))),
        Err(ZoomError::StackFull)
    );
    assert_eq!(show.current_slide_id(), id);
    assert_eq!(nav, before);
    nav.clear();
    assert!(nav.return_stack().is_empty());
    assert_eq!(show.current_slide_id(), id);
}

#[test]
fn summary_and_deck_limits_are_checked_before_navigation() {
    let link = returning(ZoomTarget::Slide(A));
    assert_eq!(SummaryZoom::new(HUB, vec![]), Err(ZoomError::EmptySummary));
    assert_eq!(
        SummaryZoom::new(HUB, vec![link.clone(); 2]),
        Err(ZoomError::DuplicateTarget)
    );
    assert_eq!(
        SummaryZoom::new(HUB, vec![link.clone(); MAX_ZOOM_ITEMS + 1]),
        Err(ZoomError::ItemLimit)
    );
    for id in [" ".into(), "x".repeat(MAX_SECTION_ID_BYTES + 1)] {
        assert_eq!(
            SummaryZoom::new(HUB, vec![returning(ZoomTarget::Section(id))]),
            Err(ZoomError::InvalidSectionId)
        );
    }
    let summary = SummaryZoom::new(HUB, vec![link]).unwrap();
    assert_eq!(
        summary.project(&deck(&vec![HUB; MAX_ZOOM_ITEMS + 1], &[]), &[]),
        Err(ZoomError::ItemLimit)
    );
    assert_eq!(
        summary.project(
            &deck(&[HUB], &[]),
            &vec![section("id", &[]); MAX_ZOOM_ITEMS + 1]
        ),
        Err(ZoomError::ItemLimit)
    );
}

#[test]
fn notes_remain_presenter_only_across_zoom_return_and_display_swap() {
    let mut show = SlideshowController::new(deck(&[HUB, A, B], &[]), FocusTarget::new("private"));
    attach(&mut show, 1, true);
    attach(&mut show, 2, false);
    show.enter_fullscreen().unwrap();
    let summary = SummaryZoom::new(HUB, vec![returning(ZoomTarget::Slide(B))]).unwrap();
    let tiles = summary.project(show.deck(), &[]).unwrap();
    let mut nav = ZoomNavigator::default();
    let jump = nav
        .select(&mut show, &[], &summary, tiles[0].target)
        .unwrap();
    assert!(!format!("{tiles:?} {nav:?}").contains(SECRET));
    let back = nav.back(&mut show).unwrap();
    for (output, id) in [(jump, B), (back, HUB)] {
        assert_public(&output, id);
        assert_eq!(output.audience_frames[0].destination().id(), DisplayId(2));
        assert_eq!(output.presenter_frames.len(), 1);
        assert_eq!(output.presenter_frames[0].destination().id(), DisplayId(1));
        assert_eq!(
            output.presenter_frames[0].speaker_notes().as_str(),
            format!("{SECRET} {id}")
        );
    }
    let swap = show.handle_display_event(DisplayEvent::PrimaryDisplaySwapped {
        new_primary: DisplayId(2),
    });
    assert_eq!(swap.audience_frames.len(), 2);
    assert!(swap.audience_frames.iter().all(|frame| frame.is_blank()));
    assert_ne!(
        swap.audience_frames[0].destination(),
        swap.audience_frames[1].destination()
    );
    assert!(swap.presenter_frames.is_empty());
    let shielded = nav
        .select(&mut show, &[], &summary, tiles[0].target)
        .unwrap();
    assert!(matches!(shielded.layout, OutputLayout::Shielded { .. }));
    assert!(shielded.is_empty());
    assert!(!format!("{shielded:?} {nav:?}").contains(SECRET));
    let mut single = start(&[HUB, B], &[]);
    let jump = ZoomNavigator::default()
        .select(&mut single, &[], &summary, tiles[0].target)
        .unwrap();
    assert_public(&jump, B);
    assert!(jump.presenter_frames.is_empty());
}
