//! D11 (#1105) exercises Zoom through the public slideshow and audience output.

use setjoin_presentation_format::{
    zoom::{
        SummaryZoom, ZoomError, ZoomLink, ZoomNavigator, ZoomReturn, ZoomTarget,
        MAX_SECTION_ID_BYTES, MAX_ZOOM_DEPTH, MAX_ZOOM_ITEMS,
    },
    AudienceContent, DisplayEvent, DisplayId, FocusTarget, PresentationKey, SectionSnapshot,
    ShieldReason, SlideId, SlideshowController, SlideshowDeck, SlideshowPhase, SlideshowSlide,
    SlideshowTransition,
};

fn start(ids: &[SlideId], hidden: &[SlideId]) -> SlideshowController {
    let slides = ids
        .iter()
        .map(|&id| SlideshowSlide::new(id, hidden.contains(&id), vec![id.to_string()], ""))
        .collect();
    let mut show = SlideshowController::new(SlideshowDeck::new(slides), FocusTarget::new("deck"));
    show.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(1),
        primary: true,
    });
    show.enter_fullscreen().unwrap();
    show
}

fn section(id: &str, slides: &[SlideId]) -> SectionSnapshot {
    SectionSnapshot {
        name: "Topic".into(),
        id: Some(id.into()),
        slide_ids: slides.to_vec(),
    }
}

fn returning(target: ZoomTarget) -> ZoomLink {
    ZoomLink {
        target,
        return_to_zoom: true,
    }
}

fn assert_slide(output: SlideshowTransition, id: SlideId, index: usize) {
    assert_eq!(output.current_slide, Some(index));
    assert_eq!(output.audience_frames.len(), 1);
    let slide = output.audience_frames[0].slide().unwrap();
    assert_eq!((slide.slide_id, slide.index), (id, index));
    assert_eq!(slide.lines, [id.to_string()]);
}

#[test]
fn last_tile_reaches_last_section_at_capacity_and_each_extra_item_is_rejected() {
    let ids: Vec<_> = (256..1256).map(SlideId).collect();
    assert_eq!(ids.len(), MAX_ZOOM_ITEMS);
    let mut show = start(&ids, &[]);
    let mut sections: Vec<_> = ids
        .iter()
        .map(|&id| section(&id.to_string(), &[id]))
        .collect();
    let links = ids
        .iter()
        .map(|id| returning(ZoomTarget::Section(id.to_string())))
        .collect();
    let summary = SummaryZoom::new(ids[0], links).unwrap();
    let tiles = summary.project(show.deck(), &sections).unwrap();
    assert_eq!(tiles.len(), MAX_ZOOM_ITEMS);
    for (tile, &id) in tiles.iter().zip(&ids) {
        assert_eq!(tile.destination, Ok(id));
    }

    let mut nav = ZoomNavigator::default();
    let target = tiles.last().unwrap().target;
    assert_slide(
        nav.select(&mut show, &sections, &summary, target).unwrap(),
        SlideId(1255),
        999,
    );
    let before = nav.clone();
    sections.push(section("extra", &[]));
    assert_eq!(nav.advance(&mut show, &sections), Err(ZoomError::ItemLimit));
    assert_eq!(nav, before);
    assert_eq!(show.current_slide_id(), Some(SlideId(1255)));
    sections.pop();
    assert_slide(nav.advance(&mut show, &sections).unwrap(), ids[0], 0);
    assert!(nav.return_stack().is_empty());

    let mut links = summary.items().to_vec();
    links.push(returning(ZoomTarget::Slide(ids[0])));
    assert_eq!(SummaryZoom::new(ids[0], links), Err(ZoomError::ItemLimit));
    let mut oversized = ids;
    oversized.push(SlideId(1256));
    let mut show = start(&oversized, &[]);
    let mut nav = ZoomNavigator::default();
    assert_eq!(
        nav.follow(&mut show, &[], &returning(ZoomTarget::Slide(SlideId(1256)))),
        Err(ZoomError::ItemLimit)
    );
    assert_eq!(show.current_index(), Some(0));
    assert!(nav.return_stack().is_empty());
}

#[test]
fn section_id_byte_limit_applies_to_authored_tiles_and_live_partitions() {
    let [hub, first, last] = [SlideId(970), SlideId(510), SlideId(280)];
    let mut show = start(&[hub, first, last], &[]);
    let id = "\u{00e9}".repeat(128);
    assert_eq!(id.len(), MAX_SECTION_ID_BYTES);
    let too_long = format!("{id}x");
    assert_eq!(
        SummaryZoom::new(hub, vec![returning(ZoomTarget::Section(too_long.clone()))]),
        Err(ZoomError::InvalidSectionId)
    );

    let topic = ZoomTarget::Section(id.clone());
    let summary = SummaryZoom::new(hub, vec![returning(topic.clone())]).unwrap();
    let mut sections = [section("intro", &[hub]), section(&id, &[first, last])];
    let mut nav = ZoomNavigator::default();
    assert_slide(
        nav.select(&mut show, &sections, &summary, &topic).unwrap(),
        first,
        1,
    );
    let before = nav.clone();
    sections[1].id = Some(too_long);
    assert_eq!(
        nav.advance(&mut show, &sections),
        Err(ZoomError::InvalidSectionId)
    );
    assert_eq!(show.current_slide_id(), Some(first));
    assert_eq!(nav, before);
    sections[1].id = Some(id);
    assert_slide(nav.advance(&mut show, &sections).unwrap(), last, 2);
    assert_slide(nav.advance(&mut show, &sections).unwrap(), hub, 0);
    assert!(nav.return_stack().is_empty());
}

#[test]
fn full_stack_accepts_self_jump_rejects_overflow_and_unwinds_every_source() {
    let ids: Vec<_> = (400..434).map(SlideId).collect();
    let mut show = start(&ids, &[]);
    let mut nav = ZoomNavigator::default();
    // Jump to the end and work backwards, leaving index 1 for the overflow.
    let mut route = vec![0];
    route.extend((2..ids.len()).rev());
    for (depth, &index) in route.iter().enumerate().skip(1) {
        let link = returning(ZoomTarget::Summary(ids[index]));
        assert_slide(
            nav.follow(&mut show, &[], &link).unwrap(),
            ids[index],
            index,
        );
        assert_eq!(nav.return_stack().len(), depth);
    }
    assert_eq!(nav.return_stack().len(), MAX_ZOOM_DEPTH);
    let full = nav.clone();
    let here = returning(ZoomTarget::Slide(ids[2]));
    assert!(nav.follow(&mut show, &[], &here).unwrap().is_empty());
    assert_eq!(nav, full);
    let overflow = returning(ZoomTarget::Slide(ids[1]));
    assert_eq!(
        nav.follow(&mut show, &[], &overflow),
        Err(ZoomError::StackFull)
    );
    assert_eq!(nav, full);
    assert_eq!(show.current_slide_id(), Some(ids[2]));

    for depth in (0..MAX_ZOOM_DEPTH).rev() {
        let index = route[depth];
        let output = if depth % 2 == 0 {
            nav.advance(&mut show, &[]).unwrap()
        } else {
            nav.handle_key(&mut show, &[], PresentationKey::PageUp)
                .unwrap()
        };
        assert_slide(output, ids[index], index);
        assert_eq!(nav.return_stack().len(), depth);
    }
    assert_slide(nav.advance(&mut show, &[]).unwrap(), ids[1], 1);
}

#[test]
fn nested_tiles_with_the_same_destination_keep_distinct_return_policies() {
    let [hub, menu, first, hidden, last, end] = [800, 640, 420, 530, 310, 900].map(SlideId);
    let mut show = start(&[hub, menu, first, hidden, last, end], &[hidden]);
    let sections = [
        section("intro", &[hub, menu]),
        section("topic", &[first, hidden, last]),
        section("closing", &[end]),
    ];
    let topic = ZoomTarget::Section("topic".into());
    let summary = SummaryZoom::new(
        menu,
        vec![
            returning(topic.clone()),
            returning(ZoomTarget::Summary(end)),
            ZoomLink {
                target: ZoomTarget::Slide(end),
                return_to_zoom: false,
            },
        ],
    )
    .unwrap();
    let tiles = summary.project(show.deck(), &sections).unwrap();
    assert_eq!(tiles[1].destination, Ok(end));
    assert_eq!(tiles[2].destination, Ok(end));
    let mut nav = ZoomNavigator::default();
    let open_menu = returning(ZoomTarget::Summary(menu));
    assert_slide(
        nav.follow(&mut show, &sections, &open_menu).unwrap(),
        menu,
        1,
    );
    assert_slide(
        nav.select(&mut show, &sections, &summary, tiles[0].target)
            .unwrap(),
        first,
        2,
    );
    assert_slide(
        nav.handle_key(&mut show, &sections, PresentationKey::ArrowRight)
            .unwrap(),
        last,
        4,
    );
    assert_eq!(
        nav.return_stack(),
        [
            ZoomReturn {
                source: hub,
                target: open_menu.target,
                current: menu,
            },
            ZoomReturn {
                source: menu,
                target: topic,
                current: last,
            },
        ]
    );
    assert_slide(nav.advance(&mut show, &sections).unwrap(), menu, 1);

    // Both tiles reach the same slide, but only the summary tile returns.
    assert_slide(
        nav.select(&mut show, &sections, &summary, tiles[1].target)
            .unwrap(),
        end,
        5,
    );
    assert_slide(nav.advance(&mut show, &sections).unwrap(), menu, 1);
    assert_eq!(nav.return_stack().len(), 1);
    assert_slide(
        nav.select(&mut show, &sections, &summary, tiles[2].target)
            .unwrap(),
        end,
        5,
    );
    assert!(nav.return_stack().is_empty());
    let black = nav.advance(&mut show, &sections).unwrap();
    assert_eq!(black.phase, SlideshowPhase::EndOfShow);
    assert_eq!(show.current_slide_id(), None);
    assert_eq!(black.audience_frames.len(), 1);
    assert_eq!(
        black.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::EndOfShow)
    );
    assert!(black.presenter_frames.is_empty());
    assert_eq!(black.focus_restored, None);
    assert_slide(
        nav.handle_key(&mut show, &sections, PresentationKey::PageUp)
            .unwrap(),
        end,
        5,
    );
    assert!(nav.return_stack().is_empty());
    assert_slide(
        nav.handle_key(&mut show, &sections, PresentationKey::PageUp)
            .unwrap(),
        last,
        4,
    );
}

#[test]
fn end_at_last_visible_slide_drops_returns_even_without_a_redraw() {
    let [first, middle, last, hidden] = [620, 410, 800, 350].map(SlideId);
    let mut show = start(&[first, middle, last, hidden], &[hidden]);
    let mut nav = ZoomNavigator::default();
    let jump = returning(ZoomTarget::Slide(last));
    assert_slide(nav.follow(&mut show, &[], &jump).unwrap(), last, 2);
    assert_eq!(nav.return_stack().len(), 1);

    let end = nav
        .handle_key(&mut show, &[], PresentationKey::End)
        .unwrap();
    assert!(end.is_empty());
    assert_eq!(show.current_slide_id(), Some(last));
    assert!(nav.return_stack().is_empty());
    assert_slide(
        nav.handle_key(&mut show, &[], PresentationKey::ArrowLeft)
            .unwrap(),
        middle,
        1,
    );
}
