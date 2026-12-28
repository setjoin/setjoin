//! D18 (#1108) format boundary. The office broadcast owns viewer admission.
//! Each local playback session receives only the projected audience slides.

use std::collections::BTreeMap;

use setjoin_presentation_format::{
    courseware::MAX_TEXT_BYTES,
    master_layout_bind::Part,
    master_theme::{LayoutId, MasterId, Slide, SlideLayout, SlideMaster, ThemeId},
    playback_guard::{DeckScope, Grant, GuardError, Playback, Scoped},
    presenter_notes_isolator::{project_presenter, ProjectionError, ProjectionRole},
    review::{Anchor, Comment, CommentThread, Stamp},
    AudienceContent, AudienceSlide, DisplayEvent, DisplayId, FocusTarget, ShieldReason, SlideId,
    SlideshowController, SlideshowDeck, SlideshowError, SlideshowSlide, SlideshowTransition,
};

const SCOPE: DeckScope = DeckScope {
    tenant_id: 11,
    owner_id: 22,
    deck_id: 33,
    generation: 4,
};
const GRANT: Grant = Grant {
    scope: SCOPE,
    actor_id: SCOPE.owner_id,
    destination: ProjectionRole::Audience,
};

fn scoped<T>(value: T) -> Scoped<T> {
    Scoped {
        scope: SCOPE,
        value,
    }
}

fn deck() -> SlideshowDeck {
    SlideshowDeck::new(vec![
        SlideshowSlide::new(SlideId(300), false, vec!["Agenda".into()], "Welcome guests"),
        SlideshowSlide::new(SlideId(257), true, vec!["Draft".into()], "Internal figures"),
        SlideshowSlide::new(SlideId(280), false, vec!["Results".into()], "Pause here"),
        SlideshowSlide::new(
            SlideId(256),
            false,
            vec!["Questions".into()],
            "Invite panel",
        ),
    ])
}

fn review(text: &str) -> BTreeMap<u32, CommentThread> {
    let author = Stamp {
        actor: "editor".into(),
        date: "2026-12-01".into(),
    };
    BTreeMap::from([(
        1,
        CommentThread {
            anchor: Anchor {
                slide: SlideId(257),
                object: None,
                position: None,
            },
            messages: vec![Comment {
                parent: None,
                author: author.clone(),
                edited: None,
                text: text.into(),
            }],
            resolved_by: Some(author),
        },
    )])
}

fn project(
    deck: &SlideshowDeck,
    threads: Scoped<&BTreeMap<u32, CommentThread>>,
    grant: Option<Grant>,
) -> Result<Vec<AudienceSlide>, GuardError> {
    let master = SlideMaster::new(MasterId(1), "Master", ThemeId(1));
    let layout = SlideLayout::new(LayoutId(1), "Layout", master.id);
    let slides = [
        Slide::new(SlideId(300), "intro", layout.id),
        Slide::new(SlideId(257), "draft", layout.id).with_hidden(true),
        Slide::new(SlideId(280), "results", layout.id),
        Slide::new(SlideId(256), "closing", layout.id),
    ];
    let mut parts = vec![
        scoped(("master", Part::Master(&master))),
        scoped((
            "layout",
            Part::Layout {
                layout: &layout,
                master: "master",
                show_master_sp: None,
            },
        )),
    ];
    for slide in &slides {
        parts.push(scoped((
            slide.name.as_str(),
            Part::Slide {
                slide,
                layout: "layout",
                show_master_sp: None,
            },
        )));
    }
    Playback {
        scope: SCOPE,
        deck,
        parts: &parts,
        threads,
        summaries: &[],
        sections: &[],
        media: &[],
    }
    .validate_and_project(grant)
}

fn assert_view(step: &SlideshowTransition, display: DisplayId, expected: &AudienceSlide) {
    assert!(step.presenter_frames.is_empty());
    assert_eq!(step.audience_frames.len(), 1);
    let frame = &step.audience_frames[0];
    assert_eq!(frame.destination().id(), display);
    assert_eq!(frame.slide(), Some(expected));
}

fn viewer(public: &[AudienceSlide], display: DisplayId) -> SlideshowController {
    let slides = public
        .iter()
        .map(|s| SlideshowSlide::new(s.slide_id, false, s.lines.clone(), ""))
        .collect();
    let mut show = SlideshowController::new(SlideshowDeck::new(slides), FocusTarget::new("viewer"));
    show.handle_display_event(DisplayEvent::DisplayAttached {
        display,
        primary: true,
    });
    assert_view(&show.enter_fullscreen().unwrap(), display, &public[0]);
    show
}

#[test]
fn local_browsing_and_exit_leave_the_presenter_and_other_viewer_in_place() {
    let deck = deck();
    let public = project(&deck, scoped(&review("Check totals")), Some(GRANT)).unwrap();
    assert_eq!(
        public,
        [(300, "Agenda"), (280, "Results"), (256, "Questions")]
            .into_iter()
            .enumerate()
            .map(|(index, (id, line))| AudienceSlide {
                index,
                slide_id: SlideId(id),
                lines: vec![line.into()],
            })
            .collect::<Vec<_>>()
    );

    let mut host = SlideshowController::new(deck, FocusTarget::new("presenter"));
    for (display, primary) in [(DisplayId(3), true), (DisplayId(4), false)] {
        host.handle_display_event(DisplayEvent::DisplayAttached { display, primary });
    }
    host.enter_fullscreen().unwrap();
    let mut local = viewer(&public, DisplayId(1));
    let mut follower = viewer(&public, DisplayId(2));
    assert_view(&local.jump_to(2).unwrap(), DisplayId(1), &public[2]);
    assert_eq!(host.current_slide_id(), Some(SlideId(300)));
    assert_eq!(follower.current_slide_id(), Some(SlideId(300)));

    // The presenter's source position 2 is visible position 1 for both viewers.
    let advance = host.next_slide().unwrap();
    let presenter = &advance.presenter_frames[0];
    assert_eq!(presenter.destination().id(), DisplayId(3));
    assert_eq!(presenter.speaker_notes().as_str(), "Pause here");
    let source = advance.audience_frames[0].slide().unwrap();
    assert_eq!(source.index, 2);
    assert_eq!(source, presenter.current_slide());
    let current = public
        .iter()
        .find(|s| s.slide_id == source.slide_id)
        .unwrap();
    assert_eq!(current.index, 1);
    assert_eq!(current.lines, source.lines);
    assert_view(
        &follower.jump_to(current.index).unwrap(),
        DisplayId(2),
        current,
    );
    assert_eq!(
        local.jump_to(3),
        Err(SlideshowError::SlideIndexOutOfRange {
            index: 3,
            slides: 3
        })
    );
    assert_eq!(local.current_slide_id(), Some(SlideId(256)));
    assert_view(
        &local.jump_to(current.index).unwrap(),
        DisplayId(1),
        current,
    );

    let exit = local.exit_fullscreen().unwrap();
    assert!(exit.presenter_frames.is_empty());
    assert_eq!(exit.audience_frames.len(), 1);
    assert_eq!(exit.audience_frames[0].destination().id(), DisplayId(1));
    assert_eq!(
        exit.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::ExitedSlideshow)
    );
    assert_eq!(local.next_slide(), Err(SlideshowError::NotPresenting));
    assert_eq!(host.current_slide_id(), Some(SlideId(280)));
    assert_eq!(follower.current_slide_id(), Some(SlideId(280)));
    assert_view(&follower.next_slide().unwrap(), DisplayId(2), &public[2]);
}

#[test]
fn each_delivery_requires_a_current_owner_grant_and_matching_review_scope() {
    let deck = deck();
    let review = review("Check totals");
    let threads = scoped(&review);
    let deliver = |grant| project(&deck, threads, grant);
    let public = deliver(Some(GRANT)).unwrap();
    assert_eq!(public[1].slide_id, SlideId(280));
    assert_eq!(deliver(None), Err(GuardError::Denied));
    for grant in [
        Grant {
            actor_id: 23,
            ..GRANT
        },
        Grant {
            destination: ProjectionRole::Presenter,
            ..GRANT
        },
        Grant {
            destination: ProjectionRole::Denied,
            ..GRANT
        },
    ] {
        assert_eq!(deliver(Some(grant)), Err(GuardError::Denied));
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
            generation: 3,
            ..SCOPE
        },
    ] {
        assert_eq!(
            deliver(Some(Grant { scope, ..GRANT })),
            Err(GuardError::Denied)
        );
        assert_eq!(
            project(&deck, Scoped { scope, ..threads }, Some(GRANT)),
            Err(GuardError::Denied)
        );
    }
    assert_eq!(deliver(Some(GRANT)), Ok(public));
}

#[test]
fn resolved_review_text_split_across_visible_slides_withholds_the_whole_projection() {
    let deck = deck();
    let threads = review("AgendaResults");
    let private =
        project_presenter(ProjectionRole::Presenter, &deck, &threads, MAX_TEXT_BYTES).unwrap();
    assert!(private[1].hidden);
    assert_eq!(private[1].comments, ["AgendaResults"]);
    assert_eq!(private[1].notes.as_str(), "Internal figures");
    assert_eq!(
        project_presenter(ProjectionRole::Audience, &deck, &threads, MAX_TEXT_BYTES),
        Err(ProjectionError::Denied)
    );
    assert_eq!(
        project(&deck, scoped(&threads), Some(GRANT)),
        Err(GuardError::Projection(
            ProjectionError::PrivateTextCollision
        ))
    );
}
