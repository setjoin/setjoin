//! In-memory E07 (#1111) and E09 (#1112) flows on the same saved page.

use setjoin_notes::attach_quota_guard::Scope;
use setjoin_notes::audio_marks::{self, AudioError, MediaId, MediaState, NoteAnchor, Recording};
use setjoin_notes::canvas::{self, Block, Canvas, Content, Layout, Link, Rect, Source, Viewport};
use setjoin_notes::hierarchy_cycle_guard::OwnerScope;
use setjoin_notes::ink_stroke_model::OwnerOnly;
use setjoin_notes::note_audio_anchor::{
    BlockState, BrokenAnchor, NoteAnchors, NoteSnapshot, Playback, Recording as Clip,
    SeekObservation, Timestamp, Trim,
};
use setjoin_notes::note_canvas_layout::{CanvasObject, Content as ObjectContent, PrintItem};
use setjoin_notes::print_layout_plan::{
    plan_print_layout, Audience, Fragment, Item, Margins, PageSetup, PlanError, PrintPage,
};
use setjoin_notes::stage_b_guard::{validate_print_layout, BoundsError};

const SCOPE: Scope = Scope {
    owner: OwnerScope {
        tenant: 1,
        owner: 2,
    },
    notebook_id: [3; 16],
    page_id: [4; 16],
};
const PAGE: Source = Source::PrivateOriginal(SCOPE.page_id);
const MEDIA: MediaId = [5; 16];
// The note and mail reference deliberately share ID bytes across namespaces.
const NOTE: NoteAnchor = NoteAnchor::PrivateOriginal([6; 16]);
const MAIL: NoteAnchor = NoteAnchor::EmailReference([6; 16]);
const OWNER: Audience = Audience::Owner(OwnerOnly);
// A 100 by 100 point body with distinct left and bottom offsets.
const PAPER: PageSetup = PageSetup {
    width: 130.0,
    height: 140.0,
    margins: Margins {
        left: 10.0,
        right: 20.0,
        top: 15.0,
        bottom: 25.0,
    },
};

fn rect<T>(x: T, y: T, width: T, height: T) -> Rect<T> {
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn canvas() -> Canvas {
    Canvas::open(Layout {
        page: PAGE,
        viewport: Viewport::default(),
        blocks: vec![
            Block {
                id: 42,
                source: Source::PrivateOriginal([6; 16]),
                bounds: rect(80, 90, 40, 30),
                layer: 2,
                link: Some(Link::Block(7)),
            },
            Block {
                id: 7,
                source: Source::EmailReference([6; 16]),
                bounds: rect(4, 100, 50, 12),
                layer: 1,
                link: None,
            },
        ],
    })
    .expect("valid page with a forward link")
}

struct Viewer {
    note: Content,
    mail: Option<Content>,
    media: MediaState,
}

fn viewer() -> Viewer {
    Viewer {
        note: Content::Text("Decision".into()),
        mail: Some(Content::Text("Invitation".into())),
        media: MediaState::Playable,
    }
}

impl canvas::Access for Viewer {
    fn can_read_page(&self, page: Source) -> bool {
        page == PAGE
    }

    fn resolve(&self, source: Source) -> Option<&Content> {
        match source {
            Source::PrivateOriginal(id) if id == [6; 16] => Some(&self.note),
            Source::EmailReference(id) if id == [6; 16] => self.mail.as_ref(),
            _ => None,
        }
    }
}

impl audio_marks::Access for Viewer {
    fn visible_text(&self, anchor: NoteAnchor) -> Option<&str> {
        let source = match anchor {
            NoteAnchor::PrivateOriginal(id) => Source::PrivateOriginal(id),
            NoteAnchor::EmailReference(id) => Source::EmailReference(id),
            NoteAnchor::SharedCopy(id) => Source::SharedCopy(id),
        };
        match canvas::Access::resolve(self, source)? {
            Content::Text(text) => Some(text),
            _ => None,
        }
    }

    fn media_state(&self, media: MediaId) -> MediaState {
        assert_eq!(media, MEDIA);
        self.media
    }

    fn has_recording_consent(&self, media: MediaId) -> bool {
        media == MEDIA
    }
}

#[test]
fn reopened_canvas_clips_at_both_margins_and_keeps_reading_order_across_sheets() {
    let viewer = viewer();
    let mut page = canvas();
    page.set_viewport(Viewport {
        zoom_percent: 175,
        pan_x: -300,
        pan_y: 55,
    })
    .unwrap();
    let page = Canvas::open(page.snapshot()).unwrap();
    let layout = page.snapshot();
    let pages = plan_print_layout(&layout, &viewer, None, &[], PAPER, OWNER).unwrap();
    let first = Fragment {
        item: Item::Text(42),
        clip: rect(90.0, 25.0, 20.0, 10.0),
    };
    let continuation = Fragment {
        item: Item::Text(42),
        clip: rect(90.0, 105.0, 20.0, 20.0),
    };
    let mail = Fragment {
        item: Item::Text(7),
        clip: rect(14.0, 113.0, 50.0, 12.0),
    };
    assert_eq!(
        pages,
        [
            PrintPage {
                canvas_top: 0.0,
                canvas_bottom: 100.0,
                fragments: vec![first],
            },
            PrintPage {
                canvas_top: 100.0,
                canvas_bottom: 200.0,
                fragments: vec![continuation, mail],
            },
        ]
    );
    let shared = plan_print_layout(&layout, &viewer, None, &[], PAPER, Audience::Shared).unwrap();
    assert_eq!(shared.len(), 2);
    assert_eq!(shared[0].fragments, [first]);
    assert_eq!(shared[1].fragments, [continuation]);
}

#[test]
fn preflight_and_planner_agree_at_the_last_printable_point() {
    let viewer = viewer();
    let mut page = canvas();
    page.move_block(7, 4, 12_788).unwrap();
    let layout = page.snapshot();
    let objects: Vec<_> = layout
        .blocks
        .iter()
        .map(|block| {
            let b = block.bounds;
            CanvasObject {
                id: block.id,
                bounds: rect(b.x.into(), b.y.into(), b.width.into(), b.height.into()),
                z_order: block.layer,
                content: ObjectContent::Text,
            }
        })
        .collect();
    let bounds = rect(0.0, 0.0, 120.0, 12_800.0);
    let preflight = |setup| validate_print_layout(bounds, &objects, &[], setup);
    let plan = |setup| plan_print_layout(&layout, &viewer, None, &[], setup, OWNER);
    assert_eq!(
        preflight(PAPER).unwrap(),
        [
            PrintItem {
                object_id: 42,
                page_number: None,
            },
            PrintItem {
                object_id: 7,
                page_number: None,
            },
        ]
    );
    let pages = plan(PAPER).unwrap();
    assert_eq!(pages.len(), 128);
    assert!(pages[2..127].iter().all(|sheet| sheet.fragments.is_empty()));
    assert_eq!(
        pages[127].fragments,
        [Fragment {
            item: Item::Text(7),
            clip: rect(14.0, 25.0, 50.0, 12.0),
        }]
    );

    let mut smaller = PAPER;
    smaller.margins.top += 1.0;
    assert_eq!(
        preflight(smaller),
        Err(BoundsError::Print(PlanError::PageLimit))
    );
    assert_eq!(plan(smaller), Err(PlanError::PageLimit));
    smaller.margins.top = 115.0;
    assert_eq!(
        preflight(smaller),
        Err(BoundsError::Print(PlanError::InvalidMargins))
    );
    assert_eq!(plan(smaller), Err(PlanError::InvalidMargins));
}

fn recorded(viewer: &Viewer) -> Result<Recording, AudioError> {
    let mut audio = Recording::start(MEDIA, viewer)?;
    audio.capture(1_250, viewer)?;
    audio.mark(NOTE, viewer)?;
    audio.capture(750, viewer)?;
    audio.mark(MAIL, viewer)?;
    Ok(audio.close().reopen())
}

fn snapshot(page: &Canvas, viewer: &Viewer, clip: Clip) -> NoteSnapshot {
    NoteSnapshot {
        scope: SCOPE,
        block_ids: page
            .export(viewer)
            .iter()
            .map(|item| item.block.id)
            .collect(),
        recordings: [(clip.recording_id, clip)].into(),
    }
}

#[test]
fn marks_follow_moved_blocks_and_trimmed_audio() -> Result<(), BrokenAnchor> {
    let viewer = viewer();
    let mut page = canvas();
    let mut audio = recorded(&viewer).unwrap();
    let clip = Clip {
        scope: SCOPE,
        recording_id: MEDIA,
        recording_sha256: [8; 32],
        duration_ms: audio.duration_ms(),
        deleted: false,
        trim: None,
    };
    let note = snapshot(&page, &viewer, clip);
    let mut anchors = NoteAnchors::new(SCOPE);
    let timestamp = Timestamp {
        recording_id: MEDIA,
        recording_sha256: clip.recording_sha256,
        offset_ms: audio.seek_to_note(NOTE, &viewer).unwrap(),
    };
    let end = Timestamp {
        offset_ms: audio.seek_to_note(MAIL, &viewer).unwrap(),
        ..timestamp
    };
    let decision = anchors.bind(SCOPE.owner, &note, 42, timestamp)?;
    let invitation = anchors.bind(SCOPE.owner, &note, 7, end)?;
    assert_eq!(decision.playback_ms, 1_250);
    assert_eq!(invitation.playback_ms, 2_000);
    assert_eq!(
        anchors.bind(SCOPE.owner, &note, 42, end),
        Err(BrokenAnchor::AlreadyBound)
    );

    page.move_block(7, 4, 10).unwrap();
    let page = Canvas::open(page.snapshot()).unwrap();
    let sheets = plan_print_layout(&page.snapshot(), &viewer, None, &[], PAPER, OWNER).unwrap();
    assert_eq!(
        sheets[0].fragments[0],
        Fragment {
            item: Item::Text(7),
            clip: rect(14.0, 103.0, 50.0, 12.0),
        }
    );
    let moved = snapshot(&page, &viewer, clip);
    assert_eq!(
        anchors.revalidate(SCOPE.owner, &moved)?,
        [
            BlockState {
                block_id: 42,
                anchor: Ok(decision),
            },
            BlockState {
                block_id: 7,
                anchor: Ok(invitation),
            },
        ]
    );

    let trimmed = snapshot(
        &page,
        &viewer,
        Clip {
            trim: Some(Trim {
                start_ms: 500,
                duration_ms: 1_000,
            }),
            ..clip
        },
    );
    assert_eq!(
        anchors.revalidate(SCOPE.owner, &trimmed)?,
        [
            BlockState {
                block_id: 42,
                anchor: Ok(Playback {
                    timestamp,
                    playback_ms: 750,
                    duration_ms: 1_000,
                }),
            },
            BlockState {
                block_id: 7,
                anchor: Err(BrokenAnchor::TrimmedOut),
            },
        ]
    );
    let observed = SeekObservation {
        recording_id: MEDIA,
        recording_sha256: clip.recording_sha256,
        playback_ms: 745,
    };
    assert_eq!(
        anchors.validate_drift(SCOPE.owner, &trimmed, 42, observed, 5),
        Ok(5)
    );
    assert_eq!(
        anchors.validate_drift(SCOPE.owner, &trimmed, 42, observed, 4),
        Err(BrokenAnchor::DriftExceeded)
    );
    let replaced = SeekObservation {
        recording_sha256: [9; 32],
        ..observed
    };
    assert_eq!(
        anchors.validate_drift(SCOPE.owner, &trimmed, 42, replaced, 5),
        Err(BrokenAnchor::RecordingChanged)
    );
    Ok(())
}

#[test]
fn revoked_mail_disappears_from_links_print_and_playback_without_hiding_the_note() {
    let mut viewer = viewer();
    let mut page = canvas();
    page.move_block(7, 4, 300).unwrap();
    let layout = page.snapshot();
    let mut audio = recorded(&viewer).unwrap();
    assert_eq!(audio.seek_to_note(MAIL, &viewer), Ok(2_000));
    assert_eq!(
        page.locate(42, &viewer).unwrap().block.link,
        Some(Link::Block(7))
    );
    let print =
        |access: &Viewer| plan_print_layout(&layout, access, None, &[], PAPER, OWNER).unwrap();
    assert_eq!(print(&viewer).len(), 4);

    viewer.mail = None;
    assert_eq!(page.locate(42, &viewer).unwrap().block.link, None);
    assert!(page.locate(7, &viewer).is_none());
    assert_eq!(print(&viewer).len(), 2);
    assert_eq!(
        audio.seek_to_note(MAIL, &viewer),
        Err(AudioError::NoteUnavailable)
    );
    assert_eq!(audio.seek_to_note(NOTE, &viewer), Ok(1_250));

    viewer.media = MediaState::Revoked;
    assert_eq!(
        audio.seek_to_note(NOTE, &viewer),
        Err(AudioError::MediaRevoked)
    );
    assert_eq!(
        audio.visible_marks(&viewer),
        [audio_marks::VisibleMark {
            anchor: NOTE,
            text: "Decision",
            offset_ms: 1_250,
            playback: MediaState::Revoked,
        }]
    );
}
