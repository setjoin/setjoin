//! Synthetic SlideSet parity checks. The host supplies decoded captures and private
//! notes separately from the media-bearing PPTX. No native Office capture is implied.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use setjoin_presentation_format::{
    a11y_deck_audit::{audit_deck, AuditReport, Finding, Issue},
    courseware::MAX_TEXT_BYTES,
    embedded_media_guard::{inspect, Diagnostic, Report},
    master_layout_bind::Part,
    master_theme::{
        Geometry, LayoutId, LayoutPlaceholder, MasterId, MasterPlaceholder, PlaceholderId, Slide,
        SlideElement, SlideLayout, SlideMaster, ThemeId,
    },
    media::{self, MediaId},
    presenter_notes_isolator::{
        project_audience, project_presenter, ProjectionError, ProjectionRole,
    },
    slideset_compat_gate::{validate, Capture, CompatError, PlaybackTrace},
    AudienceContent, AudienceFrame, AudienceSlide, DisplayEvent, DisplayId, FocusTarget, ObjectId,
    OutputLayout, PlaceholderKind, PlaceholderRef, ReadOnlyCode, ShieldReason, SlideId,
    SlideTransition, SlideshowController, SlideshowDeck, SlideshowError, SlideshowSlide,
    SlideshowTransition, TransitionEffect, TransitionEvent, TransitionLayerKind,
    TransitionPlaybackMode,
};
use sha2::{Digest, Sha256};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

const PRESENTER: DisplayId = DisplayId(11);
const AUDIENCE: DisplayId = DisplayId(22);
const NOW: i64 = 1_800_000_000;
const BUILD: &str = "16.0.17932.21222";
const P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const P14: &str = "http://schemas.microsoft.com/office/powerpoint/2010/main";
const PAGES: [(SlideId, &str, bool); 3] = [
    (SlideId(300), "Overview", false),
    (SlideId(257), "Unpublished draft", true),
    (SlideId(280), "Next steps", false),
];
const NOTES: [&str; 3] = [
    "Cue the introduction",
    "Skip this draft",
    "Ask for questions",
];
const CLIP: MediaId = MediaId {
    slide: SlideId(300),
    object: ObjectId(3),
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Package {
    Clean,
    AccessibilityIssues,
    Autoplay,
    Orphan,
    BrokenLayout,
}

fn pptx(case: Package) -> Vec<u8> {
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let mut put = |name: &str, data: &[u8]| {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zip.start_file(name, options).unwrap();
        zip.write_all(data).unwrap();
    };
    let relationships =
        |body: &str| format!(r#"<Relationships xmlns="{REL}">{body}</Relationships>"#);
    let link = |id: &str, kind: &str, target: &str| {
        format!(r#"<Relationship Id="{id}" Type="{R}/{kind}" Target="{target}"/>"#)
    };

    put("[Content_Types].xml", br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
        <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
        <Default Extension="wav" ContentType="audio/wav"/></Types>"#);
    put(
        "_rels/.rels",
        relationships(&link("doc", "officeDocument", "ppt/presentation.xml")).as_bytes(),
    );
    put(
        "ppt/theme/theme1.xml",
        format!(
            r#"<a:theme xmlns:a="{A}"><a:themeElements><a:clrScheme/></a:themeElements></a:theme>"#
        )
        .as_bytes(),
    );
    put("ppt/slideMasters/slideMaster1.xml", format!(r#"<p:sldMaster xmlns:p="{P}" xmlns:a="{A}"><p:cSld><p:spTree>
        <p:sp><p:nvSpPr><p:nvPr><p:ph type="title" idx="1"/></p:nvPr></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="6000000" cy="600000"/></a:xfrm></p:spPr></p:sp>
        </p:spTree></p:cSld></p:sldMaster>"#).as_bytes());
    put(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        relationships(&link("theme", "theme", "../theme/theme1.xml")).as_bytes(),
    );
    put(
        "ppt/slideLayouts/slideLayout1.xml",
        format!(
            r#"<p:sldLayout xmlns:p="{P}"><p:cSld><p:spTree>
        <p:sp><p:nvSpPr><p:nvPr><p:ph type="title" idx="1"/></p:nvPr></p:nvSpPr></p:sp>
        </p:spTree></p:cSld></p:sldLayout>"#
        )
        .as_bytes(),
    );
    put(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        relationships(&link(
            "master",
            "slideMaster",
            "../slideMasters/slideMaster1.xml",
        ))
        .as_bytes(),
    );

    // One millisecond of silent 8 kHz mono PCM.
    let mut wav = b"RIFF\x2c\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
    wav.extend_from_slice(b"\x40\x1f\0\0\x40\x1f\0\0\x01\0\x08\0data\x08\0\0\0");
    wav.extend_from_slice(&[128; 8]);
    put("ppt/media/cue.wav", &wav);
    if case == Package::Orphan {
        put("ppt/media/unused.wav", &wav);
    }

    let mut ids = String::new();
    let mut links = String::new();
    for (i, (id, title, hidden)) in PAGES.into_iter().enumerate() {
        let n = i + 1;
        ids.push_str(&format!(r#"<p:sldId id="{id}" r:id="s{n}"/>"#));
        links.push_str(&link(
            &format!("s{n}"),
            "slide",
            &format!("slides/slide{n}.xml"),
        ));
        let layout = if hidden && case == Package::BrokenLayout {
            "../slideLayouts/slideLayout2.xml"
        } else {
            "../slideLayouts/slideLayout1.xml"
        };
        let mut rels = link("layout", "slideLayout", layout);
        let mut picture = String::new();
        let mut timing = String::new();
        if id == CLIP.slide {
            rels.push_str(&link("cue", "audio", "../media/cue.wav"));
            let alt = if case == Package::AccessibilityIssues {
                ""
            } else {
                "Audio cue"
            };
            picture = format!(
                r#"<p:pic><p:nvPicPr><p:cNvPr id="3" descr="{alt}"/>
                <p:nvPr><a:wavAudioFile r:embed="cue"/></p:nvPr></p:nvPicPr>
                <p:spPr><a:xfrm><a:off x="0" y="900000"/><a:ext cx="400000" cy="400000"/></a:xfrm></p:spPr></p:pic>"#
            );
            let condition = if case == Package::Autoplay {
                r#"delay="0""#
            } else {
                r#"delay="indefinite""#
            };
            timing = format!(
                r#"<p:timing><p:tnLst><p:audio><p:cMediaNode>
                <p:cTn><p:stCondLst><p:cond {condition}/></p:stCondLst></p:cTn>
                <p:tgtEl><p:spTgt spid="3"/></p:tgtEl></p:cMediaNode></p:audio></p:tnLst></p:timing>"#
            );
        }
        let color = if hidden && case == Package::AccessibilityIssues {
            "FFFFFF"
        } else {
            "000000"
        };
        let show = u8::from(!hidden);
        let fade = if i == 2 {
            r#"<p:transition p14:dur="750"><p:fade/></p:transition>"#
        } else {
            ""
        };
        let page = format!(
            r#"<p:sld xmlns:p="{P}" xmlns:a="{A}" xmlns:r="{R}" show="{show}"
            xmlns:p14="{P14}">
            <p:cSld><p:spTree><p:sp><p:nvSpPr><p:cNvPr id="2"/><p:nvPr><p:ph idx="1"/></p:nvPr></p:nvSpPr>
            <p:txBody><a:p><a:r><a:rPr sz="1800"><a:solidFill><a:srgbClr val="{color}"/></a:solidFill></a:rPr>
            <a:t>{title}</a:t></a:r></a:p></p:txBody></p:sp>{picture}</p:spTree></p:cSld>{fade}{timing}</p:sld>"#
        );
        put(&format!("ppt/slides/slide{n}.xml"), page.as_bytes());
        put(
            &format!("ppt/slides/_rels/slide{n}.xml.rels"),
            relationships(&rels).as_bytes(),
        );
    }
    let main = format!(
        r#"<p:presentation xmlns:p="{P}" xmlns:r="{R}"><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>"#
    );
    put("ppt/presentation.xml", main.as_bytes());
    put(
        "ppt/_rels/presentation.xml.rels",
        relationships(&links).as_bytes(),
    );
    zip.finish().unwrap().into_inner()
}

struct Observation {
    digest: [u8; 32],
    deck: SlideshowDeck,
    master: SlideMaster,
    layout: SlideLayout,
    slides: [Slide; 3],
}

impl Observation {
    // This fixture numbers slide parts in presentation order. Read the candidate
    // from those parts, retaining the host-supplied shape inventory and notes.
    fn from_media(media: &media::MediaDeck<'_>) -> Self {
        let bytes = media.original_bytes();
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut slides = Vec::new();
        for (i, &id) in media.slides().iter().enumerate() {
            let name = format!("ppt/slides/slide{}.xml", i + 1);
            let mut xml = String::new();
            archive
                .by_name(&name)
                .unwrap()
                .read_to_string(&mut xml)
                .unwrap();
            let doc = roxmltree::Document::parse(&xml).unwrap();
            let root = doc.root_element();
            let hidden = root.attribute("show") == Some("0");
            let lines = root
                .descendants()
                .filter(|node| node.has_tag_name((A, "t")))
                .map(|node| node.text().unwrap().to_owned())
                .collect();
            let mut slide = SlideshowSlide::new(id, hidden, lines, NOTES[i]);
            if let Some(transition) = root
                .children()
                .find(|node| node.has_tag_name((P, "transition")))
            {
                assert!(transition
                    .children()
                    .any(|node| node.has_tag_name((P, "fade"))));
                let ms = transition.attribute((P14, "dur")).unwrap().parse().unwrap();
                slide = slide.with_transition(
                    SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
                        .with_duration_ms(ms),
                );
            }
            slides.push(slide);
        }
        Self {
            deck: SlideshowDeck::new(slides),
            ..Self::new(bytes)
        }
    }

    fn new(bytes: &[u8]) -> Self {
        let master = SlideMaster::new(MasterId(1), "Master", ThemeId(1)).with_placeholder(
            MasterPlaceholder::new(
                PlaceholderId(1),
                PlaceholderKind::Title,
                Geometry::new(0, 0, 6_000_000, 600_000),
            ),
        );
        let layout = SlideLayout::new(LayoutId(1), "Title", master.id).with_placeholder(
            LayoutPlaceholder::new(PlaceholderId(1), PlaceholderKind::Title),
        );
        let slides = PAGES.map(|(id, title, hidden)| {
            let slide = Slide::new(id, title, layout.id)
                .with_hidden(hidden)
                .with_element(
                    SlideElement::new(ObjectId(2), "Title")
                        .with_placeholder(PlaceholderRef::by_idx(1)),
                );
            if id == CLIP.slide {
                slide.with_element(
                    SlideElement::new(CLIP.object, "Cue")
                        .with_geometry(Geometry::new(0, 900_000, 400_000, 400_000)),
                )
            } else {
                slide
            }
        });
        let mut show: Vec<_> = PAGES
            .into_iter()
            .zip(NOTES)
            .map(|((id, title, hidden), notes)| {
                SlideshowSlide::new(id, hidden, vec![title.into()], notes)
            })
            .collect();
        show[2].transition = Some(
            SlideTransition::new(TransitionEffect::Fade { thru_blk: false }).with_duration_ms(750),
        );
        Self {
            digest: Sha256::digest(bytes).into(),
            deck: SlideshowDeck::new(show),
            master,
            layout,
            slides,
        }
    }

    fn parts(&self) -> Vec<(&str, Part<'_>)> {
        let mut parts = vec![
            ("master", Part::Master(&self.master)),
            (
                "layout",
                Part::Layout {
                    layout: &self.layout,
                    master: "master",
                    show_master_sp: None,
                },
            ),
        ];
        for (name, slide) in ["intro", "draft", "close"].into_iter().zip(&self.slides) {
            parts.push((
                name,
                Part::Slide {
                    slide,
                    layout: "layout",
                    show_master_sp: None,
                },
            ));
        }
        parts
    }

    fn compare(&self, candidate: &Self, steps: &[SlideshowTransition]) -> Result<(), CompatError> {
        let mut parts = candidate.parts();
        parts.reverse();
        validate(
            BUILD,
            Capture {
                fixture_sha256: self.digest,
                captured_at_utc_secs: NOW - 60,
                deck: &self.deck,
                parts: &self.parts(),
            },
            Capture {
                fixture_sha256: candidate.digest,
                captured_at_utc_secs: NOW,
                deck: &candidate.deck,
                parts: &parts,
            },
            PlaybackTrace {
                presenter: PRESENTER,
                audience: AUDIENCE,
                steps,
            },
            NOW,
        )
    }
}

fn dual_screen(deck: &SlideshowDeck) -> SlideshowController {
    let mut controller = SlideshowController::new(deck.clone(), FocusTarget::new("slides"));
    for display in [PRESENTER, AUDIENCE] {
        controller.handle_display_event(DisplayEvent::DisplayAttached {
            display,
            primary: display == PRESENTER,
        });
    }
    controller
}

fn playback(deck: &SlideshowDeck) -> [SlideshowTransition; 2] {
    let mut controller = dual_screen(deck);
    [
        controller.enter_fullscreen().unwrap(),
        controller.next_slide().unwrap(),
    ]
}

fn public_frame(frame: &AudienceFrame, expected: &AudienceSlide) {
    assert_eq!(frame.destination().id(), AUDIENCE);
    assert_eq!(frame.content(), &AudienceContent::Slide(expected.clone()));
    let debug = format!("{frame:?}");
    for text in NOTES.into_iter().chain(["Unpublished draft"]) {
        assert!(!debug.contains(text));
    }
}

const ADMITTED: Report = Report {
    media_parts: 1,
    media_bytes: 52,
    clips: 1,
    relationships: 10,
};

#[test]
fn audited_click_only_deck_matches_dual_screen_capture_and_projections() {
    let bytes = pptx(Package::Clean);
    assert_eq!(inspect(&bytes), Ok(ADMITTED));
    assert_eq!(
        audit_deck(&bytes),
        Ok(AuditReport {
            slides: 3,
            findings: vec![]
        })
    );

    let reference = Observation::new(&bytes);
    let media = media::inspect(&bytes);
    assert_eq!(media.slides(), &[SlideId(300), SlideId(257), SlideId(280)]);
    let candidate = Observation::from_media(&media);
    let deck = &candidate.deck;
    let mut player = media.controller();
    let threads = BTreeMap::new();
    let public =
        project_audience(ProjectionRole::Audience, deck, &threads, MAX_TEXT_BYTES).unwrap();
    let private =
        project_presenter(ProjectionRole::Presenter, deck, &threads, MAX_TEXT_BYTES).unwrap();
    assert_eq!(public.len(), 2);
    assert_eq!(private.len(), 3);
    assert!(private[1].hidden);
    assert_eq!(private[1].lines, ["Unpublished draft"]);
    assert_eq!(private[1].notes.as_str(), NOTES[1]);

    let steps = playback(deck);
    assert_eq!(reference.compare(&candidate, &steps), Ok(()));
    // Projection indices are dense. Live frames retain the original deck indices.
    for (visible, source) in [(0, 0), (1, 2)] {
        let step = &steps[visible];
        let projected = &public[visible];
        assert_eq!(projected.index, visible);
        assert_eq!(projected.slide_id, media.slides()[source]);
        assert_eq!(projected.lines, [PAGES[source].1]);
        assert_eq!(step.current_slide, Some(source));
        let [audience] = step.audience_frames.as_slice() else {
            panic!("expected one audience frame")
        };
        let [presenter] = step.presenter_frames.as_slice() else {
            panic!("expected one presenter frame")
        };
        public_frame(
            audience,
            &AudienceSlide {
                index: source,
                ..projected.clone()
            },
        );
        assert_eq!(presenter.destination().id(), PRESENTER);
        assert_eq!(presenter.current_slide(), audience.slide().unwrap());
        assert_eq!(presenter.speaker_notes(), &private[source].notes);
        assert_eq!(presenter.speaker_notes().as_str(), NOTES[source]);

        player.enter_slide(projected.slide_id).unwrap();
        assert!(player.positions().is_empty());
        player.click(Some(CLIP.object));
        if visible == 0 {
            assert_eq!(player.positions(), &BTreeMap::from([(CLIP, 0)]));
            let preview = presenter.next_slide_preview().unwrap();
            assert_eq!((preview.index, preview.slide_id), (2, public[1].slide_id));
            assert_eq!(preview.lines, public[1].lines);
        } else {
            assert!(player.positions().is_empty());
            assert_eq!(presenter.next_slide_preview(), None);
        }
    }
}

#[test]
fn changing_only_notes_preserves_every_audience_frame_but_invalidates_old_evidence() {
    let bytes = pptx(Package::Clean);
    let original = Observation::new(&bytes);
    let before = playback(&original.deck);
    let mut revised = Observation::new(&bytes);
    for (index, text) in ["New opening", "New draft cue", "New ending"]
        .into_iter()
        .enumerate()
    {
        revised.deck.set_speaker_notes(index, text).unwrap();
    }
    let after = playback(&revised.deck);
    for (old, new) in before.iter().zip(&after) {
        assert_eq!(old.audience_frames.len(), 1);
        assert_eq!(old.audience_frames, new.audience_frames);
        assert_ne!(
            old.presenter_frames[0].speaker_notes(),
            new.presenter_frames[0].speaker_notes()
        );
    }
    assert_eq!(
        original.compare(&revised, &after),
        Err(CompatError::SpeakerNotes)
    );
    assert_eq!(
        original.compare(&revised, &before),
        Err(CompatError::PresenterIsolation)
    );

    // A private change on the skipped slide leaves both live streams untouched.
    let mut hidden = Observation::new(&bytes);
    hidden.deck.set_speaker_notes(1, "").unwrap();
    assert_eq!(playback(&hidden.deck), before);
    assert_eq!(
        original.compare(&hidden, &before),
        Err(CompatError::SpeakerNotes)
    );
}

#[test]
fn hidden_note_collision_across_visible_slides_blocks_the_whole_projection_and_capture() {
    let bytes = pptx(Package::Clean);
    let reference = Observation::new(&bytes);
    let steps = playback(&reference.deck);
    let mut candidate = Observation::new(&bytes);
    // After control removal this spans the end of Overview and the start of Next steps.
    candidate
        .deck
        .set_speaker_notes(1, "view\u{200b}Next")
        .unwrap();
    let threads = BTreeMap::new();
    let private = project_presenter(
        ProjectionRole::Presenter,
        &candidate.deck,
        &threads,
        MAX_TEXT_BYTES,
    )
    .unwrap();
    assert_eq!(private[1].notes.as_str(), "viewNext");
    assert_eq!(
        project_audience(
            ProjectionRole::Audience,
            &candidate.deck,
            &threads,
            MAX_TEXT_BYTES
        ),
        Err(ProjectionError::PrivateTextCollision)
    );
    assert_eq!(
        reference.compare(&candidate, &steps),
        Err(CompatError::PresenterIsolation)
    );
    for role in [ProjectionRole::Denied, ProjectionRole::Audience] {
        assert_eq!(
            project_presenter(role, &reference.deck, &threads, MAX_TEXT_BYTES),
            Err(ProjectionError::Denied)
        );
    }
}

#[test]
fn primary_swap_shields_both_screens_until_explicit_confirmation() {
    let source = Observation::new(&pptx(Package::Clean));
    let mut controller = dual_screen(&source.deck);
    let first = controller.enter_fullscreen().unwrap();
    assert_eq!(first.presenter_frames[0].speaker_notes().as_str(), NOTES[0]);
    assert_eq!(
        controller.jump_to(1),
        Err(SlideshowError::SlideHidden { index: 1 })
    );
    let swap = controller.handle_display_event(DisplayEvent::PrimaryDisplaySwapped {
        new_primary: AUDIENCE,
    });
    assert_eq!(
        swap.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped
        }
    );
    assert!(swap.presenter_frames.is_empty());
    assert_eq!(swap.audience_frames.len(), 2);
    for (frame, display) in swap.audience_frames.iter().zip([AUDIENCE, PRESENTER]) {
        assert_eq!(frame.destination().id(), display);
        assert_eq!(
            frame.content(),
            &AudienceContent::Blank(ShieldReason::PrimaryDisplaySwapped)
        );
    }
    let advance = controller.next_slide().unwrap();
    assert_eq!(advance.current_slide, Some(2));
    assert!(advance.audience_frames.is_empty());
    assert!(advance.presenter_frames.is_empty());

    let resumed = controller.confirm_presenter_display(PRESENTER).unwrap();
    let [blank, slide] = resumed.audience_frames.as_slice() else {
        panic!("expected a shield before public output")
    };
    assert_eq!(blank.destination().id(), AUDIENCE);
    assert_eq!(
        blank.content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    public_frame(
        slide,
        &AudienceSlide {
            index: 2,
            slide_id: SlideId(280),
            lines: vec!["Next steps".into()],
        },
    );
    assert_eq!(resumed.presenter_frames.len(), 1);
    assert_eq!(resumed.presenter_frames[0].destination().id(), PRESENTER);
    assert_eq!(
        resumed.presenter_frames[0].speaker_notes().as_str(),
        NOTES[2]
    );
}

#[test]
fn gate_binds_the_package_inherited_geometry_and_complete_transition_trace() {
    let bytes = pptx(Package::Clean);
    let reference = Observation::new(&bytes);
    let mut candidate = Observation::new(&bytes);
    let mut steps = playback(&candidate.deck);
    let other = Observation::new(&pptx(Package::Autoplay));
    assert_eq!(reference.compare(&other, &steps), Err(CompatError::Fixture));
    candidate.master.placeholders[0].geometry.x += 127;
    assert_eq!(reference.compare(&candidate, &steps), Ok(()));
    candidate.master.placeholders[0].geometry.x += 1;
    assert_eq!(
        reference.compare(&candidate, &steps),
        Err(CompatError::Geometry)
    );
    candidate.master.placeholders[0].geometry.x = 0;
    assert_eq!(
        reference.compare(&candidate, &steps[..1]),
        Err(CompatError::PresenterIsolation)
    );
    assert_eq!(
        steps[1].transition_events,
        [TransitionEvent::TransitionStarted {
            mode: TransitionPlaybackMode::ActualPlayback,
            layer: TransitionLayerKind::SlideTransition,
            slide_id: SlideId(280),
            effect_label: "fade",
            duration_ms: 750,
        }]
    );
    steps[1].transition_events.clear();
    assert_eq!(
        reference.compare(&candidate, &steps),
        Err(CompatError::Transition)
    );
}

#[test]
fn audit_and_media_guard_enforce_independent_checks_on_the_same_package() {
    let bytes = pptx(Package::AccessibilityIssues);
    assert_eq!(inspect(&bytes), Ok(ADMITTED));
    let audit = audit_deck(&bytes).unwrap();
    assert_eq!(audit.slides, 3);
    assert_eq!(
        audit.findings,
        [
            Finding {
                slide: CLIP.slide,
                object: Some(CLIP.object),
                issue: Issue::MissingAltText
            },
            Finding {
                slide: SlideId(257),
                object: Some(ObjectId(2)),
                issue: Issue::LowContrast {
                    run: 0,
                    ratio: 1.0,
                    required: 3.0
                }
            },
        ]
    );

    for (case, error) in [
        (Package::Autoplay, Diagnostic::AutoplayRisk),
        (Package::Orphan, Diagnostic::UnboundMedia),
    ] {
        let bytes = pptx(case);
        assert_eq!(
            audit_deck(&bytes),
            Ok(AuditReport {
                slides: 3,
                findings: vec![]
            })
        );
        assert_eq!(inspect(&bytes), Err(error));
    }

    let broken = pptx(Package::BrokenLayout);
    assert_eq!(audit_deck(&broken), Err(ReadOnlyCode::BrokenRelationship));
    assert_eq!(inspect(&broken), Err(Diagnostic::InvalidRelationship));
}
