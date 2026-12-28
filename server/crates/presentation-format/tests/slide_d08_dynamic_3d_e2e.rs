//! D08 (#1143) from saved PresentationML through slideshow playback to RGB pixels.

use std::collections::BTreeSet;
use std::time::Duration;

use setjoin_presentation_format::{
    evaluate_transition_frame, open, spatial_transition_variant_catalog, CardinalDirection,
    FocusTarget, PrismKind, SlideId, SlideTransition, SlideshowController, SlideshowDeck,
    SlideshowError, SpatialSlideSurface, SpatialTransition, TransitionCapabilities,
    TransitionCapability, TransitionEffect,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared package fixture expects an in-memory archive writer.
mod archive {
    use std::io::{Cursor, Write};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            zip.start_file(name.as_str(), zip::write::SimpleFileOptions::default())?;
            zip.write_all(data)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

const FULL: TransitionCapabilities = TransitionCapabilities {
    perspective_3d: true,
    separate_background: true,
};
const RED: [u8; 3] = [255, 0, 0];
const BLUE: [u8; 3] = [0, 0, 255];
const GREEN_OBJECT: [u8; 4] = [0, 255, 0, 128];

fn prism(kind: PrismKind) -> SpatialTransition {
    SpatialTransition::Prism {
        kind,
        dir: CardinalDirection::Left,
    }
}

fn saved_deck(whole: PrismKind, content: PrismKind) -> SlideshowDeck {
    let mut package = fixture::Fixture::standard();
    // A malformed flag on the hidden slide must never become a playable cube.
    package.replace(
        "ppt/slides/slide2.xml",
        "</p:sld>",
        r#"<p:transition xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main">
            <p14:prism isContent="2"/>
        </p:transition></p:sld>"#,
    );
    let mut doc = open(package.bytes()).into_editable().unwrap();
    let transition =
        |kind| SlideTransition::new(TransitionEffect::Spatial(prism(kind))).with_duration_ms(400);
    doc.set_slide_transition(SlideId(258), transition(whole).with_advance_after_ms(100))
        .unwrap();
    doc.set_slide_transition(SlideId(259), transition(content))
        .unwrap();
    let reopened = open(doc.to_bytes().unwrap()).into_editable().unwrap();
    SlideshowDeck::from_snapshot(&reopened.snapshot())
}

#[test]
fn preflight_rejects_the_first_unsupported_visible_effect_before_playback() {
    let deck = saved_deck(PrismKind::Box, PrismKind::Orbit);
    for (perspective_3d, index, effect, required) in [
        (false, 2, "box", TransitionCapability::Perspective3d),
        (true, 3, "orbit", TransitionCapability::DynamicContent),
    ] {
        let mut show = SlideshowController::with_transition_capabilities(
            deck.clone(),
            FocusTarget::new("slides"),
            TransitionCapabilities {
                perspective_3d,
                separate_background: false,
            },
        );
        let error = SlideshowError::UnsupportedCapability {
            index,
            effect,
            required,
        };
        assert_eq!(show.preflight_transitions(), Err(error.clone()));
        assert_eq!(show.enter_fullscreen(), Err(error));
        assert!(!show.is_presenting());
        assert!(!show.timer().is_running());
        assert!(show.focus_restoration().captured.is_none());
        assert!(show.transition_state().is_clean());
    }

    let mut show =
        SlideshowController::with_transition_capabilities(deck, FocusTarget::new("slides"), FULL);
    show.enter_fullscreen().unwrap();
    assert_eq!(
        show.preview_transition(1),
        Err(SlideshowError::UnsupportedCapability {
            index: 1,
            effect: "unknown",
            required: TransitionCapability::Unsupported,
        })
    );
    assert_eq!(show.current_slide_id(), Some(SlideId(256)));
}

#[test]
fn auto_advance_preserves_the_prism_hinge_but_switches_to_object_only_motion() {
    let blue = SpatialSlideSurface {
        background: &[BLUE; 4],
        foreground: &[[0; 4]; 4],
    };
    let red = SpatialSlideSurface {
        background: &[RED; 4],
        ..blue
    };
    let closing = SpatialSlideSurface {
        foreground: &[GREEN_OBJECT; 4],
        ..blue
    };
    for (whole, content) in [
        (PrismKind::Cube, PrismKind::Rotate),
        (PrismKind::Box, PrismKind::Orbit),
    ] {
        let mut show = SlideshowController::with_transition_capabilities(
            saved_deck(whole, content),
            FocusTarget::new("slides"),
            FULL,
        );
        show.enter_fullscreen().unwrap();
        show.next_slide().unwrap();
        show.tick(Duration::from_millis(200));
        assert_eq!(show.outgoing_slide_id(), Some(SlideId(256)));
        assert_eq!(show.current_slide_id(), Some(SlideId(258)));
        let first = show.current_transition_frame().unwrap();
        assert_eq!(first.spatial, Some(prism(whole)));
        let faces = first.project_spatial(4, 1).unwrap();
        assert!(!faces.fixed_background());
        assert_eq!(faces.render(blue, red).unwrap(), [BLUE, BLUE, RED, RED]);
        // The right edge of the outgoing face is the hinge. Inversion puts it
        // behind the outer edge, reversing their reciprocal depth ordering.
        let outgoing = &faces.layers()[0];
        assert!(!outgoing.incoming);
        let [outer, hinge, ..] = outgoing.facets[0];
        if whole == PrismKind::Box {
            assert!(hinge.inv_w < outer.inv_w);
        } else {
            assert!(hinge.inv_w > outer.inv_w);
        }

        // Finish the first turn, hold for 100 ms, then enter the next turn halfway.
        show.tick(Duration::from_millis(500));
        assert_eq!(show.outgoing_slide_id(), Some(SlideId(258)));
        assert_eq!(show.current_slide_id(), Some(SlideId(259)));
        let second = show.current_transition_frame().unwrap();
        assert_eq!(second.spatial, Some(prism(content)));
        assert_eq!(second.progress, 0.5);
        let objects = second.project_spatial(4, 1).unwrap();
        assert_eq!(objects.layers(), faces.layers());
        assert!(objects.fixed_background());
        let over_red = [127, 128, 0];
        assert_eq!(
            objects.render(red, closing).unwrap(),
            [RED, RED, over_red, over_red]
        );

        show.seek_transition(399).unwrap();
        let last = show
            .current_transition_frame()
            .unwrap()
            .project_spatial(4, 1)
            .unwrap();
        assert_eq!(last.render(red, closing).unwrap(), [over_red; 4]);
        show.tick(Duration::from_millis(1));
        assert_eq!(show.outgoing_slide_id(), None);
        let end = show
            .current_transition_frame()
            .unwrap()
            .project_spatial(4, 1)
            .unwrap();
        assert!(!end.fixed_background());
        assert_eq!(end.render(red, closing).unwrap(), [[0, 128, 127]; 4]);
    }
}

#[test]
fn every_spatial_variant_blends_incoming_objects_over_the_expected_background() {
    let outgoing = SpatialSlideSurface {
        background: &[RED; 16 * 12],
        foreground: &[[0; 4]; 16 * 12],
    };
    let incoming = SpatialSlideSurface {
        background: &[BLUE; 16 * 12],
        foreground: &[GREEN_OBJECT; 16 * 12],
    };
    let mut variants = BTreeSet::new();
    let mut dynamic = 0;
    for entry in spatial_transition_variant_catalog() {
        let key = (entry.family, entry.variant_key);
        assert!(variants.insert(key), "duplicate {key:?}");
        let frame = evaluate_transition_frame(&entry.effect, 0.875)
            .project_spatial(16, 12)
            .unwrap();
        let pixels = frame.render(outgoing, incoming).unwrap();
        match entry.family {
            "rotate" | "orbit" | "pan" | "ferris" | "conveyor" | "window" | "flythrough" => {
                dynamic += 1;
                assert_eq!(
                    entry.effect.required_capability(),
                    TransitionCapability::DynamicContent,
                    "{key:?}"
                );
                // Flythrough scales the object's alpha by the incoming opacity (7/8).
                let blended = if entry.family == "flythrough" {
                    [143, 112, 0]
                } else {
                    [127, 128, 0]
                };
                assert!(pixels.contains(&blended), "{key:?}");
                assert!(pixels.iter().all(|&p| p == RED || p == blended), "{key:?}");
            }
            _ => {
                assert_eq!(
                    entry.effect.required_capability(),
                    TransitionCapability::Perspective3d,
                    "{key:?}"
                );
                assert!(pixels.contains(&[0, 128, 127]), "{key:?}");
            }
        }
    }
    assert_eq!(variants.len(), 86);
    assert_eq!(dynamic, 22);
}
