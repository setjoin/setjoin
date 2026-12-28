//! D05 (#1104) slide transition, sound, timing, unknown-preservation, and
//! unified preview/playback timeline tests.
use std::time::Duration;

use crate::ooxml::{MC_NS, P14_NS, P159_NS, P15_NS, PM_NS, R_NS};
use crate::tests::fixture::Fixture;
use crate::tests::{editable, entries_of, standard_deck};
use crate::transition::{remove_slide_transition, splice_slide_transition};
use crate::{
    open, AudienceContent, CardinalDirection, DisplayEvent, DisplayId, EditError, EightDirection,
    FocusTarget, ObjectId, OpenOutcome, OrdinalDirection, OutputLayout, ReadOnlyCode,
    RevealDirection, SlideId, SlideTransition, SlideshowController, SlideshowDeck, SlideshowError,
    SlideshowSlide, SoundAction, SplitDirection, TransitionAudioCue, TransitionCancelReason,
    TransitionEffect, TransitionError, TransitionEvent, TransitionLayerKind, TransitionOrientation,
    TransitionPlaybackMode, TransitionPlaybackStatus, TransitionSpeed, TransitionTimeline,
    DEFAULT_WHEEL_SPOKES, MAX_ADVANCE_AFTER_MS, MAX_TRANSITION_DURATION_MS,
};

const CANARY: &str = "SECRET-CANARY-NOTES-D05";

fn deck_with_transition_xml(slide_part: &str, transition_xml: &str, extra_ns: &str) -> Vec<u8> {
    let mut fixture = Fixture::standard();
    if !extra_ns.is_empty() {
        fixture.replace(
            slide_part,
            &format!("xmlns:p=\"{PM_NS}\""),
            &format!("xmlns:p=\"{PM_NS}\" {extra_ns}"),
        );
    }
    fixture.replace(slide_part, "</p:sld>", &format!("{transition_xml}</p:sld>"));
    fixture.bytes()
}

fn slide_xml(doc: &crate::PresentationDocument, part: &str) -> String {
    String::from_utf8(entries_of(doc).remove(part).expect("slide part present")).expect("UTF-8")
}

#[test]
fn all_transition_effects_and_variants_round_trip() {
    let cases = vec![
        SlideTransition::none(),
        SlideTransition::new(TransitionEffect::Fade { thru_blk: false }),
        SlideTransition::new(TransitionEffect::Fade { thru_blk: true }),
        SlideTransition::new(TransitionEffect::Push {
            dir: CardinalDirection::Left,
        }),
        SlideTransition::new(TransitionEffect::Push {
            dir: CardinalDirection::Right,
        }),
        SlideTransition::new(TransitionEffect::Push {
            dir: CardinalDirection::Up,
        }),
        SlideTransition::new(TransitionEffect::Push {
            dir: CardinalDirection::Down,
        }),
        SlideTransition::new(TransitionEffect::Wipe {
            dir: CardinalDirection::Left,
        }),
        SlideTransition::new(TransitionEffect::Wipe {
            dir: CardinalDirection::Right,
        }),
        SlideTransition::new(TransitionEffect::Wipe {
            dir: CardinalDirection::Up,
        }),
        SlideTransition::new(TransitionEffect::Wipe {
            dir: CardinalDirection::Down,
        }),
        SlideTransition::new(TransitionEffect::Split {
            orient: TransitionOrientation::Horizontal,
            dir: SplitDirection::In,
        }),
        SlideTransition::new(TransitionEffect::Split {
            orient: TransitionOrientation::Horizontal,
            dir: SplitDirection::Out,
        }),
        SlideTransition::new(TransitionEffect::Split {
            orient: TransitionOrientation::Vertical,
            dir: SplitDirection::In,
        }),
        SlideTransition::new(TransitionEffect::Split {
            orient: TransitionOrientation::Vertical,
            dir: SplitDirection::Out,
        }),
        SlideTransition::new(TransitionEffect::Cut { thru_blk: false }),
        SlideTransition::new(TransitionEffect::Cut { thru_blk: true }),
        SlideTransition::new(TransitionEffect::Cover {
            dir: EightDirection::Left,
        }),
        SlideTransition::new(TransitionEffect::Cover {
            dir: EightDirection::Right,
        }),
        SlideTransition::new(TransitionEffect::Cover {
            dir: EightDirection::Up,
        }),
        SlideTransition::new(TransitionEffect::Cover {
            dir: EightDirection::Down,
        }),
        SlideTransition::new(TransitionEffect::Cover {
            dir: EightDirection::LeftUp,
        }),
        SlideTransition::new(TransitionEffect::Cover {
            dir: EightDirection::RightUp,
        }),
        SlideTransition::new(TransitionEffect::Cover {
            dir: EightDirection::LeftDown,
        }),
        SlideTransition::new(TransitionEffect::Cover {
            dir: EightDirection::RightDown,
        }),
        SlideTransition::new(TransitionEffect::Uncover {
            dir: EightDirection::Right,
        }),
        SlideTransition::new(TransitionEffect::Uncover {
            dir: EightDirection::LeftDown,
        }),
        SlideTransition::new(TransitionEffect::Reveal {
            dir: RevealDirection::Left,
            thru_blk: false,
        }),
        SlideTransition::new(TransitionEffect::Reveal {
            dir: RevealDirection::Right,
            thru_blk: true,
        }),
        SlideTransition::new(TransitionEffect::Dissolve),
        SlideTransition::new(TransitionEffect::Blinds {
            orient: TransitionOrientation::Horizontal,
        }),
        SlideTransition::new(TransitionEffect::Blinds {
            orient: TransitionOrientation::Vertical,
        }),
        SlideTransition::new(TransitionEffect::Checker {
            orient: TransitionOrientation::Horizontal,
        }),
        SlideTransition::new(TransitionEffect::Comb {
            orient: TransitionOrientation::Vertical,
        }),
        SlideTransition::new(TransitionEffect::Strips {
            dir: OrdinalDirection::LeftUp,
        }),
        SlideTransition::new(TransitionEffect::Strips {
            dir: OrdinalDirection::RightUp,
        }),
        SlideTransition::new(TransitionEffect::Strips {
            dir: OrdinalDirection::LeftDown,
        }),
        SlideTransition::new(TransitionEffect::Strips {
            dir: OrdinalDirection::RightDown,
        }),
        SlideTransition::new(TransitionEffect::RandomBar {
            orient: TransitionOrientation::Horizontal,
        }),
        SlideTransition::new(TransitionEffect::Circle),
        SlideTransition::new(TransitionEffect::Diamond),
        SlideTransition::new(TransitionEffect::Plus),
        SlideTransition::new(TransitionEffect::Wheel { spokes: 1 }),
        SlideTransition::new(TransitionEffect::Wheel {
            spokes: DEFAULT_WHEEL_SPOKES,
        }),
        SlideTransition::new(TransitionEffect::Wheel { spokes: 8 }),
    ];

    let mut expected_labels = Vec::new();
    for transition in cases {
        expected_labels.push(transition.effect.label());
        let mut doc = standard_deck();
        doc.set_slide_transition(SlideId(256), transition.clone())
            .expect("transition edit must succeed");
        assert_eq!(
            doc.slide_transition(SlideId(256)).expect("read"),
            Some(transition.clone())
        );
        // Setting identical transition is a no-op (no extra revision).
        let rev_before = doc.revision();
        doc.set_slide_transition(SlideId(256), transition.clone())
            .expect("no-op edit");
        assert_eq!(doc.revision(), rev_before);

        let saved = doc.to_bytes().expect("save");
        let reopened = editable(saved);
        assert_eq!(
            reopened.slide_transition(SlideId(256)).expect("reopen"),
            Some(transition.clone())
        );
        assert_eq!(reopened.snapshot().slides[0].transition, Some(transition));
    }
    assert!(expected_labels.contains(&"none"));
    assert!(expected_labels.contains(&"reveal"));
    assert!(expected_labels.contains(&"wheel"));
}

#[test]
fn speed_duration_sound_and_advance_timing_round_trip() {
    let cases = [
        SlideTransition::new(TransitionEffect::Fade { thru_blk: true })
            .with_speed(TransitionSpeed::Slow)
            .with_duration_ms(1_500)
            .with_sound(SoundAction::StartSound {
                rel_id: "rId2".to_owned(),
                name: Some("chime.wav".to_owned()),
                loop_sound: true,
            })
            .with_advance_on_click(false)
            .with_advance_after_ms(3_000),
        SlideTransition::new(TransitionEffect::Wipe {
            dir: CardinalDirection::Right,
        })
        .with_speed(TransitionSpeed::Medium)
        .with_sound(SoundAction::StartSound {
            rel_id: "rId3".to_owned(),
            name: None,
            loop_sound: false,
        })
        .with_advance_on_click(true)
        .with_advance_after_ms(0),
        SlideTransition::new(TransitionEffect::Push {
            dir: CardinalDirection::Up,
        })
        .with_speed(TransitionSpeed::Fast)
        .with_sound(SoundAction::StopPreviousSound),
    ];

    assert_eq!(TransitionSpeed::Slow.default_duration_ms(), 1_000);
    assert_eq!(TransitionSpeed::Medium.default_duration_ms(), 700);
    assert_eq!(TransitionSpeed::Fast.default_duration_ms(), 500);
    assert_eq!(TransitionSpeed::parse("bogus"), None);
    assert_eq!(CardinalDirection::parse("x"), None);
    assert_eq!(OrdinalDirection::parse("l"), None);
    assert_eq!(EightDirection::parse("diag"), None);
    assert_eq!(TransitionOrientation::parse("diag"), None);
    assert_eq!(SplitDirection::parse("up"), None);
    assert_eq!(RevealDirection::parse("u"), None);
    assert_eq!(SlideTransition::default(), SlideTransition::none());
    assert_eq!(
        SlideTransition::new(TransitionEffect::Fade { thru_blk: false }).effective_speed(),
        TransitionSpeed::Fast
    );
    assert_eq!(
        SlideTransition::new(TransitionEffect::Fade { thru_blk: false }).effective_duration_ms(),
        500
    );
    assert_eq!(
        SlideTransition::new(TransitionEffect::Cut { thru_blk: false }).effective_duration_ms(),
        0
    );
    assert_eq!(SlideTransition::none().effective_duration_ms(), 0);
    assert_eq!(
        SlideTransition::new(TransitionEffect::Cut { thru_blk: false })
            .with_duration_ms(250)
            .effective_duration_ms(),
        250
    );

    for trans in cases {
        let mut doc = standard_deck();
        doc.set_slide_transition(SlideId(256), trans.clone())
            .expect("set");
        let reopened = editable(doc.to_bytes().expect("save"));
        assert_eq!(
            reopened.slide_transition(SlideId(256)).expect("read"),
            Some(trans)
        );
    }

    // Standalone `to_xml()` includes namespace declarations cleanly.
    let xml = SlideTransition::new(TransitionEffect::Reveal {
        dir: RevealDirection::Right,
        thru_blk: true,
    })
    .with_duration_ms(800)
    .with_sound(SoundAction::StartSound {
        rel_id: "rId2".to_owned(),
        name: Some("ping.wav".to_owned()),
        loop_sound: false,
    })
    .to_xml()
    .expect("to_xml");
    assert!(xml.contains(&format!("xmlns:p14=\"{P14_NS}\"")));
    assert!(xml.contains(&format!("xmlns:r=\"{R_NS}\"")));
    assert!(xml.contains("p14:dur=\"800\""));
    assert!(xml.contains("<p14:reveal dir=\"r\" thruBlk=\"1\"/>"));
}

#[test]
fn transition_validation_rejects_invalid_values_and_formats_errors() {
    let invalid = [
        (
            SlideTransition::none().with_duration_ms(0),
            TransitionError::InvalidDurationMs(0),
        ),
        (
            SlideTransition::none().with_duration_ms(MAX_TRANSITION_DURATION_MS + 1),
            TransitionError::InvalidDurationMs(MAX_TRANSITION_DURATION_MS + 1),
        ),
        (
            SlideTransition::none().with_advance_after_ms(MAX_ADVANCE_AFTER_MS + 1),
            TransitionError::InvalidAdvanceAfterMs(MAX_ADVANCE_AFTER_MS + 1),
        ),
        (
            SlideTransition::new(TransitionEffect::Wheel { spokes: 0 }),
            TransitionError::InvalidWheelSpokes(0),
        ),
        (
            SlideTransition::new(TransitionEffect::Wheel { spokes: 9 }),
            TransitionError::InvalidWheelSpokes(9),
        ),
        (
            SlideTransition::none().with_sound(SoundAction::StartSound {
                rel_id: "   ".to_owned(),
                name: None,
                loop_sound: false,
            }),
            TransitionError::EmptySoundRelId,
        ),
        (
            SlideTransition::none().with_sound(SoundAction::StartSound {
                rel_id: "rId\u{0001}".to_owned(),
                name: None,
                loop_sound: false,
            }),
            TransitionError::InvalidSoundRelId(
                "contains characters XML 1.0 cannot represent".to_owned(),
            ),
        ),
        (
            SlideTransition::none().with_sound(SoundAction::StartSound {
                rel_id: "rId2".to_owned(),
                name: Some("bad\u{0007}.wav".to_owned()),
                loop_sound: false,
            }),
            TransitionError::InvalidSoundName(
                "contains characters XML 1.0 cannot represent".to_owned(),
            ),
        ),
        (
            SlideTransition::new(TransitionEffect::Unknown {
                raw_xml: "   ".to_owned(),
                namespace_hints: Vec::new(),
            }),
            TransitionError::EmptyUnknownXml,
        ),
    ];

    for (trans, expected) in invalid {
        let err = trans.validate().expect_err("must reject invalid");
        assert_eq!(err, expected);
        assert!(!err.to_string().is_empty());
    }

    let wrong_root = SlideTransition::new(TransitionEffect::Unknown {
        raw_xml: "<p:fade xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"/>"
            .to_owned(),
        namespace_hints: Vec::new(),
    });
    assert!(matches!(
        wrong_root.validate(),
        Err(TransitionError::InvalidUnknownXml(_))
    ));
    assert!(!TransitionError::UnknownOverwriteRefused
        .to_string()
        .is_empty());

    let bad_xml = SlideTransition::new(TransitionEffect::Unknown {
        raw_xml: "<p:transition".to_owned(),
        namespace_hints: Vec::new(),
    });
    assert!(matches!(
        bad_xml.validate(),
        Err(TransitionError::InvalidUnknownXml(_))
    ));

    let bad_root_xml =
        "<p:other xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"/>";
    assert!(matches!(
        splice_slide_transition(bad_root_xml, &SlideTransition::none(), false),
        Err(TransitionError::InvalidUnknownXml(_))
    ));
    assert!(remove_slide_transition("<p:bad", false).is_err());
}

#[test]
fn clear_slide_transition_and_unknown_slide_errors() {
    let mut doc = standard_deck();
    assert_eq!(
        doc.slide_transition(SlideId(999)),
        Err(EditError::UnknownSlide(SlideId(999)))
    );
    assert_eq!(
        doc.clear_slide_transition(SlideId(999)),
        Err(EditError::UnknownSlide(SlideId(999)))
    );
    assert_eq!(
        doc.set_slide_transition(SlideId(999), SlideTransition::none()),
        Err(EditError::UnknownSlide(SlideId(999)))
    );

    // Clearing a slide that already has no transition is a no-op.
    assert_eq!(doc.revision(), 0);
    doc.clear_slide_transition(SlideId(256))
        .expect("no-op clear");
    assert_eq!(doc.revision(), 0);

    // Absent transition vs explicit None are distinguishable.
    assert_eq!(doc.slide_transition(SlideId(256)).expect("read"), None);
    doc.set_slide_transition(SlideId(256), SlideTransition::none())
        .expect("set explicit none");
    assert_eq!(
        doc.slide_transition(SlideId(256)).expect("read"),
        Some(SlideTransition::none())
    );
    doc.clear_slide_transition(SlideId(256))
        .expect("clear known transition");
    assert_eq!(doc.slide_transition(SlideId(256)).expect("read"), None);
    assert!(doc.undo());
    assert_eq!(
        doc.slide_transition(SlideId(256)).expect("read"),
        Some(SlideTransition::none())
    );
}

#[test]
fn apply_transition_to_all_commits_one_atomic_revision_and_supports_undo_redo() {
    let mut doc = standard_deck();
    let wipe = SlideTransition::new(TransitionEffect::Wipe {
        dir: CardinalDirection::Left,
    })
    .with_speed(TransitionSpeed::Medium)
    .with_advance_after_ms(4_000);

    assert_eq!(doc.revision(), 0);
    let changed = doc
        .apply_transition_to_all(wipe.clone())
        .expect("apply to all");
    assert_eq!(changed, 4);
    assert_eq!(doc.revision(), 1);
    for slide in doc.snapshot().slides {
        assert_eq!(slide.transition, Some(wipe.clone()));
    }

    // Re-applying identical transition is a no-op.
    let changed_again = doc
        .apply_transition_to_all(wipe.clone())
        .expect("re-apply no-op");
    assert_eq!(changed_again, 0);
    assert_eq!(doc.revision(), 1);

    // Undo restores all four slides atomically; redo reapplies all four.
    assert!(doc.undo());
    assert_eq!(doc.revision(), 0);
    for slide in doc.snapshot().slides {
        assert_eq!(slide.transition, None);
    }
    assert!(doc.redo());
    assert_eq!(doc.revision(), 1);
    for slide in doc.snapshot().slides {
        assert_eq!(slide.transition, Some(wipe.clone()));
    }

    // Invalid transition fails before modifying anything.
    assert!(doc
        .apply_transition_to_all(SlideTransition::none().with_duration_ms(0))
        .is_err());
    assert_eq!(doc.revision(), 1);
}

#[test]
fn unknown_morph_and_alternate_content_are_preserved_verbatim() {
    let morph_xml = "<p:transition spd=\"med\" p14:dur=\"1200\"><p159:morph option=\"byObject\"/></p:transition>";
    let bytes = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        morph_xml,
        &format!("xmlns:p14=\"{P14_NS}\" xmlns:p159=\"{P159_NS}\""),
    );
    let mut doc = editable(bytes);
    let parsed = doc
        .slide_transition(SlideId(256))
        .expect("read")
        .expect("transition present");
    assert!(parsed.is_unknown());
    assert_eq!(parsed.effect.label(), "unknown");
    assert_eq!(parsed.speed, Some(TransitionSpeed::Medium));
    assert_eq!(parsed.duration_ms, Some(1_200));
    match &parsed.effect {
        TransitionEffect::Unknown {
            raw_xml,
            namespace_hints,
        } => {
            assert_eq!(raw_xml, morph_xml);
            assert!(namespace_hints.iter().any(|h| h == P14_NS));
            assert!(namespace_hints.iter().any(|h| h == P159_NS));
            assert!(!raw_xml.contains("fade"));
        }
        other => panic!("expected Unknown, got {other:?}"),
    }

    // Edit unrelated slide AND edit text/hidden on the SAME slide.
    doc.set_paragraph_text(SlideId(258), ObjectId(2), 0, "Updated Budget")
        .expect("edit unrelated slide");
    doc.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Updated Title")
        .expect("edit same slide");
    doc.set_slide_hidden(SlideId(256), true)
        .expect("hide same slide");

    // Refuses silent overwrite with fade or clear or apply_transition_to_all.
    let rev_before = doc.revision();
    assert!(matches!(
        doc.set_slide_transition(
            SlideId(256),
            SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
        ),
        Err(EditError::InvalidEdit(_))
    ));
    assert!(matches!(
        doc.clear_slide_transition(SlideId(256)),
        Err(EditError::InvalidEdit(_))
    ));
    assert!(matches!(
        doc.apply_transition_to_all(SlideTransition::new(TransitionEffect::Dissolve)),
        Err(EditError::InvalidEdit(_))
    ));
    assert_eq!(doc.revision(), rev_before);

    // Passing identical verbatim Unknown is a clean no-op.
    doc.set_slide_transition(SlideId(256), parsed.clone())
        .expect("identical unknown is no-op");
    assert_eq!(doc.revision(), rev_before);

    // Reopen and confirm verbatim raw XML is NEVER rewritten to fade!
    let reopened = editable(doc.to_bytes().expect("save"));
    let reopened_xml = slide_xml(&reopened, "ppt/slides/slide1.xml");
    assert!(reopened_xml.contains(morph_xml));
    assert!(!reopened_xml.contains("<p:fade"));

    // Explicit replace_slide_transition works, and undo restores verbatim XML.
    let mut doc2 = reopened;
    doc2.replace_slide_transition(SlideId(256), SlideTransition::new(TransitionEffect::Circle))
        .expect("explicit replace");
    assert_eq!(
        doc2.slide_transition(SlideId(256)).expect("read"),
        Some(SlideTransition::new(TransitionEffect::Circle))
    );
    assert!(doc2.undo());
    assert_eq!(
        doc2.slide_transition(SlideId(256)).expect("undo"),
        Some(parsed)
    );

    // Playback uses the supported reveal even though the fallback differs.
    let alt_xml = format!(
        "<mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Choice xmlns:p14=\"{P14_NS}\" Requires=\"p14\"><p:transition spd=\"slow\" advClick=\"0\" advTm=\"2500\" p14:dur=\"900\"><p14:reveal dir=\"r\" thruBlk=\"1\"/></p:transition></mc:Choice><mc:Fallback><p:transition spd=\"slow\"><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"
    );
    let alt_bytes = deck_with_transition_xml("ppt/slides/slide1.xml", &alt_xml, "");
    let mut alt_doc = editable(alt_bytes);
    let alt_trans = alt_doc
        .slide_transition(SlideId(256))
        .expect("read")
        .expect("alt transition");
    assert_eq!(
        alt_trans,
        SlideTransition::new(TransitionEffect::Reveal {
            dir: RevealDirection::Right,
            thru_blk: true,
        })
        .with_speed(TransitionSpeed::Slow)
        .with_duration_ms(900)
        .with_advance_on_click(false)
        .with_advance_after_ms(2_500)
    );

    // Duplicate preserves verbatim `<mc:AlternateContent>` too.
    let copy_id = alt_doc.duplicate_slide(SlideId(256)).expect("duplicate");
    let alt_reopened = editable(alt_doc.to_bytes().expect("save"));
    assert_eq!(
        alt_reopened.slide_transition(SlideId(256)).expect("orig"),
        Some(alt_trans.clone())
    );
    assert_eq!(
        alt_reopened.slide_transition(copy_id).expect("copy"),
        Some(alt_trans.clone())
    );
    let original = slide_xml(&alt_reopened, "ppt/slides/slide1.xml");
    assert!(original.contains(&alt_xml));

    // Ordinary edits must preserve the fallback the writer cannot reproduce.
    assert_eq!(
        splice_slide_transition(&original, &SlideTransition::none(), false),
        Err(TransitionError::UnknownOverwriteRefused)
    );
    assert_eq!(
        remove_slide_transition(&original, false),
        Err(TransitionError::UnknownOverwriteRefused)
    );
    assert!(matches!(
        alt_doc.apply_transition_to_all(SlideTransition::new(TransitionEffect::Fade {
            thru_blk: false
        })),
        Err(EditError::InvalidEdit(_))
    ));
    // Applying the selected effect leaves both existing wrappers intact.
    let applied = alt_doc
        .apply_transition_to_all(alt_trans.clone())
        .expect("apply reveal to all");
    assert_eq!(applied, 3);
    let saved = entries_of(&alt_doc);
    for slide in alt_doc.snapshot().slides {
        assert_eq!(slide.transition.as_ref(), Some(&alt_trans));
        if slide.id == SlideId(256) || slide.id == copy_id {
            assert_eq!(saved[&slide.part].as_slice(), original.as_bytes());
        }
    }
}

#[test]
fn unknown_choice_preserves_the_entire_wrapper_when_applied_to_all() {
    let raw = format!(
        r#"<mc:AlternateContent xmlns:mc="{MC_NS}">
            <mc:Choice xmlns:p14="{P14_NS}" Requires="p14"><p:transition><p14:future/></p:transition></mc:Choice>
            <mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback>
        </mc:AlternateContent>"#
    );
    let mut doc = editable(deck_with_transition_xml("ppt/slides/slide1.xml", &raw, ""));
    let unknown = doc
        .slide_transition(SlideId(256))
        .expect("read")
        .expect("transition");
    assert!(unknown.is_unknown());
    assert_eq!(unknown.to_xml().expect("verbatim"), raw);
    assert_eq!(doc.apply_transition_to_all(unknown).expect("apply"), 3);
    let reopened = editable(doc.to_bytes().expect("save"));
    for slide in reopened.snapshot().slides {
        let parsed = slide.transition.expect("transition");
        assert!(parsed.is_unknown());
        assert_eq!(parsed.to_xml().expect("verbatim"), raw);
    }
}

#[test]
fn unknown_attributes_invalid_values_and_extensions_preserve_verbatim() {
    let variants = [
        (
            "<p:transition p15:custom=\"1\"><p:fade/></p:transition>".to_owned(),
            format!("xmlns:p15=\"{P15_NS}\""),
        ),
        (
            "<p:transition spd=\"ultra\"><p:fade/></p:transition>".to_owned(),
            String::new(),
        ),
        (
            "<p:transition advClick=\"maybe\"><p:fade/></p:transition>".to_owned(),
            String::new(),
        ),
        (
            "<p:transition advTm=\"abc\"><p:fade/></p:transition>".to_owned(),
            String::new(),
        ),
        (
            "<p:transition p14:dur=\"0\"><p:fade/></p:transition>".to_owned(),
            format!("xmlns:p14=\"{P14_NS}\""),
        ),
        (
            "<p:transition><p:fade/><p:extLst><p:ext uri=\"{1234}\"/></p:extLst></p:transition>"
                .to_owned(),
            String::new(),
        ),
        (
            "<p:transition><p:fade thruBlk=\"invalid\"/></p:transition>".to_owned(),
            String::new(),
        ),
        (
            "<p:transition><p:wheel spokes=\"99\"/></p:transition>".to_owned(),
            String::new(),
        ),
        (
            "<p:transition><p:sndAc><p:stSnd><p:snd r:embed=\"\"/></p:stSnd></p:sndAc></p:transition>"
                .to_owned(),
            String::new(),
        ),
        (
            "<p:transition><p:sndAc><p:weird/></p:sndAc></p:transition>".to_owned(),
            String::new(),
        ),
        (
            "<p:transition><p:sndAc><p:endSnd/></p:sndAc><p:sndAc><p:endSnd/></p:sndAc></p:transition>"
                .to_owned(),
            String::new(),
        ),
        (
            "<p:transition><p:fade foo=\"1\"/></p:transition>".to_owned(),
            String::new(),
        ),
        (
            "<p:transition><p:push dir=\"diag\"/></p:transition>".to_owned(),
            String::new(),
        ),
        (
            "<p:transition><p:circle>text</p:circle></p:transition>".to_owned(),
            String::new(),
        ),
    ];

    for (raw, extra_ns) in variants {
        let bytes = deck_with_transition_xml("ppt/slides/slide1.xml", &raw, &extra_ns);
        let doc = editable(bytes);
        let trans = doc
            .slide_transition(SlideId(256))
            .expect("read")
            .expect("present");
        assert!(trans.is_unknown(), "expected Unknown for {raw}");
        assert_eq!(trans.to_xml().expect("verbatim"), raw);
    }

    // Parse defaults on minimal known OOXML elements.
    let defaults_xml = format!("<p:transition xmlns:p14=\"{P14_NS}\"><p14:reveal/></p:transition>");
    let doc = editable(deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        &defaults_xml,
        "",
    ));
    let trans = doc
        .slide_transition(SlideId(256))
        .expect("read")
        .expect("present");
    assert_eq!(
        trans.effect,
        TransitionEffect::Reveal {
            dir: RevealDirection::Left,
            thru_blk: false,
        }
    );

    // Reject duplicate transitions and invalid AlternateContent structures.
    let dup = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        "<p:transition/><p:transition/>",
        "",
    );
    assert!(
        matches!(open(dup), OpenOutcome::ReadOnly(ro) if ro.has_code(ReadOnlyCode::UnsupportedSlide))
    );

    let empty_alt = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        &format!("<mc:AlternateContent xmlns:mc=\"{MC_NS}\"/>"),
        "",
    );
    assert!(
        matches!(open(empty_alt), OpenOutcome::ReadOnly(ro) if ro.has_code(ReadOnlyCode::UnsupportedSlide))
    );

    let bad_branch = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        &format!("<mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Other/></mc:AlternateContent>"),
        "",
    );
    assert!(
        matches!(open(bad_branch), OpenOutcome::ReadOnly(ro) if ro.has_code(ReadOnlyCode::UnsupportedSlide))
    );

    let dup_alt = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        &format!(
            "<p:transition/><mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Fallback><p:transition/></mc:Fallback></mc:AlternateContent>"
        ),
        "",
    );
    assert!(
        matches!(open(dup_alt), OpenOutcome::ReadOnly(ro) if ro.has_code(ReadOnlyCode::UnsupportedSlide))
    );
}

#[test]
fn preview_and_actual_playback_share_exact_state_machine_and_ordering() {
    let t0 = SlideTransition::new(TransitionEffect::Push {
        dir: CardinalDirection::Left,
    })
    .with_duration_ms(1_000)
    .with_sound(SoundAction::StartSound {
        rel_id: "rId2".to_owned(),
        name: Some("whoosh.wav".to_owned()),
        loop_sound: true,
    })
    .with_advance_on_click(true)
    .with_advance_after_ms(500);

    let t1 = SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
        .with_duration_ms(400)
        .with_sound(SoundAction::StopPreviousSound)
        .with_advance_on_click(false)
        .with_advance_after_ms(0);

    let t2 = SlideTransition::new(TransitionEffect::Cut { thru_blk: true });

    let deck = SlideshowDeck::new(vec![
        SlideshowSlide::new(
            SlideId(256),
            false,
            vec!["S0".into()],
            format!("{CANARY}-0"),
        )
        .with_transition(t0.clone()),
        SlideshowSlide::new(
            SlideId(257),
            false,
            vec!["S1".into()],
            format!("{CANARY}-1"),
        )
        .with_transition(t1.clone()),
        SlideshowSlide::new(
            SlideId(258),
            false,
            vec!["S2".into()],
            format!("{CANARY}-2"),
        )
        .with_transition(t2),
    ]);

    let mut controller = SlideshowController::new(deck, FocusTarget::new("launcher"));
    let _ = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(1),
        primary: true,
    });
    let _ = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(2),
        primary: false,
    });

    // Preview timeline for slide 0 must NOT mutate controller state.
    let mut preview = controller.preview_transition(0).expect("preview");
    assert!(!controller.is_presenting());
    assert!(controller.transition_state().is_clean());
    assert!(matches!(
        controller.preview_transition(99),
        Err(SlideshowError::SlideIndexOutOfRange { .. })
    ));

    let preview_start = preview.state().events;
    let entered = controller.enter_fullscreen().expect("enter");

    // Strip only mode tag to verify exact parity of trigger ordering.
    assert_eq!(preview_start.len(), entered.transition_events.len());
    assert_eq!(preview_start.len(), 2);
    assert!(matches!(
        &preview_start[0],
        TransitionEvent::TransitionStarted {
            mode: TransitionPlaybackMode::Preview,
            layer: TransitionLayerKind::SlideTransition,
            slide_id: SlideId(256),
            effect_label: "push",
            duration_ms: 1_000,
        }
    ));
    assert!(matches!(
        &entered.transition_events[0],
        TransitionEvent::TransitionStarted {
            mode: TransitionPlaybackMode::ActualPlayback,
            layer: TransitionLayerKind::SlideTransition,
            slide_id: SlideId(256),
            effect_label: "push",
            duration_ms: 1_000,
        }
    ));
    assert_eq!(preview_start[1], entered.transition_events[1]);
    assert!(matches!(
        &entered.transition_events[1],
        TransitionEvent::SoundCueTriggered {
            slide_id: SlideId(256),
            cue: TransitionAudioCue::Start { rel_id, loop_sound: true, .. },
        } if rel_id == "rId2"
    ));

    // Step 400ms in both preview and actual playback -> identical progress.
    let (p_ev, p_due) = preview.advance_ms(400);
    let a_step = controller.tick(Duration::from_millis(400));
    assert!(!p_due);
    assert_eq!(p_ev, a_step.transition_events);
    assert_eq!(
        p_ev,
        vec![TransitionEvent::TransitionProgressed {
            slide_id: SlideId(256),
            elapsed_ms: 400,
            duration_ms: 1_000,
            progress_per_mille: 400,
        }]
    );

    // Step remaining 600ms -> complete + arm advTm (500ms).
    let (p_ev, p_due) = preview.advance_ms(600);
    let a_step = controller.tick(Duration::from_millis(600));
    assert!(!p_due);
    assert_eq!(p_ev, a_step.transition_events);
    assert_eq!(
        p_ev,
        vec![
            TransitionEvent::TransitionProgressed {
                slide_id: SlideId(256),
                elapsed_ms: 1_000,
                duration_ms: 1_000,
                progress_per_mille: 1_000,
            },
            TransitionEvent::TransitionCompleted {
                slide_id: SlideId(256),
                layer: TransitionLayerKind::SlideTransition,
            },
            TransitionEvent::AutoAdvanceArmed {
                slide_id: SlideId(256),
                delay_ms: 500,
            },
        ]
    );

    // Advance 500ms -> preview emits AutoAdvanceTriggered; actual auto-advances
    // to slide 1, stops slide 0's sound, emits StopPrevious cue, starts fade!
    let (p_ev, p_due) = preview.advance_ms(500);
    assert!(p_due);
    assert_eq!(
        p_ev,
        vec![TransitionEvent::AutoAdvanceTriggered {
            from_slide: SlideId(256),
        }]
    );

    let auto_step = controller.tick(Duration::from_millis(500));
    assert_eq!(auto_step.current_slide, Some(1));
    assert!(controller.transition_state().active_sound.is_none());
    assert!(matches!(
        &auto_step.transition_events[0],
        TransitionEvent::AutoAdvanceTriggered {
            from_slide: SlideId(256)
        }
    ));
    assert!(matches!(
        &auto_step.transition_events[1],
        TransitionEvent::PreviousSoundStopped {
            from_slide: Some(SlideId(256))
        }
    ));
    assert!(matches!(
        &auto_step.transition_events[2],
        TransitionEvent::TransitionStarted {
            slide_id: SlideId(257),
            effect_label: "fade",
            duration_ms: 400,
            ..
        }
    ));
    assert!(matches!(
        &auto_step.transition_events[3],
        TransitionEvent::SoundCueTriggered {
            slide_id: SlideId(257),
            cue: TransitionAudioCue::StopPrevious,
        }
    ));

    // Manual click while slide 1 transition is active cancels it cleanly
    // without jumping to slide 2.
    let click_during = controller.manual_click().expect("manual click");
    assert_eq!(click_during.current_slide, Some(1));
    assert!(click_during.audience_frames.is_empty());
    assert!(matches!(
        &click_during.transition_events[0],
        TransitionEvent::TransitionCancelled {
            slide_id: SlideId(257),
            reason: TransitionCancelReason::ManualClick,
        }
    ));

    // Manual click again on slide 1 MUST NOT advance because advClick=false.
    let click_blocked = controller.manual_click().expect("blocked click");
    assert_eq!(click_blocked.current_slide, Some(1));
    assert!(click_blocked.audience_frames.is_empty());

    // Slides 0 and 1 consume 1,500 ms and 400 ms, leaving 100 ms for the cut.
    let _ = controller.jump_to(0).expect("jump 0");
    let overflow = controller.tick(Duration::from_millis(2_000));
    assert_eq!(overflow.current_slide, Some(2));
    assert_eq!(
        controller.transition_state().status,
        TransitionPlaybackStatus::Active {
            slide_id: SlideId(258),
            elapsed_ms: 100,
            duration_ms: 500,
            progress_per_mille: 200,
        }
    );
    let finished = controller.tick(Duration::from_millis(400));
    assert_eq!(finished.current_slide, Some(2));
    assert!(matches!(
        controller.transition_state().status,
        TransitionPlaybackStatus::Completed {
            slide_id: SlideId(258),
            auto_advance_armed_ms: None,
            ..
        }
    ));

    // A click after the cut completes blanks the audience until the next advance.
    let last_click = controller.manual_click().expect("last click");
    assert_eq!(last_click.phase, crate::SlideshowPhase::EndOfShow);
    assert_eq!(last_click.current_slide, None);
    assert!(controller.is_presenting());
    assert_eq!(last_click.audience_frames.len(), 1);
    assert_eq!(
        last_click.audience_frames[0].destination().id(),
        DisplayId(2)
    );
    assert_eq!(
        last_click.audience_frames[0].content(),
        &AudienceContent::Blank(crate::ShieldReason::EndOfShow)
    );
    assert!(last_click.presenter_frames.is_empty());
    assert!(last_click.focus_restored.is_none());

    // Zero speaker-notes canary leak across ALL emitted audience frames.
    for frame in auto_step
        .audience_frames
        .iter()
        .chain(overflow.audience_frames.iter())
        .chain(finished.audience_frames.iter())
        .chain(last_click.audience_frames.iter())
    {
        assert!(!format!("{frame:?}").contains(CANARY));
    }
}

#[test]
fn cancel_jump_exit_and_repeat_leave_zero_residual_state_and_preserve_privacy() {
    let loud_transition = SlideTransition::new(TransitionEffect::Blinds {
        orient: TransitionOrientation::Vertical,
    })
    .with_duration_ms(1_000)
    .with_sound(SoundAction::StartSound {
        rel_id: "rId5".to_owned(),
        name: Some("loop.wav".to_owned()),
        loop_sound: true,
    })
    .with_advance_on_click(true)
    .with_advance_after_ms(100);

    let deck = SlideshowDeck::new(vec![
        SlideshowSlide::new(SlideId(256), false, vec!["A".into()], format!("{CANARY}-0"))
            .with_transition(loud_transition.clone()),
        SlideshowSlide::new(SlideId(257), false, vec!["B".into()], format!("{CANARY}-1")),
    ]);

    let mut controller = SlideshowController::new(deck, FocusTarget::new("f"));
    let _ = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(1),
        primary: true,
    });
    let _ = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: DisplayId(2),
        primary: false,
    });

    // Enter -> cancel_transition clears active transition + active sound completely.
    let _ = controller.enter_fullscreen().expect("enter");
    assert!(controller.transition_state().active_sound.is_some());
    let cancelled = controller.cancel_transition().expect("cancel transition");
    assert!(cancelled.transition_state.is_clean());
    assert!(cancelled
        .transition_events
        .contains(&TransitionEvent::SoundStopped {
            slide_id: Some(SlideId(256)),
            reason: TransitionCancelReason::ExplicitCancel,
        }));

    // Repeat playback starts clean; exit leaves zero residual state.
    let _ = controller.exit_fullscreen().expect("exit");
    assert!(controller.transition_state().is_clean());
    let _ = controller.enter_fullscreen().expect("re-enter");
    assert!(controller.transition_state().active_sound.is_some());
    let _ = controller
        .manual_click()
        .expect("cancel active transition by click");
    let advance = controller.manual_click().expect("advance after completion");
    assert_eq!(advance.current_slide, Some(1));
    assert!(controller.transition_state().active_sound.is_none());

    // Jump back to 0, then trigger PrimaryDisplaySwapped (shielded) and verify
    // auto-advance while shielded emits ZERO presenter frames and ZERO notes!
    let _ = controller.jump_to(0).expect("jump 0");
    let _ = controller.handle_display_event(DisplayEvent::PrimaryDisplaySwapped {
        new_primary: DisplayId(2),
    });
    assert!(matches!(
        controller.output_layout(),
        OutputLayout::Shielded { .. }
    ));
    let shielded_adv = controller.tick(Duration::from_millis(2_000));
    assert_eq!(shielded_adv.current_slide, Some(1));
    assert!(shielded_adv.presenter_frames.is_empty());
    assert!(shielded_adv.audience_frames.is_empty());

    // Cancel slideshow leaves zero residual state.
    let exited = controller.cancel().expect("cancel slideshow");
    assert!(exited.transition_state.is_clean());
    assert!(controller.transition_state().is_clean());

    // Snapshot projection preserves transitions into SlideshowDeck.
    let mut doc = standard_deck();
    doc.set_slide_transition(SlideId(256), loud_transition.clone())
        .expect("set");
    let mut projected = SlideshowDeck::from_snapshot(&doc.snapshot());
    assert_eq!(
        projected.slide(0).expect("slide 0").transition,
        Some(loud_transition)
    );
    projected
        .set_slide_transition(0, None)
        .expect("clear deck transition");
    assert_eq!(projected.slide(0).expect("slide 0").transition, None);
    assert!(matches!(
        projected.set_slide_transition(99, None),
        Err(SlideshowError::SlideIndexOutOfRange { .. })
    ));

    // Verify Preview Timeline cancel / idle tick / default.
    let mut idle = TransitionTimeline::default();
    assert!(idle.state().is_clean());
    let (ev, due) = idle.advance_ms(100);
    assert!(ev.is_empty() && !due);
    let _ = idle.cancel(TransitionCancelReason::ReplayReset);
    assert!(idle.state().is_clean());

    // Ensure no audience slide ever carried canary.
    for frame in exited.audience_frames {
        assert!(matches!(frame.content(), AudienceContent::Blank(_)));
    }
}

#[test]
fn timeline_and_parser_edge_cases_cover_defaults_and_rejections() {
    // 0ms transition with advTm arms auto-advance immediately; completing a
    // timed transition without advTm leaves auto_advance_armed_ms = None.
    let instant_auto = SlideTransition::none().with_advance_after_ms(300);
    let (mut tl, ev) = TransitionTimeline::start_preview(SlideId(1), Some(&instant_auto));
    assert!(ev.contains(&TransitionEvent::AutoAdvanceArmed {
        slide_id: SlideId(1),
        delay_ms: 300,
    }));
    // Entering a new slide while active cancels the previous transition.
    let timed_no_adv = SlideTransition::new(TransitionEffect::Dissolve).with_duration_ms(200);
    let _ = tl.enter_slide(
        TransitionPlaybackMode::Preview,
        SlideId(2),
        Some(&timed_no_adv),
        TransitionCancelReason::SlideChanged,
    );
    let cancel_ev = tl.enter_slide(
        TransitionPlaybackMode::Preview,
        SlideId(3),
        Some(&timed_no_adv),
        TransitionCancelReason::SlideChanged,
    );
    assert!(matches!(
        cancel_ev[0],
        TransitionEvent::TransitionCancelled {
            slide_id: SlideId(2),
            reason: TransitionCancelReason::SlideChanged,
        }
    ));
    let (done_ev, due) = tl.advance_ms(200);
    assert!(!due);
    assert!(done_ev.contains(&TransitionEvent::TransitionCompleted {
        slide_id: SlideId(3),
        layer: TransitionLayerKind::SlideTransition,
    }));

    // Empty p:sndAc parses as SoundAction::None.
    let empty_snd = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        "<p:transition><p:sndAc/></p:transition>",
        "",
    );
    assert_eq!(
        editable(empty_snd)
            .slide_transition(SlideId(256))
            .expect("read"),
        Some(SlideTransition::none())
    );

    // Default-attribute OOXML elements parse to expected defaults.
    let defaults = [
        (
            "<p:transition><p:push/></p:transition>",
            TransitionEffect::Push {
                dir: CardinalDirection::Left,
            },
        ),
        (
            "<p:transition><p:wipe/></p:transition>",
            TransitionEffect::Wipe {
                dir: CardinalDirection::Left,
            },
        ),
        (
            "<p:transition><p:split/></p:transition>",
            TransitionEffect::Split {
                orient: TransitionOrientation::Horizontal,
                dir: SplitDirection::Out,
            },
        ),
        (
            "<p:transition><p:cover/></p:transition>",
            TransitionEffect::Cover {
                dir: EightDirection::Left,
            },
        ),
        (
            "<p:transition><p:pull/></p:transition>",
            TransitionEffect::Uncover {
                dir: EightDirection::Left,
            },
        ),
        (
            "<p:transition><p:blinds/></p:transition>",
            TransitionEffect::Blinds {
                orient: TransitionOrientation::Horizontal,
            },
        ),
        (
            "<p:transition><p:checker/></p:transition>",
            TransitionEffect::Checker {
                orient: TransitionOrientation::Horizontal,
            },
        ),
        (
            "<p:transition><p:comb/></p:transition>",
            TransitionEffect::Comb {
                orient: TransitionOrientation::Horizontal,
            },
        ),
        (
            "<p:transition><p:strips/></p:transition>",
            TransitionEffect::Strips {
                dir: OrdinalDirection::LeftUp,
            },
        ),
        (
            "<p:transition><p:randomBar/></p:transition>",
            TransitionEffect::RandomBar {
                orient: TransitionOrientation::Horizontal,
            },
        ),
        (
            "<p:transition><p:wheel/></p:transition>",
            TransitionEffect::Wheel {
                spokes: DEFAULT_WHEEL_SPOKES,
            },
        ),
    ];
    for (raw, expected) in defaults {
        let doc = editable(deck_with_transition_xml("ppt/slides/slide1.xml", raw, ""));
        assert_eq!(
            doc.slide_transition(SlideId(256))
                .expect("read")
                .expect("present")
                .effect,
            expected,
            "default parse failed for {raw}"
        );
    }

    // Standalone `validate()` rejects wrong root after namespace-wrap retry,
    // and rejects empty unknown XML.
    let bad_ns_root = SlideTransition::new(TransitionEffect::Unknown {
        raw_xml: "<p14:reveal/>".to_owned(),
        namespace_hints: Vec::new(),
    });
    assert!(matches!(
        bad_ns_root.validate(),
        Err(TransitionError::InvalidUnknownXml(_))
    ));
    assert!(matches!(
        splice_slide_transition(
            &format!("<p:sld xmlns:p=\"{PM_NS}\"><p:cSld><p:spTree/></p:cSld></p:sld>"),
            &SlideTransition::new(TransitionEffect::Unknown {
                raw_xml: "<p:fade/>".to_owned(),
                namespace_hints: Vec::new(),
            }),
            true
        ),
        Err(TransitionError::InvalidUnknownXml(_))
    ));

    // AlternateContent branch with mixed text is refused read-only.
    let alt_mixed = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        &format!(
            "<mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Fallback>oops<p:transition/></mc:Fallback></mc:AlternateContent>"
        ),
        "",
    );
    assert!(
        matches!(open(alt_mixed), OpenOutcome::ReadOnly(ro) if ro.has_code(ReadOnlyCode::UnsupportedSlide))
    );

    // Multiple non-sndAc children and mixed text inside p:transition preserve verbatim.
    for raw in [
        "<p:transition>text<p:fade/></p:transition>",
        "<p:transition><p:fade/><p:circle/></p:transition>",
        "<p:transition><p:sndAc>text</p:sndAc></p:transition>",
        "<p:transition><p:sndAc><p:endSnd/><p:endSnd/></p:sndAc></p:transition>",
        "<p:transition><p:sndAc><p:endSnd>text</p:endSnd></p:sndAc></p:transition>",
        "<p:transition><p:sndAc><p:stSnd loop=\"bad\"><p:snd r:embed=\"rId2\"/></p:stSnd></p:sndAc></p:transition>",
        "<p:transition><p:sndAc><p:stSnd><p:snd r:embed=\"rId2\" extra=\"1\"/></p:stSnd></p:sndAc></p:transition>",
        "<p:transition><p:sndAc><p:stSnd><p:other/></p:stSnd></p:sndAc></p:transition>",
    ] {
        let doc = editable(deck_with_transition_xml("ppt/slides/slide1.xml", raw, ""));
        let trans = doc
            .slide_transition(SlideId(256))
            .expect("read")
            .expect("present");
        assert!(trans.is_unknown(), "expected Unknown for {raw}");
        assert_eq!(trans.to_xml().expect("verbatim"), raw);
    }

    // Slide with unknown effect using valid `p14:reveal` attrs preserved on invalid dir.
    let bad_reveal = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        &format!("<p:transition xmlns:p14=\"{P14_NS}\"><p14:reveal dir=\"u\"/></p:transition>"),
        "",
    );
    assert!(editable(bad_reveal)
        .slide_transition(SlideId(256))
        .expect("read")
        .expect("present")
        .is_unknown());

    // Error display on SlideshowController::manual_click / cancel_transition while idle.
    let deck = SlideshowDeck::new(vec![SlideshowSlide::new(
        SlideId(256),
        false,
        vec!["S0".into()],
        "",
    )]);
    let mut idle_ctrl = SlideshowController::new(deck, FocusTarget::new("f"));
    assert_eq!(
        idle_ctrl.manual_click().err(),
        Some(SlideshowError::NotPresenting)
    );
    assert_eq!(
        idle_ctrl.cancel_transition().err(),
        Some(SlideshowError::NotPresenting)
    );
}

#[test]
fn d05_review_regressions_timing_cancel_strips_raw_xml_and_unknown_metadata() {
    // 1. Clicking during an active automatic-only transition (`advClick=false`,
    //    `advTm=Some(100)`) must keep auto-advance armed instead of stranding.
    let auto_only = SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
        .with_duration_ms(500)
        .with_advance_on_click(false)
        .with_advance_after_ms(100);
    let deck = SlideshowDeck::new(vec![
        SlideshowSlide::new(SlideId(1), false, vec!["A".into()], "").with_transition(auto_only),
        SlideshowSlide::new(SlideId(2), false, vec!["B".into()], ""),
    ]);
    let mut ctrl = SlideshowController::new(deck, FocusTarget::new("f"));
    let _ = ctrl.enter_fullscreen().expect("enter");
    let clicked = ctrl.manual_click().expect("click during active auto-only");
    assert_eq!(clicked.current_slide, Some(0));
    assert!(clicked
        .transition_events
        .contains(&TransitionEvent::AutoAdvanceArmed {
            slide_id: SlideId(1),
            delay_ms: 100,
        }));
    // Idle manual click still MUST NOT bypass `advClick=false`.
    let blocked = ctrl.manual_click().expect("blocked manual click");
    assert_eq!(blocked.current_slide, Some(0));
    // Tick advances cleanly once the armed 100ms delay completes.
    let adv = ctrl.tick(Duration::from_millis(100));
    assert_eq!(adv.current_slide, Some(1));

    // 2. `tick(200)` and `tick(100); tick(100)` land on the exact same slide for
    //    consecutive `advTm=Some(100)` slides, and sub-ms fractions are carried.
    let step_100 = SlideTransition::none().with_advance_after_ms(100);
    let make_3 = || {
        SlideshowDeck::new(vec![
            SlideshowSlide::new(SlideId(1), false, vec!["0".into()], "")
                .with_transition(step_100.clone()),
            SlideshowSlide::new(SlideId(2), false, vec!["1".into()], "")
                .with_transition(step_100.clone()),
            SlideshowSlide::new(SlideId(3), false, vec!["2".into()], ""),
        ])
    };
    let mut c_one = SlideshowController::new(make_3(), FocusTarget::new("f"));
    let _ = c_one.enter_fullscreen().expect("enter");
    let t_one = c_one.tick(Duration::from_millis(200));

    let mut c_two = SlideshowController::new(make_3(), FocusTarget::new("f"));
    let _ = c_two.enter_fullscreen().expect("enter");
    let _ = c_two.tick(Duration::from_millis(100));
    let t_two = c_two.tick(Duration::from_millis(100));
    assert_eq!(t_one.current_slide, Some(2));
    assert_eq!(t_one.current_slide, t_two.current_slide);

    // Sub-ms accumulation: 600us + 600us = 1.2ms -> advances 1ms cleanly.
    let tiny = SlideTransition::none().with_advance_after_ms(1);
    let mut c_frac = SlideshowController::new(
        SlideshowDeck::new(vec![
            SlideshowSlide::new(SlideId(1), false, vec!["0".into()], "").with_transition(tiny),
            SlideshowSlide::new(SlideId(2), false, vec!["1".into()], ""),
        ]),
        FocusTarget::new("f"),
    );
    let _ = c_frac.enter_fullscreen().expect("enter");
    assert_eq!(
        c_frac.tick(Duration::from_micros(600)).current_slide,
        Some(0)
    );
    assert_eq!(
        c_frac.tick(Duration::from_micros(600)).current_slide,
        Some(1)
    );

    // Loop termination for consecutive `duration=0, advTm=Some(0)` slides.
    let zero_adv = SlideTransition::none().with_advance_after_ms(0);
    let mut c_zero = SlideshowController::new(
        SlideshowDeck::new(vec![
            SlideshowSlide::new(SlideId(1), false, vec!["0".into()], "")
                .with_transition(zero_adv.clone()),
            SlideshowSlide::new(SlideId(2), false, vec!["1".into()], "").with_transition(zero_adv),
            SlideshowSlide::new(SlideId(3), false, vec!["2".into()], ""),
        ]),
        FocusTarget::new("f"),
    );
    let _ = c_zero.enter_fullscreen().expect("enter");
    assert_eq!(c_zero.tick(Duration::from_millis(0)).current_slide, Some(2));

    // 3. `cancel_transition()` preserves `advClick=false` (never bypasses it).
    let no_click = SlideTransition::new(TransitionEffect::Dissolve)
        .with_duration_ms(1_000)
        .with_advance_on_click(false);
    let mut c_cancel = SlideshowController::new(
        SlideshowDeck::new(vec![
            SlideshowSlide::new(SlideId(1), false, vec!["0".into()], "").with_transition(no_click),
            SlideshowSlide::new(SlideId(2), false, vec!["1".into()], ""),
        ]),
        FocusTarget::new("f"),
    );
    let _ = c_cancel.enter_fullscreen().expect("enter");
    let cancelled = c_cancel.cancel_transition().expect("cancel");
    assert!(cancelled.transition_state.is_clean());
    let after_cancel_click = c_cancel.manual_click().expect("click after cancel");
    assert_eq!(after_cancel_click.current_slide, Some(0));
    assert!(after_cancel_click.audience_frames.is_empty());

    // 4. `validate_unknown_raw_xml` rejects stray non-XML text and smuggled `<p:timing>`
    //    inside `<mc:AlternateContent>`.
    for bad_raw in [
        "<p:transition/>INJECTED_TEXT".to_owned(),
        "JUNK<p:transition/>JUNK".to_owned(),
        format!(
            "<mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Fallback><p:timing><p:tnLst/></p:timing></mc:Fallback></mc:AlternateContent>"
        ),
        format!(
            "<mc:AlternateContent xmlns:mc=\"{MC_NS}\"><mc:Choice Requires=\"p14\"><p:transition/></mc:Choice><mc:Fallback><p:timing/></mc:Fallback></mc:AlternateContent>"
        ),
    ] {
        let trans = SlideTransition::new(TransitionEffect::Unknown {
            raw_xml: bad_raw.clone(),
            namespace_hints: Vec::new(),
        });
        assert!(
            matches!(trans.validate(), Err(TransitionError::InvalidUnknownXml(_))),
            "standalone validate must reject {bad_raw}"
        );
        assert!(
            matches!(
                splice_slide_transition(
                    &format!("<p:sld xmlns:p=\"{PM_NS}\"><p:cSld><p:spTree/></p:cSld></p:sld>"),
                    &trans,
                    true,
                ),
                Err(TransitionError::InvalidUnknownXml(_))
            ),
            "splice must reject {bad_raw}"
        );
    }

    // 5. Reject silent discard of edited timing/sound on an Unknown transition
    //    whose `raw_xml` is left unchanged.
    let morph_xml = "<p:transition spd=\"med\" p14:dur=\"1200\"><p159:morph option=\"byObject\"/></p:transition>";
    let bytes = deck_with_transition_xml(
        "ppt/slides/slide1.xml",
        morph_xml,
        &format!("xmlns:p14=\"{P14_NS}\" xmlns:p159=\"{P159_NS}\""),
    );
    let mut doc = editable(bytes);
    let mut edited = doc
        .slide_transition(SlideId(256))
        .expect("read")
        .expect("present");
    edited.duration_ms = Some(2_500);
    assert!(matches!(
        doc.set_slide_transition(SlideId(256), edited.clone()),
        Err(EditError::InvalidEdit(_))
    ));
    assert!(matches!(
        doc.replace_slide_transition(SlideId(256), edited),
        Err(EditError::InvalidEdit(_))
    ));
    assert_eq!(doc.revision(), 0);
}
