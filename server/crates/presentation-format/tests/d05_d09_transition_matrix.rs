//! D05-D09 transition XML and PPTX round trips.
#![forbid(unsafe_code)]

use fixture::{Fixture, SLIDE_IDS};
use setjoin_presentation_format::{
    basic_transition_variant_catalog, complex_transition_variant_catalog,
    ltsc_2024_transitions::preflight_pptx, open, pattern_transition_variant_catalog,
    spatial_transition_variant_catalog, EditError, SlideId, SlideTransition, SoundAction,
    TransitionEffect, TransitionError, TransitionSpeed, TransitionVariantDescriptor,
    MAX_ADVANCE_AFTER_MS, MAX_TRANSITION_DURATION_MS,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared fixture needs a ZIP writer. The library's archive module is private.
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

fn insert(deck: &mut Fixture, number: usize, xml: &str) {
    deck.replace(
        &format!("ppt/slides/slide{number}.xml"),
        "</p:sld>",
        &format!("{xml}</p:sld>"),
    );
}

fn check_catalog(catalog: Vec<TransitionVariantDescriptor>, count: usize) {
    assert_eq!(catalog.len(), count);
    let mut distinct = std::collections::BTreeSet::new();
    for variant in catalog {
        let label = (variant.family, variant.variant_key);
        let expected = SlideTransition::new(variant.effect.clone())
            .with_speed(TransitionSpeed::Medium)
            .with_duration_ms(725)
            .with_advance_on_click(false)
            .with_advance_after_ms(1200)
            .with_sound(SoundAction::StopPreviousSound);
        let direct = expected.to_xml().unwrap();
        let alternate = expected.to_alternate_content_xml().unwrap();
        assert!(
            distinct.insert(direct.clone()),
            "duplicate XML for {label:?}"
        );

        // Exercise both import paths and the document editor in the same package.
        let mut deck = Fixture::standard();
        insert(&mut deck, 1, &direct);
        insert(&mut deck, 2, &alternate);
        let slide = deck.text("ppt/slides/slide1.xml");
        let tree = roxmltree::Document::parse(&slide).unwrap();
        let (prefix, tag) = variant.ooxml_element.split_once(':').unwrap();
        assert!(
            tree.descendants()
                .any(|n| n.has_tag_name((variant.namespace_uri, tag))),
            "{label:?}"
        );
        if prefix == "p" {
            assert_eq!(alternate, direct, "{label:?}");
        } else {
            assert!(
                alternate.contains(&format!("Requires=\"{prefix}\"")),
                "{label:?}"
            );
            assert!(alternate.contains("<mc:Fallback>"), "{label:?}");
        }

        let mut doc = open(deck.bytes())
            .into_editable()
            .expect("editable matrix deck");
        doc.set_slide_transition(SlideId(SLIDE_IDS[2]), expected.clone())
            .unwrap();
        let saved = doc.to_bytes().unwrap();
        assert_eq!(preflight_pptx(&saved), Ok(()), "{label:?}");
        let snapshot = open(saved).into_editable().unwrap().snapshot();
        for (index, slide) in snapshot.slides[..3].iter().enumerate() {
            assert_eq!(
                slide.transition.as_ref(),
                Some(&expected),
                "{label:?} slide {index}"
            );
            if let TransitionEffect::Complex(complex) = variant.effect {
                // Shared D07/D09 markup reopens as Texture or Newsflash.
                let effect = &slide.transition.as_ref().unwrap().effect;
                assert_eq!(effect.as_complex(), Some(complex), "{label:?}");
            }
        }
    }
}

#[test]
fn basic_and_directional_xml() {
    check_catalog(basic_transition_variant_catalog(), 50);
}

#[test]
fn mask_xml() {
    check_catalog(pattern_transition_variant_catalog(), 59);
}

#[test]
fn spatial_3d_xml() {
    check_catalog(spatial_transition_variant_catalog(), 86);
}

#[test]
fn complex_xml() {
    check_catalog(complex_transition_variant_catalog(), 32);
}

fn start_sound(id: &str, name: &str) -> SoundAction {
    SoundAction::StartSound {
        rel_id: id.into(),
        name: Some(name.into()),
        loop_sound: true,
    }
}

#[test]
fn timing_and_sound_endpoints_survive_save() {
    let mut doc = open(Fixture::standard().bytes()).into_editable().unwrap();
    let cases = [
        SlideTransition::new(TransitionEffect::Dissolve)
            .with_duration_ms(1)
            .with_advance_after_ms(0)
            .with_sound(start_sound("rId42", "A & B <\"cue\">\t\n")),
        SlideTransition::new(TransitionEffect::Fade { thru_blk: true })
            .with_duration_ms(MAX_TRANSITION_DURATION_MS)
            .with_advance_after_ms(MAX_ADVANCE_AFTER_MS)
            .with_sound(start_sound(&"a".repeat(4096), &"é".repeat(2048))),
    ];
    for (id, transition) in SLIDE_IDS.into_iter().zip(&cases) {
        doc.set_slide_transition(SlideId(id), transition.clone())
            .unwrap();
    }
    let saved = doc.to_bytes().unwrap();
    let snapshot = open(saved).into_editable().unwrap().snapshot();
    for (index, expected) in cases.iter().enumerate() {
        assert_eq!(snapshot.slides[index].transition.as_ref(), Some(expected));
    }
}

#[test]
fn invalid_metadata_cannot_be_serialized() {
    for duration in [0, MAX_TRANSITION_DURATION_MS + 1] {
        assert_eq!(
            SlideTransition::none().with_duration_ms(duration).to_xml(),
            Err(TransitionError::InvalidDurationMs(duration))
        );
    }
    let delay = MAX_ADVANCE_AFTER_MS + 1;
    assert_eq!(
        SlideTransition::none()
            .with_advance_after_ms(delay)
            .to_xml(),
        Err(TransitionError::InvalidAdvanceAfterMs(delay))
    );
    let serialize = |id: &str, name: &str| {
        SlideTransition::none()
            .with_sound(start_sound(id, name))
            .to_xml()
    };
    assert_eq!(
        serialize("  ", "cue"),
        Err(TransitionError::EmptySoundRelId)
    );
    for invalid in ["a".repeat(4097), "bad\0value".into()] {
        assert!(matches!(
            serialize(&invalid, "cue"),
            Err(TransitionError::InvalidSoundRelId(_))
        ));
        assert!(matches!(
            serialize("rId42", &invalid),
            Err(TransitionError::InvalidSoundName(_))
        ));
    }
}

#[test]
fn unknown_extension_and_fallback_survive_edits_and_undo_verbatim() {
    let unknown = [
        r#"<p:transition xmlns:x="urn:example:future" x:mode="A&amp;B"><p:fade/><x:extra value="007"/></p:transition>"#,
        r#"<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><mc:Choice xmlns:x="urn:example:future" Requires="x"><p:transition><x:spin/></p:transition></mc:Choice><mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"#,
    ];
    let mut deck = Fixture::standard();
    for (index, raw) in unknown.iter().enumerate() {
        insert(&mut deck, index + 1, raw);
    }
    let mut doc = open(deck.bytes()).into_editable().unwrap();
    let first = SlideId(SLIDE_IDS[0]);
    doc.set_slide_hidden(first, true).unwrap();
    let before = doc.to_bytes().unwrap();
    let revision = doc.revision();
    assert!(matches!(
        doc.clear_slide_transition(first),
        Err(EditError::InvalidEdit(_))
    ));
    assert!(matches!(
        doc.set_slide_transition(SlideId(SLIDE_IDS[1]), SlideTransition::none()),
        Err(EditError::InvalidEdit(_))
    ));
    assert_eq!(doc.revision(), revision);
    assert_eq!(doc.to_bytes().unwrap(), before);
    doc.replace_slide_transition(first, SlideTransition::none())
        .unwrap();
    assert_eq!(doc.snapshot().transition_inventory().gaps().len(), 1);
    assert!(doc.undo());
    let snapshot = open(doc.to_bytes().unwrap())
        .into_editable()
        .unwrap()
        .snapshot();
    let inventory = snapshot.transition_inventory();
    assert!(inventory.blocks_group_pass());
    assert_eq!(inventory.gaps().len(), unknown.len());
    for (index, gap) in inventory.gaps().iter().enumerate() {
        assert_eq!(gap.slide_id, SlideId(SLIDE_IDS[index]));
        assert_eq!(gap.raw_xml, unknown[index]);
        assert!(gap
            .namespace_hints
            .iter()
            .any(|ns| ns == "urn:example:future"));
    }
}
