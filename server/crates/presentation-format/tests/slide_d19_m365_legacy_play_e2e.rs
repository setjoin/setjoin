//! D19 (#1035) synthetic deck comparisons and local slideshow playback.
//! Profile observations describe individual effects and grant no runtime access.

use std::time::Duration;

use setjoin_presentation_format::compat_365::{
    Capability::{self, Editable, PlayOnly, Preview, Unavailable},
    Catalog, DeltaGroup, DuplicateEffect,
    Effect::{self, Animation, Font, Media, Transition},
    Operation::{Open, Play, ReEdit, Select},
    M365,
};
use setjoin_presentation_format::{
    basic_transition_variant_catalog, complex_transition_variant_catalog, open, ComplexTransition,
    FocusTarget, PresentationSnapshot, SlideId, SlideTransition, SlideshowController,
    SlideshowError, TransitionCapability, TransitionEvent, TransitionPlaybackMode,
    TransitionPlaybackStatus, MAX_ADVANCE_AFTER_MS, MAX_TRANSITION_DURATION_MS,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// Supply the ZIP writer used by this crate's synthetic unit-test fixture.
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

const RANDOM: Effect = Transition("random", "default");
const LEGACY_SLIDE: SlideId = SlideId(fixture::SLIDE_IDS[2]);

fn random_xml(duration: u32, delay: u32) -> String {
    format!(
        r#"<p:transition xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main" p14:dur="{duration}" advClick="0" advTm="{delay}"><p:random/></p:transition>"#
    )
}

fn reopen_deck(legacy: &str) -> PresentationSnapshot {
    let mut deck = fixture::Fixture::standard();
    for (part, xml) in [
        (
            "ppt/slides/slide1.xml",
            "<p:transition><p:fade/></p:transition>",
        ),
        (
            "ppt/slides/slide2.xml",
            r#"<p:transition><p:fade thruBlk="1"/></p:transition>"#,
        ),
        ("ppt/slides/slide3.xml", legacy),
        (
            "ppt/slides/slide4.xml",
            r#"<p:transition xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main"><p14:ripple dir="center"/></p:transition>"#,
        ),
    ] {
        deck.replace(part, "</p:sld>", &format!("{xml}</p:sld>"));
    }
    let doc = open(deck.bytes()).into_editable().expect("synthetic deck");
    open(doc.to_bytes().unwrap())
        .into_editable()
        .expect("reopened deck")
        .snapshot()
}

fn operations(capability: Capability) -> [Option<bool>; 4] {
    [Open, Play, Select, ReEdit].map(|op| capability.allows(op))
}

#[test]
fn reopened_deck_distinguishes_exact_variants_including_the_hidden_fade() {
    let deck = reopen_deck(&random_xml(800, 20));
    let catalog = Catalog::compare(M365).unwrap();
    let variants = basic_transition_variant_catalog()
        .into_iter()
        .chain(complex_transition_variant_catalog())
        .collect::<Vec<_>>();
    let mut report = Vec::new();
    for slide in &deck.slides {
        let transition = slide.transition.as_ref().unwrap();
        // Shared complex effects normalize to texture effects on reopen.
        let variant = variants
            .iter()
            .find(|v| SlideTransition::new(v.effect.clone()).effect == transition.effect)
            .expect("recognized variant");
        let row = catalog
            .get(Transition(variant.family, variant.variant_key))
            .unwrap();
        assert!(!row.pending());
        report.push((
            slide.id,
            slide.hidden,
            row.effect,
            row.group(),
            row.m365.unwrap(),
        ));
    }
    assert_eq!(
        report,
        [
            (
                SlideId(256),
                false,
                Transition("fade", "smooth"),
                Some(DeltaGroup::Changed),
                Editable("duration-and-sound")
            ),
            (
                SlideId(257),
                true,
                Transition("fade", "thruBlk"),
                None,
                Editable("duration")
            ),
            (
                LEGACY_SLIDE,
                false,
                RANDOM,
                Some(DeltaGroup::LegacyPlayOnly),
                PlayOnly
            ),
            (
                SlideId(259),
                false,
                Transition("ripple", "center"),
                Some(DeltaGroup::Added),
                Editable("origin")
            ),
        ]
    );
}

#[test]
fn legacy_random_plays_until_the_exact_duration_and_advance_boundaries() {
    let catalog = Catalog::compare(M365).unwrap();
    let row = catalog.get(RANDOM).unwrap();
    for profile in [row.ltsc_2024, row.m365] {
        assert_eq!(
            operations(profile.unwrap()),
            [Some(true), Some(true), Some(false), Some(false)]
        );
    }

    let deck = reopen_deck(&random_xml(
        MAX_TRANSITION_DURATION_MS,
        MAX_ADVANCE_AFTER_MS,
    ));
    let mut show = SlideshowController::from_snapshot(&deck, FocusTarget::new("slides"));
    show.enter_fullscreen().unwrap();
    let start = show.next_slide().unwrap();
    assert_eq!(show.current_slide_id(), Some(LEGACY_SLIDE));
    assert_eq!(
        start.transition_state.mode,
        TransitionPlaybackMode::ActualPlayback
    );
    assert!(!start.transition_state.advance_on_click);
    let half = Duration::from_millis(u64::from(MAX_TRANSITION_DURATION_MS) / 2);
    show.tick(half);
    assert_eq!(
        show.current_transition_frame().unwrap().complex_frame(),
        Some(ComplexTransition::Random.frame(0.5))
    );
    let completed = show.tick(half);
    assert_eq!(
        completed.transition_state.status,
        TransitionPlaybackStatus::Completed {
            slide_id: LEGACY_SLIDE,
            auto_advance_armed_ms: Some(MAX_ADVANCE_AFTER_MS),
            auto_advance_elapsed_ms: 0,
        }
    );
    show.manual_click().unwrap();
    show.tick(Duration::from_millis(u64::from(MAX_ADVANCE_AFTER_MS) - 1));
    assert_eq!(show.current_slide_id(), Some(LEGACY_SLIDE));
    let advanced = show.tick(Duration::from_millis(1));
    assert_eq!(show.current_slide_id(), Some(SlideId(259)));
    assert_eq!(
        advanced.transition_events.first(),
        Some(&TransitionEvent::AutoAdvanceTriggered {
            from_slide: LEGACY_SLIDE
        })
    );
    assert!(show.exit_fullscreen().unwrap().transition_state.is_clean());
}

#[test]
fn minimum_duration_and_zero_delay_advance_once_on_the_first_whole_millisecond() {
    let deck = reopen_deck(&random_xml(1, 0));
    let mut show = SlideshowController::from_snapshot(&deck, FocusTarget::new("slides"));
    show.enter_fullscreen().unwrap();
    show.next_slide().unwrap();
    show.tick(Duration::from_micros(999));
    assert_eq!(show.current_slide_id(), Some(LEGACY_SLIDE));
    let step = show.tick(Duration::from_micros(1));
    let advances: Vec<_> = step
        .transition_events
        .iter()
        .filter_map(|event| match event {
            TransitionEvent::AutoAdvanceTriggered { from_slide } => Some(*from_slide),
            _ => None,
        })
        .collect();
    assert_eq!(advances, [LEGACY_SLIDE]);
    assert_eq!(show.current_slide_id(), Some(SlideId(259)));
    assert_eq!(
        show.current_transition_frame().unwrap().effect_label,
        "ripple"
    );
}

#[test]
fn play_only_observation_cannot_clear_an_opaque_timing_gap() {
    let catalog = Catalog::compare(M365).unwrap();
    assert_eq!(catalog.get(RANDOM).unwrap().m365, Some(PlayOnly));
    for (duration, delay) in [
        (0, 0),
        (MAX_TRANSITION_DURATION_MS + 1, 0),
        (1, MAX_ADVANCE_AFTER_MS + 1),
    ] {
        let raw = random_xml(duration, delay);
        let deck = reopen_deck(&raw);
        let inventory = deck.transition_inventory();
        let [gap] = inventory.gaps() else {
            panic!("expected exactly one preserved transition for {raw}");
        };
        assert_eq!(gap.slide_id, LEGACY_SLIDE);
        assert_eq!(gap.raw_xml, raw);
        let mut show = SlideshowController::from_snapshot(&deck, FocusTarget::new("slides"));
        assert_eq!(
            show.enter_fullscreen().unwrap_err(),
            SlideshowError::UnsupportedCapability {
                index: 2,
                effect: "unknown",
                required: TransitionCapability::Unsupported,
            }
        );
        assert_eq!(show.current_slide_id(), None);
        assert!(show.transition_state().is_clean());
    }
}

#[test]
fn revised_observations_keep_play_only_preview_and_missing_results_distinct() {
    let original = Catalog::compare(M365).unwrap();
    let candidate = [
        (Font("variable-axes"), PlayOnly),
        (Media("legacy-narration"), Preview),
        (Animation("legacy-build"), Unavailable),
        (Transition("fade", "smooth"), PlayOnly),
        (Animation("fade"), Editable("on-click")),
        (Transition("random", "alternate"), PlayOnly),
    ];
    let catalog = Catalog::compare(&candidate).unwrap();
    for (key, before, after) in [
        (Font("variable-axes"), Editable("weight"), PlayOnly),
        (Media("legacy-narration"), PlayOnly, Preview),
        (Animation("legacy-build"), PlayOnly, Unavailable),
        (
            Animation("fade"),
            Editable("on-click"),
            Editable("on-click"),
        ),
    ] {
        let old = original.get(key).unwrap();
        let new = catalog.get(key).unwrap();
        assert_eq!(old.m365, Some(before), "{key:?}");
        assert_eq!(new.m365, Some(after), "{key:?}");
        assert_eq!(old.ltsc_2024, new.ltsc_2024, "{key:?}");
        assert!(!new.pending());
    }
    let restricted: Vec<_> = catalog
        .group(DeltaGroup::LegacyPlayOnly)
        .map(|row| {
            (
                row.effect,
                row.ltsc_2024.unwrap(),
                operations(row.m365.unwrap()),
            )
        })
        .collect();
    let play_only = [Some(true), Some(true), Some(false), Some(false)];
    assert_eq!(
        restricted,
        [
            (Font("variable-axes"), Unavailable, play_only),
            (
                Transition("fade", "smooth"),
                Editable("duration"),
                play_only
            ),
        ]
    );
    let narration = catalog.get(Media("legacy-narration")).unwrap();
    assert_eq!(narration.group(), Some(DeltaGroup::Preview));
    assert_eq!(operations(narration.m365.unwrap()), [None; 4]);
    let build = catalog.get(Animation("legacy-build")).unwrap();
    assert_eq!(build.group(), Some(DeltaGroup::Changed));
    assert_eq!(operations(build.m365.unwrap()), [Some(false); 4]);
    assert_eq!(catalog.get(Animation("fade")).unwrap().group(), None);

    for (key, baseline, current) in [
        (RANDOM, Some(PlayOnly), None),
        (Transition("random", "alternate"), None, Some(PlayOnly)),
    ] {
        let row = catalog.get(key).unwrap();
        assert_eq!((row.ltsc_2024, row.m365), (baseline, current));
        assert!(row.pending());
        assert_eq!(row.group(), None);
    }
}

#[test]
fn conflicting_edit_claim_rejects_the_entire_profile_in_either_order() {
    for key in [Media("legacy-narration"), Animation("legacy-build"), RANDOM] {
        let mut candidate = M365.to_vec();
        candidate.push((key, Editable("restored")));
        assert_eq!(Catalog::compare(&candidate), Err(DuplicateEffect(key)));
        candidate.reverse();
        assert_eq!(Catalog::compare(&candidate), Err(DuplicateEffect(key)));
    }
}
