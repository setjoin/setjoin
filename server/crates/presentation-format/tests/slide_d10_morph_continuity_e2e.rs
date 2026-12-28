//! D10 (#1145) object identity through matching, scrubbing and adjacent PPTX transitions.

use setjoin_presentation_format::morph::{
    FadeReason, FrameBounds, MatchReason, MorphError, MorphMode, MorphObject, MorphPlan,
    MorphSlide, ObjectKind,
};
use setjoin_presentation_format::{open, Bounds, ObjectId, SlideId};

fn shape(id: u32, name: &str) -> MorphObject {
    MorphObject {
        id: ObjectId(id),
        name: name.into(),
        kind: ObjectKind::Shape,
        parent: None,
        bounds: Some(Bounds::new(10, 20, 40, 12).unwrap()),
        rotation_deg: 0.0,
        opacity: 1.0,
        text: String::new(),
    }
}

fn slide(id: u32, objects: Vec<MorphObject>) -> MorphSlide {
    MorphSlide {
        id: SlideId(id),
        objects,
    }
}

#[test]
fn repeated_hints_reserve_ids_then_consume_each_copy_once_in_paint_order() {
    let mut caption = shape(8, "caption");
    caption.text = "A B".into();
    let from = slide(
        256,
        vec![
            shape(9, "!!pin"),
            shape(3, "!!pin"),
            shape(6, "!!pin"),
            shape(2, "!!pin"),
            shape(4, "card"),
            shape(5, "label"),
            caption.clone(),
        ],
    );
    let to = slide(
        257,
        vec![
            shape(6, "!!pin"),
            shape(20, "!!pin"),
            shape(10, "!!pin"),
            shape(5, "card"),
            shape(2, "card"),
            caption,
        ],
    );

    // The ordinary card at ID 2 remains available even when the last pin has no copy.
    for (mode, caption_runs) in [
        (MorphMode::Objects, 0),
        (MorphMode::Words, 2),
        (MorphMode::Characters, 3),
    ] {
        let plan = MorphPlan::new(&from, &to, mode).unwrap();
        let pairs: Vec<_> = plan
            .matches()
            .iter()
            .map(|track| {
                (
                    track.source.as_ref().unwrap().id.get(),
                    track.target.as_ref().map(|o| o.id.get()),
                    track.reason,
                    track.duplicate_name,
                )
            })
            .collect();
        assert_eq!(
            pairs,
            [
                (6, Some(6), MatchReason::BangName, true),
                (9, Some(20), MatchReason::BangName, true),
                (3, Some(10), MatchReason::BangName, true),
                (5, Some(5), MatchReason::StableId, true),
                (8, Some(8), MatchReason::StableId, false),
                (4, Some(2), MatchReason::SameName, true),
                (
                    2,
                    None,
                    MatchReason::FadeOut(FadeReason::UnmatchedBangName),
                    true
                ),
            ]
        );
        assert_eq!(plan.matches()[4].runs.len(), caption_runs);
    }
}

#[test]
fn missing_geometry_releases_the_hint_and_incompatible_objects_fade_in_place() {
    let mut missing = shape(2, "!!mark");
    missing.bounds = None;
    let mut outgoing = shape(4, "summary");
    outgoing.text = "total".into();
    outgoing.opacity = 0.5;
    let mut incoming = shape(4, "summary");
    incoming.kind = ObjectKind::Table;
    incoming.bounds = Some(Bounds::new(90, 30, 80, 60).unwrap());
    incoming.text = "total".into();
    let from = slide(256, vec![missing, shape(3, "!!mark"), outgoing]);
    let to = slide(257, vec![shape(2, "!!mark"), incoming]);
    let plan = MorphPlan::new(&from, &to, MorphMode::Words).unwrap();
    let frame = plan.snapshot(0.25);
    let [mark, absent, old, new] = frame.objects.as_slice() else {
        panic!("expected a moving mark and three independent fades");
    };
    assert_eq!(mark.track.reason, MatchReason::BangName);
    assert_eq!(mark.track.source.as_ref().unwrap().id, ObjectId(3));
    assert_eq!(mark.track.target.as_ref().unwrap().id, ObjectId(2));
    assert!(mark.track.duplicate_name);
    assert_eq!(
        absent.track.reason,
        MatchReason::FadeOut(FadeReason::MissingGeometry)
    );
    assert_eq!((absent.bounds, absent.opacity), (None, 0.75));
    assert_eq!(
        old.track.reason,
        MatchReason::FadeOut(FadeReason::IncompatibleKind)
    );
    assert_eq!(
        new.track.reason,
        MatchReason::FadeIn(FadeReason::IncompatibleKind)
    );
    assert_eq!((old.opacity, new.opacity), (0.375, 0.25));
    assert_eq!((old.bounds.unwrap().x, new.bounds.unwrap().x), (10.0, 90.0));
    assert!(old.runs.is_empty() && new.runs.is_empty());
}

fn group(id: u32, name: &str, parent: Option<ObjectId>) -> MorphObject {
    MorphObject {
        kind: ObjectKind::Group,
        parent,
        ..shape(id, name)
    }
}

#[test]
fn changing_only_the_grandparent_preserves_absolute_child_motion() {
    let mut child = shape(2, "!!dot");
    child.parent = Some(ObjectId(3));
    child.rotation_deg = -30.0;
    child.opacity = 0.25;
    let mut moved = child.clone();
    moved.id = ObjectId(12);
    moved.parent = Some(ObjectId(13));
    moved.bounds = Some(Bounds::new(-9, 32, 18, 26).unwrap());
    moved.rotation_deg = 60.0;
    moved.opacity = 0.75;
    let from = slide(
        256,
        vec![
            child,
            group(3, "inner", Some(ObjectId(4))),
            group(4, "left", None),
            group(5, "right", None),
        ],
    );
    let mut to = slide(
        257,
        vec![
            moved,
            group(13, "inner", Some(ObjectId(14))),
            group(14, "left", None),
            group(15, "right", None),
        ],
    );
    to.objects[1].opacity = 0.0;
    let original = MorphPlan::new(&from, &to, MorphMode::Objects).unwrap();
    assert_eq!(original.matches().len(), 4);
    assert!(original.matches().iter().all(|track| !track.regrouped));

    to.objects[1].parent = Some(ObjectId(15));
    let changed = MorphPlan::new(&from, &to, MorphMode::Objects).unwrap();
    let flags: Vec<_> = changed.matches().iter().map(|m| m.regrouped).collect();
    assert_eq!(flags, [true, true, false, false]);
    let mid = changed.snapshot(0.5);
    let dot = &mid.objects[0];
    assert_eq!(dot.track.reason, MatchReason::BangName);
    assert_eq!(dot.track.target.as_ref().unwrap().id, ObjectId(12));
    assert_eq!(
        dot.bounds,
        Some(FrameBounds {
            x: 0.5,
            y: 26.0,
            width: 29.0,
            height: 19.0,
        })
    );
    assert_eq!((dot.rotation_deg, dot.opacity), (15.0, 0.5));
    assert_eq!(changed.snapshot(f64::INFINITY), changed.snapshot(1.0));
    assert_eq!(changed.snapshot(f64::NAN), changed.snapshot(0.0));
    assert_eq!(changed.snapshot(0.5), mid);
}

#[test]
fn a_matching_hint_cannot_hide_a_broken_target_ancestry() {
    let from = slide(256, vec![shape(2, "!!dot")]);
    let mut child = shape(2, "!!dot");
    child.parent = Some(ObjectId(3));
    for parent in [
        shape(3, "not a group"),
        group(3, "dangling", Some(ObjectId(4))),
        group(3, "cycle", Some(ObjectId(3))),
    ] {
        let to = slide(257, vec![child.clone(), parent]);
        assert_eq!(
            MorphPlan::new(&from, &to, MorphMode::Objects),
            Err(MorphError::InvalidObject(ObjectId(2)))
        );
    }
}

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared synthetic fixture expects an in-memory archive writer.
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

#[test]
fn saved_word_morphs_meet_at_the_edited_middle_object_despite_id_reuse() {
    let mut package = fixture::Fixture::standard();
    for (number, name) in [(1, "Title 1"), (2, "Body 1"), (3, "Title 1")] {
        package.replace(
            &format!("ppt/slides/slide{number}.xml"),
            &format!(r#"name="{name}""#),
            r#"name="!!focus""#,
        );
    }
    let middle = SlideId(257);
    let last = SlideId(258);
    let mut deck = open(package.bytes()).into_editable().unwrap();
    for slide in [middle, last] {
        deck.set_slide_transition(slide, MorphMode::Words.transition())
            .unwrap();
    }
    deck.set_paragraph_text(last, ObjectId(2), 0, "Budget Plan")
        .unwrap();
    let mut reopened = open(deck.to_bytes().unwrap()).into_editable().unwrap();
    reopened
        .set_paragraph_text(middle, ObjectId(3), 1, "Plan")
        .unwrap();
    let saved = reopened.to_bytes().unwrap();
    let arriving = MorphPlan::from_pptx(&saved, middle).unwrap();
    let leaving = MorphPlan::from_pptx(&saved, last).unwrap();
    assert_eq!(
        (arriving.source_slide, arriving.target_slide),
        (SlideId(256), middle)
    );
    assert_eq!((leaving.source_slide, leaving.target_slide), (middle, last));
    let end = arriving.snapshot(1.0);
    let start = leaving.snapshot(0.0);
    let arrived = &end.objects[0];
    let departing = &start.objects[0];
    assert_eq!(arrived.track.reason, MatchReason::BangName);
    assert_eq!(departing.track.reason, MatchReason::BangName);
    assert_eq!(arrived.track.source.as_ref().unwrap().id, ObjectId(2));
    assert_eq!(departing.track.target.as_ref().unwrap().id, ObjectId(2));
    let shared = arrived.track.target.as_ref().unwrap();
    assert_eq!(shared, departing.track.source.as_ref().unwrap());
    assert_eq!(shared.id, ObjectId(3));
    assert_eq!(shared.text, "Opening\nPlan\nNext steps");
    assert_eq!(arrived.bounds, departing.bounds);
    assert_eq!(arrived.bounds.unwrap().y, 1_600_200.0);
    assert_eq!((arrived.opacity, departing.opacity), (1.0, 1.0));
    // "Plan" moves from offset 10 to 8 to 7, counting the paragraph break.
    let arrive = &arrived.runs[1];
    let leave = &departing.runs[1];
    assert_eq!(
        (arrive.run.text.as_str(), leave.run.text.as_str()),
        ("Plan", "Plan")
    );
    assert_eq!((arrive.run.source, leave.run.target), (Some(10), Some(7)));
    assert_eq!((arrive.offset, leave.offset), (8.0, 8.0));
    assert_eq!((arrive.opacity, leave.opacity), (1.0, 1.0));
}
