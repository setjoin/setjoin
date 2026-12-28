//! Synthetic D10 (#1145) continuity, interpolation and PPTX reopen checks.
#![forbid(unsafe_code)]

use std::io::{Cursor, Write};

use setjoin_presentation_format::morph::{
    FadeReason, FrameBounds, MatchReason, MorphError, MorphMode, MorphObject, MorphPlan,
    MorphSlide, ObjectKind, MAX_CHARACTERS, MAX_NAME_BYTES, MAX_OBJECTS, MAX_TOKENS,
};
use setjoin_presentation_format::{
    copy_selection_to_slide, open, Bounds, ObjectId, ObjectRegistry, ShapeFill, ShapeGeometry,
    ShapeObject, SlideId, SlideObject, TransitionEffect,
};

fn shape(id: u32, name: &str, text: &str) -> MorphObject {
    MorphObject {
        id: ObjectId(id),
        name: name.into(),
        kind: ObjectKind::Shape,
        parent: None,
        bounds: Some(Bounds::new(-10, 20, 80, 40).unwrap()),
        rotation_deg: 0.0,
        opacity: 1.0,
        text: text.into(),
    }
}

fn plan(
    a: Vec<MorphObject>,
    b: Vec<MorphObject>,
    mode: MorphMode,
) -> Result<MorphPlan, MorphError> {
    MorphPlan::new(
        &MorphSlide {
            id: SlideId(256),
            objects: a,
        },
        &MorphSlide {
            id: SlideId(257),
            objects: b,
        },
        mode,
    )
}

fn pairs(plan: &MorphPlan) -> Vec<(Option<u32>, Option<u32>, MatchReason)> {
    plan.matches()
        .iter()
        .map(|track| {
            (
                track.source.as_ref().map(|s| s.id.get()),
                track.target.as_ref().map(|s| s.id.get()),
                track.reason,
            )
        })
        .collect()
}

#[test]
fn explicit_names_override_ids_and_conflicting_hints_never_fall_through() {
    let a = vec![
        shape(2, "!!Logo", ""),
        shape(3, "!!Badge", ""),
        shape(4, "!!Gone", ""),
    ];
    let b = vec![
        shape(2, "!!Badge", ""),
        shape(3, "!!Logo", ""),
        shape(4, "!!gone", ""),
    ];
    let p = plan(a, b, MorphMode::Objects).unwrap();
    assert_eq!(
        pairs(&p),
        [
            (Some(2), Some(3), MatchReason::BangName),
            (Some(3), Some(2), MatchReason::BangName),
            (
                Some(4),
                None,
                MatchReason::FadeOut(FadeReason::UnmatchedBangName)
            ),
            (
                None,
                Some(4),
                MatchReason::FadeIn(FadeReason::UnmatchedBangName)
            ),
        ]
    );
}

#[test]
fn reserve_exact_ids_before_consuming_copies_in_paint_order() {
    let a = vec![
        shape(2, "!!A", ""),
        shape(3, "!!A", ""),
        shape(4, "box", ""),
        shape(5, "old", ""),
        shape(6, "box", ""),
        shape(7, "box", ""),
    ];
    let b = vec![
        shape(3, "!!A", ""),
        shape(8, "!!A", ""),
        shape(5, "box", ""),
        shape(20, "box", ""),
        shape(10, "box", ""),
    ];
    let p = plan(a.clone(), b.clone(), MorphMode::Objects).unwrap();
    assert_eq!(p, plan(a, b, MorphMode::Objects).unwrap());
    assert_eq!(
        pairs(&p),
        [
            (Some(3), Some(3), MatchReason::BangName),
            (Some(2), Some(8), MatchReason::BangName),
            (Some(5), Some(5), MatchReason::StableId),
            (Some(4), Some(20), MatchReason::SameName),
            (Some(6), Some(10), MatchReason::SameName),
            (
                Some(7),
                None,
                MatchReason::FadeOut(FadeReason::NoAvailablePartner)
            ),
        ]
    );
    assert!(p.matches().iter().all(|track| track.duplicate_name));
}

#[test]
fn geometryless_objects_incompatible_kinds_and_empty_names_fade() {
    let mut connector = shape(2, "line", "");
    connector.kind = ObjectKind::Connector;
    connector.bounds = None;
    let mut table = shape(3, "box", "");
    table.kind = ObjectKind::Table;
    let p = plan(
        vec![connector.clone(), table, shape(4, "", "")],
        vec![connector, shape(3, "box", ""), shape(5, "", "")],
        MorphMode::Objects,
    )
    .unwrap();
    assert_eq!(
        pairs(&p),
        [
            (
                Some(2),
                None,
                MatchReason::FadeOut(FadeReason::MissingGeometry)
            ),
            (
                Some(3),
                None,
                MatchReason::FadeOut(FadeReason::IncompatibleKind)
            ),
            (
                Some(4),
                None,
                MatchReason::FadeOut(FadeReason::NoAvailablePartner)
            ),
            (
                None,
                Some(2),
                MatchReason::FadeIn(FadeReason::MissingGeometry)
            ),
            (
                None,
                Some(3),
                MatchReason::FadeIn(FadeReason::IncompatibleKind)
            ),
            (
                None,
                Some(5),
                MatchReason::FadeIn(FadeReason::NoAvailablePartner)
            ),
        ]
    );
    assert_eq!(p.snapshot(0.7).objects[0].bounds, None);
}

fn registry() -> ObjectRegistry {
    let mut registry = ObjectRegistry::new(SlideId(256));
    for (i, name) in ["!!focus", "label", "aside"].into_iter().enumerate() {
        let meta = registry.mint_meta(name).unwrap();
        let shape = ShapeObject::new(
            meta,
            ShapeGeometry::Rectangle,
            Bounds::new(i as i64 * 100, 20, 90, 40).unwrap(),
            ShapeFill::None,
            name,
        )
        .with_rotation(30);
        registry.insert_object(SlideObject::Shape(shape)).unwrap();
    }
    registry
}

#[test]
fn d03_copy_and_nested_regrouping_preserve_absolute_child_motion() {
    let mut registry = registry();
    let inner = registry.group_objects(&[ObjectId(2), ObjectId(3)]).unwrap();
    let outer = registry.group_objects(&[inner, ObjectId(4)]).unwrap();
    let mut copy = ObjectRegistry::new(SlideId(257));
    let report = copy_selection_to_slide(&registry, &[outer], &mut copy).unwrap();
    let source = MorphSlide::from_registry(&registry).unwrap();
    let target = MorphSlide::from_registry(&copy).unwrap();
    let first = MorphPlan::new(&source, &target, MorphMode::Objects).unwrap();
    assert_eq!(first.matches().len(), 5);
    assert!(first.matches().iter().all(|m| !m.regrouped));
    let focus = report.id_map[&ObjectId(2)];
    assert_eq!(
        pairs(&first)[0],
        (Some(2), Some(focus.0), MatchReason::BangName)
    );

    copy.ungroup_object(report.id_map[&outer]).unwrap();
    copy.move_by(report.id_map[&inner], 200, -40).unwrap();
    let changed = MorphSlide::from_registry(&copy).unwrap();
    let second = MorphPlan::new(&source, &changed, MorphMode::Objects).unwrap();
    assert!(second.matches()[0].regrouped);
    assert_eq!(second.matches()[0].target.as_ref().unwrap().id, focus);
    let mid = second.snapshot(0.5);
    assert_eq!(mid.objects[0].bounds.unwrap().x, 100.0);
    assert_eq!(mid.objects[0].bounds.unwrap().y, 0.0);
    assert_eq!(mid.objects[0].rotation_deg, 30.0);
    assert_eq!(
        second.matches().last().unwrap().reason,
        MatchReason::FadeOut(FadeReason::NoAvailablePartner)
    );
}

#[test]
fn interpolation_clamps_progress_and_unpaired_objects_keep_their_boxes() {
    let mut a = shape(2, "a", "old");
    a.rotation_deg = -30.0;
    a.opacity = 0.25;
    let mut b = shape(2, "b", "new");
    b.bounds = Some(Bounds::new(30, 100, 20, 80).unwrap());
    b.rotation_deg = 90.0;
    b.opacity = 0.75;
    let p = plan(
        vec![a, shape(3, "out", "")],
        vec![b, shape(4, "in", "")],
        MorphMode::Objects,
    )
    .unwrap();
    for t in [f64::NAN, -1.0, f64::NEG_INFINITY] {
        assert_eq!(p.snapshot(t), p.snapshot(0.0));
    }
    for t in [2.0, f64::INFINITY] {
        assert_eq!(p.snapshot(t), p.snapshot(1.0));
    }
    let mid = p.snapshot(0.25);
    let object = &mid.objects[0];
    assert!(object.runs.is_empty());
    assert_eq!(
        object.bounds,
        Some(FrameBounds {
            x: 0.0,
            y: 40.0,
            width: 65.0,
            height: 50.0
        })
    );
    assert_eq!((object.rotation_deg, object.opacity), (0.0, 0.375));
    assert_eq!(
        (mid.objects[1].opacity, mid.objects[2].opacity),
        (0.75, 0.25)
    );
    assert_eq!(mid.objects[1].bounds, p.snapshot(0.0).objects[1].bounds);
    assert_eq!(mid.objects[2].bounds, p.snapshot(1.0).objects[2].bounds);
    assert_eq!(p.snapshot(1.0).objects[0].opacity, 0.75);
    assert_eq!(p.snapshot(1.0).objects[1].opacity, 0.0);
    assert_eq!(p.snapshot(0.0).objects[2].opacity, 0.0);
}

#[test]
fn words_use_scalar_offsets_and_pair_equal_occurrences_once() {
    let a = shape(2, "title", "猫  go\tgo old");
    let mut b = shape(2, "title", "go\n猫 new go");
    b.opacity = 0.5;
    let p = plan(vec![a], vec![b], MorphMode::Words).unwrap();
    let frame = p.snapshot(0.5);
    let runs = &frame.objects[0].runs;
    let actual: Vec<_> = runs
        .iter()
        .map(|f| {
            (
                f.run.text.as_str(),
                f.run.source,
                f.run.target,
                f.offset,
                f.opacity,
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            ("猫", Some(0), Some(3), 1.5, 0.75),
            ("go", Some(3), Some(0), 1.5, 0.75),
            ("go", Some(6), Some(9), 7.5, 0.75),
            ("old", Some(9), None, 9.0, 0.375),
            ("new", None, Some(5), 5.0, 0.375),
        ]
    );
    assert_eq!(p.snapshot(1.0).objects[0].runs[3].opacity, 0.0);
    assert_eq!(p.snapshot(0.0).objects[0].runs[4].opacity, 0.0);
}

#[test]
fn characters_handle_multibyte_repeats_whitespace_and_combining_marks() {
    let p = plan(
        vec![shape(2, "a", "😀a😀 e\u{301}")],
        vec![shape(2, "a", "a😀é ")],
        MorphMode::Characters,
    )
    .unwrap();
    let runs = &p.matches()[0].runs;
    assert_eq!(
        runs.iter()
            .map(|r| (r.text.as_str(), r.source, r.target))
            .collect::<Vec<_>>(),
        [
            ("😀", Some(0), Some(1)),
            ("a", Some(1), Some(0)),
            ("😀", Some(2), None),
            (" ", Some(3), Some(3)),
            ("e", Some(4), None),
            ("\u{301}", Some(5), None),
            ("é", None, Some(2)),
        ]
    );
    let frame = p.snapshot(0.25);
    assert_eq!(frame.objects[0].runs[0].offset, 0.25);
    assert_eq!(frame.objects[0].runs[2].opacity, 0.75);
    assert_eq!(frame.objects[0].runs[6].opacity, 0.25);
}

#[test]
fn invalid_objects_and_corrupt_registry_are_rejected() {
    let base = shape(2, "", "");
    assert_eq!(
        plan(vec![base.clone(), base.clone()], vec![], MorphMode::Objects),
        Err(MorphError::InvalidObject(base.id))
    );
    for bad in [
        MorphObject {
            opacity: f64::NAN,
            ..base.clone()
        },
        MorphObject {
            rotation_deg: f64::INFINITY,
            ..base.clone()
        },
        MorphObject {
            bounds: Some(Bounds::new(i64::MAX, 0, 1, 2).unwrap()),
            ..base.clone()
        },
        MorphObject {
            parent: Some(base.id),
            kind: ObjectKind::Group,
            ..base.clone()
        },
    ] {
        assert_eq!(
            plan(vec![], vec![bad], MorphMode::Objects),
            Err(MorphError::InvalidObject(base.id))
        );
    }
    let mut registry = registry();
    registry.get_mut(ObjectId(2)).unwrap().meta_mut().id = ObjectId(5);
    assert!(matches!(
        MorphSlide::from_registry(&registry),
        Err(MorphError::InvalidRegistry(_))
    ));
}

#[test]
fn aggregate_limits_include_unmatched_objects_and_are_inclusive() {
    let mut objects: Vec<_> = (1..=MAX_OBJECTS)
        .map(|id| shape(id as u32, "", ""))
        .collect();
    assert_eq!(
        plan(objects.clone(), vec![], MorphMode::Objects)
            .unwrap()
            .matches()
            .len(),
        MAX_OBJECTS
    );
    objects.push(shape(MAX_OBJECTS as u32 + 1, "", ""));
    assert_eq!(
        plan(objects, vec![], MorphMode::Objects),
        Err(MorphError::TooManyObjects)
    );
    assert_eq!(
        plan(
            vec![],
            vec![shape(2, &"x".repeat(MAX_NAME_BYTES + 1), "")],
            MorphMode::Objects
        ),
        Err(MorphError::NameTooLong(ObjectId(2)))
    );
    let long = shape(2, "a", &"猫".repeat(MAX_CHARACTERS));
    assert!(plan(vec![long.clone()], vec![], MorphMode::Objects).is_ok());
    assert_eq!(
        plan(vec![], vec![long, shape(3, "b", "x")], MorphMode::Objects),
        Err(MorphError::TooManyCharacters)
    );
    for (mode, text) in [(MorphMode::Words, "x "), (MorphMode::Characters, "😀")] {
        let many = shape(2, "a", &text.repeat(MAX_TOKENS));
        let p = plan(vec![many.clone()], vec![many.clone()], mode).unwrap();
        assert_eq!(p.snapshot(0.5).objects[0].runs.len(), MAX_TOKENS);
        assert_eq!(
            plan(vec![many, shape(3, "b", "x")], vec![], mode),
            Err(MorphError::TooManyTokens)
        );
    }
}

// Minimal in-memory OPC package for the admitted text-shape slice.
const P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const M: &str = "http://schemas.microsoft.com/office/powerpoint/2015/09/main";

fn rels(items: &[(&str, &str)]) -> String {
    let mut xml = String::from(
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for (i, (kind, target)) in items.iter().enumerate() {
        xml.push_str(&format!(
            r#"<Relationship Id="rId{i}" Type="{R}/{kind}" Target="{target}"/>"#
        ));
    }
    xml + "</Relationships>"
}

fn slide(id: u32, x: u32, text: &str, transition: &str) -> String {
    let extra = id + 1;
    let rotation = x * 60_000;
    format!(
        r#"<p:sld xmlns:p="{P}" xmlns:a="{A}" xmlns:m="{M}">
        <p:cSld><p:spTree>
        <p:nvGrpSpPr><p:cNvPr id="1" name=""/></p:nvGrpSpPr><p:grpSpPr/>
        <p:sp><p:nvSpPr><p:cNvPr id="{id}" name="!!Title"/></p:nvSpPr>
        <p:spPr><a:xfrm rot="{rotation}"><a:off x="{x}" y="10"/><a:ext cx="50" cy="20"/></a:xfrm></p:spPr>
        <p:txBody><a:bodyPr/><a:p><a:r><a:t>{text}</a:t></a:r></a:p><a:p><a:r><a:t>猫</a:t></a:r></a:p></p:txBody></p:sp>
        <p:sp><p:nvSpPr><p:cNvPr id="{extra}" name="label {extra}"/></p:nvSpPr><p:spPr/></p:sp>
        </p:spTree></p:cSld>{transition}</p:sld>"#
    )
}

fn fixture(transition: &str) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut entry = |name: &str, xml: String| {
        zip.start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
        zip.write_all(xml.as_bytes()).unwrap();
    };
    let mut types = String::from(
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>"#,
    );
    for (part, kind) in [
        ("presentation", "presentationml.presentation.main"),
        ("slideMasters/slideMaster1", "presentationml.slideMaster"),
        ("slideLayouts/slideLayout1", "presentationml.slideLayout"),
        ("theme/theme1", "theme"),
        ("slides/slide1", "presentationml.slide"),
        ("slides/slide2", "presentationml.slide"),
    ] {
        types.push_str(&format!(r#"<Override PartName="/ppt/{part}.xml" ContentType="application/vnd.openxmlformats-officedocument.{kind}+xml"/>"#));
    }
    entry("[Content_Types].xml", types + "</Types>");
    entry(
        "_rels/.rels",
        rels(&[("officeDocument", "ppt/presentation.xml")]),
    );
    entry(
        "ppt/presentation.xml",
        format!(
            r#"<p:presentation xmlns:p="{P}" xmlns:r="{R}"><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId0"/></p:sldMasterIdLst><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst><p:sldSz cx="12192000" cy="6858000"/></p:presentation>"#
        ),
    );
    entry(
        "ppt/_rels/presentation.xml.rels",
        rels(&[
            ("slideMaster", "slideMasters/slideMaster1.xml"),
            ("slide", "slides/slide1.xml"),
            ("slide", "slides/slide2.xml"),
        ]),
    );
    entry(
        "ppt/theme/theme1.xml",
        format!(r#"<a:theme xmlns:a="{A}"/>"#),
    );
    entry(
        "ppt/slideMasters/slideMaster1.xml",
        format!(r#"<p:sldMaster xmlns:p="{P}"/>"#),
    );
    entry(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        rels(&[
            ("slideLayout", "../slideLayouts/slideLayout1.xml"),
            ("theme", "../theme/theme1.xml"),
        ]),
    );
    entry(
        "ppt/slideLayouts/slideLayout1.xml",
        format!(r#"<p:sldLayout xmlns:p="{P}"/>"#),
    );
    entry(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        rels(&[("slideMaster", "../slideMasters/slideMaster1.xml")]),
    );
    for i in 1..=2 {
        entry(
            &format!("ppt/slides/_rels/slide{i}.xml.rels"),
            rels(&[("slideLayout", "../slideLayouts/slideLayout1.xml")]),
        );
    }
    entry("ppt/slides/slide1.xml", slide(2, 0, "move this", ""));
    entry(
        "ppt/slides/slide2.xml",
        slide(8, 90, "this moves", transition),
    );
    zip.finish().unwrap().into_inner()
}

#[test]
fn all_modes_persist_through_d05_save_edit_reopen_and_rebuild_identically() {
    let target = SlideId(257);
    for mode in [MorphMode::Objects, MorphMode::Words, MorphMode::Characters] {
        let mut deck = open(fixture("")).into_editable().unwrap();
        let transition = mode.transition();
        let xml = transition.to_xml().unwrap();
        assert!(xml.contains("<p:fade/>"));
        deck.set_slide_transition(target, transition.clone())
            .unwrap();
        let saved = deck.to_bytes().unwrap();
        let before = MorphPlan::from_pptx(&saved, target).unwrap();
        assert_eq!(before.mode, mode);
        assert_eq!(
            pairs(&before),
            [
                (Some(2), Some(8), MatchReason::BangName),
                (
                    Some(3),
                    None,
                    MatchReason::FadeOut(FadeReason::MissingGeometry)
                ),
                (
                    None,
                    Some(9),
                    MatchReason::FadeIn(FadeReason::MissingGeometry)
                ),
            ]
        );
        assert_eq!(
            before.matches()[0].target.as_ref().unwrap().text,
            "this moves\n猫"
        );
        assert_eq!(
            before.matches()[0].runs.is_empty(),
            mode == MorphMode::Objects
        );
        let mid = before.snapshot(0.5);
        assert_eq!(mid.objects[0].bounds.unwrap().x, 45.0);
        assert_eq!(mid.objects[0].rotation_deg, 45.0);
        let mut reopened = open(saved).into_editable().unwrap();
        assert_eq!(reopened.slide_transition(target).unwrap(), Some(transition));
        assert!(reopened.clear_slide_transition(target).is_err());
        reopened
            .set_paragraph_text(target, ObjectId(8), 0, "moved")
            .unwrap();
        let edit = reopened.to_bytes().unwrap();
        let edited = MorphPlan::from_pptx(&edit, target).unwrap();
        assert_eq!(
            edited.matches()[0].target.as_ref().unwrap().text,
            "moved\n猫"
        );
        assert!(reopened.undo());
        let after = MorphPlan::from_pptx(&reopened.to_bytes().unwrap(), target).unwrap();
        assert_eq!(before, after);
        for t in [0.0, 0.25, 0.5, 1.0] {
            assert_eq!(before.snapshot(t), after.snapshot(t));
        }
        let resaved = open(edit).into_editable().unwrap().to_bytes().unwrap();
        assert_eq!(MorphPlan::from_pptx(&resaved, target).unwrap(), edited);
    }
}

#[test]
fn duplicated_and_reordered_slides_use_current_adjacency_after_reopen() {
    let mut deck = open(fixture("")).into_editable().unwrap();
    let original = SlideId(256);
    let target = SlideId(257);
    deck.set_slide_transition(target, MorphMode::Words.transition())
        .unwrap();
    let copy = deck.duplicate_slide(original).unwrap();
    deck.set_paragraph_text(copy, ObjectId(2), 0, "copy")
        .unwrap();
    let saved = deck.to_bytes().unwrap();
    let plan = MorphPlan::from_pptx(&saved, target).unwrap();
    assert_eq!(plan.source_slide, copy);
    assert_eq!(plan.matches()[0].source.as_ref().unwrap().text, "copy\n猫");

    let mut reopened = open(saved).into_editable().unwrap();
    reopened.move_slide(1, 0).unwrap();
    let reordered = MorphPlan::from_pptx(&reopened.to_bytes().unwrap(), target).unwrap();
    assert_eq!(reordered.source_slide, original);
    assert_eq!(
        reordered.matches()[0].source.as_ref().unwrap().text,
        "move this\n猫"
    );
    assert_eq!(pairs(&reordered), pairs(&plan));
}

#[test]
fn inherited_prefix_and_timing_survive_reopen_without_changing_d05() {
    let xml = r#"<p:transition spd="med" advTm="800"><m:morph option="byWord"/></p:transition>"#;
    let original = fixture(xml);
    let target = SlideId(257);
    let p = MorphPlan::from_pptx(&original, target).unwrap();
    assert_eq!(p.mode, MorphMode::Words);
    let doc = open(original).into_editable().unwrap();
    let transition = doc.slide_transition(target).unwrap().unwrap();
    assert_eq!(transition.advance_after_ms, Some(800));
    assert!(matches!(transition.effect,TransitionEffect::Unknown{raw_xml,..} if raw_xml==xml));
    assert_eq!(
        MorphPlan::from_pptx(&doc.to_bytes().unwrap(), target).unwrap(),
        p
    );
}

#[test]
fn morph_and_transition_metadata_use_the_first_supported_choice_on_reopen() {
    let target = SlideId(257);
    let wrapper = format!(
        r#"<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:ext="urn:future">
        <mc:Choice Requires="m ext"><p:transition advTm="100"><m:morph option="byObject"/></p:transition></mc:Choice>
        <mc:Choice xmlns:ext="{M}" xmlns:dur="http://schemas.microsoft.com/office/powerpoint/2010/main" Requires="  dur&#9;ext   p  "><p:transition dur:dur="725" advTm="200"><ext:morph option="byWord"/></p:transition></mc:Choice>
        <mc:Choice Requires="m"><p:transition advTm="300"><m:morph option="byChar"/></p:transition></mc:Choice>
        <mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback>
        </mc:AlternateContent>"#
    );
    let mut doc = open(fixture(&wrapper)).into_editable().unwrap();
    let transition = doc.slide_transition(target).unwrap().unwrap();
    assert_eq!(transition.advance_after_ms, Some(200));
    assert_eq!(transition.duration_ms, Some(725));
    assert!(
        matches!(transition.effect, TransitionEffect::Unknown { raw_xml, .. } if raw_xml == wrapper)
    );
    assert!(doc.clear_slide_transition(target).is_err());
    assert_eq!(doc.revision(), 0);
    doc.set_paragraph_text(target, ObjectId(8), 0, "updated")
        .unwrap();
    let saved = doc.to_bytes().unwrap();
    let plan = MorphPlan::from_pptx(&saved, target).unwrap();
    assert_eq!(plan.mode, MorphMode::Words);
    assert_eq!(
        plan.matches()[0].target.as_ref().unwrap().text,
        "updated\n猫"
    );
    let reopened = open(saved).into_editable().unwrap();
    assert_eq!(
        MorphPlan::from_pptx(&reopened.to_bytes().unwrap(), target).unwrap(),
        plan
    );

    let skipped = wrapper.replace(
        r#"Requires="  dur&#9;ext   p  ""#,
        r#"Requires="ext missing""#,
    );
    assert_eq!(
        MorphPlan::from_pptx(&fixture(&skipped), target)
            .unwrap()
            .mode,
        MorphMode::Characters
    );
    for first in [r#"<p:cut/>"#, r#"<ext:morph option="future"/>"#] {
        let other = wrapper.replace(r#"<ext:morph option="byWord"/>"#, first);
        assert_eq!(
            MorphPlan::from_pptx(&fixture(&other), target),
            Err(MorphError::UnsupportedTransition)
        );
    }
    let earlier = wrapper.replace(
        r#"<mc:Choice Requires="m ext">"#,
        r#"<mc:Choice Requires="p"><p:transition><p:cut/></p:transition></mc:Choice><mc:Choice Requires="m ext">"#,
    );
    let bytes = fixture(&earlier);
    assert_eq!(
        MorphPlan::from_pptx(&bytes, target),
        Err(MorphError::UnsupportedTransition)
    );
    let deck = open(bytes).into_editable().unwrap();
    assert!(matches!(
        deck.slide_transition(target).unwrap().unwrap().effect,
        TransitionEffect::Cut { .. }
    ));
    let long_prefix = "powerpointExtensionNamespaceForMorph";
    let long = wrapper
        .replace("xmlns:ext=", &format!("xmlns:{long_prefix}="))
        .replace("ext:morph", &format!("{long_prefix}:morph"))
        .replace("m ext", &format!("m {long_prefix}"))
        .replace("&#9;ext", &format!("&#9;{long_prefix}"));
    assert_eq!(
        MorphPlan::from_pptx(&fixture(&long), target).unwrap().mode,
        MorphMode::Words
    );
    let opaque = skipped.replace(r#"Requires="m""#, r#"Requires="ext""#);
    assert_eq!(
        MorphPlan::from_pptx(&fixture(&opaque), target),
        Err(MorphError::UnsupportedTransition)
    );
}

#[test]
fn unrelated_unknown_and_ambiguous_effects_are_never_treated_as_morph() {
    for effect in [
        r#"<m:morph option="future"/>"#,
        r#"<m:morph xmlns:m="urn:other" option="byWord"/>"#,
        r#"<m:morph option="byChar"/><p:fade/>"#,
        r#"<p:fade/>"#,
    ] {
        let bytes = fixture(&format!("<p:transition>{effect}</p:transition>"));
        assert_eq!(
            MorphPlan::from_pptx(&bytes, SlideId(257)),
            Err(MorphError::UnsupportedTransition)
        );
    }
    assert_eq!(
        MorphPlan::from_pptx(&fixture(""), SlideId(256)),
        Err(MorphError::NoAdjacentPair(SlideId(256)))
    );
    assert!(matches!(
        MorphPlan::from_pptx(b"invalid", SlideId(257)),
        Err(MorphError::InvalidPackage(_))
    ));
}
