#![forbid(unsafe_code)]

mod support;

use std::io::{Cursor, Write};

use setjoin_office_docx::complex_objects::{
    Editability::*,
    Object, ObjectDocument, ObjectEdit, ObjectError, ObjectId,
    ObjectKind::{self, *},
    Placement, Reason, MAX_OBJECTS, MAX_VALUE_BYTES,
};
use setjoin_office_docx::{Document, OpenError};
use zip::{write::SimpleFileOptions, DateTime, ZipWriter};

const MAIN: &str = "word/document.xml";
const RELS: &str = "word/_rels/document.xml.rels";
const MATH: &str = r#"<m:oMath><m:r><m:t>x</m:t></m:r><m:r><m:t>+1</m:t></m:r></m:oMath>"#;
const BOX: &str = "<w:txbxContent><w:p><w:r><w:t>box</w:t></w:r></w:p></w:txbxContent>";
const GROUP: &str = r#"<w:r><w:drawing><wp:anchor wp14:anchorId="BEEF0001">
<wp:positionH relativeFrom="page"><wp:posOffset>-42</wp:posOffset></wp:positionH>
<wp:positionV relativeFrom="margin"><wp:align>top</wp:align></wp:positionV>
<wp:extent cx="120000" cy="80000"/><wp:docPr id="12" name='Group'/>
<a:graphic><a:graphicData><wpg:wgp><wpg:grpSp><wpg:cNvPr id="15" name="nested"/>
<wps:wsp><wps:cNvPr id="17" name="Shape"/><wps:txbx><w:txbxContent>
<w:p><w:r><w:t>box &amp; text</w:t></w:r></w:p><w:p><w:r><w:t>second</w:t></w:r></w:p>
</w:txbxContent></wps:txbx></wps:wsp><wps:wsp/></wpg:grpSp></wpg:wgp>
</a:graphicData></a:graphic></wp:anchor></w:drawing></w:r>"#;

fn xml(body: &str) -> String {
    support::wrap_document(&format!(
        r#"<w:p w14:paraId="DEAD0001"
 xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup"
 xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"
 xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
 xmlns:wp14="http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing"
 xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
 xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"
 xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:v="urn:schemas-microsoft-com:vml"
 xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">{body}</w:p>"#
    ))
}

fn package(body: &str, extras: &[(&str, &[u8])]) -> Vec<u8> {
    let mut parts = support::base_parts();
    parts.push((MAIN.to_owned(), xml(body).into_bytes()));
    for &(part, data) in extras {
        parts.retain(|(name, _)| name != part);
        parts.push((part.to_owned(), data.to_vec()));
    }
    build_package(parts)
}

fn build_package(parts: Vec<(String, Vec<u8>)>) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .last_modified_time(DateTime::from_date_and_time(2024, 6, 15, 0, 0, 0).unwrap());
    for (name, data) in parts {
        zip.start_file(name, options).unwrap();
        zip.write_all(&data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn open(body: &str) -> ObjectDocument {
    ObjectDocument::open(&package(body, &[])).unwrap()
}

fn find(doc: &ObjectDocument, kind: ObjectKind) -> &Object {
    doc.objects()
        .iter()
        .find(|o| o.kind == kind && o.part == MAIN)
        .unwrap()
}

fn edit(id: ObjectId, slot: usize, value: &str) -> ObjectEdit<'_> {
    ObjectEdit { id, slot, value }
}

fn rels(extra: &str) -> String {
    support::document_rels().replace("</Relationships>", &format!("{extra}</Relationships>"))
}

#[test]
fn nested_objects_and_opaque_payloads_survive_two_handoffs() {
    let body = format!(
        r#"{GROUP}<m:oMathPara>{MATH}</m:oMathPara>
<m:oMath><m:f><m:num><m:r><m:t>unsupported</m:t></m:r></m:num></m:f></m:oMath>
<w:r><w:object><o:OLEObject Type="Embed" ObjectID="_14" r:id="ole"/></w:object>
<w:control r:id="ax"/><w:instrText> ddEAuto ignored </w:instrText>
<a:blip r:link="pic"/><c:chart r:id="chart"/></w:r>"#
    );
    let links = rels(
        r#"
<Relationship Id="ole" Type="urn:oleObject" Target="embeddings/data.bin"/>
<Relationship Id="ax" Type="urn:control" Target="activeX/control.xml"/>
<Relationship Id="pic" Type="urn:image" TargetMode="eXteRNal" Target="file:///inert"/>
<Relationship Id="chart" Type="urn:chart" Target="charts/chart1.xml"/>"#,
    );
    let chart_links = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="pic" Type="urn:package" TargetMode="External" Target="https://example.invalid/never"/></Relationships>"#;
    let original = package(
        &body,
        &[
            (RELS, links.as_bytes()),
            ("word/charts/chart1.xml", b"<opaque/>"),
            ("word/charts/_rels/chart1.xml.rels", chart_links.as_bytes()),
            ("word/activeX/control.xml", b"not parsed"),
            ("word/embeddings/data.bin", b"\0\xffuntrusted"),
            ("word/header1.xml", xml(MATH).as_bytes()),
        ],
    );
    assert!(!Document::open(&original).unwrap().is_editable());
    let mut doc = ObjectDocument::open(&original).unwrap();
    assert_eq!(doc.save(), original);
    let objects = doc.objects();
    for (index, o) in objects.iter().enumerate() {
        assert_eq!(o.id, ObjectId(index));
        for child in &o.children {
            assert_eq!(objects[child.0].parent, Some(o.id));
        }
    }
    let g = find(&doc, ShapeGroup);
    let nested = &objects[g.children[0].0];
    let shape = find(&doc, Shape);
    let text = find(&doc, TextBox);
    let math = find(&doc, Equation);
    assert_eq!(g.values, ["Group"]);
    assert_eq!(nested.native_id.as_deref(), Some("15"));
    assert_eq!(nested.children.len(), 2);
    assert_eq!(shape.parent, Some(nested.id));
    assert_eq!(shape.native_id.as_deref(), Some("17"));
    assert_eq!(text.parent, Some(shape.id));
    assert_eq!(text.values, ["box & text", "second"]);
    assert_eq!(text.anchor, g.anchor);
    assert_eq!(text.anchor.paragraph, Some(0));
    assert_eq!(text.anchor.paragraph_id.as_deref(), Some("DEAD0001"));
    let anchor = text.anchor.drawing.as_ref().unwrap();
    assert_eq!(anchor.placement, Placement::Floating);
    assert_eq!(anchor.doc_pr_id.as_deref(), Some("12"));
    assert_eq!(anchor.anchor_id.as_deref(), Some("BEEF0001"));
    assert_eq!(anchor.extent_emu, Some((120000, 80000)));
    assert_eq!(anchor.horizontal.as_ref().unwrap().offset_emu, Some(-42));
    assert_eq!(
        anchor.vertical.as_ref().unwrap().alignment.as_deref(),
        Some("top")
    );
    assert_eq!(math.anchor.drawing, None);
    assert_eq!(math.parent, Some(find(&doc, EquationParagraph).id));
    assert_eq!(
        find(&doc, EquationParagraph).reason,
        Reason::EditableChildren
    );
    assert_eq!(math.values, ["x", "+1"]);
    assert!(objects.iter().any(|o| o.kind == Equation
        && o.editability == PreservedReadOnly
        && o.reason == Reason::UnsupportedStructure));
    assert_eq!(objects.last().unwrap().reason, Reason::OtherStory);
    assert_eq!(find(&doc, Ole).parent, Some(find(&doc, EmbeddedObject).id));
    assert_eq!(find(&doc, Ole).native_id.as_deref(), Some("_14"));
    assert_eq!(
        objects
            .iter()
            .filter(|o| o.kind == ExternalRelationship)
            .count(),
        2
    );
    for (kind, reason) in [
        (EmbeddedObject, Reason::EmbeddedContent),
        (Ole, Reason::Ole),
        (ActiveX, Reason::ActiveX),
        (Field, Reason::Dde),
        (Picture, Reason::LinkedResource),
        (Chart, Reason::LinkedResource),
    ] {
        assert_eq!(
            (find(&doc, kind).editability, find(&doc, kind).reason),
            (NativeOnly, reason)
        );
    }
    let (group_id, box_id, math_id) = (g.id, text.id, math.id);
    let mut expected = objects.to_vec();
    expected[group_id.0].values[0] = "A'\"&<>".into();
    expected[box_id.0].values[1] = "框<&>".into();
    expected[math_id.0].values[0] = "α≠β".into();
    doc.apply(&[
        edit(math_id, 0, "α≠β"),
        edit(box_id, 1, "框<&>"),
        edit(group_id, 0, "A'\"&<>"),
    ])
    .unwrap();
    let saved = doc.save();
    let mut expected_parts = support::unzip(&original);
    let edited = xml(&body)
        .replace("'Group'", "'A&apos;&quot;&amp;&lt;&gt;'")
        .replace(">second<", ">框&lt;&amp;&gt;<")
        .replace(">x<", ">α≠β<");
    expected_parts.insert(MAIN.to_owned(), edited.into_bytes());
    assert_eq!(support::unzip(&saved), expected_parts);
    let mut reopened = ObjectDocument::open(&saved).unwrap();
    assert_eq!(reopened.objects(), expected);
    reopened
        .apply(&[edit(box_id, 0, "reopened"), edit(math_id, 1, "+2")])
        .unwrap();
    expected[box_id.0].values[0] = "reopened".into();
    expected[math_id.0].values[1] = "+2".into();
    assert_eq!(
        ObjectDocument::open(&reopened.save()).unwrap().objects(),
        expected
    );
}

#[test]
fn failures_leave_even_prior_committed_edits_intact() {
    let mut doc = open(&format!("{BOX}<w:object>{MATH}</w:object><wps:wsp/>"));
    let id = find(&doc, TextBox).id;
    doc.apply(&[]).unwrap();
    doc.apply(&[edit(id, 0, "first")]).unwrap();
    let saved = doc.save();
    let state = doc.objects().to_vec();
    let good = edit(id, 0, "later");
    let large = "x".repeat(MAX_VALUE_BYTES + 1);
    for bad in [
        good,
        edit(id, 1, "absent"),
        edit(ObjectId(usize::MAX), 0, "unknown"),
        edit(id, 0, ""),
        edit(id, 0, " a"),
        edit(id, 0, "\u{0}"),
        edit(id, 0, "a\nb"),
        edit(id, 0, &large),
    ] {
        assert!(!doc.apply(&[good, bad]).unwrap_err().to_string().is_empty());
    }
    for o in &state[1..] {
        assert_eq!(
            doc.apply(&[good, edit(o.id, 0, "refused")]),
            Err(ObjectError::Locked(o.id, o.reason))
        );
    }
    assert_eq!(doc.apply(&[good; 257]), Err(ObjectError::Limit("edits")));
    assert_eq!(doc.objects(), state);
    assert_eq!(doc.save(), saved);
}

#[test]
fn only_simple_unambiguous_text_leaves_are_exposed() {
    let mut doc = open(&format!(
        r#"<wp:inline><wps:wsp>{BOX}</wps:wsp></wp:inline>
    <wps:txbx/><wps:linkedTxbx/><m:oMath><m:r><m:t/></m:r></m:oMath>
    <m:oMath><m:r><m:t>a<![CDATA[bc]]></m:t></m:r></m:oMath>
    <m:oMath><m:r><m:t>a<!--keep-->b</m:t></m:r></m:oMath>
    <w:sdt>{BOX}</w:sdt><mc:AlternateContent><mc:Choice>{MATH}</mc:Choice></mc:AlternateContent>
    <w:fldSimple w:instr="DDE ignored">{BOX}</w:fldSimple>
    <w:fldChar w:fldCharType="begin"/><w:instrText>LINK</w:instrText><w:fldChar w:fldCharType="separate"/>{MATH}<w:fldChar w:fldCharType="end"/>
    <m:oMath xmlns:m="urn:foreign"><m:r/></m:oMath>
    <v:shape><v:textbox>{BOX}</v:textbox></v:shape>"#
    ));
    assert_eq!(doc.objects().len(), 14);
    let first = find(&doc, TextBox);
    assert_eq!(
        first.anchor.drawing.as_ref().unwrap().placement,
        Placement::Inline
    );
    assert_eq!(doc.objects()[0].reason, Reason::EditableChildren);
    for o in &doc.objects()[2..13] {
        assert_ne!(o.editability, Editable);
        assert!(o.values.is_empty());
    }
    assert_eq!(doc.objects()[11].reason, Reason::FieldInstruction);
    doc.apply(&[edit(first.id, 0, "new"), edit(ObjectId(13), 0, "vml")])
        .unwrap();
    assert!(support::document_text(&doc.save()).contains(">vml<"));
}

#[test]
fn macro_packages_and_editing_restrictions_are_inert() {
    let types = support::content_types().replace(
        "openxmlformats-officedocument.wordprocessingml.document.main",
        "ms-word.document.macroEnabled.main",
    );
    let macro_link = rels(r#"<Relationship Id="vb" Type="urn:vbaProject" Target="custom.bin"/>"#);
    let template = support::content_types().replace(
        "wordprocessingml.document.main",
        "wordprocessingml.template.main",
    );
    let settings = support::settings_xml("<w:writeProtection/>");
    for (part, data, reason) in [
        ("[Content_Types].xml", types.as_bytes(), Reason::Macro),
        (
            "[Content_Types].xml",
            template.as_bytes(),
            Reason::ProtectedContext,
        ),
        (RELS, macro_link.as_bytes(), Reason::Macro),
        ("word/vbaProject.bin", &b"opaque"[..], Reason::Macro),
        (
            "word/settings.xml",
            settings.as_bytes(),
            Reason::ProtectedContext,
        ),
        (
            "_xmlsignatures/sig1.xml",
            b"<opaque/>",
            Reason::ProtectedContext,
        ),
    ] {
        let bytes = package(MATH, &[(part, data)]);
        let mut doc = ObjectDocument::open(&bytes).unwrap();
        let equation = find(&doc, Equation);
        assert_eq!(equation.reason, reason);
        assert_eq!(
            equation.editability,
            if reason == Reason::Macro {
                NativeOnly
            } else {
                PreservedReadOnly
            }
        );
        let id = equation.id;
        assert_eq!(
            doc.apply(&[edit(id, 0, "no")]),
            Err(ObjectError::Locked(id, reason))
        );
        assert_eq!(doc.save(), bytes);
    }
}

#[test]
fn scoped_links_and_ambiguous_targets() {
    let links = rels(
        r#"<Relationship Id="a" Type="image" Target="media/image.png"/>
<Relationship Id="b" Type="image" Target="media/missing.png"/>
<Relationship Id="c" Type="chart" Target="//example.invalid/opaque"/>
<Relationship Id="d" Type="urn:control" Target="activeX/item.bin"/>
<Relationship Id="e" Type="image" Target="file:///untrusted"/>"#,
    );
    let bytes = package(
        r#"<a:blip r:embed="a"/><v:imagedata r:id="b"/><c:chart r:id="c"/>
<w:control r:id="d"/><a:blip r:embed="e"/><v:imagedata src="unc"/>"#,
        &[
            (RELS, links.as_bytes()),
            ("word/media/image.png", b"inert"),
            ("word/activeX/item.bin", b"binary"),
        ],
    );
    let doc = ObjectDocument::open(&bytes).unwrap();
    let reasons: Vec<_> = doc
        .objects()
        .iter()
        .filter(|o| o.part == MAIN)
        .map(|o| o.reason)
        .collect();
    assert_eq!(
        reasons,
        [
            Reason::UnsupportedStructure,
            Reason::MissingRelationship,
            Reason::LinkedResource,
            Reason::ActiveX,
            Reason::LinkedResource,
            Reason::LinkedResource
        ]
    );
    assert_eq!(doc.save(), bytes);
}

fn refuses(bytes: &[u8]) -> ObjectError {
    let error = ObjectDocument::open(bytes).err().expect("must reject");
    assert!(!error.to_string().is_empty());
    error
}

#[test]
fn active_relationships_keep_both_quarantine_and_external_markers() {
    let links = rels(
        r#"
        <Relationship Id="vb" Type="urn:vbaProject" TargetMode="External" Target="macro.bin"/>
        <Relationship Id="ax" Type="urn:activeX" TargetMode="External" Target="control.bin"/>
        <Relationship Id="ctl" Type="urn:office/control" Target="file:///inert"/>"#,
    );
    let bytes = package(MATH, &[(RELS, links.as_bytes())]);
    let mut doc = ObjectDocument::open(&bytes).unwrap();
    for (id, kind, reason) in [
        ("vb", Macro, Reason::Macro),
        ("ax", ActiveX, Reason::ActiveX),
        ("ctl", ActiveX, Reason::ActiveX),
    ] {
        for (kind, reason) in [
            (kind, reason),
            (ExternalRelationship, Reason::LinkedResource),
        ] {
            assert!(
                doc.objects().iter().any(|o| o.part == RELS
                    && o.relationship_id.as_deref() == Some(id)
                    && (o.kind, o.reason, o.editability) == (kind, reason, NativeOnly)),
                "{id} {kind:?}"
            );
        }
    }
    let math = find(&doc, Equation).id;
    assert_eq!(
        doc.apply(&[edit(math, 0, "blocked")]),
        Err(ObjectError::Locked(math, Reason::Macro))
    );
    assert_eq!(doc.save(), bytes);
}

#[test]
fn active_parts_and_content_types_are_classified_independently() {
    for part in [
        "vbaProject.bin",
        "VBAextra.bin",
        "word/otherVbaData.xml",
        "custom/oldVBAProject.bin",
    ] {
        let bytes = package(MATH, &[(part, b"opaque")]);
        let doc = ObjectDocument::open(&bytes).unwrap();
        assert!(doc.objects().iter().any(|o| o.part == part
            && (o.kind, o.reason, o.editability) == (Macro, Reason::Macro, NativeOnly)));
        assert_eq!(find(&doc, Equation).reason, Reason::Macro);
        assert_eq!(doc.save(), bytes);
    }
    for part in ["activeX/control1.xml", "word/legacyActiveX.bin"] {
        let bytes = package(MATH, &[(part, b"opaque")]);
        let doc = ObjectDocument::open(&bytes).unwrap();
        assert!(doc.objects().iter().any(|o| o.part == part
            && (o.kind, o.reason, o.editability) == (ActiveX, Reason::ActiveX, NativeOnly)));
        assert_eq!(doc.save(), bytes);
    }
    let active = r#"<Override PartName="/controls/a.xml" ContentType="application/vnd.ms-office.activeX+xml"/>"#;
    let vba =
        r#"<Override PartName="/custom.bin" ContentType="application/vnd.ms-office.vbaProject"/>"#;
    for extra in ["", vba] {
        let types =
            support::content_types().replace("</Types>", &format!("{active}{extra}</Types>"));
        let bytes = package(MATH, &[("[Content_Types].xml", types.as_bytes())]);
        let doc = ObjectDocument::open(&bytes).unwrap();
        assert!(doc.objects().iter().any(|o| o.part == "[Content_Types].xml"
            && (o.kind, o.reason, o.editability) == (ActiveX, Reason::ActiveX, NativeOnly)));
        let equation = find(&doc, Equation);
        assert_eq!(equation.editability, NativeOnly);
        if !extra.is_empty() {
            assert!(doc.objects().iter().any(|o| o.kind == Macro));
            assert_eq!(equation.reason, Reason::Macro);
        } else {
            assert_eq!(equation.reason, Reason::ActiveX);
        }
        assert_eq!(doc.save(), bytes);
    }
}

#[test]
fn reject_ambiguous_relationship_bindings_and_whitespace_ids() {
    for (part, xml) in [
        ("_rels/.rels", support::package_rels()),
        (RELS, support::document_rels()),
    ] {
        for binding in ["Id='split id'", "Id='rId1' xmlns:x='urn:other' x:Id='rId1'"] {
            let links = xml.replacen(r#"Id="rId1""#, binding, 1);
            assert_eq!(
                refuses(&package(MATH, &[(part, links.as_bytes())])),
                ObjectError::Invalid("relationship")
            );
        }
    }
}

#[test]
fn reject_non_opc_relationship_paths_without_a_canonical_twin() {
    for path in [
        "word/charts/_RELS/chart1.xml.rels",
        "word/document.xml.rels",
        "word/_rels/document.xml.rels.rels",
        "word/_rels/document.xml.RELS",
        "_rels/custom.RELS.rels",
        "word/_rels/.rels",
        "_rels/sub/custom.xml.rels",
        "word/_rels/sub/document.xml.rels",
        "word//_rels/doc.xml.rels",
    ] {
        let mut parts = support::base_parts();
        parts.retain(|(name, _)| name != RELS);
        parts.push((MAIN.into(), xml(MATH).into_bytes()));
        parts.push((path.into(), support::document_rels().into_bytes()));
        assert!(
            matches!(refuses(&build_package(parts)), ObjectError::Invalid(_)),
            "{path}"
        );
    }
}

#[test]
fn source_keys_fold_case_but_relationship_ids_do_not() {
    let links = rels(
        r#"<Relationship Id="chart" Type="urn:chart" Target="charts/CHART1.xml"/>
        <Relationship Id="custom" Type="urn:chart" Target="../Custom.XML"/>"#,
    );
    let external = rels(
        r#"<Relationship Id="e" Type="urn:activeX" TargetMode="External" Target="external.xml"/>"#,
    );
    let mut parts = support::base_parts();
    parts.retain(|(name, _)| name != RELS);
    parts.push((
        MAIN.into(),
        xml(r#"<c:chart r:id="chart"/><c:chart r:id="custom"/><c:chart r:id="Chart"/>"#)
            .into_bytes(),
    ));
    parts.push(("WORD/_rels/Document.xml.rels".into(), links.into_bytes()));
    for (name, path) in [
        (
            "word/charts/chart1.xml",
            "Word/Charts/_rels/Chart1.xml.rels",
        ),
        ("custom.xml", "_rels/custom.xml.rels"),
    ] {
        parts.push((name.into(), b"<opaque/>".to_vec()));
        parts.push((path.into(), external.as_bytes().to_vec()));
    }
    let bytes = build_package(parts);
    let doc = ObjectDocument::open(&bytes).unwrap();
    let reasons: Vec<_> = doc
        .objects()
        .iter()
        .filter(|o| o.kind == Chart)
        .map(|o| o.reason)
        .collect();
    assert_eq!(
        reasons,
        [
            Reason::LinkedResource,
            Reason::LinkedResource,
            Reason::MissingRelationship
        ]
    );
    assert_eq!(doc.save(), bytes);
}

#[test]
fn hidden_and_nested_field_delimiters_cannot_change_body_fields() {
    let begin = r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#;
    let end = r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#;
    for tag in ["w:del", "mc:Fallback", "w:sdt", "w:txbxContent"] {
        let prefix = format!("{begin}<{tag}>{end}</{tag}>{MATH}{end}<{tag}>{begin}</{tag}>");
        let body = format!("{prefix}{MATH}");
        let mut doc = open(&body);
        let mut equations = doc.objects().iter().filter(|o| o.kind == Equation);
        let locked = equations.next().unwrap();
        let free = equations.next().unwrap();
        assert_eq!(
            (locked.editability, locked.reason),
            (PreservedReadOnly, Reason::ProtectedContext),
            "{tag}"
        );
        assert_eq!(free.editability, Editable, "{tag}");
        let (locked, free) = (locked.id, free.id);
        assert_eq!(
            doc.apply(&[edit(locked, 0, "no")]),
            Err(ObjectError::Locked(locked, Reason::ProtectedContext))
        );
        doc.apply(&[edit(free, 0, "yes")]).unwrap();
        assert_eq!(
            support::document_text(&doc.save()),
            xml(&format!("{prefix}{}", MATH.replace(">x<", ">yes<")))
        );
    }
    let vml_box = "<w:pict><v:shape><v:textbox><w:txbxContent><w:p><w:r><w:t>box</w:t></w:r></w:p></w:txbxContent></v:textbox></v:shape></w:pict>";
    let mut doc = open(&format!("{begin}{vml_box}{end}"));
    let locked = doc
        .objects()
        .iter()
        .find(|o| o.kind == ObjectKind::TextBox)
        .unwrap();
    assert_eq!(
        (locked.editability, locked.reason),
        (PreservedReadOnly, Reason::ProtectedContext)
    );
    let locked_id = locked.id;
    assert_eq!(
        doc.apply(&[edit(locked_id, 0, "no")]),
        Err(ObjectError::Locked(locked_id, Reason::ProtectedContext))
    );
}

#[test]
fn legacy_picture_links_are_inert() {
    let links = rels(
        r#"<Relationship Id="remote" Type="image" TargetMode="External" Target="image.png"/>"#,
    );
    let bytes = package(
        r#"<v:imagedata o:href="file:///inert"/><v:imagedata r:pict="remote"/><v:imagedata o:relid="remote"/>"#,
        &[(RELS, links.as_bytes())],
    );
    let doc = ObjectDocument::open(&bytes).unwrap();
    let pictures: Vec<_> = doc.objects().iter().filter(|o| o.kind == Picture).collect();
    assert_eq!(pictures.len(), 3);
    for (picture, id) in pictures.iter().zip([None, Some("remote"), Some("remote")]) {
        assert_eq!(
            (
                picture.reason,
                picture.editability,
                picture.relationship_id.as_deref()
            ),
            (Reason::LinkedResource, NativeOnly, id)
        );
    }
    assert_eq!(doc.save(), bytes);
}

#[test]
fn a_quarantined_shape_retains_its_label_in_either_sibling_order() {
    for siblings in [
        "<wps:wsp macro='inert'/><wps:wsp/>",
        "<wps:wsp/><wps:wsp macro='inert'/>",
    ] {
        let body = format!("<wp:inline><wp:docPr id='4' name='locked'/>{siblings}</wp:inline>");
        assert_eq!(
            refuses(&package(&body, &[])),
            ObjectError::Invalid("shared shape label")
        );
    }
}

#[test]
fn reject_malformed_packages_and_relationship_confusion() {
    let dtd = format!(
        "<!DOCTYPE w:document SYSTEM 'file:///never'>{}",
        xml(MATH).split_once("?>").unwrap().1
    );
    for (part, data) in [
        (MAIN, dtd.as_bytes()),
        (MAIN, b"<wrong/>"),
        (MAIN, b"\xff"),
        (
            MAIN,
            support::wrap_document("<w:p/>")
                .replace("</w:body>", "</w:body><w:body/>")
                .as_bytes(),
        ),
        ("word/Document.xml", b"<wrong/>"),
        ("word/Settings.xml", b"<wrong/>"),
        ("../unsafe", b""),
        (RELS, b"<wrong/>"),
        (RELS, rels("<Relationship/>").as_bytes()),
        (
            RELS,
            rels(r#"<Relationship Id="rId1" Type="image" Target="abc" TargetMode="External"/>"#)
                .as_bytes(),
        ),
        (
            "_rels/.rels",
            support::package_rels()
                .replace("word/document.xml", "other.xml")
                .as_bytes(),
        ),
        (
            "_rels/.rels",
            support::package_rels()
                .replace("relationships/officeDocument", "relationships/other")
                .as_bytes(),
        ),
        (
            "word/document.xml.rels",
            support::document_rels().as_bytes(),
        ),
        ("[Content_Types].xml", b"<wrong/>"),
    ] {
        refuses(&package("", &[(part, data)]));
    }
    assert!(matches!(
        refuses(b"not a zip"),
        ObjectError::Open(OpenError::InvalidZip(_))
    ));
    let entries = (0..513).map(|i| i.to_string()).collect::<Vec<_>>();
    let extras = entries
        .iter()
        .map(|s| (s.as_str(), &b""[..]))
        .collect::<Vec<_>>();
    assert!(matches!(
        refuses(&package("", &extras)),
        ObjectError::Open(OpenError::TooManyEntries { .. })
    ));
}

#[test]
fn no_ambiguous_or_macro_backed_label_edits() {
    for body in [
        "<wp:inline><wp:docPr name='one'/><wps:wsp/><wps:wsp/></wp:inline>",
        "<wpg:wgp><wpg:cNvPr name='first'/><wpg:cNvPr name='second'/></wpg:wgp>",
    ] {
        assert!(matches!(
            refuses(&package(body, &[])),
            ObjectError::Invalid(_)
        ));
    }
    let body = format!(
        "<wps:wsp macro='inert'><wps:cNvPr name='n'/>{BOX}</wps:wsp>
         <wps:txbx><w:p/></wps:txbx><w:txbxContent>outside<w:p/></w:txbxContent>
         <wps:wsp><wps:cNvPr name{}='long separator'/></wps:wsp>
         <wps:wsp><wps:cNvPr name='2024-06-15'/></wps:wsp>",
        " ".repeat(300)
    );
    let mut doc = open(&body);
    assert_eq!(doc.objects()[0].reason, Reason::Macro);
    assert_eq!(doc.objects()[1].reason, Reason::ProtectedContext);
    assert!(doc.objects()[..5].iter().all(|o| o.editability != Editable));
    assert_eq!(doc.objects()[5].values, ["2024-06-15"]);
    let before = doc.save();
    assert_eq!(
        doc.apply(&[edit(ObjectId(5), 0, &"=".repeat(130))]),
        Err(ObjectError::Limit("XML declarations or attributes"))
    );
    assert_eq!(doc.save(), before);
}

#[test]
fn bounded_xml_objects_relationships_and_edit_expansion() {
    let deep = format!("{}{}", "<w:p>".repeat(65), "</w:p>".repeat(65));
    let value_limit = format!(
        "<m:oMath>{}</m:oMath>",
        "<m:r><m:t>x</m:t></m:r>".repeat(16385)
    );
    let metadata = format!("<wps:wsp id='{}'/>", "a".repeat(257));
    for (body, limit) in [
        (deep, "XML depth"),
        (metadata, "metadata"),
        (value_limit, "editable values"),
        ("<wps:wsp/>".repeat(MAX_OBJECTS + 1), "objects"),
        (
            "<w:r xmlns:x='urn:repeated'/>".repeat(257),
            "XML declarations or attributes",
        ),
    ] {
        assert_eq!(refuses(&package(&body, &[])), ObjectError::Limit(limit));
    }
    let rel = (0..8193)
        .map(|i| format!("<Relationship Id='i{i}' Type='t' Target='missing'/>"))
        .collect::<String>();
    assert_eq!(
        refuses(&package("", &[(RELS, rels(&rel).as_bytes())])),
        ObjectError::Limit("relationships")
    );
    let huge = " ".repeat(8 * 1024 * 1024);
    assert!(matches!(
        refuses(&package(&huge, &[])),
        ObjectError::Open(OpenError::PartTooLarge { .. })
    ));
    let mut doc = open(&MATH.repeat(110));
    let saved = doc.save();
    let large = "&".repeat(MAX_VALUE_BYTES);
    let edits = doc
        .objects()
        .iter()
        .map(|o| edit(o.id, 0, &large))
        .collect::<Vec<_>>();
    assert_eq!(doc.apply(&edits), Err(ObjectError::Limit("document XML")));
    assert_eq!(doc.save(), saved);
}
