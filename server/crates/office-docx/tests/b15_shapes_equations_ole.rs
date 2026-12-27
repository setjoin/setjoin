#![forbid(unsafe_code)]

mod support;

use setjoin_office_docx::complex_objects::{
    Editability, ObjectDocument, ObjectEdit, ObjectError, ObjectId, ObjectKind, Reason,
};

const MAIN: &str = "word/document.xml";
const RELS: &str = "word/_rels/document.xml.rels";
const SHAPE: &str = r#"<wps:wsp><wps:cNvPr id="8" name="Plot"/><wps:spPr><a:prstGeom prst="ellipse"><a:avLst/></a:prstGeom></wps:spPr></wps:wsp>"#;
const MATH: &str = "<m:oMath><m:r><m:t>x</m:t></m:r></m:oMath>";
const OLE_REL: &str = r#"<Relationship Id="obj" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="embeddings/item.bin"/>"#;

fn paragraph(content: &str) -> String {
    format!(
        r#"<w:p xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"
 xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup"
 xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
 xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"
 xmlns:o="urn:schemas-microsoft-com:office:office">{content}</w:p>"#
    )
}

fn with_embedding(content: &str, extra_relationships: &str) -> Vec<u8> {
    let rels = support::document_rels().replace(
        "</Relationships>",
        &format!("{OLE_REL}{extra_relationships}</Relationships>"),
    );
    support::package_with_parts(
        &paragraph(content),
        &[
            (RELS, rels.as_bytes()),
            (
                "word/embeddings/item.bin",
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\0\xff",
            ),
        ],
    )
}

fn edit(id: ObjectId, value: &str) -> ObjectEdit<'_> {
    ObjectEdit { id, slot: 0, value }
}

#[test]
fn edited_shape_and_math_preserve_geometry_fraction_and_embedded_bytes() {
    let content = format!(
        r#"<w:r><w:drawing>{SHAPE}</w:drawing></w:r>
<m:oMathPara>{MATH}<m:oMath><m:f><m:num><m:r><m:t>x</m:t></m:r></m:num>
<m:den><m:r><m:t>2</m:t></m:r></m:den></m:f></m:oMath></m:oMathPara>
<w:r><w:object><o:OLEObject Type="Embed" r:id="obj"/></w:object></w:r>"#
    );
    let original = with_embedding(&content, "");
    let mut doc = ObjectDocument::open(&original).unwrap();
    assert_eq!(doc.save(), original);
    let mut expected = doc.objects().to_vec();
    let shape = expected
        .iter()
        .find(|o| o.kind == ObjectKind::Shape)
        .unwrap()
        .id;
    let mut math = expected.iter().filter(|o| o.kind == ObjectKind::Equation);
    let plain = math.next().unwrap().id;
    let fraction = math.next().unwrap();
    assert_eq!(fraction.editability, Editability::PreservedReadOnly);
    assert_eq!(fraction.reason, Reason::UnsupportedStructure);
    assert_eq!(
        doc.apply(&[edit(fraction.id, "3")]),
        Err(ObjectError::Locked(
            fraction.id,
            Reason::UnsupportedStructure
        ))
    );

    doc.apply(&[edit(plain, "x<y"), edit(shape, "A & B")])
        .unwrap();
    expected[shape.0].values[0] = "A & B".into();
    expected[plain.0].values[0] = "x<y".into();
    let mut parts = support::unzip(&original);
    let xml = support::wrap_document(&paragraph(&content))
        .replace("Plot", "A &amp; B")
        .replacen(">x<", ">x&lt;y<", 1);
    parts.insert(MAIN.into(), xml.into_bytes());
    let saved = doc.save();
    assert_eq!(support::unzip(&saved), parts);
    let reopened = ObjectDocument::open(&saved).unwrap();
    assert_eq!(reopened.objects(), expected);
    assert_eq!(reopened.save(), saved);
}

#[test]
fn active_wrappers_cannot_expose_nested_edit_slots_or_commit_partial_batches() {
    let content = format!(
        r#"{MATH}<w:object><o:OLEObject Type="Embed" ProgID="Package" r:id="obj"/>{SHAPE}</w:object>
<w:control r:id="control">{MATH}</w:control>
<w:fldSimple w:instr=" dDeAuto inert">{SHAPE}</w:fldSimple>"#
    );
    let bytes = with_embedding(
        &content,
        r#"<Relationship Id="control" Type="urn:activeX" TargetMode="External" Target="https://example.invalid/control"/>"#,
    );
    let mut doc = ObjectDocument::open(&bytes).unwrap();
    let before = doc.objects().to_vec();
    let mut visible = before.iter().filter(|o| o.part == MAIN);
    let free = visible.next().unwrap();
    assert_eq!(free.reason, Reason::MathRuns);
    use Editability::{NativeOnly, PreservedReadOnly};
    use ObjectKind::{ActiveX, EmbeddedObject, Equation, Field, Ole, Shape};
    for (kind, access, reason) in [
        (EmbeddedObject, NativeOnly, Reason::EmbeddedContent),
        (Ole, NativeOnly, Reason::Ole),
        (Shape, PreservedReadOnly, Reason::ProtectedContext),
        (ActiveX, NativeOnly, Reason::ActiveX),
        (Equation, PreservedReadOnly, Reason::ProtectedContext),
        (Field, NativeOnly, Reason::Dde),
        (Shape, PreservedReadOnly, Reason::ProtectedContext),
    ] {
        let object = visible.next().unwrap();
        assert_eq!(
            (object.kind, object.editability, object.reason),
            (kind, access, reason)
        );
        assert!(object.values.is_empty());
        assert_eq!(
            doc.apply(&[edit(free.id, "changed"), edit(object.id, "blocked")]),
            Err(ObjectError::Locked(object.id, reason))
        );
        assert_eq!(doc.objects(), before);
        assert_eq!(doc.save(), bytes);
    }
    assert!(visible.next().is_none());
}

#[test]
fn external_ole_target_cannot_shadow_an_embedded_relationship() {
    let bytes = with_embedding(
        r#"<w:object><o:OLEObject Type="Embed" r:id="obj"/></w:object>"#,
        r#"<Relationship Id="obj" Type="urn:oleObject" TargetMode="External" Target="https://example.invalid/item.bin"/>"#,
    );
    assert!(matches!(
        ObjectDocument::open(&bytes),
        Err(ObjectError::Invalid("duplicate relationship"))
    ));
}

#[test]
fn equation_text_counts_toward_depth_inside_shape_groups() {
    let package = |groups| {
        support::package_with_body(&paragraph(&format!(
            "{}{MATH}{}",
            "<wpg:grpSp>".repeat(groups),
            "</wpg:grpSp>".repeat(groups)
        )))
    };
    // document, body, paragraph, 57 groups, oMath, run, t and its text node.
    let doc = ObjectDocument::open(&package(57)).unwrap();
    assert_eq!(doc.objects().last().unwrap().values, ["x"]);
    assert!(matches!(
        ObjectDocument::open(&package(58)),
        Err(ObjectError::Limit("XML depth"))
    ));
}

#[test]
fn quoted_greater_than_does_not_hide_an_oversized_shape_tag() {
    let package = |size| {
        // The fragment budget excludes both tag delimiters.
        let prefix = "wps:wsp descr='>";
        let suffix = "'/";
        let padding = "a".repeat(size - prefix.len() - suffix.len());
        support::package_with_body(&paragraph(&format!("<{prefix}{padding}{suffix}>")))
    };
    let doc = ObjectDocument::open(&package(65536)).unwrap();
    assert_eq!(doc.objects()[0].kind, ObjectKind::Shape);
    assert!(matches!(
        ObjectDocument::open(&package(65537)),
        Err(ObjectError::Limit("XML declarations or attributes"))
    ));
}

#[test]
fn shape_and_equation_share_the_editable_value_budget() {
    let package = |runs| {
        let leaves = "<m:r><m:t>x</m:t></m:r>".repeat(runs);
        support::package_with_body(&paragraph(&format!("{SHAPE}<m:oMath>{leaves}</m:oMath>")))
    };
    let doc = ObjectDocument::open(&package(16383)).unwrap();
    assert_eq!(doc.objects()[0].values, ["Plot"]);
    assert_eq!(doc.objects()[1].values.len(), 16383);
    assert!(matches!(
        ObjectDocument::open(&package(16384)),
        Err(ObjectError::Limit("editable values"))
    ));
}
