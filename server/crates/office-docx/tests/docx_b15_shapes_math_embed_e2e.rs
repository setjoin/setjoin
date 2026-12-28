//! B15 (#1132) inventory and edit boundaries on in-memory DOCX packages.

mod support;

use setjoin_office_docx::complex_objects::{
    Editability, ObjectDocument, ObjectEdit, ObjectError, ObjectId, ObjectKind, Placement, Reason,
    MAX_OBJECTS, MAX_VALUE_BYTES,
};
use setjoin_office_docx::{Document, ReadOnlyReason};

const EMBEDDING: &str = "word/embeddings/item.bin";
const RUN: &str = "<m:r><m:t>x</m:t></m:r>";

fn paragraph(content: &str) -> String {
    format!(
        r#"<w:p w14:paraId="00000042"
 xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
 xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
 xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup"
 xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"
 xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"
 xmlns:o="urn:schemas-microsoft-com:office:office">{content}</w:p>"#
    )
}

fn with_embedding(content: &str, native_id: &str) -> Vec<u8> {
    let body = paragraph(&format!(
        r#"<w:r><w:object><o:OLEObject Type="Embed" ObjectID="{native_id}" r:id="item"/></w:object></w:r>{content}"#
    ));
    let rels = support::document_rels().replace(
        "</Relationships>",
        r#"<Relationship Id="item" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="embeddings/item.bin"/></Relationships>"#,
    );
    let types = support::content_types().replace(
        "</Types>",
        r#"<Default Extension="bin" ContentType="application/vnd.openxmlformats-officedocument.oleObject"/></Types>"#,
    );
    support::package_with_parts(
        &body,
        &[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            (
                EMBEDDING,
                b"\xff\0<m:oMath><m:r><m:t>x</m:t></m:r></m:oMath>",
            ),
        ],
    )
}

fn edit(id: ObjectId, slot: usize, value: &str) -> ObjectEdit<'_> {
    ObjectEdit { id, slot, value }
}

#[test]
fn equal_labels_and_math_runs_are_edited_by_slot_while_ole_stays_inert() {
    let package = |label: &str, term: &str| {
        let content = format!(
            r#"<w:r><w:drawing><wp:inline>
<wp:extent cx="914400" cy="457200"/><wp:docPr id="7" name="x"/>
<a:graphic><a:graphicData uri="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup">
<wpg:wgp>
<wps:wsp><wps:cNvPr id="8" name="x"/></wps:wsp>
<wps:wsp><wps:cNvPr id="9" name="{label}"/><wps:spPr><a:prstGeom prst="arc"/></wps:spPr></wps:wsp>
</wpg:wgp></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>
<m:oMathPara><m:oMath>{RUN}<m:r><m:t>{term}</m:t></m:r></m:oMath>
<m:oMath><m:f><m:num>{RUN}</m:num><m:den>{RUN}</m:den></m:f></m:oMath></m:oMathPara>"#
        );
        with_embedding(&content, "_42")
    };
    let input = package("x", "x");
    let mut doc = ObjectDocument::open(&input).unwrap();
    assert_eq!(doc.save(), input);
    let before = doc.objects().to_vec();
    let [payload, wrapper, ole, group, left, right, para, math, fraction] = before.as_slice()
    else {
        panic!("unexpected inventory {before:?}");
    };
    assert_eq!(payload.part, EMBEDDING);
    assert_eq!(payload.parent, None);
    assert_eq!(wrapper.part, "word/document.xml");
    assert_eq!(wrapper.children, [ole.id]);
    assert_eq!(ole.parent, Some(wrapper.id));
    assert_eq!(ole.native_id.as_deref(), Some("_42"));
    assert_eq!(ole.relationship_id.as_deref(), Some("item"));
    assert_eq!(group.kind, ObjectKind::ShapeGroup);
    assert_eq!(group.children, [left.id, right.id]);
    assert_eq!(group.values, ["x"]);
    assert_eq!(left.kind, ObjectKind::Shape);
    assert_eq!(left.values, ["x"]);
    assert_eq!(right.kind, ObjectKind::Shape);
    assert_eq!(right.values, ["x"]);
    assert_eq!(right.native_id.as_deref(), Some("9"));
    assert_eq!(right.parent, Some(group.id));
    assert_eq!(right.reason, Reason::ShapeName);
    assert_eq!(right.anchor, group.anchor);
    let drawing = right.anchor.drawing.as_ref().unwrap();
    assert_eq!(drawing.placement, Placement::Inline);
    assert_eq!(drawing.extent_emu, Some((914400, 457200)));
    assert_eq!(para.kind, ObjectKind::EquationParagraph);
    assert_eq!(para.reason, Reason::EditableChildren);
    assert_eq!(para.children, [math.id, fraction.id]);
    assert_eq!(math.kind, ObjectKind::Equation);
    assert_eq!(math.reason, Reason::MathRuns);
    assert_eq!(math.values, ["x", "x"]);
    assert_eq!(math.anchor.drawing, None);

    doc.apply(&[edit(math.id, 1, "α<β"), edit(right.id, 0, "A & \"B\"")])
        .unwrap();
    let saved = doc.save();
    let expected = package("A &amp; &quot;B&quot;", "α&lt;β");
    assert_eq!(support::unzip(&saved), support::unzip(&expected));
    let body = Document::open(&saved).unwrap();
    assert!(!body.is_editable());
    assert!(body
        .read_only_reasons()
        .contains(&ReadOnlyReason::UnsupportedPart(EMBEDDING.into())));

    let mut reopened = ObjectDocument::open(&saved).unwrap();
    let mut committed = before.clone();
    committed[right.id.0].values[0] = "A & \"B\"".into();
    committed[math.id.0].values[1] = "α<β".into();
    assert_eq!(reopened.objects(), committed);
    use Editability::{NativeOnly, PreservedReadOnly};
    use ObjectKind::{EmbeddedObject, Equation, Ole};
    for (item, kind, access, reason) in [
        (payload, EmbeddedObject, NativeOnly, Reason::EmbeddedContent),
        (wrapper, EmbeddedObject, NativeOnly, Reason::EmbeddedContent),
        (ole, Ole, NativeOnly, Reason::Ole),
        (
            fraction,
            Equation,
            PreservedReadOnly,
            Reason::UnsupportedStructure,
        ),
    ] {
        assert_eq!(
            (item.kind, item.editability, item.reason),
            (kind, access, reason)
        );
        assert!(item.values.is_empty());
        assert_eq!(
            reopened.apply(&[edit(math.id, 0, "discard"), edit(item.id, 0, "blocked")]),
            Err(ObjectError::Locked(item.id, reason))
        );
        assert_eq!(reopened.save(), saved);
        assert_eq!(reopened.objects(), committed);
    }
}

fn shape_and_math(label: &str, runs: &str) -> Vec<u8> {
    support::package_with_body(&paragraph(&format!(
        r#"<w:r><w:drawing><wps:wsp><wps:cNvPr id="1" name="{label}"/></wps:wsp></w:drawing></w:r>
<m:oMath>{runs}</m:oMath>"#
    )))
}

#[test]
fn utf8_byte_limit_applies_to_both_label_and_math_replacements() {
    let mut doc = ObjectDocument::open(&shape_and_math("plot", RUN)).unwrap();
    let shape = doc.objects()[0].id;
    let math = doc.objects()[1].id;
    let exact = "π".repeat(MAX_VALUE_BYTES / 2);
    let over = format!("{exact}x");
    doc.apply(&[edit(shape, 0, &exact), edit(math, 0, &exact)])
        .unwrap();
    let saved = doc.save();
    let committed = ObjectDocument::open(&saved).unwrap();
    assert_eq!(committed.objects()[shape.0].values, [exact.as_str()]);
    assert_eq!(committed.objects()[math.0].values, [exact.as_str()]);
    for (first, second) in [(shape, math), (math, shape)] {
        assert_eq!(
            doc.apply(&[edit(first, 0, "discard"), edit(second, 0, &over)]),
            Err(ObjectError::InvalidValue(second))
        );
        assert_eq!(doc.save(), saved);
        assert_eq!(doc.objects(), committed.objects());
    }
}

#[test]
fn oversized_source_leaf_locks_the_whole_equation_including_short_runs() {
    let over = "x".repeat(MAX_VALUE_BYTES + 1);
    let runs = format!("{RUN}<m:r><m:t>{over}</m:t></m:r>{RUN}");
    let input = shape_and_math(&over, &runs);
    let mut doc = ObjectDocument::open(&input).unwrap();
    let before = doc.objects().to_vec();
    assert_eq!(before.len(), 2);
    assert_eq!(before[0].kind, ObjectKind::Shape);
    assert_eq!(before[1].kind, ObjectKind::Equation);
    for item in &before {
        assert_eq!(item.editability, Editability::PreservedReadOnly);
        assert_eq!(item.reason, Reason::UnsupportedStructure);
        assert!(item.values.is_empty());
        assert_eq!(
            doc.apply(&[edit(item.id, 0, "short")]),
            Err(ObjectError::Locked(item.id, Reason::UnsupportedStructure))
        );
    }
    assert_eq!(doc.save(), input);
}

#[test]
fn batch_limit_counts_distinct_slots_across_shapes_and_equations() {
    let input = shape_and_math("plot", &RUN.repeat(256));
    let mut doc = ObjectDocument::open(&input).unwrap();
    let shape = doc.objects()[0].id;
    let math = doc.objects()[1].id;
    let mut edits = vec![edit(shape, 0, "curve")];
    edits.extend((0..256).map(|slot| edit(math, slot, "y")));
    assert_eq!(doc.apply(&edits), Err(ObjectError::Limit("edits")));
    assert_eq!(doc.save(), input);
    doc.apply(&edits[..256]).unwrap();
    let reopened = ObjectDocument::open(&doc.save()).unwrap();
    assert_eq!(reopened.objects()[shape.0].values, ["curve"]);
    let mut expected = vec!["y"; 255];
    expected.push("x");
    assert_eq!(reopened.objects()[math.0].values, expected);
}

#[test]
fn embedded_part_wrapper_and_ole_each_consume_one_inventory_entry() {
    let package = |count| with_embedding(&format!("<m:oMath>{RUN}</m:oMath>").repeat(count), "_1");
    let equations = MAX_OBJECTS - 3;
    let mut doc = ObjectDocument::open(&package(equations)).unwrap();
    assert_eq!(doc.objects().len(), MAX_OBJECTS);
    let last = ObjectId(MAX_OBJECTS - 1);
    assert_eq!(doc.objects()[last.0].kind, ObjectKind::Equation);
    doc.apply(&[edit(last, 0, "last")]).unwrap();
    let reopened = ObjectDocument::open(&doc.save()).unwrap();
    assert_eq!(reopened.objects()[last.0].values, ["last"]);
    assert!(matches!(
        ObjectDocument::open(&package(equations + 1)),
        Err(ObjectError::Limit("objects"))
    ));
}

#[test]
fn ole_metadata_is_bounded_even_though_the_payload_is_opaque() {
    let id = "7".repeat(256);
    let doc = ObjectDocument::open(&with_embedding("", &id)).unwrap();
    let ole = &doc.objects()[2];
    assert_eq!(ole.kind, ObjectKind::Ole);
    assert_eq!(ole.native_id.as_deref(), Some(id.as_str()));
    assert!(matches!(
        ObjectDocument::open(&with_embedding("", &format!("{id}8"))),
        Err(ObjectError::Limit("metadata"))
    ));
}
