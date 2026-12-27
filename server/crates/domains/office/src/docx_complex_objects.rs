//! B15 Stage A policy for inventories from the DOCX format editor.
//! IDs belong to one document lineage. Supply ObjectDocument::objects() from
//! the source and reopened copy. Inventories cannot attest to opaque bytes.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::BTreeSet;

use setjoin_office_docx::complex_objects::{
    Editability as SourceAccess, Object, ObjectEdit, ObjectId, ObjectKind, Reason, MAX_OBJECTS,
    MAX_VALUE_BYTES,
};

/// Roots count as level one.
pub const MAX_DEPTH: usize = 64;
const MAX_VALUES: usize = 16_384;
const MAX_EDITS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Editability {
    /// Only enumerated slots, or editable descendants of a container.
    Editable,
    PreserveOnly,
    /// Advisory only. Embedded content stays untrusted even after save.
    ExternalHandOff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    EditSlot(usize),
    Activate,
    FetchExternalResource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    ObjectLimit,
    DepthLimit,
    MetadataLimit,
    ValueLimit,
    EditLimit,
    InvalidIdentity(ObjectId),
    InvalidHierarchy(ObjectId),
    InvalidPolicy(ObjectId),
    UnknownObject(ObjectId),
    Denied(ObjectId, Action),
    InvalidEdit(ObjectId),
    RoundTripMismatch,
}

/// A fully checked, immutable forest in B15 preorder.
#[derive(Debug)]
pub struct Inventory<'a> {
    objects: &'a [Object],
}

/// Every declared edge must consume exactly the next preorder node. Charging
/// edges before pushing them bounds work even for repeated or cyclic IDs.
pub fn validate(objects: &[Object]) -> Result<Inventory<'_>, ValidationError> {
    if objects.len() > MAX_OBJECTS {
        return Err(ValidationError::ObjectLimit);
    }
    let mut pending: Vec<(ObjectId, &Object, usize)> = Vec::new();
    let mut edges_left = objects.len().saturating_sub(1);
    let mut values_left = MAX_VALUES;
    let mut bytes_left = setjoin_office_docx::Limits::default().max_document_xml_bytes;
    for (index, object) in objects.iter().enumerate() {
        let id = object.id;
        if id != ObjectId(index) || object.part.is_empty() {
            return Err(ValidationError::InvalidIdentity(id));
        }
        check_metadata(object)?;
        edges_left = edges_left
            .checked_sub(object.children.len())
            .ok_or(ValidationError::InvalidHierarchy(id))?;
        values_left = values_left
            .checked_sub(object.values.len())
            .ok_or(ValidationError::ValueLimit)?;
        for value in &object.values {
            if value.len() > MAX_VALUE_BYTES {
                return Err(ValidationError::ValueLimit);
            }
            bytes_left = bytes_left
                .checked_sub(value.len())
                .ok_or(ValidationError::ValueLimit)?;
        }

        let depth = if let Some((child, parent, depth)) = pending.pop() {
            if child != id || object.parent != Some(parent.id) || object.part != parent.part {
                return Err(ValidationError::InvalidHierarchy(id));
            }
            if object.editability == SourceAccess::Editable
                && parent.editability != SourceAccess::Editable
            {
                return Err(ValidationError::InvalidPolicy(id));
            }
            depth
        } else {
            if object.parent.is_some() {
                return Err(ValidationError::InvalidHierarchy(id));
            }
            1
        };
        if depth > MAX_DEPTH {
            return Err(ValidationError::DepthLimit);
        }
        check_policy(object, objects)?;
        pending.extend(
            object
                .children
                .iter()
                .rev()
                .map(|&child| (child, object, depth + 1)),
        );
    }
    if let Some((_, parent, _)) = pending.pop() {
        return Err(ValidationError::InvalidHierarchy(parent.id));
    }
    Ok(Inventory { objects })
}

fn check_metadata(object: &Object) -> Result<(), ValidationError> {
    let anchor = &object.anchor;
    let drawing = anchor.drawing.as_ref();
    let horizontal = drawing.and_then(|d| d.horizontal.as_ref());
    let vertical = drawing.and_then(|d| d.vertical.as_ref());
    let fields = [
        object.native_id.as_ref(),
        object.relationship_id.as_ref(),
        anchor.paragraph_id.as_ref(),
        drawing.and_then(|d| d.anchor_id.as_ref()),
        drawing.and_then(|d| d.doc_pr_id.as_ref()),
        horizontal.and_then(|p| p.relative_to.as_ref()),
        horizontal.and_then(|p| p.alignment.as_ref()),
        vertical.and_then(|p| p.relative_to.as_ref()),
        vertical.and_then(|p| p.alignment.as_ref()),
    ];
    if object.part.len() > 512 || fields.into_iter().flatten().any(|s| s.len() > 256) {
        return Err(ValidationError::MetadataLimit);
    }
    Ok(())
}

// Never promote an opaque kind, a protected context or a fabricated slot
// just because the supplied record claims to be editable.
fn check_policy(object: &Object, objects: &[Object]) -> Result<(), ValidationError> {
    use ObjectKind::*;
    let slots = object.values.len();
    let valid = match object.editability {
        SourceAccess::NativeOnly => slots == 0,
        SourceAccess::PreservedReadOnly => {
            slots == 0
                && matches!(
                    object.kind,
                    ShapeGroup | Shape | TextBox | EquationParagraph | Equation | Chart | Picture
                )
                && matches!(
                    object.reason,
                    Reason::UnsupportedStructure | Reason::ProtectedContext | Reason::OtherStory
                )
        }
        SourceAccess::Editable => {
            object.part == "word/document.xml"
                && match (object.kind, object.reason) {
                    (ShapeGroup | Shape, Reason::ShapeName) => slots == 1,
                    (TextBox, Reason::TextRuns) | (Equation, Reason::MathRuns) => {
                        slots > 0 && object.children.is_empty()
                    }
                    (ShapeGroup | Shape | EquationParagraph, Reason::EditableChildren) => {
                        slots == 0
                            && object.children.iter().any(|id| {
                                objects.get(id.0).is_some_and(|child| {
                                    child.editability == SourceAccess::Editable
                                })
                            })
                    }
                    _ => false,
                }
        }
    };
    if !valid {
        return Err(ValidationError::InvalidPolicy(object.id));
    }
    Ok(())
}

impl<'a> Inventory<'a> {
    /// Keep each decision paired with its original identity, reason and anchor.
    pub fn iter(&self) -> impl Iterator<Item = (&'a Object, Editability)> + '_ {
        self.objects.iter().map(|object| {
            let access = match object.editability {
                SourceAccess::Editable => Editability::Editable,
                SourceAccess::PreservedReadOnly => Editability::PreserveOnly,
                SourceAccess::NativeOnly => Editability::ExternalHandOff,
            };
            (object, access)
        })
    }

    /// Stage A has no trusted activation or resource-loading authority.
    pub fn check_action(&self, id: ObjectId, action: Action) -> Result<(), ValidationError> {
        let object = self
            .objects
            .get(id.0)
            .ok_or(ValidationError::UnknownObject(id))?;
        match action {
            Action::EditSlot(slot)
                if object.editability == SourceAccess::Editable && slot < object.values.len() =>
            {
                Ok(())
            }
            _ => Err(ValidationError::Denied(id, action)),
        }
    }

    /// Compare a reopened save against precisely the requested B15 edits.
    /// The format editor owns XML escaping and byte preservation. Equality here
    /// includes ordered edges, full anchors, part/native/relationship IDs, kind,
    /// access, reason and every unchanged value.
    pub fn check_round_trip(
        &self,
        reopened: &[Object],
        edits: &[ObjectEdit<'_>],
    ) -> Result<(), ValidationError> {
        if edits.len() > MAX_EDITS {
            return Err(ValidationError::EditLimit);
        }
        validate(reopened)?;
        if self.objects.len() != reopened.len() {
            return Err(ValidationError::RoundTripMismatch);
        }
        // Only copy records targeted by the edit batch.
        let mut expected: Vec<_> = self.objects.iter().map(Cow::Borrowed).collect();
        let mut seen = BTreeSet::new();
        for &ObjectEdit { id, slot, value } in edits {
            self.check_action(id, Action::EditSlot(slot))?;
            if value.len() > MAX_VALUE_BYTES
                || value.is_empty()
                || value.trim() != value
                || value.contains(['\u{fffe}', '\u{ffff}'])
                || value.bytes().any(|byte| byte < 0x20)
                || !seen.insert((id, slot))
            {
                return Err(ValidationError::InvalidEdit(id));
            }
            let target = expected
                .get_mut(id.0)
                .and_then(|object| object.to_mut().values.get_mut(slot))
                .ok_or(ValidationError::InvalidEdit(id))?;
            value.clone_into(target);
        }
        if expected.iter().zip(reopened).any(|(a, b)| a.as_ref() != b) {
            return Err(ValidationError::RoundTripMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_office_docx::complex_objects::ObjectDocument;
    use Editability::*;
    use ObjectKind::*;
    use ValidationError::*;

    const BODY: &str = r#"<w:p
        xmlns:g="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup"
        xmlns:s="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"
        xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
        xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"
        xmlns:o="urn:schemas-microsoft-com:office:office"
        xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
        <w:r><w:drawing><wp:anchor><wp:extent cx="40" cy="80"/>
        <wp:docPr id="4" name="group"/><g:wgp><s:wsp><s:txbx><w:txbxContent>
        <w:p><w:r><w:t>caption</w:t></w:r></w:p></w:txbxContent></s:txbx>
        </s:wsp></g:wgp></wp:anchor></w:drawing></w:r>
        <m:oMathPara><m:oMath><m:r><m:t>x</m:t></m:r></m:oMath></m:oMathPara>
        <m:oMath><m:f/></m:oMath>
        <w:r><w:object><o:OLEObject ObjectID="_1" r:id="ole"/></w:object></w:r>
        </w:p>"#;

    fn document() -> ObjectDocument {
        ObjectDocument::open(&support::package(BODY, None)).unwrap()
    }

    fn edit(index: usize, value: &str) -> ObjectEdit<'_> {
        ObjectEdit {
            id: ObjectId(index),
            slot: 0,
            value,
        }
    }

    #[test]
    fn classifies_and_reopens_an_edited_copy() {
        let plain = ObjectDocument::open(&support::package(support::BODY, None)).unwrap();
        assert_eq!(validate(plain.objects()).unwrap().iter().count(), 0);

        let original = document();
        let inventory = validate(original.objects()).unwrap();
        assert_eq!(
            inventory
                .iter()
                .map(|(o, access)| (o.kind, access))
                .collect::<Vec<_>>(),
            [
                (ShapeGroup, Editable),
                (Shape, Editable),
                (TextBox, Editable),
                (EquationParagraph, Editable),
                (Equation, Editable),
                (Equation, PreserveOnly),
                (EmbeddedObject, ExternalHandOff),
                (Ole, ExternalHandOff),
            ]
        );
        let edits = [edit(0, "renamed"), edit(2, "A & B"), edit(4, "y")];
        let mut copy = ObjectDocument::open(&original.save()).unwrap();
        copy.apply(&edits).unwrap();
        let reopened = ObjectDocument::open(&copy.save()).unwrap();
        inventory
            .check_round_trip(reopened.objects(), &edits)
            .unwrap();
        assert_eq!(
            inventory.check_round_trip(reopened.objects(), &[]),
            Err(RoundTripMismatch)
        );
    }

    #[test]
    fn external_ole_relationship_and_reference_stay_inert() {
        let rels = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
            <Relationship Id="ole" Type="urn:oleObject" TargetMode="External"
                Target="https://example.invalid/data"/>
            </Relationships>"#;
        let bytes = support::package(BODY, Some(("word/_rels/document.xml.rels", rels)));
        let doc = ObjectDocument::open(&bytes).unwrap();
        let inventory = validate(doc.objects()).unwrap();
        let mut linked = Vec::new();
        for (object, access) in inventory.iter() {
            if object.relationship_id.as_deref() == Some("ole") {
                linked.push(object.kind);
                assert_eq!(access, ExternalHandOff);
                for action in [Action::Activate, Action::FetchExternalResource] {
                    assert_eq!(
                        inventory.check_action(object.id, action),
                        Err(Denied(object.id, action))
                    );
                }
            }
        }
        assert_eq!(linked, [ExternalRelationship, Ole]);
    }

    #[test]
    fn no_activation_or_fetch_and_only_real_slots_can_change() {
        let doc = document();
        let inventory = validate(doc.objects()).unwrap();
        for (object, _) in inventory.iter() {
            for action in [Action::Activate, Action::FetchExternalResource] {
                assert_eq!(
                    inventory.check_action(object.id, action),
                    Err(Denied(object.id, action))
                );
            }
        }
        for index in [1, 3, 5, 6, 7] {
            let id = ObjectId(index);
            assert_eq!(
                inventory.check_round_trip(doc.objects(), &[edit(index, "x")]),
                Err(Denied(id, Action::EditSlot(0)))
            );
        }
        let unknown = ObjectId(usize::MAX);
        assert_eq!(
            inventory.check_action(unknown, Action::EditSlot(0)),
            Err(UnknownObject(unknown))
        );
        let mut forged = doc.objects().to_vec();
        forged[7].editability = SourceAccess::Editable;
        forged[7].reason = Reason::TextRuns;
        forged[7].values.push("x".into());
        assert_eq!(validate(&forged).unwrap_err(), InvalidPolicy(ObjectId(7)));
    }

    #[test]
    fn rejects_invalid_batches_even_when_text_is_unchanged() {
        let doc = document();
        let inventory = validate(doc.objects()).unwrap();
        let same = edit(4, "x");
        assert_eq!(
            inventory.check_round_trip(doc.objects(), &[same, same]),
            Err(InvalidEdit(same.id))
        );
        assert_eq!(
            inventory.check_round_trip(doc.objects(), &[same; MAX_EDITS + 1]),
            Err(EditLimit)
        );
        for value in ["", " x", "a\nb", "x\0", &"x".repeat(MAX_VALUE_BYTES + 1)] {
            assert_eq!(
                inventory.check_round_trip(doc.objects(), &[edit(4, value)]),
                Err(InvalidEdit(same.id))
            );
        }
    }

    #[test]
    fn detects_identity_anchor_and_valid_hierarchy_changes() {
        let doc = document();
        let inventory = validate(doc.objects()).unwrap();
        inventory.check_round_trip(doc.objects(), &[]).unwrap();
        let changes: &[fn(&mut [Object])] = &[
            |o| o[7].native_id = Some("_2".into()),
            |o| o[7].relationship_id = Some("other".into()),
            |o| o[5].part = "word/header1.xml".into(),
            |o| o[5].kind = TextBox,
            |o| o[2].anchor.paragraph = Some(9),
            |o| o[0].anchor.drawing.as_mut().unwrap().extent_emu = Some((40, 81)),
            |o| {
                o[6].children.clear();
                o[7].parent = None;
            },
        ];
        for change in changes {
            let mut after = doc.objects().to_vec();
            change(&mut after);
            assert_eq!(
                inventory.check_round_trip(&after, &[]),
                Err(RoundTripMismatch)
            );
        }
        assert_eq!(
            inventory.check_round_trip(&doc.objects()[..6], &[]),
            Err(RoundTripMismatch)
        );
    }

    fn groups(count: usize) -> Vec<Object> {
        (0..count)
            .map(|index| Object {
                id: ObjectId(index),
                part: "word/document.xml".into(),
                native_id: None,
                relationship_id: None,
                parent: None,
                children: vec![],
                anchor: Default::default(),
                kind: ShapeGroup,
                editability: SourceAccess::PreservedReadOnly,
                reason: Reason::UnsupportedStructure,
                values: vec![],
            })
            .collect()
    }

    #[test]
    fn rejects_duplicate_ids_cycles_dangling_edges_and_wrong_sibling_order() {
        let mut nodes = groups(3);
        nodes[0].children = vec![ObjectId(1), ObjectId(2)];
        nodes[1].parent = Some(ObjectId(0));
        nodes[2].parent = Some(ObjectId(0));
        validate(&nodes).unwrap();
        let changes: &[fn(&mut [Object])] = &[
            |o| o[1].id = ObjectId(0),
            |o| o[0].children.reverse(),
            |o| o[0].children[0] = ObjectId(0),
            |o| o[0].children[1] = ObjectId(1),
            |o| o[0].children[1] = ObjectId(usize::MAX),
            |o| o[2].parent = None,
            |o| o[1].part = "word/header1.xml".into(),
            |o| o[0].parent = Some(ObjectId(1)),
        ];
        for change in changes {
            let mut invalid = nodes.clone();
            change(&mut invalid);
            assert!(matches!(
                validate(&invalid),
                Err(InvalidIdentity(_) | InvalidHierarchy(_))
            ));
        }
    }

    #[test]
    fn bounds_nodes_depth_metadata_and_slot_count() {
        validate(&groups(MAX_OBJECTS)).unwrap();
        assert_eq!(validate(&groups(MAX_OBJECTS + 1)).unwrap_err(), ObjectLimit);
        let mut chain = groups(MAX_DEPTH + 1);
        for i in 1..chain.len() {
            chain[i - 1].children.push(ObjectId(i));
            chain[i].parent = Some(ObjectId(i - 1));
        }
        assert_eq!(validate(&chain).unwrap_err(), DepthLimit);
        chain.pop();
        chain.last_mut().unwrap().children.clear();
        validate(&chain).unwrap();
        chain[0].anchor.paragraph_id = Some("a".repeat(257));
        assert_eq!(validate(&chain).unwrap_err(), MetadataLimit);

        let mut nodes = document().objects().to_vec();
        nodes[2].values = vec![String::new(); MAX_VALUES];
        assert_eq!(validate(&nodes).unwrap_err(), ValueLimit);
    }
}
