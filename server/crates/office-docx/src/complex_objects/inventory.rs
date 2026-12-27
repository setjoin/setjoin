use std::collections::BTreeSet;

use roxmltree::{Document, Node};

use super::*;
use crate::package::{DOCUMENT_PART, WML_NS as W};

const WPG: &str = "http://schemas.microsoft.com/office/word/2010/wordprocessingGroup";
const WPS: &str = "http://schemas.microsoft.com/office/word/2010/wordprocessingShape";
const WP: &str = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
const WP14: &str = "http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing";
const W14: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
const M: &str = "http://schemas.openxmlformats.org/officeDocument/2006/math";
const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const C: &str = "http://schemas.openxmlformats.org/drawingml/2006/chart";
const O: &str = "urn:schemas-microsoft-com:office:office";
const V: &str = "urn:schemas-microsoft-com:vml";

fn kind(n: Node<'_, '_>) -> Option<ObjectKind> {
    use ObjectKind::*;
    let tag = n.tag_name();
    Some(match (tag.namespace()?, tag.name()) {
        (WPG, "wgp" | "grpSp") => ShapeGroup,
        (WPS, "wsp") => Shape,
        (WPS, "txbx" | "linkedTxbx") => TextBox,
        (W, "txbxContent")
            if !n
                .parent_element()
                .is_some_and(|p| p.has_tag_name((WPS, "txbx"))) =>
        {
            TextBox
        }
        (M, "oMathPara") => EquationParagraph,
        (M, "oMath") => Equation,
        (W, "object" | "objectEmbed" | "objectLink") => EmbeddedObject,
        (O, "OLEObject") => Ole,
        (W, "control") | (O, "control") => ActiveX,
        (W, "instrText" | "delInstrText" | "fldSimple") => Field,
        (C, "chart" | "externalData") => Chart,
        (A, "blip") | (V, "imagedata") => Picture,
        _ => return None,
    })
}

fn metadata(value: Option<&str>) -> Result<Option<String>> {
    if value.is_some_and(|s| s.len() > 256) {
        return Err(Limit("metadata"));
    }
    Ok(value.map(str::to_owned))
}

fn child<'a, 'i>(n: Node<'a, 'i>, ns: &str, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| c.has_tag_name((ns, name)))
}

fn position(node: Node<'_, '_>, axis: &str) -> Result<Option<Position>> {
    let Some(n) = child(node, WP, axis) else {
        return Ok(None);
    };
    Ok(Some(Position {
        relative_to: metadata(n.attribute("relativeFrom"))?,
        offset_emu: child(n, WP, "posOffset").and_then(|c| c.text()?.parse().ok()),
        alignment: metadata(child(n, WP, "align").and_then(|c| c.text()))?,
    }))
}

fn drawing(n: Node<'_, '_>) -> Result<DrawingAnchor> {
    Ok(DrawingAnchor {
        placement: if n.has_tag_name((WP, "inline")) {
            Placement::Inline
        } else {
            Placement::Floating
        },
        anchor_id: metadata(n.attribute((WP14, "anchorId")))?,
        doc_pr_id: metadata(child(n, WP, "docPr").and_then(|c| c.attribute("id")))?,
        horizontal: position(n, "positionH")?,
        vertical: position(n, "positionV")?,
        extent_emu: child(n, WP, "extent").and_then(|c| {
            Some((
                c.attribute("cx")?.parse().ok()?,
                c.attribute("cy")?.parse().ok()?,
            ))
        }),
    })
}

// Only transparent paths may lead to edits. In particular, never patch one
// branch of AlternateContent, a revision, a content control or a field result.
fn transparent(n: Node<'_, '_>) -> bool {
    matches!(
        (n.tag_name().namespace(), n.tag_name().name()),
        (
            Some(W),
            "document" | "body" | "p" | "r" | "drawing" | "pict" | "tbl" | "tr" | "tc"
        ) | (Some(WP), "anchor" | "inline")
            | (Some(A), "graphic" | "graphicData")
            | (Some(WPG), "wgp" | "grpSp")
            | (Some(WPS), "wsp")
            | (Some(V), "shape" | "textbox")
            | (Some(M), "oMathPara")
    )
}

fn quarantine(n: Node<'_, '_>, object: &Object, context: &parts::Context) -> Option<Reason> {
    use ObjectKind::*;
    if n.attributes()
        .any(|a| a.name().eq_ignore_ascii_case("macro"))
    {
        return Some(Reason::Macro);
    }
    match object.kind {
        Ole => Some(Reason::Ole),
        ActiveX => Some(Reason::ActiveX),
        EmbeddedObject => Some(Reason::EmbeddedContent),
        Field => {
            let instruction = n
                .attribute((W, "instr"))
                .or_else(|| n.text())
                .unwrap_or_default();
            Some(
                if instruction
                    .trim_start()
                    .get(..3)
                    .is_some_and(|s| s.eq_ignore_ascii_case("dde"))
                {
                    Reason::Dde
                } else {
                    Reason::FieldInstruction
                },
            )
        }
        Picture | Chart
            if n.has_attribute((R, "link"))
                || n.has_attribute("src")
                || n.has_attribute((O, "href")) =>
        {
            Some(Reason::LinkedResource)
        }
        _ => object
            .relationship_id
            .as_ref()
            .and_then(|id| context.link_reason(&object.part, id)),
    }
}

type Slot<'a> = (Range<usize>, &'a str);

// Accept literal text leaves only. Reject mixed content, comments, CDATA
// (including adjacent CDATA merged by the DOM), fields and empty leaves.
fn text_slots<'a>(node: Node<'a, '_>, math: bool) -> Option<Vec<Slot<'a>>> {
    let root = if node.has_tag_name((WPS, "txbx")) {
        let mut children = node.children().filter(Node::is_element);
        let content = children.next()?;
        if children.next().is_some() || !content.has_tag_name((W, "txbxContent")) {
            return None;
        }
        content
    } else {
        node
    };
    let ns = if math { M } else { W };
    let xml = node.document().input_text();
    let mut slots = Vec::new();
    for n in root.descendants().skip(1) {
        let p = n.parent_element()?;
        if !n.is_element() {
            if n.is_text() && !p.has_tag_name((ns, "t")) && !n.text()?.trim().is_empty() {
                return None;
            }
            continue;
        }
        if n.has_tag_name((ns, "t")) && p.has_tag_name((ns, "r")) {
            let leaf = n.first_child().filter(Node::is_text)?;
            let range = leaf.range();
            let text = leaf.text()?;
            if leaf.next_sibling().is_some()
                || text.len() > MAX_VALUE_BYTES
                || xml[range.clone()].contains('<')
                || !xml[range.end..].starts_with("</")
                || !xml[..range.start].ends_with('>')
                || xml[n.range()].contains("<![CDATA[")
            {
                return None;
            }
            slots.push((range, text));
        } else if !(n.has_tag_name((ns, "r"))
            && ((math && p == root) || (!math && p.has_tag_name((W, "p"))))
            || !math && n.has_tag_name((W, "p")) && p == root)
        {
            return None;
        }
    }
    (!slots.is_empty()).then_some(slots)
}

fn slots<'a>(
    node: Node<'a, '_>,
    properties: Option<Node<'a, '_>>,
    kind: ObjectKind,
) -> Option<(Reason, Vec<Slot<'a>>)> {
    match kind {
        ObjectKind::Shape | ObjectKind::ShapeGroup => {
            let attr = properties?.attribute_node("name")?;
            let range = attr.range_value();
            // roxmltree truncates unusually long whitespace around '='.
            let raw = node.document().input_text();
            if attr.value().len() > MAX_VALUE_BYTES
                || !matches!(
                    range
                        .start
                        .checked_sub(1)
                        .and_then(|i| raw.as_bytes().get(i)),
                    Some(b'\'' | b'"')
                )
            {
                return None;
            }
            Some((Reason::ShapeName, vec![(range, attr.value())]))
        }
        ObjectKind::TextBox if !node.has_tag_name((WPS, "linkedTxbx")) => {
            Some((Reason::TextRuns, text_slots(node, false)?))
        }
        ObjectKind::Equation => Some((Reason::MathRuns, text_slots(node, true)?)),
        _ => None,
    }
}

// Descendants are in byte order. Keep only the open scopes, bounded by XML depth.
fn close_finished<T>(stack: &mut Vec<(usize, T)>, start: usize) {
    while stack.last().is_some_and(|(end, _)| *end <= start) {
        stack.pop();
    }
}

pub(super) fn scan(
    inventory: &mut Inventory,
    context: &parts::Context,
    part: &str,
    doc: &Document<'_>,
) -> Result<()> {
    let root = doc.root_element();
    if part == DOCUMENT_PART
        && (!root.has_tag_name((W, "document"))
            || root
                .children()
                .filter(|n| n.has_tag_name((W, "body")))
                .count()
                != 1)
    {
        return Err(Invalid("document body"));
    }
    let mut names = BTreeSet::new();
    let mut paragraphs = Vec::new();
    let mut drawings = Vec::new();
    let mut parents: Vec<(usize, (ObjectId, bool))> = Vec::new();
    let mut paragraph_count = 0;
    let mut story_fields = vec![(root.range().end, 0usize)];
    for n in root.descendants().filter(Node::is_element) {
        let range = n.range();
        close_finished(&mut paragraphs, range.start);
        close_finished(&mut drawings, range.start);
        close_finished(&mut parents, range.start);
        close_finished(&mut story_fields, range.start);
        let in_field = story_fields.last().ok_or(Invalid("missing field scope"))?.1 != 0;
        if n.has_tag_name((W, "txbxContent")) {
            story_fields.push((range.end, 0));
        }
        let (_, fields) = story_fields
            .last_mut()
            .ok_or(Invalid("missing field scope"))?;
        if n.has_tag_name((W, "p")) {
            paragraphs.push((
                range.end,
                (paragraph_count, metadata(n.attribute((W14, "paraId")))?),
            ));
            paragraph_count += 1;
        } else if n.has_tag_name((WP, "anchor")) || n.has_tag_name((WP, "inline")) {
            drawings.push((range.end, (drawing(n)?, child(n, WP, "docPr"))));
        } else if n.has_tag_name((W, "fldChar"))
            && n.ancestors()
                .skip(1)
                .take_while(|p| *p != root && !p.has_tag_name((W, "txbxContent")))
                .all(transparent)
        {
            match n.attribute((W, "fldCharType")) {
                Some("begin") => *fields += 1,
                Some("end") => *fields = fields.saturating_sub(1),
                _ => {}
            }
        }
        let Some(kind) = kind(n) else { continue };
        let mut object = Object::new(
            part,
            kind,
            Editability::PreservedReadOnly,
            Reason::UnsupportedStructure,
        );
        object.parent = parents.last().map(|(_, (id, _))| *id);
        if let Some((_, (index, id))) = paragraphs.last() {
            object.anchor.paragraph = Some(*index);
            object.anchor.paragraph_id = id.clone();
        }
        if let Some((_, (drawing, _))) = drawings.last() {
            object.anchor.drawing = Some(drawing.clone());
        }
        let properties = if matches!(kind, ObjectKind::ShapeGroup | ObjectKind::Shape) {
            let mut local = n
                .children()
                .filter(|c| c.has_tag_name((WPG, "cNvPr")) || c.has_tag_name((WPS, "cNvPr")));
            let candidate = local.next().or_else(|| {
                if parents.is_empty() {
                    drawings.last().and_then(|(_, (_, properties))| *properties)
                } else {
                    None
                }
            });
            if local.next().is_some() {
                return Err(Invalid("ambiguous shape properties"));
            }
            // Even a locked shape owns its drawing label. A sibling must
            // never acquire an editable slot for the same attribute.
            if let Some(name) = candidate.and_then(|p| p.attribute_node("name")) {
                if !names.insert(name.range().start) {
                    return Err(Invalid("shared shape label"));
                }
            }
            candidate
        } else {
            None
        };
        object.native_id = metadata(
            n.attribute("ObjectID")
                .or_else(|| n.attribute("id"))
                .or_else(|| properties.and_then(|p| p.attribute("id"))),
        )?;
        object.relationship_id = metadata(
            n.attribute((R, "link"))
                .or_else(|| n.attribute((R, "id")))
                .or_else(|| n.attribute((R, "embed")))
                .or_else(|| n.attribute((R, "pict")))
                .or_else(|| n.attribute((O, "relid"))),
        )?;

        let mut container = false;
        if let Some(reason) = quarantine(n, &object, context) {
            object.editability = Editability::NativeOnly;
            object.reason = reason;
        } else if let Some(reason) = context.blocked {
            object.reason = reason;
            if matches!(reason, Reason::Macro | Reason::ActiveX) {
                object.editability = Editability::NativeOnly;
            }
        } else if part != DOCUMENT_PART {
            object.reason = Reason::OtherStory;
        } else if in_field
            || parents.last().is_some_and(|(_, (_, container))| !container)
            || !n.ancestors().any(|p| p.has_tag_name((W, "body")))
            || !n
                .ancestors()
                .skip(1)
                .filter(Node::is_element)
                .all(transparent)
        {
            object.reason = Reason::ProtectedContext;
        } else {
            container = matches!(
                kind,
                ObjectKind::Shape | ObjectKind::ShapeGroup | ObjectKind::EquationParagraph
            );
            if let Some((reason, slots)) = slots(n, properties, kind) {
                if inventory.slots.len() + slots.len() > MAX_VALUES {
                    return Err(Limit("editable values"));
                }
                object.editability = Editability::Editable;
                object.reason = reason;
                for (range, value) in slots {
                    inventory.slots.insert(
                        (ObjectId(inventory.objects.len()), object.values.len()),
                        range,
                    );
                    object.values.push(value.to_owned());
                }
            }
        }
        let id = inventory.push(object)?;
        // A preserved parent must never contain a mutable range. Expose
        // editable descendants through otherwise passive grouping elements.
        if inventory.objects[id.0].editability == Editability::Editable {
            for &(_, (parent, _)) in parents.iter().rev() {
                let ancestor = &mut inventory.objects[parent.0];
                if ancestor.editability == Editability::Editable {
                    break;
                }
                ancestor.editability = Editability::Editable;
                ancestor.reason = Reason::EditableChildren;
            }
        }
        parents.push((range.end, (id, container)));
    }
    Ok(())
}
