//! Reuse the bounded PPTX reader and D05's verbatim transition storage.
//! Resolve namespaces on the slide itself, including inherited prefixes.

use roxmltree::Node;

use crate::archive::{read_archive, Entries};
use crate::model::{parse_state, SlideState};
use crate::ooxml::{
    child, children_named, element_children, has_non_whitespace_text, is_el, parse_xml, part_text,
    A_NS, MC_NS, P159_NS, PM_NS,
};
use crate::{Bounds, ObjectId, SlideId, SlideTransition, TransitionEffect};

use super::{
    check_count, check_name, consume_characters, MorphError, MorphMode, MorphObject, MorphPlan,
    MorphSlide, ObjectKind, MAX_CHARACTERS,
};

impl MorphMode {
    /// A self-contained D05 transition with a fade for older readers.
    /// Use set_slide_transition on a new slide. Replacing an existing opaque
    /// effect requires the document's explicit replace_slide_transition.
    pub fn transition(self) -> SlideTransition {
        let option = match self {
            Self::Objects => "byObject",
            Self::Words => "byWord",
            Self::Characters => "byChar",
        };
        let raw_xml = format!(
            r#"<mc:AlternateContent xmlns:mc="{MC_NS}" xmlns:p="{PM_NS}" xmlns:p159="{P159_NS}"><mc:Choice Requires="p159"><p:transition><p159:morph option="{option}"/></p:transition></mc:Choice><mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback></mc:AlternateContent>"#
        );
        SlideTransition::new(TransitionEffect::Unknown {
            raw_xml,
            // D05 collects these in lexical order on reopen.
            namespace_hints: vec![P159_NS.to_owned(), MC_NS.to_owned()],
        })
    }
}

fn read_mode(root: Node<'_, '_>) -> Option<MorphMode> {
    let transition = child(root, PM_NS, "transition").or_else(|| {
        let wrapper = child(root, MC_NS, "AlternateContent")?;
        let choice = wrapper.first_element_child()?;
        if !is_el(choice, MC_NS, "Choice")
            || choice.lookup_namespace_uri(Some(choice.attribute("Requires")?)) != Some(P159_NS)
        {
            return None;
        }
        child(choice, PM_NS, "transition")
    })?;
    let mut effects = element_children(transition)
        .into_iter()
        .filter(|n| !is_el(*n, PM_NS, "sndAc"));
    let morph = effects.next()?;
    if effects.next().is_some()
        || !is_el(morph, P159_NS, "morph")
        || morph.first_element_child().is_some()
        || has_non_whitespace_text(morph)
        || has_non_whitespace_text(transition)
        || morph
            .attributes()
            .any(|a| a.namespace().is_some() || a.name() != "option")
    {
        return None;
    }
    match morph.attribute("option")? {
        "byObject" => Some(MorphMode::Objects),
        "byWord" => Some(MorphMode::Words),
        "byChar" => Some(MorphMode::Characters),
        _ => None,
    }
}

impl MorphPlan {
    /// Rebuild the preview for the adjacent pair ending at `target` in deck
    /// order. Only admitted text shapes with explicit DrawingML geometry
    /// can move. Missing transforms (including inherited boxes) fade in place.
    pub fn from_pptx(bytes: &[u8], target: SlideId) -> Result<Self, MorphError> {
        let entries = read_archive(bytes).map_err(MorphError::InvalidPackage)?;
        let state = parse_state(&entries).map_err(MorphError::InvalidPackage)?;
        let pair = state
            .slides
            .windows(2)
            .find(|pair| pair[1].id == target)
            .ok_or(MorphError::NoAdjacentPair(target))?;
        let (to, mode) = read_slide(&entries, &pair[1])?;
        let mode = mode.ok_or(MorphError::UnsupportedTransition)?;
        let (from, _) = read_slide(&entries, &pair[0])?;
        Self::new(&from, &to, mode)
    }
}

fn read_slide(
    entries: &Entries,
    slide: &SlideState,
) -> Result<(MorphSlide, Option<MorphMode>), MorphError> {
    check_count(slide.shapes.len())?;
    let xml = part_text(entries, &slide.part).map_err(MorphError::InvalidPackage)?;
    let doc = parse_xml(&slide.part, xml).map_err(MorphError::InvalidPackage)?;
    let root = doc.root_element();
    let tree = child(root, PM_NS, "cSld")
        .and_then(|s| child(s, PM_NS, "spTree"))
        .ok_or_else(|| {
            MorphError::InvalidPackage(crate::model::ro(
                crate::ReadOnlyCode::UnsupportedSlide,
                "missing slide shape tree",
            ))
        })?;
    let mut objects = Vec::with_capacity(slide.shapes.len());
    let mut remaining = MAX_CHARACTERS;
    // parse_state admits only p:sp in this tree and preserves document order.
    for (shape, node) in slide.shapes.iter().zip(children_named(tree, PM_NS, "sp")) {
        let id = ObjectId(shape.id);
        check_name(id, &shape.name)?;
        let mut text = String::new();
        for (i, p) in shape.paragraphs.iter().enumerate() {
            if i > 0 {
                consume_characters("\n", &mut remaining)?;
                text.push('\n');
            }
            consume_characters(&p.text, &mut remaining)?;
            text.push_str(&p.text);
        }
        let transform = child(node, PM_NS, "spPr").and_then(|pr| child(pr, A_NS, "xfrm"));
        let rotation_deg = match transform.and_then(|x| x.attribute("rot")) {
            Some(raw) => {
                f64::from(
                    raw.parse::<i32>()
                        .map_err(|_| MorphError::InvalidObject(id))?,
                ) / 60_000.0
            }
            None => 0.0,
        };
        objects.push(MorphObject {
            id,
            name: shape.name.clone(),
            kind: ObjectKind::Shape,
            parent: None,
            bounds: transform.and_then(read_bounds),
            rotation_deg,
            opacity: 1.0,
            text,
        });
    }
    Ok((
        MorphSlide {
            id: slide.id,
            objects,
        },
        read_mode(root),
    ))
}

fn read_bounds(transform: Node<'_, '_>) -> Option<Bounds> {
    let off = child(transform, A_NS, "off")?;
    let ext = child(transform, A_NS, "ext")?;
    Some(Bounds {
        x: off.attribute("x")?.parse().ok()?,
        y: off.attribute("y")?.parse().ok()?,
        w: ext.attribute("cx")?.parse().ok()?,
        h: ext.attribute("cy")?.parse().ok()?,
    })
}
