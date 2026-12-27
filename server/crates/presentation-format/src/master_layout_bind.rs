//! Bind decoded PresentationML placeholders without rewriting package indices.
//! Supply only inheritance links. A master's list of child layouts is a reverse
//! relationship and must never participate in the parent walk.
//!
//! Slide indices are authoritative. An omitted type inherits the layout role
//! at that index, and a bare `p:ph` uses index zero. A role-only reference must
//! identify a unique layout slot. Explicit types may vary within the title
//! (`title`, `ctrTitle`) or body (`body`, `subTitle`, `obj`) family. For master
//! inheritance a unique role, then a unique family, can bridge different
//! indices. Date, footer, header and slide number always require their own role.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::master_theme::{
    Geometry, LayoutId, LayoutPlaceholder, MasterId, MasterPlaceholder, PlaceholderId, Slide,
    SlideElement, SlideLayout, SlideMaster,
};
use crate::{PlaceholderKind, PlaceholderRef, SlideId};

pub const MAX_PARTS: usize = crate::archive::MAX_ENTRIES;
pub const MAX_PART_NAME_BYTES: usize = 256;
/// Charge all slide elements, including ordinary shapes skipped during binding.
pub const MAX_PLACEHOLDERS_PER_PART: usize = crate::slide_diff::MAX_ELEMENTS_PER_SLIDE;
pub const MAX_TOTAL_PLACEHOLDERS: usize = crate::slide_diff::MAX_ELEMENTS;

/// Parent names are resolved package names. The model's typed parent ID must
/// agree with the relationship. An omitted `showMasterSp` defaults to true.
#[derive(Clone, Copy, Debug)]
pub enum Part<'a> {
    Master(&'a SlideMaster),
    Layout {
        layout: &'a SlideLayout,
        master: &'a str,
        show_master_sp: Option<bool>,
    },
    Slide {
        slide: &'a Slide,
        layout: &'a str,
        show_master_sp: Option<bool>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindError {
    PartLimit,
    PlaceholderLimit,
    InvalidPartName,
    DuplicatePart,
    MissingPart,
    Cycle,
    InvalidParent,
    DuplicateObject,
    DuplicatePlaceholder,
    MissingPlaceholder,
    AmbiguousPlaceholder,
    KindMismatch,
    InvalidGeometry,
}

/// The original sources remain available for per-property style inheritance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaceholderBinding<'a> {
    pub master: &'a MasterPlaceholder,
    pub layout: &'a LayoutPlaceholder,
    pub element: &'a SlideElement,
    pub geometry: Geometry,
    pub visible: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SlideBindings<'a> {
    pub master: MasterId,
    pub layout: LayoutId,
    pub slide: SlideId,
    /// Master graphics require permission from both layout and slide.
    /// Hiding them does not suppress slide shapes or break inheritance.
    pub master_shapes_visible: bool,
    /// Bound slide elements in drawing order, including hidden placeholders.
    pub placeholders: Vec<PlaceholderBinding<'a>>,
}

fn check_name(name: &str) -> Result<(), BindError> {
    if name.len() > MAX_PART_NAME_BYTES
        || name.contains(['\\', ':', '?', '#'])
        || name.chars().any(char::is_control)
        || name.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err(BindError::InvalidPartName);
    }
    Ok(())
}

impl<'a> Part<'a> {
    fn parent(self) -> Option<&'a str> {
        match self {
            Self::Master(_) => None,
            Self::Layout { master, .. } => Some(master),
            Self::Slide { layout, .. } => Some(layout),
        }
    }
}

type Parts<'a> = BTreeMap<&'a str, Part<'a>>;

fn index_parts<'a>(parts: &[(&'a str, Part<'a>)]) -> Result<Parts<'a>, BindError> {
    if parts.len() > MAX_PARTS {
        return Err(BindError::PartLimit);
    }
    let mut index = BTreeMap::new();
    let mut masters = BTreeSet::new();
    let mut layouts = BTreeSet::new();
    let mut slides = BTreeSet::new();
    let mut remaining = MAX_TOTAL_PLACEHOLDERS;
    for &(name, part) in parts {
        check_name(name)?;
        if let Some(parent) = part.parent() {
            check_name(parent)?;
        }
        let (unique, count) = match part {
            Part::Master(m) => (masters.insert(m.id), m.placeholders.len()),
            Part::Layout { layout, .. } => (layouts.insert(layout.id), layout.placeholders.len()),
            Part::Slide { slide, .. } => (slides.insert(slide.id), slide.elements.len()),
        };
        if !unique || index.insert(name, part).is_some() {
            return Err(BindError::DuplicatePart);
        }
        if count > MAX_PLACEHOLDERS_PER_PART {
            return Err(BindError::PlaceholderLimit);
        }
        remaining = remaining
            .checked_sub(count)
            .ok_or(BindError::PlaceholderLimit)?;
    }

    // Walk each link at most once, even for a malformed chain. Shared parents
    // are legal. Only a revisit within the current path constitutes a cycle.
    let mut done = BTreeSet::new();
    for &name in index.keys() {
        let mut path = BTreeSet::new();
        let mut current = name;
        while !done.contains(current) {
            if !path.insert(current) {
                return Err(BindError::Cycle);
            }
            let part = index.get(current).ok_or(BindError::MissingPart)?;
            let Some(parent) = part.parent() else { break };
            current = parent;
        }
        done.extend(path);
    }
    if slides.is_empty() {
        return Err(BindError::MissingPart);
    }
    Ok(index)
}

fn family(kind: PlaceholderKind) -> PlaceholderKind {
    use PlaceholderKind::*;
    match kind {
        CenteredTitle => Title,
        Object | Subtitle => Body,
        other => other,
    }
}

fn unique<T>(mut candidates: impl Iterator<Item = T>) -> Result<T, BindError> {
    let first = candidates.next().ok_or(BindError::MissingPlaceholder)?;
    if candidates.next().is_some() {
        return Err(BindError::AmbiguousPlaceholder);
    }
    Ok(first)
}

/// Prefer the indexed role, then a compatible role at that index. Master
/// chrome often occupies a content index in the layout, so never borrow its
/// properties by index alone. Across indices prefer a unique exact role over
/// a unique family member. Chrome roles each form their own family.
fn master_for<'a>(
    master: &'a SlideMaster,
    slot: &LayoutPlaceholder,
) -> Result<&'a MasterPlaceholder, BindError> {
    let candidates = &master.placeholders;
    if let Some(p) = candidates.iter().find(|p| p.id == slot.id) {
        if family(p.kind) == family(slot.kind) {
            return Ok(p);
        }
        if p.kind.is_content() && slot.kind.is_content() {
            return Err(BindError::KindMismatch);
        }
    }
    let exact = candidates.iter().filter(|p| p.kind == slot.kind);
    match unique(exact) {
        Err(BindError::MissingPlaceholder) => unique(
            candidates
                .iter()
                .filter(|p| family(p.kind) == family(slot.kind)),
        ),
        result => result,
    }
}

type Slots<'a> = BTreeMap<PlaceholderId, (&'a LayoutPlaceholder, &'a MasterPlaceholder)>;

fn bind_layout<'a>(
    layout: &'a SlideLayout,
    master: &'a SlideMaster,
) -> Result<Slots<'a>, BindError> {
    let mut slots = BTreeMap::new();
    for slot in &layout.placeholders {
        let parent = master_for(master, slot)?;
        if slots.insert(slot.id, (slot, parent)).is_some() {
            return Err(BindError::DuplicatePlaceholder);
        }
    }
    Ok(slots)
}

fn layout_for<'a>(
    slots: &Slots<'a>,
    reference: PlaceholderRef,
) -> Result<(&'a LayoutPlaceholder, &'a MasterPlaceholder), BindError> {
    // A role-only reference follows PlaceholderRef::by_kind. A bare p:ph
    // inherits the role at the OOXML default index zero.
    if let (None, Some(kind)) = (reference.idx, reference.kind) {
        return unique(
            slots
                .values()
                .copied()
                .filter(|(slot, _)| slot.kind == kind),
        );
    }
    let id = PlaceholderId(reference.idx.unwrap_or(0));
    let &(slot, parent) = slots.get(&id).ok_or(BindError::MissingPlaceholder)?;
    if reference
        .kind
        .is_some_and(|k| family(k) != family(slot.kind))
    {
        return Err(BindError::KindMismatch);
    }
    Ok((slot, parent))
}

fn bind_elements<'a>(
    slide: &'a Slide,
    slots: &Slots<'a>,
) -> Result<Vec<PlaceholderBinding<'a>>, BindError> {
    let mut objects = BTreeSet::new();
    let mut occupied = BTreeSet::new();
    let mut bindings = Vec::new();
    for element in &slide.elements {
        if !objects.insert(element.id) {
            return Err(BindError::DuplicateObject);
        }
        let Some(reference) = element.placeholder else {
            continue;
        };
        let (layout, master) = layout_for(slots, reference)?;
        if !occupied.insert(layout.id) {
            return Err(BindError::DuplicatePlaceholder);
        }
        let geometry = element
            .geometry
            .or(layout.geometry)
            .unwrap_or(master.geometry);
        geometry
            .validate()
            .map_err(|_| BindError::InvalidGeometry)?;
        let hidden = element
            .hidden
            .or(layout.hidden)
            .or(master.hidden)
            .unwrap_or(false);
        bindings.push(PlaceholderBinding {
            master,
            layout,
            element,
            geometry,
            visible: !slide.hidden && !hidden,
        });
    }
    Ok(bindings)
}

/// Resolve the complete inventory atomically, returning slides in input order.
/// Unused layouts are allowed but must have valid parents and bindings. No
/// missing master placeholder is synthesized. Part names must be unique across
/// the inventory. Numeric IDs are unique within each part kind.
pub fn resolve_bindings<'a>(
    parts: &[(&'a str, Part<'a>)],
) -> Result<Vec<SlideBindings<'a>>, BindError> {
    let index = index_parts(parts)?;
    for part in index.values() {
        if let Part::Master(master) = part {
            let mut seen = BTreeSet::new();
            if master.placeholders.iter().any(|p| !seen.insert(p.id)) {
                return Err(BindError::DuplicatePlaceholder);
            }
        }
    }
    let mut layouts = BTreeMap::new();
    for &(name, part) in parts {
        if let Part::Layout {
            layout,
            master,
            show_master_sp,
        } = part
        {
            let Some(&Part::Master(parent)) = index.get(master) else {
                return Err(BindError::InvalidParent);
            };
            if layout.master != parent.id {
                return Err(BindError::InvalidParent);
            }
            layouts.insert(name, (layout, show_master_sp, bind_layout(layout, parent)?));
        }
    }
    let mut result = Vec::new();
    for &(_, part) in parts {
        if let Part::Slide {
            slide,
            layout,
            show_master_sp,
        } = part
        {
            let (parent, show, slots) = layouts.get(layout).ok_or(BindError::InvalidParent)?;
            if slide.layout != parent.id {
                return Err(BindError::InvalidParent);
            }
            result.push(SlideBindings {
                master: parent.master,
                layout: parent.id,
                slide: slide.id,
                master_shapes_visible: !slide.hidden
                    && show.unwrap_or(true)
                    && show_master_sp.unwrap_or(true),
                placeholders: bind_elements(slide, slots)?,
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::master_theme::{TextStyle, ThemeId};
    use crate::ObjectId;
    use PlaceholderKind::*;

    const BASE: Geometry = Geometry::new(1, 2, 100, 200);

    fn source(idx: u32, kind: PlaceholderKind) -> MasterPlaceholder {
        MasterPlaceholder::new(PlaceholderId(idx), kind, BASE)
    }

    fn slot(idx: u32, kind: PlaceholderKind) -> LayoutPlaceholder {
        LayoutPlaceholder::new(PlaceholderId(idx), kind)
    }

    fn shape(id: u32, reference: PlaceholderRef) -> SlideElement {
        SlideElement::new(ObjectId(id), "Text").with_placeholder(reference)
    }

    fn layout_part<'a>(layout: &'a SlideLayout, master: &'a str, show: Option<bool>) -> Part<'a> {
        Part::Layout {
            layout,
            master,
            show_master_sp: show,
        }
    }

    fn slide_part<'a>(slide: &'a Slide, layout: &'a str, show: Option<bool>) -> Part<'a> {
        Part::Slide {
            slide,
            layout,
            show_master_sp: show,
        }
    }

    fn deck() -> (SlideMaster, SlideLayout, Slide) {
        let master =
            SlideMaster::new(MasterId(1), "Master", ThemeId(1)).with_placeholder(source(1, Body));
        let layout =
            SlideLayout::new(LayoutId(1), "Layout", master.id).with_placeholder(slot(1, Object));
        let slide = Slide::new(SlideId(256), "Slide", layout.id)
            .with_element(shape(2, PlaceholderRef::by_idx(1)));
        (master, layout, slide)
    }

    fn bind<'a>(
        master: &'a SlideMaster,
        layout: &'a SlideLayout,
        slide: &'a Slide,
    ) -> Result<Vec<SlideBindings<'a>>, BindError> {
        resolve_bindings(&[
            ("s", slide_part(slide, "l", None)),
            ("l", layout_part(layout, "m", None)),
            ("m", Part::Master(master)),
        ])
    }

    #[test]
    fn exact_matches_win_and_keep_source_properties_in_slide_order() {
        let (master, layout, slide) = deck();
        let local = Geometry::new(6, 7, 80, 90);
        let inherited = Geometry::new(2, 3, 70, 80);
        let master = master
            .with_placeholder(source(7, Body).with_text_style(TextStyle::new().with_bold(true)));
        let layout = layout.with_placeholder(slot(7, Body).with_geometry(inherited));
        let slide = slide
            .with_element(SlideElement::new(ObjectId(3), "Free"))
            .with_element(shape(4, PlaceholderRef::exact(Body, 7)));
        let mut second = slide.clone();
        second.id = SlideId(257);
        second.elements[2].geometry = Some(local);
        let result = resolve_bindings(&[
            ("s2", slide_part(&second, "l", None)),
            ("s", slide_part(&slide, "l", None)),
            ("l", layout_part(&layout, "m", None)),
            ("m", Part::Master(&master)),
        ])
        .unwrap();
        assert_eq!(result[0].slide, second.id);
        assert_eq!(result[0].placeholders[1].geometry, local);
        let bindings = &result[1].placeholders;
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].geometry, BASE);
        assert_eq!(bindings[0].layout.kind, Object);
        assert_eq!(bindings[0].master.kind, Body);
        assert_eq!(bindings[1].element.id, ObjectId(4));
        assert_eq!(bindings[1].geometry, inherited);
        assert_eq!(bindings[1].master.id, PlaceholderId(7));
        assert_eq!(bindings[1].master.text_style.bold, Some(true));
    }

    #[test]
    fn chrome_uses_its_own_role_even_when_indices_collide_with_content() {
        let (master, layout, slide) = deck();
        let master = master
            .with_placeholder(source(2, Footer))
            .with_placeholder(source(0, Title));
        let layout = layout
            .with_placeholder(slot(2, Subtitle))
            .with_placeholder(slot(11, Footer))
            .with_placeholder(slot(0, CenteredTitle));
        let slide = slide
            .with_element(shape(3, PlaceholderRef::exact(Body, 2)))
            .with_element(shape(4, PlaceholderRef::by_kind(Footer)))
            .with_element(shape(
                5,
                PlaceholderRef {
                    kind: None,
                    idx: None,
                },
            ));
        let result = bind(&master, &layout, &slide).unwrap();
        let slots = &result[0].placeholders;
        assert_eq!(slots[1].master.kind, Body);
        assert_eq!(slots[2].master.id, PlaceholderId(2));
        assert_eq!(slots[2].layout.id, PlaceholderId(11));
        assert_eq!(slots[3].master.kind, Title);
        assert_eq!(slots[3].layout.kind, CenteredTitle);
    }

    #[test]
    fn master_graphics_flags_do_not_hide_slide_placeholders() {
        let (master, layout, mut slide) = deck();
        for (layout_flag, slide_flag, expected) in [
            (None, None, true),
            (Some(false), Some(true), false),
            (Some(true), Some(false), false),
            (Some(false), Some(false), false),
        ] {
            let result = resolve_bindings(&[
                ("s", slide_part(&slide, "l", slide_flag)),
                ("l", layout_part(&layout, "m", layout_flag)),
                ("m", Part::Master(&master)),
            ])
            .unwrap();
            assert_eq!(result[0].master_shapes_visible, expected);
            assert!(result[0].placeholders[0].visible);
        }
        slide.hidden = true;
        let result = bind(&master, &layout, &slide).unwrap();
        assert!(!result[0].master_shapes_visible);
        assert!(!result[0].placeholders[0].visible);
    }

    #[test]
    fn closest_explicit_hidden_flag_wins() {
        let (mut master, mut layout, mut slide) = deck();
        master.placeholders[0].hidden = Some(true);
        assert!(!bind(&master, &layout, &slide).unwrap()[0].placeholders[0].visible);
        layout.placeholders[0].hidden = Some(false);
        assert!(bind(&master, &layout, &slide).unwrap()[0].placeholders[0].visible);
        slide.elements[0].hidden = Some(true);
        assert!(!bind(&master, &layout, &slide).unwrap()[0].placeholders[0].visible);
    }

    #[test]
    fn invalid_local_geometry_does_not_fall_back_to_a_valid_parent() {
        let (master, layout, mut slide) = deck();
        slide.elements[0].geometry = Some(Geometry::new(0, 0, -1, 20));
        assert_eq!(
            bind(&master, &layout, &slide),
            Err(BindError::InvalidGeometry)
        );
    }

    #[test]
    fn refuses_stale_explicit_indices_kind_mismatches_and_ambiguous_fallbacks() {
        let (mut master, mut layout, mut slide) = deck();
        slide.elements[0].placeholder = Some(PlaceholderRef::exact(Object, 8));
        assert_eq!(
            bind(&master, &layout, &slide),
            Err(BindError::MissingPlaceholder)
        );
        for kind in [Title, Date, Header, Footer, SlideNumber] {
            slide.elements[0].placeholder = Some(PlaceholderRef::exact(kind, 1));
            assert_eq!(bind(&master, &layout, &slide), Err(BindError::KindMismatch));
        }
        slide.elements[0].placeholder = Some(PlaceholderRef::by_kind(Object));
        layout.placeholders.push(slot(2, Object));
        assert_eq!(
            bind(&master, &layout, &slide),
            Err(BindError::AmbiguousPlaceholder)
        );
        slide.elements[0].placeholder = Some(PlaceholderRef::by_idx(1));
        master.placeholders.push(source(3, Body));
        assert_eq!(
            bind(&master, &layout, &slide),
            Err(BindError::AmbiguousPlaceholder)
        );
        master.placeholders[0].kind = Title;
        assert_eq!(bind(&master, &layout, &slide), Err(BindError::KindMismatch));
        master.placeholders.clear();
        assert_eq!(
            bind(&master, &layout, &slide),
            Err(BindError::MissingPlaceholder)
        );
    }

    #[test]
    fn rejects_duplicate_definitions_and_double_occupancy_after_fallback() {
        let (master, layout, slide) = deck();
        let duplicate = Err(BindError::DuplicatePlaceholder);
        let bad_master = master.clone().with_placeholder(source(1, Title));
        assert_eq!(bind(&bad_master, &layout, &slide), duplicate);
        let bad_layout = layout.clone().with_placeholder(slot(1, Body));
        assert_eq!(bind(&master, &bad_layout, &slide), duplicate);
        let bad_slide = slide
            .clone()
            .with_element(shape(3, PlaceholderRef::by_kind(Object)));
        assert_eq!(bind(&master, &layout, &bad_slide), duplicate);
        let repeated = slide.with_element(SlideElement::new(ObjectId(2), "Free"));
        assert_eq!(
            bind(&master, &layout, &repeated),
            Err(BindError::DuplicateObject)
        );
    }

    #[test]
    fn rejects_cycles_missing_parts_and_wrong_parent_even_outside_used_path() {
        let (master, layout, slide) = deck();
        let s = ("s", slide_part(&slide, "l", None));
        let l = ("l", layout_part(&layout, "m", None));
        let m = ("m", Part::Master(&master));
        assert_eq!(resolve_bindings(&[s, m]), Err(BindError::MissingPart));
        assert_eq!(resolve_bindings(&[s, l]), Err(BindError::MissingPart));
        for parent in ["s", "l"] {
            let cycle = ("l", layout_part(&layout, parent, Some(false)));
            assert_eq!(resolve_bindings(&[s, cycle, m]), Err(BindError::Cycle));
        }
        let unused = SlideLayout::new(LayoutId(2), "Unused", master.id);
        let orphan = ("u", layout_part(&unused, "absent", None));
        assert_eq!(
            resolve_bindings(&[s, l, m, orphan]),
            Err(BindError::MissingPart)
        );
        let invalid = ("u", layout_part(&unused, "l", None));
        assert_eq!(
            resolve_bindings(&[s, l, m, invalid]),
            Err(BindError::InvalidParent)
        );
        let wrong = SlideLayout::new(LayoutId(2), "Wrong", MasterId(9));
        assert_eq!(bind(&master, &wrong, &slide), Err(BindError::InvalidParent));
        assert_eq!(
            bind(&master, &unused, &slide),
            Err(BindError::InvalidParent)
        );
        assert_eq!(
            resolve_bindings(&[s, l, m, ("other", m.1)]),
            Err(BindError::DuplicatePart)
        );
    }

    #[test]
    fn checks_counts_before_matching_or_allocating_for_input() {
        let (master, layout, mut slide) = deck();
        let entry = ("m", Part::Master(&master));
        assert_eq!(
            resolve_bindings(&vec![entry; MAX_PARTS + 1]),
            Err(BindError::PartLimit)
        );
        let name = "m".repeat(MAX_PART_NAME_BYTES + 1);
        assert_eq!(
            resolve_bindings(&[(&name, entry.1)]),
            Err(BindError::InvalidPartName)
        );
        for id in 1..MAX_PLACEHOLDERS_PER_PART {
            slide.elements.push(SlideElement::new(
                ObjectId(u32::try_from(id).unwrap() + 2),
                "",
            ));
        }
        assert!(bind(&master, &layout, &slide).is_ok());
        slide
            .elements
            .push(SlideElement::new(ObjectId(u32::MAX), ""));
        assert_eq!(
            bind(&master, &layout, &slide),
            Err(BindError::PlaceholderLimit)
        );
    }

    #[test]
    fn total_budget_is_inclusive_and_counts_each_shared_part_once() {
        let (master, layout, slide) = deck();
        let count = MAX_TOTAL_PLACEHOLDERS / MAX_PLACEHOLDERS_PER_PART;
        let slides: Vec<_> = (0..count)
            .map(|id| {
                let mut s = slide.clone();
                s.id = SlideId(256 + u32::try_from(id).unwrap());
                // Reserve two slots on the first slide for the master and layout.
                let limit = if id == 0 {
                    MAX_PLACEHOLDERS_PER_PART - 2
                } else {
                    MAX_PLACEHOLDERS_PER_PART
                };
                for object in 1..limit {
                    s.elements.push(SlideElement::new(
                        ObjectId(u32::try_from(object).unwrap() + 2),
                        "",
                    ));
                }
                (id.to_string(), s)
            })
            .collect();
        let mut parts: Vec<_> = slides
            .iter()
            .map(|(name, s)| (name.as_str(), slide_part(s, "l", None)))
            .collect();
        parts.push(("l", layout_part(&layout, "m", None)));
        parts.push(("m", Part::Master(&master)));
        assert_eq!(resolve_bindings(&parts).unwrap().len(), count);
        let extra = Slide {
            id: SlideId(999),
            ..slide
        };
        parts.push(("extra", slide_part(&extra, "l", None)));
        assert_eq!(resolve_bindings(&parts), Err(BindError::PlaceholderLimit));
    }
}
