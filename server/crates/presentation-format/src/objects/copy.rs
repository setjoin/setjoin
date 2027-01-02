//! Cross-slide copy and in-slide duplication for the D03 object model slice.
//!
//! Every copied object receives a fresh target `ObjectId` that is unused on
//! the target slide and disjoint from every id on the source slide. Group
//! hierarchy, alt text, decorative flag, relative z-order and relative reading
//! order are preserved. A new root inherits the transforms of omitted
//! ancestor groups. Connector anchors pointing at copied objects are
//! remapped to the freshly minted target ids; anchors pointing outside the
//! selection are detached to absolute free points at their original geometry
//! with structured diagnostics, so copied relationships never leak across
//! pages. Both source and target are validated before and after the copy and
//! the target is only committed on success.
use std::collections::{BTreeMap, BTreeSet};

use super::{
    anchor_in_frame, build_parent_map, promote_child, refresh_group_bounds, target_parents,
    validate_slide_objects, ConnectorAnchor, ConnectorSide, DetachReason, GroupTransform,
    ObjectError, ObjectId, ObjectRegistry, Point, SlideId, SlideObject,
};

/// Structured diagnostic for one connector endpoint that pointed outside the
/// copied selection and was detached to an absolute free point on the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyDetachDiagnostic {
    /// Newly minted id of the copied connector on the target slide.
    pub copied_connector: ObjectId,
    /// Source-slide connector id the copy came from.
    pub source_connector: ObjectId,
    pub side: ConnectorSide,
    /// Original anchor, which still carries the source-slide object id.
    pub previous: ConnectorAnchor,
    pub detached_to: Point,
    pub reason: DetachReason,
}

/// Result of copying or duplicating a selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyReport {
    pub source_slide: SlideId,
    pub target_slide: SlideId,
    /// Source object id -> freshly minted target object id for every copied
    /// object including nested group children.
    pub id_map: BTreeMap<ObjectId, ObjectId>,
    /// Target root-level copied object ids in target z-order.
    pub copied_roots: Vec<ObjectId>,
    pub diagnostics: Vec<CopyDetachDiagnostic>,
}

fn allocate_fresh_id(
    target: &mut ObjectRegistry,
    forbidden: &BTreeSet<ObjectId>,
) -> Result<ObjectId, ObjectError> {
    let mut candidate = target.next_id.ok_or(ObjectError::IdSpaceExhausted)?;
    loop {
        let id = ObjectId(candidate);
        if !target.objects.contains_key(&id) && !forbidden.contains(&id) {
            target.next_id = candidate.checked_add(1);
            return Ok(id);
        }
        candidate = candidate
            .checked_add(1)
            .ok_or(ObjectError::IdSpaceExhausted)?;
    }
}

fn collect_descendants(
    source: &ObjectRegistry,
    id: ObjectId,
    copied: &mut ObjectRegistry,
) -> Result<(), ObjectError> {
    if copied.contains(id) {
        return Ok(());
    }
    let object = source.objects.get(&id).ok_or(ObjectError::UnknownObject {
        slide: source.slide,
        object: id,
    })?;
    copied.objects.insert(id, object.clone());
    if let SlideObject::Group(group) = object {
        for child in &group.children {
            collect_descendants(source, *child, copied)?;
        }
    }
    Ok(())
}

// Keep the original IDs and bindings through promotion. Only existing free
// endpoints move with the selection. Detached endpoints are resolved later
// in slide coordinates and must never inherit the connector's transforms.
fn promote_roots(
    source: &ObjectRegistry,
    copied: &mut ObjectRegistry,
    selection: &[ObjectId],
    parents: &BTreeMap<ObjectId, ObjectId>,
) -> Result<(), ObjectError> {
    for &id in selection {
        if parents
            .get(&id)
            .is_some_and(|parent| copied.contains(*parent))
        {
            continue;
        }
        copied.roots.insert(id);
        for ancestor in target_parents(parents, id, None) {
            let Some(SlideObject::Group(group)) = source.get(ancestor) else {
                return Err(ObjectError::NotAGroup(ancestor));
            };
            if group.transform != GroupTransform::default() {
                promote_child(copied, id, group)?;
            }
        }
    }
    Ok(())
}

fn copy_impl(
    source: &ObjectRegistry,
    selection: &[ObjectId],
    target: &mut ObjectRegistry,
    forbidden: &BTreeSet<ObjectId>,
) -> Result<CopyReport, ObjectError> {
    validate_slide_objects(source)?;
    validate_slide_objects(target)?;
    if selection.is_empty() {
        return Err(ObjectError::EmptySelection);
    }
    let mut seen_selection = BTreeSet::new();
    let mut copied_sources = ObjectRegistry::new(source.slide);
    for &id in selection {
        if !seen_selection.insert(id) {
            return Err(ObjectError::DuplicateSelection(id));
        }
        collect_descendants(source, id, &mut copied_sources)?;
    }
    let parents = build_parent_map(&source.objects);
    promote_roots(source, &mut copied_sources, selection, &parents)?;
    let mut ordered_sources: Vec<ObjectId> = copied_sources.objects.keys().copied().collect();
    ordered_sources.sort_by_key(|id| {
        (
            source
                .objects
                .get(id)
                .map_or(u32::MAX, |object| object.meta().reading_order),
            *id,
        )
    });
    let base_z = target.next_free_z()?;
    let base_reading = target.next_free_reading()?;
    let mut target_work = target.clone();
    let mut id_map: BTreeMap<ObjectId, ObjectId> = BTreeMap::new();
    for &source_id in &ordered_sources {
        let fresh = allocate_fresh_id(&mut target_work, forbidden)?;
        id_map.insert(source_id, fresh);
    }
    let mut by_z: Vec<ObjectId> = ordered_sources.clone();
    by_z.sort_by_key(|id| {
        (
            source
                .objects
                .get(id)
                .map_or(u32::MAX, |object| object.meta().z_order),
            *id,
        )
    });
    let mut z_rank: BTreeMap<ObjectId, u32> = BTreeMap::new();
    for (rank, id) in by_z.into_iter().enumerate() {
        let rank = u32::try_from(rank).map_err(|_| ObjectError::OrderSpaceExhausted)?;
        z_rank.insert(id, rank);
    }
    let mut reading_rank: BTreeMap<ObjectId, u32> = BTreeMap::new();
    for (rank, id) in ordered_sources.iter().enumerate() {
        let rank = u32::try_from(rank).map_err(|_| ObjectError::OrderSpaceExhausted)?;
        reading_rank.insert(*id, rank);
    }
    let mut diagnostics = Vec::new();
    let mut copied_roots = Vec::new();
    for &source_id in &ordered_sources {
        let mut copied =
            copied_sources
                .objects
                .remove(&source_id)
                .ok_or(ObjectError::UnknownObject {
                    slide: source.slide,
                    object: source_id,
                })?;
        let fresh_id = *id_map.get(&source_id).ok_or(ObjectError::UnknownObject {
            slide: target_work.slide,
            object: source_id,
        })?;
        let z_order = base_z
            .checked_add(
                *z_rank
                    .get(&source_id)
                    .ok_or(ObjectError::OrderSpaceExhausted)?,
            )
            .ok_or(ObjectError::OrderSpaceExhausted)?;
        let reading_order = base_reading
            .checked_add(
                *reading_rank
                    .get(&source_id)
                    .ok_or(ObjectError::OrderSpaceExhausted)?,
            )
            .ok_or(ObjectError::OrderSpaceExhausted)?;
        copied.meta_mut().id = fresh_id;
        copied.meta_mut().z_order = z_order;
        copied.meta_mut().reading_order = reading_order;
        match &mut copied {
            SlideObject::Group(group) => {
                let mut remapped = Vec::with_capacity(group.children.len());
                for child in &group.children {
                    let mapped = id_map
                        .get(child)
                        .copied()
                        .ok_or(ObjectError::MissingChild {
                            group: source_id,
                            child: *child,
                        })?;
                    remapped.push(mapped);
                }
                group.children = remapped;
            }
            SlideObject::Connector(connector) => {
                for side in [ConnectorSide::Start, ConnectorSide::End] {
                    let current = match side {
                        ConnectorSide::Start => connector.start,
                        ConnectorSide::End => connector.end,
                    };
                    let Some(anchor) = current else {
                        continue;
                    };
                    let replacement = match anchor {
                        ConnectorAnchor::Free(point) => ConnectorAnchor::Free(point),
                        ConnectorAnchor::Object { object, site_index } => {
                            if let Some(mapped) = id_map.get(&object).copied() {
                                ConnectorAnchor::Object {
                                    object: mapped,
                                    site_index,
                                }
                            } else {
                                let point = anchor_in_frame(
                                    &source.objects,
                                    &parents,
                                    source_id,
                                    anchor,
                                    None,
                                )?;
                                diagnostics.push(CopyDetachDiagnostic {
                                    copied_connector: fresh_id,
                                    source_connector: source_id,
                                    side,
                                    previous: anchor,
                                    detached_to: point,
                                    reason: DetachReason::TargetOutsideSelection,
                                });
                                ConnectorAnchor::Free(point)
                            }
                        }
                    };
                    match side {
                        ConnectorSide::Start => connector.start = Some(replacement),
                        ConnectorSide::End => connector.end = Some(replacement),
                    }
                }
            }
            _ => {}
        }
        if copied_sources.roots.contains(&source_id) {
            target_work.roots.insert(fresh_id);
            copied_roots.push(fresh_id);
        }
        target_work.objects.insert(fresh_id, copied);
    }
    refresh_group_bounds(&mut target_work)?;
    validate_slide_objects(&target_work)?;
    copied_roots.sort_by_key(|id| {
        (
            target_work
                .objects
                .get(id)
                .map_or(u32::MAX, |object| object.meta().z_order),
            *id,
        )
    });
    let report = CopyReport {
        source_slide: source.slide,
        target_slide: target_work.slide,
        id_map,
        copied_roots,
        diagnostics,
    };
    *target = target_work;
    Ok(report)
}

/// Copy a selection (including every descendant of any selected group) from
/// `source` onto `target`'s slide, minting fresh target ids and remapping or
/// detaching connector anchors as described in the module docs.
pub fn copy_selection_to_slide(
    source: &ObjectRegistry,
    selection: &[ObjectId],
    target: &mut ObjectRegistry,
) -> Result<CopyReport, ObjectError> {
    let forbidden: BTreeSet<ObjectId> = source.objects.keys().copied().collect();
    copy_impl(source, selection, target, &forbidden)
}

/// Duplicate a selection inside the same slide registry. Every duplicated
/// object receives a fresh id distinct from all existing slide ids; internal
/// connectors are remapped and anchors leaving the selection are detached.
pub fn duplicate_slide_objects(
    registry: &mut ObjectRegistry,
    selection: &[ObjectId],
) -> Result<CopyReport, ObjectError> {
    let source = registry.clone();
    let forbidden: BTreeSet<ObjectId> = source.objects.keys().copied().collect();
    copy_impl(&source, selection, registry, &forbidden)
}
