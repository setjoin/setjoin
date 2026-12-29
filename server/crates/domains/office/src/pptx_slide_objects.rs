//! D03 Stage A. Plan a lossless selection copy within one pinned deck and
//! check a candidate before further edits. The host owns snapshot provenance
//! and authorization. No package I/O, activation or external lookups.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use setjoin_presentation_format::objects::{
    copy_selection_to_slide, CopyDetachDiagnostic, CopyReport, DegradationDiagnostic, ObjectError,
    ObjectId, ObjectRegistry, ShapeFill, ShapeGeometry, SlideId, SlideObject, FIRST_OBJECT_ID,
    MAX_TABLE_CELLS,
};

use crate::pptx_coauthor_policy::{DeckVersion, SLIDE_IDS};

pub const MAX_OBJECTS: usize = 4096;
pub const MAX_FIELD_BYTES: usize = 65_536;
pub const MAX_SLIDE_BYTES: usize = 4_194_304;
/// Combined cells, chart categories, series and data points on one slide.
pub const MAX_ITEMS: usize = MAX_TABLE_CELLS;

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub version: DeckVersion,
    pub objects: &'a ObjectRegistry,
}

#[derive(Clone, Copy)]
pub struct CopyRequest<'a> {
    pub version: DeckVersion,
    pub source: SlideId,
    pub target: SlideId,
    pub selection: &'a [ObjectId],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    InconsistentSnapshot,
    Limit,
    InvalidHierarchy,
    InvalidText,
    InvalidObject(ObjectId),
    Model(ObjectError),
    WouldUngroup(ObjectId),
    WouldDetach(CopyDetachDiagnostic),
    ObjectCountMismatch,
    Changed(ObjectId),
}

#[derive(Debug)]
pub struct CopyPlan {
    version: DeckVersion,
    report: CopyReport,
    expected: ObjectRegistry,
}

/// Use the same snapshot twice for in-place duplication. The format engine
/// owns descendant expansion, ID allocation, order and endpoint remapping.
pub fn plan_copy(
    request: CopyRequest<'_>,
    source: Snapshot<'_>,
    target: Snapshot<'_>,
) -> Result<CopyPlan, Error> {
    source.check_scope(request.version, request.source)?;
    target.check_scope(request.version, request.target)?;
    if request.selection.len() > MAX_OBJECTS {
        return Err(Error::Limit);
    }
    let source_ids = validate(source.objects)?;
    validate(target.objects)?;
    if request.source == request.target && source.objects != target.objects {
        return Err(Error::InconsistentSnapshot);
    }

    let mut expected = target.objects.clone();
    let report = copy_selection_to_slide(source.objects, request.selection, &mut expected)
        .map_err(Error::Model)?;
    // The editor can promote a selected child to a new root. Require its
    // enclosing group here, including ancestors of nested selections.
    for id in source_ids {
        let Some(SlideObject::Group(group)) = source.objects.get(id) else {
            continue;
        };
        if !report.id_map.contains_key(&id)
            && group
                .children
                .iter()
                .any(|child| report.id_map.contains_key(child))
        {
            return Err(Error::WouldUngroup(id));
        }
    }
    // A detached free point is valid in the editor but loses a binding.
    if let Some(detached) = report.diagnostics.first() {
        return Err(Error::WouldDetach(detached.clone()));
    }
    // The combined slide can exceed a budget even when both inputs fit.
    validate(&expected)?;
    Ok(CopyPlan {
        version: request.version,
        report,
        expected,
    })
}

impl Snapshot<'_> {
    fn check_scope(self, version: DeckVersion, slide: SlideId) -> Result<(), Error> {
        if version.scope.tenant_id <= 0
            || self.version != version
            || !SLIDE_IDS.contains(&slide.get())
            || self.objects.slide_id() != slide
        {
            return Err(Error::WrongScope);
        }
        Ok(())
    }
}

impl CopyPlan {
    pub fn report(&self) -> &CopyReport {
        &self.report
    }

    pub fn target(&self) -> &ObjectRegistry {
        &self.expected
    }

    /// Only copied embeddings need new read-only notices, keyed by target ID.
    pub fn degradations(&self) -> impl Iterator<Item = DegradationDiagnostic> + '_ {
        self.report
            .id_map
            .values()
            .filter_map(|id| self.expected.get(*id)?.degradation_diagnostic())
    }

    /// Compare all visible model state, including pre-existing target objects.
    /// A rebuilt registry need not have the same private ID allocation cursor.
    pub fn verify(&self, candidate: Snapshot<'_>) -> Result<(), Error> {
        candidate.check_scope(self.version, self.report.target_slide)?;
        if candidate.objects.len() != self.expected.len() {
            return Err(Error::ObjectCountMismatch);
        }
        for id in validate(candidate.objects)? {
            if candidate.objects.get(id) != self.expected.get(id) {
                return Err(Error::Changed(id));
            }
        }
        Ok(())
    }
}

// Bound the entire reachable inventory before calling model validation, which
// walks payload vectors. A malformed group must not hide an uncharged orphan.
fn validate(objects: &ObjectRegistry) -> Result<Vec<ObjectId>, Error> {
    if objects.len() > MAX_OBJECTS {
        return Err(Error::Limit);
    }
    let mut budget = Budget {
        bytes: MAX_SLIDE_BYTES,
        items: MAX_ITEMS,
    };
    let mut ids = objects.root_ids();
    let mut seen = BTreeSet::new();
    for index in 0..objects.len() {
        let id = *ids.get(index).ok_or(Error::InvalidHierarchy)?;
        if !seen.insert(id) {
            return Err(Error::InvalidHierarchy);
        }
        let object = objects.get(id).ok_or(Error::InvalidHierarchy)?;
        if id.get() < FIRST_OBJECT_ID {
            return Err(Error::InvalidObject(id));
        }
        if let SlideObject::Group(group) = object {
            let remaining = objects
                .len()
                .checked_sub(ids.len())
                .ok_or(Error::InvalidHierarchy)?;
            if group.children.len() > remaining {
                return Err(Error::InvalidHierarchy);
            }
            ids.extend_from_slice(&group.children);
        }
        budget.object(object)?;
    }
    // Checks IDs, orders, depth, bounds, sites, spans, finite aligned series
    // and non-blank formula source after all sizes have been admitted.
    objects.validate().map_err(Error::Model)?;
    Ok(ids)
}

struct Budget {
    bytes: usize,
    items: usize,
}

impl Budget {
    fn text(&mut self, value: &str) -> Result<(), Error> {
        if value.len() > MAX_FIELD_BYTES {
            return Err(Error::Limit);
        }
        self.bytes = self.bytes.checked_sub(value.len()).ok_or(Error::Limit)?;
        if value.contains('\0') {
            return Err(Error::InvalidText);
        }
        Ok(())
    }

    fn items(&mut self, count: usize) -> Result<(), Error> {
        self.items = self.items.checked_sub(count).ok_or(Error::Limit)?;
        Ok(())
    }

    fn object(&mut self, object: &SlideObject) -> Result<(), Error> {
        self.text(&object.meta().name)?;
        if let Some(alt) = object.alt_text() {
            self.text(alt)?;
        }
        match object {
            SlideObject::Shape(shape) => {
                self.text(&shape.text)?;
                if let ShapeGeometry::Custom(path) = &shape.geometry {
                    self.text(path)?;
                }
                match &shape.fill {
                    ShapeFill::None => {}
                    ShapeFill::Solid(color) => self.text(color)?,
                    ShapeFill::Gradient { start, end } => {
                        self.text(start)?;
                        self.text(end)?;
                    }
                }
            }
            SlideObject::Group(group) => {
                if !(-360..=360).contains(&group.transform.rotation_deg) {
                    return Err(Error::InvalidObject(object.id()));
                }
            }
            SlideObject::Connector(connector) => {
                if connector.start.is_none() || connector.end.is_none() {
                    return Err(Error::InvalidObject(object.id()));
                }
            }
            SlideObject::Table(table) => {
                self.items(table.cells.len())?;
                for cell in &table.cells {
                    self.text(&cell.text)?;
                }
            }
            SlideObject::Chart(chart) => {
                self.text(&chart.title)?;
                self.items(chart.categories.len())?;
                self.items(chart.series.len())?;
                for label in &chart.categories {
                    self.text(label)?;
                }
                for series in &chart.series {
                    self.items(series.values.len())?;
                    self.text(&series.name)?;
                    if let Some(reference) = &series.source_ref {
                        self.text(reference)?;
                    }
                }
            }
            SlideObject::Formula(formula) => {
                self.text(&formula.text)?;
                if let Some(preview) = &formula.cached_preview {
                    self.text(preview)?;
                }
            }
            SlideObject::UnsupportedEmbedded(embedded) => {
                for field in [&embedded.prog_id, &embedded.content_type, &embedded.reason] {
                    self.text(field)?;
                    if field.trim().is_empty() {
                        return Err(Error::InvalidObject(object.id()));
                    }
                }
                if let Some(fallback) = &embedded.fallback_alt_text {
                    self.text(fallback)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
