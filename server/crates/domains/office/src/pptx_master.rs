//! D02 rehearsal on a private copy of a pinned presentation. The host owns
//! authorization and supplies the source pin independently of the edit.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use setjoin_contracts::ids::Digest;
use setjoin_presentation_format::{
    self as pptx,
    master_layout::{layout_text, FontCatalog, TextLayout, DEFAULT_TEXT_SIZE_HUNDREDTHS_PT},
    master_theme::{
        FontRole, FontScript, Geometry, InheritanceEngine, LayoutId, MasterId, PlaceholderId,
        ResolvedElement, ThemeId,
    },
    review::{MAX_SHAPES, MAX_SLIDES, MAX_TEXT_BYTES},
    PlaceholderKind, PlaceholderRef, PresentationDocument, PresentationSnapshot, ShapeSnapshot,
    SlideId,
};
use sha2::{Digest as _, Sha256};

use crate::pptx_coauthor_policy::DeckScope;

const MAX_FONTS: usize = 256;
const MAX_FAMILY_BYTES: usize = 128;
const MAX_NAME_BYTES: usize = 512;
const MAX_PARAGRAPHS: usize = 64;
const MAX_RUNS_PER_PARAGRAPH: usize = 128;
const MAX_TOTAL_TEXT_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub scope: DeckScope,
    pub sha256: Digest,
}

/// The slide selects its own layout, master and theme. Only the title
/// rectangle and one script of the shared major font are edited.
#[derive(Clone, Copy, Debug)]
pub struct TitleEdit<'a> {
    pub scope: DeckScope,
    pub slide: SlideId,
    pub title: PlaceholderId,
    pub geometry: Geometry,
    pub script: FontScript,
    pub family: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Impact {
    /// Absent only for an empty placeholder restored by reapplying the layout.
    pub before: Option<ResolvedElement>,
    pub after: ResolvedElement,
    pub text: TextLayout,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub pin: Pin,
    pub slide: SlideId,
    pub layout: LayoutId,
    pub master: MasterId,
    pub theme: ThemeId,
    /// All bound shapes in slide and drawing order, including unaffected ones.
    pub placeholders: Vec<Impact>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    SourceMismatch,
    Limit,
    InvalidFont,
    InvalidGeometry,
    InvalidTitle,
    InvalidDeck,
    EditFailed,
    RoundTripMismatch,
    ReapplyFailed,
}

fn check_family(name: &str) -> Result<(), Error> {
    if name.len() > MAX_FAMILY_BYTES {
        return Err(Error::Limit);
    }
    if name.is_empty() || name.trim() != name || name.chars().any(char::is_control) {
        return Err(Error::InvalidFont);
    }
    Ok(())
}

fn check_geometry(g: Geometry) -> Result<(), Error> {
    if g.width <= 0
        || g.height <= 0
        || g.x.checked_add(g.width).is_none()
        || g.y.checked_add(g.height).is_none()
    {
        return Err(Error::InvalidGeometry);
    }
    Ok(())
}

// D01 bounds the OPC archive and XML trees. Apply the smaller review budgets
// before cloning the hierarchy or measuring text, including hidden slides.
fn inspect(doc: &PresentationDocument) -> Result<(PresentationSnapshot, InheritanceEngine), Error> {
    let view = doc.snapshot();
    if view.slides.len() > MAX_SLIDES
        || view.sections.len() > MAX_SLIDES
        || view.sections.iter().any(|s| {
            s.name.len() > MAX_NAME_BYTES
                || s.id.as_ref().is_some_and(|id| id.len() > MAX_NAME_BYTES)
                || s.slide_ids.len() > MAX_SLIDES
        })
    {
        return Err(Error::Limit);
    }
    let mut remaining = MAX_TOTAL_TEXT_BYTES;
    for slide in &view.slides {
        if slide.shapes.len() > MAX_SHAPES || slide.part.len() > MAX_NAME_BYTES {
            return Err(Error::Limit);
        }
        for shape in &slide.shapes {
            if shape.name.len() > MAX_NAME_BYTES || shape.paragraphs.len() > MAX_PARAGRAPHS {
                return Err(Error::Limit);
            }
            let mut size = shape.paragraphs.len().saturating_sub(1);
            for paragraph in &shape.paragraphs {
                if paragraph.run_texts.len() > MAX_RUNS_PER_PARAGRAPH {
                    return Err(Error::Limit);
                }
                size = size.checked_add(paragraph.text.len()).ok_or(Error::Limit)?;
            }
            if size > MAX_TEXT_BYTES {
                return Err(Error::Limit);
            }
            remaining = remaining.checked_sub(size).ok_or(Error::Limit)?;
        }
    }
    let engine = doc.inheritance_engine().map_err(|_| Error::InvalidDeck)?;
    for slide in &view.slides {
        let model = engine.slide(slide.id).ok_or(Error::InvalidDeck)?;
        let layout = engine.layout(model.layout).ok_or(Error::InvalidDeck)?;
        let master = engine.master(layout.master).ok_or(Error::InvalidDeck)?;
        if layout.placeholders.len() > MAX_SHAPES
            || master.placeholders.len() > MAX_SHAPES
            || layout.name.len() > MAX_NAME_BYTES
            || master.name.len() > MAX_NAME_BYTES
        {
            return Err(Error::Limit);
        }
        if model.elements.len() != slide.shapes.len() {
            return Err(Error::InvalidDeck);
        }
    }
    Ok((view, engine))
}

fn reopen(doc: PresentationDocument) -> Result<PresentationDocument, Error> {
    let bytes = doc.to_bytes().map_err(|_| Error::RoundTripMismatch)?;
    drop(doc);
    if bytes.len() > pptx::MAX_ARCHIVE_BYTES {
        return Err(Error::Limit);
    }
    pptx::open(bytes)
        .into_editable()
        .ok_or(Error::RoundTripMismatch)
}

fn is_title(kind: PlaceholderKind) -> bool {
    matches!(
        kind,
        PlaceholderKind::Title | PlaceholderKind::CenteredTitle
    )
}

fn is_content(kind: PlaceholderKind) -> bool {
    is_title(kind)
        || matches!(
            kind,
            PlaceholderKind::Body | PlaceholderKind::Subtitle | PlaceholderKind::Object
        )
}

/// Model the exact permitted delta independently of the package writer.
fn apply(
    doc: &mut PresentationDocument,
    expected: &mut InheritanceEngine,
    edit: TitleEdit<'_>,
) -> Result<(LayoutId, MasterId, ThemeId), Error> {
    let layout_id = expected
        .slide(edit.slide)
        .ok_or(Error::InvalidTitle)?
        .layout;
    let layout = expected.layout(layout_id).ok_or(Error::InvalidDeck)?;
    let master_id = layout.master;
    if !layout
        .placeholders
        .iter()
        .any(|p| p.id == edit.title && is_title(p.kind))
    {
        return Err(Error::InvalidTitle);
    }
    let master = expected.master_mut(master_id).ok_or(Error::InvalidDeck)?;
    let theme = master.theme;
    let title = master
        .placeholders
        .iter_mut()
        .find(|p| p.id == edit.title && is_title(p.kind))
        .ok_or(Error::InvalidTitle)?;
    title.geometry = edit.geometry;
    let selector = PlaceholderRef::exact(title.kind, edit.title.get());
    expected
        .set_theme_font_family(theme, FontRole::Major, edit.script, edit.family)
        .map_err(|_| Error::InvalidFont)?;

    doc.set_placeholder_geometry(
        &format!("ppt/slideMasters/slideMaster{master_id}.xml"),
        selector,
        edit.geometry,
    )
    .map_err(|_| Error::EditFailed)?;
    doc.set_theme_font_family(
        &format!("ppt/theme/theme{theme}.xml"),
        FontRole::Major,
        edit.script,
        edit.family,
    )
    .map_err(|_| Error::EditFailed)?;
    Ok((layout_id, master_id, theme))
}

fn measure(
    shape: &ShapeSnapshot,
    after: &ResolvedElement,
    catalog: &FontCatalog,
) -> Result<TextLayout, Error> {
    check_geometry(after.geometry)?;
    let text = shape
        .paragraphs
        .iter()
        .map(|p| p.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    layout_text(
        &text,
        &after.fonts,
        after
            .size_hundredths_pt
            .unwrap_or(DEFAULT_TEXT_SIZE_HUNDREDTHS_PT),
        after.geometry,
        catalog,
    )
    .map_err(|_| Error::InvalidDeck)
}

/// Same-layout reapplication may only append missing, editable content slots.
/// Remove those additions from the comparison copies after measuring them.
fn verify_reapply(
    plan: &mut Plan,
    original: &InheritanceEngine,
    expected: &InheritanceEngine,
    saved: &PresentationSnapshot,
    reopened: &PresentationDocument,
    catalog: &FontCatalog,
) -> Result<(), Error> {
    let (mut view, mut actual) = inspect(reopened)?;
    let layout = expected.layout(plan.layout).ok_or(Error::InvalidDeck)?;
    let mut missing: BTreeSet<_> = layout
        .placeholders
        .iter()
        .filter(|p| is_content(p.kind))
        .map(|p| p.id)
        .collect();
    for slide in &mut view.slides {
        let prior = original.slide(slide.id).ok_or(Error::ReapplyFailed)?;
        let mut bound = BTreeSet::new();
        for (index, shape) in slide.shapes.iter().enumerate() {
            let added = index >= prior.elements.len();
            if added
                && (slide.id != plan.slide
                    || shape.placeholder.is_none()
                    || !matches!(shape.paragraphs.as_slice(), [p] if p.editable && p.text.is_empty()))
            {
                return Err(Error::ReapplyFailed);
            }
            if shape.placeholder.is_none() {
                continue;
            }
            let after = actual
                .resolve_element(slide.id, shape.id)
                .map_err(|_| Error::ReapplyFailed)?;
            let slot = after.placeholder.ok_or(Error::ReapplyFailed)?;
            if !bound.insert(slot) {
                return Err(Error::InvalidDeck);
            }
            if slide.id == plan.slide {
                let content_slot = missing.remove(&slot);
                if (added && !content_slot)
                    || (content_slot && !shape.paragraphs.iter().any(|p| p.run_editable))
                {
                    return Err(Error::ReapplyFailed);
                }
            }
            let before = if added {
                None
            } else {
                Some(
                    original
                        .resolve_element(slide.id, shape.id)
                        .map_err(|_| Error::InvalidDeck)?,
                )
            };
            let text = measure(shape, &after, catalog)?;
            plan.placeholders.push(Impact {
                before,
                after,
                text,
            });
        }
        slide.shapes.truncate(prior.elements.len());
        actual
            .slide_mut(slide.id)
            .ok_or(Error::ReapplyFailed)?
            .elements
            .truncate(prior.elements.len());
    }
    if !missing.is_empty() || actual != *expected || view != *saved {
        return Err(Error::ReapplyFailed);
    }
    Ok(())
}

/// Rehearse an edit, save/reopen, reapply the selected slide's layout, and
/// save/reopen again. No candidate bytes are published or written to Drive.
pub fn plan(
    pin: Pin,
    bytes: &[u8],
    edit: TitleEdit<'_>,
    installed_fonts: &[&str],
) -> Result<Plan, Error> {
    if pin.scope.tenant_id <= 0 || pin.scope != edit.scope {
        return Err(Error::WrongScope);
    }
    if bytes.len() > pptx::MAX_ARCHIVE_BYTES || installed_fonts.len() > MAX_FONTS {
        return Err(Error::Limit);
    }
    if Digest(Sha256::digest(bytes).into()) != pin.sha256 {
        return Err(Error::SourceMismatch);
    }
    check_geometry(edit.geometry)?;
    check_family(edit.family)?;
    let mut catalog = FontCatalog::new();
    for &family in installed_fonts {
        check_family(family)?;
        catalog.insert(family);
    }
    if catalog.is_empty() {
        return Err(Error::InvalidFont);
    }
    let mut doc = pptx::open(bytes.to_vec())
        .into_editable()
        .ok_or(Error::InvalidDeck)?;
    let (source, original) = inspect(&doc)?;
    let mut expected = original.clone();
    let (layout, master, theme) = apply(&mut doc, &mut expected, edit)?;
    let mut saved_doc = reopen(doc)?;
    let (saved, persisted) = inspect(&saved_doc)?;
    if saved.slides != source.slides || saved.sections != source.sections || persisted != expected {
        return Err(Error::RoundTripMismatch);
    }
    drop(persisted);
    drop(source);
    saved_doc
        .reapply_layout(
            edit.slide,
            &format!("ppt/slideLayouts/slideLayout{layout}.xml"),
        )
        .map_err(|_| Error::ReapplyFailed)?;
    let reopened = reopen(saved_doc)?;
    let mut plan = Plan {
        pin,
        slide: edit.slide,
        layout,
        master,
        theme,
        placeholders: Vec::new(),
    };
    verify_reapply(&mut plan, &original, &expected, &saved, &reopened, &catalog)?;
    Ok(plan)
}

#[cfg(test)]
mod tests;
