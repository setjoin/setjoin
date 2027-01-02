//! Slide XML admission and the two byte-preserving slide edits: text and the
//! hidden flag. Structural facts needed by the document model (slide order,
//! section membership, relationships) are handled in `model.rs`.
use std::collections::BTreeSet;
use std::ops::Range;

use roxmltree::Node;

use crate::model::{ro, PlaceholderKind, PlaceholderRef, ReadOnlyCode, ReadOnlyReason};
use crate::ooxml::{
    append_child_markup, child, children_named, element_children, element_label, find_unquoted_gt,
    has_non_whitespace_text, is_el, parse_xml, qname_of, splice, text_needs_preserve,
    xml_escape_attr, xml_escape_text, xml_valid_text, A_NS, CT_NS, MC_NS, P14_NS, PKG_REL_NS,
    PM_NS, R_NS, XML_NS,
};
use crate::transition::{
    parse_alternate_content_transition, parse_transition_element, SlideTransition,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedSlide {
    pub animations: crate::AnimationTimeline,
    pub hidden: bool,
    pub shapes: Vec<ParsedShape>,
    pub transition: Option<SlideTransition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedShape {
    pub id: u32,
    pub name: String,
    pub hidden: bool,
    pub placeholder: Option<PlaceholderRef>,
    pub paragraphs: Vec<ParsedParagraph>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedParagraph {
    pub text: String,
    pub runs: ParagraphTextRuns,
}

/// How a paragraph's text is carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParagraphTextRuns {
    /// Only plain `a:r` runs (zero or more), each with at most one `a:rPr` and
    /// one text-only `a:t`. Holds each run's text in document order. A plain
    /// empty paragraph (zero runs) can receive a first run.
    Plain(Vec<String>),
    /// A line break (`a:br`), field (`a:fld`) or another content child makes
    /// the paragraph display-only for this slice.
    Unsupported,
}

impl ParsedParagraph {
    /// `set_paragraph_text` replaces one simple run, or inserts a first run
    /// into an empty paragraph.
    pub(crate) fn editable(&self) -> bool {
        matches!(&self.runs, ParagraphTextRuns::Plain(runs) if runs.len() <= 1)
    }

    /// `set_paragraph_runs` rewrites every plain run, or inserts a first run
    /// into an empty paragraph.
    pub(crate) fn run_editable(&self) -> bool {
        matches!(self.runs, ParagraphTextRuns::Plain(_))
    }

    pub(crate) fn run_texts(&self) -> &[String] {
        match &self.runs {
            ParagraphTextRuns::Plain(runs) => runs,
            ParagraphTextRuns::Unsupported => &[],
        }
    }
}

/// Internal failure of a text edit on one slide XML part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TextEditFailure {
    UnknownObject(u32),
    NoTextBody(u32),
    ParagraphOutOfRange {
        object: u32,
        index: usize,
        paragraphs: usize,
    },
    UnsupportedParagraph {
        object: u32,
        index: usize,
        detail: String,
    },
    RunCountMismatch {
        object: u32,
        index: usize,
        expected: usize,
        actual: usize,
    },
    InvalidText(String),
    Malformed(String),
}

fn slide_reason(detail: impl Into<String>) -> ReadOnlyReason {
    ro(ReadOnlyCode::UnsupportedSlide, detail)
}

fn gate_mixed(node: Node<'_, '_>, part: &str) -> Result<(), ReadOnlyReason> {
    if has_non_whitespace_text(node) {
        return Err(slide_reason(format!(
            "{part}: mixed text content is not accepted inside {}",
            element_label(node)
        )));
    }
    Ok(())
}

/// Standalone validation has no presentation order, so retain cached field text.
pub(crate) fn parse_slide(part: &str, xml: &str) -> Result<ParsedSlide, ReadOnlyReason> {
    parse_slide_with_number(part, xml, None)
}

/// Resolve slide-number fields using the display number supplied by the
/// presentation. A slide part keeps its name and XML when it moves.
pub(crate) fn parse_slide_with_number(
    part: &str,
    xml: &str,
    slide_number: Option<usize>,
) -> Result<ParsedSlide, ReadOnlyReason> {
    let doc = parse_xml(part, xml)?;
    let root = doc.root_element();
    if !is_el(root, PM_NS, "sld") {
        return Err(slide_reason(format!(
            "{part}: root element {} is not p:sld",
            element_label(root)
        )));
    }
    gate_mixed(root, part)?;

    let mut c_sld: Option<Node<'_, '_>> = None;
    let mut clr_map_ovr = 0usize;
    let mut transition: Option<SlideTransition> = None;
    let mut timing = None;
    for candidate in element_children(root) {
        if timing.is_some() && !is_el(candidate, PM_NS, "timing") {
            return Err(slide_reason(format!(
                "{part}: {} follows p:timing",
                element_label(candidate)
            )));
        }
        if is_el(candidate, PM_NS, "cSld") {
            if c_sld.replace(candidate).is_some() {
                return Err(slide_reason(format!("{part}: duplicate p:cSld")));
            }
            if clr_map_ovr != 0 || transition.is_some() {
                return Err(slide_reason(format!("{part}: p:cSld must come first")));
            }
        } else if is_el(candidate, PM_NS, "clrMapOvr") {
            clr_map_ovr += 1;
            if clr_map_ovr > 1 {
                return Err(slide_reason(format!("{part}: duplicate p:clrMapOvr")));
            }
            if transition.is_some() {
                return Err(slide_reason(format!(
                    "{part}: p:clrMapOvr follows transition"
                )));
            }
        } else if is_el(candidate, PM_NS, "timing") {
            if timing.replace(candidate).is_some() {
                return Err(slide_reason(format!("{part}: duplicate p:timing")));
            }
        } else if is_el(candidate, PM_NS, "transition") {
            if transition.is_some() {
                return Err(slide_reason(format!("{part}: duplicate p:transition")));
            }
            transition = Some(parse_transition_element(candidate, xml, part)?);
        } else if is_el(candidate, MC_NS, "AlternateContent") {
            if transition.is_some() {
                return Err(slide_reason(format!("{part}: duplicate p:transition")));
            }
            transition = Some(parse_alternate_content_transition(candidate, xml, part)?);
        } else {
            return Err(slide_reason(format!(
                "{part}: p:sld child {} is outside the slice",
                element_label(candidate)
            )));
        }
    }
    let c_sld = c_sld.ok_or_else(|| slide_reason(format!("{part}: p:sld has no p:cSld")))?;

    let hidden = match root.attribute("show") {
        None => false,
        Some(value) => match value {
            "0" | "false" | "off" => true,
            "1" | "true" | "on" => false,
            other => {
                return Err(slide_reason(format!(
                    "{part}: p:sld/@show value {other:?} is not a boolean"
                )));
            }
        },
    };

    gate_mixed(c_sld, part)?;
    let mut sp_tree: Option<Node<'_, '_>> = None;
    let mut background = 0usize;
    for candidate in element_children(c_sld) {
        if is_el(candidate, PM_NS, "bg") {
            background += 1;
            if background > 1 {
                return Err(slide_reason(format!("{part}: duplicate p:bg")));
            }
            if sp_tree.is_some() {
                return Err(slide_reason(format!("{part}: p:bg follows p:spTree")));
            }
        } else if is_el(candidate, PM_NS, "spTree") {
            if sp_tree.replace(candidate).is_some() {
                return Err(slide_reason(format!("{part}: duplicate p:spTree")));
            }
        } else {
            return Err(slide_reason(format!(
                "{part}: p:cSld child {} is outside the slice",
                element_label(candidate)
            )));
        }
    }
    let sp_tree = sp_tree.ok_or_else(|| slide_reason(format!("{part}: p:cSld has no p:spTree")))?;

    let slide_number = slide_number.map(|number| number.to_string());
    let shapes = parse_sp_tree(part, sp_tree, slide_number.as_deref())?;
    let animations = timing
        .map(crate::animation::parse_slide_timing)
        .transpose()
        .map_err(|e| slide_reason(format!("{part}: p:timing: {e}")))?
        .unwrap_or_default();
    if !animations.steps().is_empty() {
        let ids: BTreeSet<_> = shapes.iter().map(|s| s.id).collect();
        animations
            .check_targets(|id| ids.contains(&id.0))
            .map_err(|e| slide_reason(format!("{part}: p:timing: {e}")))?;
    }
    Ok(ParsedSlide {
        animations,
        hidden,
        shapes,
        transition,
    })
}

fn parse_cnv_pr(
    node: Node<'_, '_>,
    part: &str,
    require_name: bool,
) -> Result<(u32, String, bool), ReadOnlyReason> {
    let raw_id = node
        .attribute("id")
        .ok_or_else(|| slide_reason(format!("{part}: p:cNvPr has no id")))?;
    let id: u32 = raw_id.parse().map_err(|_| {
        slide_reason(format!(
            "{part}: p:cNvPr/@id {raw_id:?} is not an unsigned integer"
        ))
    })?;
    if id == 0 {
        return Err(slide_reason(format!(
            "{part}: p:cNvPr/@id must be positive"
        )));
    }
    let name = match node.attribute("name") {
        Some(name) => name.to_owned(),
        None if require_name => {
            return Err(slide_reason(format!("{part}: p:cNvPr id {id} has no name")));
        }
        None => String::new(),
    };
    let raw_hidden = node.attribute("hidden").unwrap_or("0");
    let hidden = crate::transition::parse_bool(raw_hidden).ok_or_else(|| {
        slide_reason(format!(
            "{part}: p:cNvPr/@hidden value {raw_hidden:?} is not a boolean"
        ))
    })?;
    Ok((id, name, hidden))
}

/// A layout placeholder that can be materialized as a text shape on a new
/// slide, validated from `p:sp/p:nvSpPr/p:nvPr/p:ph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LayoutPlaceholderSeed {
    pub(crate) kind: Option<PlaceholderKind>,
    pub(crate) idx: Option<u32>,
    pub(crate) orient: Option<String>,
    pub(crate) sz: Option<String>,
    pub(crate) has_custom_prompt: Option<String>,
}

impl LayoutPlaceholderSeed {
    pub(crate) fn effective_kind(&self) -> PlaceholderKind {
        self.kind.unwrap_or(PlaceholderKind::Object)
    }

    pub(crate) fn label(&self) -> &'static str {
        match self.effective_kind() {
            PlaceholderKind::Title | PlaceholderKind::CenteredTitle => "Title",
            PlaceholderKind::Body | PlaceholderKind::Object => "Content Placeholder",
            PlaceholderKind::Subtitle => "Subtitle",
            PlaceholderKind::Date => "Date Placeholder",
            PlaceholderKind::Footer => "Footer Placeholder",
            PlaceholderKind::SlideNumber => "Slide Number Placeholder",
            PlaceholderKind::Header => "Header Placeholder",
        }
    }

    /// Canonical `p:ph` markup preserving only the validated attributes in
    /// canonical order (`type`, `idx`, `orient`, `sz`, `hasCustomPrompt`).
    pub(crate) fn markup(&self) -> String {
        let mut attrs = String::new();
        if let Some(kind) = self.kind {
            attrs.push_str(&format!(" type=\"{}\"", kind.as_str()));
        }
        if let Some(idx) = self.idx {
            attrs.push_str(&format!(" idx=\"{idx}\""));
        }
        if let Some(orient) = &self.orient {
            attrs.push_str(&format!(" orient=\"{}\"", xml_escape_attr(orient)));
        }
        if let Some(sz) = &self.sz {
            attrs.push_str(&format!(" sz=\"{}\"", xml_escape_attr(sz)));
        }
        if let Some(value) = &self.has_custom_prompt {
            attrs.push_str(&format!(" hasCustomPrompt=\"{}\"", xml_escape_attr(value)));
        }
        format!("<p:ph{attrs}/>")
    }
}

fn parse_placeholder(
    part: &str,
    ph: Node<'_, '_>,
) -> Result<LayoutPlaceholderSeed, ReadOnlyReason> {
    if !element_children(ph).is_empty() {
        return Err(slide_reason(format!(
            "{part}: p:ph must not contain child elements"
        )));
    }
    gate_mixed(ph, part)?;
    let mut parsed = LayoutPlaceholderSeed {
        kind: None,
        idx: None,
        orient: None,
        sz: None,
        has_custom_prompt: None,
    };
    for attribute in ph.attributes() {
        // Namespace declarations are not part of the placeholder binding.
        if attribute.name() == "xmlns"
            || attribute.namespace() == Some("http://www.w3.org/2000/xmlns/")
        {
            continue;
        }
        if attribute.namespace().is_some() {
            return Err(slide_reason(format!(
                "{part}: namespaced p:ph attribute {} is outside the text placeholder slice",
                attribute.name()
            )));
        }
        match attribute.name() {
            "type" => {
                let raw = attribute.value();
                parsed.kind = Some(PlaceholderKind::parse(raw).ok_or_else(|| {
                    slide_reason(format!(
                        "{part}: p:ph type {raw:?} is outside the text placeholder slice"
                    ))
                })?);
            }
            "idx" => {
                let raw = attribute.value();
                parsed.idx = Some(raw.parse::<u32>().map_err(|_| {
                    slide_reason(format!(
                        "{part}: p:ph idx {raw:?} is not an unsigned integer"
                    ))
                })?);
            }
            "orient" => {
                let raw = attribute.value();
                if !matches!(raw, "horz" | "vert") {
                    return Err(slide_reason(format!(
                        "{part}: p:ph orient {raw:?} is not horz/vert"
                    )));
                }
                parsed.orient = Some(raw.to_owned());
            }
            "sz" => {
                let raw = attribute.value();
                if !matches!(raw, "full" | "half" | "quarter") {
                    return Err(slide_reason(format!(
                        "{part}: p:ph sz {raw:?} is not full/half/quarter"
                    )));
                }
                parsed.sz = Some(raw.to_owned());
            }
            "hasCustomPrompt" => {
                let raw = attribute.value();
                if !matches!(raw, "0" | "1" | "true" | "false") {
                    return Err(slide_reason(format!(
                        "{part}: p:ph hasCustomPrompt {raw:?} is not a boolean"
                    )));
                }
                parsed.has_custom_prompt = Some(raw.to_owned());
            }
            other => {
                return Err(slide_reason(format!(
                    "{part}: p:ph attribute {other} is outside the text placeholder slice"
                )));
            }
        }
    }
    Ok(parsed)
}

/// Validate `p:nvSpPr/p:nvPr`: empty for ordinary shapes, or exactly one
/// validated `p:ph` for placeholder-bound text shapes.
fn parse_nv_pr(part: &str, nv_pr: Node<'_, '_>) -> Result<Option<PlaceholderRef>, ReadOnlyReason> {
    gate_mixed(nv_pr, part)?;
    let mut placeholder: Option<PlaceholderRef> = None;
    for candidate in element_children(nv_pr) {
        if is_el(candidate, PM_NS, "ph") {
            if placeholder.is_some() {
                return Err(slide_reason(format!(
                    "{part}: p:nvPr has more than one p:ph"
                )));
            }
            let parsed = parse_placeholder(part, candidate)?;
            placeholder = Some(PlaceholderRef {
                kind: parsed.kind,
                idx: parsed.idx,
            });
        } else {
            return Err(slide_reason(format!(
                "{part}: p:nvPr child {} is outside the text placeholder slice",
                element_label(candidate)
            )));
        }
    }
    Ok(placeholder)
}

fn parse_sp_tree(
    part: &str,
    sp_tree: Node<'_, '_>,
    slide_number: Option<&str>,
) -> Result<Vec<ParsedShape>, ReadOnlyReason> {
    gate_mixed(sp_tree, part)?;
    let kids = element_children(sp_tree);
    let first = kids.first().copied();
    let second = kids.get(1).copied();
    if !first.is_some_and(|node| is_el(node, PM_NS, "nvGrpSpPr"))
        || !second.is_some_and(|node| is_el(node, PM_NS, "grpSpPr"))
    {
        return Err(slide_reason(format!(
            "{part}: p:spTree must begin with p:nvGrpSpPr and p:grpSpPr"
        )));
    }
    let nv_group = kids[0];
    gate_mixed(nv_group, part)?;
    let mut group_cnv: Option<Node<'_, '_>> = None;
    let mut group_cnv_grp = 0usize;
    let mut group_nv_pr = 0usize;
    for candidate in element_children(nv_group) {
        if is_el(candidate, PM_NS, "cNvPr") {
            if group_cnv.replace(candidate).is_some() {
                return Err(slide_reason(format!(
                    "{part}: duplicate p:cNvPr in p:nvGrpSpPr"
                )));
            }
        } else if is_el(candidate, PM_NS, "cNvGrpSpPr") {
            group_cnv_grp += 1;
            if group_cnv_grp > 1 {
                return Err(slide_reason(format!("{part}: duplicate p:cNvGrpSpPr")));
            }
        } else if is_el(candidate, PM_NS, "nvPr") {
            group_nv_pr += 1;
            if group_nv_pr > 1 {
                return Err(slide_reason(format!("{part}: duplicate group p:nvPr")));
            }
            gate_mixed(candidate, part)?;
            if let Some(content) = element_children(candidate).first().copied() {
                return Err(slide_reason(format!(
                    "{part}: group p:nvPr child {} is outside the slice",
                    element_label(content)
                )));
            }
        } else {
            return Err(slide_reason(format!(
                "{part}: p:nvGrpSpPr child {} is outside the slice",
                element_label(candidate)
            )));
        }
    }
    let group_cnv =
        group_cnv.ok_or_else(|| slide_reason(format!("{part}: p:nvGrpSpPr has no p:cNvPr")))?;
    let (group_id, _, group_hidden) = parse_cnv_pr(group_cnv, part, false)?;
    let mut ids: BTreeSet<u32> = BTreeSet::new();
    ids.insert(group_id);

    let mut shapes = Vec::new();
    for candidate in kids.iter().skip(2) {
        if !is_el(*candidate, PM_NS, "sp") {
            return Err(slide_reason(format!(
                "{part}: p:spTree child {} is outside the slice; only text p:sp shapes are accepted",
                element_label(*candidate)
            )));
        }
        let mut shape = parse_shape(part, *candidate, &mut ids, slide_number)?;
        shape.hidden |= group_hidden;
        shapes.push(shape);
    }
    Ok(shapes)
}

fn parse_shape(
    part: &str,
    sp: Node<'_, '_>,
    ids: &mut BTreeSet<u32>,
    slide_number: Option<&str>,
) -> Result<ParsedShape, ReadOnlyReason> {
    gate_mixed(sp, part)?;
    let mut nv_sp: Option<Node<'_, '_>> = None;
    let mut tx_body: Option<Node<'_, '_>> = None;
    let mut sp_pr = 0usize;
    let mut style = 0usize;
    for candidate in element_children(sp) {
        if is_el(candidate, PM_NS, "nvSpPr") {
            if nv_sp.replace(candidate).is_some() {
                return Err(slide_reason(format!("{part}: duplicate p:nvSpPr")));
            }
        } else if is_el(candidate, PM_NS, "spPr") {
            sp_pr += 1;
            if sp_pr > 1 {
                return Err(slide_reason(format!("{part}: duplicate p:spPr")));
            }
        } else if is_el(candidate, PM_NS, "style") {
            style += 1;
            if style > 1 {
                return Err(slide_reason(format!("{part}: duplicate p:style")));
            }
        } else if is_el(candidate, PM_NS, "txBody") {
            if tx_body.replace(candidate).is_some() {
                return Err(slide_reason(format!("{part}: duplicate p:txBody")));
            }
        } else {
            return Err(slide_reason(format!(
                "{part}: p:sp child {} is outside the slice",
                element_label(candidate)
            )));
        }
    }
    let nv_sp = nv_sp.ok_or_else(|| slide_reason(format!("{part}: p:sp has no p:nvSpPr")))?;
    gate_mixed(nv_sp, part)?;
    let mut cnv: Option<Node<'_, '_>> = None;
    let mut cnv_sp = 0usize;
    let mut nv_pr: Option<Node<'_, '_>> = None;
    for candidate in element_children(nv_sp) {
        if is_el(candidate, PM_NS, "cNvPr") {
            if cnv.replace(candidate).is_some() {
                return Err(slide_reason(format!(
                    "{part}: duplicate p:cNvPr in p:nvSpPr"
                )));
            }
        } else if is_el(candidate, PM_NS, "cNvSpPr") {
            cnv_sp += 1;
            if cnv_sp > 1 {
                return Err(slide_reason(format!("{part}: duplicate p:cNvSpPr")));
            }
        } else if is_el(candidate, PM_NS, "nvPr") {
            if nv_pr.replace(candidate).is_some() {
                return Err(slide_reason(format!("{part}: duplicate p:nvPr")));
            }
        } else {
            return Err(slide_reason(format!(
                "{part}: p:nvSpPr child {} is outside the slice",
                element_label(candidate)
            )));
        }
    }
    let cnv = cnv.ok_or_else(|| slide_reason(format!("{part}: p:nvSpPr has no p:cNvPr")))?;
    let (id, name, hidden) = parse_cnv_pr(cnv, part, true)?;
    let placeholder = match nv_pr {
        Some(nv_pr) => parse_nv_pr(part, nv_pr)?,
        None => None,
    };
    if !ids.insert(id) {
        return Err(slide_reason(format!(
            "{part}: duplicate p:cNvPr id {id} in slide"
        )));
    }
    let paragraphs = match tx_body {
        Some(body) => parse_tx_body(part, body, slide_number)?,
        None => Vec::new(),
    };
    Ok(ParsedShape {
        id,
        name,
        hidden,
        placeholder,
        paragraphs,
    })
}

fn parse_tx_body(
    part: &str,
    tx_body: Node<'_, '_>,
    slide_number: Option<&str>,
) -> Result<Vec<ParsedParagraph>, ReadOnlyReason> {
    gate_mixed(tx_body, part)?;
    let mut body_pr = 0usize;
    let mut list_style = 0usize;
    let mut paragraphs = Vec::new();
    for candidate in element_children(tx_body) {
        if is_el(candidate, A_NS, "bodyPr") {
            body_pr += 1;
        } else if is_el(candidate, A_NS, "lstStyle") {
            list_style += 1;
        } else if is_el(candidate, A_NS, "p") {
            paragraphs.push(parse_paragraph(part, candidate, slide_number)?);
        } else {
            return Err(slide_reason(format!(
                "{part}: p:txBody child {} is outside the slice",
                element_label(candidate)
            )));
        }
    }
    if body_pr > 1 || list_style > 1 {
        return Err(slide_reason(format!(
            "{part}: duplicate a:bodyPr or a:lstStyle"
        )));
    }
    if paragraphs.is_empty() {
        return Err(slide_reason(format!("{part}: p:txBody has no a:p")));
    }
    Ok(paragraphs)
}

fn text_of_t(node: Node<'_, '_>) -> String {
    node.children()
        .filter_map(|candidate| candidate.text())
        .collect()
}

fn parse_run_text(part: &str, run: Node<'_, '_>) -> Result<String, ReadOnlyReason> {
    gate_mixed(run, part)?;
    let mut r_pr = 0usize;
    let mut text_node: Option<Node<'_, '_>> = None;
    for candidate in element_children(run) {
        if is_el(candidate, A_NS, "rPr") {
            r_pr += 1;
        } else if is_el(candidate, A_NS, "t") {
            if text_node.replace(candidate).is_some() {
                return Err(slide_reason(format!("{part}: a:r has more than one a:t")));
            }
        } else {
            return Err(slide_reason(format!(
                "{part}: a:r child {} is outside the slice",
                element_label(candidate)
            )));
        }
    }
    if r_pr > 1 {
        return Err(slide_reason(format!("{part}: a:r has duplicate a:rPr")));
    }
    let text = text_node.ok_or_else(|| slide_reason(format!("{part}: a:r has no a:t")))?;
    if !element_children(text).is_empty() {
        return Err(slide_reason(format!("{part}: a:t must contain text only")));
    }
    Ok(text_of_t(text))
}

fn parse_paragraph(
    part: &str,
    paragraph: Node<'_, '_>,
    slide_number: Option<&str>,
) -> Result<ParsedParagraph, ReadOnlyReason> {
    gate_mixed(paragraph, part)?;
    let mut p_pr = 0usize;
    let mut end_para = 0usize;
    let mut run_texts: Vec<String> = Vec::new();
    let mut other_content = false;
    let mut text = String::new();
    for candidate in element_children(paragraph) {
        if is_el(candidate, A_NS, "pPr") {
            p_pr += 1;
        } else if is_el(candidate, A_NS, "endParaRPr") {
            end_para += 1;
        } else if is_el(candidate, A_NS, "r") {
            let run_text = parse_run_text(part, candidate)?;
            text.push_str(&run_text);
            run_texts.push(run_text);
        } else if is_el(candidate, A_NS, "br") {
            other_content = true;
            text.push('\n');
        } else if is_el(candidate, A_NS, "fld") {
            other_content = true;
            gate_mixed(candidate, part)?;
            let mut values = candidate.children().filter(|node| is_el(*node, A_NS, "t"));
            let value = values.next();
            if values.next().is_some() || value.is_some_and(|t| t.first_element_child().is_some()) {
                return Err(slide_reason(format!("{part}: invalid a:fld text cache")));
            }
            if let (Some(number), Some("slidenum")) = (slide_number, candidate.attribute("type")) {
                text.push_str(number);
            } else if let Some(t) = value {
                text.push_str(&text_of_t(t));
            }
        } else {
            return Err(slide_reason(format!(
                "{part}: a:p child {} is outside the slice",
                element_label(candidate)
            )));
        }
    }
    if p_pr > 1 || end_para > 1 {
        return Err(slide_reason(format!(
            "{part}: a:p has duplicate a:pPr or a:endParaRPr"
        )));
    }
    let runs = if other_content {
        ParagraphTextRuns::Unsupported
    } else {
        ParagraphTextRuns::Plain(run_texts)
    };
    Ok(ParsedParagraph { text, runs })
}

/// Which text edit is requested for one paragraph.
enum ParagraphEdit<'a> {
    Single(&'a str),
    Runs(&'a [&'a str]),
}

/// Replace the text of one simple run (or insert the first run into an empty
/// paragraph for non-empty text; an empty string on an empty paragraph is a
/// no-op), keeping the run's formatting, the object identity and every other
/// byte of the slide part.
pub(crate) fn replace_paragraph_text(
    xml: &str,
    object: u32,
    paragraph_index: usize,
    text: &str,
) -> Result<String, TextEditFailure> {
    replace_paragraph(xml, object, paragraph_index, ParagraphEdit::Single(text))
}

/// Rewrite every plain text run of one paragraph. `run_texts` must contain
/// exactly one text per `a:r` in paragraph order; an empty paragraph accepts a
/// single text for its first run (or an empty list as a no-op).
pub(crate) fn replace_paragraph_runs(
    xml: &str,
    object: u32,
    paragraph_index: usize,
    run_texts: &[&str],
) -> Result<String, TextEditFailure> {
    replace_paragraph(xml, object, paragraph_index, ParagraphEdit::Runs(run_texts))
}

fn unsupported(object: u32, index: usize, detail: impl Into<String>) -> TextEditFailure {
    TextEditFailure::UnsupportedParagraph {
        object,
        index,
        detail: detail.into(),
    }
}

fn replace_paragraph(
    xml: &str,
    object: u32,
    paragraph_index: usize,
    edit: ParagraphEdit<'_>,
) -> Result<String, TextEditFailure> {
    let supplied = match &edit {
        ParagraphEdit::Single(text) => std::slice::from_ref(text),
        ParagraphEdit::Runs(texts) => *texts,
    };
    let mut remaining = crate::ooxml::MAX_XML_BYTES;
    for text in supplied {
        remaining = remaining.checked_sub(text.len()).ok_or_else(|| {
            TextEditFailure::InvalidText("paragraph text exceeds the XML byte limit".to_owned())
        })?;
        if !xml_valid_text(text) {
            return Err(TextEditFailure::InvalidText(
                "text contains a character XML 1.0 cannot represent".to_owned(),
            ));
        }
    }

    let doc =
        parse_xml("slide", xml).map_err(|reason| TextEditFailure::Malformed(reason.detail))?;
    let root = doc.root_element();
    let c_sld = child(root, PM_NS, "cSld")
        .ok_or_else(|| TextEditFailure::Malformed("p:sld has no p:cSld".to_owned()))?;
    let sp_tree = child(c_sld, PM_NS, "spTree")
        .ok_or_else(|| TextEditFailure::Malformed("p:cSld has no p:spTree".to_owned()))?;

    let mut target_sp: Option<Node<'_, '_>> = None;
    for candidate in element_children(sp_tree) {
        if !is_el(candidate, PM_NS, "sp") {
            continue;
        }
        let cnv = child(candidate, PM_NS, "nvSpPr").and_then(|nv| child(nv, PM_NS, "cNvPr"));
        let id = cnv
            .and_then(|node| node.attribute("id"))
            .and_then(|raw| raw.parse::<u32>().ok());
        if id == Some(object) {
            target_sp = Some(candidate);
            break;
        }
    }
    let sp = target_sp.ok_or(TextEditFailure::UnknownObject(object))?;
    let tx_body = child(sp, PM_NS, "txBody").ok_or(TextEditFailure::NoTextBody(object))?;
    let paragraphs = children_named(tx_body, A_NS, "p");
    let paragraph =
        paragraphs
            .get(paragraph_index)
            .copied()
            .ok_or(TextEditFailure::ParagraphOutOfRange {
                object,
                index: paragraph_index,
                paragraphs: paragraphs.len(),
            })?;

    let mut p_pr = 0usize;
    let mut end_para: Option<Node<'_, '_>> = None;
    let mut runs: Vec<Node<'_, '_>> = Vec::new();
    let mut other_content = false;
    for candidate in element_children(paragraph) {
        if is_el(candidate, A_NS, "pPr") {
            p_pr += 1;
        } else if is_el(candidate, A_NS, "endParaRPr") {
            if end_para.replace(candidate).is_some() {
                return Err(unsupported(
                    object,
                    paragraph_index,
                    "paragraph has duplicate a:endParaRPr",
                ));
            }
        } else if is_el(candidate, A_NS, "r") {
            runs.push(candidate);
        } else if is_el(candidate, A_NS, "br") || is_el(candidate, A_NS, "fld") {
            other_content = true;
        } else {
            return Err(unsupported(
                object,
                paragraph_index,
                format!("paragraph contains {}", element_label(candidate)),
            ));
        }
    }
    if p_pr > 1 {
        return Err(unsupported(
            object,
            paragraph_index,
            "paragraph has duplicate a:pPr",
        ));
    }

    let (rewritten, expected_text, expected_runs) = match edit {
        ParagraphEdit::Single(text) => {
            if other_content || runs.len() > 1 {
                return Err(unsupported(
                    object,
                    paragraph_index,
                    "paragraph is not a single simple text run",
                ));
            }
            if runs.is_empty() {
                if text.is_empty() {
                    return Ok(xml.to_owned());
                }
                let rewritten =
                    insert_first_run(xml, paragraph, end_para, text, object, paragraph_index)?;
                (rewritten, text.to_owned(), vec![text.to_owned()])
            } else {
                let (text_node, current) = run_text_node(runs[0], object, paragraph_index)?;
                if current.as_str() == text {
                    return Ok(xml.to_owned());
                }
                let rewritten = rewrite_text_element(xml, text_node, text_node.range(), text)
                    .ok_or_else(|| TextEditFailure::Malformed("could not splice a:t".to_owned()))?;
                (rewritten, text.to_owned(), vec![text.to_owned()])
            }
        }
        ParagraphEdit::Runs(texts) => {
            if other_content {
                return Err(unsupported(
                    object,
                    paragraph_index,
                    "paragraph contains a line break or field",
                ));
            }
            if runs.is_empty() {
                if texts.is_empty() {
                    return Ok(xml.to_owned());
                }
                if texts.len() != 1 {
                    return Err(TextEditFailure::RunCountMismatch {
                        object,
                        index: paragraph_index,
                        expected: 1,
                        actual: texts.len(),
                    });
                }
                let rewritten =
                    insert_first_run(xml, paragraph, end_para, texts[0], object, paragraph_index)?;
                (rewritten, texts[0].to_owned(), vec![texts[0].to_owned()])
            } else {
                if texts.len() != runs.len() {
                    return Err(TextEditFailure::RunCountMismatch {
                        object,
                        index: paragraph_index,
                        expected: runs.len(),
                        actual: texts.len(),
                    });
                }
                let mut targets = Vec::with_capacity(runs.len());
                let mut current = Vec::with_capacity(runs.len());
                for run in &runs {
                    let (text_node, run_text) = run_text_node(*run, object, paragraph_index)?;
                    targets.push(text_node);
                    current.push(run_text);
                }
                if current
                    .iter()
                    .zip(texts.iter())
                    .all(|(current, supplied)| current.as_str() == *supplied)
                {
                    return Ok(xml.to_owned());
                }
                // Splice from the last run to the first so earlier byte ranges
                // from the parsed document remain valid in the updated string.
                let mut out = xml.to_owned();
                for ((text_node, current), supplied) in
                    targets.iter().zip(current.iter()).zip(texts.iter()).rev()
                {
                    if current.as_str() == *supplied {
                        continue;
                    }
                    out = rewrite_text_element(&out, *text_node, text_node.range(), supplied)
                        .ok_or_else(|| {
                            TextEditFailure::Malformed("could not splice a:t".to_owned())
                        })?;
                }
                (
                    out,
                    texts.concat(),
                    texts.iter().map(|text| (*text).to_owned()).collect(),
                )
            }
        }
    };

    // Verify the byte splice through the same admission parser before the
    // document is allowed to commit it.
    let parsed = parse_slide("slide", &rewritten)
        .map_err(|reason| TextEditFailure::Malformed(reason.detail))?;
    let shape = parsed
        .shapes
        .iter()
        .find(|shape| shape.id == object)
        .ok_or_else(|| TextEditFailure::Malformed("edited shape disappeared".to_owned()))?;
    let stored = shape
        .paragraphs
        .get(paragraph_index)
        .ok_or_else(|| TextEditFailure::Malformed("edited paragraph disappeared".to_owned()))?;
    if stored.text != expected_text {
        return Err(TextEditFailure::Malformed(
            "edited text did not round-trip through the slide parser".to_owned(),
        ));
    }
    match &stored.runs {
        ParagraphTextRuns::Plain(stored_runs) if *stored_runs == expected_runs => Ok(rewritten),
        _ => Err(TextEditFailure::Malformed(
            "edited runs did not round-trip through the slide parser".to_owned(),
        )),
    }
}

fn run_text_node<'a, 'input>(
    run: Node<'a, 'input>,
    object: u32,
    paragraph_index: usize,
) -> Result<(Node<'a, 'input>, String), TextEditFailure> {
    let mut r_pr = 0usize;
    let mut text_node: Option<Node<'a, 'input>> = None;
    for candidate in element_children(run) {
        if is_el(candidate, A_NS, "rPr") {
            r_pr += 1;
        } else if is_el(candidate, A_NS, "t") {
            if text_node.replace(candidate).is_some() {
                return Err(unsupported(
                    object,
                    paragraph_index,
                    "a:r has more than one a:t",
                ));
            }
        } else {
            return Err(unsupported(
                object,
                paragraph_index,
                format!("a:r contains {}", element_label(candidate)),
            ));
        }
    }
    if r_pr > 1 {
        return Err(unsupported(
            object,
            paragraph_index,
            "a:r has duplicate a:rPr",
        ));
    }
    let text_node =
        text_node.ok_or_else(|| unsupported(object, paragraph_index, "a:r has no a:t"))?;
    if !element_children(text_node).is_empty() {
        return Err(unsupported(
            object,
            paragraph_index,
            "a:t contains child elements",
        ));
    }
    let text = text_of_t(text_node);
    Ok((text_node, text))
}

/// Insert the first run into an empty paragraph. The run uses the paragraph's
/// own namespace prefix and carries no explicit formatting, so it inherits
/// from the placeholder/layout and paragraph defaults.
fn insert_first_run(
    xml: &str,
    paragraph: Node<'_, '_>,
    end_para: Option<Node<'_, '_>>,
    text: &str,
    object: u32,
    paragraph_index: usize,
) -> Result<String, TextEditFailure> {
    let raw = xml
        .get(paragraph.range())
        .ok_or_else(|| TextEditFailure::Malformed("paragraph range vanished".to_owned()))?;
    let qname = qname_of(raw)
        .ok_or_else(|| TextEditFailure::Malformed("paragraph qname vanished".to_owned()))?;
    let prefix = qname
        .split_once(':')
        .map(|(prefix, _)| format!("{prefix}:"))
        .unwrap_or_default();
    let preserve = if text_needs_preserve(text) {
        " xml:space=\"preserve\""
    } else {
        ""
    };
    let markup = format!(
        "<{prefix}r><{prefix}t{preserve}>{}</{prefix}t></{prefix}r>",
        xml_escape_text(text)
    );
    let updated = match end_para {
        Some(end) => splice(xml, end.range().start, end.range().start, &markup),
        None => append_child_markup(xml, paragraph.range(), &markup),
    };
    updated.ok_or_else(|| {
        TextEditFailure::Malformed(format!(
            "could not insert a first run into paragraph {paragraph_index} of object {object}"
        ))
    })
}

fn rewrite_text_element(
    xml: &str,
    text_node: Node<'_, '_>,
    range: Range<usize>,
    text: &str,
) -> Option<String> {
    let raw = xml.get(range.clone())?;
    let open_end = find_unquoted_gt(raw)?;
    let qname = qname_of(raw)?;
    let self_closing = raw
        .get(..open_end)
        .is_some_and(|open| open.trim_end().ends_with('/'));
    let mut open = raw.get(..open_end)?.to_owned();
    if self_closing {
        let trimmed = open.trim_end();
        let stripped = trimmed.strip_suffix('/').unwrap_or(trimmed);
        open = stripped.trim_end().to_owned();
    }
    if text_needs_preserve(text) {
        match text_node.attribute_node((XML_NS, "space")) {
            Some(attribute) => {
                if attribute.value() != "preserve" {
                    let value = attribute.range_value();
                    let local_start = value.start.checked_sub(range.start)?;
                    let local_end = value.end.checked_sub(range.start)?;
                    if local_end > open.len() || local_start > local_end {
                        return None;
                    }
                    open.replace_range(local_start..local_end, "preserve");
                }
            }
            None => open.push_str(" xml:space=\"preserve\""),
        }
    }
    let escaped = xml_escape_text(text);
    let replacement = format!("{open}>{escaped}</{qname}>");
    splice(xml, range.start, range.end, &replacement)
}

fn parse_show(value: Option<&str>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some("0" | "false" | "off") => Ok(true),
        Some("1" | "true" | "on") => Ok(false),
        Some(other) => Err(format!("p:sld/@show value {other:?} is not a boolean")),
    }
}

/// Set or clear hidden (`p:sld/@show`) without touching any other attribute or
/// any other byte of the slide.
pub(crate) fn set_hidden(xml: &str, hidden: bool) -> Result<String, String> {
    let doc = parse_xml("slide", xml).map_err(|reason| reason.detail)?;
    let root = doc.root_element();
    if !is_el(root, PM_NS, "sld") {
        return Err("slide root is not p:sld".to_owned());
    }
    if parse_show(root.attribute("show"))? == hidden {
        return Ok(xml.to_owned());
    }
    let updated = match root.attribute_node("show") {
        Some(attribute) => {
            let desired = if hidden { "0" } else { "1" };
            let value = attribute.range_value();
            splice(xml, value.start, value.end, desired)
                .ok_or_else(|| "could not replace p:sld/@show".to_owned())?
        }
        None => crate::ooxml::insert_attr(xml, root.range(), "show=\"0\"")
            .ok_or_else(|| "could not insert p:sld/@show".to_owned())?,
    };
    let reparsed = parse_xml("slide", &updated).map_err(|reason| reason.detail)?;
    let now = parse_show(reparsed.root_element().attribute("show"))?;
    if now != hidden {
        return Err("hidden flag did not round-trip through XML".to_owned());
    }
    Ok(updated)
}

/// XML for a new slide: one empty text box with stable identity `(new slide,
/// object 2)`. The caller can immediately edit paragraph 0 of object 2.
pub(crate) fn new_slide_xml(slide_width: i64, slide_height: i64) -> String {
    let x = slide_width / 10;
    let width = slide_width - 2 * x;
    let y = slide_height * 3 / 10;
    let height = slide_height / 4;
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<p:sld xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\n\
  <p:cSld>\n\
    <p:spTree>\n\
      <p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>\n\
      <p:grpSpPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"0\" cy=\"0\"/><a:chOff x=\"0\" y=\"0\"/><a:chExt cx=\"0\" cy=\"0\"/></a:xfrm></p:grpSpPr>\n\
      <p:sp>\n\
        <p:nvSpPr><p:cNvPr id=\"2\" name=\"TextBox 1\"/><p:cNvSpPr txBox=\"1\"/><p:nvPr/></p:nvSpPr>\n\
        <p:spPr><a:xfrm><a:off x=\"{x}\" y=\"{y}\"/><a:ext cx=\"{width}\" cy=\"{height}\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom><a:noFill/></p:spPr>\n\
        <p:txBody><a:bodyPr wrap=\"square\" rtlCol=\"0\"><a:spAutoFit/></a:bodyPr><a:lstStyle/><a:p><a:r><a:rPr lang=\"en-US\" dirty=\"0\"/><a:t></a:t></a:r><a:endParaRPr lang=\"en-US\" dirty=\"0\"/></a:p></p:txBody>\n\
      </p:sp>\n\
    </p:spTree>\n\
  </p:cSld>\n\
  <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>\n\
</p:sld>\n"
    )
}

pub(crate) fn layout_path<'a, 'input>(
    mut node: Node<'a, 'input>,
    path: &[&str],
) -> Result<Option<Node<'a, 'input>>, ReadOnlyReason> {
    for &name in path {
        let mut matches = node.children().filter(|n| is_el(*n, PM_NS, name));
        let Some(first) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(slide_reason(format!("duplicate p:{name} in layout")));
        }
        node = first;
    }
    Ok(Some(node))
}

/// Text placeholders of a slide layout, in `p:spTree` order, when
/// every placeholder in the layout can be represented as a text `p:sp` on a
/// new slide. Returns `None` when the layout has a non-text placeholder
/// (picture, chart, table, ...), a malformed placeholder binding, a nested
/// placeholder, unknown extra `p:nvPr` content, or is not a layout; the
/// caller then falls back to a plain text box. Keep layout chrome until the
/// caller has checked the uniqueness of placeholder indices.
pub(crate) fn layout_placeholders_for_new_slide(xml: &str) -> Option<Vec<LayoutPlaceholderSeed>> {
    let doc = parse_xml("slideLayout", xml).ok()?;
    let root = doc.root_element();
    if !is_el(root, PM_NS, "sldLayout") {
        return None;
    }
    let sp_tree = layout_path(root, &["cSld", "spTree"]).ok()??;
    let mut seeds = Vec::new();
    for candidate in element_children(sp_tree) {
        if is_el(candidate, PM_NS, "nvGrpSpPr") || is_el(candidate, PM_NS, "grpSpPr") {
            continue;
        }
        if !is_el(candidate, PM_NS, "sp") {
            if candidate.descendants().any(|node| is_el(node, PM_NS, "ph")) {
                return None;
            }
            continue;
        }
        let Some(nv_pr) = layout_path(candidate, &["nvSpPr", "nvPr"]).ok()? else {
            continue;
        };
        let mut ph_node: Option<Node<'_, '_>> = None;
        let mut has_extra = false;
        for child_node in element_children(nv_pr) {
            if is_el(child_node, PM_NS, "ph") {
                if ph_node.replace(child_node).is_some() {
                    return None;
                }
            } else {
                has_extra = true;
            }
        }
        let Some(ph_node) = ph_node else {
            continue;
        };
        if has_extra {
            return None;
        }
        seeds.push(parse_placeholder("slideLayout", ph_node).ok()?);
    }
    Some(seeds)
}

/// All admitted text placeholders of a layout in `p:spTree` order, including
/// chrome roles. Non-text placeholders (picture, chart, table, media, ...)
/// and non-placeholder shapes are skipped so `reapply_layout` can preserve
/// structured text without ever materializing images. Malformed admitted text
/// placeholders (for example a present `idx="abc"`) are propagated instead of
/// silently omitted.
pub(crate) fn layout_text_placeholders(
    xml: &str,
) -> Result<Vec<LayoutPlaceholderSeed>, ReadOnlyReason> {
    let doc = parse_xml("slideLayout", xml)?;
    let root = doc.root_element();
    if !is_el(root, PM_NS, "sldLayout") {
        return Err(slide_reason("slideLayout: root element is not p:sldLayout"));
    }
    let sp_tree = layout_path(root, &["cSld", "spTree"])?
        .ok_or_else(|| slide_reason("slideLayout: missing p:cSld/p:spTree"))?;
    let mut seeds = Vec::new();
    for candidate in element_children(sp_tree) {
        if !is_el(candidate, PM_NS, "sp") {
            continue;
        }
        let Some(ph_node) = layout_path(candidate, &["nvSpPr", "nvPr", "ph"])? else {
            continue;
        };
        if ph_node
            .attribute("type")
            .is_some_and(|raw| PlaceholderKind::parse(raw).is_none())
        {
            continue;
        }
        seeds.push(parse_placeholder("slideLayout", ph_node)?);
    }
    Ok(seeds)
}

/// XML for a new slide whose content placeholders mirror the first slide's
/// layout (title/body/object/centered-title/subtitle). Each shape is empty,
/// carries the layout's validated `p:ph` binding and has object ids starting
/// at 2, so it is immediately editable. Geometry and styling are inherited
/// from the layout.
pub(crate) fn new_slide_from_layout_xml(seeds: &[LayoutPlaceholderSeed]) -> String {
    let mut shapes = String::new();
    for (offset, seed) in seeds.iter().enumerate() {
        // Each seed has a distinct XML node. The XML node budget keeps
        // object IDs within range even for layouts with thousands of shapes.
        let id = 2 + offset;
        let name = format!("{} {}", seed.label(), id - 1);
        shapes.push_str(&format!(
            "      <p:sp>\n\
        <p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr>{}</p:nvPr></p:nvSpPr>\n\
        <p:spPr/>\n\
        <p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang=\"en-US\" dirty=\"0\"/><a:t></a:t></a:r><a:endParaRPr lang=\"en-US\" dirty=\"0\"/></a:p></p:txBody>\n\
      </p:sp>\n",
            xml_escape_attr(&name),
            seed.markup()
        ));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<p:sld xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\n\
  <p:cSld>\n\
    <p:spTree>\n\
      <p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>\n\
      <p:grpSpPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"0\" cy=\"0\"/><a:chOff x=\"0\" y=\"0\"/><a:chExt cx=\"0\" cy=\"0\"/></a:xfrm></p:grpSpPr>\n\
{shapes}    </p:spTree>\n\
  </p:cSld>\n\
  <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>\n\
</p:sld>\n"
    )
}

/// Relationships part for a new slide. Its target is copied verbatim from an
/// existing slide's `slideLayout` relationship, so the relative path resolves
/// identically from `ppt/slides/`.
pub(crate) fn new_slide_rels_xml(layout_target: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\n\
  <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout\" Target=\"{}\"/>\n\
</Relationships>\n",
        xml_escape_attr(layout_target)
    )
}

/// The receiving parts may use other prefixes, or even bind these prefixes
/// to unrelated namespaces. Give each inserted fragment its own bindings.
/// Markup for `p:sldId` inside `p:sldIdLst`.
pub(crate) fn sld_id_markup(slide_id: u32, rel_id: &str) -> String {
    format!(
        r#"<p:sldId xmlns:p="{PM_NS}" xmlns:r="{R_NS}" id="{slide_id}" r:id="{}"/>"#,
        xml_escape_attr(rel_id)
    )
}

/// Markup for `p14:sldId` inside a section's `p14:sldIdLst`.
pub(crate) fn section_sld_id_markup(slide_id: u32) -> String {
    format!(r#"<p14:sldId xmlns:p14="{P14_NS}" id="{slide_id}"/>"#)
}

/// Markup for a presentation relationship to a slide.
pub(crate) fn slide_relationship_markup(rel_id: &str, target: &str) -> String {
    format!(
        r#"<Relationship xmlns="{PKG_REL_NS}" Id="{}" Type="{R_NS}/slide" Target="{}"/>"#,
        xml_escape_attr(rel_id),
        xml_escape_attr(target)
    )
}

/// Markup for a slide content-type override.
pub(crate) fn slide_content_type_markup(part: &str) -> String {
    format!(
        r#"<Override xmlns="{CT_NS}" PartName="/{}" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>"#,
        xml_escape_attr(part)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::morph::{MorphMode, MorphPlan};
    use crate::tests::editable;
    use crate::tests::fixture::Fixture;
    use crate::tests::unzip;
    use crate::{
        AudienceContent, DisplayEvent, DisplayId, FocusTarget, ObjectId, SlideId,
        SlideshowController, SlideshowDeck,
    };

    #[test]
    fn repeated_run_text_is_bounded_before_splicing() {
        let mut doc = editable(Fixture::placeholders().bytes());
        let before = doc.to_bytes().unwrap();
        let text = "x".repeat(crate::ooxml::MAX_XML_BYTES / 2 + 1);
        assert!(matches!(
            doc.set_paragraph_runs(SlideId(256), ObjectId(3), 1, &[&text, &text]),
            Err(crate::EditError::InvalidText(detail)) if detail.contains("XML byte limit")
        ));
        assert!(!doc.can_undo());
        assert_eq!(doc.to_bytes().unwrap(), before);
    }

    #[test]
    fn hidden_text_stays_editable_by_identity_and_out_of_audience_frames() {
        let part = "ppt/slides/slide1.xml";
        let mut fixture = Fixture::standard();
        fixture.replace(part, r#"name="Body 1""#, r#"name="Body 1" hidden="1""#);
        let mut document = editable(fixture.bytes());
        document
            .set_paragraph_text(SlideId(256), ObjectId(3), 0, "Private draft")
            .expect("edit hidden text by identity");
        document
            .set_slide_transition(SlideId(257), MorphMode::Words.transition())
            .expect("add transition to next slide");
        let saved = document.to_bytes().expect("save");
        let entries = unzip(&saved);
        let expected = fixture
            .text(part)
            .replace("Revenue grew 12% year over year.", "Private draft");
        assert_eq!(entries[part], expected.as_bytes());
        let plan = MorphPlan::from_pptx(&saved, SlideId(257)).expect("preview");
        assert!(plan
            .matches()
            .iter()
            .filter_map(|m| m.source.as_ref())
            .all(|object| object.id != ObjectId(3)));
        assert!(plan
            .matches()
            .iter()
            .filter_map(|m| m.source.as_ref())
            .any(|object| object.id == ObjectId(4)));

        let mut reopened = editable(saved);
        let snapshot = reopened.snapshot();
        let body = &snapshot.slides[0].shapes[1];
        assert!(body.hidden);
        assert_eq!(body.id, ObjectId(3));
        assert_eq!(body.paragraphs[0].run_texts, ["Private draft"]);
        assert!(body.paragraphs[0].editable);
        assert!(
            !reopened
                .resolve_slide_element(SlideId(256), body.id)
                .expect("visibility")
                .visible
        );
        let public = ["Quarterly Plan", "Mixed formatting", "Editable tail"];
        assert_eq!(
            SlideshowDeck::from_snapshot(&snapshot).slides()[0].lines,
            public
        );
        let mut show = SlideshowController::from_snapshot(&snapshot, FocusTarget::new("test"));
        show.handle_display_event(DisplayEvent::DisplayAttached {
            display: DisplayId(1),
            primary: true,
        });
        let output = show.enter_fullscreen().expect("start slideshow");
        assert_eq!(output.audience_frames.len(), 1);
        assert!(matches!(
            output.audience_frames[0].content(),
            AudienceContent::Slide(slide) if slide.lines == public
        ));

        reopened
            .set_paragraph_runs(SlideId(256), body.id, 0, &["Still private"])
            .expect("continue editing");
        let again = editable(reopened.to_bytes().expect("resave")).snapshot();
        assert_eq!(
            again.slides[0].shapes[1].paragraphs[0].text,
            "Still private"
        );
        assert_eq!(
            SlideshowDeck::from_snapshot(&again).slides()[0].lines,
            public
        );
    }

    #[test]
    fn visibility_checks_boolean_spelling_and_root_group_inheritance() {
        let part = "ppt/slides/slide1.xml";
        let mut fixture = Fixture::placeholders();
        let xml = fixture.text(part);
        let with_flag = |id, flag: &str| {
            xml.replace(
                &format!(r#"<p:cNvPr id="{id}""#),
                &format!(r#"<p:cNvPr id="{id}" hidden="{flag}""#),
            )
        };
        for flag in ["1", "true", "on", "0", "false", "off"] {
            let slide = parse_slide(part, &with_flag(2, flag)).expect("shape visibility");
            assert_eq!(slide.shapes[0].hidden, matches!(flag, "1" | "true" | "on"));
            assert_eq!(slide.shapes[0].paragraphs[0].text, "Quarterly Plan");
            assert!(!slide.shapes[1].hidden);
        }
        fixture.set(
            part,
            with_flag(1, "true").replace(r#"id="2""#, r#"id="2" hidden="false""#),
        );
        let mut doc = editable(fixture.bytes());
        let snapshot = doc.snapshot();
        assert!(snapshot.slides[0].shapes.iter().all(|shape| shape.hidden));
        assert_eq!(
            snapshot.slides[0].shapes[0].placeholder,
            Some(PlaceholderRef::by_kind(PlaceholderKind::Title))
        );
        assert!(SlideshowDeck::from_snapshot(&snapshot).slides()[0]
            .lines
            .is_empty());
        doc.set_paragraph_runs(SlideId(256), ObjectId(3), 1, &["Hidden ", "notes"])
            .expect("mixed runs");
        let reopened = editable(doc.to_bytes().expect("save")).snapshot();
        assert_eq!(
            reopened.slides[0].shapes[1].paragraphs[1].run_texts,
            ["Hidden ", "notes"]
        );
        assert!(SlideshowDeck::from_snapshot(&reopened).slides()[0]
            .lines
            .is_empty());
        for id in [1, 2] {
            fixture.set(part, with_flag(id, "maybe"));
            let bytes = fixture.bytes();
            let rejected = crate::open(bytes.clone())
                .into_read_only()
                .expect("invalid hidden flag");
            assert!(rejected.has_code(ReadOnlyCode::UnsupportedSlide));
            assert_eq!(rejected.into_original_bytes(), bytes);
        }
    }

    #[test]
    fn slide_number_uses_display_position_and_keeps_the_field_read_only() {
        let part = "ppt/slides/slide3.xml";
        let xml = Fixture::placeholders().text(part);
        for (number, expected) in [(None, "3"), (Some(4), "4"), (Some(1), "1")] {
            let slide = parse_slide_with_number(part, &xml, number).expect("placeholder slide");
            let field = &slide.shapes[1].paragraphs[2];
            assert_eq!(field.text, expected);
            assert!(!field.editable());
            assert!(!field.run_editable());
            assert!(field.run_texts().is_empty());
        }
    }

    #[test]
    fn field_cache_excludes_extension_text_and_survives_reopen() {
        let part = "ppt/slides/slide3.xml";
        let mut fixture = Fixture::placeholders();
        fixture.replace(part, r#"type="slidenum""#, r#"type="datetime1""#);
        fixture.replace(
            part,
            r#"<a:rPr lang="en-US" sz="1800" dirty="0"/><a:t>3</a:t>"#,
            r#"<a:rPr><a:extLst><a:ext uri="urn:metadata"><a:t>metadata</a:t></a:ext></a:extLst></a:rPr><a:t>May</a:t>"#,
        );
        let saved = editable(fixture.bytes()).to_bytes().expect("save");
        assert_eq!(unzip(&saved)[part], fixture.entries[part]);
        let snapshot = editable(saved).snapshot();
        assert_eq!(snapshot.slides[2].shapes[1].paragraphs[2].text, "May");
    }

    #[test]
    fn slide_number_does_not_mask_malformed_field_caches() {
        let part = "ppt/slides/slide3.xml";
        for cache in ["<a:t>3</a:t><a:t>4</a:t>", "<a:t><a:t>3</a:t></a:t>", "3"] {
            let mut fixture = Fixture::placeholders();
            fixture.replace(part, "<a:t>3</a:t>", cache);
            let bytes = fixture.bytes();
            let refused = crate::open(bytes.clone())
                .into_read_only()
                .expect("invalid field");
            assert!(refused.has_code(ReadOnlyCode::UnsupportedSlide));
            assert_eq!(refused.original_bytes(), bytes);
        }
    }

    #[test]
    fn slide_numbers_preserve_adjacent_text_breaks_and_other_fields() {
        let xml = format!(
            r#"<a:p xmlns:a="{A_NS}"><a:r><a:t>3 / </a:t></a:r>
            <a:fld type="slidenum"><a:t>3</a:t></a:fld><a:br/>
            <a:fld type="datetime1"><a:t>May</a:t></a:fld>
            <a:fld type="slidenum"/></a:p>"#
        );
        let doc = parse_xml("slide", &xml).expect("paragraph XML");
        let paragraph = parse_paragraph("slide", doc.root_element(), Some("12")).expect("fields");
        assert_eq!(paragraph.text, "3 / 12\nMay12");
    }

    #[test]
    fn placeholder_seed_labels_and_markup_cover_every_role() {
        let cases = [
            (Some(PlaceholderKind::Title), "Title"),
            (Some(PlaceholderKind::Body), "Content Placeholder"),
            (Some(PlaceholderKind::CenteredTitle), "Title"),
            (Some(PlaceholderKind::Subtitle), "Subtitle"),
            (Some(PlaceholderKind::Date), "Date Placeholder"),
            (Some(PlaceholderKind::Footer), "Footer Placeholder"),
            (
                Some(PlaceholderKind::SlideNumber),
                "Slide Number Placeholder",
            ),
            (Some(PlaceholderKind::Header), "Header Placeholder"),
            (Some(PlaceholderKind::Object), "Content Placeholder"),
            (None, "Content Placeholder"),
        ];
        for (kind, label) in cases {
            let seed = LayoutPlaceholderSeed {
                kind,
                idx: Some(3),
                orient: Some("horz".to_owned()),
                sz: Some("full".to_owned()),
                has_custom_prompt: Some("1".to_owned()),
            };
            assert_eq!(seed.label(), label);
            let markup = seed.markup();
            assert!(markup.starts_with("<p:ph"));
            assert!(markup.ends_with("/>"));
            assert!(markup.contains("idx=\"3\""));
            assert!(markup.contains("orient=\"horz\""));
            assert!(markup.contains("sz=\"full\""));
            assert!(markup.contains("hasCustomPrompt=\"1\""));
            if let Some(kind) = kind {
                assert!(markup.contains(&format!("type=\"{}\"", kind.as_str())));
            } else {
                assert!(!markup.contains(" type="));
            }
            if kind.is_none() {
                let without_custom = LayoutPlaceholderSeed {
                    kind,
                    idx: None,
                    orient: None,
                    sz: None,
                    has_custom_prompt: None,
                };
                assert_eq!(without_custom.markup(), "<p:ph/>");
            }
            let xml = new_slide_from_layout_xml(std::slice::from_ref(&seed));
            assert!(xml.contains(&format!("name=\"{label} 1\"")));
            assert!(xml.contains(&markup));
        }
    }
}
