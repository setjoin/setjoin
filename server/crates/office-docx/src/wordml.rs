//! Strict WordprocessingML body slice parser.
//!
//! The parser accepts only the shape the slice can write back without loss:
//! `w:document/w:body` containing supported paragraphs, optional final
//! `w:sectPr`, and paragraphs containing supported runs. Everything else
//! becomes a read-only reason; malformed XML or a non-WordprocessingML root is
//! an open error.

use roxmltree::Node;
use std::sync::Arc;

use crate::error::{push_reason, OpenError, ReadOnlyReason};
use crate::model::{
    invalid_document, opening_tag, EditableDocument, Paragraph, Run, RunFonts, RunItem, RunStyle,
};
use crate::package::parse_xml;
use crate::package::{DOCUMENT_PART, WML_NS};
use crate::style_cascade::Visibility;

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

const ALLOWED_PPR_CHILDREN: &[&str] = &[
    "pStyle",
    "keepNext",
    "keepLines",
    "pageBreakBefore",
    "widowControl",
    "suppressLineNumbers",
    "pBdr",
    "shd",
    "tabs",
    "suppressAutoHyphens",
    "kinsoku",
    "wordWrap",
    "overflowPunct",
    "topLinePunct",
    "autoSpaceDE",
    "autoSpaceDN",
    "bidi",
    "adjustRightInd",
    "snapToGrid",
    "spacing",
    "ind",
    "contextualSpacing",
    "mirrorIndents",
    "suppressOverlap",
    "jc",
    "textDirection",
    "textAlignment",
    "textboxTightWrap",
    "outlineLvl",
    "divId",
    "cnfStyle",
    "rPr",
];

/// Parsed body plus any reasons it must stay read-only. `editable` is present
/// only when `reasons` is empty.
pub(crate) struct ParsedDocument {
    pub(crate) reasons: Vec<ReadOnlyReason>,
    pub(crate) editable: Option<EditableDocument>,
}

/// Parse `word/document.xml` (already decoded as UTF-8, without a BOM).
pub(crate) fn parse_document_xml(
    xml: &str,
    visibility: Result<Visibility, &'static str>,
) -> Result<ParsedDocument, OpenError> {
    let document = parse_xml(DOCUMENT_PART, xml)?;
    let root = document.root_element();
    if root.tag_name().namespace() != Some(WML_NS) || root.tag_name().name() != "document" {
        return Err(OpenError::NotWordDocument(format!(
            "root element is {}",
            raw_qname(xml, root)
        )));
    }
    let (_, root_qname) = opening_tag(&xml[root.range()]).ok_or_else(|| OpenError::InvalidXml {
        part: DOCUMENT_PART.to_string(),
        detail: "could not locate the w:document opening tag".to_string(),
    })?;
    let root_prefix = root_qname
        .split_once(':')
        .map(|(prefix, _)| prefix.to_string())
        .unwrap_or_default();
    // Word writes WordprocessingML with an explicit prefix (`w:`). When the
    // root uses the default namespace, reuse any in-scope non-empty prefix
    // bound to the namespace so generated `w:val`-style attributes stay
    // qualified. Without one, attribute-bearing formatting cannot be read or
    // written faithfully, so the document stays read-only.
    let w_prefix = if root_prefix.is_empty() {
        root.namespaces()
            .find(|namespace| namespace.name().is_some() && namespace.uri() == WML_NS)
            .and_then(|namespace| namespace.name())
            .unwrap_or_default()
            .to_string()
    } else {
        root_prefix
    };

    let mut reasons: Vec<ReadOnlyReason> = Vec::new();
    if w_prefix.is_empty() {
        push_reason(
            &mut reasons,
            ReadOnlyReason::UnsupportedStructure(
                "w:document: no XML prefix is bound to the WordprocessingML namespace".to_string(),
            ),
        );
    }
    let mut body_node: Option<Node<'_, '_>> = None;
    for child in root.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").chars().all(is_xml_ws) {
                push_reason(
                    &mut reasons,
                    ReadOnlyReason::UnsupportedStructure(
                        "w:document: non-whitespace text outside w:body".to_string(),
                    ),
                );
            }
        } else if child.is_element() {
            if is_wml(child, "body") {
                if body_node.is_some() {
                    push_reason(
                        &mut reasons,
                        ReadOnlyReason::UnsupportedStructure(
                            "w:document: multiple w:body elements".to_string(),
                        ),
                    );
                } else {
                    body_node = Some(child);
                }
            } else {
                push_reason(
                    &mut reasons,
                    ReadOnlyReason::UnsupportedElement(format!(
                        "w:document/{}",
                        raw_qname(xml, child)
                    )),
                );
            }
        }
    }
    let Some(body) = body_node else {
        if reasons.is_empty() {
            return Err(invalid_document("missing w:body"));
        }
        // A valid WordprocessingML root whose only body wrapper is outside the
        // slice (for example mc:AlternateContent) stays read-only instead of
        // being misreported as a structurally invalid document.
        return Ok(ParsedDocument {
            reasons,
            editable: None,
        });
    };
    let editable = parse_body(xml, body, &w_prefix, &mut reasons, visibility)?;
    if reasons.is_empty() {
        Ok(ParsedDocument {
            reasons,
            editable: Some(editable),
        })
    } else {
        Ok(ParsedDocument {
            reasons,
            editable: None,
        })
    }
}

fn parse_body(
    xml: &str,
    body: Node<'_, '_>,
    w_prefix: &str,
    reasons: &mut Vec<ReadOnlyReason>,
    visibility: Result<Visibility, &'static str>,
) -> Result<EditableDocument, OpenError> {
    check_prefix_binding(body, w_prefix, "w:body", reasons);
    let body_raw = &xml[body.range()];
    let (body_open, body_qname) = opening_tag(body_raw).ok_or_else(|| OpenError::InvalidXml {
        part: DOCUMENT_PART.to_string(),
        detail: "could not locate the w:body opening tag".to_string(),
    })?;
    if body_raw.trim_end().ends_with("/>") {
        // Normalize a self-closing `w:body` into an explicit opening tag and
        // synthesize its closing tag, so a later paragraph insertion renders a
        // valid body. A no-edit save still returns the original input bytes.
        let head = format!("{}{body_open}", &xml[..body.range().start]);
        let tail = format!("</{body_qname}>{}", &xml[body.range().end..]);
        return Ok(EditableDocument {
            visibility: visibility.ok().map(Arc::new),
            w_prefix: w_prefix.to_string(),
            head,
            prefixes: Vec::new(),
            paragraphs: Vec::new(),
            tail,
            changed: false,
        });
    }
    let content_start = body.range().start + body_open.len();
    let close_relative = body_raw
        .rfind("</")
        .ok_or_else(|| invalid_document("w:body is missing its closing tag"))?;
    let content_end = body.range().start + close_relative;
    if content_start > content_end || content_end > xml.len() {
        return Err(invalid_document("w:body content bounds are invalid"));
    }

    let element_total = body.children().filter(Node::is_element).count();
    let mut element_index = 0usize;
    let mut paragraph_index = 0usize;
    let mut paragraphs: Vec<Paragraph> = Vec::new();
    let mut prefixes: Vec<String> = Vec::new();
    let mut last_paragraph_end: Option<usize> = None;
    let mut seen_section = false;

    for child in body.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").chars().all(is_xml_ws) {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(
                        "w:body: non-whitespace text outside a paragraph".to_string(),
                    ),
                );
            }
            continue;
        }
        if !child.is_element() {
            // Comments and processing instructions between body elements are
            // preserved verbatim by the raw prefix/tail slices.
            continue;
        }
        let is_last = element_index + 1 == element_total;
        element_index += 1;
        if is_wml(child, "p") {
            if seen_section {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(
                        "w:body: paragraph follows w:sectPr".to_string(),
                    ),
                );
            }
            let prefix_start = last_paragraph_end.unwrap_or(content_start);
            if prefix_start <= child.range().start {
                prefixes.push(xml[prefix_start..child.range().start].to_string());
            } else {
                prefixes.push(String::new());
            }
            paragraphs.push(parse_paragraph(
                xml,
                child,
                w_prefix,
                paragraph_index,
                reasons,
                visibility.as_ref().map_err(|&reason| reason),
            )?);
            last_paragraph_end = Some(child.range().end);
            paragraph_index += 1;
        } else if is_wml(child, "sectPr") {
            if !is_last {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(
                        "w:body: w:sectPr must be the final body element".to_string(),
                    ),
                );
            }
            if seen_section {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(
                        "w:body: multiple w:sectPr elements".to_string(),
                    ),
                );
            }
            seen_section = true;
            inspect_section(xml, child, reasons);
        } else {
            push_child_reason(reasons, "w:body", xml, child);
        }
    }

    let tail_start = last_paragraph_end.unwrap_or(content_start);
    let tail = xml[tail_start..].to_string();
    let head = xml[..content_start].to_string();
    if prefixes.len() != paragraphs.len() {
        return Err(invalid_document("paragraph prefix bookkeeping mismatch"));
    }
    Ok(EditableDocument {
        visibility: visibility.ok().map(Arc::new),
        w_prefix: w_prefix.to_string(),
        head,
        prefixes,
        paragraphs,
        tail,
        changed: false,
    })
}

fn parse_paragraph(
    xml: &str,
    paragraph: Node<'_, '_>,
    w_prefix: &str,
    paragraph_index: usize,
    reasons: &mut Vec<ReadOnlyReason>,
    visibility: Result<&Visibility, &'static str>,
) -> Result<Paragraph, OpenError> {
    let raw = xml[paragraph.range()].to_string();
    let (open_tag, qname) = opening_tag(&raw).ok_or_else(|| OpenError::InvalidXml {
        part: DOCUMENT_PART.to_string(),
        detail: format!("could not locate paragraph {paragraph_index} opening tag"),
    })?;
    let location = format!("w:p[{paragraph_index}]");
    check_prefix_binding(paragraph, w_prefix, &location, reasons);
    let mut ppr_raw = None;
    let mut style_id = None;
    let mut runs = Vec::new();
    let mut run_index = 0usize;
    let mut element_seen = false;

    for child in paragraph.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").chars().all(is_xml_ws) {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{location}: non-whitespace text is not inside w:r/w:t"
                    )),
                );
            }
            continue;
        }
        if !child.is_element() {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{location}: comments and processing instructions inside a paragraph are not supported"
                )),
            );
            continue;
        }
        if is_wml(child, "pPr") {
            if element_seen {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{location}: w:pPr must be the first element"
                    )),
                );
            }
            if ppr_raw.is_some() {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{location}: multiple w:pPr elements"
                    )),
                );
            }
            inspect_ppr(xml, child, &location, reasons);
            if ppr_raw.is_none() {
                match paragraph_style_id(child) {
                    Ok(id) => style_id = id.map(str::to_owned),
                    Err(reason) => push_reason(
                        reasons,
                        ReadOnlyReason::UnsupportedProperty(format!("{location}: {reason}")),
                    ),
                }
                ppr_raw = Some(xml[child.range()].to_string());
            }
        } else if is_wml(child, "r") {
            runs.push(parse_run(
                xml,
                child,
                w_prefix,
                format!("{location}/w:r[{run_index}]"),
                reasons,
                visibility,
                style_id.as_deref(),
            )?);
            run_index += 1;
        } else {
            push_child_reason(reasons, &location, xml, child);
        }
        element_seen = true;
    }

    Ok(Paragraph {
        open_tag,
        qname,
        ppr_raw,
        style_id,
        runs,
        raw,
        dirty: false,
    })
}

pub(crate) fn paragraph_style_id<'a>(ppr: Node<'a, '_>) -> Result<Option<&'a str>, &'static str> {
    if ppr.children().any(|child| {
        !is_wml(child, "pPrChange") && child.descendants().skip(1).any(|n| is_wml(n, "pStyle"))
    }) {
        return Err("unsupported nested visibility");
    }
    let mut styles = ppr.children().filter(|n| is_wml(*n, "pStyle"));
    let Some(style) = styles.next() else {
        return Ok(None);
    };
    if styles.next().is_some() || style.has_children() {
        return Err("invalid paragraph style");
    }
    Ok(Some(
        wml_val(style)
            .filter(|id| !id.trim().is_empty())
            .ok_or("missing paragraph style")?,
    ))
}

fn parse_run(
    xml: &str,
    run: Node<'_, '_>,
    w_prefix: &str,
    location: String,
    reasons: &mut Vec<ReadOnlyReason>,
    visibility: Result<&Visibility, &'static str>,
    paragraph_style: Option<&str>,
) -> Result<Run, OpenError> {
    let raw = xml[run.range()].to_string();
    let (open_tag, qname) = opening_tag(&raw).ok_or_else(|| OpenError::InvalidXml {
        part: DOCUMENT_PART.to_string(),
        detail: format!("could not locate {location} opening tag"),
    })?;
    check_prefix_binding(run, w_prefix, &location, reasons);
    let mut rpr_raw = None;
    let mut style = RunStyle::default();
    let mut direct = None;
    let mut items: Vec<RunItem> = Vec::new();
    let mut element_seen = false;

    for child in run.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").chars().all(is_xml_ws) {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{location}: non-whitespace text directly inside w:r"
                    )),
                );
            }
            continue;
        }
        if !child.is_element() {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{location}: comments and processing instructions inside a run are not supported"
                )),
            );
            continue;
        }
        if is_wml(child, "rPr") {
            if element_seen {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{location}: w:rPr must be the first element"
                    )),
                );
            }
            if rpr_raw.is_some() {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{location}: multiple w:rPr elements"
                    )),
                );
            }
            inspect_rpr(xml, child, &location, reasons);
            if rpr_raw.is_none() {
                match parse_run_properties(child) {
                    Ok(properties) => (style, direct) = properties,
                    Err(reason) => push_reason(
                        reasons,
                        ReadOnlyReason::UnsupportedProperty(format!("{location}: {reason}")),
                    ),
                }
                rpr_raw = Some(xml[child.range()].to_string());
            }
        } else if is_wml(child, "t") {
            parse_text_node(xml, child, &location, &mut items, reasons);
        } else if is_wml(child, "tab") || is_wml(child, "br") || is_wml(child, "cr") {
            parse_whitespace_node(xml, child, &location, &mut items, reasons);
        } else {
            push_child_reason(reasons, &location, xml, child);
        }
        element_seen = true;
    }

    let hidden = visibility
        .and_then(|sheet| sheet.hidden(paragraph_style, style.run_style.as_deref(), direct, false))
        .unwrap_or_else(|reason| {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedProperty(format!("{location}: {reason}")),
            );
            true
        });
    Ok(Run {
        open_tag,
        qname,
        rpr_raw,
        hidden,
        items,
        style,
        raw,
        dirty: false,
    })
}

fn parse_text_node(
    xml: &str,
    node: Node<'_, '_>,
    location: &str,
    items: &mut Vec<RunItem>,
    reasons: &mut Vec<ReadOnlyReason>,
) {
    let text_location = format!("{location}/w:t");
    let mut text = String::new();
    for child in node.children() {
        if child.is_text() {
            text.push_str(child.text().unwrap_or(""));
        } else if child.is_element() {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedElement(format!(
                    "{text_location}: nested element {}",
                    raw_qname(xml, child)
                )),
            );
        } else {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{text_location}: comment or processing instruction inside text"
                )),
            );
        }
    }
    for attribute in node.attributes() {
        if attribute.namespace() == Some(XML_NS) && attribute.name() == "space" {
            let value = attribute.value();
            if value != "preserve" && value != "default" {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedProperty(format!(
                        "{text_location}: xml:space={value:?} is not supported"
                    )),
                );
            }
        } else {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedProperty(format!(
                    "{text_location}: unexpected attribute {}",
                    attribute.name()
                )),
            );
        }
    }

    let leading_or_trailing_space =
        text.chars().next().is_some_and(is_xml_ws) || text.chars().last().is_some_and(is_xml_ws);
    let effective_space = effective_xml_space(node);
    if leading_or_trailing_space && effective_space != Some("preserve") {
        push_reason(
            reasons,
            ReadOnlyReason::AmbiguousWhitespace(format!(
                "{text_location}: leading/trailing whitespace without xml:space=\"preserve\""
            )),
        );
    }
    if text
        .chars()
        .any(|character| matches!(character, '\t' | '\n' | '\r'))
    {
        push_reason(
            reasons,
            ReadOnlyReason::AmbiguousWhitespace(format!(
                "{text_location}: literal tab/newline inside w:t; use w:tab/w:br whitespace nodes"
            )),
        );
    }
    if !text.is_empty() {
        items.push(RunItem::Text(text));
    }
}

fn effective_xml_space<'a, 'input>(node: Node<'a, 'input>) -> Option<&'a str> {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if candidate.is_element() {
            if let Some(value) = candidate.attribute((XML_NS, "space")) {
                return Some(value);
            }
        }
        current = candidate.parent();
    }
    None
}

fn parse_whitespace_node(
    xml: &str,
    node: Node<'_, '_>,
    location: &str,
    items: &mut Vec<RunItem>,
    reasons: &mut Vec<ReadOnlyReason>,
) {
    if node.attributes().next().is_some() {
        push_reason(
            reasons,
            ReadOnlyReason::UnsupportedProperty(format!(
                "{location}/{}: attributes on whitespace nodes are not supported",
                raw_qname(xml, node)
            )),
        );
        return;
    }
    if node.has_children() {
        push_reason(
            reasons,
            ReadOnlyReason::UnsupportedStructure(format!(
                "{location}/{}: whitespace nodes must be empty",
                raw_qname(xml, node)
            )),
        );
        return;
    }
    items.push(if is_wml(node, "tab") {
        RunItem::Tab
    } else {
        RunItem::Break
    });
}

/// Flow and TOC support explicit text wrapping. Only TOC can also
/// paginate manual breaks. The B01 editor accepts no attributes at all.
pub(crate) fn validate_break(node: Node<'_, '_>, manual: bool) -> Result<(), &'static str> {
    if node.has_children()
        || node.attributes().any(|attr| {
            !is_wml(node, "br")
                || attr.namespace() != Some(WML_NS)
                || attr.name() != "type"
                || !(attr.value() == "textWrapping"
                    || (manual && matches!(attr.value(), "page" | "column")))
        })
    {
        return Err("invalid whitespace node");
    }
    Ok(())
}

/// Direct formatting sets visibility absolutely. Absence inherits. Only
/// current rPr children apply, never an rPrChange snapshot.
pub(crate) fn parse_run_properties(
    rpr: Node<'_, '_>,
) -> Result<(RunStyle, Option<bool>), &'static str> {
    let mut style = RunStyle::default();
    let mut hidden = None;
    for child in rpr.children().filter(Node::is_element) {
        if !is_wml(child, "rPrChange")
            && child
                .descendants()
                .skip(1)
                .any(|n| is_wml(n, "vanish") || is_wml(n, "rStyle"))
        {
            return Err("unsupported nested visibility");
        }
        if child.tag_name().namespace() != Some(WML_NS) {
            continue;
        }
        match child.tag_name().name() {
            "rStyle" => {
                if style.run_style.is_some() || child.has_children() {
                    return Err("invalid character style");
                }
                style.run_style = Some(
                    wml_val(child)
                        .filter(|id| !id.trim().is_empty())
                        .ok_or("missing character style")?
                        .to_owned(),
                );
            }
            "b" => style.bold = on_off_property(child),
            "i" => style.italic = on_off_property(child),
            "strike" => style.strike = on_off_property(child),
            "vanish" => {
                if child.has_children()
                    || child
                        .attributes()
                        .any(|a| a.namespace() != Some(WML_NS) || a.name() != "val")
                {
                    return Err("invalid vanish");
                }
                let on = match wml_val(child) {
                    None | Some("1") => true,
                    Some(value) if crate::package::is_false_value(value) => false,
                    Some(value)
                        if value.eq_ignore_ascii_case("true")
                            || value.eq_ignore_ascii_case("on") =>
                    {
                        true
                    }
                    _ => return Err("invalid vanish value"),
                };
                hidden = Some(hidden.unwrap_or(false) || on);
            }
            "u" => {
                style.underline = !matches!(
                    wml_val(child),
                    Some(value) if value.eq_ignore_ascii_case("none")
                );
            }
            "color" => style.color = wml_val(child).map(str::to_string),
            "sz" => {
                style.size_half_points = wml_val(child).and_then(|value| value.parse::<u32>().ok());
            }
            "rFonts" => {
                style.fonts = RunFonts {
                    ascii: wml_attr(child, "ascii").map(str::to_string),
                    h_ansi: wml_attr(child, "hAnsi").map(str::to_string),
                    east_asia: wml_attr(child, "eastAsia").map(str::to_string),
                    complex_script: wml_attr(child, "cs").map(str::to_string),
                };
            }
            _ => {}
        }
    }
    Ok((style, hidden))
}

fn wml_val<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    node.attribute((WML_NS, "val"))
}

fn wml_attr<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attribute((WML_NS, name))
}

fn on_off_property(node: Node<'_, '_>) -> bool {
    wml_val(node).is_none_or(|value| !crate::package::is_false_value(value))
}

fn inspect_rpr(xml: &str, rpr: Node<'_, '_>, location: &str, reasons: &mut Vec<ReadOnlyReason>) {
    for child in rpr.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").chars().all(is_xml_ws) {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{location}/w:rPr: non-whitespace text"
                    )),
                );
            }
        } else if child.is_element() {
            if let Some(change) = child.descendants().find(|node| {
                let tag = node.tag_name();
                tag.namespace() == Some(WML_NS) && is_tracked_change_name(tag.name())
            }) {
                push_reason(
                    reasons,
                    ReadOnlyReason::TrackedChanges(format!(
                        "{location}/w:rPr/{}",
                        raw_qname(xml, change)
                    )),
                );
            }
            // Other formatting children are preserved verbatim in rpr_raw.
        } else {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{location}/w:rPr: comment or processing instruction"
                )),
            );
        }
    }
}

fn inspect_ppr(
    xml: &str,
    ppr: Node<'_, '_>,
    paragraph_location: &str,
    reasons: &mut Vec<ReadOnlyReason>,
) {
    let location = format!("{paragraph_location}/w:pPr");
    for child in ppr.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").chars().all(is_xml_ws) {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{location}: non-whitespace text"
                    )),
                );
            }
            continue;
        }
        if !child.is_element() {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{location}: comment or processing instruction"
                )),
            );
            continue;
        }
        let tag = child.tag_name();
        let qname = raw_qname(xml, child);
        if tag.namespace() != Some(WML_NS) {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedProperty(format!("{location}/{qname}")),
            );
            continue;
        }
        let name = tag.name();
        if name == "rPr" {
            inspect_rpr(xml, child, &location, reasons);
        } else if is_tracked_change_name(name) {
            push_reason(
                reasons,
                ReadOnlyReason::TrackedChanges(format!("{location}/{qname}")),
            );
        } else if ALLOWED_PPR_CHILDREN.contains(&name) {
            // Preserved verbatim in ppr_raw.
        } else {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedProperty(format!("{location}/{qname}")),
            );
        }
    }
}

fn inspect_section(xml: &str, section: Node<'_, '_>, reasons: &mut Vec<ReadOnlyReason>) {
    for descendant in section.descendants().skip(1) {
        if !descendant.is_element() {
            continue;
        }
        let tag = descendant.tag_name();
        if tag.namespace() != Some(WML_NS) {
            continue;
        }
        match tag.name() {
            "headerReference" | "footerReference" => push_reason(
                reasons,
                ReadOnlyReason::UnsupportedElement(format!(
                    "w:sectPr/{}",
                    raw_qname(xml, descendant)
                )),
            ),
            name if is_tracked_change_name(name) => push_reason(
                reasons,
                ReadOnlyReason::TrackedChanges(format!("w:sectPr/{}", raw_qname(xml, descendant))),
            ),
            _ => {}
        }
    }
}

fn push_child_reason(
    reasons: &mut Vec<ReadOnlyReason>,
    location: &str,
    xml: &str,
    child: Node<'_, '_>,
) {
    let qname = raw_qname(xml, child);
    let tag = child.tag_name();
    if tag.namespace() == Some(WML_NS) && is_tracked_change_name(tag.name()) {
        push_reason(
            reasons,
            ReadOnlyReason::TrackedChanges(format!("{location}/{qname}")),
        );
    } else {
        push_reason(
            reasons,
            ReadOnlyReason::UnsupportedElement(format!("{location}/{qname}")),
        );
    }
}

fn is_tracked_change_name(name: &str) -> bool {
    matches!(name, "ins" | "del" | "moveFrom" | "moveTo") || name.ends_with("Change")
}

fn is_wml(node: Node<'_, '_>, local: &str) -> bool {
    node.is_element()
        && node.tag_name().namespace() == Some(WML_NS)
        && node.tag_name().name() == local
}

/// Reject a body/paragraph/run element whose in-scope binding for the prefix
/// used to generate WordprocessingML has been shadowed by a descendant
/// namespace declaration. Generated tags and `w:`-style attributes would then
/// land in a foreign namespace instead of WordprocessingML.
fn check_prefix_binding(
    node: Node<'_, '_>,
    w_prefix: &str,
    location: &str,
    reasons: &mut Vec<ReadOnlyReason>,
) {
    if !w_prefix.is_empty() && node.lookup_namespace_uri(Some(w_prefix)) != Some(WML_NS) {
        push_reason(
            reasons,
            ReadOnlyReason::UnsupportedStructure(format!(
                "{location}: XML prefix {w_prefix:?} is shadowed and does not bind the WordprocessingML namespace"
            )),
        );
    }
}

fn is_xml_ws(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

fn raw_qname(xml: &str, node: Node<'_, '_>) -> String {
    let raw = &xml[node.range()];
    if let Some(rest) = raw.strip_prefix('<') {
        let end = rest
            .find(|character: char| {
                character.is_whitespace() || character == '>' || character == '/'
            })
            .unwrap_or(rest.len());
        if end > 0 {
            return rest[..end].to_string();
        }
    }
    node.tag_name().name().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pagination::LayoutDocument;
    use crate::{export_document_pdf, Document, PdfExportOptions};

    fn parse_runs(runs: &str) -> ParsedDocument {
        let xml = format!(
            r#"<w:document xmlns:w="{WML_NS}"><w:body><w:p>{runs}</w:p></w:body></w:document>"#
        );
        parse_document_xml(&xml, Ok(Visibility::default())).expect("valid document XML")
    }

    #[test]
    fn direct_visibility_distinguishes_off_from_inheritance_and_ignores_history() {
        for (properties, expected) in [
            ("<w:vanish/>", Some(true)),
            ("<w:vanish w:val='off'/>", Some(false)),
            ("<w:vanish w:val='FALSE'/>", Some(false)),
            ("<w:vanish/><w:vanish w:val='0'/>", Some(true)),
            ("<x:vanish xmlns:x='urn:other'/>", None),
            (
                "<w:rPrChange><w:rPr><w:vanish/></w:rPr></w:rPrChange>",
                None,
            ),
        ] {
            let xml = format!("<w:rPr xmlns:w='{WML_NS}'><w:b/>{properties}</w:rPr>");
            let doc = parse_xml(DOCUMENT_PART, &xml).expect("run properties");
            let (style, direct) = parse_run_properties(doc.root_element()).expect("properties");
            assert!(style.bold);
            assert_eq!(direct, expected, "{properties}");
        }
    }

    #[test]
    fn hidden_annotation_changes_neither_layout_nor_clean_pdf() {
        let visible = "<w:r><w:t>Public</w:t></w:r>";
        let hidden = "<w:r><w:rPr><w:vanish/><w:sz w:val='120'/></w:rPr>\
                      <w:tab/><w:t>INTERNAL ONLY</w:t><w:br/><w:t>内部</w:t></w:r>";
        let options = PdfExportOptions::default();
        let export = |runs: &str| {
            let parsed = parse_runs(runs);
            assert!(parsed.reasons.is_empty());
            let doc = Document {
                original: Vec::new(),
                limits: crate::Limits::default(),
                reasons: parsed.reasons,
                editable: parsed.editable,
            };
            let layout = LayoutDocument::from_document(&doc, options.section.clone())
                .expect("editable body")
                .layout(&options.metrics, &options.layout_config)
                .expect("layout");
            let pdf = export_document_pdf(&doc, &options).expect("clean PDF");
            (layout, pdf.bytes)
        };
        let (layout, pdf) = export(&format!("{visible}{hidden}"));
        let (expected_layout, expected_pdf) = export(visible);
        assert_eq!(layout.pages[0].lines[0].text, "Public");
        assert_eq!(layout, expected_layout);
        assert_eq!(pdf, expected_pdf);
    }

    #[test]
    fn vanish_respects_namespace_and_on_off_and_preserves_raw_run_on_sibling_edit() {
        let hidden = format!(
            "<w:r><w:rPr><x:vanish xmlns:x='{WML_NS}' x:val='1'/></w:rPr><w:t>note</w:t></w:r>"
        );
        let runs = format!(
            "<w:r><w:rPr><w:vanish w:val='0'/></w:rPr><w:t>A</w:t></w:r>{hidden}\
             <w:r><w:rPr><w:vanish w:val='false'/></w:rPr><w:t>B</w:t></w:r>\
             <w:r><w:rPr><w:vanish w:val='off'/></w:rPr><w:t>C</w:t></w:r>\
             <w:r><w:rPr><x:vanish xmlns:x='urn:other'/></w:rPr><w:t>D</w:t></w:r>"
        );
        let mut doc = parse_runs(&runs).editable.expect("editable");
        assert_eq!(doc.paragraphs[0].runs().len(), 5);
        assert_eq!(doc.paragraphs[0].text(), "ABCD");
        doc.delete_run(0, 0).expect("remove visible sibling");
        let rendered = doc.render(usize::MAX).expect("render");
        assert!(rendered.contains(&hidden));
        let reopened = parse_document_xml(&rendered, Ok(Visibility::default())).expect("reparse");
        assert_eq!(
            reopened.editable.expect("editable").paragraphs[0].text(),
            "BCD"
        );
    }

    #[test]
    fn hidden_run_still_requires_valid_content() {
        let parsed = parse_runs("<w:r><w:rPr><w:vanish/></w:rPr><w:t> ambiguous </w:t></w:r>");
        assert!(parsed.editable.is_none());
        assert!(parsed
            .reasons
            .iter()
            .any(|reason| matches!(reason, ReadOnlyReason::AmbiguousWhitespace(_))));
    }
}
